//! Opening untrusted zip archives (PowerPoint decks, Word documents, workbooks)
//! with bounded work.
//!
//! `zip` 2.x locates the end-of-central-directory (EOCD) record by scanning
//! backwards, and when a candidate fails it retries with the next earlier one —
//! re-parsing every central header (several seeks each) every time. A 5 MiB file
//! with ~50 000 central headers and ~130 000 fake EOCD records costs billions of
//! header parses, and a tool call cannot be cancelled. So the library never gets
//! to do unbounded work on our behalf:
//!
//! 1. A cheap structural pre-check finds the FINAL EOCD ourselves (within the
//!    last 65 557 bytes), requires it to be well formed, to point at a central
//!    directory that starts where it says, and to declare at most
//!    [`MAX_ENTRIES`] entries. Anything else is refused before the library sees
//!    the file. A well-formed final record is the one the library accepts first,
//!    so it never walks back through earlier candidates.
//! 2. The library reads through a [`BudgetedReader`] that counts seeks and bytes
//!    and fails once a budget is spent: [`OPEN_MAX_SEEKS`] seeks and 4x the file
//!    size + 64 MiB of reads to open; afterwards a per-call working budget. If a
//!    variant gets past the pre-check, the budget is the guarantee.

use std::io::{self, Read, Seek, SeekFrom};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use zip::ZipArchive;

/// More entries than this and an archive is refused (decks, documents and
/// workbooks alike).
pub const MAX_ENTRIES: usize = 10_000;
/// Seeks the library may make while opening an archive.
pub const OPEN_MAX_SEEKS: u64 = 200_000;
/// Fixed part of the read allowance for opening (plus 4x the file size).
pub const OPEN_EXTRA_BYTES: u64 = 64 * 1024 * 1024;
/// Seeks allowed for the work done after a successful open, per call.
pub const WORK_MAX_SEEKS: u64 = 200_000;

/// EOCD record: signature + fixed fields (the comment follows).
const EOCD_LEN: u64 = 22;
/// The EOCD is within the last 22 + 65 535 (max comment) bytes.
const EOCD_SEARCH: u64 = EOCD_LEN + u16::MAX as u64;
const EOCD_SIG: [u8; 4] = *b"PK\x05\x06";
const ZIP64_LOCATOR_SIG: [u8; 4] = *b"PK\x06\x07";
const ZIP64_EOCD_SIG: [u8; 4] = *b"PK\x06\x06";
const CDFH_SIG: [u8; 4] = *b"PK\x01\x02";
/// Smallest possible central-directory file header.
const CDFH_MIN_LEN: u64 = 46;

/// The marker carried by the I/O error a spent budget produces.
#[derive(Debug)]
struct BudgetSpent;

impl std::fmt::Display for BudgetSpent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("archive I/O budget exhausted")
    }
}

impl std::error::Error for BudgetSpent {}

/// Counters shared between a [`BudgetedReader`] (owned by the archive) and the
/// code that opened it.
#[derive(Debug, Default)]
pub struct IoBudget {
    seeks: AtomicU64,
    bytes: AtomicU64,
    max_seeks: AtomicU64,
    max_bytes: AtomicU64,
    spent: AtomicBool,
}

impl IoBudget {
    /// Start a new allowance (counters reset).
    pub fn reset(&self, max_seeks: u64, max_bytes: u64) {
        self.seeks.store(0, Ordering::Relaxed);
        self.bytes.store(0, Ordering::Relaxed);
        self.max_seeks.store(max_seeks, Ordering::Relaxed);
        self.max_bytes.store(max_bytes, Ordering::Relaxed);
        self.spent.store(false, Ordering::Relaxed);
    }

    /// Seeks made under the current allowance.
    #[allow(dead_code)] // observability for tests
    pub fn seeks(&self) -> u64 {
        self.seeks.load(Ordering::Relaxed)
    }

    /// Bytes read under the current allowance.
    #[allow(dead_code)] // observability for tests
    pub fn bytes(&self) -> u64 {
        self.bytes.load(Ordering::Relaxed)
    }

    /// Has the allowance run out (an I/O call was refused)?
    pub fn spent(&self) -> bool {
        self.spent.load(Ordering::Relaxed)
    }

    fn refuse(&self) -> io::Error {
        self.spent.store(true, Ordering::Relaxed);
        io::Error::other(BudgetSpent)
    }
}

/// A `Read + Seek` adapter that counts every seek and byte the archive library
/// asks for and fails once the allowance in its [`IoBudget`] is spent.
#[derive(Debug)]
pub struct BudgetedReader<R> {
    inner: R,
    budget: Arc<IoBudget>,
}

impl<R> BudgetedReader<R> {
    pub fn new(inner: R, budget: Arc<IoBudget>) -> Self {
        Self { inner, budget }
    }

    fn count_seek(&self) -> io::Result<()> {
        let n = self.budget.seeks.fetch_add(1, Ordering::Relaxed) + 1;
        if n > self.budget.max_seeks.load(Ordering::Relaxed) {
            return Err(self.budget.refuse());
        }
        Ok(())
    }
}

impl<R: Read> Read for BudgetedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let used = self.budget.bytes.load(Ordering::Relaxed);
        let left = self
            .budget
            .max_bytes
            .load(Ordering::Relaxed)
            .saturating_sub(used);
        if left == 0 {
            return Err(self.budget.refuse());
        }
        let want = buf.len().min(usize::try_from(left).unwrap_or(usize::MAX));
        let n = self.inner.read(&mut buf[..want])?;
        self.budget.bytes.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
}

impl<R: Seek> Seek for BudgetedReader<R> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.count_seek()?;
        self.inner.seek(pos)
    }

    // Delegated (and counted) so a position query never discards the buffer of a
    // `BufReader` underneath.
    fn stream_position(&mut self) -> io::Result<u64> {
        self.count_seek()?;
        self.inner.stream_position()
    }
}

/// What the structural pre-check learned about an archive.
#[derive(Debug, PartialEq, Eq)]
pub struct EocdInfo {
    pub entries: u64,
    pub file_len: u64,
}

/// Locate the FINAL end-of-central-directory record and check it, reading at most
/// the last 65 557 bytes (plus the 20-byte zip64 locator and the 56-byte zip64
/// record when present). `Err` carries a short human reason.
pub fn precheck_eocd<R: Read + Seek>(reader: &mut R) -> Result<EocdInfo, String> {
    let file_len = reader
        .seek(SeekFrom::End(0))
        .map_err(|e| format!("cannot read the file ({e})"))?;
    if file_len < EOCD_LEN {
        return Err("too short to be a zip archive".to_string());
    }
    let tail_len = file_len.min(EOCD_SEARCH);
    let tail_start = file_len - tail_len;
    let mut tail = vec![0u8; tail_len as usize];
    reader
        .seek(SeekFrom::Start(tail_start))
        .and_then(|_| reader.read_exact(&mut tail))
        .map_err(|e| format!("cannot read the file ({e})"))?;
    // The last signature whose fixed part fits in the file.
    let rel = (0..=tail.len() - EOCD_LEN as usize)
        .rev()
        .find(|&i| tail[i..i + 4] == EOCD_SIG)
        .ok_or_else(|| "no end-of-central-directory record".to_string())?;
    let eocd_pos = tail_start + rel as u64;
    let rec = &tail[rel..rel + EOCD_LEN as usize];
    let u16_at = |o: usize| u64::from(u16::from_le_bytes([rec[o], rec[o + 1]]));
    let u32_at = |o: usize| {
        u64::from(u32::from_le_bytes([
            rec[o],
            rec[o + 1],
            rec[o + 2],
            rec[o + 3],
        ]))
    };
    let (disk, cd_disk) = (u16_at(4), u16_at(6));
    let (on_disk, total) = (u16_at(8), u16_at(10));
    let (cd_size, cd_offset, comment_len) = (u32_at(12), u32_at(16), u16_at(20));
    if eocd_pos + EOCD_LEN + comment_len > file_len {
        return Err("the end-of-central-directory comment runs past the end of the file".into());
    }

    // Exactly the library's trigger (`may_be_zip64`): then it looks for the zip64
    // locator, and uses the zip64 record only when the locator is there.
    let may_be_zip64 = total == 0xFFFF || cd_offset == 0xFFFF_FFFF;
    let zip64 = if may_be_zip64 {
        read_zip64(reader, eocd_pos)?
    } else {
        None
    };
    let (disk, cd_disk, on_disk, total, cd_size, cd_offset, cd_end_limit) = match zip64 {
        Some(z) => {
            // Where the zip32 field is not a sentinel, both records must agree.
            let agree = |small: u64, sentinel: u64, big: u64| small == sentinel || small == big;
            if !(agree(disk, 0xFFFF, z.disk)
                && agree(cd_disk, 0xFFFF, z.cd_disk)
                && agree(on_disk, 0xFFFF, z.on_disk)
                && agree(total, 0xFFFF, z.total)
                && agree(cd_size, 0xFFFF_FFFF, z.cd_size)
                && agree(cd_offset, 0xFFFF_FFFF, z.cd_offset))
            {
                return Err("the zip64 end record disagrees with the zip end record".into());
            }
            (
                z.disk,
                z.cd_disk,
                z.on_disk,
                z.total,
                z.cd_size,
                z.cd_offset,
                z.record_pos,
            )
        }
        None => (disk, cd_disk, on_disk, total, cd_size, cd_offset, eocd_pos),
    };
    if disk != 0 || cd_disk != 0 || on_disk != total {
        return Err("multi-disk (spanned) archives are not supported".into());
    }
    if total > MAX_ENTRIES as u64 {
        return Err(format!(
            "the archive has {total} entries, over the {MAX_ENTRIES}-entry limit"
        ));
    }
    if cd_offset
        .checked_add(cd_size)
        .is_none_or(|end| end > cd_end_limit)
    {
        return Err("the central directory lies outside the archive".into());
    }
    if total > 0 {
        if cd_size < total.saturating_mul(CDFH_MIN_LEN) {
            return Err("the central directory is too small for the entries it declares".into());
        }
        // The directory must start exactly where the record says (no prepended
        // data): then the library's first guess succeeds and it never scans.
        let mut sig = [0u8; 4];
        reader
            .seek(SeekFrom::Start(cd_offset))
            .and_then(|_| reader.read_exact(&mut sig))
            .map_err(|e| format!("cannot read the central directory ({e})"))?;
        if sig != CDFH_SIG {
            return Err("the central directory is not where the archive says it is".into());
        }
    }
    Ok(EocdInfo {
        entries: total,
        file_len,
    })
}

struct Zip64Eocd {
    disk: u64,
    cd_disk: u64,
    on_disk: u64,
    total: u64,
    cd_size: u64,
    cd_offset: u64,
    record_pos: u64,
}

/// The zip64 record, when a zip64 locator precedes the end record (`None`: no
/// locator — the library then reads the zip32 record, and so do we). A locator
/// with a bad record is refused: the library would fall back to earlier end
/// records.
fn read_zip64<R: Read + Seek>(reader: &mut R, eocd_pos: u64) -> Result<Option<Zip64Eocd>, String> {
    let bad = || "invalid zip64 end-of-central-directory".to_string();
    let Some(loc_pos) = eocd_pos.checked_sub(20) else {
        return Ok(None);
    };
    let mut loc = [0u8; 20];
    reader
        .seek(SeekFrom::Start(loc_pos))
        .and_then(|_| reader.read_exact(&mut loc))
        .map_err(|_| bad())?;
    if loc[0..4] != ZIP64_LOCATOR_SIG {
        return Ok(None);
    }
    let u32_at =
        |b: &[u8], o: usize| u64::from(u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]));
    let u64_at = |b: &[u8], o: usize| {
        let mut a = [0u8; 8];
        a.copy_from_slice(&b[o..o + 8]);
        u64::from_le_bytes(a)
    };
    if u32_at(&loc, 16) > 1 {
        return Err("multi-disk (spanned) archives are not supported".into());
    }
    let record_pos = u64_at(&loc, 8);
    if record_pos.checked_add(56).is_none_or(|end| end > loc_pos) {
        return Err(bad());
    }
    let mut rec = [0u8; 56];
    reader
        .seek(SeekFrom::Start(record_pos))
        .and_then(|_| reader.read_exact(&mut rec))
        .map_err(|_| bad())?;
    if rec[0..4] != ZIP64_EOCD_SIG {
        return Err(bad());
    }
    Ok(Some(Zip64Eocd {
        disk: u32_at(&rec, 16),
        cd_disk: u32_at(&rec, 20),
        on_disk: u64_at(&rec, 24),
        total: u64_at(&rec, 32),
        cd_size: u64_at(&rec, 40),
        cd_offset: u64_at(&rec, 48),
        record_pos,
    }))
}

/// Why an archive could not be opened.
#[derive(Debug)]
pub enum OpenError {
    /// Refused by the structural pre-check, or rejected by the library.
    Invalid(String),
    /// The library needed more seeks or reads than the open budget allows.
    TooComplex,
}

impl OpenError {
    /// The detail used in each format's own structured error.
    pub fn detail(&self) -> String {
        match self {
            OpenError::Invalid(why) => format!("not a valid zip archive ({why})"),
            OpenError::TooComplex => format!(
                "the archive is malformed or too complex (opening it needed more than {OPEN_MAX_SEEKS} seeks or 4x its size in reads)"
            ),
        }
    }
}

/// An opened archive and the budget its reads are charged to.
pub struct GuardedArchive<R: Read + Seek> {
    pub archive: ZipArchive<BudgetedReader<R>>,
    pub budget: Arc<IoBudget>,
}

/// Pre-check, then open `reader` through a [`BudgetedReader`]. On success the
/// budget is reset to a working allowance for whatever the caller does next:
/// [`WORK_MAX_SEEKS`] seeks and 4x the file size + `work_extra_bytes` of reads
/// (entry reads are bounded by the caller's own caps; this bounds the rest).
pub fn open<R: Read + Seek>(
    mut reader: R,
    work_extra_bytes: u64,
) -> Result<GuardedArchive<R>, OpenError> {
    let info = precheck_eocd(&mut reader).map_err(OpenError::Invalid)?;
    let budget = Arc::new(IoBudget::default());
    budget.reset(
        OPEN_MAX_SEEKS,
        info.file_len
            .saturating_mul(4)
            .saturating_add(OPEN_EXTRA_BYTES),
    );
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|e| OpenError::Invalid(format!("cannot read the file ({e})")))?;
    let archive = match ZipArchive::new(BudgetedReader::new(reader, Arc::clone(&budget))) {
        Ok(a) => a,
        Err(_) if budget.spent() => return Err(OpenError::TooComplex),
        Err(e) => return Err(OpenError::Invalid(e.to_string())),
    };
    if archive.len() > MAX_ENTRIES {
        return Err(OpenError::Invalid(format!(
            "the archive has {} entries, over the {MAX_ENTRIES}-entry limit",
            archive.len()
        )));
    }
    budget.reset(
        WORK_MAX_SEEKS,
        info.file_len
            .saturating_mul(4)
            .saturating_add(work_extra_bytes),
    );
    Ok(GuardedArchive { archive, budget })
}

#[cfg(test)]
pub(crate) mod testutil {
    //! Hostile archives for the zip tests (and the pptx / xlsx / docx ones).

    /// `n` central headers + `m` EOCD records, each claiming `n + 1` files: every
    /// candidate parses `n` headers and fails on the `n + 1`-th, after which the
    /// library retries with the next-earlier EOCD (the reviewer's PoC).
    pub fn eocd_bomb(n: usize, m: usize, claimed: u16) -> Vec<u8> {
        assert!(n < 65_535);
        let mut v = Vec::new();
        v.extend_from_slice(b"PK\x03\x04");
        v.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        v.extend_from_slice(&[0; 12]);
        v.extend_from_slice(&[0, 0, 0, 0]);
        let cd_off = v.len() as u32;
        for _ in 0..n {
            v.extend_from_slice(b"PK\x01\x02");
            v.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            v.extend_from_slice(&[0; 12]); // crc, csize, usize
            v.extend_from_slice(&1u16.to_le_bytes()); // name len
            v.extend_from_slice(&[0; 8]); // extra, comment, disk, int attr
            v.extend_from_slice(&[0; 4]); // ext attr
            v.extend_from_slice(&[0; 4]); // local header offset
            v.push(b'a');
        }
        let cd_size = v.len() as u32 - cd_off;
        for _ in 0..m {
            v.extend_from_slice(b"PK\x05\x06");
            v.extend_from_slice(&[0, 0, 0, 0]);
            v.extend_from_slice(&claimed.to_le_bytes());
            v.extend_from_slice(&claimed.to_le_bytes());
            v.extend_from_slice(&cd_size.to_le_bytes());
            v.extend_from_slice(&cd_off.to_le_bytes());
            v.extend_from_slice(&[0, 0]);
        }
        v
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::eocd_bomb;
    use super::*;
    use std::io::{Cursor, Write};
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    fn zip_with(entries: &[(&str, &[u8])], method: CompressionMethod) -> Vec<u8> {
        let mut w = ZipWriter::new(Cursor::new(Vec::new()));
        let opts = SimpleFileOptions::default().compression_method(method);
        for (name, data) in entries {
            w.start_file(*name, opts).unwrap();
            w.write_all(data).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    /// Count the seeks the LIBRARY makes opening `bytes` with no guard at all.
    fn unguarded_open_seeks(bytes: &[u8]) -> u64 {
        let budget = Arc::new(IoBudget::default());
        budget.reset(u64::MAX, u64::MAX);
        let _ = ZipArchive::new(BudgetedReader::new(Cursor::new(bytes), Arc::clone(&budget)));
        budget.seeks()
    }

    #[test]
    fn the_reviewers_eocd_bomb_is_quadratic_without_the_guard() {
        // Small enough to stay fast; big enough to show the product N x M.
        let (n, m) = (2_000, 8);
        let bytes = eocd_bomb(n, m, (n + 1) as u16);
        let seeks = unguarded_open_seeks(&bytes);
        assert!(
            seeks >= (n * m * 2) as u64,
            "the library re-parses every header for every candidate: {seeks} seeks"
        );
    }

    #[test]
    fn the_eocd_bomb_is_refused_by_the_precheck_without_the_library_seeing_it() {
        // Full-size variant from the review: 50 000 headers, 200 fake EOCDs.
        let bytes = eocd_bomb(50_000, 200, 50_001);
        let err = open(Cursor::new(&bytes), 1 << 20).err().expect("refused");
        let msg = err.detail();
        assert!(msg.contains("over the 10000-entry limit"), "{msg}");
    }

    #[test]
    fn a_bomb_variant_that_passes_the_precheck_is_stopped_by_the_seek_budget() {
        // Every EOCD (the final one included) is fine on its face: 9 999 entries,
        // directory where it says. But the LAST central header points at a bogus
        // local header, so each candidate fails after parsing all of them and the
        // library falls back to the next-earlier one (~4 seeks per header per
        // candidate). The budget stops it.
        let n = 9_999;
        let m = 20;
        let mut bytes = eocd_bomb(n, m, n as u16);
        let last_header = 30 + (n - 1) * 47;
        bytes[last_header + 42..last_header + 46].copy_from_slice(&1u32.to_le_bytes());
        assert!(
            precheck_eocd(&mut Cursor::new(&bytes)).is_ok(),
            "variant passes the precheck"
        );
        let unguarded = unguarded_open_seeks(&bytes);
        assert!(
            unguarded > OPEN_MAX_SEEKS,
            "unguarded it would take {unguarded} seeks"
        );
        let err = open(Cursor::new(&bytes), 1 << 20).err().expect("refused");
        assert!(matches!(err, OpenError::TooComplex), "{err:?}");
        assert!(err.detail().contains("malformed or too complex"));
    }

    #[test]
    fn the_open_read_allowance_is_enforced_too() {
        let budget = Arc::new(IoBudget::default());
        budget.reset(10, 100);
        let mut r = BudgetedReader::new(Cursor::new(vec![7u8; 1_000]), Arc::clone(&budget));
        let mut buf = vec![0u8; 64];
        assert_eq!(r.read(&mut buf).unwrap(), 64);
        assert_eq!(r.read(&mut buf).unwrap(), 36, "clamped to what is left");
        assert!(r.read(&mut buf).is_err());
        assert!(budget.spent());
        assert_eq!(budget.bytes(), 100);
        for _ in 0..10 {
            r.seek(SeekFrom::Start(0)).unwrap();
        }
        assert!(
            r.seek(SeekFrom::Start(0)).is_err(),
            "the 11th seek is refused"
        );
    }

    #[test]
    fn ordinary_archives_open_cheaply_and_get_a_fresh_working_budget() {
        for method in [CompressionMethod::Stored, CompressionMethod::Deflated] {
            let bytes = zip_with(&[("a.xml", b"<a/>"), ("b/c.txt", b"hello")], method);
            let g = open(Cursor::new(&bytes), 12_345).unwrap();
            assert_eq!(g.archive.len(), 2);
            assert_eq!(g.budget.seeks(), 0, "counters reset for the work phase");
            assert_eq!(
                g.budget.max_bytes.load(Ordering::Relaxed),
                4 * bytes.len() as u64 + 12_345
            );
        }
        // An empty archive is fine too.
        let empty = zip_with(&[], CompressionMethod::Stored);
        assert_eq!(open(Cursor::new(&empty), 1).unwrap().archive.len(), 0);
    }

    #[test]
    fn many_entries_open_with_a_linear_number_of_seeks() {
        let names: Vec<String> = (0..MAX_ENTRIES).map(|i| format!("e/{i}")).collect();
        let entries: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &b"x"[..])).collect();
        let bytes = zip_with(&entries, CompressionMethod::Stored);
        let seeks = unguarded_open_seeks(&bytes);
        assert!(
            seeks < OPEN_MAX_SEEKS / 2,
            "{seeks} seeks for {MAX_ENTRIES} entries"
        );
        assert_eq!(
            open(Cursor::new(&bytes), 1).unwrap().archive.len(),
            MAX_ENTRIES
        );
    }

    #[test]
    fn a_stored_nested_zip_with_its_own_eocd_still_opens() {
        // A deck that embeds a workbook UNCOMPRESSED carries the inner archive's
        // EOCD signature in the middle of the outer file. Only the final record
        // counts.
        let inner = zip_with(
            &[("xl/workbook.xml", b"<workbook/>")],
            CompressionMethod::Stored,
        );
        assert!(inner.windows(4).any(|w| w == EOCD_SIG));
        let outer = zip_with(
            &[
                ("ppt/presentation.xml", b"<p/>"),
                ("ppt/embeddings/Microsoft_Excel_Worksheet.xlsx", &inner),
                ("ppt/slides/slide1.xml", b"<s/>"),
            ],
            CompressionMethod::Stored,
        );
        let eocds = outer.windows(4).filter(|w| *w == EOCD_SIG).count();
        assert!(eocds >= 2, "the nested EOCD is really in there");
        let mut g = open(Cursor::new(&outer), 1 << 20).unwrap();
        assert_eq!(g.archive.len(), 3);
        let mut f = g
            .archive
            .by_name("ppt/embeddings/Microsoft_Excel_Worksheet.xlsx")
            .unwrap();
        let mut got = Vec::new();
        f.read_to_end(&mut got).unwrap();
        assert_eq!(got, inner);
        // And a trailing archive comment is fine.
        let mut commented = outer.clone();
        let n = commented.len();
        commented[n - 2..].copy_from_slice(&5u16.to_le_bytes());
        commented.extend_from_slice(b"hello");
        assert!(open(Cursor::new(&commented), 1).is_ok());
    }

    #[test]
    fn precheck_refuses_malformed_end_records() {
        let good = zip_with(&[("a", b"1")], CompressionMethod::Stored);
        let eocd = good.len() - 22;
        let mutate = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut b = good.clone();
            f(&mut b);
            precheck_eocd(&mut Cursor::new(&b))
        };
        assert!(mutate(&|_| {}).is_ok());
        // Not a zip at all / empty / too short.
        assert!(precheck_eocd(&mut Cursor::new(b"hello world, not a zip")).is_err());
        assert!(precheck_eocd(&mut Cursor::new(b"")).is_err());
        // Comment length past the end of the file.
        assert!(mutate(&|b| b[eocd + 20] = 9).is_err());
        // Directory offset pointing at the wrong place / past the record.
        assert!(mutate(&|b| b[eocd + 16] = 1).is_err());
        assert!(
            mutate(&|b| b[eocd + 16..eocd + 20].copy_from_slice(&u32::MAX.to_le_bytes())).is_err()
        );
        // Spanned archives.
        assert!(mutate(&|b| b[eocd + 4] = 1).is_err());
        // Entry counts that disagree, or exceed the cap.
        assert!(mutate(&|b| b[eocd + 8] = 2).is_err());
        let err = mutate(&|b| {
            b[eocd + 8..eocd + 10].copy_from_slice(&65_000u16.to_le_bytes());
            b[eocd + 10..eocd + 12].copy_from_slice(&65_000u16.to_le_bytes());
        })
        .unwrap_err();
        assert!(err.contains("10000-entry"), "{err}");
        // zip64 sentinel without a zip64 record.
        assert!(mutate(&|b| b[eocd + 10..eocd + 12].copy_from_slice(&[0xFF, 0xFF])).is_err());
    }

    #[test]
    fn precheck_reads_only_the_tail() {
        // A 1 MiB file of junk with a valid archive at the end: the precheck reads
        // the last 65 557 bytes (+ 4 for the directory signature), nothing else.
        let mut bytes = vec![0u8; 1 << 20];
        let z = zip_with(&[("a", b"1")], CompressionMethod::Stored);
        bytes.extend_from_slice(&z);
        let budget = Arc::new(IoBudget::default());
        budget.reset(u64::MAX, u64::MAX);
        let mut r = BudgetedReader::new(Cursor::new(&bytes), Arc::clone(&budget));
        // (Prepended data moves the directory, so this one is refused — cheaply.)
        assert!(precheck_eocd(&mut r).is_err());
        assert!(
            budget.bytes() <= EOCD_SEARCH + 4,
            "{} bytes",
            budget.bytes()
        );
        assert!(budget.seeks() <= 3);
    }

    #[test]
    fn zip64_end_records_are_followed() {
        // Build a valid zip64 tail by hand around a one-entry archive.
        let base = zip_with(&[("a", b"1")], CompressionMethod::Stored);
        let eocd = base.len() - 22;
        let cd_size = u32::from_le_bytes(base[eocd + 12..eocd + 16].try_into().unwrap()) as u64;
        let cd_off = u32::from_le_bytes(base[eocd + 16..eocd + 20].try_into().unwrap()) as u64;
        let mut b = base[..eocd].to_vec();
        let rec_pos = b.len() as u64;
        b.extend_from_slice(&ZIP64_EOCD_SIG);
        b.extend_from_slice(&44u64.to_le_bytes()); // size of the rest
        b.extend_from_slice(&[45, 0, 45, 0]); // made by, needed
        b.extend_from_slice(&0u32.to_le_bytes()); // disk
        b.extend_from_slice(&0u32.to_le_bytes()); // cd disk
        b.extend_from_slice(&1u64.to_le_bytes()); // on disk
        b.extend_from_slice(&1u64.to_le_bytes()); // total
        b.extend_from_slice(&cd_size.to_le_bytes());
        b.extend_from_slice(&cd_off.to_le_bytes());
        b.extend_from_slice(&ZIP64_LOCATOR_SIG);
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&rec_pos.to_le_bytes());
        b.extend_from_slice(&1u32.to_le_bytes());
        let mut tail = base[eocd..].to_vec();
        tail[8..12].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
        b.extend_from_slice(&tail);
        let info = precheck_eocd(&mut Cursor::new(&b)).unwrap();
        assert_eq!(info.entries, 1);
        assert_eq!(open(Cursor::new(&b), 1).unwrap().archive.len(), 1);
        // A zip64 record declaring a huge entry count is refused.
        let mut huge = b.clone();
        let at = rec_pos as usize + 32;
        huge[at..at + 8].copy_from_slice(&(1u64 << 40).to_le_bytes());
        huge[at - 8..at].copy_from_slice(&(1u64 << 40).to_le_bytes());
        assert!(precheck_eocd(&mut Cursor::new(&huge))
            .unwrap_err()
            .contains("entry limit"));
    }

    /// A one-entry archive followed by a valid zip64 record + locator and then
    /// the given zip32 end record fields (counts, cd size, cd offset).
    fn with_zip64_tail(on_disk: u16, total: u16, cd_size32: u32, cd_off32: u32) -> Vec<u8> {
        let base = zip_with(&[("a", b"1")], CompressionMethod::Stored);
        let eocd = base.len() - 22;
        let cd_size = u32::from_le_bytes(base[eocd + 12..eocd + 16].try_into().unwrap()) as u64;
        let cd_off = u32::from_le_bytes(base[eocd + 16..eocd + 20].try_into().unwrap()) as u64;
        let mut b = base[..eocd].to_vec();
        let rec_pos = b.len() as u64;
        b.extend_from_slice(&ZIP64_EOCD_SIG);
        b.extend_from_slice(&44u64.to_le_bytes());
        b.extend_from_slice(&[45, 0, 45, 0]);
        b.extend_from_slice(&[0; 8]);
        b.extend_from_slice(&1u64.to_le_bytes());
        b.extend_from_slice(&1u64.to_le_bytes());
        b.extend_from_slice(&cd_size.to_le_bytes());
        b.extend_from_slice(&cd_off.to_le_bytes());
        b.extend_from_slice(&ZIP64_LOCATOR_SIG);
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&rec_pos.to_le_bytes());
        b.extend_from_slice(&1u32.to_le_bytes());
        let mut tail = base[eocd..].to_vec();
        tail[8..10].copy_from_slice(&on_disk.to_le_bytes());
        tail[10..12].copy_from_slice(&total.to_le_bytes());
        tail[12..16].copy_from_slice(&cd_size32.to_le_bytes());
        tail[16..20].copy_from_slice(&cd_off32.to_le_bytes());
        b.extend_from_slice(&tail);
        b
    }

    #[test]
    fn the_precheck_reads_zip64_exactly_when_the_library_does() {
        // N8: only `cd_size` is a sentinel. The library does NOT treat that as
        // zip64 and trusts the zip32 count (60 000 entries); the old pre-check did
        // and saw the zip64 count (1). Now both read the zip32 record, and the
        // pre-check refuses it — not the I/O budget.
        let b = with_zip64_tail(60_000, 60_000, u32::MAX, 0);
        let err = precheck_eocd(&mut Cursor::new(&b)).unwrap_err();
        assert!(err.contains("10000-entry limit"), "{err}");
        // The library's trigger with a zip64 record whose numbers disagree with
        // the non-sentinel zip32 fields: refused.
        let real = with_zip64_tail(0xFFFF, 0xFFFF, u32::MAX, u32::MAX);
        assert!(
            precheck_eocd(&mut Cursor::new(&real)).is_ok(),
            "all sentinels: fine"
        );
        let disagree = with_zip64_tail(0xFFFF, 0xFFFF, 5, u32::MAX);
        let err = precheck_eocd(&mut Cursor::new(&disagree)).unwrap_err();
        assert!(err.contains("disagrees"), "{err}");
        let disagree = with_zip64_tail(3, 0xFFFF, u32::MAX, u32::MAX);
        assert!(precheck_eocd(&mut Cursor::new(&disagree))
            .unwrap_err()
            .contains("disagrees"));
        // Matching non-sentinel values are fine (zip64 count 1 = zip32 count 1,
        // with the offset as the trigger).
        let ok = with_zip64_tail(1, 1, u32::MAX, u32::MAX);
        assert!(precheck_eocd(&mut Cursor::new(&ok)).is_ok());
        assert_eq!(open(Cursor::new(&ok), 1).unwrap().archive.len(), 1);
    }
}
