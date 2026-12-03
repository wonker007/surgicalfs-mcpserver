//! The PDF tools run the PDF library only in a contained helper process
//! (`<server exe> --pdf-worker`). These tests drive the real binary.
//!
//! Order of trust: the memory cap is proven on a small input first
//! (`a_small_memory_limit_stops_the_helper_cleanly`); the bomb-shaped inputs are
//! scaled down to the smallest size that would break the default bound, and only
//! ever run inside the capped helper. Every test holds `SERIAL`, so helpers
//! never run side by side and the parent's peak heap is measured alone.

use std::alloc::{GlobalAlloc, Layout, System};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use pdf_extract::{Dictionary, Document, Object, Stream};
use surgicalfs_mcp::errors::{ErrorCode, SurgicalResult};
use surgicalfs_mcp::pathguard::PathGuard;
use surgicalfs_mcp::tools::document::{
    pdf_extract_bytes, pdf_extract_text, pdf_info, pdf_info_bytes, pure_pdf_calls,
};
use surgicalfs_mcp::tools::pdfworker::{self, Job, Overrides};

struct Counting;
static CUR: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = System.alloc(l);
        if !p.is_null() {
            PEAK.fetch_max(CUR.fetch_add(l.size(), Relaxed) + l.size(), Relaxed);
        }
        p
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        let p = System.alloc_zeroed(l);
        if !p.is_null() {
            PEAK.fetch_max(CUR.fetch_add(l.size(), Relaxed) + l.size(), Relaxed);
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        System.dealloc(p, l);
        CUR.fetch_sub(l.size(), Relaxed);
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        let q = System.realloc(p, l, new);
        if !q.is_null() {
            if new >= l.size() {
                let grow = new - l.size();
                PEAK.fetch_max(CUR.fetch_add(grow, Relaxed) + grow, Relaxed);
            } else {
                CUR.fetch_sub(l.size() - new, Relaxed);
            }
        }
        q
    }
}

#[global_allocator]
static A: Counting = Counting;

static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|p| p.into_inner())
}

/// Run `f`; its result and the peak heap above the starting point.
#[cfg_attr(not(windows), allow(dead_code))] // only Windows-only tests use it
fn measure<T>(f: impl FnOnce() -> T) -> (T, u64) {
    let base = CUR.load(Relaxed);
    PEAK.store(base, Relaxed);
    let r = f();
    (r, PEAK.load(Relaxed).saturating_sub(base) as u64)
}

const MIB: u64 = 1 << 20;

fn exe() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_surgicalfs-mcp"))
}

fn helper() -> Overrides {
    Overrides {
        exe: Some(exe()),
        ..Overrides::default()
    }
}

struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn dir(tag: &str) -> (Dir, PathGuard) {
    let d = std::env::temp_dir().join(format!(
        "sfs-pdfw-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&d).unwrap();
    let g = PathGuard::new(&[d.to_string_lossy().to_string()], false, 50 << 20).unwrap();
    (Dir(d), g)
}

fn put(d: &Dir, name: &str, bytes: &[u8]) -> String {
    let p = d.0.join(name);
    std::fs::write(&p, bytes).unwrap();
    p.to_string_lossy().to_string()
}

fn name(n: &str) -> Object {
    Object::Name(n.as_bytes().to_vec())
}

/// A PDF with one page per `(text, broken)` entry (the unit tests' fixture: a
/// broken page's font points at an object that does not exist — the dangling
/// reference that made the text extractor panic on a real report).
fn test_pdf(pages: &[(&str, bool)]) -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    let pages_id = doc.new_object_id();
    let mut font = Dictionary::new();
    font.set("Type", name("Font"));
    font.set("Subtype", name("Type1"));
    font.set("BaseFont", name("Helvetica"));
    let font_id = doc.add_object(font);
    let mut kids = Vec::new();
    for (text, broken) in pages {
        let mut fonts = Dictionary::new();
        let font_ref = if *broken { (9999, 0) } else { font_id };
        fonts.set("F1", Object::Reference(font_ref));
        let mut resources = Dictionary::new();
        resources.set("Font", Object::Dictionary(fonts));
        let content = format!("BT /F1 24 Tf 72 700 Td ({}) Tj ET", text);
        let content_id = doc.add_object(Stream::new(Dictionary::new(), content.into_bytes()));
        let mut page = Dictionary::new();
        page.set("Type", name("Page"));
        page.set("Parent", Object::Reference(pages_id));
        page.set("Contents", Object::Reference(content_id));
        page.set("Resources", Object::Dictionary(resources));
        page.set(
            "MediaBox",
            Object::Array(vec![
                Object::Integer(0),
                Object::Integer(0),
                Object::Integer(612),
                Object::Integer(792),
            ]),
        );
        kids.push(Object::Reference(doc.add_object(page)));
    }
    let mut pages_dict = Dictionary::new();
    pages_dict.set("Type", name("Pages"));
    pages_dict.set("Count", Object::Integer(kids.len() as i64));
    pages_dict.set("Kids", Object::Array(kids));
    doc.objects.insert(pages_id, Object::Dictionary(pages_dict));
    let mut info = Dictionary::new();
    info.set("Title", Object::string_literal("Annual Report"));
    info.set("Author", Object::string_literal("Auditor"));
    let info_id = doc.add_object(info);
    let mut catalog = Dictionary::new();
    catalog.set("Type", name("Catalog"));
    catalog.set("Pages", Object::Reference(pages_id));
    let catalog_id = doc.add_object(catalog);
    doc.trailer.set("Root", Object::Reference(catalog_id));
    doc.trailer.set("Info", Object::Reference(info_id));
    let mut out = Vec::new();
    doc.save_to(&mut out).unwrap();
    out
}

// ─── Bomb builders (never decompressed in this process) ─────────────────────

/// A zlib stream of `n` spaces, written directly as fixed-Huffman deflate (one
/// literal, then length-258 distance-1 matches): ~13 bits per 258 bytes.
fn zlib_spaces(n: usize) -> Vec<u8> {
    struct Bits {
        out: Vec<u8>,
        acc: u64,
        len: u32,
    }
    impl Bits {
        fn push(&mut self, v: u64, n: u32) {
            self.acc |= v << self.len;
            self.len += n;
            while self.len >= 8 {
                self.out.push(self.acc as u8);
                self.acc >>= 8;
                self.len -= 8;
            }
        }
        /// A Huffman code, most significant bit first.
        fn code(&mut self, c: u64, n: u32) {
            for i in (0..n).rev() {
                self.push((c >> i) & 1, 1);
            }
        }
    }
    let mut b = Bits {
        out: vec![0x78, 0x01],
        acc: 0,
        len: 0,
    };
    b.push(1, 1); // final block
    b.push(1, 2); // fixed Huffman
    b.code(0x30 + 0x20, 8); // literal ' '
    let mut left = n - 1;
    while left > 0 {
        if left < 3 {
            b.code(0x30 + 0x20, 8);
            left -= 1;
            continue;
        }
        let len = left.min(258);
        match len {
            258 => b.code(0xC5, 8),                    // symbol 285
            3..=10 => b.code((len - 3 + 1) as u64, 7), // symbols 257..=264
            _ => {
                // Symbols 265..=284 with extra bits.
                let (sym, base, extra) = length_symbol(len);
                if sym <= 279 {
                    b.code((sym - 256) as u64, 7);
                } else {
                    b.code(0xC0 + (sym - 280) as u64, 8);
                }
                b.push((len - base) as u64, extra);
            }
        }
        b.code(0, 5); // distance 1
        left -= len;
    }
    b.code(0, 7); // end of block
    if b.len > 0 {
        b.push(0, 8 - b.len);
    }
    // Adler-32 of n spaces.
    let (mut a, mut s) = (1u64, 0u64);
    let mut done = 0usize;
    while done < n {
        let k = (n - done).min(5552);
        for _ in 0..k {
            a += 0x20;
            s += a;
        }
        a %= 65521;
        s %= 65521;
        done += k;
    }
    b.out
        .extend_from_slice(&((s << 16 | a) as u32).to_be_bytes());
    b.out
}

fn length_symbol(len: usize) -> (usize, usize, u32) {
    const BASE: [(usize, usize, u32); 20] = [
        (265, 11, 1),
        (266, 13, 1),
        (267, 15, 1),
        (268, 17, 1),
        (269, 19, 2),
        (270, 23, 2),
        (271, 27, 2),
        (272, 31, 2),
        (273, 35, 3),
        (274, 43, 3),
        (275, 51, 3),
        (276, 59, 3),
        (277, 67, 4),
        (278, 83, 4),
        (279, 99, 4),
        (280, 115, 4),
        (281, 131, 5),
        (282, 163, 5),
        (283, 195, 5),
        (284, 227, 5),
    ];
    *BASE.iter().rev().find(|(_, base, _)| *base <= len).unwrap()
}

/// zlib-compress arbitrary (small) data with the zip crate's deflater.
#[cfg_attr(not(windows), allow(dead_code))] // only Windows-only tests use it
fn zlib(data: &[u8]) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let o = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    w.start_file("z", o).unwrap();
    w.write_all(data).unwrap();
    let z = w.finish().unwrap().into_inner();
    let mut ar = zip::ZipArchive::new(std::io::Cursor::new(&z)).unwrap();
    let cs = ar.by_index_raw(0).unwrap().compressed_size() as usize;
    let nl = u16::from_le_bytes([z[26], z[27]]) as usize;
    let el = u16::from_le_bytes([z[28], z[29]]) as usize;
    let mut out = vec![0x78, 0x01];
    out.extend_from_slice(&z[30 + nl + el..30 + nl + el + cs]);
    let (mut a, mut s) = (1u32, 0u32);
    for &x in data {
        a = (a + u32::from(x)) % 65521;
        s = (s + a) % 65521;
    }
    out.extend_from_slice(&(s << 16 | a).to_be_bytes());
    out
}

/// A one-page PDF whose page content is `stream` with `filter`; `extra` adds
/// numbered objects after it (the reviewer's builder, generalised).
fn pdf_with(stream: &[u8], filter: &str, extra: &[Vec<u8>]) -> Vec<u8> {
    let mut out: Vec<u8> = b"%PDF-1.5\n".to_vec();
    let mut offs = Vec::new();
    let mut objs: Vec<Vec<u8>> = vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>".to_vec(),
    ];
    let mut content = format!("<< /Length {} {filter} >>\nstream\n", stream.len()).into_bytes();
    content.extend_from_slice(stream);
    content.extend_from_slice(b"\nendstream");
    objs.push(content);
    objs.extend(extra.iter().cloned());
    for (i, o) in objs.iter().enumerate() {
        offs.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
        out.extend_from_slice(o);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes());
    for o in offs {
        out.extend_from_slice(format!("{o:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
            objs.len() + 1
        )
        .as_bytes(),
    );
    out
}

/// An object stream (decompressed while the file loads) of `n` bytes.
#[cfg_attr(not(windows), allow(dead_code))] // only Windows-only tests use it
fn objstm(n: usize) -> Vec<u8> {
    let z = zlib_spaces(n);
    let mut o = format!(
        "<< /Type /ObjStm /N 1 /First 4 /Length {} /Filter /FlateDecode >>\nstream\n",
        z.len()
    )
    .into_bytes();
    o.extend_from_slice(&z);
    o.extend_from_slice(b"\nendstream");
    o
}

fn code(r: &SurgicalResult<serde_json::Value>) -> Option<ErrorCode> {
    r.as_ref().err().map(|e| e.0.code)
}

fn message(r: &SurgicalResult<serde_json::Value>) -> String {
    r.as_ref()
        .err()
        .map(|e| e.0.message.clone())
        .unwrap_or_default()
}

// ─── 1. Ordinary PDFs: the same JSON as the pure functions ──────────────────

#[test]
fn ordinary_pdfs_through_the_helper_match_the_pure_functions() {
    let _s = serial();
    let (d, g) = dir("same");
    let fixtures = [
        (
            "three",
            test_pdf(&[("one", false), ("two", false), ("three", false)]),
        ),
        (
            "broken",
            test_pdf(&[("first", false), ("second", true), ("third", false)]),
        ),
        ("single", test_pdf(&[("only page", false)])),
        (
            "spaces",
            pdf_with(&zlib_spaces(1 << 20), "/Filter /FlateDecode", &[]),
        ),
    ];
    for (label, bytes) in fixtures {
        let path = put(&d, &format!("{label}.pdf"), &bytes);
        pdfworker::with_overrides(helper(), || {
            let calls = pure_pdf_calls();
            let tool = pdf_info(&g, &path).unwrap();
            assert_eq!(
                tool.to_string(),
                pdf_info_bytes(&bytes).unwrap().to_string(),
                "{label}"
            );
            for (s, e) in [(None, None), (Some(2), Some(9)), (Some(3), Some(1))] {
                let tool = pdf_extract_text(&g, &path, s, e).unwrap();
                let pure = pdf_extract_bytes(&bytes, s, e).unwrap();
                assert_eq!(tool.to_string(), pure.to_string(), "{label} {s:?}..{e:?}");
            }
            // 4 pure calls here (made by this test), none by the tool calls.
            assert_eq!(pure_pdf_calls() - calls, 4, "{label}");
        });
    }
    // A file that is not a PDF: the same parse error, worded as before.
    let path = put(&d, "fake.pdf", b"not a pdf at all");
    pdfworker::with_overrides(helper(), || {
        let r = pdf_info(&g, &path);
        assert_eq!(code(&r), Some(ErrorCode::PdfParseError));
        let detail = pdf_info_bytes(b"not a pdf at all").unwrap_err();
        assert_eq!(message(&r), format!("Cannot read PDF '{path}': {detail}"));
    });
}

// ─── 2. The memory cap, proven small first ──────────────────────────────────

// Windows only: outside Windows the helper has no memory cap yet (BL-20).
#[cfg(windows)]
#[test]
fn a_small_memory_limit_stops_the_helper_cleanly() {
    let _s = serial();
    let (d, g) = dir("cap");
    // Page content that inflates to 48 MiB: fine under the default limit,
    // refused under a 32 MiB one.
    let pdf = pdf_with(&zlib_spaces(48 << 20), "/Filter /FlateDecode", &[]);
    let path = put(&d, "48.pdf", &pdf);
    pdfworker::with_overrides(helper(), || {
        let v = pdf_extract_text(&g, &path, Some(1), Some(1)).unwrap();
        assert_eq!(v["total_pages"], 1);
        let run = pdfworker::last_run();
        eprintln!(
            "48 MiB page, default limit {} MiB: helper peak {:.1} MiB",
            run.limit >> 20,
            run.peak_memory.unwrap_or(0) as f64 / MIB as f64
        );
    });
    let small = Overrides {
        memory_limit: Some(32 * MIB),
        ..helper()
    };
    pdfworker::with_overrides(small, || {
        let t = Instant::now();
        let r = pdf_extract_text(&g, &path, Some(1), Some(1));
        assert_eq!(code(&r), Some(ErrorCode::ResourceLimit), "{}", message(&r));
        assert_eq!(
            message(&r),
            "This PDF needs more memory to read than this server allows (32 MiB)."
        );
        assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
        let run = pdfworker::last_run();
        if let Some(peak) = run.peak_memory {
            assert!(peak <= 32 * MIB, "peak {peak} over the limit");
        }
    });
}

// ─── 2b. The reviewer's shapes, scaled to just past the default bound ───────

// Windows only: outside Windows the helper has no memory cap yet (BL-20).
#[cfg(windows)]
#[test]
fn bombs_end_in_a_resource_limit_with_a_small_parent() {
    let _s = serial();
    let (d, g) = dir("bombs");
    // The default limit for files this small is 192 MiB. The helper needs about
    // three times a stream's inflated size (48 MiB peaked at 147 MiB above), so
    // 80 MiB is past the bound; the old in-process code had no bound at all.
    let n = 80 << 20;
    let content = zlib_spaces(n);
    let chained = zlib(&content);
    let cases: Vec<(&str, Vec<u8>, bool)> = vec![
        (
            "content stream",
            pdf_with(&content, "/Filter /FlateDecode", &[]),
            false,
        ),
        (
            "chained filters",
            pdf_with(&chained, "/Filter [/FlateDecode /FlateDecode]", &[]),
            false,
        ),
        (
            "object stream (pdf_info)",
            pdf_with(b"BT ET", "", &[objstm(n)]),
            true,
        ),
    ];
    drop(content);
    for (label, pdf, info) in cases {
        let path = put(&d, "bomb.pdf", &pdf);
        pdfworker::with_overrides(helper(), || {
            let t = Instant::now();
            let (r, peak) = measure(|| {
                if info {
                    pdf_info(&g, &path)
                } else {
                    pdf_extract_text(&g, &path, Some(1), Some(1))
                }
            });
            let elapsed = t.elapsed();
            let run = pdfworker::last_run();
            eprintln!(
                "{label} ({} KB): {:?} in {elapsed:?}, parent peak {} KiB, helper peak {:.1} MiB of {} MiB",
                pdf.len() / 1024,
                code(&r),
                peak >> 10,
                run.peak_memory.unwrap_or(0) as f64 / MIB as f64,
                run.limit >> 20
            );
            assert_eq!(
                code(&r),
                Some(ErrorCode::ResourceLimit),
                "{label}: {}",
                message(&r)
            );
            assert!(
                message(&r).contains("more memory"),
                "{label}: {}",
                message(&r)
            );
            assert!(elapsed < Duration::from_secs(20), "{label}: {elapsed:?}");
            assert!(
                peak < pdf.len() as u64 + 4 * MIB,
                "{label}: parent peak {peak}"
            );
        });
    }
}

// ─── 3. The time limit ──────────────────────────────────────────────────────

#[cfg(windows)]
fn process_alive(pid: u32) -> bool {
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut std::ffi::c_void;
        fn GetExitCodeProcess(h: *mut std::ffi::c_void, code: *mut u32) -> i32;
        fn CloseHandle(h: *mut std::ffi::c_void) -> i32;
    }
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const STILL_ACTIVE: u32 = 259;
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return false;
        }
        let mut code = 0u32;
        let ok = GetExitCodeProcess(h, &mut code);
        CloseHandle(h);
        ok != 0 && code == STILL_ACTIVE
    }
}

#[test]
fn the_deadline_kills_the_helper() {
    let _s = serial();
    let (d, g) = dir("time");
    let path = put(&d, "t.pdf", &test_pdf(&[("one", false)]));
    let quick = Overrides {
        deadline: Some(Duration::from_millis(1)),
        ..helper()
    };
    pdfworker::with_overrides(quick, || {
        let t = Instant::now();
        for r in [pdf_info(&g, &path), pdf_extract_text(&g, &path, None, None)] {
            assert_eq!(code(&r), Some(ErrorCode::ResourceLimit), "{}", message(&r));
            assert!(message(&r).starts_with("Reading this PDF took longer than"));
            // A helper was started; only Windows checks that it is gone.
            #[cfg_attr(not(windows), allow(unused_variables))]
            let pid = pdfworker::last_run().pid.unwrap();
            #[cfg(windows)]
            assert!(!process_alive(pid), "helper {pid} left behind");
        }
        assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    });
}

// ─── 4. No fallback ─────────────────────────────────────────────────────────

#[test]
fn without_a_helper_the_tools_fail_and_no_pdf_code_runs_here() {
    let _s = serial();
    let (d, g) = dir("nohelper");
    let path = put(&d, "t.pdf", &test_pdf(&[("one", false)]));
    let missing = Overrides {
        exe: Some(d.0.join("no-such-helper.exe")),
        ..Overrides::default()
    };
    pdfworker::with_overrides(missing, || {
        let calls = pure_pdf_calls();
        for r in [pdf_info(&g, &path), pdf_extract_text(&g, &path, None, None)] {
            assert_eq!(code(&r), Some(ErrorCode::InternalError));
            assert!(
                message(&r).contains("could not start the PDF helper process"),
                "{}",
                message(&r)
            );
            assert!(
                !message(&r).contains("one"),
                "names the step, not the content"
            );
        }
        assert_eq!(pure_pdf_calls(), calls, "no PDF code ran in this process");
    });
}

// ─── 5. Misbehaving helpers ─────────────────────────────────────────────────

/// A batch-file "helper" that does `body` instead of the real work.
#[cfg(windows)]
fn fake_helper(d: &Dir, file: &str, body: &str) -> Overrides {
    let p = d.0.join(file);
    std::fs::write(&p, format!("@echo off\r\n{body}\r\n")).unwrap();
    Overrides {
        exe: Some(p),
        ..Overrides::default()
    }
}

#[cfg(windows)]
#[test]
fn misbehaving_helpers_are_errors() {
    let _s = serial();
    let (d, g) = dir("fakes");
    let path = put(&d, "t.pdf", &test_pdf(&[("one", false)]));
    // More than 4 MiB of reply.
    std::fs::write(d.0.join("big.txt"), vec![b'x'; (5 << 20) as usize]).unwrap();
    let cases = [
        (
            "garbage.cmd",
            "echo not json",
            ErrorCode::InternalError,
            "unreadable",
        ),
        (
            "exit3.cmd",
            "exit /b 3",
            ErrorCode::InternalError,
            "exit code 0x3",
        ),
        (
            "early.cmd",
            "echo {\"ok\":",
            ErrorCode::InternalError,
            "unreadable",
        ),
        (
            "empty.cmd",
            "exit /b 0",
            ErrorCode::InternalError,
            "unreadable",
        ),
        (
            "shape.cmd",
            "echo {\"ok\":{\"pages\":7}}",
            ErrorCode::InternalError,
            "unexpected shape",
        ),
        (
            "flood.cmd",
            "type \"%~dp0big.txt\"",
            ErrorCode::ResourceLimit,
            "larger than 4 MiB for one call",
        ),
    ];
    for (file, body, want, words) in cases {
        let o = fake_helper(&d, file, body);
        pdfworker::with_overrides(o, || {
            let t = Instant::now();
            let (r, peak) = measure(|| pdf_extract_text(&g, &path, None, None));
            assert_eq!(code(&r), Some(want), "{file}: {}", message(&r));
            assert!(message(&r).contains(words), "{file}: {}", message(&r));
            assert!(t.elapsed() < Duration::from_secs(10), "{file}");
            assert!(peak < 40 * MIB, "{file}: parent peak {peak}");
        });
    }
}

/// The job holds one process: a helper cannot start another.
#[cfg(windows)]
#[test]
fn a_contained_helper_cannot_start_a_process() {
    let _s = serial();
    let (d, _) = dir("oneproc");
    let script = d.0.join("spawn.cmd");
    std::fs::write(
        &script,
        "@echo off\r\n\"%SystemRoot%\\System32\\cmd.exe\" /c exit 7\r\nexit /b %errorlevel%\r\n",
    )
    .unwrap();
    // Uncontained, the inner process runs and its code comes back.
    let free = std::process::Command::new(&script)
        .arg("--pdf-worker")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert_eq!(free.code(), Some(7));
    let out = pdfworker::run_raw(
        &script,
        vec![],
        64 * MIB,
        Instant::now() + Duration::from_secs(10),
    )
    .unwrap();
    assert_ne!(out.code, Some(7), "the inner process must not start");
}

// ─── 6. The helper's own input handling ─────────────────────────────────────

#[test]
fn the_helper_refuses_bad_requests_promptly_without_allocating_their_claims() {
    let _s = serial();
    let deadline = || Instant::now() + Duration::from_secs(10);
    let good = pdfworker::frame(&Job::Info, b"%PDF-1.4\n");
    let hl = u32::from_le_bytes(good[..4].try_into().unwrap()) as usize;
    let claim = |n: u64| {
        let mut v = good[..4 + hl].to_vec();
        v.extend_from_slice(&n.to_le_bytes());
        v.extend_from_slice(b"%PDF-1.4\n");
        v
    };
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("nothing", vec![]),
        ("truncated header", good[..6].to_vec()),
        ("truncated body", good[..good.len() - 2].to_vec()),
        ("900 MiB claimed, 9 bytes sent", claim(900 << 20)),
        ("u64::MAX claimed", claim(u64::MAX)),
        ("huge header length", u32::MAX.to_le_bytes().to_vec()),
    ];
    for (label, input) in cases {
        let t = Instant::now();
        // Contained at 64 MiB: allocating a claim would end it with the
        // out-of-memory code instead.
        let out = pdfworker::run_raw(&exe(), vec![input], 64 * MIB, deadline()).unwrap();
        assert_eq!(out.code, Some(pdfworker::EXIT_PROTOCOL), "{label}");
        assert!(out.stdout.is_empty(), "{label}");
        assert!(
            t.elapsed() < Duration::from_secs(5),
            "{label}: {:?}",
            t.elapsed()
        );
        if let Some(peak) = out.peak_memory {
            assert!(peak < 32 * MIB, "{label}: helper peak {peak}");
        }
    }
    // And a good request works the same way.
    let out = pdfworker::run_raw(&exe(), vec![good], 64 * MIB, deadline()).unwrap();
    assert_eq!(out.code, Some(pdfworker::EXIT_OK));
    let reply: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(reply.get("parse_error").is_some(), "{reply}");
}

// ─── 7. The flag is hidden ──────────────────────────────────────────────────

#[test]
fn the_helper_flag_is_not_in_the_help() {
    let out = std::process::Command::new(exe())
        .arg("--help")
        .output()
        .unwrap();
    let help = String::from_utf8_lossy(&out.stdout);
    assert!(help.contains("--read-only"), "{help}");
    assert!(
        !help.contains("pdf-worker") && !help.contains("pdf_worker"),
        "{help}"
    );
}

/// The server marks the standard handles it inherited as not inheritable, so
/// a helper gets only its own three pipes.
#[cfg(windows)]
#[test]
fn standard_handles_are_sealed() {
    pdfworker::seal_std_handles();
    for (i, h) in pdfworker::job::std_handles_inheritable().iter().enumerate() {
        assert_ne!(*h, Some(true), "standard handle {i} is still inheritable");
    }
}

// ─── Measurements for the report (run by hand) ──────────────────────────────

/// A PDF of `pages` pages, each with `text_bytes` of text; content streams are
/// compressed when `compress`, and each page carries a `w` x `h` JPEG when
/// `image` (a scanned document).
fn report_pdf(
    pages: usize,
    text_bytes: usize,
    compress: bool,
    image: Option<(u32, u32)>,
) -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    let pages_id = doc.new_object_id();
    let mut font = Dictionary::new();
    font.set("Type", name("Font"));
    font.set("Subtype", name("Type1"));
    font.set("BaseFont", name("Helvetica"));
    let font_id = doc.add_object(font);
    let jpeg = image.map(|(w, h)| {
        let mut n = 7u32;
        let raw: Vec<u8> = (0..w * h)
            .map(|i| {
                n ^= n << 13;
                n ^= n >> 17;
                n ^= n << 5;
                ((i % w) * 255 / w) as u8 ^ (n as u8 & 15)
            })
            .collect();
        let mut out = Vec::new();
        image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, 70)
            .encode(&raw, w, h, image::ExtendedColorType::L8)
            .unwrap();
        out
    });
    let mut kids = Vec::new();
    for p in 0..pages {
        let mut fonts = Dictionary::new();
        fonts.set("F1", Object::Reference(font_id));
        let mut resources = Dictionary::new();
        resources.set("Font", Object::Dictionary(fonts));
        let mut content = String::from("BT /F1 10 Tf 72 760 Td 12 TL ");
        let mut line = 0;
        while content.len() < text_bytes {
            content.push_str(&format!(
                "(Page {p} line {line}: quarterly figures, revenue and the outlook for the year.) '\n"
            ));
            line += 1;
        }
        content.push_str("ET");
        if let (Some(j), Some((w, h))) = (&jpeg, image) {
            let mut d = Dictionary::new();
            d.set("Type", name("XObject"));
            d.set("Subtype", name("Image"));
            d.set("Width", Object::Integer(i64::from(w)));
            d.set("Height", Object::Integer(i64::from(h)));
            d.set("ColorSpace", name("DeviceGray"));
            d.set("BitsPerComponent", Object::Integer(8));
            d.set("Filter", name("DCTDecode"));
            let img = doc.add_object(Stream::new(d, j.clone()));
            let mut xo = Dictionary::new();
            xo.set("Im1", Object::Reference(img));
            resources.set("XObject", Object::Dictionary(xo));
            content = format!("q 612 0 0 792 0 0 cm /Im1 Do Q {content}");
        }
        let mut stream = Stream::new(Dictionary::new(), content.into_bytes());
        if compress {
            let _ = stream.compress();
        }
        let content_id = doc.add_object(stream);
        let mut page = Dictionary::new();
        page.set("Type", name("Page"));
        page.set("Parent", Object::Reference(pages_id));
        page.set("Contents", Object::Reference(content_id));
        page.set("Resources", Object::Dictionary(resources));
        page.set(
            "MediaBox",
            Object::Array(vec![
                Object::Integer(0),
                Object::Integer(0),
                Object::Integer(612),
                Object::Integer(792),
            ]),
        );
        kids.push(Object::Reference(doc.add_object(page)));
    }
    let mut pages_dict = Dictionary::new();
    pages_dict.set("Type", name("Pages"));
    pages_dict.set("Count", Object::Integer(kids.len() as i64));
    pages_dict.set("Kids", Object::Array(kids));
    doc.objects.insert(pages_id, Object::Dictionary(pages_dict));
    let mut catalog = Dictionary::new();
    catalog.set("Type", name("Catalog"));
    catalog.set("Pages", Object::Reference(pages_id));
    let catalog_id = doc.add_object(catalog);
    doc.trailer.set("Root", Object::Reference(catalog_id));
    let mut out = Vec::new();
    doc.save_to(&mut out).unwrap();
    out
}

#[test]
#[ignore = "measurements for the report; run by hand: cargo test --test pdf_worker measure_ordinary_pdfs -- --ignored --nocapture --test-threads=1 (SFS_PDF_HELPER=<exe> to time another build of the helper)"]
fn measure_ordinary_pdfs() {
    let _s = serial();
    let (d, _) = dir("measure");
    let g = PathGuard::new(&[d.0.to_string_lossy().to_string()], false, 100 << 20).unwrap();
    let exe = std::env::var_os("SFS_PDF_HELPER").map_or_else(exe, PathBuf::from);
    let o = Overrides {
        exe: Some(exe.clone()),
        ..Overrides::default()
    };
    eprintln!("helper: {}", exe.display());
    let cases = [
        ("text report, 40 pages", report_pdf(40, 3_000, true, None)),
        (
            "scanned, 10 pages of 1700x2200 JPEG",
            report_pdf(10, 200, true, Some((1700, 2200))),
        ),
        (
            "many pages, 1 200 uncompressed",
            report_pdf(1_200, 4_000, false, None),
        ),
        (
            "many pages, 9 000 compressed",
            report_pdf(9_000, 4_000, true, None),
        ),
        // Larger than the default 5 MiB limit (an operator may raise it).
        (
            "scanned, 100 pages of 1700x2200 JPEG",
            report_pdf(100, 200, true, Some((1700, 2200))),
        ),
        (
            "many pages, 9 000 uncompressed",
            report_pdf(9_000, 4_000, false, None),
        ),
        (
            "many pages, 15 000 uncompressed",
            report_pdf(15_000, 4_000, false, None),
        ),
    ];
    eprintln!("| PDF | file | call | limit | helper peak | peak / limit | wall time |");
    eprintln!("|---|---|---|---|---|---|---|");
    for (label, bytes) in cases {
        let path = put(&d, "m.pdf", &bytes);
        for (call, info) in [("pdf_info", true), ("pdf_extract 1-1000", false)] {
            pdfworker::with_overrides(o.clone(), || {
                let t = Instant::now();
                let r = if info {
                    pdf_info(&g, &path)
                } else {
                    pdf_extract_text(&g, &path, None, Some(1_000))
                };
                let el = t.elapsed();
                let run = pdfworker::last_run();
                let peak = run.peak_memory.unwrap_or(0);
                eprintln!(
                    "| {label} | {:.1} MB | {call} | {} MiB | {:.1} MiB | {:.0}% | {:.0} ms | {}",
                    bytes.len() as f64 / 1e6,
                    run.limit >> 20,
                    peak as f64 / MIB as f64,
                    100.0 * peak as f64 / run.limit as f64,
                    el.as_secs_f64() * 1000.0,
                    r.as_ref()
                        .map(|_| "ok".to_string())
                        .unwrap_or_else(|e| e.0.message.clone())
                );
            });
        }
    }
    // Latency, small PDF: in-process (the old path: read + parse here) vs the
    // helper (process start included), 20 calls each.
    let small = test_pdf(&[("one", false), ("two", false), ("three", false)]);
    let path = put(&d, "small.pdf", &small);
    let n = 20;
    let t = Instant::now();
    for _ in 0..n {
        let b = std::fs::read(&path).unwrap();
        pdf_extract_bytes(&b, None, None).unwrap();
    }
    let old = t.elapsed() / n;
    let t = Instant::now();
    pdfworker::with_overrides(o.clone(), || {
        for _ in 0..n {
            pdf_extract_text(&g, &path, None, None).unwrap();
        }
    });
    let new = t.elapsed() / n;
    eprintln!(
        "small PDF ({} B) pdf_extract: in-process {old:?}, helper {new:?} per call",
        small.len()
    );
}
