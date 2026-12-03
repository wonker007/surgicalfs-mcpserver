//! Spreadsheet tools (`xlsx_info`, `xlsx_read`, `xlsx_query`).
//!
//! Workbooks are untrusted, and the spreadsheet library builds a dense grid of
//! every sheet it is asked for, clones a shared string into every cell that uses
//! it, and reads some formats whole while opening them. So:
//!
//! - The reader is chosen from the file's CONTENT, never its extension: an OLE2
//!   compound file is legacy Excel; a zip with `xl/workbook.xml` / `.bin` is a
//!   modern workbook; a zip with `content.xml` is OpenDocument; anything else is
//!   refused. Legacy Excel and OpenDocument are read only when the operator sets
//!   `[security] allow_legacy_spreadsheets` — their readers cannot be checked
//!   first, and a hostile file can crash the process.
//! - Zip workbooks pass the zip guard's pre-check and a budgeted preflight that
//!   inflates every part into a counter (nothing kept): per-part, total and
//!   open-time caps, and a cap on the largest single XML value or binary record.
//! - Modern workbooks are NEVER expanded into the library's dense grid: one
//!   streaming pass per sheet over borrowed cells, with the call's deadline, and
//!   memory proportional to what the call returns (window caps on cells and
//!   text).
//! - Every call reserves its estimated peak in the shared work memory first.

use crate::errors::{ErrorCode, SurgicalError, SurgicalResult};
use crate::pathguard::{PathGuard, SizeKind};
use crate::tools::workguard::{Deadline, GateRefusal, Reservation, WORK_MEMORY, WORK_MEMORY_WAIT};
use crate::tools::zipguard::{self, GuardedArchive};
use calamine::{CellErrorType, Data, DataRef, Ods, Reader, Sheets, Xls, Xlsb, Xlsx};
use regex::Regex;
use serde_json::{json, Value};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::io::{BufReader, Cursor, Read, Write};
use std::path::Path;
use std::sync::Arc;

/// The workbook's bytes, read from disk exactly once and shared (without
/// copying) by every later step: the signature check, the zip pre-check and
/// preflight, the sheet-part map, and the spreadsheet library itself.
#[derive(Clone)]
struct Bytes(Arc<Vec<u8>>);

impl AsRef<[u8]> for Bytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// What every reader in this module reads from: the single in-memory copy.
type Mem = Cursor<Bytes>;

/// Any one part of a workbook archive may inflate to at most this many bytes...
pub const MAX_PART_BYTES: u64 = 128 * 1024 * 1024;
/// ...and all parts together to at most this many.
pub const MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
/// The parts the library loads whole while opening a modern workbook (shared
/// strings, styles, the workbook part and its relationships) may inflate to at
/// most this many bytes together: the open is reserved at a measured multiple of
/// it, and one workbook's reservation stays at or under 384 MiB.
pub const MAX_OPEN_PARTS_BYTES: u64 = 48 * 1024 * 1024;
/// The largest single XML value (one event — a run of text, a tag, a comment,
/// a CDATA section, a processing instruction, a document-type declaration — or
/// one cell value or inline string, which the library assembles from all the
/// events inside it) or binary record a part the library reads may hold: one
/// cell can hold at most 32 767 characters, so this is generous, and it bounds
/// every buffer the library sizes from one value.
pub const MAX_VALUE_BYTES: u64 = 4 * 1024 * 1024;
/// The most a binary record can claim (four 7-bit length bytes): the cap on
/// what a claim past the end of its part adds to a call's reservation. The
/// library's buffers for different parts never live at once, so the largest
/// claim is reserved, once.
const MAX_OVERLONG_CLAIM: u64 = 256 * 1024 * 1024;
/// A window (`xlsx_read`) or the rows kept for `xlsx_query` may hold at most this
/// many cells...
pub const MAX_WINDOW_CELLS: u64 = 100_000;
/// ...and at most this much text.
pub const MAX_KEPT_TEXT: usize = 16 * 1024 * 1024;
/// `xlsx_info` lists at most this many sheets (`sheets_total` when there are more).
pub const MAX_LISTED_SHEETS: usize = 500;
/// `xlsx_query`'s `max_results` is clamped to 1..=this.
pub const MAX_QUERY_RESULTS: u32 = 1_000;
/// Excel's grid: 16 384 columns x 1 048 576 rows.
const MAX_COLUMNS: u32 = 16_384;
const MAX_ROWS: u32 = 1_048_576;
/// The deadline is checked every this many cells...
const DEADLINE_EVERY: u64 = 65_536;
/// ... or as soon as this much cell text has been visited since the last check
/// (one cell can carry megabytes, and a query examines all of it).
const DEADLINE_TEXT: u64 = 8 * 1024 * 1024;
/// Measured peak of the library's open, per byte of the open-time parts (see
/// `tests/resource_bounds.rs`), rounded up.
const OPEN_MULTIPLIER: u64 = 6;
/// Buffers the library and the XML reader size from one value, per byte of the
/// largest value.
const VALUE_MULTIPLIER: u64 = 4;
/// What a call keeps for its reply: the window caps above, the reply built from
/// them, and the reader's own state.
const WINDOW_RESERVE: u64 = 64 * 1024 * 1024;
/// Legacy readers cannot be estimated: a flat reservation.
const LEGACY_RESERVE: u64 = 256 * 1024 * 1024;
/// OLE2 compound-file signature: the legacy binary `.xls` container.
const OLE2_MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

fn open_error(display: &str, detail: impl std::fmt::Display) -> SurgicalError {
    SurgicalError::new(
        ErrorCode::XlsxParseError,
        format!("Cannot open spreadsheet '{display}': {detail}"),
        "Ensure the file is a valid .xlsx, .xlsm or .xlsb workbook.",
    )
}

fn not_a_spreadsheet(display: &str, why: impl std::fmt::Display) -> SurgicalError {
    open_error(
        display,
        format!("not a spreadsheet this tool can read ({why})"),
    )
}

fn legacy_disabled(display: &str, what: &str) -> SurgicalError {
    SurgicalError::new(
        ErrorCode::FormatDisabled,
        format!(
            "'{display}' is {what}; the old Excel and OpenDocument spreadsheet formats are switched off on this server."
        ),
        "Save the file as .xlsx, or ask the operator to set allow_legacy_spreadsheets = true.",
    )
}

/// A cell beyond the last row or column a spreadsheet can have: the sheet is
/// malformed, whatever the reader.
fn off_grid(sheet: &str, row: u64, col: u64) -> SurgicalError {
    SurgicalError::new(
        ErrorCode::XlsxParseError,
        format!(
            "Sheet '{sheet}' is malformed: a cell lies outside the spreadsheet grid (row {}, column {}; the grid ends at row {MAX_ROWS}, column {MAX_COLUMNS}).",
            row.saturating_add(1),
            col.saturating_add(1)
        ),
        "Re-save the workbook in a spreadsheet program.",
    )
}

fn too_large_to_scan() -> SurgicalError {
    SurgicalError::new(
        ErrorCode::ResourceLimit,
        "This sheet is too large to scan in one call.",
        "Ask for a specific range, or export the sheet as CSV.",
    )
}

fn window_too_large(what: &str) -> SurgicalError {
    SurgicalError::new(
        ErrorCode::ResourceLimit,
        format!("The requested cells are too large to return in one call ({what})."),
        format!(
            "Ask for a smaller range (at most {MAX_WINDOW_CELLS} cells and {} MiB of text).",
            MAX_KEPT_TEXT >> 20
        ),
    )
}

// ─── What kind of workbook is this? ─────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Xlsx,
    Xlsb,
    Ods,
}

/// What the preflight measured.
#[derive(Debug, Default)]
struct Facts {
    /// Inflated bytes of the parts the library loads at open.
    open_bytes: u64,
    /// The largest single XML value or binary record in a part it reads.
    largest_value: u64,
    /// The largest binary record length claimed past the end of its part (see
    /// `BinRecords::overlong`), at most 2^28 - 1: the library allocates it once
    /// and then fails, so it is reserved for once.
    overlong_claim: u64,
}

/// Counts what flows through it and tracks the largest single value: for XML,
/// the largest thing the XML reader buffers at once (see `XmlEvents`); for the
/// binary format, the largest record length. Once that passes `stop_above` it
/// stops the copy (an error), so a refusal costs no more than the cap.
struct Measure {
    bytes: u64,
    xml: bool,
    bin: bool,
    events: XmlEvents,
    largest: u64,
    records: BinRecords,
    stop_above: u64,
}

/// Where the XML reader is, as far as the size of what it buffers goes.
///
/// This mirrors the reader the library uses (quick-xml 0.31, with the
/// library's settings): text runs to the next `<`; `<!-` opens a comment that
/// ends at a `>` after `--` (and at least five bytes after the `<`); `<![` a
/// CDATA section ending at `]]>`; `<?` a processing instruction (counted up to
/// `?>`, never shorter than the reader's); `</` an end tag ending at the first
/// `>`; any other `<` a start tag ending at the first `>` outside quotes.
/// `<!D` (a document-type declaration) is counted to the end of the part: the
/// reader's end for one depends on how its input happens to be chunked, so no
/// earlier end is safe, and a workbook part never has one.
#[derive(Default, Clone, Copy, PartialEq, Eq, Debug)]
enum XState {
    #[default]
    Text,
    /// Just after `<`.
    Lt,
    /// Just after `<!`.
    Bang,
    /// `dashes`: trailing `-` count; `n`: bytes since the `!`, capped at 5.
    Comment {
        dashes: u8,
        n: u8,
    },
    CData {
        brackets: u8,
    },
    Pi {
        question: bool,
    },
    DocType,
    /// `quote`: the open quote, or 0; `named`: the name has ended.
    StartTag {
        quote: u8,
        named: bool,
    },
    EndTag,
}

/// Longest element name kept for matching; a longer one opens a value that
/// never ends (no real workbook has one).
const NAME_MAX: usize = 128;

/// An element whose contents the library assembles into one value.
#[derive(Debug)]
struct OpenValue {
    /// `v` (a cell value), `is` (an inline string) or `t` (a text run in one).
    inline: bool,
    name: Vec<u8>,
    /// The name was too long to keep: this value ends with the part.
    endless: bool,
}

/// The XML half of `Measure`: the largest event, and the largest span of a
/// cell value (`<v>`, all of whose text the library joins) or inline string
/// (`<is>`, and a `<t>` inside it, whose reader buffers every event until its
/// end tag). Those end where the library's loops end: a `v` or `t` at the first
/// end tag with exactly its name, an `is` at the first end tag whose local name
/// equals its full name; any other end tag inside them is swallowed by the
/// innermost loop, so they form a stack.
#[derive(Default)]
struct XmlEvents {
    state: XState,
    /// Bytes of the current event.
    event: u64,
    /// Bytes since the outermost open value began.
    span: u64,
    open: Vec<OpenValue>,
    /// The current tag's name (or, for an end tag, its whole content).
    name: Vec<u8>,
    name_long: bool,
    /// The last byte of the current start tag outside quotes was `/`.
    empty: bool,
}

fn local_name(name: &[u8]) -> &[u8] {
    match name.iter().position(|&b| b == b':') {
        Some(i) => &name[i + 1..],
        None => name,
    }
}

fn is_xml_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

impl XmlEvents {
    fn keep_name_byte(&mut self, b: u8) {
        if self.name.len() < NAME_MAX {
            self.name.push(b);
        } else {
            self.name_long = true;
        }
    }

    fn start_tag(&mut self) {
        if self.empty {
            // `<v/>`: the library sees a start and an end at once.
            return;
        }
        let name = std::mem::take(&mut self.name);
        if self.name_long {
            self.open.push(OpenValue {
                inline: false,
                name,
                endless: true,
            });
            return;
        }
        let local = local_name(&name);
        let opens = match self.open.last() {
            None => local == b"v" || local == b"is",
            Some(top) => top.inline && local == b"t",
        };
        if opens {
            let inline = local == b"is";
            self.open.push(OpenValue {
                inline,
                name,
                endless: false,
            });
        } else {
            self.name = name;
        }
    }

    fn end_tag(&mut self) {
        // The reader trims trailing whitespace from an end tag's name.
        while self.name.last().is_some_and(|&b| is_xml_space(b)) {
            self.name.pop();
        }
        let Some(top) = self.open.last() else {
            return;
        };
        if top.endless || self.name_long {
            return;
        }
        let ends = if top.inline {
            local_name(&self.name) == top.name.as_slice()
        } else {
            self.name == top.name
        };
        if ends {
            self.open.pop();
            if self.open.is_empty() {
                self.span = 0;
            }
        }
    }

    /// Feed bytes; raises `largest` to the largest event or value seen.
    fn feed(&mut self, data: &[u8], largest: &mut u64) {
        for &b in data {
            self.event += 1;
            let before = self.state;
            self.state = match before {
                XState::Text => {
                    if b == b'<' {
                        self.event = 1;
                        XState::Lt
                    } else {
                        XState::Text
                    }
                }
                XState::Lt => {
                    self.name.clear();
                    self.name_long = false;
                    self.empty = false;
                    match b {
                        b'!' => XState::Bang,
                        b'?' => XState::Pi { question: false },
                        b'/' => XState::EndTag,
                        _ => self.start_tag_byte(b, 0, false),
                    }
                }
                XState::Bang => match b {
                    b'-' => XState::Comment { dashes: 1, n: 2 },
                    b'[' => XState::CData { brackets: 0 },
                    b'D' | b'd' => XState::DocType,
                    // The reader stops with an error here.
                    _ => XState::Text,
                },
                XState::Comment { dashes, n } => {
                    if b == b'>' && dashes >= 2 && n > 4 {
                        XState::Text
                    } else {
                        XState::Comment {
                            dashes: if b == b'-' {
                                dashes.saturating_add(1)
                            } else {
                                0
                            },
                            n: n.saturating_add(1).min(5),
                        }
                    }
                }
                XState::CData { brackets } => {
                    if b == b'>' && brackets >= 2 {
                        XState::Text
                    } else {
                        XState::CData {
                            brackets: if b == b']' {
                                brackets.saturating_add(1)
                            } else {
                                0
                            },
                        }
                    }
                }
                XState::Pi { question } => {
                    if b == b'>' && question {
                        XState::Text
                    } else {
                        XState::Pi {
                            question: b == b'?',
                        }
                    }
                }
                XState::DocType => XState::DocType,
                XState::EndTag => {
                    if b == b'>' {
                        self.end_tag();
                        XState::Text
                    } else {
                        self.keep_name_byte(b);
                        XState::EndTag
                    }
                }
                XState::StartTag { quote, named } => self.start_tag_byte(b, quote, named),
            };
            if before != XState::Text && self.state == XState::Text && b == b'>' {
                // A markup event ended with this byte.
                *largest = (*largest).max(self.event);
                self.event = 0;
            }
            if !self.open.is_empty() {
                self.span += 1;
                *largest = (*largest).max(self.span);
            }
            *largest = (*largest).max(self.event);
        }
    }

    fn start_tag_byte(&mut self, b: u8, quote: u8, named: bool) -> XState {
        // The name runs to the first whitespace, whatever else it holds.
        let named = named || is_xml_space(b);
        if !named && b != b'>' {
            self.keep_name_byte(b);
        }
        if quote != 0 {
            self.empty = false;
            return XState::StartTag {
                quote: if b == quote { 0 } else { quote },
                named,
            };
        }
        match b {
            b'>' => {
                if self.empty {
                    // `<v/>`: the `/` is not part of the name.
                    if self.name.last() == Some(&b'/') {
                        self.name.pop();
                    }
                }
                self.start_tag();
                XState::Text
            }
            b'"' | b'\'' => {
                self.empty = false;
                XState::StartTag { quote: b, named }
            }
            _ => {
                self.empty = b == b'/';
                XState::StartTag { quote: 0, named }
            }
        }
    }
}

/// Streaming parser of the binary workbook record headers (a 1-2 byte type,
/// then a 1-4 byte length, 7 bits per byte), skipping record bodies.
#[derive(Default)]
struct BinRecords {
    state: BinState,
    len: u64,
    shift: u32,
    skip: u64,
}

#[derive(Default, PartialEq, Eq)]
enum BinState {
    #[default]
    Type1,
    Type2,
    Len,
    Body,
}

impl BinRecords {
    /// Feed bytes; raises `largest` to the length of each record whose body is
    /// complete. A claimed length only counts once its body has been seen: a
    /// claim longer than the rest of the part is not a record the library can
    /// read (see [`BinRecords::overlong`]).
    fn feed(&mut self, mut data: &[u8], largest: &mut u64) {
        while !data.is_empty() {
            match self.state {
                BinState::Body => {
                    let n = (self.skip as usize).min(data.len());
                    self.skip -= n as u64;
                    data = &data[n..];
                    if self.skip == 0 {
                        *largest = (*largest).max(self.len);
                        self.state = BinState::Type1;
                    }
                }
                BinState::Type1 | BinState::Type2 => {
                    let b = data[0];
                    data = &data[1..];
                    self.state = if self.state == BinState::Type1 && b & 0x80 != 0 {
                        BinState::Type2
                    } else {
                        self.len = 0;
                        self.shift = 0;
                        BinState::Len
                    };
                }
                BinState::Len => {
                    let b = data[0];
                    data = &data[1..];
                    self.len |= u64::from(b & 0x7F) << self.shift;
                    self.shift += 7;
                    if b & 0x80 == 0 || self.shift >= 28 {
                        self.skip = self.len;
                        self.state = if self.len == 0 {
                            BinState::Type1
                        } else {
                            BinState::Body
                        };
                    }
                }
            }
        }
    }
}

impl BinRecords {
    /// The length claimed by a record whose body runs past the end of what was
    /// fed (the part ended inside it). The library's reader allocates the whole
    /// claim at once (`vec![0; len]` in `RecordIter::fill_buffer`,
    /// calamine-0.26.1/src/xlsb/mod.rs:636-649; at most 2^28 - 1 bytes) and then
    /// fails to read it, so such a claim is reserved for, not refused — and
    /// nothing after it in the part can be read by the library either.
    fn overlong(&self) -> Option<u64> {
        (self.state == BinState::Body && self.skip > 0).then_some(self.len)
    }
}

impl Write for Measure {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.bytes += data.len() as u64;
        if self.xml {
            self.events.feed(data, &mut self.largest);
        } else if self.bin {
            self.records.feed(data, &mut self.largest);
        }
        if self.largest > self.stop_above {
            return Err(std::io::Error::other("a single value is too large"));
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The parts (lower-case) the library loads whole when it opens a workbook.
fn is_open_part(kind: Kind, lower: &str) -> bool {
    match kind {
        Kind::Xlsx => matches!(
            lower,
            "xl/sharedstrings.xml"
                | "xl/styles.xml"
                | "xl/workbook.xml"
                | "xl/_rels/workbook.xml.rels"
        ),
        Kind::Xlsb => matches!(
            lower,
            "xl/sharedstrings.bin"
                | "xl/styles.bin"
                | "xl/workbook.bin"
                | "xl/_rels/workbook.bin.rels"
        ),
        Kind::Ods => false,
    }
}

/// Pre-check and open a zip workbook with the same zip library the spreadsheet
/// library uses (so the result carries over, deterministically), decide its kind
/// from the entry names, refuse OpenDocument when legacy formats are off (before
/// anything is inflated), then inflate every part into a [`Measure`].
/// How the library parses a part, for the value measure.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Parsed {
    Xml,
    Records,
}

/// The folders a sheet part can live in: the library refuses, at open, a sheet
/// whose path's second component is anything else
/// (calamine-0.26.1/src/xlsx/mod.rs:373-383, src/xlsb/mod.rs:323-333).
const SHEET_DIRS: [&str; 3] = ["worksheets", "chartsheets", "dialogsheets"];

/// The workbook relationships part for this kind (lower case).
fn rels_part(kind: Kind) -> &'static str {
    match kind {
        Kind::Xlsb => "xl/_rels/workbook.bin.rels",
        _ => "xl/_rels/workbook.xml.rels",
    }
}

/// Whether the part is in a sheet folder: `worksheets`, `chartsheets` or
/// `dialogsheets` directly under `xl/` (lower case). The library refuses, at
/// open, a sheet anywhere else and finds names case-insensitively, so every
/// part it can read as a sheet is one of these — whatever the relationships
/// say (they are not parsed for this: the library reads them leniently).
fn in_sheet_folder(lower: &str) -> bool {
    let mut parts = lower.split('/');
    parts.next() == Some("xl") && parts.next().is_some_and(|d| SHEET_DIRS.contains(&d))
}

/// Whether, and how, the library parses this part for the calls we make
/// (`open`, `sheet_names`, `worksheet_cells_reader`) — see `inspect_zip`.
fn parsed_as(kind: Kind, lower: &str) -> Option<Parsed> {
    match kind {
        Kind::Xlsx => (is_open_part(kind, lower) || in_sheet_folder(lower)).then_some(Parsed::Xml),
        Kind::Xlsb => {
            if lower == rels_part(kind) {
                Some(Parsed::Xml)
            } else if is_open_part(kind, lower) || in_sheet_folder(lower) {
                Some(Parsed::Records)
            } else {
                None
            }
        }
        Kind::Ods => None,
    }
}

fn inspect_zip(
    bytes: &Bytes,
    display: &str,
    allow_legacy: bool,
    caps: (u64, u64, u64),
) -> SurgicalResult<(Kind, Facts, GuardedArchive<Mem>)> {
    let (max_part, max_total, max_open) = caps;
    let mut g = zipguard::open(Cursor::new(bytes.clone()), max_total)
        .map_err(|e| not_a_spreadsheet(display, e.detail()))?;
    // The library finds parts case-insensitively.
    let has = |g: &GuardedArchive<Mem>, name: &str| {
        g.archive.file_names().any(|n| n.eq_ignore_ascii_case(name))
    };
    let kind = if has(&g, "xl/workbook.xml") {
        Kind::Xlsx
    } else if has(&g, "xl/workbook.bin") {
        Kind::Xlsb
    } else if has(&g, "content.xml") {
        Kind::Ods
    } else {
        return Err(not_a_spreadsheet(
            display,
            "a zip archive without a workbook",
        ));
    };
    if kind == Kind::Ods && !allow_legacy {
        return Err(legacy_disabled(
            display,
            "an OpenDocument spreadsheet (.ods)",
        ));
    }
    // Only the parts the library parses for the calls we make are measured for
    // values; every part counts toward the size caps. The library's `open`
    // (calamine-0.26.1 `Xlsx::new`, src/xlsx/mod.rs:911-935; `Xlsb::new`,
    // src/xlsb/mod.rs:449-472; the `picture` feature is off) reads the shared
    // strings, the styles, the workbook relationships and the workbook;
    // `worksheet_cells_reader` (xlsx/mod.rs:890-904, xlsb/mod.rs:398-410) reads
    // one sheet part, which can only be in a sheet folder (`in_sheet_folder`):
    // every part there is measured. Nothing else — a VBA project, embedded
    // objects, printer settings, pictures, custom XML — is parsed (this module
    // never calls `vba_project`, `load_tables`, `pictures` or
    // `load_merged_regions`).
    let mut facts = Facts::default();
    let mut total = 0u64;
    for i in 0..g.archive.len() {
        let mut entry = match g.archive.by_index(i) {
            Ok(e) => e,
            // Encrypted or unsupported entries: the library refuses them too.
            Err(_) if !g.budget.spent() => continue,
            Err(_) => break,
        };
        let name = entry.name().to_string();
        let lower = name.to_ascii_lowercase();
        let parsed = parsed_as(kind, &lower);
        let measured = parsed.is_some();
        let mut m = Measure {
            bytes: 0,
            xml: parsed == Some(Parsed::Xml),
            bin: parsed == Some(Parsed::Records),
            events: XmlEvents::default(),
            largest: 0,
            records: BinRecords::default(),
            stop_above: if measured { MAX_VALUE_BYTES } else { u64::MAX },
        };
        let read = std::io::copy(&mut (&mut entry).take(max_part + 1), &mut m);
        drop(entry);
        if parsed == Some(Parsed::Records) {
            // Also when the part could not be read to its end: the library
            // allocates the claim before it fails too.
            if let Some(claim) = m.records.overlong() {
                facts.overlong_claim = facts.overlong_claim.max(claim.min(MAX_OVERLONG_CLAIM));
            }
        }
        if measured && m.largest > MAX_VALUE_BYTES {
            return Err(open_error(
                display,
                format!(
                    "part '{name}' holds a single value larger than {} MiB",
                    MAX_VALUE_BYTES >> 20
                ),
            ));
        }
        if let Err(_e) = read {
            if g.budget.spent() {
                break;
            }
            continue; // a corrupt entry: the library reports it when (if) it reads it
        }
        let n = m.bytes;
        if n > max_part {
            return Err(open_error(
                display,
                format!("part '{name}' inflates to more than {} MiB", max_part >> 20),
            ));
        }
        total += n;
        if total > max_total {
            return Err(open_error(
                display,
                format!(
                    "the parts inflate to more than {} MiB in total",
                    max_total >> 20
                ),
            ));
        }
        if measured {
            facts.largest_value = facts.largest_value.max(m.largest);
        }
        if is_open_part(kind, &lower) {
            facts.open_bytes += n;
            if facts.open_bytes > max_open {
                return Err(open_error(
                    display,
                    format!(
                        "its shared strings, styles and sheet list inflate to more than {} MiB",
                        max_open >> 20
                    ),
                ));
            }
        }
    }
    if g.budget.spent() {
        return Err(open_error(
            display,
            "the archive is malformed or too complex (reading it exceeded the I/O allowance)",
        ));
    }
    Ok((kind, facts, g))
}

/// The work memory a modern workbook call reserves: the library's open (a
/// measured multiple of the parts it loads), the buffers one value can size, and
/// the window caps.
fn modern_reservation(facts: &Facts) -> u64 {
    OPEN_MULTIPLIER * facts.open_bytes
        + VALUE_MULTIPLIER * facts.largest_value
        + facts.overlong_claim
        + WINDOW_RESERVE
}

/// `sheet name -> part path` for a modern XML workbook, resolved exactly as the
/// library does (the first `<sheet>` of each name; `r:id` through the workbook
/// relationships; `xl/` prefixed unless already there). Used to measure a part
/// once however many sheet entries point at it. Best effort: anything odd just
/// leaves that sheet un-deduplicated. Reads with a streaming XML reader (every
/// event is bounded by [`MAX_VALUE_BYTES`]); keeps at most
/// [`MAX_LISTED_SHEETS`] names.
fn sheet_parts(g: &mut GuardedArchive<Mem>) -> HashMap<String, String> {
    use quick_xml::events::Event;
    fn entry_name(g: &GuardedArchive<Mem>, wanted: &str) -> Option<String> {
        g.archive
            .file_names()
            .find(|n| n.eq_ignore_ascii_case(wanted))
            .map(str::to_string)
    }
    fn walk(
        g: &mut GuardedArchive<Mem>,
        part: &str,
        mut f: impl FnMut(&quick_xml::events::BytesStart<'_>) -> bool,
    ) {
        let Some(name) = entry_name(g, part) else {
            return;
        };
        let Ok(entry) = g.archive.by_name(&name) else {
            return;
        };
        let mut r = quick_xml::Reader::from_reader(BufReader::new(entry.take(MAX_PART_BYTES)));
        let mut buf = Vec::new();
        loop {
            match r.read_event_into(&mut buf) {
                Ok(Event::Start(e)) | Ok(Event::Empty(e)) => {
                    if !f(&e) {
                        return;
                    }
                }
                Ok(Event::Eof) | Err(_) => return,
                _ => {}
            }
            buf.clear();
        }
    }
    let attr = |e: &quick_xml::events::BytesStart<'_>, key: &[u8]| {
        e.attributes()
            .with_checks(false)
            .flatten()
            .find(|a| a.key.as_ref() == key)
            .map(|a| String::from_utf8_lossy(&a.value).into_owned())
    };
    let mut rels: HashMap<String, String> = HashMap::new();
    walk(g, "xl/_rels/workbook.xml.rels", |e| {
        if e.local_name().as_ref() == b"Relationship" && rels.len() < 4 * MAX_LISTED_SHEETS {
            if let (Some(id), Some(t)) = (attr(e, b"Id"), attr(e, b"Target")) {
                rels.insert(id, t);
            }
        }
        true
    });
    let mut parts: HashMap<String, String> = HashMap::new();
    let mut seen = 0usize;
    walk(g, "xl/workbook.xml", |e| {
        if e.local_name().as_ref() != b"sheet" {
            return true;
        }
        seen += 1;
        let name = attr(e, b"name").map(|n| {
            quick_xml::escape::unescape(&n)
                .map(|c| c.into_owned())
                .unwrap_or(n)
        });
        let id = attr(e, b"r:id").or_else(|| attr(e, b"relationships:id"));
        if let (Some(name), Some(target)) = (name, id.and_then(|i| rels.get(&i))) {
            let path = if let Some(rest) = target.strip_prefix("/xl/") {
                format!("xl/{rest}")
            } else if target.starts_with("xl/") {
                target.clone()
            } else {
                format!("xl/{target}")
            };
            parts.entry(name).or_insert(path);
        }
        seen < MAX_LISTED_SHEETS
    });
    parts
}

// ─── Opening ────────────────────────────────────────────────────────────────

enum Book {
    Xlsx(Box<Xlsx<Mem>>),
    Xlsb(Box<Xlsb<Mem>>),
    /// `.xls` / `.ods`, only with `allow_legacy_spreadsheets`: read whole by the
    /// library, unbounded.
    Legacy(Box<Sheets<Mem>>),
}

struct Workbook {
    book: Book,
    /// `sheet name -> part path` (modern XML workbooks only).
    parts: HashMap<String, String>,
    /// The file's size as read (what `xlsx_info` reports).
    file_size: u64,
    /// Held for the life of the call: the bytes, then the library's work.
    _memory: (Reservation<'static>, Reservation<'static>),
}

fn reserve(bytes: u64) -> SurgicalResult<Reservation<'static>> {
    WORK_MEMORY
        .reserve(bytes, WORK_MEMORY_WAIT)
        .map_err(GateRefusal::into_error)
}

/// Open a workbook, choosing the reader from its content (see the module docs).
///
/// The file is opened by path exactly ONCE: its size is checked on that handle,
/// work memory is reserved for it, and it is read into memory. Every later step
/// — the signature check, the zip pre-check and preflight, the sheet-part map
/// and the spreadsheet library — works on that one copy, so a file replaced on
/// disk in the meantime changes nothing.
fn open_book(guard: &PathGuard, path: &Path, display: &str) -> SurgicalResult<Workbook> {
    open_book_with(
        guard,
        path,
        display,
        (MAX_PART_BYTES, MAX_TOTAL_BYTES, MAX_OPEN_PARTS_BYTES),
    )
}

fn open_book_with(
    guard: &PathGuard,
    path: &Path,
    display: &str,
    caps: (u64, u64, u64),
) -> SurgicalResult<Workbook> {
    let (raw, held) = guard.read_once(path, SizeKind::General, reserve)?;
    #[cfg(test)]
    AFTER_READ.with(|h| {
        if let Some(f) = h.borrow_mut().take() {
            f()
        }
    });
    let file_size = raw.len() as u64;
    let bytes = Bytes(Arc::new(raw));
    from_bytes(
        bytes,
        file_size,
        held,
        guard.allow_legacy_spreadsheets(),
        display,
        caps,
    )
}

fn from_bytes(
    bytes: Bytes,
    file_size: u64,
    held: Reservation<'static>,
    allow_legacy: bool,
    display: &str,
    caps: (u64, u64, u64),
) -> SurgicalResult<Workbook> {
    let open =
        |memory: Reservation<'static>, book: Book, parts: HashMap<String, String>| Workbook {
            book,
            parts,
            file_size,
            _memory: (held, memory),
        };
    if bytes.0.starts_with(&OLE2_MAGIC) {
        if !allow_legacy {
            return Err(legacy_disabled(
                display,
                "an old-format Excel file (.xls) or a password-protected workbook",
            ));
        }
        let memory = reserve(LEGACY_RESERVE)?;
        let xls = calamine::open_workbook_from_rs::<Xls<_>, _>(Cursor::new(bytes))
            .map_err(|e| open_error(display, e))?;
        return Ok(open(
            memory,
            Book::Legacy(Box::new(Sheets::Xls(xls))),
            HashMap::new(),
        ));
    }
    let (kind, facts, mut archive) = inspect_zip(&bytes, display, allow_legacy, caps)?;
    match kind {
        Kind::Ods => {
            let memory = reserve(LEGACY_RESERVE)?;
            drop(archive);
            let ods = calamine::open_workbook_from_rs::<Ods<_>, _>(Cursor::new(bytes))
                .map_err(|e| open_error(display, e))?;
            Ok(open(
                memory,
                Book::Legacy(Box::new(Sheets::Ods(ods))),
                HashMap::new(),
            ))
        }
        Kind::Xlsx => {
            let memory = reserve(modern_reservation(&facts))?;
            let parts = sheet_parts(&mut archive);
            drop(archive);
            let x = calamine::open_workbook_from_rs::<Xlsx<_>, _>(Cursor::new(bytes))
                .map_err(|e| open_error(display, e))?;
            Ok(open(memory, Book::Xlsx(Box::new(x)), parts))
        }
        Kind::Xlsb => {
            let memory = reserve(modern_reservation(&facts))?;
            drop(archive);
            let x = calamine::open_workbook_from_rs::<Xlsb<_>, _>(Cursor::new(bytes))
                .map_err(|e| open_error(display, e))?;
            Ok(open(memory, Book::Xlsb(Box::new(x)), HashMap::new()))
        }
    }
}

/// Run once right after the single read (tests replace the file here to prove
/// nothing later looks at the disk again).
#[cfg(test)]
#[allow(clippy::missing_const_for_thread_local)] // it is const; the lint misfires on the macro
mod after_read {
    type Hook = Box<dyn FnOnce()>;
    std::thread_local!(pub static AFTER_READ: std::cell::RefCell<Option<Hook>> = const { std::cell::RefCell::new(None) });
}
#[cfg(test)]
use after_read::AFTER_READ;

// ─── Cells ──────────────────────────────────────────────────────────────────

/// A non-empty cell value, borrowing shared strings from the workbook.
#[derive(Clone, Debug)]
enum Val<'a> {
    Int(i64),
    Float(f64),
    Str(Cow<'a, str>),
    Bool(bool),
    Error(CellErrorType),
}

impl<'a> Val<'a> {
    fn from_ref(d: DataRef<'a>) -> Option<Self> {
        Some(match d {
            DataRef::Int(i) => Val::Int(i),
            DataRef::Float(f) => Val::Float(f),
            DataRef::String(s) | DataRef::DateTimeIso(s) | DataRef::DurationIso(s) => {
                Val::Str(Cow::Owned(s))
            }
            DataRef::SharedString(s) => Val::Str(Cow::Borrowed(s)),
            DataRef::Bool(b) => Val::Bool(b),
            DataRef::DateTime(dt) => Val::Float(dt.as_f64()),
            DataRef::Error(e) => Val::Error(e),
            DataRef::Empty => return None,
        })
    }

    fn from_data(d: &Data) -> Option<Val<'static>> {
        Some(match d {
            Data::Int(i) => Val::Int(*i),
            Data::Float(f) => Val::Float(*f),
            Data::String(s) | Data::DateTimeIso(s) | Data::DurationIso(s) => {
                Val::Str(Cow::Owned(s.clone()))
            }
            Data::Bool(b) => Val::Bool(*b),
            Data::DateTime(dt) => Val::Float(dt.as_f64()),
            Data::Error(e) => Val::Error(e.clone()),
            Data::Empty => return None,
        })
    }

    /// The JSON the tools have always returned for this value.
    fn to_json(&self) -> Value {
        match self {
            Val::Int(i) => json!(i),
            Val::Float(f) => json!(f),
            Val::Str(s) => json!(s),
            Val::Bool(b) => json!(b),
            Val::Error(e) => json!(format!("#ERR:{:?}", e)),
        }
    }

    /// The text the query matches against (as it always has).
    fn as_text<'s>(&'s self, scratch: &'s mut String) -> &'s str {
        match self {
            Val::Str(s) => s,
            other => {
                scratch.clear();
                match other {
                    Val::Int(i) => scratch.push_str(&i.to_string()),
                    Val::Float(f) => scratch.push_str(&f.to_string()),
                    Val::Bool(b) => scratch.push_str(&b.to_string()),
                    Val::Error(e) => scratch.push_str(&format!("{:?}", e)),
                    Val::Str(_) => {}
                }
                scratch
            }
        }
    }

    /// Bytes of text this value carries (counted against the text cap).
    fn text_len(&self) -> usize {
        match self {
            Val::Str(s) => s.len(),
            _ => 0,
        }
    }
}

/// The used range of a sheet: every non-empty cell's rows and columns.
#[derive(Clone, Copy, Debug, Default)]
struct Used {
    rows: Option<(u32, u32)>,
    cols: (u32, u32),
}

impl Used {
    fn add(&mut self, r: u32, c: u32) {
        match &mut self.rows {
            None => {
                self.rows = Some((r, r));
                self.cols = (c, c);
            }
            Some((r0, r1)) => {
                *r0 = (*r0).min(r);
                *r1 = (*r1).max(r);
                self.cols.0 = self.cols.0.min(c);
                self.cols.1 = self.cols.1.max(c);
            }
        }
    }

    /// `(rows, columns)` as the tools report them; `(0, 0)` when empty.
    fn size(&self) -> (u64, u64) {
        match self.rows {
            None => (0, 0),
            Some((r0, r1)) => (
                u64::from(r1 - r0) + 1,
                u64::from(self.cols.1 - self.cols.0) + 1,
            ),
        }
    }
}

/// Why a scan stopped early.
enum ScanError {
    /// The call's deadline passed.
    Deadline,
    /// The sheet could not be read (the library's message).
    Sheet(String),
    /// The visitor refused (a cap).
    Tool(SurgicalError),
}

impl From<SurgicalError> for ScanError {
    fn from(e: SurgicalError) -> Self {
        ScanError::Tool(e)
    }
}

/// How a scan ended.
#[derive(PartialEq, Eq)]
enum Scanned {
    Done,
    /// A chart or dialog sheet: no cells (reported as an empty sheet, as before).
    NotAWorksheet,
}

impl Workbook {
    fn sheet_names(&self) -> Vec<String> {
        match &self.book {
            Book::Xlsx(x) => x.sheet_names(),
            Book::Xlsb(x) => x.sheet_names(),
            Book::Legacy(x) => x.sheet_names(),
        }
    }

    /// Walk a sheet's non-empty cells in document order, handing each one
    /// (absolute row, absolute column, value) to `visit`. Modern workbooks are
    /// streamed (the library's dense grid is never built); legacy ones were read
    /// whole by the library already. The deadline is checked every 65 536 cells
    /// or as soon as 8 MiB of cell text (shared strings included) has been
    /// visited since the last check, whichever comes first.
    fn scan<'a>(
        &'a mut self,
        sheet: &str,
        deadline: &Deadline,
        visit: impl FnMut(u32, u32, Val<'a>) -> Result<(), ScanError>,
    ) -> Result<Scanned, ScanError> {
        // The library indexes some tables with values from the file (a shared
        // string number, for one) and panics when they are out of range: a broken
        // sheet, reported as such.
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.scan_inner(sheet, deadline, visit)
        }))
        .unwrap_or_else(|p| {
            Err(ScanError::Sheet(format!(
                "the sheet is malformed ({})",
                crate::tools::document::panic_message(&*p)
            )))
        })
    }

    fn scan_inner<'a>(
        &'a mut self,
        sheet: &str,
        deadline: &Deadline,
        mut visit: impl FnMut(u32, u32, Val<'a>) -> Result<(), ScanError>,
    ) -> Result<Scanned, ScanError> {
        #[cfg(test)]
        SCANS.with(|n| n.set(n.get() + 1));
        // Every coordinate from the file is checked against the grid before
        // anything sized by it exists (a cell at column 321 272 405 once made
        // a 10 GB row).
        let on_grid = |row: u64, col: u64| -> Result<(u32, u32), ScanError> {
            if row >= u64::from(MAX_ROWS) || col >= u64::from(MAX_COLUMNS) {
                return Err(off_grid(sheet, row, col).into());
            }
            Ok((row as u32, col as u32))
        };
        // Cells and bytes of cell text since the last deadline check. A cell's
        // text is counted before the visitor sees it, so a visitor that
        // examines the text (the query) is checked by the work it does.
        let mut since = (0u64, 0u64);
        let tick = |since: &mut (u64, u64), v: &Option<Val<'_>>| -> Result<(), ScanError> {
            since.0 += 1;
            since.1 = since
                .1
                .saturating_add(v.as_ref().map_or(0, |v| v.text_len() as u64));
            if since.0 >= DEADLINE_EVERY || since.1 >= DEADLINE_TEXT {
                *since = (0, 0);
                #[cfg(test)]
                DEADLINE_CHECKS.with(|n| n.set(n.get() + 1));
                if deadline.expired() {
                    return Err(ScanError::Deadline);
                }
            }
            Ok(())
        };
        match &mut self.book {
            Book::Xlsx(x) => {
                let mut r = match x.worksheet_cells_reader(sheet) {
                    Ok(r) => r,
                    Err(calamine::XlsxError::NotAWorksheet(_)) => {
                        return Ok(Scanned::NotAWorksheet)
                    }
                    Err(e) => return Err(ScanError::Sheet(e.to_string())),
                };
                loop {
                    let cell = match r.next_cell() {
                        Ok(Some(c)) => c,
                        Ok(None) => return Ok(Scanned::Done),
                        Err(e) => return Err(ScanError::Sheet(e.to_string())),
                    };
                    let (row, col) = cell.get_position();
                    let (row, col) = on_grid(row.into(), col.into())?;
                    let v = Val::from_ref(cell.get_value().clone());
                    tick(&mut since, &v)?;
                    if let Some(v) = v {
                        visit(row, col, v)?;
                    }
                }
            }
            Book::Xlsb(x) => {
                let mut r = x
                    .worksheet_cells_reader(sheet)
                    .map_err(|e| ScanError::Sheet(e.to_string()))?;
                loop {
                    let cell = match r.next_cell() {
                        Ok(Some(c)) => c,
                        Ok(None) => return Ok(Scanned::Done),
                        Err(e) => return Err(ScanError::Sheet(e.to_string())),
                    };
                    let (row, col) = cell.get_position();
                    let (row, col) = on_grid(row.into(), col.into())?;
                    let v = Val::from_ref(cell.get_value().clone());
                    tick(&mut since, &v)?;
                    if let Some(v) = v {
                        visit(row, col, v)?;
                    }
                }
            }
            Book::Legacy(x) => {
                let range = x
                    .worksheet_range(sheet)
                    .map_err(|e| ScanError::Sheet(e.to_string()))?;
                let (r0, c0) = range.start().unwrap_or((0, 0));
                for (r, c, d) in range.used_cells() {
                    let (row, col) = on_grid(
                        u64::from(r0).saturating_add(r as u64),
                        u64::from(c0).saturating_add(c as u64),
                    )?;
                    let v = Val::from_data(d);
                    tick(&mut since, &v)?;
                    if let Some(v) = v {
                        visit(row, col, v)?;
                    }
                }
                Ok(Scanned::Done)
            }
        }
    }
}

/// Sheet scans started, and deadline checks made, on this thread (the tests
/// count them).
#[cfg(test)]
#[allow(clippy::missing_const_for_thread_local)] // it is const; the lint misfires on the macro
mod scan_count {
    std::thread_local!(pub static SCANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) });
    std::thread_local!(pub static DEADLINE_CHECKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) });
}
#[cfg(test)]
use scan_count::{DEADLINE_CHECKS, SCANS};

fn sheet_error(sheet: &str, e: ScanError) -> SurgicalError {
    match e {
        ScanError::Deadline => too_large_to_scan(),
        ScanError::Tool(e) => e,
        ScanError::Sheet(msg) => SurgicalError::new(
            ErrorCode::XlsxParseError,
            format!("Cannot read sheet '{sheet}': {msg}"),
            "Check the sheet name.",
        ),
    }
}

// ─── Tools ──────────────────────────────────────────────────────────────────

/// The A1-style name of a cell.
fn cell_name(row: u32, col: u32) -> String {
    format!("{}{}", col_to_letter(col as usize), u64::from(row) + 1)
}

/// Get spreadsheet structure: sheet names and dimensions.
pub fn xlsx_info(path_guard: &PathGuard, path: &str) -> SurgicalResult<Value> {
    info_impl(path_guard, path, Deadline::per_call())
}

fn info_impl(path_guard: &PathGuard, path: &str, deadline: Deadline) -> SurgicalResult<Value> {
    let canonical = path_guard.validate(path)?;
    let mut wb = open_book(path_guard, &canonical, path)?;

    let names = wb.sheet_names();
    let mut sheets = Vec::new();
    let mut measured: HashMap<String, (Used, bool)> = HashMap::new();
    let mut incomplete = false;
    for name in names.iter().take(MAX_LISTED_SHEETS) {
        if !incomplete && deadline.expired() {
            incomplete = true;
        }
        if incomplete {
            sheets.push(json!({ "name": name }));
            continue;
        }
        let key = wb.parts.get(name).cloned();
        let cached = key.as_ref().and_then(|k| measured.get(k)).copied();
        let used = match cached {
            Some((used, _)) => used,
            None => {
                let mut used = Used::default();
                match wb.scan(name, &deadline, |r, c, _| {
                    used.add(r, c);
                    Ok(())
                }) {
                    Ok(_) => {}
                    Err(ScanError::Deadline) => {
                        incomplete = true;
                        sheets.push(json!({ "name": name }));
                        continue;
                    }
                    // As before: a sheet that cannot be read is left out.
                    Err(ScanError::Sheet(_)) => continue,
                    Err(ScanError::Tool(e)) => return Err(e),
                }
                if let Some(k) = key {
                    measured.insert(k, (used, true));
                }
                used
            }
        };
        let (rows, columns) = used.size();
        let mut entry = json!({ "name": name, "rows": rows, "columns": columns });
        if let Some((r0, _)) = used.rows {
            if (r0, used.cols.0) != (0, 0) {
                entry["start"] = json!(cell_name(r0, used.cols.0));
            }
        }
        sheets.push(entry);
    }

    let file_size = wb.file_size;
    let mut out = json!({
        "sheets": sheets,
        "active_sheet": names.first().cloned(),
        "file_size_bytes": file_size,
    });
    if names.len() > MAX_LISTED_SHEETS {
        out["sheets_total"] = json!(names.len());
    }
    if incomplete {
        out["incomplete"] = json!(true);
        out["note"] = json!("Time ran out: sheets listed by name only were not measured.");
    }
    Ok(out)
}

/// A rectangle of absolute cell coordinates (inclusive).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Rect {
    r0: u32,
    c0: u32,
    r1: u32,
    c1: u32,
}

impl Rect {
    fn contains(&self, r: u32, c: u32) -> bool {
        (self.r0..=self.r1).contains(&r) && (self.c0..=self.c1).contains(&c)
    }

    fn cells(&self) -> u64 {
        if self.r1 < self.r0 || self.c1 < self.c0 {
            return 0;
        }
        (u64::from(self.r1 - self.r0) + 1).saturating_mul(u64::from(self.c1 - self.c0) + 1)
    }
}

/// The cells `xlsx_read` keeps while streaming, within the caps.
struct Keeper<'a> {
    /// The requested window, or `None` for the default (first 50 x 26 of the used
    /// range, tracked as the used range grows).
    window: Option<Rect>,
    kept: BTreeMap<(u32, u32), Val<'a>>,
    text: usize,
    used: Used,
    /// The default window's corner when cells were last dropped.
    corner: Option<(u32, u32)>,
}

impl<'a> Keeper<'a> {
    fn add(&mut self, r: u32, c: u32, v: Val<'a>) -> Result<(), ScanError> {
        self.used.add(r, c);
        let keep = match self.window {
            Some(w) => w.contains(r, c),
            None => {
                // Default window: rows r0..r0+49, columns c0..c0+25 of the used
                // range. Its corner only moves up/left, so cells that fall out
                // are dropped for good.
                let (r0, _) = self.used.rows.unwrap_or((r, r));
                let c0 = self.used.cols.0;
                if self.corner != Some((r0, c0)) {
                    // The corner moved (at most 1 048 576 + 16 384 times): drop
                    // what is now outside.
                    self.corner = Some((r0, c0));
                    let tail = self.kept.split_off(&(r0.saturating_add(50), 0));
                    let mut freed: usize = tail.values().map(Val::text_len).sum();
                    self.kept.retain(|&(_, kc), v| {
                        let keep = kc <= c0.saturating_add(25);
                        if !keep {
                            freed += v.text_len();
                        }
                        keep
                    });
                    self.text -= freed;
                }
                r <= r0.saturating_add(49) && c <= c0.saturating_add(25)
            }
        };
        if !keep {
            return Ok(());
        }
        self.text += v.text_len();
        if let Some(old) = self.kept.insert((r, c), v) {
            self.text -= old.text_len();
        }
        if self.kept.len() as u64 > MAX_WINDOW_CELLS {
            return Err(window_too_large(&format!("more than {MAX_WINDOW_CELLS} cells")).into());
        }
        if self.text > MAX_KEPT_TEXT {
            return Err(window_too_large(&format!(
                "more than {} MiB of text",
                MAX_KEPT_TEXT >> 20
            ))
            .into());
        }
        Ok(())
    }
}

/// Read cells from a specific sheet and range.
pub fn xlsx_read(
    path_guard: &PathGuard,
    path: &str,
    sheet: Option<String>,
    range_str: Option<String>,
) -> SurgicalResult<Value> {
    read_impl(path_guard, path, sheet, range_str, Deadline::per_call())
}

fn read_impl(
    path_guard: &PathGuard,
    path: &str,
    sheet: Option<String>,
    range_str: Option<String>,
    deadline: Deadline,
) -> SurgicalResult<Value> {
    let canonical = path_guard.validate(path)?;
    let mut wb = open_book(path_guard, &canonical, path)?;

    let sheet_names = wb.sheet_names();
    let sheet_name = sheet.unwrap_or_else(|| sheet_names.first().cloned().unwrap_or_default());
    if !sheet_names.contains(&sheet_name) {
        return Err(SurgicalError::new(
            ErrorCode::SheetNotFound,
            format!(
                "Sheet '{}' not found. Available: {:?}",
                sheet_name, sheet_names
            ),
            "Use xlsx_info to see available sheet names.",
        ));
    }
    let requested = match &range_str {
        Some(r) => {
            let (r0, c0, r1, c1) = parse_excel_range(r)?;
            Some(Rect {
                r0: r0 as u32,
                c0: c0 as u32,
                r1: r1 as u32,
                c1: c1 as u32,
            })
        }
        None => None,
    };

    let mut keeper = Keeper {
        window: requested,
        kept: BTreeMap::new(),
        text: 0,
        used: Used::default(),
        corner: None,
    };
    wb.scan(&sheet_name, &deadline, |r, c, v| keeper.add(r, c, v))
        .map_err(|e| sheet_error(&sheet_name, e))?;

    // The window, clamped to the used range (no rows or columns of nothing).
    let used = keeper.used;
    let window = match (requested, used.rows) {
        (Some(w), Some((ur0, ur1))) => Rect {
            r0: w.r0.max(ur0),
            c0: w.c0.max(used.cols.0),
            r1: w.r1.min(ur1),
            c1: w.c1.min(used.cols.1),
        },
        // Nothing in the sheet: an explicit range is empty.
        (Some(_), None) => Rect {
            r0: 1,
            c0: 1,
            r1: 0,
            c1: 0,
        },
        (None, Some((ur0, ur1))) => Rect {
            r0: ur0,
            c0: used.cols.0,
            r1: ur1.min(ur0.saturating_add(49)),
            c1: used.cols.1.min(used.cols.0.saturating_add(25)),
        },
        // An empty sheet and no range: one empty cell, as it has always been.
        (None, None) => Rect {
            r0: 0,
            c0: 0,
            r1: 0,
            c1: 0,
        },
    };
    if window.cells() > MAX_WINDOW_CELLS {
        return Err(window_too_large(&format!(
            "{} cells after clamping to the used range",
            window.cells()
        )));
    }

    let mut headers: Vec<String> = Vec::new();
    let mut data_rows: Vec<Vec<Value>> = Vec::new();
    if window.cells() > 0 {
        for row in window.r0..=window.r1 {
            let row_data: Vec<Value> = (window.c0..=window.c1)
                .map(|c| keeper.kept.get(&(row, c)).map_or(Value::Null, Val::to_json))
                .collect();
            if row == window.r0 {
                headers = row_data
                    .iter()
                    .map(|v| match v {
                        Value::String(s) => s.clone(),
                        _ => v.to_string(),
                    })
                    .collect();
            } else {
                data_rows.push(row_data);
            }
        }
    }

    Ok(json!({
        "headers": headers,
        "rows": data_rows,
        "dimensions": {
            "rows": data_rows.len(),
            "columns": headers.len(),
        },
        "sheet_name": sheet_name,
    }))
}

/// One query match: where, the matched text, and its row's cells.
struct Match<'a> {
    row: u32,
    col: u32,
    value: String,
    row_cells: Vec<(u32, Val<'a>)>,
}

/// The state of a query scan: the current row's cells, which of them matched,
/// and the matches kept.
struct Querier<'a, 'p> {
    pattern: &'p str,
    regex: Option<&'p Regex>,
    max_results: usize,
    row: Option<u32>,
    buffer: Vec<(u32, Val<'a>)>,
    buffer_text: usize,
    /// Positions in `buffer` of the current row's matching cells.
    hits: Vec<usize>,
    matches: Vec<Match<'a>>,
    kept_cells: u64,
    kept_text: usize,
    /// Matches were dropped because a cap was reached.
    capped: bool,
    used: Used,
    scratch: String,
}

impl<'a> Querier<'a, '_> {
    fn add(&mut self, r: u32, c: u32, v: Val<'a>) -> Result<(), ScanError> {
        self.used.add(r, c);
        if self.row != Some(r) {
            self.flush();
            self.row = Some(r);
        }
        if self.buffer.len() as u32 >= MAX_COLUMNS {
            return Err(SurgicalError::new(
                ErrorCode::XlsxParseError,
                format!(
                    "Sheet row {} holds more than {MAX_COLUMNS} cells; the file is malformed.",
                    u64::from(r) + 1
                ),
                "Re-save the workbook in a spreadsheet program.",
            )
            .into());
        }
        self.buffer_text += v.text_len();
        if self.buffer_text > MAX_KEPT_TEXT {
            return Err(window_too_large(&format!(
                "row {} holds more than {} MiB of text",
                u64::from(r) + 1,
                MAX_KEPT_TEXT >> 20
            ))
            .into());
        }
        // Test the cell as it arrives: the scan has just counted its text
        // toward the deadline, so the time spent matching is checked.
        if !self.capped && self.matches.len() + self.hits.len() < self.max_results {
            let text = v.as_text(&mut self.scratch);
            let hit = match self.regex {
                Some(re) => re.is_match(text),
                None => text.contains(self.pattern),
            };
            if hit {
                self.hits.push(self.buffer.len());
            }
        }
        self.buffer.push((c, v));
        Ok(())
    }

    /// Keep the buffered row's matching cells, within the caps.
    fn flush(&mut self) {
        let Some(row) = self.row else {
            return;
        };
        let buffer = std::mem::take(&mut self.buffer);
        let hits = std::mem::take(&mut self.hits);
        self.buffer_text = 0;
        if hits.is_empty() || self.matches.len() >= self.max_results {
            return;
        }
        let row_text: usize = buffer.iter().map(|(_, v)| v.text_len()).sum();
        for at in hits {
            if self.matches.len() >= self.max_results || self.capped {
                break;
            }
            let (col, v) = &buffer[at];
            let value = v.as_text(&mut self.scratch).to_string();
            let cost_text = value.len() + row_text;
            if self.kept_cells + buffer.len() as u64 > MAX_WINDOW_CELLS
                || self.kept_text + cost_text > MAX_KEPT_TEXT
            {
                self.capped = true;
                break;
            }
            self.kept_cells += buffer.len() as u64;
            self.kept_text += cost_text;
            self.matches.push(Match {
                row,
                col: *col,
                value,
                row_cells: buffer.clone(),
            });
        }
    }
}

/// Search for values across a spreadsheet.
pub fn xlsx_query(
    path_guard: &PathGuard,
    path: &str,
    sheet: Option<String>,
    pattern: &str,
    is_regex: Option<bool>,
    max_results: Option<u32>,
) -> SurgicalResult<Value> {
    query_impl(
        path_guard,
        path,
        sheet,
        pattern,
        is_regex,
        max_results,
        Deadline::per_call(),
    )
}

fn query_impl(
    path_guard: &PathGuard,
    path: &str,
    sheet: Option<String>,
    pattern: &str,
    is_regex: Option<bool>,
    max_results: Option<u32>,
    deadline: Deadline,
) -> SurgicalResult<Value> {
    let canonical = path_guard.validate(path)?;
    let mut wb = open_book(path_guard, &canonical, path)?;

    let sheet_names = wb.sheet_names();
    let sheet_name = sheet.unwrap_or_else(|| sheet_names.first().cloned().unwrap_or_default());
    let is_regex = is_regex.unwrap_or(false);
    let max_results = max_results.unwrap_or(50).clamp(1, MAX_QUERY_RESULTS) as usize;
    let regex = if is_regex {
        Some(
            Regex::new(pattern)
                .map_err(|e| SurgicalError::pattern_invalid(pattern, &e.to_string()))?,
        )
    } else {
        None
    };

    let mut q = Querier {
        pattern,
        regex: regex.as_ref(),
        max_results,
        row: None,
        buffer: Vec::new(),
        buffer_text: 0,
        hits: Vec::new(),
        matches: Vec::new(),
        kept_cells: 0,
        kept_text: 0,
        capped: false,
        used: Used::default(),
        scratch: String::new(),
    };
    match wb.scan(&sheet_name, &deadline, |r, c, v| q.add(r, c, v)) {
        Ok(_) => q.flush(),
        Err(ScanError::Sheet(msg)) => {
            return Err(SurgicalError::new(
                ErrorCode::XlsxParseError,
                format!("Cannot read sheet: {}", msg),
                "Check sheet name.",
            ))
        }
        Err(e) => return Err(sheet_error(&sheet_name, e)),
    }

    // `row_data` spans the used range's columns, as it always has; the padded
    // reply is capped like a window.
    let (c0, c1) = q.used.cols;
    let width = if q.used.rows.is_some() {
        u64::from(c1.saturating_sub(c0)) + 1
    } else {
        0
    };
    // The scan refuses cells off the grid, so one row is at most 16 384 cells
    // and one match always fits; checked again here because this is where the
    // padded rows get built.
    if width > u64::from(MAX_COLUMNS) {
        return Err(off_grid(&sheet_name, 0, u64::from(c1)));
    }
    // Before any padded row exists: width x matches kept within the window cap.
    let mut matches = q.matches;
    let fit = (MAX_WINDOW_CELLS / width.max(1)).max(1);
    if (matches.len() as u64).saturating_mul(width) > MAX_WINDOW_CELLS {
        matches.truncate(fit as usize);
        q.capped = true;
    }
    let out: Vec<Value> = matches
        .iter()
        .map(|m| {
            let mut by_col: HashMap<u32, &Val<'_>> = HashMap::with_capacity(m.row_cells.len());
            for (c, v) in &m.row_cells {
                by_col.insert(*c, v);
            }
            let row_data: Vec<Value> = if width == 0 {
                Vec::new()
            } else {
                (c0..=c1)
                    .map(|c| by_col.get(&c).map_or(Value::Null, |v| v.to_json()))
                    .collect()
            };
            json!({
                "cell": cell_name(m.row, m.col),
                "row": u64::from(m.row) + 1,
                "column": u64::from(m.col) + 1,
                "value": m.value,
                "row_data": row_data,
            })
        })
        .collect();
    let total = out.len();
    Ok(json!({
        "matches": out,
        "total_matches": total,
        "truncated": total >= max_results || q.capped,
    }))
}

/// Parse Excel range notation like "B2:D10" into (start_row, start_col, end_row, end_col).
fn parse_excel_range(range: &str) -> SurgicalResult<(usize, usize, usize, usize)> {
    let parts: Vec<&str> = range.split(':').collect();
    if parts.len() != 2 {
        return Err(SurgicalError::new(
            ErrorCode::XlsxParseError,
            format!(
                "Invalid range notation '{}'. Expected format: 'B2:D10'",
                range
            ),
            "Use Excel-style range notation like 'A1:Z50'.",
        ));
    }

    let (start_col, start_row) = parse_cell_ref(parts[0])?;
    let (end_col, end_row) = parse_cell_ref(parts[1])?;

    Ok((start_row, start_col, end_row, end_col))
}

fn parse_cell_ref(cell: &str) -> SurgicalResult<(usize, usize)> {
    let cell = cell.trim();
    let mut col_str = String::new();
    let mut row_str = String::new();

    for ch in cell.chars() {
        if ch.is_ascii_alphabetic() {
            col_str.push(ch.to_ascii_uppercase());
        } else if ch.is_ascii_digit() {
            row_str.push(ch);
        }
    }

    let col = letter_to_col(&col_str).ok_or_else(|| {
        SurgicalError::new(
            ErrorCode::XlsxParseError,
            format!("Invalid column reference in '{}'", cell),
            "Use letters A-Z or AA-ZZ for columns.",
        )
    })?;

    let row: usize = row_str.parse().map_err(|_| {
        SurgicalError::new(
            ErrorCode::XlsxParseError,
            format!("Invalid row reference in '{}'", cell),
            "Use numbers for rows.",
        )
    })?;

    // Beyond Excel's grid there is nothing to read: clamp to its last cell.
    Ok((
        col.min(MAX_COLUMNS as usize - 1),
        row.saturating_sub(1).min(MAX_ROWS as usize - 1),
    )) // Convert to 0-indexed
}

fn letter_to_col(s: &str) -> Option<usize> {
    if s.is_empty() {
        return None;
    }
    let mut col = 0usize;
    for ch in s.chars() {
        col = col
            .saturating_mul(26)
            .saturating_add(ch as usize - 'A' as usize + 1);
    }
    Some(col.saturating_sub(1)) // 0-indexed
}

fn col_to_letter(col: usize) -> String {
    let mut result = String::new();
    let mut c = col;
    loop {
        result.insert(0, (b'A' + (c % 26) as u8) as char);
        if c < 26 {
            break;
        }
        c = c / 26 - 1;
    }
    result
}

/// The work memory a call on this workbook would reserve (`None` for legacy
/// content). Exposed so the resource-bound tests can compare a measured peak
/// with the reservation.
#[doc(hidden)]
#[allow(dead_code)]
pub fn planned_reservation(path: &Path) -> SurgicalResult<Option<u64>> {
    let raw = std::fs::read(path).map_err(|e| SurgicalError::io_error(&e, "Read failed"))?;
    let size = raw.len() as u64;
    let (kind, facts, _) = inspect_zip(
        &Bytes(Arc::new(raw)),
        "workbook",
        true,
        (MAX_PART_BYTES, MAX_TOTAL_BYTES, MAX_OPEN_PARTS_BYTES),
    )?;
    // The file's bytes, plus the library's work.
    Ok((kind != Kind::Ods).then(|| size + modern_reservation(&facts)))
}

#[cfg(test)]
pub(crate) mod testutil {
    //! Workbook builders shared by these tests and the resource-bound tests.
    use std::io::{Cursor, Write};

    pub const SML: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    pub const RELNS: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";

    pub fn zip_parts(parts: &[(&str, Vec<u8>)], stored: bool) -> Vec<u8> {
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let o = zip::write::SimpleFileOptions::default().compression_method(if stored {
            zip::CompressionMethod::Stored
        } else {
            zip::CompressionMethod::Deflated
        });
        for (n, d) in parts {
            w.start_file(*n, o).unwrap();
            w.write_all(d).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    /// A workbook with the given sheets (`(name, sheetData)`), shared strings and
    /// optional styles part; every sheet entry has its own part.
    pub fn workbook_with(
        sheets: &[(&str, String)],
        shared: &[&str],
        styles: Option<&str>,
    ) -> Vec<u8> {
        let sheet_list: String = sheets
            .iter()
            .enumerate()
            .map(|(i, (n, _))| {
                format!(
                    r#"<sheet name="{n}" sheetId="{}" r:id="rId{}"/>"#,
                    i + 1,
                    i + 1
                )
            })
            .collect();
        let rels: String = sheets
            .iter()
            .enumerate()
            .map(|(i, _)| {
                format!(
                    r#"<Relationship Id="rId{}" Type="{RELNS}/worksheet" Target="worksheets/sheet{}.xml"/>"#,
                    i + 1,
                    i + 1
                )
            })
            .collect();
        let sst: String = shared
            .iter()
            .map(|s| format!("<si><t>{s}</t></si>"))
            .collect();
        let mut parts: Vec<(String, Vec<u8>)> = vec![
            (
                "[Content_Types].xml".into(),
                br#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>"#.to_vec(),
            ),
            (
                "xl/workbook.xml".into(),
                format!(r#"<?xml version="1.0"?><workbook xmlns="{SML}" xmlns:r="{RELNS}"><sheets>{sheet_list}</sheets></workbook>"#).into_bytes(),
            ),
            (
                "xl/_rels/workbook.xml.rels".into(),
                format!(r#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">{rels}<Relationship Id="rIdS" Type="{RELNS}/sharedStrings" Target="sharedStrings.xml"/></Relationships>"#).into_bytes(),
            ),
            (
                "xl/sharedStrings.xml".into(),
                format!(r#"<?xml version="1.0"?><sst xmlns="{SML}">{sst}</sst>"#).into_bytes(),
            ),
        ];
        if let Some(st) = styles {
            parts.push(("xl/styles.xml".into(), st.as_bytes().to_vec()));
        }
        for (i, (_, data)) in sheets.iter().enumerate() {
            parts.push((
                format!("xl/worksheets/sheet{}.xml", i + 1),
                format!(r#"<?xml version="1.0"?><worksheet xmlns="{SML}"><sheetData>{data}</sheetData></worksheet>"#).into_bytes(),
            ));
        }
        let refs: Vec<(&str, Vec<u8>)> =
            parts.iter().map(|(n, d)| (n.as_str(), d.clone())).collect();
        zip_parts(&refs, false)
    }

    /// One sheet referenced by `entries` `<sheet>` entries (the reviewer's
    /// many-sheets workbook): every entry points at the same part.
    pub fn many_sheet_entries(entries: usize, side: usize) -> Vec<u8> {
        let row: String = std::iter::repeat_n("<c><v>1</v></c>", side).collect();
        let mut rows = String::new();
        for _ in 0..side {
            rows.push_str("<row>");
            rows.push_str(&row);
            rows.push_str("</row>");
        }
        let list: String = (0..entries)
            .map(|i| format!(r#"<sheet name="S{i}" sheetId="{}" r:id="rId1"/>"#, i + 1))
            .collect();
        zip_parts(
            &[
                ("xl/workbook.xml", format!(r#"<?xml version="1.0"?><workbook xmlns="{SML}" xmlns:r="{RELNS}"><sheets>{list}</sheets></workbook>"#).into_bytes()),
                ("xl/_rels/workbook.xml.rels", format!(r#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="{RELNS}/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#).into_bytes()),
                ("xl/worksheets/sheet1.xml", format!(r#"<?xml version="1.0"?><worksheet xmlns="{SML}"><sheetData>{rows}</sheetData></worksheet>"#).into_bytes()),
            ],
            false,
        )
    }

    /// The reviewer's shared-string amplifier: one `mib`-MiB shared string used
    /// by `cells` cells.
    pub fn sst_bomb(mib: usize, cells: usize) -> Vec<u8> {
        let s = "a".repeat(mib << 20);
        let row: String = (0..cells)
            .map(|i| format!(r#"<c r="{}1" t="s"><v>0</v></c>"#, super::col_to_letter(i)))
            .collect();
        workbook_with(
            &[("S", format!(r#"<row r="1">{row}</row>"#))],
            &[s.as_str()],
            None,
        )
    }

    /// The reviewer's 512-byte `.xls`: a compound-file header whose sector
    /// table makes the library's reader ask for ~2 TB.
    pub fn xls_512() -> Vec<u8> {
        let mut h = vec![0u8; 512];
        h[0..8].copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
        h[24..26].copy_from_slice(&0x3Eu16.to_le_bytes());
        h[26..28].copy_from_slice(&3u16.to_le_bytes());
        h[28..30].copy_from_slice(&0xFFFEu16.to_le_bytes());
        h[30..32].copy_from_slice(&9u16.to_le_bytes());
        h[32..34].copy_from_slice(&6u16.to_le_bytes());
        h[44..48].copy_from_slice(&1u32.to_le_bytes());
        h[56..60].copy_from_slice(&4096u32.to_le_bytes());
        h[60..64].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
        h[68..72].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
        for i in 0..109 {
            let v: u32 = if i == 0 { 0xFFFF_FFF0 } else { 0xFFFF_FFFF };
            h[76 + 4 * i..80 + 4 * i].copy_from_slice(&v.to_le_bytes());
        }
        h
    }

    /// An OpenDocument spreadsheet whose single cell is repeated `repeat` times
    /// (the reviewer's 744-byte bomb with `1000000000`), plus `extra` cells.
    pub fn ods(repeat: &str, extra: &str) -> Vec<u8> {
        let content = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0"><office:body><office:spreadsheet><table:table table:name="S"><table:table-row><table:table-cell office:value-type="float" office:value="1" table:number-columns-repeated="{repeat}"/></table:table-row>{extra}</table:table></office:spreadsheet></office:body></office:document-content>"#
        );
        zip_parts(
            &[
                ("mimetype", b"application/vnd.oasis.opendocument.spreadsheet".to_vec()),
                (
                    "META-INF/manifest.xml",
                    br#"<?xml version="1.0" encoding="UTF-8"?><manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"><manifest:file-entry manifest:full-path="/" manifest:media-type="application/vnd.oasis.opendocument.spreadsheet"/></manifest:manifest>"#.to_vec(),
                ),
                ("content.xml", content.into_bytes()),
            ],
            true,
        )
    }

    /// `tiny.xlsb` with the first row header of every sheet moved to `row`
    /// and/or the first value cell of every sheet moved to column `col` (binary
    /// sheets store both as raw 32-bit numbers).
    pub fn xlsb_moved(row: Option<u32>, col: Option<u32>) -> Vec<u8> {
        use std::io::Read;
        let mut src = zip::ZipArchive::new(Cursor::new(fixture("tiny.xlsb"))).unwrap();
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let o = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        let mut patched = 0;
        for i in 0..src.len() {
            let name = src.by_index(i).unwrap().name().to_string();
            if !(name.starts_with("xl/worksheets/") && name.ends_with(".bin")) {
                w.raw_copy_file(src.by_index_raw(i).unwrap()).unwrap();
                continue;
            }
            let mut data = Vec::new();
            src.by_index(i).unwrap().read_to_end(&mut data).unwrap();
            let (mut at, mut row_done, mut col_done) = (0usize, false, false);
            while at < data.len() {
                // Record type: 1-2 bytes, size: 1-4 bytes, 7 bits each.
                let mut kind = u32::from(data[at] & 0x7F);
                at += 1;
                if data[at - 1] & 0x80 != 0 {
                    kind |= u32::from(data[at] & 0x7F) << 7;
                    at += 1;
                }
                let mut size = 0usize;
                for k in 0..4 {
                    let b = data[at];
                    at += 1;
                    size |= usize::from(b & 0x7F) << (7 * k);
                    if b & 0x80 == 0 {
                        break;
                    }
                }
                let field = match kind {
                    0x00 if !row_done => {
                        row_done = true;
                        row
                    }
                    0x02..=0x0B if !col_done => {
                        col_done = true;
                        col
                    }
                    _ => None,
                };
                if let Some(v) = field {
                    data[at..at + 4].copy_from_slice(&v.to_le_bytes());
                    patched += 1;
                }
                at += size;
            }
            w.start_file(name, o).unwrap();
            w.write_all(&data).unwrap();
        }
        assert!(patched > 0, "no record patched");
        w.finish().unwrap().into_inner()
    }

    /// Ordinary fixtures made with a spreadsheet program (checked in, no personal
    /// data): two sheets "Data" and "Second" with text, numbers, a boolean, a
    /// formula, an error and a date.
    pub fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/spreadsheets")
                .join(name),
        )
        .unwrap()
    }
}

#[cfg(test)]
mod oracle {
    //! The part-3 implementations (the library's dense grid), kept ONLY to prove
    //! that ordinary workbooks give byte-identical replies.
    use super::*;
    use calamine::open_workbook_auto;
    use std::fs;

    fn cell_to_json(cell: Option<&Data>) -> Value {
        match cell {
            Some(Data::Int(i)) => json!(i),
            Some(Data::Float(f)) => json!(f),
            Some(Data::String(s)) => json!(s),
            Some(Data::Bool(b)) => json!(b),
            Some(Data::DateTime(ref dt)) => json!(dt.as_f64()),
            Some(Data::DateTimeIso(ref s)) => json!(s),
            Some(Data::DurationIso(ref s)) => json!(s),
            Some(Data::Error(ref e)) => json!(format!("#ERR:{:?}", e)),
            Some(Data::Empty) | None => Value::Null,
        }
    }

    fn cell_to_string(cell: Option<&Data>) -> String {
        match cell {
            Some(Data::Int(i)) => i.to_string(),
            Some(Data::Float(f)) => f.to_string(),
            Some(Data::String(s)) => s.clone(),
            Some(Data::Bool(b)) => b.to_string(),
            Some(Data::DateTime(ref dt)) => format!("{}", dt.as_f64()),
            Some(Data::DateTimeIso(ref s)) => s.clone(),
            Some(Data::DurationIso(ref s)) => s.clone(),
            Some(Data::Error(ref e)) => format!("{:?}", e),
            Some(Data::Empty) | None => String::new(),
        }
    }

    pub fn info(path: &Path) -> Value {
        let mut wb = open_workbook_auto(path).unwrap();
        let names = wb.sheet_names().to_vec();
        let mut sheets = Vec::new();
        for name in &names {
            if let Ok(range) = wb.worksheet_range(name) {
                let (rows, cols) = range.get_size();
                sheets.push(json!({ "name": name, "rows": rows, "columns": cols }));
            }
        }
        let size = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        json!({ "sheets": sheets, "active_sheet": names.first().cloned(), "file_size_bytes": size })
    }

    pub fn read(path: &Path, sheet: Option<String>, range_str: Option<&str>) -> Value {
        let mut wb = open_workbook_auto(path).unwrap();
        let names = wb.sheet_names().to_vec();
        let sheet_name = sheet.unwrap_or_else(|| names.first().cloned().unwrap_or_default());
        let range = wb.worksheet_range(&sheet_name).unwrap();
        let (sr, sc, er, ec) = match range_str {
            Some(r) => parse_excel_range(r).unwrap(),
            None => {
                let (rows, cols) = range.get_size();
                (
                    0,
                    0,
                    rows.saturating_sub(1).min(49),
                    cols.saturating_sub(1).min(25),
                )
            }
        };
        let mut headers: Vec<String> = Vec::new();
        let mut data_rows: Vec<Vec<Value>> = Vec::new();
        let mut first = true;
        for r in sr..=er {
            let row: Vec<Value> = (sc..=ec).map(|c| cell_to_json(range.get((r, c)))).collect();
            if first {
                headers = row
                    .iter()
                    .map(|v| match v {
                        Value::String(s) => s.clone(),
                        _ => v.to_string(),
                    })
                    .collect();
                first = false;
            } else {
                data_rows.push(row);
            }
        }
        json!({
            "headers": headers,
            "rows": data_rows,
            "dimensions": { "rows": data_rows.len(), "columns": headers.len() },
            "sheet_name": sheet_name,
        })
    }

    pub fn query(
        path: &Path,
        sheet: Option<String>,
        pattern: &str,
        is_regex: bool,
        max: usize,
    ) -> Value {
        let mut wb = open_workbook_auto(path).unwrap();
        let names = wb.sheet_names().to_vec();
        let sheet_name = sheet.unwrap_or_else(|| names.first().cloned().unwrap_or_default());
        let range = wb.worksheet_range(&sheet_name).unwrap();
        let re = is_regex.then(|| Regex::new(pattern).unwrap());
        let mut matches = Vec::new();
        let (rows, cols) = range.get_size();
        for r in 0..rows {
            for c in 0..cols {
                if matches.len() >= max {
                    break;
                }
                let s = cell_to_string(range.get((r, c)));
                let hit = match &re {
                    Some(re) => re.is_match(&s),
                    None => s.contains(pattern),
                };
                if hit {
                    let row_data: Vec<Value> = (0..cols)
                        .map(|cc| cell_to_json(range.get((r, cc))))
                        .collect();
                    matches.push(json!({
                        "cell": format!("{}{}", col_to_letter(c), r + 1),
                        "row": r + 1, "column": c + 1, "value": s, "row_data": row_data,
                    }));
                }
            }
        }
        let total = matches.len();
        json!({ "matches": matches, "total_matches": total, "truncated": total >= max })
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::*;
    use super::*;
    use crate::tools::zipguard::testutil::eocd_bomb;
    use std::fs;
    use std::io::Cursor;
    use std::time::{Duration, Instant};

    #[test]
    fn test_parse_excel_range() {
        let (sr, sc, er, ec) = parse_excel_range("B2:D10").unwrap();
        assert_eq!(sc, 1); // B = column 1 (0-indexed)
        assert_eq!(sr, 1); // Row 2 = index 1 (0-indexed)
        assert_eq!(ec, 3); // D = column 3
        assert_eq!(er, 9); // Row 10 = index 9
                           // Beyond the grid (or absurdly long) references clamp instead of overflowing.
        let (sr, sc, er, ec) = parse_excel_range("A1:ZZZZZZZZZZZZZZZZ99999999999").unwrap();
        assert_eq!((sr, sc), (0, 0));
        assert_eq!((er, ec), (1_048_575, 16_383));
    }

    #[test]
    fn test_col_to_letter() {
        assert_eq!(col_to_letter(0), "A");
        assert_eq!(col_to_letter(1), "B");
        assert_eq!(col_to_letter(25), "Z");
        assert_eq!(col_to_letter(26), "AA");
    }

    #[test]
    fn test_letter_to_col() {
        assert_eq!(letter_to_col("A"), Some(0));
        assert_eq!(letter_to_col("B"), Some(1));
        assert_eq!(letter_to_col("Z"), Some(25));
        assert_eq!(letter_to_col("AA"), Some(26));
    }

    fn cell(r: &str, v: u32) -> String {
        format!(r#"<c r="{r}" t="n"><v>{v}</v></c>"#)
    }

    fn one_sheet(cells: &str) -> Vec<u8> {
        workbook_with(&[("S", cells.to_string())], &[], None)
    }

    struct Tmp(std::path::PathBuf);
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn tmp(tag: &str) -> (Tmp, PathGuard) {
        let dir = std::env::temp_dir().join(format!(
            "sfs-xlsx-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        let g = PathGuard::new(&[dir.to_string_lossy().to_string()], false, 50 << 20).unwrap();
        (Tmp(dir), g)
    }

    fn write(dir: &Tmp, name: &str, bytes: &[u8]) -> String {
        let p = dir.0.join(name);
        fs::write(&p, bytes).unwrap();
        p.to_string_lossy().to_string()
    }

    fn expired() -> Deadline {
        Deadline::after(Duration::ZERO)
    }

    // ── Zip pre-check (part 3, unchanged) ──

    #[test]
    fn the_spreadsheet_library_is_affected_by_the_eocd_bomb() {
        // Proof: calamine opens workbooks with the same zip library, and its
        // open re-parses every header for every fake end record.
        use crate::tools::zipguard::{BudgetedReader, IoBudget};
        let (n, m) = (2_000, 8);
        let budget = std::sync::Arc::new(IoBudget::default());
        budget.reset(u64::MAX, u64::MAX);
        let reader = BudgetedReader::new(
            Cursor::new(eocd_bomb(n, m, (n + 1) as u16)),
            std::sync::Arc::clone(&budget),
        );
        assert!(calamine::Xlsx::new(reader).is_err());
        assert!(
            budget.seeks() >= (n * m * 2) as u64,
            "{} seeks",
            budget.seeks()
        );
    }

    #[test]
    fn the_eocd_bomb_is_refused_before_the_library_sees_it() {
        let (dir, g) = tmp("bomb");
        let bomb = eocd_bomb(50_000, 200, 50_001);
        for name in ["b.xlsx", "b.xlsb", "b.ods", "b.weird"] {
            let path = write(&dir, name, &bomb);
            for err in [
                xlsx_info(&g, &path).unwrap_err(),
                xlsx_read(&g, &path, None, None).unwrap_err(),
                xlsx_query(&g, &path, None, "x", None, None).unwrap_err(),
            ] {
                assert_eq!(err.0.code, ErrorCode::XlsxParseError, "{name}");
                assert!(err.0.message.contains("entry limit"), "{}", err.0.message);
            }
        }
    }

    #[test]
    fn a_part_inflating_past_the_caps_is_refused_before_the_library_reads_it() {
        let (dir, _) = tmp("inflate");
        let bytes = zip_parts(
            &[
                ("xl/workbook.xml", b"<workbook/>".to_vec()),
                ("xl/media/big.bin", vec![b' '; 3 << 20]),
            ],
            false,
        );
        let path = dir.0.join("big.xlsx");
        fs::write(&path, &bytes).unwrap();
        let caps = |part, total, open| {
            let bytes = Bytes(Arc::new(fs::read(&path).unwrap()));
            inspect_zip(&bytes, "big.xlsx", false, (part, total, open)).map(|_| ())
        };
        let err = caps(2 << 20, 64 << 20, 64 << 20).unwrap_err();
        assert!(
            err.0.message.contains("inflates to more than 2 MiB"),
            "{}",
            err.0.message
        );
        let err = caps(64 << 20, 2 << 20, 64 << 20).unwrap_err();
        assert!(err.0.message.contains("in total"), "{}", err.0.message);
        assert!(caps(4 << 20, 64 << 20, 64 << 20).is_ok());
        // The open-time parts have their own (smaller) cap.
        let bytes = zip_parts(
            &[
                ("xl/workbook.xml", b"<workbook/>".to_vec()),
                (
                    "xl/sharedStrings.xml",
                    format!("<sst>{}</sst>", "<si><t>a</t></si>".repeat(200_000)).into_bytes(),
                ),
            ],
            false,
        );
        fs::write(&path, &bytes).unwrap();
        let err = caps(64 << 20, 64 << 20, 1 << 20).unwrap_err();
        assert!(
            err.0.message.contains("shared strings"),
            "{}",
            err.0.message
        );
    }

    #[test]
    fn binary_record_lengths_are_measured_across_chunks() {
        // type 0x10 (1 byte), length 3; type 0x81 0x01 (2 bytes), length
        // 0x80 0x80 0x02 (= 32 768); then a zero-length record.
        let mut data = vec![0x10, 3, 1, 2, 3, 0x81, 0x01, 0x80, 0x80, 0x02];
        data.extend(std::iter::repeat_n(0u8, 32_768));
        data.extend_from_slice(&[0x10, 0]);
        let mut largest = 0;
        let mut r = BinRecords::default();
        for chunk in data.chunks(7) {
            r.feed(chunk, &mut largest);
        }
        assert_eq!(largest, 32_768);
        assert!(r.state == BinState::Type1);
        assert_eq!(r.overlong(), None);
        // A claim longer than the rest of the input: not a record (it does not
        // count as the largest), reported as overlong.
        let mut largest = 0;
        let mut r = BinRecords::default();
        r.feed(
            &[0x10, 3, 1, 2, 3, 0x10, 0xFF, 0xFF, 0x7F, 1, 2],
            &mut largest,
        );
        assert_eq!(largest, 3);
        assert_eq!(r.overlong(), Some((1 << 21) - 1));
        // A binary workbook holding a 5 MiB record is refused by the preflight.
        let (dir, g) = tmp("xlsbrec");
        let path = write(
            &dir,
            "big.xlsb",
            &zip_parts(&[("xl/workbook.bin", record_of(5 << 20, true))], false),
        );
        let err = xlsx_info(&g, &path).unwrap_err();
        assert!(
            err.0.message.contains("single value larger than 4 MiB"),
            "{}",
            err.0.message
        );
    }

    /// One binary record (type 0x0183) claiming `len` bytes, with its body when
    /// `body`, else just the header.
    fn record_of(len: u32, body: bool) -> Vec<u8> {
        let mut r = vec![
            0x83,
            0x01,
            (len & 0x7F) as u8 | 0x80,
            ((len >> 7) & 0x7F) as u8 | 0x80,
            ((len >> 14) & 0x7F) as u8 | 0x80,
            ((len >> 21) & 0x7F) as u8,
        ];
        if body {
            r.resize(r.len() + len as usize, 0);
        }
        r
    }

    // ── N1 + N2: legacy formats are off unless enabled ──

    #[test]
    fn legacy_content_is_refused_by_content_without_reaching_the_library() {
        let (dir, g) = tmp("legacy");
        let xls = xls_512();
        let ods_bomb = ods("1000000000", "");
        assert_eq!(xls.len(), 512);
        assert!(ods_bomb.len() < 2_000, "{} bytes", ods_bomb.len());
        let cases: [(&str, &[u8]); 6] = [
            ("evil.xls", &xls),
            ("evil.xlsx", &xls),
            ("evil.ods", &ods_bomb),
            ("evil.dat", &ods_bomb),
            ("evil.xlsx", &ods_bomb),
            ("evil", &ods_bomb),
        ];
        for (name, bytes) in cases {
            let path = write(&dir, name, bytes);
            let t = Instant::now();
            for err in [
                xlsx_info(&g, &path).unwrap_err(),
                xlsx_read(&g, &path, None, None).unwrap_err(),
                xlsx_query(&g, &path, None, "1", None, None).unwrap_err(),
            ] {
                assert_eq!(
                    err.0.code,
                    ErrorCode::FormatDisabled,
                    "{name}: {}",
                    err.0.message
                );
                assert!(err.0.message.contains("switched off"), "{}", err.0.message);
                assert!(err
                    .0
                    .suggestion
                    .contains("allow_legacy_spreadsheets = true"));
                assert!(err.0.suggestion.contains(".xlsx"));
            }
            // (Refused from a few header bytes / the entry names: no library call.)
            assert!(t.elapsed() < Duration::from_secs(5), "{name}");
        }
    }

    #[test]
    fn ordinary_legacy_workbooks_need_the_key() {
        let (dir, g) = tmp("legacyok");
        let xls = write(&dir, "tiny.xls", &fixture("tiny.xls"));
        let ods_ok = write(&dir, "small.ods", &ods("2", ""));
        for p in [&xls, &ods_ok] {
            assert_eq!(
                xlsx_info(&g, p).unwrap_err().0.code,
                ErrorCode::FormatDisabled
            );
        }
        let on = g.clone().with_allow_legacy_spreadsheets(true);
        let v = xlsx_info(&on, &xls).unwrap();
        assert_eq!(v["sheets"][0]["name"], "Data");
        assert_eq!(v["sheets"][0]["rows"], 6);
        let v = xlsx_read(&on, &xls, None, Some("A1:C3".into())).unwrap();
        assert_eq!(v["headers"], json!(["Name", "Qty", "Ok"]));
        assert_eq!(v["rows"][0], json!(["apple", 3.0, true]));
        let v = xlsx_read(&on, &ods_ok, None, None).unwrap();
        assert_eq!(v["headers"], json!(["1.0", "1.0"]));
        let v = xlsx_query(&on, &ods_ok, None, "1", None, None).unwrap();
        assert_eq!(v["total_matches"], 2);
    }

    #[test]
    fn a_workbook_under_any_extension_reads_and_junk_is_not_a_spreadsheet() {
        let (dir, g) = tmp("ext");
        let cells = format!(r#"<row r="1">{}{}</row>"#, cell("A1", 1), cell("B1", 2));
        for name in ["ok.dat", "ok", "ok.xls"] {
            let path = write(&dir, name, &one_sheet(&cells));
            assert_eq!(
                xlsx_info(&g, &path).unwrap()["sheets"][0]["columns"],
                2,
                "{name}"
            );
        }
        let path = write(&dir, "text.xlsx", b"just some text, not a workbook");
        let err = xlsx_info(&g, &path).unwrap_err();
        assert_eq!(err.0.code, ErrorCode::XlsxParseError);
        assert!(
            err.0
                .message
                .contains("not a spreadsheet this tool can read"),
            "{}",
            err.0.message
        );
        let path = write(
            &dir,
            "zip.xlsx",
            &zip_parts(&[("hello.txt", b"hi".to_vec())], false),
        );
        assert!(xlsx_info(&g, &path)
            .unwrap_err()
            .0
            .message
            .contains("not a spreadsheet"));
    }

    // ── N3 + N4: modern workbooks, one streaming pass ──

    #[test]
    fn a_huge_shared_string_is_refused_by_the_preflight() {
        // The 9.5 KB variant of the reviewer's file (an 8 MiB string used by 40
        // cells: 320 MiB once cloned per cell by the dense grid).
        let (dir, g) = tmp("sst");
        let bytes = sst_bomb(8, 40);
        assert!(bytes.len() < 20_000, "{} bytes", bytes.len());
        let path = write(&dir, "sst.xlsx", &bytes);
        let err = xlsx_info(&g, &path).unwrap_err();
        assert!(
            err.0.message.contains("single value larger than 4 MiB"),
            "{}",
            err.0.message
        );
        // A string just under the cap is fine and is never cloned per cell.
        let bytes = sst_bomb(3, 40);
        let path = write(&dir, "ok.xlsx", &bytes);
        let v = xlsx_info(&g, &path).unwrap();
        assert_eq!(v["sheets"][0]["columns"], 40);
    }

    #[test]
    fn many_sheet_entries_pointing_at_one_part_are_measured_once() {
        let (dir, g) = tmp("many");
        let path = write(&dir, "many.xlsx", &many_sheet_entries(20, 30));
        SCANS.with(|n| n.set(0));
        let v = xlsx_info(&g, &path).unwrap();
        assert_eq!(SCANS.with(|n| n.get()), 1, "one part, one scan");
        let sheets = v["sheets"].as_array().unwrap();
        assert_eq!(sheets.len(), 20);
        for s in sheets {
            assert_eq!(
                (s["rows"].as_u64(), s["columns"].as_u64()),
                (Some(30), Some(30))
            );
        }
    }

    #[test]
    fn xlsx_info_lists_names_only_when_time_runs_out_and_caps_the_list() {
        let (dir, g) = tmp("deadline");
        let sheets: Vec<(&str, String)> = vec![("A", cell("A1", 1)), ("B", cell("B2", 2))];
        let path = write(&dir, "two.xlsx", &workbook_with(&sheets, &[], None));
        let v = info_impl(&g, &path, expired()).unwrap();
        assert_eq!(v["incomplete"], true);
        assert!(v["note"].as_str().unwrap().len() < 80);
        assert_eq!(v["sheets"], json!([{ "name": "A" }, { "name": "B" }]));
        // 600 entries: 500 listed, sheets_total says how many there are.
        let path = write(&dir, "lots.xlsx", &many_sheet_entries(600, 2));
        let v = xlsx_info(&g, &path).unwrap();
        assert_eq!(v["sheets"].as_array().unwrap().len(), MAX_LISTED_SHEETS);
        assert_eq!(v["sheets_total"], 600);
    }

    #[test]
    fn reading_or_querying_past_the_deadline_is_a_resource_error() {
        let (dir, g) = tmp("deadline2");
        // 65 536 cells, so the scan reaches its first deadline check.
        let row: String = (0..256).map(|c| format!("<c><v>{c}</v></c>")).collect();
        let rows: String = (0..256).map(|_| format!("<row>{row}</row>")).collect();
        let path = write(&dir, "big.xlsx", &one_sheet(&rows));
        let err = read_impl(&g, &path, None, None, expired()).unwrap_err();
        assert_eq!(err.0.code, ErrorCode::ResourceLimit);
        assert!(
            err.0.message.contains("too large to scan"),
            "{}",
            err.0.message
        );
        let err = query_impl(&g, &path, None, "zzz", None, None, expired()).unwrap_err();
        assert_eq!(err.0.code, ErrorCode::ResourceLimit);
        // With time left the same sheet reads fine (default window 50 x 26).
        let v = xlsx_read(&g, &path, None, None).unwrap();
        assert_eq!(v["headers"].as_array().unwrap().len(), 26);
        assert_eq!(v["rows"].as_array().unwrap().len(), 49);
    }

    #[test]
    fn coordinates_are_excels_whatever_the_first_used_cell() {
        let (dir, g) = tmp("coords");
        let cells = format!(
            r#"<row r="5">{}{}</row><row r="6">{}{}</row>"#,
            cell("C5", 1),
            cell("D5", 2),
            cell("C6", 3),
            cell("D6", 4)
        );
        let path = write(&dir, "c5.xlsx", &one_sheet(&cells));
        let v = xlsx_info(&g, &path).unwrap();
        assert_eq!(v["sheets"][0]["start"], "C5");
        assert_eq!(
            (
                v["sheets"][0]["rows"].as_u64(),
                v["sheets"][0]["columns"].as_u64()
            ),
            (Some(2), Some(2))
        );
        let v = xlsx_read(&g, &path, None, Some("C5:D6".into())).unwrap();
        assert_eq!(v["headers"], json!(["1.0", "2.0"]));
        assert_eq!(v["rows"], json!([[3.0, 4.0]]));
        // A window beyond the data is clamped to it: no rows or columns of nulls.
        let v = xlsx_read(&g, &path, None, Some("A1:Z100".into())).unwrap();
        assert_eq!(v["headers"], json!(["1.0", "2.0"]));
        assert_eq!(v["dimensions"], json!({"rows": 1, "columns": 2}));
        // A window outside the data is empty.
        let v = xlsx_read(&g, &path, None, Some("F10:G12".into())).unwrap();
        assert_eq!(v["headers"], json!([]));
        // The default window starts at the used range.
        let v = xlsx_read(&g, &path, None, None).unwrap();
        assert_eq!(v["headers"], json!(["1.0", "2.0"]));
        // Query reports real cell names.
        let v = xlsx_query(&g, &path, None, "4", None, None).unwrap();
        assert_eq!(v["matches"][0]["cell"], "D6");
        assert_eq!(v["matches"][0]["row"], 6);
        assert_eq!(v["matches"][0]["column"], 4);
        assert_eq!(v["matches"][0]["row_data"], json!([3.0, 4.0]));
    }

    #[test]
    fn a_whole_grid_window_on_a_tiny_workbook_is_clamped_before_anything_is_allocated() {
        // The incident input: A1:XFD1048576 on data in B2:C3. Only the cells that
        // exist are kept while streaming; the window is clamped to the used range
        // before the reply is built (see tests/resource_bounds.rs for the heap).
        let (dir, g) = tmp("wholegrid");
        let cells = format!(
            r#"<row r="2">{}{}</row><row r="3">{}{}</row>"#,
            cell("B2", 1),
            cell("C2", 2),
            cell("B3", 3),
            cell("C3", 4)
        );
        let path = write(&dir, "tiny.xlsx", &one_sheet(&cells));
        let t = Instant::now();
        let v = xlsx_read(&g, &path, None, Some("A1:XFD1048576".into())).unwrap();
        assert!(t.elapsed() < Duration::from_secs(5));
        assert_eq!(v["headers"], json!(["1.0", "2.0"]));
        assert_eq!(v["rows"], json!([[3.0, 4.0]]));
        assert_eq!(v["dimensions"], json!({"rows": 1, "columns": 2}));
    }

    #[test]
    fn a_window_over_a_hundred_thousand_cells_is_refused() {
        let (dir, g) = tmp("window");
        // A1 and XFD1048576: the part-3 grid asked for 17 billion cells.
        let cells = format!(
            r#"<row r="1">{}</row><row r="1048576">{}</row>"#,
            cell("A1", 1),
            cell("XFD1048576", 2)
        );
        let path = write(&dir, "corner.xlsx", &one_sheet(&cells));
        // The overview and the default window are fine now: nothing dense is built.
        let v = xlsx_info(&g, &path).unwrap();
        assert_eq!(v["sheets"][0]["rows"], 1_048_576);
        assert_eq!(v["sheets"][0]["columns"], 16_384);
        let v = xlsx_read(&g, &path, None, None).unwrap();
        assert_eq!(v["headers"].as_array().unwrap().len(), 26);
        let v = xlsx_query(&g, &path, None, "2", None, None).unwrap();
        // row_data would be 16 384 wide: within the cap for one match.
        assert_eq!(v["total_matches"], 1);
        // A caller-supplied whole-grid window is refused, not allocated.
        let err = xlsx_read(&g, &path, None, Some("A1:XFD1048576".into())).unwrap_err();
        assert_eq!(err.0.code, ErrorCode::ResourceLimit);
        assert!(
            err.0.suggestion.contains("smaller range"),
            "{}",
            err.0.suggestion
        );
    }

    #[test]
    fn the_keeper_counts_cells_and_text() {
        let mut k = Keeper {
            window: Some(Rect {
                r0: 0,
                c0: 0,
                r1: 1_000,
                c1: 1_000,
            }),
            kept: BTreeMap::new(),
            text: 0,
            used: Used::default(),
            corner: None,
        };
        let big = "x".repeat(4 << 20);
        for c in 0..4 {
            assert!(k.add(0, c, Val::Str(Cow::Owned(big.clone()))).is_ok());
        }
        // The fifth 4 MiB string passes 16 MiB of kept text.
        assert!(matches!(
            k.add(0, 4, Val::Str(Cow::Owned(big.clone()))),
            Err(ScanError::Tool(_))
        ));
        // The default window keeps at most 50 x 26 cells, whatever streams by.
        let mut k = Keeper {
            window: None,
            kept: BTreeMap::new(),
            text: 0,
            used: Used::default(),
            corner: None,
        };
        for r in 0..200 {
            for c in 0..100 {
                assert!(k.add(r, c, Val::Int(1)).is_ok());
            }
        }
        assert_eq!(k.kept.len(), 50 * 26);
        // ... including when the corner moves up/left afterwards.
        assert!(k.add(0, 0, Val::Int(2)).is_ok());
        assert!(k.kept.len() <= 50 * 26);
    }

    #[test]
    fn query_clamps_max_results_and_never_matches_empty_cells() {
        let (dir, g) = tmp("query");
        let rows: String = (1..=1_200)
            .map(|r| {
                format!(
                    r#"<row r="{r}">{}{}</row>"#,
                    cell(&format!("A{r}"), r),
                    cell(&format!("C{r}"), 7)
                )
            })
            .collect();
        let path = write(&dir, "q.xlsx", &one_sheet(&rows));
        let v = xlsx_query(&g, &path, None, "7", None, Some(0)).unwrap();
        assert_eq!(v["total_matches"], 1, "0 clamps to 1");
        let v = xlsx_query(&g, &path, None, "7", None, Some(5_000)).unwrap();
        assert_eq!(v["total_matches"], 1_000, "clamped to 1000");
        assert_eq!(v["truncated"], true);
        // An empty pattern matches every non-empty cell, never the gap in column B.
        let v = xlsx_query(&g, &path, None, "", None, Some(3)).unwrap();
        let cells: Vec<&str> = v["matches"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["cell"].as_str().unwrap())
            .collect();
        assert_eq!(cells, ["A1", "C1", "A2"]);
        assert_eq!(v["matches"][0]["row_data"], json!([1.0, null, 7.0]));
    }

    // ── N3 / ordinary files: byte-identical to the part-3 grid code ──

    fn styles_with_date() -> String {
        format!(
            r#"<?xml version="1.0"?><styleSheet xmlns="{SML}"><cellXfs count="2"><xf numFmtId="0"/><xf numFmtId="14" applyNumberFormat="1"/></cellXfs></styleSheet>"#
        )
    }

    fn ordinary_xlsx() -> Vec<u8> {
        let data = [
            r#"<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c><c r="C1" t="s"><v>2</v></c><c r="D1" t="s"><v>3</v></c><c r="E1" t="s"><v>4</v></c></row>"#,
            r#"<row r="2"><c r="A2" t="s"><v>5</v></c><c r="B2"><v>3</v></c><c r="C2" t="b"><v>1</v></c><c r="D2" s="1"><v>45000</v></c><c r="E2"><f>B2*2</f><v>6</v></c></row>"#,
            r#"<row r="3"><c r="A3" t="inlineStr"><is><t>inline &amp; text</t></is></c><c r="B3"><v>2.5</v></c><c r="D3" t="e"><v>#DIV/0!</v></c><c r="E3"><f>B3+1</f><v>3.5</v></c></row>"#,
            r#"<row r="5"><c r="A5" t="s"><v>6</v></c><c r="C5" t="str"><f>"x"&amp;"y"</f><v>xy</v></c></row>"#,
        ]
        .concat();
        let second = r#"<row r="1"><c r="A1" t="s"><v>7</v></c></row><row r="2"><c r="A2"><v>1</v></c><c r="B2"><v>2</v></c></row>"#.to_string();
        workbook_with(
            &[("Data", data), ("Second", second), ("Empty", String::new())],
            &["Name", "Qty", "Ok", "When", "Calc", "apple", "pear", "x"],
            Some(&styles_with_date()),
        )
    }

    fn assert_same(label: &str, new: Value, old: Value) {
        assert_eq!(
            serde_json::to_string(&new).unwrap(),
            serde_json::to_string(&old).unwrap(),
            "{label}"
        );
    }

    #[test]
    fn ordinary_workbooks_give_byte_identical_replies() {
        let (dir, g) = tmp("oracle");
        let files = [
            ("built.xlsx", ordinary_xlsx()),
            ("tiny.xlsx", fixture("tiny.xlsx")),
            ("tiny.xlsb", fixture("tiny.xlsb")),
        ];
        for (name, bytes) in files {
            let path = write(&dir, name, &bytes);
            let p = Path::new(&path);
            assert_same(
                &format!("{name} info"),
                xlsx_info(&g, &path).unwrap(),
                oracle::info(p),
            );
            let names = oracle::info(p)["sheets"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| s["name"].as_str().unwrap().to_string())
                .collect::<Vec<_>>();
            for sheet in names.iter().filter(|n| *n != "Empty") {
                let s = Some(sheet.clone());
                assert_same(
                    &format!("{name}/{sheet} read"),
                    xlsx_read(&g, &path, s.clone(), None).unwrap(),
                    oracle::read(p, s.clone(), None),
                );
                for range in ["A1:B2", "A1:E5", "B2:C3", "A2:A5"] {
                    let used_ok = oracle::info(p)["sheets"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .find(|x| x["name"] == sheet.as_str())
                        .map(|x| {
                            let (_, _, er, ec) = parse_excel_range(range).unwrap();
                            (er as u64) < x["rows"].as_u64().unwrap()
                                && (ec as u64) < x["columns"].as_u64().unwrap()
                        })
                        .unwrap();
                    if used_ok {
                        assert_same(
                            &format!("{name}/{sheet} read {range}"),
                            xlsx_read(&g, &path, s.clone(), Some(range.into())).unwrap(),
                            oracle::read(p, s.clone(), Some(range)),
                        );
                    }
                }
                for (pattern, regex) in [("a", false), ("3", false), ("^\\d", true), ("p", false)] {
                    for max in [1u32, 50] {
                        assert_same(
                            &format!("{name}/{sheet} query {pattern}/{max}"),
                            xlsx_query(&g, &path, s.clone(), pattern, Some(regex), Some(max))
                                .unwrap(),
                            oracle::query(p, s.clone(), pattern, regex, max as usize),
                        );
                    }
                }
            }
        }
    }

    // ── One read of the file (part 5, S2) ──

    fn opens() -> usize {
        crate::pathguard::OPENS.with(|n| n.get())
    }

    fn reset_opens() {
        crate::pathguard::OPENS.with(|n| n.set(0));
    }

    /// Replace the file right after the single read.
    fn swap_after_read(path: &str, bytes: Vec<u8>) {
        let path = path.to_string();
        AFTER_READ.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || fs::write(&path, bytes).unwrap()));
        });
    }

    #[test]
    fn each_spreadsheet_call_opens_the_file_once_and_a_later_swap_changes_nothing() {
        let (dir, g) = tmp("once");
        let original = one_sheet(&format!(
            "<row r=\"1\">{}{}</row>",
            cell("A1", 1),
            cell("B1", 2)
        ));
        let other = one_sheet(&format!("<row r=\"1\">{}</row>", cell("C3", 9)));
        let path = write(&dir, "t.xlsx", &original);
        type Call<'a> = Box<dyn Fn() -> SurgicalResult<Value> + 'a>;
        let calls: Vec<(&str, Call)> = vec![
            ("info", Box::new(|| xlsx_info(&g, &path))),
            ("read", Box::new(|| xlsx_read(&g, &path, None, None))),
            (
                "query",
                Box::new(|| xlsx_query(&g, &path, None, "1", None, None)),
            ),
        ];
        for (label, call) in &calls {
            fs::write(&path, &original).unwrap();
            reset_opens();
            let plain = call().unwrap();
            assert_eq!(opens(), 1, "{label}: the path is opened exactly once");
            // Replaced on disk right after the read: the reply is the original's.
            reset_opens();
            swap_after_read(&path, other.clone());
            let swapped = call().unwrap();
            assert_eq!(opens(), 1, "{label}");
            assert_eq!(
                fs::read(&path).unwrap(),
                other,
                "{label}: the swap happened"
            );
            assert_eq!(swapped, plain, "{label}");
        }
        // A refusal opens it once too (no second look at the disk).
        let junk = write(&dir, "junk.xlsx", b"not a spreadsheet");
        reset_opens();
        assert!(xlsx_info(&g, &junk).is_err());
        assert_eq!(opens(), 1);
        // The same for a legacy workbook (key on): read once, swap ignored.
        let legacy = PathGuard::new(&[dir.0.to_string_lossy().to_string()], false, 50 << 20)
            .unwrap()
            .with_allow_legacy_spreadsheets(true);
        let xls = write(&dir, "t.xls", &fixture("tiny.xls"));
        let plain = xlsx_read(&legacy, &xls, None, None).unwrap();
        reset_opens();
        swap_after_read(&xls, original.clone());
        assert_eq!(xlsx_read(&legacy, &xls, None, None).unwrap(), plain);
        assert_eq!(opens(), 1);
    }

    #[test]
    fn the_size_limit_is_checked_on_the_handle_that_is_read() {
        let (dir, _) = tmp("limit");
        let bytes = one_sheet(&cell("A1", 1));
        let path = write(&dir, "t.xlsx", &bytes);
        let small = PathGuard::new(
            &[dir.0.to_string_lossy().to_string()],
            false,
            bytes.len() as u64 - 1,
        )
        .unwrap();
        reset_opens();
        let err = xlsx_info(&small, &path).unwrap_err();
        assert_eq!(err.0.code, ErrorCode::FileTooLarge);
        assert_eq!(opens(), 1);
        // xlsx_info reports the size of what it read.
        let (_d, g) = tmp("limit2");
        let path = write(&_d, "t.xlsx", &bytes);
        let v = xlsx_info(&g, &path).unwrap();
        assert_eq!(v["file_size_bytes"], bytes.len() as u64);
    }

    #[test]
    fn hostile_container_header_bytes_inside_a_workbook_are_never_parsed_as_one() {
        // The first zip entry's name sits at offset 30 of the file, so it can
        // carry the old-container header fields (sector size, table counts and
        // the sector list) at exactly the offsets that reader uses. Bytes 0..8
        // are the zip signature, so the reader's signature check
        // (calamine-0.26.1/src/cfb.rs:174-180) refuses before it allocates.
        let base = one_sheet(&format!("<row r=\"1\">{}</row>", cell("A1", 7)));
        let placeholder = "x".repeat(512 - 30);
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let o = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        w.start_file(placeholder.as_str(), o).unwrap();
        w.write_all(b"-").unwrap();
        let mut src = zip::ZipArchive::new(Cursor::new(base)).unwrap();
        for i in 0..src.len() {
            w.raw_copy_file(src.by_index_raw(i).unwrap()).unwrap();
        }
        let mut bytes = w.finish().unwrap().into_inner();
        let hostile = xls_512();
        assert_eq!(&bytes[30..512], placeholder.as_bytes());
        bytes[30..512].copy_from_slice(&hostile[30..512]);
        assert_eq!(&bytes[..4], b"PK\x03\x04");
        assert_eq!(&bytes[30..512], &hostile[30..512]);
        let (dir, g) = tmp("cfbname");
        let path = write(&dir, "h.xlsx", &bytes);
        let v = xlsx_read(&g, &path, Some("S".into()), None).unwrap();
        assert_eq!(v["rows"], json!([]), "{v}");
        assert_eq!(v["headers"], json!(["7.0"]), "{v}");
        assert!(xlsx_info(&g, &path).is_ok());
        assert!(
            xlsx_query(&g, &path, None, "7", None, None).unwrap()["matches"]
                .as_array()
                .is_some_and(|m| m.len() == 1)
        );
    }

    // ── Cells off the grid (part 5, S1) ──

    fn assert_off_grid(label: &str, r: SurgicalResult<Value>) {
        let err = r.expect_err(label);
        assert_eq!(err.0.code, ErrorCode::XlsxParseError, "{label}");
        assert!(
            err.0
                .message
                .contains("a cell lies outside the spreadsheet grid"),
            "{label}: {}",
            err.0.message
        );
    }

    #[test]
    fn a_cell_outside_the_grid_makes_the_sheet_malformed_for_every_tool_and_reader() {
        let (dir, g) = tmp("offgrid");
        // The reviewer's file: A1 (a shared string) and ZZZZZZ1 (column 321 272 405).
        let wide = workbook_with(
            &[(
                "S",
                r#"<row r="1"><c r="A1" t="s"><v>0</v></c><c r="ZZZZZZ1"><v>1</v></c></row>"#
                    .into(),
            )],
            &["x"],
            None,
        );
        let tall = one_sheet(&format!(
            r#"<row r="1048577">{}</row>"#,
            cell("A1048577", 1)
        ));
        let cases = [
            ("wide.xlsx", wide),
            ("tall.xlsx", tall),
            ("wide.xlsb", xlsb_moved(None, Some(321_272_404))),
            ("widest.xlsb", xlsb_moved(None, Some(u32::MAX))),
            ("tall.xlsb", xlsb_moved(Some(MAX_ROWS), None)),
        ];
        for (name, bytes) in cases {
            let path = write(&dir, name, &bytes);
            let t = Instant::now();
            assert_off_grid(name, xlsx_info(&g, &path));
            assert_off_grid(name, xlsx_read(&g, &path, None, None));
            assert_off_grid(name, xlsx_read(&g, &path, None, Some("A1:B2".into())));
            assert_off_grid(name, xlsx_query(&g, &path, None, "x", None, None));
            assert!(
                t.elapsed() < Duration::from_secs(2),
                "{name}: {:?}",
                t.elapsed()
            );
        }
        // The legacy readers too (key on): 16 385 cells in one OpenDocument row.
        let legacy = PathGuard::new(&[dir.0.to_string_lossy().to_string()], false, 50 << 20)
            .unwrap()
            .with_allow_legacy_spreadsheets(true);
        let path = write(&dir, "wide.ods", &ods("16385", ""));
        assert_off_grid("ods", xlsx_read(&legacy, &path, None, None));
        assert_off_grid("ods", xlsx_query(&legacy, &path, None, "1", None, None));
        // ... and 16 384 is the whole grid width, which reads.
        let path = write(&dir, "full.ods", &ods("16384", ""));
        let v = xlsx_info(&legacy, &path).unwrap();
        assert_eq!(v["sheets"][0]["columns"], 16_384);
        // A binary row header past row 1 048 577 makes the library itself end
        // the sheet there (calamine-0.26.1/src/xlsb/cells_reader.rs:138): no
        // cell is seen at all, so nothing is sized by it.
        let path = write(&dir, "tallest.xlsb", &xlsb_moved(Some(u32::MAX), None));
        assert_eq!(xlsx_info(&g, &path).unwrap()["sheets"][0]["rows"], 0);
        // An xlsb moved inside the grid still reads.
        let path = write(&dir, "moved.xlsb", &xlsb_moved(Some(5), Some(16_383)));
        assert!(xlsx_info(&g, &path).is_ok());
    }

    #[test]
    fn a_cell_at_the_last_row_and_column_still_reads() {
        let (dir, g) = tmp("lastcell");
        let rows = format!(
            r#"<row r="1">{}</row><row r="1048576">{}</row>"#,
            cell("A1", 1),
            cell("XFD1048576", 2)
        );
        let path = write(&dir, "corner.xlsx", &one_sheet(&rows));
        let v = xlsx_info(&g, &path).unwrap();
        assert_eq!(v["sheets"][0]["rows"], 1_048_576);
        assert_eq!(v["sheets"][0]["columns"], 16_384);
        let v = xlsx_read(&g, &path, None, Some("XFC1048575:XFD1048576".into())).unwrap();
        assert_eq!(v["rows"], json!([[null, 2.0]]));
        let v = xlsx_query(&g, &path, None, "2", None, None).unwrap();
        assert_eq!(v["matches"][0]["cell"], "XFD1048576");
        assert_eq!(v["matches"][0]["row"], 1_048_576);
        assert_eq!(v["matches"][0]["column"], 16_384);
        let row_data = v["matches"][0]["row_data"].as_array().unwrap();
        assert_eq!(row_data.len(), 16_384);
        assert_eq!(row_data[16_383], json!(2.0));
        // The default window (first 50 x 26 of the used range) is unaffected.
        let v = xlsx_read(&g, &path, None, None).unwrap();
        assert_eq!(v["headers"].as_array().unwrap().len(), 26);
    }

    #[test]
    fn query_keeps_only_as_many_full_width_rows_as_fit_the_window_cap() {
        let (dir, g) = tmp("qwidth");
        // The used range is 16 384 columns wide; 20 rows match.
        let mut rows = format!(r#"<row r="1">{}{}</row>"#, cell("A1", 1), cell("XFD1", 5));
        for r in 2..=20 {
            rows.push_str(&format!(
                r#"<row r="{r}">{}</row>"#,
                cell(&format!("A{r}"), 1)
            ));
        }
        let path = write(&dir, "wide.xlsx", &one_sheet(&rows));
        let v = xlsx_query(&g, &path, None, "1", None, Some(1000)).unwrap();
        let fit = (MAX_WINDOW_CELLS / u64::from(MAX_COLUMNS)) as usize;
        assert_eq!(v["matches"].as_array().unwrap().len(), fit);
        assert_eq!(v["truncated"], true);
        assert_eq!(v["matches"][fit - 1]["row"], fit);
    }

    // ── The deadline counts text (part 5, S3) ──

    #[test]
    fn the_deadline_is_checked_by_the_text_a_scan_visits() {
        let (dir, g) = tmp("qdeadline");
        // The reviewer's shape: 6 000 cells that each point at one shared
        // string just under the 4 MiB value cap (24 GiB of text to examine).
        let big = "a".repeat((4 << 20) - 64);
        let row = r#"<row><c t="s"><v>0</v></c><c t="s"><v>0</v></c><c t="s"><v>0</v></c><c t="s"><v>0</v></c></row>"#;
        let body = row.repeat(1500);
        let path = write(
            &dir,
            "qd.xlsx",
            &workbook_with(&[("S", body)], &[&big], None),
        );
        drop(big);
        let limit = Duration::from_millis(600);
        for (label, pattern, regex) in [
            ("substring", "ab", false),
            ("regex", r"\p{L}{20}[0-9]", true),
        ] {
            DEADLINE_CHECKS.with(|n| n.set(0));
            let t = Instant::now();
            let err = query_impl(
                &g,
                &path,
                None,
                pattern,
                Some(regex),
                Some(1),
                Deadline::after(limit),
            )
            .unwrap_err();
            let elapsed = t.elapsed();
            assert_eq!(err.0.code, ErrorCode::ResourceLimit, "{label}");
            // Checked every 8 MiB of text (two of these cells), so far fewer
            // checks than cells, and the call ends soon after the deadline.
            let checks = DEADLINE_CHECKS.with(|n| n.get());
            eprintln!("deadline by text, {label}: {checks} checks, {elapsed:?}");
            assert!((1..3000).contains(&checks), "{label}: {checks} checks");
            assert!(
                elapsed < limit + Duration::from_secs(5),
                "{label}: {elapsed:?}"
            );
        }
        // xlsx_read and xlsx_info stop the same way.
        let err = read_impl(&g, &path, None, None, expired()).unwrap_err();
        assert_eq!(err.0.code, ErrorCode::ResourceLimit);
        let v = info_impl(&g, &path, Deadline::after(Duration::from_millis(1))).unwrap();
        assert_eq!(v["incomplete"], true);
    }

    // ── What the XML reader buffers as one value (part 5, S4) ──

    /// The measure of `xml`, fed in chunks of every size from 1 to 9 bytes and
    /// whole: all must agree.
    fn xml_measure(xml: &[u8]) -> u64 {
        let whole = {
            let mut largest = 0;
            XmlEvents::default().feed(xml, &mut largest);
            largest
        };
        for size in 1..10 {
            let mut largest = 0;
            let mut m = XmlEvents::default();
            for chunk in xml.chunks(size) {
                m.feed(chunk, &mut largest);
            }
            assert_eq!(largest, whole, "chunks of {size}");
        }
        whole
    }

    #[test]
    fn the_value_measure_follows_the_xml_reader() {
        // Text runs and tags, '>' in text included.
        assert_eq!(xml_measure(b"<a>hello</a>"), 5);
        assert_eq!(xml_measure(b"<a>aaa>bbb</a>"), 7);
        assert_eq!(xml_measure(br#"<c r="A1" s="1"/>"#), 17);
        // A start tag ends at the first '>' outside quotes.
        assert_eq!(xml_measure(br#"<c a="x<y>z<w>">t</c>"#), 16);
        // Each of these is one event, '<' and '>' inside or not.
        let inner = "x<y>z<".repeat(200);
        for (open, close) in [("<!--", "-->"), ("<![CDATA[", "]]>"), ("<?pi ", "?>")] {
            let x = format!("<a>{open}{inner}{close}tail</a>");
            let n = (open.len() + inner.len() + close.len()) as u64;
            assert_eq!(xml_measure(x.as_bytes()), n, "{open}");
        }
        // A comment's end needs '--' and five bytes after the '<' (as the reader).
        assert_eq!(xml_measure(b"<!--->abcdef-->x"), 15);
        assert_eq!(xml_measure(b"<!---->abcdefgh"), 8);
        // A document-type declaration counts to the end of the part.
        let x = format!(
            r#"<!DOCTYPE a [<!ENTITY e "v">]><a>{}</a>"#,
            "b".repeat(100)
        );
        assert_eq!(xml_measure(x.as_bytes()), x.len() as u64);
        // A cell value is every byte from <v> to </v>: the library joins its text
        // events, however they are split.
        let pieces = "aaaa<!---->".repeat(100);
        let x = format!("<c><v>{pieces}</v></c><c><v>1</v></c>");
        assert_eq!(xml_measure(x.as_bytes()), pieces.len() as u64 + 4);
        let x = format!("<c><x:v>{pieces}</x:v></c>");
        assert_eq!(xml_measure(x.as_bytes()), pieces.len() as u64 + 6);
        // `</v >` ends it (the reader trims the name); `</w:v>` does not.
        let x = format!("<v>a</w:v>{pieces}</v >tail");
        assert_eq!(xml_measure(x.as_bytes()), pieces.len() as u64 + 12);
        // An inline string; a <t> inside it runs to its own end tag, past </is>.
        let x = format!("<is><r><t>aa</t></r><t>b</is>{pieces}</t></is>zz");
        assert_eq!(xml_measure(x.as_bytes()), x.len() as u64 - 6);
        // A prefixed inline string never ends (the reader compares local name to
        // full name).
        let x = format!("<x:is>a</x:is>{pieces}");
        assert_eq!(xml_measure(x.as_bytes()), x.len() as u64 - 5);
        // An empty element opens nothing.
        let x = format!("<v/><is/>{}", "c".repeat(50));
        assert_eq!(xml_measure(x.as_bytes()), 50);
    }

    #[test]
    fn values_the_reader_buffers_whole_are_refused_past_the_cap_and_quickly() {
        let (dir, g) = tmp("measure");
        // The reviewer's shapes, at 5 MiB: a '<' every 1 MiB inside one event.
        let chunk = format!("{}<", "a".repeat((1 << 20) - 1));
        let body = chunk.repeat(5);
        let cell = r#"<row r="1"><c r="A1"><v>1</v></c></row>"#;
        let shapes = [
            ("comment", format!("<!--{body}-->{cell}")),
            ("cdata", format!("<![CDATA[{body}]]>{cell}")),
            ("pi", format!("<?x {body}?>{cell}")),
            ("doctype", format!("{cell}<!DOCTYPE{body}>")),
            (
                "value pieces",
                format!(
                    r#"<row r="1"><c r="A1" t="str"><v>{}</v></c></row>"#,
                    format!("{}<!---->", "a".repeat(1 << 20)).repeat(5)
                ),
            ),
            (
                "inline pieces",
                format!(
                    r#"<row r="1"><c r="A1" t="inlineStr"><is>{}</is></c></row>"#,
                    format!("<r><t>{}</t></r>", "a".repeat(1 << 20)).repeat(5)
                ),
            ),
        ];
        for (label, sheet) in shapes {
            let path = write(&dir, "m.xlsx", &one_sheet(&sheet));
            let t = Instant::now();
            for err in [
                xlsx_info(&g, &path).unwrap_err(),
                xlsx_read(&g, &path, None, None).unwrap_err(),
                xlsx_query(&g, &path, None, "a", None, None).unwrap_err(),
            ] {
                assert!(
                    err.0.message.contains("single value larger than 4 MiB"),
                    "{label}: {}",
                    err.0.message
                );
            }
            assert!(
                t.elapsed() < Duration::from_secs(10),
                "{label}: {:?}",
                t.elapsed()
            );
        }
        // Just under the cap reads.
        let under = "a".repeat((4 << 20) - 64);
        for (label, sheet) in [
            ("comment", format!("<!--{under}-->{cell}")),
            ("cdata", format!("<![CDATA[{under}]]>{cell}")),
        ] {
            let path = write(&dir, "u.xlsx", &one_sheet(&sheet));
            let v = xlsx_read(&g, &path, None, None).unwrap();
            assert_eq!(v["headers"], json!(["1.0"]), "{label}");
        }
    }

    // ── Only the parts the library parses are value-measured (part 6) ──

    /// `base` with the parts in `parts` added, or replacing those of the same
    /// name.
    fn with_parts(base: &[u8], parts: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let mut src = zip::ZipArchive::new(Cursor::new(base.to_vec())).unwrap();
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for i in 0..src.len() {
            let f = src.by_index_raw(i).unwrap();
            if !parts.iter().any(|(n, _)| *n == f.name()) {
                w.raw_copy_file(f).unwrap();
            }
        }
        let o = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for (n, d) in parts {
            w.start_file(*n, o).unwrap();
            w.write_all(d).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    /// The three tools' replies, `file_size_bytes` left out.
    fn replies(g: &PathGuard, path: &str) -> Vec<Value> {
        let mut info = xlsx_info(g, path).unwrap();
        info.as_object_mut().unwrap().remove("file_size_bytes");
        vec![
            info,
            xlsx_read(g, path, None, None).unwrap(),
            xlsx_read(g, path, Some("Second".into()), None).unwrap(),
            xlsx_query(g, path, None, "1", None, None).unwrap(),
        ]
    }

    #[test]
    fn parts_the_library_never_parses_are_not_value_measured() {
        let (dir, g) = tmp("falseref");
        // An old-format container with long 0xFF runs (a VBA project, an
        // embedded object), a printer-settings blob with an 0xFF run, 64 bytes
        // of 0xFF, and four bytes that read as a 2^22-byte record length.
        let mut ole = fixture("tiny.xls");
        ole.extend(std::iter::repeat_n(0xFF, 8192));
        let mut devmode: Vec<u8> = "Microsoft Print to PDF"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        devmode.resize(64, 0);
        devmode.extend_from_slice(&[0x01, 0x04, 0x00, 0x05, 0xDC, 0x00, 0x5C, 0x05]);
        devmode.extend_from_slice(&[0xFF; 32]);
        devmode.resize(1500, 0);
        let extras: Vec<(&str, Vec<u8>)> = vec![
            ("xl/vbaProject.bin", ole.clone()),
            ("xl/embeddings/oleObject1.bin", ole),
            ("xl/printerSettings/printerSettings1.bin", devmode),
            ("xl/embeddings/oleObject2.bin", vec![0xFF; 64]),
            ("xl/activeX/activeX1.bin", vec![0x80, 0x80, 0x80, 0x02]),
        ];
        for base_name in ["tiny.xlsx", "tiny.xlsb"] {
            let base = fixture(base_name);
            let plain = replies(&g, &write(&dir, base_name, &base));
            for extra in &extras {
                let path = write(
                    &dir,
                    base_name,
                    &with_parts(&base, std::slice::from_ref(extra)),
                );
                assert_eq!(replies(&g, &path), plain, "{base_name} + {}", extra.0);
            }
            let path = write(&dir, base_name, &with_parts(&base, &extras));
            assert_eq!(replies(&g, &path), plain, "{base_name} + all");
        }
    }

    #[test]
    fn the_parts_the_library_parses_are_still_value_measured() {
        let (dir, g) = tmp("stillmeasured");
        let refused = |path: &str| {
            let err = xlsx_info(&g, path).unwrap_err();
            assert!(
                err.0.message.contains("single value larger than 4 MiB"),
                "{path}: {}",
                err.0.message
            );
        };
        // A real .xlsb sheet part holding a 5 MiB record (that fits the part).
        let xlsb = with_parts(
            &fixture("tiny.xlsb"),
            &[("xl/worksheets/sheet1.bin", record_of(5 << 20, true))],
        );
        refused(&write(&dir, "rec.xlsb", &xlsb));
        // A real .xlsx sheet part with a 5 MiB value.
        let sheet = format!(
            r#"<?xml version="1.0"?><worksheet xmlns="{SML}"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>{}</t></is></c></row></sheetData></worksheet>"#,
            "a".repeat(5 << 20)
        );
        let xlsx = with_parts(
            &fixture("tiny.xlsx"),
            &[("xl/worksheets/sheet1.xml", sheet.clone().into_bytes())],
        );
        refused(&write(&dir, "val.xlsx", &xlsx));
        // A sheet named by an absolute, differently-cased target, in a part
        // with an unusual name and extension, is measured too.
        let rels = format!(
            r#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="{RELNS}/worksheet" Target="/XL/Worksheets/Odd.BIN"/></Relationships>"#
        );
        let odd = zip_parts(
            &[
                (
                    "xl/workbook.xml",
                    format!(r#"<?xml version="1.0"?><workbook xmlns="{SML}" xmlns:r="{RELNS}"><sheets><sheet name="S" sheetId="1" r:id="rId1"/></sheets></workbook>"#).into_bytes(),
                ),
                ("xl/_rels/workbook.xml.rels", rels.into_bytes()),
                ("xl/worksheets/odd.bin", sheet.into_bytes()),
            ],
            false,
        );
        refused(&write(&dir, "odd.xlsx", &odd));
        // ... and so is a part in a sheet folder that no relationship names
        // (part 8: sheet parts are found by folder, not by the relationships).
        let unnamed = with_parts(
            &fixture("tiny.xlsx"),
            &[("xl/worksheets/odd.bin", vec![b'a'; 5 << 20])],
        );
        refused(&write(&dir, "unnamed.xlsx", &unnamed));
        // A part outside the sheet folders is not measured.
        let elsewhere = with_parts(
            &fixture("tiny.xlsx"),
            &[("xl/customXml/item1.xml", vec![b'a'; 5 << 20])],
        );
        assert!(xlsx_info(&g, &write(&dir, "elsewhere.xlsx", &elsewhere)).is_ok());
    }

    #[test]
    fn a_sheet_is_measured_whatever_its_relationships_part_holds() {
        // The reviewer's round-5 shapes: relationships the library reads
        // leniently (end-tag checks off) but a strict reader stops on. The
        // sheet holds a 5 MiB comment with a '<' every 1 MiB.
        let (dir, g) = tmp("relsescape");
        let mut body = String::from("<!--");
        for _ in 0..5 {
            body.push_str(&"a".repeat((1 << 20) - 1));
            body.push('<');
        }
        body.push_str(r#"--><row r="1"><c r="A1"><v>1</v></c></row>"#);
        let sheet = format!(
            r#"<?xml version="1.0"?><worksheet xmlns="{SML}"><sheetData>{body}</sheetData></worksheet>"#
        );
        let workbook = format!(
            r#"<?xml version="1.0"?><workbook xmlns="{SML}" xmlns:r="{RELNS}"><sheets><sheet name="S" sheetId="1" r:id="rId1"/></sheets></workbook>"#
        );
        let rel =
            |t: &str| format!(r#"<Relationship Id="rId1" Type="{RELNS}/worksheet" Target="{t}"/>"#);
        let plain = rel("worksheets/sheet1.xml");
        let utf16: Vec<u8> = [0xFFu8, 0xFE]
            .into_iter()
            .chain(
                format!(r#"<?xml version="1.0" encoding="UTF-16"?><Relationships xmlns="x">{plain}</Relationships>"#)
                    .encode_utf16()
                    .flat_map(u16::to_le_bytes),
            )
            .collect();
        let variants: Vec<(&str, Vec<u8>)> = vec![
            ("plain", format!(r#"<Relationships xmlns="x">{plain}</Relationships>"#).into_bytes()),
            ("mismatched end tag", format!(r#"<Relationships xmlns="x"><Foo></Bar>{plain}</Relationships>"#).into_bytes()),
            ("unclosed element", format!(r#"<Relationships xmlns="x"><Foo>{plain}</Relationships>"#).into_bytes()),
            ("duplicate attribute", format!(r#"<Relationships xmlns="x"><Foo a="1" a="2"/>{plain}</Relationships>"#).into_bytes()),
            ("unknown entity", format!(r#"<Relationships xmlns="x"><Relationship Id="rId9" Target="&bogus;"/>{plain}</Relationships>"#).into_bytes()),
            ("absolute target", format!(r#"<Relationships xmlns="x">{}</Relationships>"#, rel("/xl/worksheets/sheet1.xml")).into_bytes()),
            ("dot-dot target", format!(r#"<Relationships xmlns="x">{}</Relationships>"#, rel("worksheets/../worksheets/sheet1.xml")).into_bytes()),
            ("upper case", format!(r#"<Relationships xmlns="x">{}</Relationships>"#, rel("WORKSHEETS/SHEET1.XML")).into_bytes()),
            ("comment with >", format!(r#"<Relationships xmlns="x"><!-- a > b -->{plain}</Relationships>"#).into_bytes()),
            ("DOCTYPE first", format!(r#"<!DOCTYPE r [<!ENTITY e "x">]><Relationships xmlns="x">{plain}</Relationships>"#).into_bytes()),
            ("UTF-16", utf16),
        ];
        for (label, rels) in variants {
            let bytes = zip_parts(
                &[
                    ("xl/workbook.xml", workbook.clone().into_bytes()),
                    ("xl/_rels/workbook.xml.rels", rels),
                    ("xl/worksheets/sheet1.xml", sheet.clone().into_bytes()),
                ],
                false,
            );
            let path = write(&dir, "r.xlsx", &bytes);
            for err in [
                xlsx_info(&g, &path).unwrap_err(),
                xlsx_read(&g, &path, None, None).unwrap_err(),
                xlsx_query(&g, &path, None, "1", None, None).unwrap_err(),
            ] {
                assert!(
                    err.0.message.contains("single value larger than 4 MiB"),
                    "{label}: {}",
                    err.0.message
                );
            }
        }
    }

    // ── .xlsb: claims longer than their part (part 9) ──

    #[test]
    fn non_ascii_hyperlinks_in_xlsb_sheet_relationships_open() {
        // The reviewer's 72 shapes: a sheet-level relationships file (XML,
        // measured as records in an .xlsb) whose hyperlink names a file in
        // another script — byte runs that read as record lengths of megabytes.
        let (dir, g) = tmp("xlsbrels");
        let base = fixture("tiny.xlsb");
        let plain = replies(&g, &write(&dir, "plain.xlsb", &base));
        let names = [
            "\u{d55c}\u{ad6d}\u{c5b4} \u{bcf4}\u{ace0}\u{c11c}",
            "\u{65e5}\u{672c}\u{8a9e}\u{306e}\u{30d5}\u{30a1}\u{30a4}\u{30eb}\u{540d}",
            "\u{43e}\u{442}\u{447}\u{451}\u{442} \u{437}\u{430} \u{43a}\u{432}\u{430}\u{440}\u{442}\u{430}\u{43b}",
            "\u{8cc7}\u{6599}",
            "\u{c4}\u{d6}\u{dc} \u{e4}\u{f6}\u{fc} \u{df}",
            "\u{bcf4}\u{ace0}\u{c11c}",
        ];
        let mut opened = 0;
        for name in names {
            for rep in 1..=12usize {
                let target = format!("file:///C:/Users/me/Documents/{}.xlsx", name.repeat(rep));
                let rels = format!(
                    r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="{target}" TargetMode="External"/></Relationships>"#
                );
                let b = with_parts(
                    &base,
                    &[("xl/worksheets/_rels/sheet9.bin.rels", rels.into_bytes())],
                );
                let path = write(&dir, "k.xlsb", &b);
                assert_eq!(replies(&g, &path), plain, "{name} x{rep}");
                opened += 1;
            }
        }
        assert_eq!(opened, 72);
    }

    #[test]
    fn a_record_claiming_more_than_its_part_is_reserved_for_and_fails_cleanly() {
        let (dir, g) = tmp("overlong");
        // A real sheet part that claims a 40 MiB record and holds 3 bytes.
        let mut part = record_of(40 << 20, false);
        part.extend_from_slice(&[1, 2, 3]);
        let base = fixture("tiny.xlsb");
        let xlsb = with_parts(&base, &[("xl/worksheets/sheet1.bin", part)]);
        let path = write(&dir, "claim.xlsb", &xlsb);
        // The preflight lets it through and reserves the claim (x1; the file
        // itself is a little smaller than the plain one).
        let plain = planned_reservation(Path::new(&write(&dir, "plain.xlsb", &base)))
            .unwrap()
            .unwrap();
        let claim = planned_reservation(Path::new(&path)).unwrap().unwrap();
        let grew = claim - plain;
        assert!(
            ((39 << 20)..(41 << 20)).contains(&grew),
            "reservation grew by {grew}"
        );
        // The library fails on it: the sheet is malformed, not a crash.
        let err = xlsx_read(&g, &path, Some("Data".into()), None).unwrap_err();
        assert_eq!(err.0.code, ErrorCode::XlsxParseError, "{}", err.0.message);
        let v = xlsx_info(&g, &path).unwrap();
        assert_eq!(v["sheets"].as_array().unwrap().len(), 1, "{v}");
        // .xlsx is unchanged: a sheet part's bytes are XML there.
        let xlsx = with_parts(
            &fixture("tiny.xlsx"),
            &[(
                "xl/worksheets/_rels/sheet9.xml.rels",
                "\u{d55c}".repeat(4000).into_bytes(),
            )],
        );
        assert!(xlsx_info(&g, &write(&dir, "k.xlsx", &xlsx)).is_ok());
    }
}
