//! PowerPoint (`.pptx` / `.pptm` / `.ppsx`, Office Open XML) reading: slide
//! text, speaker notes and embedded pictures.
//!
//! A deck is a zip of XML parts. The file is untrusted (a downloaded deck), so:
//! nothing is ever extracted to disk; entries are read by exact internal name
//! only; every read is bounded (`take`), never trusting the sizes a header
//! declares; the entry count, the size of any one XML part and the total XML read
//! per call are capped; and malformed XML or missing parts are structured errors,
//! never panics.

use crate::config::{Config, ResponseBudgetConfig};
use crate::errors::{ErrorCode, SurgicalError, SurgicalResult};
use crate::pathguard::{BoundedFile, PathGuard, SizeKind};
use crate::tools::media::{self, CropArgs, ImageOptions, MediaReply, Sniffed};
use crate::tools::ordered_object_raw;
use crate::tools::workguard::Deadline;
use crate::tools::zipguard::{self, BudgetedReader, IoBudget};
use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader;
use std::collections::{HashMap, HashSet};
use std::io::{BufReader, Read, Seek};
use std::path::Path;
use std::sync::Arc;
use zip::result::ZipError;
use zip::ZipArchive;

/// Any one XML part larger than this (uncompressed) is refused.
pub const MAX_XML_PART_BYTES: u64 = 16 * 1024 * 1024;
/// Total XML read in one tool call.
pub const MAX_XML_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
/// `pptx_info` rows per page: default, and the most a caller may ask for.
const INFO_DEFAULT_ROWS: u32 = 200;
const INFO_MAX_ROWS: u32 = 500;
/// A row title in `pptx_info` is cut to this many characters.
const ROW_TITLE_CHARS: usize = 80;
/// The deck title / author in the `pptx_info` header are cut to this many.
const META_MAX_CHARS: usize = 200;
/// `contains` must be 1..=this many characters.
const CONTAINS_MAX_CHARS: usize = 200;
/// Prefix of embedded pictures in the archive; replies show names without it.
const MEDIA_PREFIX: &str = "ppt/media/";
/// Room kept for a reply's header fields and brackets when paging by budget.
const HEADER_RESERVE: usize = 160;
/// OLE2 compound-file signature: the legacy binary `.ppt` container.
const OLE2_MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

fn pptx_error(display: &str, detail: impl std::fmt::Display) -> SurgicalError {
    SurgicalError::new(
        ErrorCode::PptxParseError,
        format!("Cannot read PowerPoint '{display}': {detail}"),
        "Ensure the file is a valid, non-encrypted .pptx (Office Open XML) presentation.",
    )
}

fn legacy_ppt_error(display: &str) -> SurgicalError {
    SurgicalError::new(
        ErrorCode::PptxParseError,
        format!("'{display}' is a legacy binary PowerPoint file (.ppt), which is not supported."),
        "Convert it to .pptx first (PowerPoint: File > Save As > PowerPoint Presentation).",
    )
}

// ─── Part-name helpers ──────────────────────────────────────────────────────

/// Directory part of an archive path (`ppt/slides/slide1.xml` → `ppt/slides`).
fn base_dir(part: &str) -> &str {
    part.rsplit_once('/').map_or("", |(dir, _)| dir)
}

/// The relationships part of `part` (`ppt/slides/slide1.xml` →
/// `ppt/slides/_rels/slide1.xml.rels`).
fn rels_path(part: &str) -> String {
    match part.rsplit_once('/') {
        Some((dir, file)) => format!("{dir}/_rels/{file}.rels"),
        None => format!("_rels/{part}.rels"),
    }
}

/// Resolve a relationship `Target` against the directory of its source part into
/// a normalized archive path. `None` for anything that would leave the archive or
/// is not a plain internal path.
fn resolve_target(base: &str, target: &str) -> Option<String> {
    if target.contains('\\') || target.contains('\0') {
        return None;
    }
    let joined = match target.strip_prefix('/') {
        Some(absolute) => absolute.to_string(),
        None => format!("{base}/{target}"),
    };
    let mut parts: Vec<&str> = Vec::new();
    for seg in joined.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            s => parts.push(s),
        }
    }
    (!parts.is_empty()).then(|| parts.join("/"))
}

/// Decode `%XX` escapes (part names in relationships are URIs). Invalid escapes
/// are kept literally.
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok();
            if let Some(v) = hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

/// `slideN.xml` number for `ppt/slides/slideN.xml`.
fn slide_file_number(name: &str) -> Option<u32> {
    let rest = name.strip_prefix("ppt/slides/slide")?;
    let digits = rest.strip_suffix(".xml")?;
    (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
        .then(|| digits.parse().ok())
        .flatten()
}

/// Strict validation of the FULL form of a picture name: a plain `ppt/media/...`
/// archive path — no traversal, no backslashes, no odd segments.
fn validate_media_name(name: &str) -> SurgicalResult<()> {
    let bad = |why: &str| bad_picture_name(name, why);
    if name.is_empty() || name.len() > 255 {
        return Err(bad("must be 1-255 characters"));
    }
    if name.contains('\\') {
        return Err(bad("backslashes are not allowed"));
    }
    if name.chars().any(char::is_control) {
        return Err(bad("control characters are not allowed"));
    }
    if name.contains("..") {
        return Err(bad("'..' is not allowed"));
    }
    let Some(rest) = name.strip_prefix(MEDIA_PREFIX) else {
        return Err(bad("must start with 'ppt/media/'"));
    };
    if rest.is_empty() || rest.split('/').any(|s| s.is_empty() || s == ".") {
        return Err(bad("must name a file directly under ppt/media/"));
    }
    Ok(())
}

fn bad_picture_name(name: &str, why: &str) -> SurgicalError {
    SurgicalError::new(
        ErrorCode::PptxParseError,
        format!("Invalid picture name '{}': {why}.", name.escape_debug()),
        "Use a name as listed by pptx_extract, e.g. image1.png.",
    )
}

/// The short form of a picture name: `[A-Za-z0-9._-]{1,128}`, not starting with a
/// dot (and, as for the full form, no `..`).
fn is_short_name(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && !name.starts_with('.')
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The archive path a `pptx_image` `name` refers to: a short name resolves to
/// `ppt/media/<name>`; the full `ppt/media/...` form is accepted for compatibility.
/// Everything else is rejected.
fn resolve_picture_name(name: &str) -> SurgicalResult<String> {
    if name.starts_with("ppt/") {
        validate_media_name(name)?;
        Ok(name.to_string())
    } else if is_short_name(name) {
        Ok(format!("{MEDIA_PREFIX}{name}"))
    } else {
        Err(bad_picture_name(
            name,
            "expected a file name such as image1.png",
        ))
    }
}

/// How an archive picture is shown in replies: without the repeated `ppt/media/`
/// prefix when the remainder is a valid short name, else the full path (which
/// `pptx_image` also accepts).
fn display_picture_name(entry: &str) -> String {
    match entry.strip_prefix(MEDIA_PREFIX) {
        Some(short) if is_short_name(short) => short.to_string(),
        _ => entry.to_string(),
    }
}

// ─── XML parsing (pure functions over bytes) ────────────────────────────────

/// An attribute's unescaped value by local name. `prefixed` selects between
/// `r:id` (true) and the bare `id` (false) — both appear on `p:sldId`.
fn attr(e: &BytesStart<'_>, local: &[u8], prefixed: bool) -> Option<String> {
    e.attributes()
        .with_checks(false)
        .flatten()
        .find(|a| a.key.local_name().as_ref() == local && a.key.prefix().is_some() == prefixed)
        .map(|a| {
            // (`Attribute::unescape_value` only exists without quick-xml's
            // `encoding` feature, which calamine switches on for the whole build.)
            let raw = String::from_utf8_lossy(&a.value).into_owned();
            quick_xml::escape::unescape(&raw)
                .map(|v| v.into_owned())
                .unwrap_or(raw)
        })
}

/// One XML event, reduced to what the parsers here need.
enum Ev<'a> {
    Start(&'a BytesStart<'a>),
    /// Local name of the closing element.
    End(&'a [u8]),
    /// Character data, entity-decoded (lossy for undecodable bytes).
    Text(String),
}

/// Walk `xml`, handing each event to `f`. Empty elements are expanded into
/// Start+End, so callers see exactly two kinds of element events. Fails on
/// malformed XML, including a document that ends with elements still open.
/// Iterative (no recursion): hostile nesting cannot overflow the stack.
fn scan_xml(xml: &[u8], mut f: impl FnMut(Ev<'_>)) -> Result<(), String> {
    let mut reader = Reader::from_reader(xml);
    reader.expand_empty_elements(true);
    let mut buf = Vec::new();
    let mut depth: usize = 0;
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                depth += 1;
                f(Ev::Start(&e));
            }
            Ok(Event::End(e)) => {
                depth = depth.saturating_sub(1);
                f(Ev::End(e.local_name().as_ref()));
            }
            Ok(Event::Text(t)) => f(Ev::Text(match t.unescape() {
                Ok(s) => s.into_owned(),
                Err(_) => String::from_utf8_lossy(&t).into_owned(),
            })),
            Ok(Event::CData(c)) => f(Ev::Text(String::from_utf8_lossy(&c).into_owned())),
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(e) => {
                return Err(format!(
                    "malformed XML near byte {}: {e}",
                    reader.buffer_position()
                ))
            }
        }
        buf.clear();
    }
    if depth != 0 {
        return Err("malformed XML: unexpected end of document".to_string());
    }
    Ok(())
}

/// What kind of shape-tree item a text block came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BlockKind {
    /// `p:sp` — a text shape (placeholder or plain text box).
    Shape,
    /// One row of an `a:tbl` table.
    TableRow,
    /// A paragraph outside any shape or table.
    Free,
}

#[derive(Clone, Debug)]
struct Block {
    kind: BlockKind,
    /// The placeholder type of a `p:sp` (`title`, `ctrTitle`, `body`, …).
    ph_type: Option<String>,
    text: String,
}

#[derive(Debug, Default)]
struct ParsedSlide {
    /// Text blocks in document order.
    blocks: Vec<Block>,
    /// Distinct `r:embed` ids of the `a:blip`s, in first-seen order.
    blips: Vec<String>,
}

impl ParsedSlide {
    /// The slide's real title (the first non-empty `title`/`ctrTitle` placeholder,
    /// its paragraphs joined by spaces) and the rest of the slide's text. The title
    /// is NOT repeated in the text, and nothing is synthesized when there is none.
    fn title_and_text(&self) -> (Option<String>, String) {
        let title_idx = self.blocks.iter().position(|b| {
            b.kind == BlockKind::Shape
                && matches!(b.ph_type.as_deref(), Some("title" | "ctrTitle"))
                && !b.text.trim().is_empty()
        });
        let title = title_idx.map(|i| self.blocks[i].text.replace('\n', " ").trim().to_string());
        let text = self
            .blocks
            .iter()
            .enumerate()
            .filter(|(i, _)| Some(*i) != title_idx)
            .map(|(_, b)| b.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        (title, text)
    }

    /// Speaker-notes text: the body placeholder(s) only (not the slide image,
    /// slide number, header or footer placeholders).
    fn notes_text(&self) -> String {
        self.blocks
            .iter()
            .filter(|b| b.kind == BlockKind::Shape && b.ph_type.as_deref() == Some("body"))
            .map(|b| b.text.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    }
}

struct ShapeAcc {
    depth: usize,
    ph_type: Option<String>,
    paras: Vec<String>,
}

/// Streaming state machine over a slide (or notes-slide) XML part. Counters and
/// `Option`s only — no recursion, so hostile nesting cannot overflow the stack.
#[derive(Default)]
struct SlideParser {
    depth: usize,
    /// Depth of the `mc:Fallback` element being skipped (its content duplicates
    /// the `mc:Choice` branch).
    fallback_depth: Option<usize>,
    shape: Option<ShapeAcc>,
    tbl_depth: usize,
    row: Option<Vec<String>>,
    cell: Option<Vec<String>>,
    para: Option<String>,
    in_text: bool,
    /// The blip ids already recorded (so a slide repeating one id is linear).
    blip_seen: HashSet<String>,
    out: ParsedSlide,
}

impl SlideParser {
    fn start(&mut self, local: &[u8], e: &BytesStart<'_>) {
        self.depth += 1;
        if self.fallback_depth.is_some() {
            return;
        }
        match local {
            b"Fallback" => self.fallback_depth = Some(self.depth),
            b"sp" => {
                if self.shape.is_none() {
                    self.shape = Some(ShapeAcc {
                        depth: self.depth,
                        ph_type: None,
                        paras: Vec::new(),
                    });
                }
            }
            b"ph" => {
                if let Some(s) = self.shape.as_mut() {
                    if s.ph_type.is_none() {
                        s.ph_type = attr(e, b"type", false);
                    }
                }
            }
            b"tbl" => self.tbl_depth += 1,
            b"tr" if self.tbl_depth == 1 => self.row = Some(Vec::new()),
            b"tc" if self.tbl_depth == 1 => self.cell = Some(Vec::new()),
            b"p" => self.para = Some(String::new()),
            b"t" => self.in_text = self.para.is_some(),
            b"br" => {
                if let Some(p) = self.para.as_mut() {
                    p.push('\n');
                }
            }
            b"blip" => {
                if let Some(id) = attr(e, b"embed", true) {
                    if self.blip_seen.insert(id.clone()) {
                        self.out.blips.push(id);
                    }
                }
            }
            _ => {}
        }
    }

    fn text(&mut self, s: &str) {
        if self.fallback_depth.is_none() && self.in_text {
            if let Some(p) = self.para.as_mut() {
                p.push_str(s);
            }
        }
    }

    fn end(&mut self, local: &[u8]) {
        if let Some(fd) = self.fallback_depth {
            if self.depth == fd && local == b"Fallback" {
                self.fallback_depth = None;
            }
            self.depth = self.depth.saturating_sub(1);
            return;
        }
        match local {
            b"t" => self.in_text = false,
            b"p" => self.finish_paragraph(),
            b"tc" if self.tbl_depth == 1 => {
                if let Some(paras) = self.cell.take() {
                    let text = paras.join(" ").replace('\n', " ");
                    if let Some(row) = self.row.as_mut() {
                        row.push(text);
                    }
                }
            }
            b"tr" if self.tbl_depth == 1 => {
                if let Some(cells) = self.row.take() {
                    // A row with no text at all is dropped (it would be " |  | ").
                    if cells.iter().any(|c| !c.trim().is_empty()) {
                        self.out.blocks.push(Block {
                            kind: BlockKind::TableRow,
                            ph_type: None,
                            text: cells.join(" | "),
                        });
                    }
                }
            }
            b"tbl" => self.tbl_depth = self.tbl_depth.saturating_sub(1),
            b"sp" if self.shape.as_ref().is_some_and(|s| s.depth == self.depth) => {
                if let Some(s) = self.shape.take() {
                    if !s.paras.is_empty() {
                        self.out.blocks.push(Block {
                            kind: BlockKind::Shape,
                            ph_type: s.ph_type,
                            text: s.paras.join("\n"),
                        });
                    }
                }
            }
            _ => {}
        }
        self.depth = self.depth.saturating_sub(1);
    }

    /// Close the current `a:p`: blank paragraphs are dropped; the rest go to the
    /// enclosing table cell, else the enclosing shape, else stand alone.
    fn finish_paragraph(&mut self) {
        let Some(p) = self.para.take() else { return };
        self.in_text = false;
        let text = p.trim().to_string();
        if text.is_empty() {
            return;
        }
        if let Some(cell) = self.cell.as_mut() {
            cell.push(text);
        } else if let Some(shape) = self.shape.as_mut() {
            shape.paras.push(text);
        } else {
            self.out.blocks.push(Block {
                kind: BlockKind::Free,
                ph_type: None,
                text,
            });
        }
    }
}

/// Parse a slide or notes-slide part.
fn parse_slide_xml(xml: &[u8]) -> Result<ParsedSlide, String> {
    let mut parser = SlideParser::default();
    scan_xml(xml, |ev| match ev {
        Ev::Start(e) => parser.start(e.local_name().as_ref(), e),
        Ev::End(local) => parser.end(local),
        Ev::Text(s) => parser.text(&s),
    })?;
    Ok(parser.out)
}

struct Rel {
    ty: String,
    target: String,
    external: bool,
}

/// Parse a `.rels` part into `Id → relationship`.
fn parse_rels(xml: &[u8]) -> Result<HashMap<String, Rel>, String> {
    let mut rels = HashMap::new();
    scan_xml(xml, |ev| {
        if let Ev::Start(e) = ev {
            if e.local_name().as_ref() != b"Relationship" {
                return;
            }
            if let (Some(id), Some(target)) = (attr(e, b"Id", false), attr(e, b"Target", false)) {
                rels.insert(
                    id,
                    Rel {
                        ty: attr(e, b"Type", false).unwrap_or_default(),
                        target,
                        external: attr(e, b"TargetMode", false)
                            .is_some_and(|m| m.eq_ignore_ascii_case("External")),
                    },
                );
            }
        }
    })?;
    Ok(rels)
}

/// The `r:id` of every `p:sldId`, in `p:sldIdLst` order.
fn parse_slide_ids(xml: &[u8]) -> Result<Vec<String>, String> {
    let mut ids = Vec::new();
    scan_xml(xml, |ev| {
        if let Ev::Start(e) = ev {
            if e.local_name().as_ref() == b"sldId" {
                if let Some(id) = attr(e, b"id", true) {
                    ids.push(id);
                }
            }
        }
    })?;
    Ok(ids)
}

/// `(title, author)` from `docProps/core.xml` (`dc:title`, `dc:creator`).
fn parse_core_props(xml: &[u8]) -> Result<(Option<String>, Option<String>), String> {
    #[derive(PartialEq, Clone, Copy)]
    enum Field {
        Title,
        Creator,
    }
    let (mut title, mut author) = (None, None);
    let mut field: Option<Field> = None;
    scan_xml(xml, |ev| match ev {
        Ev::Start(e) => {
            field = match e.local_name().as_ref() {
                b"title" => Some(Field::Title),
                b"creator" => Some(Field::Creator),
                _ => None,
            }
        }
        Ev::End(_) => field = None,
        Ev::Text(s) => {
            let s = s.trim().to_string();
            if !s.is_empty() {
                match field {
                    Some(Field::Title) => title = Some(s),
                    Some(Field::Creator) => author = Some(s),
                    None => {}
                }
            }
        }
    })?;
    Ok((title, author))
}

// ─── The deck (zip) ─────────────────────────────────────────────────────────

/// A slide's XML parsed, with its relationships.
struct LoadedSlide {
    part: String,
    parsed: ParsedSlide,
    rels: HashMap<String, Rel>,
}

struct Deck<R: Read + Seek> {
    archive: ZipArchive<BudgetedReader<R>>,
    /// The seek / read allowance every archive access is charged to.
    io: Arc<IoBudget>,
    /// Name used in error messages (the path the caller gave).
    display: String,
    /// XML bytes still allowed for this call.
    xml_remaining: u64,
    /// Set when a read failed because the per-call XML total (or the archive I/O
    /// allowance) was used up, so callers that page can stop at a slide boundary
    /// instead of failing.
    budget_exhausted: bool,
    /// The call's cooperative deadline, checked between parts and slides.
    deadline: Deadline,
    /// Uncompressed sizes already looked up (one archive access per picture).
    sizes: HashMap<String, Option<u64>>,
    /// Relationship targets resolved so far in this call (a linearity probe for
    /// the tests: one per distinct picture reference).
    resolutions: usize,
}

impl Deck<BufReader<BoundedFile>> {
    /// Open a deck from disk (seekable — the file is never read into memory
    /// whole). A legacy `.ppt` gets the "convert to .pptx" error. The file is
    /// opened once; its size is checked on that handle (`max_pptx_file_size`) and
    /// every read is held to it, so a deck swapped or grown afterwards cannot make
    /// the archive reader do more. Returns the deck and the checked size.
    fn open(path_guard: &PathGuard, path: &Path, display: &str) -> SurgicalResult<(Self, u64)> {
        let legacy_ext = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| matches!(e.to_ascii_lowercase().as_str(), "ppt" | "pps" | "pot"));
        if legacy_ext {
            return Err(legacy_ppt_error(display));
        }
        let mut file = path_guard.open_bounded(path, SizeKind::Pptx)?;
        let size = file.len();
        let mut magic = [0u8; 8];
        let n = file
            .read(&mut magic)
            .map_err(|e| SurgicalError::io_error(&e, "Read failed"))?;
        if n == 8 && magic == OLE2_MAGIC {
            return Err(legacy_ppt_error(display));
        }
        file.rewind()
            .map_err(|e| SurgicalError::io_error(&e, "Read failed"))?;
        Ok((Deck::from_reader(BufReader::new(file), display)?, size))
    }
}

impl<R: Read + Seek> Deck<R> {
    /// Open through the zip guard (structural pre-check + budgeted reader). The
    /// working allowance after the open covers 4x the file plus the per-call XML
    /// total.
    fn from_reader(reader: R, display: &str) -> SurgicalResult<Self> {
        let guarded = zipguard::open(reader, MAX_XML_TOTAL_BYTES)
            .map_err(|e| pptx_error(display, e.detail()))?;
        Ok(Self {
            archive: guarded.archive,
            io: guarded.budget,
            display: display.to_string(),
            xml_remaining: MAX_XML_TOTAL_BYTES,
            budget_exhausted: false,
            deadline: Deadline::per_call(),
            sizes: HashMap::new(),
            resolutions: 0,
        })
    }

    /// Has this call run out of XML or archive I/O allowance? (Paging callers
    /// then stop at a slide boundary instead of failing.)
    fn exhausted(&self) -> bool {
        self.budget_exhausted || self.io.spent()
    }

    /// Read one XML part by exact name. `Ok(None)` when it is not in the archive.
    /// Declared sizes are checked up front AND the read itself is bounded, so a
    /// header that lies about its size cannot make us inflate more than the cap.
    fn read_part(&mut self, name: &str) -> SurgicalResult<Option<Vec<u8>>> {
        self.deadline.check("reading the presentation")?;
        let display = self.display.clone();
        let mut entry = match self.archive.by_name(name) {
            Ok(e) => e,
            Err(ZipError::FileNotFound) => return Ok(None),
            Err(e) => return Err(access_error(&self.io, &display, name, e)),
        };
        let declared = entry.size();
        let too_big = |declared: u64| {
            pptx_error(
                &display,
                format!(
                    "XML part '{name}' is {declared} bytes uncompressed, over the {} MiB per-part limit",
                    MAX_XML_PART_BYTES >> 20
                ),
            )
        };
        if declared > MAX_XML_PART_BYTES {
            return Err(too_big(declared));
        }
        let cap = MAX_XML_PART_BYTES.min(self.xml_remaining);
        let mut buf = Vec::with_capacity(declared.min(1 << 20) as usize);
        let read = (&mut entry).take(cap + 1).read_to_end(&mut buf);
        drop(entry);
        if let Err(e) = read {
            return Err(access_error(&self.io, &display, name, e));
        }
        let len = buf.len() as u64;
        if len > MAX_XML_PART_BYTES {
            return Err(too_big(len));
        }
        if len > self.xml_remaining {
            self.budget_exhausted = true;
            return Err(pptx_error(
                &display,
                format!(
                    "the XML parts read in one call exceed the {} MiB total limit",
                    MAX_XML_TOTAL_BYTES >> 20
                ),
            ));
        }
        self.xml_remaining -= len;
        Ok(Some(buf))
    }

    fn rels_of(&mut self, part: &str) -> SurgicalResult<HashMap<String, Rel>> {
        let Some(xml) = self.read_part(&rels_path(part))? else {
            return Ok(HashMap::new()); // no relationships part: nothing is linked
        };
        parse_rels(&xml).map_err(|e| pptx_error(&self.display, format!("{}: {e}", rels_path(part))))
    }

    /// The deck's slide parts in presentation order.
    fn slide_parts(&mut self) -> SurgicalResult<Vec<String>> {
        let ordered = self.ordered_slide_parts()?;
        if !ordered.is_empty() {
            return Ok(ordered);
        }
        // No usable `p:sldIdLst`/relationships: fall back to numeric file order.
        let mut numbered: Vec<(u32, String)> = self
            .archive
            .file_names()
            .filter_map(|n| slide_file_number(n).map(|k| (k, n.to_string())))
            .collect();
        numbered.sort();
        if numbered.is_empty() && self.archive.by_name("ppt/presentation.xml").is_err() {
            return Err(pptx_error(
                &self.display,
                "not a PowerPoint presentation (no ppt/presentation.xml and no slides)",
            ));
        }
        Ok(numbered.into_iter().map(|(_, n)| n).collect())
    }

    fn ordered_slide_parts(&mut self) -> SurgicalResult<Vec<String>> {
        let Some(pres) = self.read_part("ppt/presentation.xml")? else {
            return Ok(Vec::new());
        };
        let ids = parse_slide_ids(&pres)
            .map_err(|e| pptx_error(&self.display, format!("ppt/presentation.xml: {e}")))?;
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let rels = self.rels_of("ppt/presentation.xml")?;
        Ok(ids
            .iter()
            .filter_map(|id| rels.get(id))
            .filter(|r| !r.external && r.ty.ends_with("/slide"))
            .filter_map(|r| resolve_target("ppt", &r.target))
            .collect())
    }

    /// `(title, author)` from `docProps/core.xml`; metadata is best-effort, so a
    /// missing or unreadable part simply yields `None`s.
    fn core_props(&mut self) -> (Option<String>, Option<String>) {
        match self.read_part("docProps/core.xml") {
            Ok(Some(xml)) => parse_core_props(&xml).unwrap_or((None, None)),
            _ => (None, None),
        }
    }

    fn has_entry(&self, name: &str) -> bool {
        self.archive.index_for_name(name).is_some()
    }

    /// An entry's actual archive name for a resolved relationship target (the raw
    /// name, else its percent-decoded form).
    fn entry_name(&self, target: &str) -> Option<String> {
        if self.has_entry(target) {
            return Some(target.to_string());
        }
        let decoded = percent_decode(target);
        self.has_entry(&decoded).then_some(decoded)
    }

    /// Load and parse one slide part and its relationships.
    fn load_slide(&mut self, part: &str) -> SurgicalResult<LoadedSlide> {
        let Some(xml) = self.read_part(part)? else {
            return Err(pptx_error(
                &self.display,
                format!("slide part '{part}' is listed by the presentation but missing"),
            ));
        };
        let parsed =
            parse_slide_xml(&xml).map_err(|e| pptx_error(&self.display, format!("{part}: {e}")))?;
        drop(xml);
        let rels = self.rels_of(part)?;
        Ok(LoadedSlide {
            part: part.to_string(),
            parsed,
            rels,
        })
    }

    /// The slide's speaker notes: the body placeholder of its `notesSlide`; empty
    /// when it has none.
    fn notes_text(&mut self, slide: &LoadedSlide) -> SurgicalResult<String> {
        let notes_part = slide
            .rels
            .values()
            .find(|r| !r.external && r.ty.ends_with("/notesSlide"))
            .and_then(|r| resolve_target(base_dir(&slide.part), &r.target))
            .and_then(|p| self.entry_name(&p));
        let Some(np) = notes_part else {
            return Ok(String::new());
        };
        match self.read_part(&np)? {
            Some(nx) => Ok(parse_slide_xml(&nx)
                .map_err(|e| pptx_error(&self.display, format!("{np}: {e}")))?
                .notes_text()),
            None => Ok(String::new()),
        }
    }

    /// Archive names of the slide's distinct pictures, in first-reference order:
    /// each distinct `a:blip r:embed` id (the parser already de-duplicates them)
    /// is resolved ONCE, and names are de-duplicated with a set — linear in the
    /// number of references, whatever a hostile slide repeats.
    fn picture_entries(&mut self, slide: &LoadedSlide) -> Vec<String> {
        let mut names: Vec<String> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for id in &slide.parsed.blips {
            let Some(rel) = slide.rels.get(id) else {
                continue;
            };
            if rel.external || !rel.ty.ends_with("/image") {
                continue;
            }
            self.resolutions += 1;
            let Some(target) = resolve_target(base_dir(&slide.part), &rel.target) else {
                continue;
            };
            if !target.starts_with(MEDIA_PREFIX) {
                continue;
            }
            if let Some(name) = self.entry_name(&target) {
                if seen.insert(name.clone()) {
                    names.push(name);
                }
            }
        }
        names
    }

    /// Uncompressed size of an archive entry (from its header; nothing is read),
    /// looked up once per call.
    fn entry_size(&mut self, name: &str) -> Option<u64> {
        if let Some(size) = self.sizes.get(name) {
            return *size;
        }
        let size = self.archive.by_name(name).ok().map(|e| e.size());
        self.sizes.insert(name.to_string(), size);
        size
    }

    /// Read one picture's bytes, never more than `limit` (the image size limit).
    fn read_picture(&mut self, name: &str, limit: u64) -> SurgicalResult<Vec<u8>> {
        let display = self.display.clone();
        let mut entry = match self.archive.by_name(name) {
            Ok(e) => e,
            Err(ZipError::FileNotFound) => {
                return Err(SurgicalError::new(
                    ErrorCode::PptxParseError,
                    format!("Picture '{name}' is not in '{display}'."),
                    "Use a name as listed by pptx_extract.",
                ))
            }
            Err(e) => return Err(access_error(&self.io, &display, name, e)),
        };
        let declared = entry.size();
        if declared > limit {
            return Err(SurgicalError::file_too_large(
                name,
                declared,
                limit,
                "max_image_file_size",
            ));
        }
        let mut buf = Vec::with_capacity(declared.min(1 << 20) as usize);
        let read = (&mut entry)
            .take(limit.saturating_add(1))
            .read_to_end(&mut buf);
        drop(entry);
        if let Err(e) = read {
            return Err(access_error(&self.io, &display, name, e));
        }
        if buf.len() as u64 > limit {
            return Err(SurgicalError::file_too_large(
                name,
                buf.len() as u64,
                limit,
                "max_image_file_size",
            ));
        }
        Ok(buf)
    }
}

/// The error for a failed archive access; when the per-call I/O allowance ran
/// out it says so.
fn access_error(
    io: &IoBudget,
    display: &str,
    name: &str,
    e: impl std::fmt::Display,
) -> SurgicalError {
    if io.spent() {
        return pptx_error(
            display,
            format!(
                "the archive is malformed or too complex (reading '{name}' exceeded the per-call I/O allowance)"
            ),
        );
    }
    pptx_error(display, format!("cannot read '{name}' ({e})"))
}

// ─── Reply assembly and paging ──────────────────────────────────────────────

/// Compact JSON for one value (what goes into a record).
fn js<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_string(v).unwrap_or_else(|_| "null".to_string())
}

/// Assemble `{header…,"<key>":[\n<record>,\n<record>\n]}`: compact, still valid
/// JSON, one record per line — so the line-based response budget can only ever cut
/// at a record boundary, and nothing is spent on indentation. With no records the
/// reply is just the header object.
fn assemble_records(header: &[(&str, String)], key: &str, records: &[String]) -> String {
    let head = ordered_object_raw(header);
    if records.is_empty() {
        return head;
    }
    let mut out =
        String::with_capacity(head.len() + 16 + records.iter().map(|r| r.len() + 2).sum::<usize>());
    out.push_str(&head[..head.len() - 1]); // drop the closing brace
    out.push_str(&format!(",{}:[\n", js(&key)));
    out.push_str(&records.join(",\n"));
    out.push_str("\n]}");
    out
}

/// Tracks how much of the response budget (`max_response_lines` /
/// `max_response_bytes`; 0 = unlimited) a reply being built has used, so records
/// stop being added BEFORE the budget would cut the reply mid-record.
struct Pager {
    max_lines: usize,
    max_bytes: usize,
    bytes: usize,
    records: usize,
}

impl Pager {
    fn new(budget: &ResponseBudgetConfig, header_bytes: usize) -> Self {
        Self {
            max_lines: budget.max_response_lines as usize,
            max_bytes: budget.max_response_bytes as usize,
            bytes: header_bytes,
            records: 0,
        }
    }

    /// Would a record of `len` bytes still fit? (A reply is one header line, one
    /// line per record, and a closing line.)
    fn fits(&self, len: usize) -> bool {
        (self.max_lines == 0 || self.records + 3 <= self.max_lines)
            && (self.max_bytes == 0 || self.bytes + len + 2 <= self.max_bytes)
    }

    fn push(&mut self, len: usize) {
        self.bytes += len + 2;
        self.records += 1;
    }

    /// Bytes left for one more record (`None` = unlimited).
    fn room(&self) -> Option<usize> {
        (self.max_bytes != 0).then(|| self.max_bytes.saturating_sub(self.bytes + 2))
    }
}

fn invalid_slide_range(start: u32, total: u32) -> SurgicalError {
    SurgicalError::invalid_param(
        format!("start_slide {start} is past the last slide (slide_count {total})."),
        format!("Use a slide from 1 to {total}."),
    )
}

/// First `n` characters of `s`.
fn prefix_chars(s: &str, n: usize) -> &str {
    match s.char_indices().nth(n) {
        Some((i, _)) => &s[..i],
        None => s,
    }
}

// ─── Tools ──────────────────────────────────────────────────────────────────

/// Overview: one positional row per slide, paged. Returns compact line-oriented JSON.
pub fn pptx_info(
    path_guard: &PathGuard,
    config: &Config,
    path: &str,
    start_slide: Option<u32>,
    max_slides: Option<u32>,
) -> SurgicalResult<String> {
    let canonical = path_guard.validate(path)?;
    let (mut deck, file_size) = Deck::open(path_guard, &canonical, path)?;
    info_impl(
        &mut deck,
        file_size,
        &config.response_budget,
        start_slide,
        max_slides,
    )
}

fn info_impl<R: Read + Seek>(
    deck: &mut Deck<R>,
    file_size: u64,
    budget: &ResponseBudgetConfig,
    start_slide: Option<u32>,
    max_slides: Option<u32>,
) -> SurgicalResult<String> {
    let parts = deck.slide_parts()?;
    let total = u32::try_from(parts.len()).unwrap_or(u32::MAX);
    let (title, author) = deck.core_props();
    let start = start_slide.unwrap_or(1).max(1);
    let rows_wanted = max_slides
        .unwrap_or(INFO_DEFAULT_ROWS)
        .clamp(1, INFO_MAX_ROWS);
    if total > 0 && start > total {
        return Err(invalid_slide_range(start, total));
    }
    let last = start.saturating_add(rows_wanted - 1).min(total);

    let mut header: Vec<(&str, String)> = vec![
        ("slide_count", total.to_string()),
        ("file_size_bytes", file_size.to_string()),
    ];
    // Deck metadata is attacker-sized: cap it so the header always fits.
    if let Some(t) = &title {
        header.push(("title", js(&prefix_chars(t, META_MAX_CHARS))));
    }
    if let Some(a) = &author {
        header.push(("author", js(&prefix_chars(a, META_MAX_CHARS))));
    }
    let columns = js(&["slide", "title", "text_chars", "notes_chars", "pictures"]);
    let header_bytes = ordered_object_raw(&header).len() + columns.len() + HEADER_RESERVE;
    let mut pager = Pager::new(budget, header_bytes);

    let mut rows: Vec<String> = Vec::new();
    let mut next_slide: Option<u32> = None;
    let mut n = start;
    while n <= last {
        deck.deadline.check("reading slides")?;
        let part = &parts[(n - 1) as usize];
        let row = (|| -> SurgicalResult<String> {
            let slide = deck.load_slide(part)?;
            let (slide_title, text) = slide.parsed.title_and_text();
            let notes_chars = deck.notes_text(&slide)?.chars().count();
            let pictures = deck.picture_entries(&slide).len();
            let shown = row_title(slide_title.as_deref(), &text);
            Ok(format!(
                "[{n},{},{},{notes_chars},{pictures}]",
                js(&shown),
                text.chars().count()
            ))
        })();
        let row = match row {
            Ok(r) => r,
            // The per-call XML total ran out: end the page here rather than fail.
            Err(_) if deck.exhausted() && n > start => {
                next_slide = Some(n);
                break;
            }
            Err(e) => return Err(e),
        };
        if !pager.fits(row.len()) && !rows.is_empty() {
            next_slide = Some(n);
            break;
        }
        pager.push(row.len());
        rows.push(row);
        n += 1;
    }
    if next_slide.is_none() && n <= total && n > last {
        next_slide = Some(n); // stopped at max_slides with slides remaining
    }
    if let Some(k) = next_slide {
        header.push(("next_slide", k.to_string()));
    }
    header.push(("columns", columns));
    let reply = assemble_records(&header, "rows", &rows);
    if budget.max_response_bytes > 0 && reply.len() > budget.max_response_bytes as usize {
        // Only the deck's own title / author can make a page this small overflow
        // (rows are paged, row titles capped): drop them before giving up.
        header.retain(|(k, _)| !matches!(*k, "title" | "author"));
        return within_budget(assemble_records(&header, "rows", &rows), budget);
    }
    within_budget(reply, budget)
}

/// What `pptx_extract` is asked for.
#[derive(Debug, Default)]
pub struct ExtractRequest {
    pub start_slide: Option<u32>,
    pub end_slide: Option<u32>,
    pub include_notes: Option<bool>,
    pub contains: Option<String>,
}

/// Title for an overview row: the title placeholder, else the first non-empty line.
fn row_title(title: Option<&str>, text: &str) -> String {
    let line = title
        .or_else(|| text.lines().find(|l| !l.trim().is_empty()))
        .unwrap_or("");
    line.trim().chars().take(ROW_TITLE_CHARS).collect()
}

/// One slide, ready to render.
struct SlideRecord {
    title: Option<String>,
    text: String,
    notes: String,
    notes_chars: usize,
    /// `(display name, size in bytes)`.
    pictures: Vec<(String, u64)>,
}

/// Load a slide for `pptx_extract`. `None` = it does not match `needle`.
fn fetch_record<R: Read + Seek>(
    deck: &mut Deck<R>,
    part: &str,
    want_notes: bool,
    needle: Option<&str>,
) -> SurgicalResult<Option<SlideRecord>> {
    let slide = deck.load_slide(part)?;
    let (title, text) = slide.parsed.title_and_text();
    // Notes are read once: searched only when they were asked for, and their size
    // is reported even when the notes themselves are not included.
    let searched_notes = if needle.is_some() && want_notes {
        Some(deck.notes_text(&slide)?)
    } else {
        None
    };
    if let Some(needle) = needle {
        let hay = [
            title.as_deref().unwrap_or(""),
            text.as_str(),
            searched_notes.as_deref().unwrap_or(""),
        ]
        .join("\n");
        if !hay.to_lowercase().contains(needle) {
            return Ok(None);
        }
    }
    let notes = match searched_notes {
        Some(n) => n,
        None => deck.notes_text(&slide)?,
    };
    let notes_chars = notes.chars().count();
    let pictures = deck
        .picture_entries(&slide)
        .into_iter()
        .filter_map(|e| deck.entry_size(&e).map(|b| (display_picture_name(&e), b)))
        .collect();
    Ok(Some(SlideRecord {
        title,
        text,
        notes,
        notes_chars,
        pictures,
    }))
}

/// How a slide is rendered: the full record, or a shortened copy of it.
struct RecordView<'a> {
    title: Option<&'a str>,
    text: &'a str,
    notes: &'a str,
    pictures: &'a [(String, u64)],
    /// Set when `pictures` was cut: how many the slide really has.
    pictures_total: Option<usize>,
    truncated: bool,
}

/// Render one slide as a compact JSON object (slide number first; empty parts
/// omitted).
fn render_view(n: u32, r: &SlideRecord, include_notes: bool, v: &RecordView<'_>) -> String {
    let mut f: Vec<(&str, String)> = vec![("slide", n.to_string())];
    if let Some(t) = v.title {
        f.push(("title", js(&t)));
    }
    if !v.text.is_empty() {
        f.push(("text", js(&v.text)));
    }
    if include_notes {
        if !v.notes.is_empty() {
            f.push(("notes", js(&v.notes)));
        }
    } else if r.notes_chars > 0 {
        f.push(("notes_chars", r.notes_chars.to_string()));
    }
    if !v.pictures.is_empty() {
        let pics: Vec<String> = v
            .pictures
            .iter()
            .map(|(name, bytes)| {
                ordered_object_raw(&[("name", js(name)), ("bytes", bytes.to_string())])
            })
            .collect();
        f.push(("pictures", format!("[{}]", pics.join(","))));
    }
    if let Some(total) = v.pictures_total {
        f.push(("pictures_total", total.to_string()));
    }
    if v.truncated {
        f.push(("truncated", "true".to_string()));
    }
    ordered_object_raw(&f)
}

/// The full record of a slide.
fn render_record(n: u32, r: &SlideRecord, include_notes: bool) -> String {
    render_view(
        n,
        r,
        include_notes,
        &RecordView {
            title: r.title.as_deref(),
            text: &r.text,
            notes: &r.notes,
            pictures: &r.pictures,
            pictures_total: None,
            truncated: false,
        },
    )
}

/// Pictures kept, and title characters kept, when a slide must be shortened.
const SHRUNK_PICTURES: usize = 3;
const SHRUNK_TITLE_CHARS: usize = 200;

/// At most `max` bytes of `s`, cut at a character boundary.
fn prefix_bytes(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut cut = max;
    while !s.is_char_boundary(cut) {
        cut -= 1;
    }
    &s[..cut]
}

/// The longest prefix of `s` (in characters) for which `fits` holds; `fits("")`
/// must hold. Escaping makes the rendered size non-linear, so this searches.
fn longest_fitting(s: &str, fits: impl Fn(&str) -> bool) -> &str {
    if fits(s) {
        return s;
    }
    let ends: Vec<usize> = s.char_indices().map(|(i, _)| i).skip(1).collect();
    // ends[k] is the byte end of the (k+1)-char prefix; search k in [0, len).
    let (mut lo, mut hi) = (0usize, ends.len()); // number of chars kept
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        if fits(&s[..ends[mid - 1]]) {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    if lo == 0 {
        ""
    } else {
        &s[..ends[lo - 1]]
    }
}

/// A slide alone is bigger than the whole response budget (`limit` bytes): render
/// a shortened copy that FITS — title cut to 200 characters, the first three
/// pictures plus `pictures_total`, then as much text (then notes) as fits — and
/// say so with `truncated`. If even that skeleton does not fit, the title and
/// pictures go too; the last resort is `{"slide":n,"truncated":true}`. Every
/// candidate is measured before it is returned, so the reply can never be cut
/// mid-record.
fn render_shrunk(n: u32, r: &SlideRecord, include_notes: bool, limit: usize) -> String {
    let full = render_record(n, r, include_notes);
    if full.len() <= limit {
        return full;
    }
    // Nothing longer than the limit can be part of a fitting record.
    let text = prefix_bytes(&r.text, limit);
    let notes = if include_notes {
        prefix_bytes(&r.notes, limit)
    } else {
        ""
    };
    let cut = r.pictures.len() > SHRUNK_PICTURES;
    let skeletons = [
        (
            r.title
                .as_deref()
                .map(|t| prefix_chars(prefix_bytes(t, limit), SHRUNK_TITLE_CHARS)),
            &r.pictures[..r.pictures.len().min(SHRUNK_PICTURES)],
            cut.then_some(r.pictures.len()),
        ),
        (
            None,
            &r.pictures[..0],
            (!r.pictures.is_empty()).then_some(r.pictures.len()),
        ),
    ];
    for (title, pictures, pictures_total) in skeletons {
        let view = |text: &'_ str, notes: &'_ str| {
            render_view(
                n,
                r,
                include_notes,
                &RecordView {
                    title,
                    text,
                    notes,
                    pictures,
                    pictures_total,
                    truncated: true,
                },
            )
        };
        if view("", "").len() > limit {
            continue;
        }
        let kept_text = longest_fitting(text, |t| view(t, "").len() <= limit);
        let kept_notes = longest_fitting(notes, |m| view(kept_text, m).len() <= limit);
        let out = view(kept_text, kept_notes);
        if out.len() <= limit {
            return out;
        }
    }
    ordered_object_raw(&[("slide", n.to_string()), ("truncated", "true".to_string())])
}

/// The final guard of both text tools: a reply over the response budget would be
/// cut by it and stop being valid JSON, so refuse instead (only possible with a
/// budget too small for even one shortened slide).
fn within_budget(reply: String, budget: &ResponseBudgetConfig) -> SurgicalResult<String> {
    let over_bytes =
        budget.max_response_bytes > 0 && reply.len() > budget.max_response_bytes as usize;
    let over_lines =
        budget.max_response_lines > 0 && reply.lines().count() > budget.max_response_lines as usize;
    if over_bytes || over_lines {
        return Err(SurgicalError::invalid_param(
            format!(
                "The response budget ({} bytes / {} lines) is too small for even one slide.",
                budget.max_response_bytes, budget.max_response_lines
            ),
            "Raise [response_budget] max_response_bytes / max_response_lines.",
        ));
    }
    Ok(reply)
}

/// Text (and optionally notes) of a slide range, only what was asked for, paged to
/// the response budget. Returns compact line-oriented JSON.
pub fn pptx_extract(
    path_guard: &PathGuard,
    config: &Config,
    path: &str,
    req: &ExtractRequest,
) -> SurgicalResult<String> {
    if let Some(c) = &req.contains {
        if !(1..=CONTAINS_MAX_CHARS).contains(&c.chars().count()) {
            return Err(SurgicalError::invalid_param(
                format!("contains must be 1-{CONTAINS_MAX_CHARS} characters."),
                "Give a short phrase to look for.",
            ));
        }
    }
    let canonical = path_guard.validate(path)?;
    let (mut deck, _) = Deck::open(path_guard, &canonical, path)?;
    extract_impl(&mut deck, &config.response_budget, req)
}

fn extract_impl<R: Read + Seek>(
    deck: &mut Deck<R>,
    budget: &ResponseBudgetConfig,
    req: &ExtractRequest,
) -> SurgicalResult<String> {
    let parts = deck.slide_parts()?;
    let total = u32::try_from(parts.len()).unwrap_or(u32::MAX);
    if total == 0 {
        return Ok(ordered_object_raw(&[("slide_count", "0".to_string())]));
    }
    let start = req.start_slide.unwrap_or(1).max(1);
    if start > total {
        return Err(invalid_slide_range(start, total));
    }
    let end = req.end_slide.unwrap_or(total).min(total);
    if end < start {
        return Err(SurgicalError::invalid_param(
            format!("end_slide {end} is before start_slide {start}."),
            "Use end_slide >= start_slide.",
        ));
    }
    let want_notes = req.include_notes.unwrap_or(false);
    let needle = req.contains.as_ref().map(|c| c.to_lowercase());

    let mut pager = Pager::new(budget, HEADER_RESERVE);
    let mut records: Vec<String> = Vec::new();
    let mut next_slide: Option<u32> = None;
    let mut n = start;
    while n <= end {
        deck.deadline.check("reading slides")?;
        let part = &parts[(n - 1) as usize];
        let fetched = fetch_record(deck, part, want_notes, needle.as_deref());
        let record = match fetched {
            Ok(r) => r,
            // The per-call XML total ran out mid-scan: end the page at this slide.
            Err(_) if deck.exhausted() && n > start => {
                next_slide = Some(n);
                break;
            }
            Err(e) => return Err(e),
        };
        if let Some(rec) = record {
            let mut out = render_record(n, &rec, want_notes);
            if !pager.fits(out.len()) {
                if records.is_empty() {
                    // Always return at least one slide, shortened if it must be.
                    if let Some(room) = pager.room() {
                        out = render_shrunk(n, &rec, want_notes, room);
                    }
                } else {
                    next_slide = Some(n);
                    break;
                }
            }
            pager.push(out.len());
            records.push(out);
        }
        n += 1;
    }

    let mut header: Vec<(&str, String)> = vec![("slide_count", total.to_string())];
    if needle.is_some() {
        header.push(("matched", records.len().to_string()));
    }
    if let Some(k) = next_slide {
        header.push(("next_slide", k.to_string()));
    }
    within_budget(assemble_records(&header, "slides", &records), budget)
}

/// One embedded picture as an image the model can see (same pipeline, options and
/// metadata as `read_media_file`, including `crop_*`). `name` is a short file name
/// from `pptx_extract` (or the full `ppt/media/...` path).
pub fn pptx_image(
    path_guard: &PathGuard,
    config: &Config,
    path: &str,
    name: &str,
    max_dimension: Option<u32>,
    crop: CropArgs,
) -> SurgicalResult<MediaReply> {
    let entry = resolve_picture_name(name)?;
    let canonical = path_guard.validate(path)?;
    let opts = ImageOptions::resolve(max_dimension, None, crop, &config.defaults)?
        .with_text_budget(config.response_budget.max_response_bytes);
    let (mut deck, _) = Deck::open(path_guard, &canonical, path)?;

    let bytes = deck.read_picture(&entry, path_guard.effective_image_limit())?;
    let deadline = deck.deadline;
    drop(deck);
    // Vector pictures PowerPoint embeds: report what it is, don't try to render it.
    if let Sniffed::Vector(kind) = media::sniff(&bytes) {
        return Err(SurgicalError::new(
            ErrorCode::BinaryFile,
            format!(
                "Unsupported media format: picture '{name}' is a {} vector image ({} bytes); EMF/WMF cannot be rendered by this server.",
                kind.to_uppercase(),
                bytes.len()
            ),
            format!(
                "Export the picture as PNG or JPEG from PowerPoint. Supported formats: {}.",
                media::SUPPORTED_FORMATS
            ),
        ));
    }
    let ext = entry.rsplit_once('.').map(|(_, e)| e);
    // The image pipeline continues under the deadline the deck read started.
    media::reply_with_deadline(&bytes, ext, &opts, deadline)
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
pub(crate) mod testutil {
    //! Builds small decks in code (zip + XML strings) — no fixtures on disk.
    use std::io::{Cursor, Write};
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    pub const P_NS: &str = r#"xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main""#;
    pub const REL_NS: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
    pub const REL_BASE: &str =
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships";

    /// A `p:sp` text shape. `ph` = placeholder type; `paras` = one entry per `a:p`
    /// (a `\n` inside an entry becomes an `a:br`).
    pub fn sp(ph: Option<&str>, paras: &[&str]) -> String {
        let ph_xml = ph
            .map(|t| format!(r#"<p:ph type="{t}"/>"#))
            .unwrap_or_default();
        let body: String = paras.iter().map(|p| para(p)).collect();
        format!(
            r#"<p:sp><p:nvSpPr><p:cNvPr id="2" name="Shape"/><p:cNvSpPr/><p:nvPr>{ph_xml}</p:nvPr></p:nvSpPr><p:spPr/><p:txBody><a:bodyPr/><a:lstStyle/>{body}</p:txBody></p:sp>"#
        )
    }

    pub fn para(text: &str) -> String {
        let runs = text
            .split('\n')
            .map(|l| format!(r#"<a:r><a:rPr lang="en-US"/><a:t>{}</a:t></a:r>"#, esc(l)))
            .collect::<Vec<_>>()
            .join("<a:br/>");
        format!("<a:p>{runs}</a:p>")
    }

    pub fn esc(s: &str) -> String {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    }

    pub fn table(rows: &[&[&str]]) -> String {
        let trs: String = rows
            .iter()
            .map(|r| {
                let tcs: String = r
                    .iter()
                    .map(|c| {
                        format!(
                            "<a:tc><a:txBody><a:bodyPr/><a:lstStyle/>{}</a:txBody><a:tcPr/></a:tc>",
                            para(c)
                        )
                    })
                    .collect();
                format!(r#"<a:tr h="370840">{tcs}</a:tr>"#)
            })
            .collect();
        format!(
            r#"<p:graphicFrame><p:nvGraphicFramePr><p:cNvPr id="3" name="Table"/><p:cNvGraphicFramePr/><p:nvPr/></p:nvGraphicFramePr><p:xfrm/><a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/table"><a:tbl><a:tblPr/><a:tblGrid/>{trs}</a:tbl></a:graphicData></a:graphic></p:graphicFrame>"#
        )
    }

    pub fn pic(rid: &str) -> String {
        format!(
            r#"<p:pic><p:nvPicPr><p:cNvPr id="4" name="Picture"/><p:cNvPicPr/><p:nvPr/></p:nvPicPr><p:blipFill><a:blip r:embed="{rid}"/><a:stretch/></p:blipFill><p:spPr/></p:pic>"#
        )
    }

    pub fn slide_xml(shapes: &[String]) -> String {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><p:sld {P_NS}><p:cSld><p:spTree><p:nvGrpSpPr/><p:grpSpPr/>{}</p:spTree></p:cSld></p:sld>"#,
            shapes.concat()
        )
    }

    pub fn notes_xml(body: &[&str]) -> String {
        slide_xml(&[
            sp(Some("sldImg"), &[]),
            sp(Some("body"), body),
            sp(Some("sldNum"), &["7"]),
        ])
    }

    pub fn rels_xml(rels: &[(&str, &str, &str)]) -> String {
        let items: String = rels
            .iter()
            .map(|(id, ty, target)| {
                format!(r#"<Relationship Id="{id}" Type="{REL_BASE}/{ty}" Target="{target}"/>"#)
            })
            .collect();
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="{REL_NS}">{items}</Relationships>"#
        )
    }

    pub fn presentation_xml(order: &[&str]) -> String {
        let ids: String = order
            .iter()
            .enumerate()
            .map(|(i, rid)| format!(r#"<p:sldId id="{}" r:id="{rid}"/>"#, 256 + i))
            .collect();
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><p:presentation {P_NS}><p:sldIdLst>{ids}</p:sldIdLst></p:presentation>"#
        )
    }

    pub fn core_xml(title: &str, author: &str) -> String {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:title>{}</dc:title><dc:creator>{}</dc:creator></cp:coreProperties>"#,
            esc(title),
            esc(author)
        )
    }

    /// Zip `(name, bytes)` entries into an archive (deflated).
    pub fn zip_of(parts: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let mut w = ZipWriter::new(Cursor::new(Vec::new()));
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for (name, data) in parts {
            w.start_file(*name, opts).unwrap();
            w.write_all(data).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    pub fn zip_of_stored(parts: &[(String, Vec<u8>)]) -> Vec<u8> {
        let mut w = ZipWriter::new(Cursor::new(Vec::new()));
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        for (name, data) in parts {
            w.start_file(name.as_str(), opts).unwrap();
            w.write_all(data).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    /// The reference test deck. Presentation order is slide2 → slide1 (file order
    /// differs), slide 1 (= slide2.xml) has a title, body, notes and a picture,
    /// slide 2 (= slide1.xml) has a table.
    ///
    /// Presentation order:  [1] ppt/slides/slide2.xml   [2] ppt/slides/slide1.xml
    pub fn sample_deck(picture: &[u8]) -> Vec<u8> {
        zip_of(&[
            ("[Content_Types].xml", b"<Types/>".to_vec()),
            (
                "ppt/presentation.xml",
                presentation_xml(&["rId10", "rId11"]).into_bytes(),
            ),
            (
                "ppt/_rels/presentation.xml.rels",
                rels_xml(&[
                    ("rId11", "slide", "slides/slide1.xml"),
                    ("rId10", "slide", "slides/slide2.xml"),
                ])
                .into_bytes(),
            ),
            (
                "ppt/slides/slide1.xml",
                slide_xml(&[
                    sp(Some("title"), &["Quarterly numbers"]),
                    table(&[
                        &["Region", "Sales"],
                        &["North", "10"],
                        &["", ""],
                        &["South", "20"],
                    ]),
                ])
                .into_bytes(),
            ),
            (
                "ppt/slides/slide2.xml",
                slide_xml(&[
                    sp(Some("ctrTitle"), &["Welcome", "to the deck"]),
                    sp(None, &["First bullet", "Second\nline of bullet"]),
                    pic("rId5"),
                    pic("rId5"),
                ])
                .into_bytes(),
            ),
            (
                "ppt/slides/_rels/slide2.xml.rels",
                rels_xml(&[
                    ("rId5", "image", "../media/image1.png"),
                    ("rId6", "notesSlide", "../notesSlides/notesSlide1.xml"),
                ])
                .into_bytes(),
            ),
            (
                "ppt/notesSlides/notesSlide1.xml",
                notes_xml(&["Remember to smile", "Mention the budget"]).into_bytes(),
            ),
            ("ppt/media/image1.png", picture.to_vec()),
            (
                "docProps/core.xml",
                core_xml("Board & Review", "A. Author").into_bytes(),
            ),
        ])
    }

    /// One slide of a generated deck.
    #[derive(Clone, Default)]
    pub struct SlideSpec {
        pub title: Option<String>,
        pub body: Vec<String>,
        pub notes: Option<String>,
        /// `(file name under ppt/media, bytes)`.
        pub pictures: Vec<(String, Vec<u8>)>,
    }

    impl SlideSpec {
        pub fn new(title: &str, body: &[&str]) -> Self {
            Self {
                title: Some(title.to_string()),
                body: body.iter().map(|s| s.to_string()).collect(),
                ..Self::default()
            }
        }

        /// A slide with no title placeholder.
        pub fn untitled(body: &[&str]) -> Self {
            Self {
                body: body.iter().map(|s| s.to_string()).collect(),
                ..Self::default()
            }
        }

        pub fn notes(mut self, text: &str) -> Self {
            self.notes = Some(text.to_string());
            self
        }

        pub fn picture(mut self, name: &str, data: Vec<u8>) -> Self {
            self.pictures.push((name.to_string(), data));
            self
        }
    }

    /// A deck whose presentation order is the order of `slides` (slide1.xml,
    /// slide2.xml, ...), with notes, pictures and core properties as specified.
    pub fn deck_of(slides: &[SlideSpec]) -> Vec<u8> {
        let mut parts: Vec<(String, Vec<u8>)> = Vec::new();
        let mut order = Vec::new();
        let mut pres_rels = Vec::new();
        let mut media_done: Vec<String> = Vec::new();
        for (i, spec) in slides.iter().enumerate() {
            let n = i + 1;
            let mut shapes = Vec::new();
            if let Some(t) = &spec.title {
                shapes.push(sp(Some("title"), &[t.as_str()]));
            }
            if !spec.body.is_empty() {
                let body: Vec<&str> = spec.body.iter().map(String::as_str).collect();
                shapes.push(sp(None, &body));
            }
            let mut rels: Vec<(String, &str, String)> = Vec::new();
            for (k, (name, data)) in spec.pictures.iter().enumerate() {
                let rid = format!("rIdP{k}");
                shapes.push(pic(&rid));
                rels.push((rid, "image", format!("../media/{name}")));
                if !media_done.contains(name) {
                    media_done.push(name.clone());
                    parts.push((format!("ppt/media/{name}"), data.clone()));
                }
            }
            if let Some(notes) = &spec.notes {
                rels.push((
                    "rIdN".to_string(),
                    "notesSlide",
                    format!("../notesSlides/notesSlide{n}.xml"),
                ));
                parts.push((
                    format!("ppt/notesSlides/notesSlide{n}.xml"),
                    notes_xml(&[notes.as_str()]).into_bytes(),
                ));
            }
            parts.push((
                format!("ppt/slides/slide{n}.xml"),
                slide_xml(&shapes).into_bytes(),
            ));
            if !rels.is_empty() {
                let refs: Vec<(&str, &str, &str)> = rels
                    .iter()
                    .map(|(a, b, c)| (a.as_str(), *b, c.as_str()))
                    .collect();
                parts.push((
                    format!("ppt/slides/_rels/slide{n}.xml.rels"),
                    rels_xml(&refs).into_bytes(),
                ));
            }
            order.push(format!("rId{n}"));
            pres_rels.push((format!("rId{n}"), format!("slides/slide{n}.xml")));
        }
        let order_refs: Vec<&str> = order.iter().map(String::as_str).collect();
        parts.push((
            "ppt/presentation.xml".to_string(),
            presentation_xml(&order_refs).into_bytes(),
        ));
        let rel_refs: Vec<(&str, &str, &str)> = pres_rels
            .iter()
            .map(|(id, target)| (id.as_str(), "slide", target.as_str()))
            .collect();
        parts.push((
            "ppt/_rels/presentation.xml.rels".to_string(),
            rels_xml(&rel_refs).into_bytes(),
        ));
        parts.push((
            "docProps/core.xml".to_string(),
            core_xml("Gen Deck", "Gen Author").into_bytes(),
        ));
        zip_of_stored(&parts)
    }

    /// Patch the declared uncompressed size of the FIRST entry in a zip (both the
    /// local header and the central directory) — a "lying header".
    pub fn lie_about_size(zip: &mut [u8], declared: u32) {
        let find = |sig: &[u8; 4]| zip.windows(4).position(|w| w == sig).unwrap();
        let local = find(b"PK\x03\x04");
        let central = find(b"PK\x01\x02");
        zip[local + 22..local + 26].copy_from_slice(&declared.to_le_bytes());
        zip[central + 24..central + 28].copy_from_slice(&declared.to_le_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::*;
    use super::*;
    use crate::tools::media::testutil as img;
    use crate::tools::zipguard::MAX_ENTRIES;
    use serde_json::{json, Value};
    use std::fs;
    use std::io::Cursor;

    fn tmpdir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sfs-pptx-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn guard(dir: &Path) -> PathGuard {
        PathGuard::new(&[dir.to_string_lossy().to_string()], false, 50 << 20).unwrap()
    }

    fn write_deck(dir: &Path, name: &str, bytes: &[u8]) -> String {
        let p = dir.join(name);
        fs::write(&p, bytes).unwrap();
        p.to_string_lossy().to_string()
    }

    fn config() -> Config {
        Config::from_directories(vec![std::env::temp_dir().to_string_lossy().to_string()]).unwrap()
    }

    fn tiny_png() -> Vec<u8> {
        img::png(&img::gradient(24, 16))
    }

    /// Parse a reply; fails the test if it is not valid JSON.
    fn parse(text: &str) -> Value {
        serde_json::from_str(text)
            .unwrap_or_else(|e| panic!("reply is not valid JSON ({e}): {text}"))
    }

    /// A reply is compact and line-oriented: no line is indented, and no key/value
    /// is followed by a space.
    fn assert_compact(text: &str) {
        for line in text.lines() {
            assert!(
                !line.starts_with(' ') && !line.starts_with('\t'),
                "indented: {line}"
            );
        }
        assert!(!text.contains("\": "), "pretty-printed: {text}");
    }

    fn cfg_budget(max_bytes: u32, max_lines: u32) -> Config {
        let mut c = config();
        c.response_budget.max_response_bytes = max_bytes;
        c.response_budget.max_response_lines = max_lines;
        c
    }

    // The safety tests below were written against these simple shapes, so these
    // wrappers (which shadow the real tools) keep their call sites unchanged: a
    // default-argument call, its reply parsed (and so proven valid JSON).
    fn pptx_info(g: &PathGuard, path: &str) -> SurgicalResult<Value> {
        super::pptx_info(g, &config(), path, None, None).map(|s| parse(&s))
    }

    fn pptx_extract(
        g: &PathGuard,
        path: &str,
        start: Option<u32>,
        end: Option<u32>,
        notes: Option<bool>,
    ) -> SurgicalResult<Value> {
        let req = ExtractRequest {
            start_slide: start,
            end_slide: end,
            include_notes: notes,
            contains: None,
        };
        super::pptx_extract(g, &config(), path, &req).map(|s| parse(&s))
    }

    fn pptx_image(
        g: &PathGuard,
        cfg: &Config,
        path: &str,
        name: &str,
        max_dimension: Option<u32>,
    ) -> SurgicalResult<MediaReply> {
        super::pptx_image(g, cfg, path, name, max_dimension, CropArgs::default())
    }

    /// Unwrap an image reply into (parsed metadata, picture).
    fn image_reply(r: SurgicalResult<MediaReply>) -> (Value, Option<media::EncodedImage>) {
        match r.unwrap() {
            MediaReply::Image { meta, image } => (parse(&meta), image),
            other => panic!("expected an image reply, got {other:?}"),
        }
    }

    fn keys(v: &Value) -> Vec<&str> {
        let mut k: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        k.sort_unstable();
        k
    }

    /// `n` untitled-or-titled slides, each with a body of about `body_chars`.
    fn numbered_deck(n: usize, body_chars: usize) -> Vec<u8> {
        let slides: Vec<SlideSpec> = (1..=n)
            .map(|i| {
                let body = format!("{} ", i).repeat(1) + &"lorem ipsum ".repeat(body_chars / 12);
                SlideSpec::new(&format!("Slide {i}"), &[body.as_str()])
            })
            .collect();
        deck_of(&slides)
    }

    /// Follow `next_slide` through a whole deck, returning every reply and the
    /// slide numbers in the order they were returned.
    fn page_through(
        g: &PathGuard,
        cfg: &Config,
        path: &str,
        mut req: ExtractRequest,
    ) -> (Vec<String>, Vec<u64>) {
        let (mut replies, mut slides) = (Vec::new(), Vec::new());
        for _ in 0..500 {
            let text = super::pptx_extract(g, cfg, path, &req).unwrap();
            let v = parse(&text);
            for s in v["slides"].as_array().into_iter().flatten() {
                slides.push(s["slide"].as_u64().unwrap());
            }
            let next = v["next_slide"].as_u64();
            replies.push(text);
            match next {
                Some(k) => req.start_slide = Some(k as u32),
                None => return (replies, slides),
            }
        }
        panic!("paging did not terminate");
    }

    #[test]
    fn info_is_a_compact_overview_with_positional_rows() {
        let dir = tmpdir("info");
        let path = write_deck(&dir, "d.pptx", &sample_deck(&tiny_png()));
        let text = super::pptx_info(&guard(&dir), &config(), &path, None, None).unwrap();
        let v = parse(&text);
        // Header: counts and (when present) title/author; nothing else.
        assert_eq!(
            keys(&v),
            [
                "author",
                "columns",
                "file_size_bytes",
                "rows",
                "slide_count",
                "title"
            ]
        );
        assert_eq!(v["slide_count"], 2);
        assert_eq!(v["title"], "Board & Review");
        assert_eq!(v["author"], "A. Author");
        assert!(v["file_size_bytes"].as_u64().unwrap() > 0);
        assert_eq!(
            v["columns"],
            json!(["slide", "title", "text_chars", "notes_chars", "pictures"])
        );
        // Presentation order is slide2.xml first although slide1.xml is first in the
        // file. Title text is NOT counted in text_chars; the repeated blip counts once.
        assert_eq!(v["rows"][0], json!([1, "Welcome to the deck", 34, 36, 1]));
        assert_eq!(v["rows"][1], json!([2, "Quarterly numbers", 36, 0, 0]));
        // One row per line, no indentation: header line, two rows, closing line.
        assert_compact(&text);
        assert_eq!(text.lines().count(), 4, "{text}");
        assert!(text.contains("\"rows\":[\n[1,"), "{text}");
        assert!(text.ends_with("\n]}"), "{text}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn extract_defaults_are_only_what_was_asked_for() {
        let dir = tmpdir("extract");
        let png = tiny_png();
        let path = write_deck(&dir, "d.pptx", &sample_deck(&png));
        let text = super::pptx_extract(&guard(&dir), &config(), &path, &ExtractRequest::default())
            .unwrap();
        let v = parse(&text);
        // Header: slide_count only (no range echo, no next_slide on a full read).
        assert_eq!(keys(&v), ["slide_count", "slides"]);
        assert_eq!(v["slide_count"], 2);
        let s = v["slides"].as_array().unwrap();

        // Slide 1: the title is its own field and is NOT repeated in `text`; notes are
        // opt-in, so only their size is reported; pictures carry a short name + bytes.
        assert_eq!(
            keys(&s[0]),
            ["notes_chars", "pictures", "slide", "text", "title"]
        );
        assert_eq!(s[0]["slide"], 1);
        assert_eq!(s[0]["title"], "Welcome to the deck");
        assert_eq!(s[0]["text"], "First bullet\nSecond\nline of bullet");
        assert_eq!(s[0]["notes_chars"], 36);
        assert_eq!(
            s[0]["pictures"],
            json!([{"name": "image1.png", "bytes": png.len()}])
        );

        // Slide 2: a table — one line per row, cells joined by " | "; the empty row is
        // dropped; no notes, no pictures -> no such keys at all.
        assert_eq!(keys(&s[1]), ["slide", "text", "title"]);
        assert_eq!(s[1]["title"], "Quarterly numbers");
        assert_eq!(s[1]["text"], "Region | Sales\nNorth | 10\nSouth | 20");

        // The picture object keeps its key order: name first, then bytes.
        assert!(
            text.contains(r#""pictures":[{"name":"image1.png","bytes":"#),
            "{text}"
        );
        // Compact, one slide per line.
        assert_compact(&text);
        assert_eq!(text.lines().count(), 4, "{text}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn notes_are_opt_in_and_only_non_empty_notes_are_added() {
        let dir = tmpdir("notes");
        let path = write_deck(&dir, "d.pptx", &sample_deck(&tiny_png()));
        let g = guard(&dir);
        // Default (off): `notes_chars` tells the model they exist and how big they are.
        let v = pptx_extract(&g, &path, None, None, None).unwrap();
        assert!(v["slides"][0].get("notes").is_none());
        assert_eq!(v["slides"][0]["notes_chars"], 36);
        assert!(
            v["slides"][1].get("notes_chars").is_none(),
            "no notes -> no key"
        );
        // On: `notes` only when non-empty, and then no `notes_chars`.
        let v = pptx_extract(&g, &path, None, None, Some(true)).unwrap();
        assert_eq!(
            v["slides"][0]["notes"],
            "Remember to smile\nMention the budget"
        );
        assert!(v["slides"][0].get("notes_chars").is_none());
        assert!(
            v["slides"][1].get("notes").is_none(),
            "empty notes are omitted"
        );
        assert!(v["slides"][1].get("notes_chars").is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn extract_range_header_is_minimal_and_out_of_range_is_a_structured_error() {
        let dir = tmpdir("range");
        let path = write_deck(&dir, "d.pptx", &sample_deck(&tiny_png()));
        let g = guard(&dir);

        // end past the deck is simply clamped — no `range_clamped`, no start/end echo.
        let v = pptx_extract(&g, &path, Some(2), Some(99), None).unwrap();
        assert_eq!(keys(&v), ["slide_count", "slides"]);
        assert_eq!(v["slides"].as_array().unwrap().len(), 1);
        assert_eq!(v["slides"][0]["slide"], 2);
        // start 0 is clamped up to 1.
        let v = pptx_extract(&g, &path, Some(0), Some(1), None).unwrap();
        assert_eq!(v["slides"].as_array().unwrap().len(), 1);
        assert_eq!(v["slides"][0]["slide"], 1);

        // A range outside the deck is a short structured error that states slide_count.
        let err = super::pptx_extract(
            &g,
            &config(),
            &path,
            &ExtractRequest {
                start_slide: Some(10),
                end_slide: Some(12),
                ..ExtractRequest::default()
            },
        )
        .unwrap_err();
        assert_eq!(err.0.code, ErrorCode::InvalidParam);
        assert!(err.0.message.contains("slide_count 2"), "{}", err.0.message);
        assert!(err.0.to_json().len() < 250, "short: {}", err.0.to_json());
        // An inverted range is an error too.
        let err = super::pptx_extract(
            &g,
            &config(),
            &path,
            &ExtractRequest {
                start_slide: Some(2),
                end_slide: Some(1),
                ..ExtractRequest::default()
            },
        )
        .unwrap_err();
        assert_eq!(err.0.code, ErrorCode::InvalidParam);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn falls_back_to_numeric_file_order_without_presentation_xml() {
        let dir = tmpdir("order");
        // Entries deliberately written 10, 2, 1 — numeric order (not name order,
        // not file order) must win: 1, 2, 10.
        let bytes = zip_of(&[
            (
                "ppt/slides/slide10.xml",
                slide_xml(&[sp(Some("title"), &["ten"])]).into_bytes(),
            ),
            (
                "ppt/slides/slide2.xml",
                slide_xml(&[sp(Some("title"), &["two"])]).into_bytes(),
            ),
            (
                "ppt/slides/slide1.xml",
                slide_xml(&[sp(Some("title"), &["one"])]).into_bytes(),
            ),
        ]);
        let path = write_deck(&dir, "d.pptx", &bytes);
        let v = pptx_extract(&guard(&dir), &path, None, None, None).unwrap();
        let titles: Vec<&str> = v["slides"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["title"].as_str().unwrap())
            .collect();
        assert_eq!(titles, ["one", "two", "ten"]);

        // presentation.xml present but with no sldIdLst entries: same fallback.
        let bytes = zip_of(&[
            ("ppt/presentation.xml", presentation_xml(&[]).into_bytes()),
            (
                "ppt/slides/slide1.xml",
                slide_xml(&[sp(Some("title"), &["only"])]).into_bytes(),
            ),
        ]);
        let path = write_deck(&dir, "e.pptx", &bytes);
        assert_eq!(pptx_info(&guard(&dir), &path).unwrap()["slide_count"], 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn edge_cases_empty_slide_missing_rels_and_titles() {
        let dir = tmpdir("edge");
        let bytes = zip_of(&[
            (
                "ppt/presentation.xml",
                presentation_xml(&["rId1", "rId2", "rId3"]).into_bytes(),
            ),
            (
                "ppt/_rels/presentation.xml.rels",
                rels_xml(&[
                    ("rId1", "slide", "slides/slide1.xml"),
                    ("rId2", "slide", "slides/slide2.xml"),
                    ("rId3", "slide", "slides/slide3.xml"),
                ])
                .into_bytes(),
            ),
            // An empty slide: a shape tree with nothing in it.
            ("ppt/slides/slide1.xml", slide_xml(&[]).into_bytes()),
            // No title placeholder: an overview row falls back to the first line,
            // cut to 80 characters; the extract has no (synthesized) title.
            (
                "ppt/slides/slide2.xml",
                slide_xml(&[sp(None, &[&"x".repeat(150)]), sp(None, &["second"])]).into_bytes(),
            ),
            // References a picture but has NO rels part at all: tolerated, no pictures.
            (
                "ppt/slides/slide3.xml",
                slide_xml(&[pic("rId9")]).into_bytes(),
            ),
            // (no ppt/slides/_rels/* anywhere, no notes, no docProps)
        ]);
        let path = write_deck(&dir, "d.pptx", &bytes);
        let g = guard(&dir);

        let info = pptx_info(&g, &path).unwrap();
        assert_eq!(
            keys(&info),
            ["columns", "file_size_bytes", "rows", "slide_count"],
            "no title/author keys"
        );
        assert_eq!(info["rows"][0], json!([1, "", 0, 0, 0]));
        assert_eq!(info["rows"][1], json!([2, "x".repeat(80), 157, 0, 0]));
        assert_eq!(info["rows"][2], json!([3, "", 0, 0, 0]));

        let text = super::pptx_extract(&g, &config(), &path, &ExtractRequest::default()).unwrap();
        // An empty slide is just its number; an untitled slide has no title key.
        assert!(text.contains("\n{\"slide\":1},\n"), "{text}");
        assert!(text.contains("\n{\"slide\":3}\n"), "{text}");
        let v = parse(&text);
        assert_eq!(keys(&v["slides"][1]), ["slide", "text"]);
        assert_eq!(
            v["slides"][1]["text"],
            format!("{}\nsecond", "x".repeat(150))
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mc_fallback_content_is_not_duplicated_and_xml_entities_decode() {
        let dir = tmpdir("alt");
        let body = r#"<mc:AlternateContent xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006"><mc:Choice Requires="x"><p:sp><p:nvSpPr><p:cNvPr id="9" name="c"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr><p:txBody><a:p><a:r><a:t>Fish &amp; chips</a:t></a:r></a:p></p:txBody></p:sp></mc:Choice><mc:Fallback><p:sp><p:nvSpPr><p:cNvPr id="9" name="f"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr><p:txBody><a:p><a:r><a:t>FALLBACK DUPLICATE</a:t></a:r></a:p></p:txBody></p:sp></mc:Fallback></mc:AlternateContent>"#;
        let bytes = zip_of(&[(
            "ppt/slides/slide1.xml",
            slide_xml(&[body.to_string()]).into_bytes(),
        )]);
        let path = write_deck(&dir, "d.pptx", &bytes);
        let v = pptx_extract(&guard(&dir), &path, None, None, None).unwrap();
        assert_eq!(v["slides"][0]["text"], "Fish & chips");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pptx_image_returns_the_embedded_picture_with_minimal_metadata() {
        let dir = tmpdir("image");
        let png = tiny_png();
        let path = write_deck(&dir, "d.pptx", &sample_deck(&png));
        let g = guard(&dir);

        // The short name (as listed by pptx_extract) and the full path both work.
        for name in ["image1.png", "ppt/media/image1.png"] {
            let (meta, image) = image_reply(pptx_image(&g, &config(), &path, name, None));
            let image = image.expect("picture block");
            assert_eq!(
                image.data, png,
                "tiny picture passes through unchanged ({name})"
            );
            assert_eq!(image.mime, "image/png");
            // No path, no name, no mime_type echo; just the four always-fields.
            assert_eq!(keys(&meta), ["format", "height", "size_bytes", "width"]);
            assert_eq!(
                (meta["width"].as_u64(), meta["height"].as_u64()),
                (Some(24), Some(16))
            );
        }

        // max_dimension applies exactly as for read_media_file (clamped to >= 64).
        let big = img::png(&img::gradient(300, 200));
        let path2 = write_deck(&dir, "big.pptx", &sample_deck(&big));
        let (meta, _) = image_reply(pptx_image(&g, &config(), &path2, "image1.png", Some(64)));
        assert_eq!(meta["returned"][0], 64);
        assert_eq!(
            keys(&meta),
            ["format", "height", "returned", "size_bytes", "width"]
        );
        // The default is 1024: a 2000x1000 picture comes back 1024 wide.
        let huge = img::png(&img::gradient(2000, 1000));
        let path3 = write_deck(&dir, "huge.pptx", &sample_deck(&huge));
        let (meta, _) = image_reply(pptx_image(&g, &config(), &path3, "image1.png", None));
        assert_eq!(meta["returned"], json!([1024, 512]));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pptx_image_crop_works_like_read_media_file() {
        let dir = tmpdir("imgcrop");
        let png = img::png(&img::gradient(300, 200));
        let path = write_deck(&dir, "d.pptx", &sample_deck(&png));
        let g = guard(&dir);
        let crop = CropArgs {
            x: Some(250),
            y: Some(10),
            width: Some(100),
            height: Some(50),
        };
        let (meta, image) = image_reply(super::pptx_image(
            &g,
            &config(),
            &path,
            "image1.png",
            None,
            crop,
        ));
        assert_eq!(
            meta["crop"],
            json!([250, 10, 50, 50]),
            "clamped to the picture"
        );
        assert_eq!(meta["returned"], json!([50, 50]));
        assert!(image.is_some());
        // A partial crop is a clear error (and costs no deck parsing).
        let err = super::pptx_image(
            &g,
            &config(),
            &path,
            "image1.png",
            None,
            CropArgs {
                x: Some(1),
                ..CropArgs::default()
            },
        )
        .unwrap_err();
        assert_eq!(err.0.code, ErrorCode::InvalidParam);
        // An empty intersection too.
        let err = super::pptx_image(
            &g,
            &config(),
            &path,
            "image1.png",
            None,
            CropArgs {
                x: Some(300),
                y: Some(0),
                width: Some(10),
                height: Some(10),
            },
        )
        .unwrap_err();
        assert_eq!(err.0.code, ErrorCode::InvalidParam);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pptx_image_validates_the_picture_name_strictly() {
        let dir = tmpdir("names");
        let path = write_deck(&dir, "d.pptx", &sample_deck(&tiny_png()));
        let g = guard(&dir);
        for bad in [
            // full form, exactly as before
            "ppt/media/../slides/slide1.xml",
            "ppt/media/..",
            "ppt\\media\\image1.png",
            "ppt/media\\image1.png",
            "/ppt/media/image1.png",
            "ppt/slides/slide1.xml",
            "ppt/media/",
            "ppt/media//image1.png",
            "ppt/media/./image1.png",
            "ppt/media/image1.png\0",
            "ppt/media/ima\nge1.png",
            // short form: [A-Za-z0-9._-]{1,128}, no leading dot, no ".."
            "",
            "../ppt/media/image1.png",
            "docProps/core.xml",
            "a/b.png",
            ".hidden.png",
            "a b.png",
            "a..b.png",
            "image1.png\n",
            "image1.png/",
            "ünï.png",
            "..",
            ".",
        ] {
            let err = pptx_image(&g, &config(), &path, bad, None).unwrap_err();
            assert_eq!(err.0.code, ErrorCode::PptxParseError, "{bad:?}");
            assert!(
                err.0.message.contains("Invalid picture name"),
                "{bad:?}: {}",
                err.0.message
            );
        }
        let too_long = format!("{}.png", "a".repeat(129));
        assert!(pptx_image(&g, &config(), &path, &too_long, None).is_err());
        let longest_ok = format!("{}.png", "a".repeat(124)); // 128 chars: valid, just absent
        let err = pptx_image(&g, &config(), &path, &longest_ok, None).unwrap_err();
        assert!(err.0.message.contains("not in"), "{}", err.0.message);
        // Well-formed but absent from the archive (short and full form).
        for name in ["nope.png", "ppt/media/nope.png"] {
            let err = pptx_image(&g, &config(), &path, name, None).unwrap_err();
            assert!(err.0.message.contains("not in"), "{}", err.0.message);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn short_name_rules() {
        for ok in ["image1.png", "a", "A_b-c.9.jpeg", "x".repeat(128).as_str()] {
            assert!(is_short_name(ok), "{ok}");
        }
        for bad in [
            "",
            ".a",
            "a..b",
            "a b",
            "a/b",
            "é",
            "x".repeat(129).as_str(),
        ] {
            assert!(!is_short_name(bad), "{bad}");
        }
        assert_eq!(display_picture_name("ppt/media/image3.png"), "image3.png");
        assert_eq!(
            display_picture_name("ppt/media/my pic.png"),
            "ppt/media/my pic.png"
        );
        assert_eq!(
            resolve_picture_name("image3.png").unwrap(),
            "ppt/media/image3.png"
        );
        assert_eq!(
            resolve_picture_name("ppt/media/my pic.png").unwrap(),
            "ppt/media/my pic.png"
        );
    }

    #[test]
    fn pptx_image_reports_emf_as_unsupported_not_a_panic() {
        let dir = tmpdir("emf");
        let mut emf = vec![0u8; 120];
        emf[0] = 1;
        emf[40..44].copy_from_slice(b" EMF");
        let bytes = zip_of(&[
            ("ppt/media/image2.emf", emf),
            ("ppt/slides/slide1.xml", slide_xml(&[]).into_bytes()),
        ]);
        let path = write_deck(&dir, "d.pptx", &bytes);
        let err =
            pptx_image(&guard(&dir), &config(), &path, "ppt/media/image2.emf", None).unwrap_err();
        assert_eq!(err.0.code, ErrorCode::BinaryFile);
        assert!(err.0.message.contains("EMF"));
        assert!(err.0.message.contains("image2.emf"));
        assert!(err.0.message.contains("120 bytes"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pictures_list_shows_short_names_and_sizes_for_vector_pictures_too() {
        let dir = tmpdir("emflist");
        let mut emf = vec![0u8; 80];
        emf[0] = 1;
        emf[40..44].copy_from_slice(b" EMF");
        let bytes = zip_of(&[
            (
                "ppt/slides/slide1.xml",
                slide_xml(&[pic("rId1")]).into_bytes(),
            ),
            (
                "ppt/slides/_rels/slide1.xml.rels",
                rels_xml(&[("rId1", "image", "../media/chart.emf")]).into_bytes(),
            ),
            ("ppt/media/chart.emf", emf),
        ]);
        let path = write_deck(&dir, "d.pptx", &bytes);
        let v = pptx_extract(&guard(&dir), &path, None, None, None).unwrap();
        assert_eq!(
            v["slides"][0]["pictures"],
            json!([{"name": "chart.emf", "bytes": 80}])
        );
        // ...and viewing it by that short name is a clear unsupported-format error.
        let err = pptx_image(&guard(&dir), &config(), &path, "chart.emf", None).unwrap_err();
        assert_eq!(err.0.code, ErrorCode::BinaryFile);
        assert!(err.0.message.contains("EMF") && err.0.message.contains("80 bytes"));
        let _ = fs::remove_dir_all(&dir);
    }

    // ── Paging, searching, budgets ──

    #[test]
    fn self_paging_covers_every_slide_once_and_every_page_fits_the_budget() {
        let dir = tmpdir("paging");
        let path = write_deck(&dir, "d.pptx", &numbered_deck(30, 240));
        let g = guard(&dir);
        let cfg = cfg_budget(2_000, 200);
        let (replies, slides) = page_through(&g, &cfg, &path, ExtractRequest::default());
        assert!(
            replies.len() >= 4,
            "the budget really forced paging: {}",
            replies.len()
        );
        assert_eq!(
            slides,
            (1..=30).collect::<Vec<u64>>(),
            "no slide skipped or repeated"
        );
        for r in &replies {
            assert!(r.len() <= 2_000, "page is {} bytes", r.len());
            assert!(
                !r.contains("_truncated"),
                "the budget never had to cut: {r}"
            );
            assert_compact(r);
            assert_eq!(parse(r)["slide_count"], 30);
        }
        // Every page but the last says where to continue; the last says nothing.
        for r in &replies[..replies.len() - 1] {
            assert!(parse(r)["next_slide"].is_u64());
        }
        assert!(parse(replies.last().unwrap()).get("next_slide").is_none());
        // Continuing from `next_slide` starts exactly at that slide.
        let second = parse(&replies[1]);
        assert_eq!(
            second["slides"][0]["slide"],
            parse(&replies[0])["next_slide"]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_line_budget_is_respected_too_and_unlimited_means_one_reply() {
        let dir = tmpdir("lines");
        let path = write_deck(&dir, "d.pptx", &numbered_deck(12, 12));
        let g = guard(&dir);
        // 7 lines = header + 5 records + closing line.
        let (replies, slides) = page_through(
            &g,
            &cfg_budget(1_000_000, 7),
            &path,
            ExtractRequest::default(),
        );
        assert_eq!(slides, (1..=12).collect::<Vec<u64>>());
        assert_eq!(replies.len(), 3, "5 + 5 + 2 slides");
        for r in &replies {
            assert!(r.lines().count() <= 7, "{} lines", r.lines().count());
            assert!(!r.contains("_truncated"));
        }
        // 0 / 0 = unlimited: everything in one reply, nothing to continue.
        let text =
            super::pptx_extract(&g, &cfg_budget(0, 0), &path, &ExtractRequest::default()).unwrap();
        let v = parse(&text);
        assert_eq!(v["slides"].as_array().unwrap().len(), 12);
        assert!(v.get("next_slide").is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_slide_bigger_than_the_whole_budget_is_still_returned_shortened() {
        let dir = tmpdir("bigslide");
        let huge = "word ".repeat(2_000); // 10 000 chars
        let deck = deck_of(&[
            SlideSpec::new("Big", &[huge.as_str()]),
            SlideSpec::new("Small", &["tiny"]),
        ]);
        let path = write_deck(&dir, "d.pptx", &deck);
        let text = super::pptx_extract(
            &guard(&dir),
            &cfg_budget(1_500, 200),
            &path,
            &ExtractRequest::default(),
        )
        .unwrap();
        assert!(text.len() <= 1_500, "{} bytes", text.len());
        let v = parse(&text);
        assert_eq!(
            v["slides"].as_array().unwrap().len(),
            1,
            "always at least one slide"
        );
        assert_eq!(v["slides"][0]["slide"], 1);
        assert_eq!(
            v["slides"][0]["truncated"], true,
            "and it says it was shortened"
        );
        assert!(v["slides"][0]["text"].as_str().unwrap().len() < 1_500);
        assert_eq!(v["next_slide"], 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn info_pages_with_start_slide_max_slides_and_next_slide() {
        let dir = tmpdir("infopage");
        let path = write_deck(&dir, "d.pptx", &numbered_deck(30, 12));
        let g = guard(&dir);
        let info = |start, max| parse(&super::pptx_info(&g, &config(), &path, start, max).unwrap());
        let v = info(Some(11), Some(5));
        assert_eq!(v["slide_count"], 30);
        let rows = v["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 5);
        assert_eq!(rows[0][0], 11);
        assert_eq!(rows[4][0], 15);
        assert_eq!(v["next_slide"], 16);
        // The last page has no next_slide.
        let v = info(Some(28), Some(10));
        assert_eq!(v["rows"].as_array().unwrap().len(), 3);
        assert!(v.get("next_slide").is_none());
        // Defaults: everything (30 < 200), no next_slide.
        let v = info(None, None);
        assert_eq!(v["rows"].as_array().unwrap().len(), 30);
        assert!(v.get("next_slide").is_none());
        // max_slides is clamped to 1..=500.
        assert_eq!(info(None, Some(0))["rows"].as_array().unwrap().len(), 1);
        assert_eq!(
            info(None, Some(9_999))["rows"].as_array().unwrap().len(),
            30
        );
        // A start past the deck is a structured error naming slide_count.
        let err = super::pptx_info(&g, &config(), &path, Some(31), None).unwrap_err();
        assert_eq!(err.0.code, ErrorCode::InvalidParam);
        assert!(
            err.0.message.contains("slide_count 30"),
            "{}",
            err.0.message
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn info_stops_at_the_response_budget_with_a_next_slide() {
        let dir = tmpdir("infobudget");
        let path = write_deck(&dir, "d.pptx", &numbered_deck(60, 12));
        let g = guard(&dir);
        let cfg = cfg_budget(32_768, 10); // 10 lines = header + 8 rows + closing
        let mut next = 1u32;
        let mut seen = Vec::new();
        for _ in 0..30 {
            let text = super::pptx_info(&g, &cfg, &path, Some(next), None).unwrap();
            assert!(text.lines().count() <= 10, "{text}");
            assert!(!text.contains("_truncated"));
            let v = parse(&text);
            for r in v["rows"].as_array().unwrap() {
                seen.push(r[0].as_u64().unwrap());
            }
            match v["next_slide"].as_u64() {
                Some(k) => next = k as u32,
                None => break,
            }
        }
        assert_eq!(seen, (1..=60).collect::<Vec<u64>>());
        // Even the default 200-row page is cut BEFORE the default 200-line budget would
        // slice the reply (rows + header + closing line would be 202 lines).
        let big = write_deck(&dir, "big.pptx", &numbered_deck(210, 12));
        let text = super::pptx_info(&g, &config(), &big, None, None).unwrap();
        assert!(
            text.lines().count() <= 200,
            "{} lines",
            text.lines().count()
        );
        assert!(!text.contains("_truncated"));
        assert!(parse(&text)["next_slide"].is_u64());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn info_row_titles_are_cut_to_eighty_characters() {
        let dir = tmpdir("longtitle");
        let long = "T".repeat(200);
        let deck = deck_of(&[SlideSpec::new(&long, &["body"])]);
        let path = write_deck(&dir, "d.pptx", &deck);
        let v = pptx_info(&guard(&dir), &path).unwrap();
        assert_eq!(v["rows"][0][1].as_str().unwrap().chars().count(), 80);
        // The extract keeps the full title.
        let e = pptx_extract(&guard(&dir), &path, None, None, None).unwrap();
        assert_eq!(e["slides"][0]["title"].as_str().unwrap().len(), 200);
        let _ = fs::remove_dir_all(&dir);
    }

    fn contains_deck() -> Vec<u8> {
        deck_of(&[
            SlideSpec::new("Roadmap", &["Ship v2 in the spring"]),
            SlideSpec::new("Pricing", &["Three tiers"]),
            SlideSpec::new("Misc", &["The Price list is attached"]),
            SlideSpec::new("Wrap up", &["Questions"]).notes("Mention the PRICING discount"),
        ])
    }

    fn matching(g: &PathGuard, path: &str, needle: &str, notes: bool) -> (Vec<u64>, Value) {
        let req = ExtractRequest {
            contains: Some(needle.to_string()),
            include_notes: Some(notes),
            ..ExtractRequest::default()
        };
        let v = parse(&super::pptx_extract(g, &config(), path, &req).unwrap());
        let slides = v["slides"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|s| s["slide"].as_u64().unwrap())
            .collect();
        (slides, v)
    }

    #[test]
    fn contains_finds_slides_by_title_and_text_case_insensitively() {
        let dir = tmpdir("contains");
        let path = write_deck(&dir, "d.pptx", &contains_deck());
        let g = guard(&dir);
        // In a title.
        let (slides, v) = matching(&g, &path, "PRICING", false);
        assert_eq!(slides, [2], "notes are not searched unless included");
        assert_eq!(v["matched"], 1);
        assert_eq!(v["slide_count"], 4);
        assert_eq!(
            v["slides"][0]["title"], "Pricing",
            "matching slides come back in full"
        );
        // In body text.
        assert_eq!(matching(&g, &path, "ship V2", false).0, [1]);
        assert_eq!(matching(&g, &path, "price list", false).0, [3]);
        // The title and the text are searched as a whole, not joined across the gap.
        assert_eq!(matching(&g, &path, "three tiers", false).0, [2]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn contains_searches_notes_only_when_they_are_included() {
        let dir = tmpdir("containsnotes");
        let path = write_deck(&dir, "d.pptx", &contains_deck());
        let g = guard(&dir);
        let (slides, v) = matching(&g, &path, "pricing", true);
        assert_eq!(slides, [2, 4]);
        assert_eq!(v["matched"], 2);
        assert_eq!(v["slides"][1]["notes"], "Mention the PRICING discount");
        // Without include_notes slide 4 does not match, and reports no notes text.
        let (slides, _) = matching(&g, &path, "discount", false);
        assert!(slides.is_empty());
        assert_eq!(matching(&g, &path, "discount", true).0, [4]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn contains_with_no_match_is_a_tiny_reply_and_respects_the_range() {
        let dir = tmpdir("containsnone");
        let path = write_deck(&dir, "d.pptx", &contains_deck());
        let g = guard(&dir);
        let req = ExtractRequest {
            contains: Some("zebra".into()),
            ..ExtractRequest::default()
        };
        let text = super::pptx_extract(&g, &config(), &path, &req).unwrap();
        assert_eq!(text, r#"{"slide_count":4,"matched":0}"#);
        // The scan covers the requested range only.
        let req = ExtractRequest {
            contains: Some("pricing".into()),
            start_slide: Some(3),
            include_notes: Some(true),
            ..ExtractRequest::default()
        };
        let v = parse(&super::pptx_extract(&g, &config(), &path, &req).unwrap());
        assert_eq!(v["slides"].as_array().unwrap().len(), 1);
        assert_eq!(v["slides"][0]["slide"], 4);
        // contains must be 1..=200 characters.
        for bad in [String::new(), "x".repeat(201)] {
            let req = ExtractRequest {
                contains: Some(bad),
                ..ExtractRequest::default()
            };
            let err = super::pptx_extract(&g, &config(), &path, &req).unwrap_err();
            assert_eq!(err.0.code, ErrorCode::InvalidParam);
        }
        let req = ExtractRequest {
            contains: Some("é".repeat(200)),
            ..ExtractRequest::default()
        };
        assert!(
            super::pptx_extract(&g, &config(), &path, &req).is_ok(),
            "200 chars is fine"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn contains_pages_across_matches_without_skipping_or_repeating() {
        let dir = tmpdir("containspage");
        // 40 slides; every third one mentions the needle.
        let slides: Vec<SlideSpec> = (1..=40)
            .map(|i| {
                let filler = "lorem ipsum ".repeat(20);
                let body = if i % 3 == 0 {
                    format!("the NEEDLE is here {filler}")
                } else {
                    format!("nothing to see {filler}")
                };
                SlideSpec::new(&format!("Slide {i}"), &[body.as_str()])
            })
            .collect();
        let path = write_deck(&dir, "d.pptx", &deck_of(&slides));
        let g = guard(&dir);
        let cfg = cfg_budget(1_200, 200);
        let req = ExtractRequest {
            contains: Some("needle".into()),
            ..ExtractRequest::default()
        };
        let (replies, found) = page_through(&g, &cfg, &path, req);
        assert!(replies.len() > 2, "it paged: {}", replies.len());
        let expected: Vec<u64> = (1..=40).filter(|i| i % 3 == 0).collect();
        assert_eq!(found, expected, "every match exactly once, in order");
        let mut total = 0;
        for r in &replies {
            let v = parse(r);
            assert!(r.len() <= 1_200);
            let page = v["slides"].as_array().map_or(0, Vec::len) as u64;
            assert_eq!(v["matched"], page, "matched counts what this page returned");
            total += page;
        }
        assert_eq!(total, expected.len() as u64);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_scan_that_runs_out_of_xml_budget_ends_the_page_instead_of_failing() {
        // No slide matches, so the scan walks the deck; with a tiny per-call XML
        // allowance it must stop at a slide boundary and say where to resume.
        let deck = numbered_deck(20, 120);
        let mut d = Deck::from_reader(Cursor::new(deck.clone()), "scan.pptx").unwrap();
        d.xml_remaining = 8_500;
        let req = ExtractRequest {
            contains: Some("zebra".into()),
            ..ExtractRequest::default()
        };
        let text = extract_impl(&mut d, &config().response_budget, &req).unwrap();
        let v = parse(&text);
        assert_eq!(v["matched"], 0);
        let next = v["next_slide"].as_u64().expect("resume point");
        assert!((2..20).contains(&next), "stopped mid-deck at {next}");
        // pptx_info pages the same way.
        let mut d = Deck::from_reader(Cursor::new(deck.clone()), "scan.pptx").unwrap();
        d.xml_remaining = 8_500;
        let text = info_impl(&mut d, 1, &config().response_budget, None, None).unwrap();
        assert!(parse(&text)["next_slide"].is_u64());
        // An allowance too small for even the first slide is an error, not an empty page.
        let mut d = Deck::from_reader(Cursor::new(deck), "scan.pptx").unwrap();
        d.xml_remaining = 200;
        assert!(extract_impl(&mut d, &config().response_budget, &req).is_err());
    }

    // ── Archive safety ──

    #[test]
    fn too_many_entries_is_refused() {
        let dir = tmpdir("entries");
        let parts: Vec<(String, Vec<u8>)> = (0..MAX_ENTRIES + 1)
            .map(|i| (format!("junk/{i}.txt"), Vec::new()))
            .collect();
        let path = write_deck(&dir, "d.pptx", &zip_of_stored(&parts));
        let err = pptx_info(&guard(&dir), &path).unwrap_err();
        assert_eq!(err.0.code, ErrorCode::PptxParseError);
        assert!(err.0.message.contains("entries"), "{}", err.0.message);

        // Exactly at the cap is fine (and then simply not a presentation).
        let parts: Vec<(String, Vec<u8>)> = (0..MAX_ENTRIES)
            .map(|i| (format!("junk/{i}.txt"), Vec::new()))
            .collect();
        let path = write_deck(&dir, "ok.pptx", &zip_of_stored(&parts));
        let err = pptx_info(&guard(&dir), &path).unwrap_err();
        assert!(
            err.0.message.contains("not a PowerPoint"),
            "{}",
            err.0.message
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_lying_entry_count_in_the_central_directory_is_an_error_not_a_blowup() {
        let dir = tmpdir("eocd");
        let mut bytes = sample_deck(&tiny_png());
        // End-of-central-directory record: signature PK\x05\x06, then (at +8 / +10)
        // the entry counts. Claim 65535 entries in an archive that has nine.
        let eocd = bytes.windows(4).rposition(|w| w == b"PK\x05\x06").unwrap();
        bytes[eocd + 8..eocd + 10].copy_from_slice(&u16::MAX.to_le_bytes());
        bytes[eocd + 10..eocd + 12].copy_from_slice(&u16::MAX.to_le_bytes());
        let path = write_deck(&dir, "d.pptx", &bytes);
        let g = guard(&dir);
        let err = pptx_info(&g, &path).unwrap_err();
        assert_eq!(err.0.code, ErrorCode::PptxParseError);
        assert!(pptx_extract(&g, &path, None, None, None).is_err());
        assert!(pptx_image(&g, &config(), &path, "ppt/media/image1.png", None).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    /// A slide whose XML inflates past the per-part cap (compresses to a few KB).
    fn bomb_slide(extra_bytes: usize) -> Vec<u8> {
        let mut xml = format!(r#"<p:sld {P_NS}><p:cSld><p:spTree>"#).into_bytes();
        xml.extend(std::iter::repeat_n(b' ', extra_bytes));
        xml.extend_from_slice(b"</p:spTree></p:cSld></p:sld>");
        xml
    }

    #[test]
    fn an_xml_part_over_sixteen_mib_is_refused() {
        let dir = tmpdir("bigxml");
        let bytes = zip_of(&[("ppt/slides/slide1.xml", bomb_slide(17 << 20))]);
        assert!(bytes.len() < 200_000, "the bomb must be small on disk");
        let path = write_deck(&dir, "d.pptx", &bytes);
        let err = pptx_extract(&guard(&dir), &path, None, None, None).unwrap_err();
        assert_eq!(err.0.code, ErrorCode::PptxParseError);
        assert!(
            err.0.message.contains("per-part limit"),
            "{}",
            err.0.message
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_lying_size_header_cannot_bypass_the_bounded_read() {
        // The central directory and local header claim 100 bytes; the deflate
        // stream actually inflates to 17 MiB. The read is capped regardless.
        let mut bytes = zip_of(&[("ppt/slides/slide1.xml", bomb_slide(17 << 20))]);
        lie_about_size(&mut bytes, 100);
        let mut deck = Deck::from_reader(Cursor::new(bytes), "lie.pptx").unwrap();
        let entry_declared = deck
            .archive
            .by_name("ppt/slides/slide1.xml")
            .unwrap()
            .size();
        assert_eq!(entry_declared, 100, "the header really does lie");
        let err = deck.read_part("ppt/slides/slide1.xml").unwrap_err();
        assert_eq!(err.0.code, ErrorCode::PptxParseError);
        assert!(
            err.0.message.contains("per-part limit"),
            "{}",
            err.0.message
        );
    }

    #[test]
    fn total_xml_read_per_call_is_capped_at_sixty_four_mib() {
        // Five 15 MiB parts: each is under the per-part cap, together they are not.
        let part = bomb_slide(15 << 20);
        let parts: Vec<(String, Vec<u8>)> = (1..=5)
            .map(|i| (format!("ppt/slides/slide{i}.xml"), part.clone()))
            .collect();
        let zip = {
            let refs: Vec<(&str, Vec<u8>)> =
                parts.iter().map(|(n, d)| (n.as_str(), d.clone())).collect();
            zip_of(&refs)
        };
        let mut deck = Deck::from_reader(Cursor::new(zip), "total.pptx").unwrap();
        for i in 1..=4 {
            let got = deck.read_part(&format!("ppt/slides/slide{i}.xml")).unwrap();
            assert!(got.is_some(), "slide {i} fits the budget");
        }
        let err = deck.read_part("ppt/slides/slide5.xml").unwrap_err();
        assert!(err.0.message.contains("total limit"), "{}", err.0.message);
    }

    #[test]
    fn oversized_picture_is_refused_naming_the_image_limit() {
        let dir = tmpdir("bigpic");
        let png = img::png(&img::noisy(64, 64)); // ~12 KB
        let path = write_deck(&dir, "d.pptx", &sample_deck(&png));
        let tight = guard(&dir).with_max_image_file_size(Some(2_000));
        let err = pptx_image(&tight, &config(), &path, "ppt/media/image1.png", None).unwrap_err();
        assert_eq!(err.0.code, ErrorCode::FileTooLarge);
        assert!(
            err.0.suggestion.contains("max_image_file_size"),
            "{}",
            err.0.suggestion
        );
        // The same deck is fine under the default image limit.
        assert!(pptx_image(&guard(&dir), &config(), &path, "ppt/media/image1.png", None).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_lying_picture_header_is_caught_by_the_bounded_read() {
        let png = img::png(&img::noisy(64, 64));
        let mut bytes = zip_of(&[("ppt/media/image1.png", png)]);
        lie_about_size(&mut bytes, 10);
        let mut deck = Deck::from_reader(Cursor::new(bytes), "lie.pptx").unwrap();
        let err = deck
            .read_picture("ppt/media/image1.png", 2_000)
            .unwrap_err();
        assert_eq!(err.0.code, ErrorCode::FileTooLarge);
        assert!(err.0.suggestion.contains("max_image_file_size"));
    }

    #[test]
    fn deck_size_limit_uses_max_pptx_file_size() {
        let dir = tmpdir("decklimit");
        let path = write_deck(&dir, "d.pptx", &sample_deck(&tiny_png()));
        let g = guard(&dir).with_max_pptx_file_size(Some(500));
        for err in [
            pptx_info(&g, &path).unwrap_err(),
            pptx_extract(&g, &path, None, None, None).unwrap_err(),
            pptx_image(&g, &config(), &path, "ppt/media/image1.png", None).unwrap_err(),
        ] {
            assert_eq!(err.0.code, ErrorCode::FileTooLarge);
            assert!(
                err.0.suggestion.contains("max_pptx_file_size"),
                "{}",
                err.0.suggestion
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn malformed_xml_and_missing_parts_are_structured_errors() {
        let dir = tmpdir("malformed");
        let g = guard(&dir);

        // Unclosed element in a slide.
        let bytes = zip_of(&[(
            "ppt/slides/slide1.xml",
            b"<p:sld><p:cSld><p:spTree>".to_vec(),
        )]);
        let path = write_deck(&dir, "a.pptx", &bytes);
        let err = pptx_extract(&g, &path, None, None, None).unwrap_err();
        assert_eq!(err.0.code, ErrorCode::PptxParseError);
        assert!(err.0.message.contains("slide1.xml"), "{}", err.0.message);

        // Mismatched end tag.
        let bytes = zip_of(&[("ppt/slides/slide1.xml", b"<p:sld><a:p></p:sld>".to_vec())]);
        let path = write_deck(&dir, "b.pptx", &bytes);
        assert!(pptx_info(&g, &path).is_err());

        // Not XML at all.
        let bytes = zip_of(&[("ppt/slides/slide1.xml", vec![0xFF, 0xFE, 0x00, 0x01, 0x80])]);
        let path = write_deck(&dir, "c.pptx", &bytes);
        let _ = pptx_info(&g, &path); // must not panic; error or empty both acceptable

        // Malformed presentation.xml.
        let bytes = zip_of(&[
            (
                "ppt/presentation.xml",
                b"<p:presentation><p:sldIdLst>".to_vec(),
            ),
            ("ppt/slides/slide1.xml", slide_xml(&[]).into_bytes()),
        ]);
        let path = write_deck(&dir, "d.pptx", &bytes);
        let err = pptx_info(&g, &path).unwrap_err();
        assert!(
            err.0.message.contains("presentation.xml"),
            "{}",
            err.0.message
        );

        // A listed slide whose part is missing.
        let bytes = zip_of(&[
            (
                "ppt/presentation.xml",
                presentation_xml(&["rId1"]).into_bytes(),
            ),
            (
                "ppt/_rels/presentation.xml.rels",
                rels_xml(&[("rId1", "slide", "slides/slide1.xml")]).into_bytes(),
            ),
        ]);
        let path = write_deck(&dir, "e.pptx", &bytes);
        let err = pptx_info(&g, &path).unwrap_err();
        assert!(err.0.message.contains("missing"), "{}", err.0.message);

        // Malformed rels.
        let bytes = zip_of(&[
            (
                "ppt/presentation.xml",
                presentation_xml(&["rId1"]).into_bytes(),
            ),
            (
                "ppt/_rels/presentation.xml.rels",
                b"<Relationships><Relationship".to_vec(),
            ),
            ("ppt/slides/slide1.xml", slide_xml(&[]).into_bytes()),
        ]);
        let path = write_deck(&dir, "f.pptx", &bytes);
        assert!(pptx_info(&g, &path).is_err());

        // Garbage in docProps/core.xml only loses the title/author.
        let bytes = zip_of(&[
            ("docProps/core.xml", b"<<<not xml".to_vec()),
            (
                "ppt/slides/slide1.xml",
                slide_xml(&[sp(Some("title"), &["ok"])]).into_bytes(),
            ),
        ]);
        let path = write_deck(&dir, "g.pptx", &bytes);
        let v = pptx_info(&g, &path).unwrap();
        assert!(v["title"].is_null());
        assert_eq!(v["rows"][0][1], "ok");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn not_a_zip_truncated_zip_and_legacy_ppt_are_clear_errors() {
        let dir = tmpdir("notzip");
        let g = guard(&dir);

        let path = write_deck(&dir, "text.pptx", b"this is not a zip file at all");
        let err = pptx_info(&g, &path).unwrap_err();
        assert_eq!(err.0.code, ErrorCode::PptxParseError);
        assert!(
            err.0.message.contains("not a valid zip"),
            "{}",
            err.0.message
        );

        let full = sample_deck(&tiny_png());
        let path = write_deck(&dir, "cut.pptx", &full[..full.len() / 2]);
        assert!(pptx_info(&g, &path).is_err());
        let path = write_deck(&dir, "empty.pptx", b"");
        assert!(pptx_info(&g, &path).is_err());

        // Legacy .ppt: by extension, and by OLE2 magic under a .pptx name.
        let path = write_deck(&dir, "old.ppt", &OLE2_MAGIC);
        let err = pptx_info(&g, &path).unwrap_err();
        assert!(err.0.message.contains("legacy"), "{}", err.0.message);
        assert!(err.0.suggestion.contains(".pptx"));
        let mut ole = OLE2_MAGIC.to_vec();
        ole.extend_from_slice(&[0u8; 512]);
        let path = write_deck(&dir, "disguised.pptx", &ole);
        let err = pptx_extract(&g, &path, None, None, None).unwrap_err();
        assert!(err.0.message.contains("legacy"), "{}", err.0.message);
        let err = pptx_image(&g, &config(), &path, "ppt/media/image1.png", None).unwrap_err();
        assert!(err.0.message.contains("legacy"), "{}", err.0.message);

        // A zip that is simply not a presentation.
        let path = write_deck(
            &dir,
            "other.pptx",
            &zip_of(&[("hello.txt", b"hi".to_vec())]),
        );
        let err = pptx_info(&g, &path).unwrap_err();
        assert!(
            err.0.message.contains("not a PowerPoint"),
            "{}",
            err.0.message
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn path_guard_and_alternate_extensions() {
        let dir = tmpdir("guard");
        let deck = sample_deck(&tiny_png());
        // .pptm and .ppsx are the same container.
        for name in ["m.pptm", "s.ppsx"] {
            let path = write_deck(&dir, name, &deck);
            assert_eq!(
                pptx_info(&guard(&dir), &path).unwrap()["slide_count"],
                2,
                "{name}"
            );
        }
        // A path outside the allowlist is denied before anything is opened.
        let other = tmpdir("guard-other");
        let path = write_deck(&other, "d.pptx", &deck);
        let err = pptx_info(&guard(&dir), &path).unwrap_err();
        assert_eq!(err.0.code, ErrorCode::PathDenied);
        let err =
            pptx_image(&guard(&dir), &config(), &path, "ppt/media/image1.png", None).unwrap_err();
        assert_eq!(err.0.code, ErrorCode::PathDenied);
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&other);
    }

    #[test]
    fn titles_are_never_synthesized_or_duplicated() {
        let dir = tmpdir("titles");
        let deck = deck_of(&[
            SlideSpec::untitled(&["Just a line", "and another"]),
            SlideSpec::new("Real title", &["body only"]),
        ]);
        let path = write_deck(&dir, "d.pptx", &deck);
        let g = guard(&dir);
        let v = pptx_extract(&g, &path, None, None, None).unwrap();
        // No placeholder -> no `title` key; the text keeps every line.
        assert_eq!(keys(&v["slides"][0]), ["slide", "text"]);
        assert_eq!(v["slides"][0]["text"], "Just a line\nand another");
        // A real title is its own field and is absent from `text`.
        assert_eq!(v["slides"][1]["title"], "Real title");
        assert_eq!(v["slides"][1]["text"], "body only");
        // The overview still labels an untitled slide with its first line.
        let info = pptx_info(&g, &path).unwrap();
        assert_eq!(info["rows"][0][1], "Just a line");
        assert_eq!(info["rows"][1][1], "Real title");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pictures_are_listed_per_slide_by_short_name_and_can_be_viewed() {
        let dir = tmpdir("pictures");
        let own = img::png(&img::gradient(40, 30));
        let shared = img::png(&img::gradient(20, 20));
        let deck = deck_of(&[
            SlideSpec::new("A", &["x"]).picture("shared.png", shared.clone()),
            SlideSpec::new("B", &["y"])
                .picture("shared.png", shared.clone())
                .picture("own.png", own.clone()),
            SlideSpec::new("C", &["z"]),
        ]);
        let path = write_deck(&dir, "d.pptx", &deck);
        let g = guard(&dir);
        let v = pptx_extract(&g, &path, None, None, None).unwrap();
        assert_eq!(
            v["slides"][0]["pictures"],
            json!([{"name": "shared.png", "bytes": shared.len()}])
        );
        assert_eq!(
            v["slides"][1]["pictures"],
            json!([
                {"name": "shared.png", "bytes": shared.len()},
                {"name": "own.png", "bytes": own.len()}
            ])
        );
        assert!(v["slides"][2].get("pictures").is_none(), "none -> no key");
        let info = pptx_info(&g, &path).unwrap();
        assert_eq!(info["rows"][1][4], 2, "picture count column");
        // Every listed name can be viewed as listed.
        let (meta, image) = image_reply(pptx_image(&g, &config(), &path, "own.png", None));
        assert_eq!(
            (meta["width"].as_u64(), meta["height"].as_u64()),
            (Some(40), Some(30))
        );
        assert_eq!(image.unwrap().data, own);
        let _ = fs::remove_dir_all(&dir);
    }

    // ── Pure helpers ──

    #[test]
    fn target_resolution_normalizes_and_refuses_escapes() {
        assert_eq!(
            resolve_target("ppt/slides", "../media/image1.png").as_deref(),
            Some("ppt/media/image1.png")
        );
        assert_eq!(
            resolve_target("ppt", "slides/slide1.xml").as_deref(),
            Some("ppt/slides/slide1.xml")
        );
        assert_eq!(
            resolve_target("ppt/slides", "/ppt/media/a.png").as_deref(),
            Some("ppt/media/a.png")
        );
        assert_eq!(
            resolve_target("ppt/slides", "./x/./y.png").as_deref(),
            Some("ppt/slides/x/y.png")
        );
        assert_eq!(resolve_target("ppt", "../../etc/passwd"), None);
        assert_eq!(resolve_target("ppt", "..\\x"), None);
        assert_eq!(resolve_target("ppt", "a\0b"), None);
        assert_eq!(resolve_target("", ""), None);
        assert_eq!(
            rels_path("ppt/slides/slide1.xml"),
            "ppt/slides/_rels/slide1.xml.rels"
        );
        assert_eq!(rels_path("x.xml"), "_rels/x.xml.rels");
        assert_eq!(base_dir("ppt/slides/slide1.xml"), "ppt/slides");
        assert_eq!(slide_file_number("ppt/slides/slide12.xml"), Some(12));
        assert_eq!(slide_file_number("ppt/slides/slideLayout1.xml"), None);
        assert_eq!(slide_file_number("ppt/slides/_rels/slide1.xml.rels"), None);
        assert_eq!(percent_decode("a%20b%2Fc"), "a b/c");
        assert_eq!(percent_decode("100%"), "100%");
        assert_eq!(percent_decode("%zz%4"), "%zz%4");
    }

    #[test]
    fn percent_encoded_media_targets_resolve() {
        let dir = tmpdir("pct");
        let png = tiny_png();
        let bytes = zip_of(&[
            (
                "ppt/slides/slide1.xml",
                slide_xml(&[pic("rId1")]).into_bytes(),
            ),
            (
                "ppt/slides/_rels/slide1.xml.rels",
                rels_xml(&[("rId1", "image", "../media/my%20pic.png")]).into_bytes(),
            ),
            ("ppt/media/my pic.png", png),
        ]);
        let path = write_deck(&dir, "d.pptx", &bytes);
        let v = pptx_extract(&guard(&dir), &path, None, None, None).unwrap();
        // Not a valid short name, so it is shown (and accepted) as the full path.
        assert_eq!(
            v["slides"][0]["pictures"][0]["name"],
            "ppt/media/my pic.png"
        );
        let reply = pptx_image(&guard(&dir), &config(), &path, "ppt/media/my pic.png", None);
        assert!(image_reply(reply).1.is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn deeply_nested_xml_does_not_overflow_the_stack() {
        // 100k nested elements: the streaming parser must handle this without recursion.
        let depth = 100_000;
        let mut xml = String::from("<p:sld>");
        xml.push_str(&"<p:grpSp>".repeat(depth));
        xml.push_str(&"</p:grpSp>".repeat(depth));
        xml.push_str("</p:sld>");
        let parsed = parse_slide_xml(xml.as_bytes()).unwrap();
        assert!(parsed.blocks.is_empty());
    }

    // ── Security round 1: bounded work ──

    #[test]
    fn the_reviewers_eocd_bomb_is_refused_by_every_deck_tool() {
        let dir = tmpdir("eocdbomb");
        let g = guard(&dir);
        // 50 000 central headers + 200 fake end records (~2.4 MB).
        let bomb = crate::tools::zipguard::testutil::eocd_bomb(50_000, 200, 50_001);
        let path = write_deck(&dir, "bomb.pptx", &bomb);
        for err in [
            pptx_info(&g, &path).unwrap_err(),
            pptx_extract(&g, &path, None, None, None).unwrap_err(),
            pptx_image(&g, &config(), &path, "image1.png", None).unwrap_err(),
        ] {
            assert_eq!(err.0.code, ErrorCode::PptxParseError);
            assert!(err.0.message.contains("entry limit"), "{}", err.0.message);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_bomb_that_passes_the_precheck_is_stopped_by_the_io_budget() {
        let n = 9_999;
        let mut bytes = crate::tools::zipguard::testutil::eocd_bomb(n, 20, n as u16);
        let last_header = 30 + (n - 1) * 47;
        bytes[last_header + 42..last_header + 46].copy_from_slice(&1u32.to_le_bytes());
        let err = Deck::from_reader(Cursor::new(bytes), "variant.pptx")
            .err()
            .unwrap();
        assert_eq!(err.0.code, ErrorCode::PptxParseError);
        assert!(
            err.0.message.contains("malformed or too complex"),
            "{}",
            err.0.message
        );
    }

    #[test]
    fn a_deck_embedding_a_stored_workbook_still_opens() {
        // The embedded workbook is stored uncompressed, so its own end-of-central-
        // directory record sits in the middle of the deck.
        let workbook = zip_of_stored(&[("xl/workbook.xml".to_string(), b"<workbook/>".to_vec())]);
        let deck = deck_of(&[SlideSpec::new("Numbers", &["see the sheet"])]);
        let mut parts: Vec<(String, Vec<u8>)> = Vec::new();
        let mut ar = zip::ZipArchive::new(Cursor::new(deck)).unwrap();
        for i in 0..ar.len() {
            let mut f = ar.by_index(i).unwrap();
            let mut b = Vec::new();
            f.read_to_end(&mut b).unwrap();
            parts.push((f.name().to_string(), b));
        }
        parts.push((
            "ppt/embeddings/Microsoft_Excel_Worksheet1.xlsx".to_string(),
            workbook,
        ));
        let bytes = zip_of_stored(&parts);
        let eocds = bytes.windows(4).filter(|w| *w == b"PK\x05\x06").count();
        assert!(eocds >= 2, "the nested end record is in the file");
        let dir = tmpdir("nested");
        let path = write_deck(&dir, "d.pptx", &bytes);
        let v = pptx_extract(&guard(&dir), &path, None, None, None).unwrap();
        assert_eq!(v["slides"][0]["title"], "Numbers");
        let _ = fs::remove_dir_all(&dir);
    }

    /// A slide referencing `distinct` pictures `repeats` times over.
    fn blip_heavy_deck(distinct: usize, repeats: usize) -> Vec<u8> {
        let rels: Vec<(String, String)> = (0..distinct)
            .map(|k| (format!("r{k}"), format!("../media/i{k}.png")))
            .collect();
        let rel_refs: Vec<(&str, &str, &str)> = rels
            .iter()
            .map(|(id, t)| (id.as_str(), "image", t.as_str()))
            .collect();
        let blips: String = (0..distinct * repeats)
            .map(|k| format!(r#"<a:blip r:embed="r{}"/>"#, k % distinct))
            .collect();
        let slide = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><p:sld {P_NS}><p:cSld><p:spTree>{blips}</p:spTree></p:cSld></p:sld>"#
        );
        let mut parts: Vec<(String, Vec<u8>)> = vec![
            (
                "ppt/presentation.xml".into(),
                presentation_xml(&["rId1"]).into_bytes(),
            ),
            (
                "ppt/_rels/presentation.xml.rels".into(),
                rels_xml(&[("rId1", "slide", "slides/slide1.xml")]).into_bytes(),
            ),
            ("ppt/slides/slide1.xml".into(), slide.into_bytes()),
            (
                "ppt/slides/_rels/slide1.xml.rels".into(),
                rels_xml(&rel_refs).into_bytes(),
            ),
        ];
        for k in 0..distinct {
            parts.push((format!("ppt/media/i{k}.png"), vec![0u8; 1 + k % 3]));
        }
        zip_of_stored(&parts)
    }

    #[test]
    fn picture_bookkeeping_is_linear_in_distinct_references() {
        let (distinct, repeats) = (2_000, 20);
        let bytes = blip_heavy_deck(distinct, repeats);
        let mut deck = Deck::from_reader(Cursor::new(bytes), "b.pptx").unwrap();
        let slide = deck.load_slide("ppt/slides/slide1.xml").unwrap();
        assert_eq!(
            slide.parsed.blips.len(),
            distinct,
            "ids de-duplicated while parsing"
        );
        let pics = deck.picture_entries(&slide);
        assert_eq!(pics.len(), distinct);
        assert_eq!(
            deck.resolutions,
            distinct,
            "each distinct id resolved once, not {} times",
            distinct * repeats
        );
        // Sizes are looked up once per picture per call, however often asked.
        let seeks_before = deck.io.seeks();
        for _ in 0..3 {
            for p in &pics {
                deck.entry_size(p);
            }
        }
        assert!(deck.io.seeks() - seeks_before <= distinct as u64 * 2);
    }

    /// A deck built to break replies: a huge deck title and author, slides with a
    /// huge title, hundreds of pictures, long text and notes.
    fn hostile_reply_deck() -> Vec<u8> {
        let big_title = "T\u{0001}\"".repeat(3_000);
        let text = "x\ny\t\u{00e9}".repeat(4_000);
        let mut slides = Vec::new();
        for i in 0..12 {
            let mut s = if i % 3 == 0 {
                SlideSpec::new(&big_title, &[text.as_str()])
            } else {
                SlideSpec::new(&format!("Slide {i}"), &["short"])
            };
            if i % 4 == 1 {
                s = s.notes(&text);
            }
            if i % 3 == 2 {
                for k in 0..300 {
                    s = s.picture(&format!("p{i}_{k}.png"), vec![1, 2, 3]);
                }
            }
            slides.push(s);
        }
        let deck = deck_of(&slides);
        let mut parts: Vec<(String, Vec<u8>)> = Vec::new();
        let mut ar = zip::ZipArchive::new(Cursor::new(deck)).unwrap();
        for i in 0..ar.len() {
            let mut f = ar.by_index(i).unwrap();
            let mut b = Vec::new();
            f.read_to_end(&mut b).unwrap();
            let name = f.name().to_string();
            if name == "docProps/core.xml" {
                b = core_xml(&"D".repeat(100_000), &"A".repeat(100_000)).into_bytes();
            }
            parts.push((name, b));
        }
        zip_of_stored(&parts)
    }

    #[test]
    fn every_reply_of_a_hostile_deck_is_valid_json_and_paging_visits_each_slide_once() {
        let dir = tmpdir("hostilereply");
        let path = write_deck(&dir, "d.pptx", &hostile_reply_deck());
        let g = guard(&dir);
        for (bytes, lines) in [(2_000u32, 200u32), (700, 200), (32_768, 6), (32_768, 200)] {
            let cfg = cfg_budget(bytes, lines);
            for notes in [false, true] {
                let req = ExtractRequest {
                    include_notes: Some(notes),
                    ..ExtractRequest::default()
                };
                let (replies, slides) = page_through(&g, &cfg, &path, req);
                assert_eq!(
                    slides,
                    (1..=12).collect::<Vec<u64>>(),
                    "budget {bytes}/{lines}"
                );
                for r in &replies {
                    assert!(r.len() <= bytes as usize, "{} > {bytes}", r.len());
                    assert!(r.lines().count() <= lines as usize);
                    assert!(!r.contains("_truncated"), "the budget had to cut: {r}");
                    for s in parse(r)["slides"].as_array().into_iter().flatten() {
                        if s.get("pictures_total").is_some() {
                            assert!(s["pictures"].as_array().map_or(0, Vec::len) <= 3);
                            assert_eq!(s["truncated"], true);
                        }
                    }
                }
            }
            // The overview pages too, and its header stays small.
            let mut next = 1u32;
            let mut seen = Vec::new();
            for _ in 0..20 {
                let text = super::pptx_info(&g, &cfg, &path, Some(next), None).unwrap();
                assert!(text.len() <= bytes as usize);
                let v = parse(&text);
                if let Some(t) = v["title"].as_str() {
                    assert!(t.chars().count() <= 200);
                }
                for r in v["rows"].as_array().unwrap() {
                    seen.push(r[0].as_u64().unwrap());
                }
                match v["next_slide"].as_u64() {
                    Some(k) => next = k as u32,
                    None => break,
                }
            }
            assert_eq!(seen, (1..=12).collect::<Vec<u64>>());
        }
        // A budget too small for anything is a structured error, not a cut reply.
        let err = super::pptx_extract(&g, &cfg_budget(40, 200), &path, &ExtractRequest::default())
            .unwrap_err();
        assert_eq!(err.0.code, ErrorCode::InvalidParam);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_shrunk_record_always_fits_its_room() {
        let r = SlideRecord {
            title: Some("t\u{0002}".repeat(500)),
            text: "\"".repeat(5_000),
            notes: "n\u{0003}".repeat(5_000),
            notes_chars: 10_000,
            pictures: (0..50).map(|k| (format!("img{k}.png"), k)).collect(),
        };
        for limit in [0usize, 10, 30, 60, 100, 250, 1_000, 3_000, 50_000] {
            for notes in [false, true] {
                let out = render_shrunk(4, &r, notes, limit);
                let v = parse(&out);
                assert_eq!(v["slide"], 4);
                if limit >= 30 {
                    assert!(out.len() <= limit, "{} > {limit}: {out}", out.len());
                }
            }
        }
    }

    #[test]
    fn an_expired_deadline_stops_a_deck_scan() {
        let mut d = Deck::from_reader(Cursor::new(numbered_deck(5, 12)), "late.pptx").unwrap();
        d.deadline = Deadline::after(std::time::Duration::ZERO);
        let err = extract_impl(
            &mut d,
            &config().response_budget,
            &ExtractRequest::default(),
        )
        .unwrap_err();
        assert_eq!(err.0.code, ErrorCode::ResourceLimit);
    }

    #[test]
    fn running_out_of_archive_io_mid_scan_ends_the_page_cleanly() {
        let mut d = Deck::from_reader(Cursor::new(numbered_deck(30, 60)), "io.pptx").unwrap();
        // Enough for the presentation parts and a few slides, not the deck.
        d.io.reset(crate::tools::zipguard::WORK_MAX_SEEKS, 12_000);
        let req = ExtractRequest {
            contains: Some("zebra".into()),
            ..ExtractRequest::default()
        };
        let v = parse(&extract_impl(&mut d, &config().response_budget, &req).unwrap());
        let next = v["next_slide"].as_u64().expect("resume point");
        assert!((2..30).contains(&next), "{next}");
        // With no allowance at all the first read fails with a clear error.
        let mut d = Deck::from_reader(Cursor::new(numbered_deck(3, 12)), "io.pptx").unwrap();
        d.io.reset(1, 1);
        let err = extract_impl(&mut d, &config().response_budget, &req).unwrap_err();
        assert!(
            err.0.message.contains("malformed or too complex"),
            "{}",
            err.0.message
        );
    }

    #[test]
    fn every_deck_tool_opens_the_file_once() {
        let opens = || crate::pathguard::OPENS.with(|n| n.replace(0));
        let dir = tmpdir("once");
        let path = write_deck(&dir, "d.pptx", &sample_deck(&tiny_png()));
        let g = guard(&dir);
        opens();
        pptx_info(&g, &path).unwrap();
        assert_eq!(opens(), 1);
        pptx_extract(&g, &path, None, None, None).unwrap();
        assert_eq!(opens(), 1);
        pptx_image(&g, &config(), &path, "ppt/media/image1.png", None).unwrap();
        assert_eq!(opens(), 1);
        let _ = fs::remove_dir_all(&dir);
    }
}
