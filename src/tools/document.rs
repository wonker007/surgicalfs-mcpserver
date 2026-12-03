use crate::errors::{ErrorCode, SurgicalError, SurgicalResult};
use crate::pathguard::{PathGuard, SizeKind};
// pdf_extract re-exports lopdf (`pub use lopdf::*`), so these are lopdf's types.
use pdf_extract::{Document, Object};
use serde_json::json;
use std::io::Read;
use std::panic::{catch_unwind, AssertUnwindSafe};

use crate::tools::pdfworker::{self, Job};
use crate::tools::workguard::{GateRefusal, Reservation, WORK_MEMORY, WORK_MEMORY_WAIT};

fn pdf_parse_error(display_path: &str, detail: impl std::fmt::Display) -> SurgicalError {
    SurgicalError::new(
        ErrorCode::PdfParseError,
        format!("Cannot read PDF '{}': {}", display_path, detail),
        "Ensure the file is a valid, non-encrypted PDF.",
    )
}

/// Text of a caught panic payload (`panic!` with a literal or a formatted string).
pub(crate) fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|s| s.to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "unknown panic".to_string())
}

// ─── PDF: pure functions (run only in the helper process, and in tests) ─────
//
// The PDF library decompresses without any limit, so these never run in the
// server process: `pdf_info` / `pdf_extract_text` below hand the bytes to the
// contained helper (`tools::pdfworker`), which calls them.

/// Calls of the pure PDF functions on this thread (the tests check that a tool
/// call runs none in the server process).
#[allow(clippy::missing_const_for_thread_local)] // it is const; the lint misfires on the macro
mod pure_calls {
    std::thread_local!(pub static PURE_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) });
}
use pure_calls::PURE_CALLS;

/// How many times the pure PDF functions ran on this thread.
#[doc(hidden)]
#[allow(dead_code)] // used by the tests (tests/pdf_worker.rs) through the library
pub fn pure_pdf_calls() -> usize {
    PURE_CALLS.with(|n| n.get())
}

/// Load a PDF from memory (lopdf), decrypting with the empty password when
/// needed — the same handling as pdf_extract's own loaders. `Err` is the
/// detail of a parse error.
fn load_pdf(bytes: &[u8]) -> Result<Document, String> {
    PURE_CALLS.with(|n| n.set(n.get() + 1));
    let mut doc = catch_unwind(AssertUnwindSafe(|| Document::load_mem(bytes)))
        .map_err(|p| panic_message(&*p))?
        .map_err(|e| e.to_string())?;
    if doc.is_encrypted() {
        doc.decrypt("").map_err(|e| format!("encrypted: {}", e))?;
    }
    Ok(doc)
}

/// Which extractor produced a page's text.
enum PageText {
    Primary(String),
    /// pdf_extract failed on this page; lopdf's simpler extractor succeeded.
    Fallback(String),
}

/// Extract one page in isolation. pdf_extract PANICS on some real-world PDFs
/// (dangling object references, unimplemented Type 4 functions); a panic used to
/// abort the whole request, which the tunnel reported as "Bad Gateway". Each page
/// is now caught separately and, on failure, retried with lopdf's extractor.
fn extract_page(doc: &Document, page: u32) -> Result<PageText, String> {
    let primary = catch_unwind(AssertUnwindSafe(|| {
        let mut text = String::new();
        {
            let mut out = pdf_extract::PlainTextOutput::new(&mut text);
            pdf_extract::output_doc_page(doc, &mut out, page).map_err(|e| e.to_string())?;
        }
        Ok::<_, String>(text)
    }));
    let primary_err = match primary {
        Ok(Ok(text)) => return Ok(PageText::Primary(text)),
        Ok(Err(e)) => e,
        Err(p) => format!("panic: {}", panic_message(&*p)),
    };
    match catch_unwind(AssertUnwindSafe(|| doc.extract_text(&[page]))) {
        Ok(Ok(text)) => Ok(PageText::Fallback(text)),
        Ok(Err(e)) => Err(format!("{}; fallback: {}", primary_err, e)),
        Err(p) => Err(format!(
            "{}; fallback panic: {}",
            primary_err,
            panic_message(&*p)
        )),
    }
}

/// A text string from the document Info dictionary (UTF-16BE with BOM, else
/// treated as Latin-1 — close enough to PDFDocEncoding for metadata display).
fn info_string(doc: &Document, info: &pdf_extract::Dictionary, key: &[u8]) -> Option<String> {
    let mut obj = info.get(key).ok()?;
    if let Object::Reference(id) = obj {
        obj = doc.get_object(*id).ok()?;
    }
    let Object::String(bytes, _) = obj else {
        return None;
    };
    let s = if bytes.starts_with(&[0xFE, 0xFF]) {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        bytes.iter().map(|&b| b as char).collect()
    };
    let s = s.trim_matches(char::from(0)).trim().to_string();
    (!s.is_empty()).then_some(s)
}

/// `pdf_info`'s reply for these PDF bytes: page count from the page tree and
/// title/author/creator/producer from the Info dictionary. `Err` is the detail
/// of a parse error. Runs in the helper process only (and in tests).
#[doc(hidden)]
pub fn pdf_info_bytes(bytes: &[u8]) -> Result<serde_json::Value, String> {
    let doc = load_pdf(bytes)?;
    let total_pages = doc.get_pages().len();
    let info = doc.trailer.get(b"Info").ok().and_then(|o| match o {
        Object::Reference(id) => doc.get_dictionary(*id).ok(),
        Object::Dictionary(d) => Some(d),
        _ => None,
    });
    let field = |key: &[u8]| info.and_then(|d| info_string(&doc, d, key));

    Ok(json!({
        "total_pages": total_pages,
        "title": field(b"Title"),
        "author": field(b"Author"),
        "creator": field(b"Creator"),
        "producer": field(b"Producer"),
        "file_size_bytes": bytes.len() as u64,
    }))
}

/// `pdf_extract`'s reply for these PDF bytes and page range. Runs in the
/// helper process only (and in tests).
#[doc(hidden)]
pub fn pdf_extract_bytes(
    bytes: &[u8],
    start_page: Option<u32>,
    end_page: Option<u32>,
) -> Result<serde_json::Value, String> {
    let doc = load_pdf(bytes)?;
    let total_pages = doc.get_pages().len() as u32;

    // Only the requested range is parsed (previously every page was extracted
    // and then filtered). A page that fails both extractors is reported with an
    // `error` instead of failing the whole call.
    let start = start_page.unwrap_or(1).max(1);
    let end = end_page.unwrap_or(total_pages).min(total_pages);

    let mut page_results = Vec::new();
    let mut failed_pages = Vec::new();
    for page_num in start..=end {
        match extract_page(&doc, page_num) {
            Ok(PageText::Primary(text)) => page_results.push(json!({
                "page_number": page_num,
                "text": text.trim(),
            })),
            Ok(PageText::Fallback(text)) => page_results.push(json!({
                "page_number": page_num,
                "text": text.trim(),
                "extractor": "fallback",
            })),
            Err(e) => {
                failed_pages.push(page_num);
                page_results.push(json!({
                    "page_number": page_num,
                    "text": "",
                    "error": e,
                }));
            }
        }
    }

    let mut result = json!({
        "pages": page_results,
        "total_pages": total_pages,
        "extracted_pages": page_results.len() - failed_pages.len(),
    });
    if !failed_pages.is_empty() {
        result["failed_pages"] = json!(failed_pages);
    }
    Ok(result)
}

// ─── PDF: the tools (server side) ───────────────────────────────────────────

/// Open the PDF once (size checked on the handle, `max_pdf_file_size`), reserve
/// work memory for the whole call (the helper's limit, the bytes, the reply),
/// read the bytes and run `job` on them in the contained helper.
fn run_pdf_job(path_guard: &PathGuard, path: &str, job: Job) -> SurgicalResult<serde_json::Value> {
    let started = std::time::Instant::now();
    let canonical = path_guard.validate(path)?;
    let mut file = path_guard.open_bounded(&canonical, SizeKind::Pdf)?;
    let size = file.len();
    let _memory = WORK_MEMORY
        .reserve(pdfworker::reservation(size), WORK_MEMORY_WAIT)
        .map_err(GateRefusal::into_error)?;
    let mut bytes = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
    file.read_to_end(&mut bytes)
        .map_err(|e| SurgicalError::io_error(&e, "Read failed"))?;
    drop(file);
    match pdfworker::run(&job, bytes, started)? {
        Ok(v) => Ok(v),
        Err(detail) => Err(pdf_parse_error(path, detail)),
    }
}

/// Get PDF metadata without extracting text: page count from the page tree and
/// title/author/creator/producer from the Info dictionary.
pub fn pdf_info(path_guard: &PathGuard, path: &str) -> SurgicalResult<serde_json::Value> {
    run_pdf_job(path_guard, path, Job::Info)
}

/// Extract text from a PDF file by page range.
pub fn pdf_extract_text(
    path_guard: &PathGuard,
    path: &str,
    start_page: Option<u32>,
    end_page: Option<u32>,
) -> SurgicalResult<serde_json::Value> {
    run_pdf_job(
        path_guard,
        path,
        Job::Extract {
            start: start_page,
            end: end_page,
        },
    )
}

/// The most `word/document.xml` may inflate to (a bounded read: the size the
/// archive declares is never trusted).
pub const MAX_DOCX_XML_BYTES: u64 = 64 * 1024 * 1024;
/// `max_chars` is clamped to this many characters per call.
pub const MAX_DOCX_CHARS: u32 = 1_000_000;
/// Fixed part of a call's work-memory reservation (reader buffers, the reply).
const DOCX_FIXED_RESERVE: u64 = 4 * 1024 * 1024;

fn docx_error(display: &str, detail: impl std::fmt::Display) -> SurgicalError {
    SurgicalError::new(
        ErrorCode::DocxParseError,
        format!("Cannot open DOCX '{display}': {detail}"),
        "Ensure the file is a valid .docx file.",
    )
}

/// The text of a `.docx`: the archive is opened through the zip guard
/// (structural pre-check + seek/read budget), `word/document.xml` is read with a
/// hard cap, and its text is extracted the way the previous `dotext`-based
/// reader did — `"\n\n"` at each `w:p`, then the first text node after a `w:p`
/// or `w:t` start tag — so output is unchanged for valid documents. (`dotext`
/// used `zip` 0.2, which inflates parts without any bound and pre-allocates from
/// a zip64 entry count: a 98-byte file aborted the process.)
///
/// Memory: the call reserves twice the declared size of `document.xml` (the XML
/// and the text, which can never be longer) plus a fixed allowance in the shared
/// work memory, reads the part into a buffer of exactly that size, and refuses
/// a part that inflates to more than it declares. The reservation is returned
/// so the caller holds it until its own copies are gone.
fn docx_text<R: Read + std::io::Seek>(
    reader: R,
    display: &str,
) -> SurgicalResult<(String, Option<Reservation<'static>>)> {
    use quick_xml::events::Event;
    let mut g = crate::tools::zipguard::open(reader, MAX_DOCX_XML_BYTES)
        .map_err(|e| docx_error(display, e.detail()))?;
    let too_complex = |io: &crate::tools::zipguard::IoBudget, e: &dyn std::fmt::Display| {
        if io.spent() {
            docx_error(
                display,
                "the archive is malformed or too complex (reading it exceeded the per-call I/O allowance)",
            )
        } else {
            docx_error(display, format!("cannot read word/document.xml ({e})"))
        }
    };
    let too_big = || {
        docx_error(
            display,
            format!(
                "word/document.xml inflates to more than {} MiB",
                MAX_DOCX_XML_BYTES >> 20
            ),
        )
    };
    let (xml, reservation) = match g.archive.by_name("word/document.xml") {
        Ok(entry) => {
            let declared = entry.size();
            if declared > MAX_DOCX_XML_BYTES {
                return Err(too_big());
            }
            let reservation = WORK_MEMORY
                .reserve(2 * declared + DOCX_FIXED_RESERVE, WORK_MEMORY_WAIT)
                .map_err(GateRefusal::into_error)?;
            let mut xml = Vec::with_capacity(declared as usize);
            let read = entry.take(declared + 1).read_to_end(&mut xml);
            if let Err(e) = read {
                return Err(too_complex(&g.budget, &e));
            }
            if xml.len() as u64 > declared {
                return Err(docx_error(
                    display,
                    "word/document.xml inflates to more than its archive entry declares",
                ));
            }
            (xml, reservation)
        }
        // Same as before: a document without a body has no text.
        Err(zip::result::ZipError::FileNotFound) => return Ok((String::new(), None)),
        Err(e) => return Err(too_complex(&g.budget, &e)),
    };
    // Events borrow from `xml` (no per-event copy of a long text run).
    let mut reader = quick_xml::Reader::from_reader(xml.as_slice());
    // The text is never longer than the XML it comes from: one allocation.
    let mut text = String::with_capacity(xml.len());
    let mut to_read = false;
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => match e.name().as_ref() {
                b"w:p" => {
                    to_read = true;
                    text.push_str("\n\n");
                }
                b"w:t" => to_read = true,
                _ => {}
            },
            Ok(Event::Text(t)) => {
                if to_read {
                    match t.unescape() {
                        Ok(s) => text.push_str(&s),
                        Err(_) => text.push_str(&String::from_utf8_lossy(&t)),
                    }
                    to_read = false;
                }
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(e) => {
                return Err(SurgicalError::new(
                    ErrorCode::DocxParseError,
                    format!(
                        "Cannot read DOCX content: malformed XML near byte {}: {e}",
                        reader.buffer_position()
                    ),
                    "The DOCX file may be corrupted.",
                ))
            }
        }
    }
    Ok((text, Some(reservation)))
}

/// Extract text from a DOCX file.
pub fn docx_extract(
    path_guard: &PathGuard,
    path: &str,
    max_chars: Option<u32>,
    offset: Option<u32>,
) -> SurgicalResult<serde_json::Value> {
    let canonical = path_guard.validate(path)?;
    // One open: size checked on the handle, reads held to it.
    let file = path_guard.open_bounded(&canonical, SizeKind::General)?;
    // `_memory` is held until the text and its slice are dropped.
    let (text, _memory) = docx_text(std::io::BufReader::new(file), path)?;

    let total_chars = text.chars().count() as u32;
    let offset = offset.unwrap_or(0) as usize;
    let max_chars = max_chars.unwrap_or(50_000).min(MAX_DOCX_CHARS) as usize;

    // Slice by character count, not byte offset, to avoid panics on multi-byte UTF-8
    let sliced: String = text.chars().skip(offset).take(max_chars).collect();

    let chars_returned = sliced.chars().count() as u32;
    let truncated = offset + max_chars < total_chars as usize;

    Ok(json!({
        "text": &sliced,
        "chars_returned": chars_returned,
        "total_chars": total_chars,
        "truncated": truncated,
    }))
}

#[cfg(test)]
mod tests {
    // DOCX tests require fixture files; PDFs are generated in-test with lopdf.
    use super::*;
    use pdf_extract::{Dictionary, Stream};
    use std::fs;

    fn name(n: &str) -> Object {
        Object::Name(n.as_bytes().to_vec())
    }

    /// Write a PDF with one page per `(text, broken)` entry. A broken page points
    /// its font at an object that does not exist — the dangling-reference case
    /// that made pdf_extract panic on a real 30 MB report.
    fn write_test_pdf(path: &std::path::Path, pages: &[(&str, bool)]) {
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
        doc.save(path).unwrap();
    }

    fn test_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sfs-pdf-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn guard(dir: &std::path::Path) -> PathGuard {
        PathGuard::new(&[dir.to_string_lossy().to_string()], false, 5_242_880).unwrap()
    }

    #[test]
    fn pdf_info_reads_page_count_and_metadata() {
        let dir = test_dir("info");
        let pdf = dir.join("report.pdf");
        write_test_pdf(&pdf, &[("one", false), ("two", false), ("three", false)]);
        let v = pdf_info_bytes(&fs::read(&pdf).unwrap()).unwrap();
        assert_eq!(v["file_size_bytes"], fs::metadata(&pdf).unwrap().len());
        assert_eq!(v["total_pages"], 3);
        assert_eq!(v["title"], "Annual Report");
        assert_eq!(v["author"], "Auditor");
        assert!(v["producer"].is_null());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pdf_extract_reads_only_the_requested_range() {
        let dir = test_dir("range");
        let pdf = dir.join("report.pdf");
        write_test_pdf(
            &pdf,
            &[("alpha", false), ("bravo", false), ("charlie", false)],
        );
        let v = pdf_extract_bytes(&fs::read(&pdf).unwrap(), Some(2), Some(9)).unwrap();
        assert_eq!(v["total_pages"], 3);
        assert_eq!(v["extracted_pages"], 2); // end clamped to total_pages
        assert_eq!(v["pages"][0]["page_number"], 2);
        assert!(v["pages"][0]["text"].as_str().unwrap().contains("bravo"));
        assert!(v["pages"][1]["text"].as_str().unwrap().contains("charlie"));
        assert!(v.get("failed_pages").is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pdf_extract_isolates_a_broken_page() {
        let dir = test_dir("broken");
        let pdf = dir.join("report.pdf");
        write_test_pdf(
            &pdf,
            &[("first", false), ("second", true), ("third", false)],
        );
        // Must return normally (no panic escapes), with the good pages intact.
        let v = pdf_extract_bytes(&fs::read(&pdf).unwrap(), None, None).unwrap();
        assert_eq!(v["total_pages"], 3);
        assert!(v["pages"][0]["text"].as_str().unwrap().contains("first"));
        assert!(v["pages"][2]["text"].as_str().unwrap().contains("third"));
        // The broken page either fell back to lopdf or carries an error.
        let p2 = &v["pages"][1];
        assert_eq!(p2["page_number"], 2);
        assert!(
            p2["extractor"] == "fallback" || p2["error"].is_string(),
            "page 2: {p2}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pdf_tools_report_parse_errors_for_non_pdfs() {
        let dir = test_dir("notpdf");
        let fake = dir.join("fake.pdf");
        fs::write(&fake, b"not a pdf at all").unwrap();
        assert!(pdf_info_bytes(&fs::read(&fake).unwrap()).is_err());
        assert!(pdf_extract_bytes(b"not a pdf at all", None, None).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn panic_message_handles_str_and_string_payloads() {
        let p = catch_unwind(|| panic!("plain")).unwrap_err();
        assert_eq!(panic_message(&*p), "plain");
        let p = catch_unwind(|| panic!("formatted {}", 4)).unwrap_err();
        assert_eq!(panic_message(&*p), "formatted 4");
    }

    // ── DOCX (built in-test) ──

    fn docx_with(entries: &[(&str, &[u8])]) -> Vec<u8> {
        use std::io::Write;
        let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for (name, data) in entries {
            w.start_file(*name, opts).unwrap();
            w.write_all(data).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    const DOC: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Hello &amp; welcome</w:t></w:r></w:p><w:p><w:pPr/><w:r><w:t xml:space="preserve">Second </w:t></w:r><w:r><w:t>para</w:t></w:r></w:p><w:p/><w:p><w:r><w:t>Caf&#233;</w:t></w:r></w:p></w:body></w:document>"#;

    fn docx_text_of(bytes: Vec<u8>) -> SurgicalResult<String> {
        docx_text(std::io::Cursor::new(bytes), "t.docx").map(|(t, _)| t)
    }

    #[test]
    fn docx_text_matches_the_previous_extraction() {
        let text = docx_text_of(docx_with(&[
            ("[Content_Types].xml", b"<Types/>"),
            ("word/document.xml", DOC.as_bytes()),
        ]))
        .unwrap();
        // "\n\n" per (non-empty) w:p start tag, then each w:t's text.
        assert_eq!(text, "\n\nHello & welcome\n\nSecond para\n\nCaf\u{e9}");
        // No body part: no text (as before).
        assert_eq!(
            docx_text_of(docx_with(&[("word/styles.xml", b"<s/>")])).unwrap(),
            ""
        );
    }

    #[test]
    fn docx_extract_pages_through_the_text() {
        let dir = std::env::temp_dir().join(format!("sfs-docx-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("d.docx");
        std::fs::write(&path, docx_with(&[("word/document.xml", DOC.as_bytes())])).unwrap();
        let g = PathGuard::new(&[dir.to_string_lossy().to_string()], false, 5 << 20).unwrap();
        let v = docx_extract(&g, &path.to_string_lossy(), Some(7), Some(2)).unwrap();
        assert_eq!(v["text"], "Hello &");
        assert_eq!(v["total_chars"], 36);
        assert_eq!(v["truncated"], true);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hostile_docx_files_are_structured_errors_not_aborts() {
        // The 98-byte zip64 file that made the old reader pre-allocate ~170 TB
        // (process abort): refused by the zip pre-check.
        let mut z = Vec::new();
        z.extend_from_slice(b"PK\x06\x06");
        z.extend_from_slice(&44u64.to_le_bytes());
        z.extend_from_slice(&[45, 0, 45, 0]);
        z.extend_from_slice(&[0; 8]);
        z.extend_from_slice(&(1u64 << 40).to_le_bytes());
        z.extend_from_slice(&(1u64 << 40).to_le_bytes());
        z.extend_from_slice(&[0; 16]);
        z.extend_from_slice(b"PK\x06\x07");
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(&0u64.to_le_bytes());
        z.extend_from_slice(&1u32.to_le_bytes());
        z.extend_from_slice(b"PK\x05\x06");
        z.extend_from_slice(&[0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF]);
        z.extend_from_slice(&[0; 10]);
        assert_eq!(z.len(), 98);
        let err = docx_text_of(z).unwrap_err();
        assert_eq!(err.0.code, ErrorCode::DocxParseError);
        assert!(err.0.message.contains("entry limit"), "{}", err.0.message);
        // The reviewer's EOCD bomb.
        let bomb = crate::tools::zipguard::testutil::eocd_bomb(50_000, 200, 50_001);
        assert!(docx_text_of(bomb).is_err());
        // An inflate bomb: document.xml expanding past the cap is refused after a
        // bounded read (65 MiB of spaces compresses to ~65 KB).
        let mut body = b"<w:document>".to_vec();
        body.resize(body.len() + (65 << 20), b' ');
        body.extend_from_slice(b"</w:document>");
        let err = docx_text_of(docx_with(&[("word/document.xml", &body)])).unwrap_err();
        assert!(err.0.message.contains("64 MiB"), "{}", err.0.message);
        // Malformed XML is an error, not a panic (the old reader panicked).
        let err =
            docx_text_of(docx_with(&[("word/document.xml", b"<w:p><w:t>x</w:p>")])).unwrap_err();
        assert_eq!(err.0.code, ErrorCode::DocxParseError);
        // Not a zip at all.
        assert!(docx_text_of(b"just text".to_vec()).is_err());
    }

    #[test]
    fn docx_memory_is_reserved_from_the_declared_size_and_a_lying_header_is_refused() {
        // N5: a part that inflates to more than its header declares is refused
        // after reading at most declared + 1 bytes (into a buffer of exactly the
        // declared size: no doubling past the cap).
        let mut body = b"<w:document><w:body><w:p><w:t>".to_vec();
        body.resize(body.len() + 200_000, b'a');
        body.extend_from_slice(b"</w:t></w:p></w:body></w:document>");
        let mut z = docx_with(&[("word/document.xml", &body)]);
        crate::tools::pptx::testutil::lie_about_size(&mut z, 1_000);
        let err = docx_text_of(z).unwrap_err();
        assert!(
            err.0
                .message
                .contains("more than its archive entry declares"),
            "{}",
            err.0.message
        );
        // A good document holds a reservation of 2 x declared + 4 MiB while its
        // text lives, and gives it back.
        let z = docx_with(&[("word/document.xml", &body)]);
        let (text, r) = docx_text(std::io::Cursor::new(z), "t.docx").unwrap();
        let r = r.expect("a reservation");
        assert_eq!(r.bytes(), 2 * body.len() as u64 + DOCX_FIXED_RESERVE);
        assert!(text.capacity() <= body.len(), "one allocation, no doubling");
    }

    #[test]
    fn docx_max_chars_is_clamped_to_a_million() {
        let dir = std::env::temp_dir().join(format!("sfs-docx-clamp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("d.docx");
        let mut body = b"<w:document><w:body><w:p><w:t>".to_vec();
        body.resize(body.len() + 1_200_000, b'x');
        body.extend_from_slice(b"</w:t></w:p></w:body></w:document>");
        std::fs::write(&path, docx_with(&[("word/document.xml", &body)])).unwrap();
        let g = PathGuard::new(&[dir.to_string_lossy().to_string()], false, 5 << 20).unwrap();
        let v = docx_extract(&g, &path.to_string_lossy(), Some(u32::MAX), None).unwrap();
        assert_eq!(v["chars_returned"], 1_000_000);
        assert_eq!(v["truncated"], true);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pdf_and_docx_tools_open_the_file_once() {
        let opens = || crate::pathguard::OPENS.with(|n| n.replace(0));
        let dir = test_dir("once");
        let pdf = dir.join("r.pdf");
        write_test_pdf(&pdf, &[("one", false)]);
        let g = guard(&dir);
        // No helper program is set in these unit tests: the calls fail without
        // any PDF code running here (tests/pdf_worker.rs drives the real helper).
        opens();
        let before = PURE_CALLS.with(|n| n.get());
        let err = pdf_info(&g, &pdf.to_string_lossy()).unwrap_err();
        assert_eq!(err.0.code, ErrorCode::InternalError);
        assert_eq!(opens(), 1);
        let err = pdf_extract_text(&g, &pdf.to_string_lossy(), None, None).unwrap_err();
        assert_eq!(err.0.code, ErrorCode::InternalError);
        assert_eq!(opens(), 1);
        assert_eq!(
            PURE_CALLS.with(|n| n.get()),
            before,
            "no PDF code in the parent"
        );
        let docx = dir.join("d.docx");
        fs::write(&docx, docx_with(&[("word/document.xml", DOC.as_bytes())])).unwrap();
        docx_extract(&g, &docx.to_string_lossy(), None, None).unwrap();
        assert_eq!(opens(), 1);
        // The PDF limit is checked on that handle.
        let small = guard(&dir).with_max_pdf_file_size(Some(10));
        let err = pdf_info(&small, &pdf.to_string_lossy()).unwrap_err();
        assert_eq!(err.0.code, crate::errors::ErrorCode::FileTooLarge);
        assert_eq!(opens(), 1);
        let _ = fs::remove_dir_all(&dir);
    }
}
