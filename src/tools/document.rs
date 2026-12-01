use crate::errors::{ErrorCode, SurgicalError, SurgicalResult};
use crate::pathguard::PathGuard;
use dotext::MsDoc;
// pdf_extract re-exports lopdf (`pub use lopdf::*`), so these are lopdf's types.
use pdf_extract::{Document, Object};
use serde_json::json;
use std::fs;
use std::io::Read;
use std::panic::{catch_unwind, AssertUnwindSafe};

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

/// Load a PDF once (lopdf), decrypting with the empty password when needed —
/// the same handling as pdf_extract's own loaders.
fn load_pdf(path: &std::path::Path, display_path: &str) -> SurgicalResult<Document> {
    let mut doc = catch_unwind(|| Document::load(path))
        .map_err(|p| pdf_parse_error(display_path, panic_message(&*p)))?
        .map_err(|e| pdf_parse_error(display_path, e))?;
    if doc.is_encrypted() {
        doc.decrypt("")
            .map_err(|e| pdf_parse_error(display_path, format!("encrypted: {}", e)))?;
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

/// Get PDF metadata without extracting text: page count from the page tree and
/// title/author/creator/producer from the Info dictionary.
pub fn pdf_info(path_guard: &PathGuard, path: &str) -> SurgicalResult<serde_json::Value> {
    let canonical = path_guard.validate(path)?;
    path_guard.check_pdf_size(&canonical)?;

    let doc = load_pdf(&canonical, path)?;
    let total_pages = doc.get_pages().len();
    let info = doc.trailer.get(b"Info").ok().and_then(|o| match o {
        Object::Reference(id) => doc.get_dictionary(*id).ok(),
        Object::Dictionary(d) => Some(d),
        _ => None,
    });
    let field = |key: &[u8]| info.and_then(|d| info_string(&doc, d, key));
    let file_size = fs::metadata(&canonical).map(|m| m.len()).unwrap_or(0);

    Ok(json!({
        "total_pages": total_pages,
        "title": field(b"Title"),
        "author": field(b"Author"),
        "creator": field(b"Creator"),
        "producer": field(b"Producer"),
        "file_size_bytes": file_size,
    }))
}

/// Extract text from a PDF file by page range.
pub fn pdf_extract_text(
    path_guard: &PathGuard,
    path: &str,
    start_page: Option<u32>,
    end_page: Option<u32>,
) -> SurgicalResult<serde_json::Value> {
    let canonical = path_guard.validate(path)?;
    path_guard.check_pdf_size(&canonical)?;

    let doc = load_pdf(&canonical, path)?;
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

/// Extract text from a DOCX file.
pub fn docx_extract(
    path_guard: &PathGuard,
    path: &str,
    max_chars: Option<u32>,
    offset: Option<u32>,
) -> SurgicalResult<serde_json::Value> {
    let canonical = path_guard.validate(path)?;
    path_guard.check_size(&canonical)?;

    let mut docx = dotext::Docx::open(&canonical).map_err(|e| {
        SurgicalError::new(
            ErrorCode::DocxParseError,
            format!("Cannot open DOCX '{}': {}", path, e),
            "Ensure the file is a valid .docx file.",
        )
    })?;

    let mut text = String::new();
    docx.read_to_string(&mut text).map_err(|e| {
        SurgicalError::new(
            ErrorCode::DocxParseError,
            format!("Cannot read DOCX content: {}", e),
            "The DOCX file may be corrupted.",
        )
    })?;

    let total_chars = text.chars().count() as u32;
    let offset = offset.unwrap_or(0) as usize;
    let max_chars = max_chars.unwrap_or(50_000) as usize;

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
        let v = pdf_info(&guard(&dir), &pdf.to_string_lossy()).unwrap();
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
        let v = pdf_extract_text(&guard(&dir), &pdf.to_string_lossy(), Some(2), Some(9)).unwrap();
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
        let v = pdf_extract_text(&guard(&dir), &pdf.to_string_lossy(), None, None).unwrap();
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
        let err = pdf_info(&guard(&dir), &fake.to_string_lossy()).unwrap_err();
        assert_eq!(err.0.code, ErrorCode::PdfParseError);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn panic_message_handles_str_and_string_payloads() {
        let p = catch_unwind(|| panic!("plain")).unwrap_err();
        assert_eq!(panic_message(&*p), "plain");
        let p = catch_unwind(|| panic!("formatted {}", 4)).unwrap_err();
        assert_eq!(panic_message(&*p), "formatted 4");
    }
}
