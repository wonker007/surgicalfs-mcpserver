//! Tool implementations, plus shared helpers used across tool modules.

use std::fs;
use std::path::Path;

use crate::errors::SurgicalError;

pub mod compat;
pub mod csv_ops;
pub mod directory;
pub mod document;
pub mod inspect;
pub mod json_ops;
pub mod manage;
pub mod media;
pub mod mutate;
pub mod pdfworker;
pub mod pptx;
pub mod search;
pub mod spreadsheet;
pub mod utility;
pub mod workguard;
pub mod zipguard;

/// Serialize `fields` as ONE compact JSON object with the keys in the given order.
/// (`serde_json::Map` sorts keys alphabetically, which would put `"slide"` after
/// `"text"`; and compact output is what keeps token costs down.)
pub fn ordered_object(fields: &[(&str, serde_json::Value)]) -> String {
    let raw: Vec<(&str, String)> = fields.iter().map(|(k, v)| (*k, v.to_string())).collect();
    ordered_object_raw(&raw)
}

/// Like [`ordered_object`] for values that are already serialized JSON (so a
/// nested object can keep its own key order too).
pub fn ordered_object_raw(fields: &[(&str, String)]) -> String {
    let mut out = String::from("{");
    for (i, (key, json)) in fields.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&serde_json::Value::from(*key).to_string());
        out.push(':');
        out.push_str(json);
    }
    out.push('}');
    out
}

/// How much of a file's start decides whether it is text or binary.
const SNIFF_LEN: u64 = 8192;

/// The first 8 KB of a file (fewer bytes when it is shorter). Only an ordinary
/// file is read: a device or a pipe could block, or never end. That is checked
/// before opening (opening a pipe can already block) and again on the open file.
pub fn read_head(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let not_a_file = || std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a regular file");
    if !fs::metadata(path)?.is_file() {
        return Err(not_a_file());
    }
    let file = fs::File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(not_a_file());
    }
    let mut head = Vec::with_capacity(SNIFF_LEN as usize);
    file.take(SNIFF_LEN).read_to_end(&mut head)?;
    Ok(head)
}

/// What a text tool is about to do to a file that already exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextWrite {
    /// Put new text in place of the whole file.
    Replace,
    /// Add text to the end of what is there.
    Extend,
}

/// Stop a text tool from replacing or extending a binary file (a deck, a PDF, a
/// picture): the text would destroy it. `path` is a destination `PathGuard` has
/// already accepted; `shown` is the path as the caller wrote it, for the message.
///
/// A path that does not exist yet passes. Only an ordinary file is looked at, and
/// only its first 8 KB: a link is never read through (the write replaces the link
/// itself), and a folder is left for the write to refuse. A file that exists but
/// cannot be read for the check is an error: nothing is written over a file this
/// could not look at.
///
/// UTF-16 text is full of zero bytes, so the binary test calls it binary. It is
/// still text: a tool that replaces the whole file may replace it (the mark at
/// its start tells it apart). Adding UTF-8 text to its end would corrupt it, so
/// `Extend` refuses it like any binary file.
pub fn refuse_binary_destination(
    path: &Path,
    shown: &str,
    write: TextWrite,
) -> Result<(), SurgicalError> {
    const CONTEXT: &str = "Cannot check the existing file before writing";
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(SurgicalError::io_error(&e, CONTEXT)),
    };
    if !meta.is_file() {
        return Ok(());
    }
    let head = read_head(path).map_err(|e| SurgicalError::io_error(&e, CONTEXT))?;
    let utf16_text = head.starts_with(&[0xFF, 0xFE]) || head.starts_with(&[0xFE, 0xFF]);
    if write == TextWrite::Replace && utf16_text {
        return Ok(());
    }
    if crate::encoding::is_binary(&head) {
        return Err(SurgicalError::binary_destination(shown));
    }
    Ok(())
}

/// Lines in a file, counted as `str::lines` counts them. The file is read in
/// pieces, so memory use does not grow with it, and a file larger than
/// `max_bytes` is not counted at all (`None`): a count is never worth minutes of
/// reading. `None` also when the file cannot be read.
pub fn count_lines_within(path: &Path, max_bytes: u64) -> Option<u64> {
    use std::io::Read;
    let mut file = fs::File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > max_bytes {
        return None;
    }
    // Never read past the size just checked, even if the file grows meanwhile.
    let mut left = meta.len();
    let mut buf = vec![0u8; 64 * 1024];
    let mut newlines = 0u64;
    let mut last = None;
    while left > 0 {
        let want = buf.len().min(usize::try_from(left).unwrap_or(usize::MAX));
        let n = match file.read(&mut buf[..want]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        };
        newlines += buf[..n].iter().filter(|&&b| b == b'\n').count() as u64;
        last = Some(buf[n - 1]);
        left -= n as u64;
    }
    Some(match last {
        None => 0,
        Some(b'\n') => newlines,
        Some(_) => newlines + 1,
    })
}

/// A new, empty temp file in the same folder as `path`, to hold its replacement
/// until the rename. Returns the temp file's path and the open file.
///
/// The name is `.<16 hex digits>.surgicalfs-tmp` from 64 random bits, and the
/// file is created as "must not exist yet", so nothing already in the folder is
/// ever opened. A fixed, guessable name would let a link planted at it (a
/// downloaded project folder can contain one) send the new content to wherever
/// the link points, outside the allowed folders, and would make two writers of
/// the same file share one temp file. The name does not include the
/// destination's name, so a long file name cannot make it too long. It ends in
/// `.surgicalfs-tmp`, which is what the clean-up of left-over temp files looks
/// for.
pub fn create_temp_beside(path: &Path) -> std::io::Result<(std::path::PathBuf, fs::File)> {
    use rand::Rng as _;
    let folder = path.parent().unwrap_or(Path::new(""));
    let mut taken = None;
    for _ in 0..8 {
        let tmp = folder.join(format!(
            ".{:016x}.surgicalfs-tmp",
            rand::rng().random::<u64>()
        ));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
        {
            Ok(file) => return Ok((tmp, file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => taken = Some(e),
            Err(e) => return Err(e),
        }
    }
    Err(taken.unwrap_or_else(|| std::io::Error::other("no free temp file name")))
}

/// Atomically write `content` to `path` via temp-file + rename.
///
/// Writes to a new temp file in the same directory (see [`create_temp_beside`]),
/// asks the system to put it on disk, then `fs::rename`s it over the
/// destination. `fs::rename` is atomic on the same volume (the temp file is in
/// the same directory, so same-volume is guaranteed), so a hard kill or a
/// service stop can never leave the destination torn or half-written: it is
/// either the old content or the complete new content. (After a power cut the
/// same holds wherever the file system honours the flush.) If the write or the
/// rename fails, the original is untouched and the temp file is removed.
///
/// A link at `path` is replaced by the new file; it is never written through.
/// On Unix the new file takes over the read/write/execute permissions of the
/// file it replaces, so a private file stays private and a script stays
/// executable. (On Windows the new file gets the folder's permissions; see the
/// backlog.)
pub fn atomic_write(path: &Path, content: &[u8]) -> Result<(), SurgicalError> {
    use std::io::Write;
    let (tmp_path, mut file) = create_temp_beside(path)
        .map_err(|e| SurgicalError::io_error(&e, "Write to temp file failed"))?;
    // Before any content goes in, so it is never readable more widely than the
    // file it replaces.
    #[cfg(unix)]
    if let Ok(old) = fs::symlink_metadata(path) {
        if old.is_file() {
            use std::os::unix::fs::PermissionsExt;
            // Read, write and execute bits only. Set-user-id, set-group-id and
            // sticky are never carried to a file with new content.
            let mode = old.permissions().mode() & 0o777;
            let _ = file.set_permissions(fs::Permissions::from_mode(mode));
        }
    }
    let written = file.write_all(content);
    // Best effort: some file systems cannot flush, and the write is still good.
    let _ = file.sync_all();
    drop(file); // closed before the rename (Windows sharing)
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp_path);
        return Err(SurgicalError::io_error(&e, "Write to temp file failed"));
    }
    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        SurgicalError::io_error(&e, "Atomic rename failed")
    })
}

/// Helpers shared by the test modules below.
#[cfg(test)]
pub(crate) mod testkit {
    use crate::config::Config;
    use crate::errors::{ErrorCode, SurgicalError};
    use crate::pathguard::PathGuard;
    use std::fs;
    use std::path::{Path, PathBuf};

    pub fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sfs-tools-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A fresh folder, and a config and guard that allow only that folder.
    pub fn setup(tag: &str) -> (PathBuf, Config, PathGuard) {
        let dir = temp_dir(tag);
        let dirs = vec![dir.to_string_lossy().to_string()];
        let cfg = Config::from_directories(dirs.clone()).unwrap();
        let guard = PathGuard::new(&dirs, false, 5_242_880).unwrap();
        (dir, cfg, guard)
    }

    pub fn code<T: std::fmt::Debug>(r: Result<T, SurgicalError>) -> ErrorCode {
        r.expect_err("expected an error").0.code
    }

    /// Make `link` a file link to `target` (which need not exist). False when
    /// this system will not let the test create one (Windows without Developer
    /// Mode or admin rights).
    pub fn file_link(target: &Path, link: &Path) -> bool {
        #[cfg(unix)]
        let made = std::os::unix::fs::symlink(target, link);
        #[cfg(windows)]
        let made = std::os::windows::fs::symlink_file(target, link);
        if made.is_err() {
            eprintln!("skipped: this system does not allow creating links here");
        }
        made.is_ok()
    }

    /// Temp files in the folder of `path` (`.….surgicalfs-tmp`): what a write
    /// would leave behind if it did not clean up. Use a folder of the test's own.
    pub fn temp_files_beside(path: &Path) -> Vec<PathBuf> {
        fs::read_dir(path.parent().unwrap())
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("surgicalfs-tmp"))
            .collect()
    }
}

/// How the text tools treat binary files: none reads one as text, and none writes
/// text over one. These run several tools against the same files, so they live
/// here and not with any single tool.
#[cfg(test)]
mod binary_guard_tests {
    use super::testkit::*;
    use super::*;
    use crate::errors::ErrorCode;
    use crate::pathguard::PathGuard;
    use serde_json::json;

    /// A small, valid, all-ASCII PDF: no zero byte anywhere, so the zero-byte test
    /// alone calls it text.
    fn ascii_pdf() -> Vec<u8> {
        let pdf = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n\
3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>\nendobj\n\
4 0 obj\n<< /Length 36 >>\nstream\nBT /F1 24 Tf 72 700 Td (Hello) Tj ET\nendstream\nendobj\n\
trailer\n<< /Size 5 /Root 1 0 R >>\n%%EOF\n"
            .to_vec();
        assert!(!pdf.contains(&0));
        pdf
    }

    /// The first bytes of a zip archive (what every .pptx/.docx/.xlsx starts with).
    fn zip_bytes() -> Vec<u8> {
        let mut z = b"PK\x03\x04\x14\x00\x00\x00\x08\x00".to_vec();
        z.extend_from_slice(&[0x5a; 64]);
        z
    }

    /// "hi\n" as UTF-16 little-endian with its byte-order mark.
    fn utf16_text() -> Vec<u8> {
        vec![0xFF, 0xFE, b'h', 0, b'i', 0, b'\n', 0]
    }

    /// Every single-file text reader refuses the PDF. (`file_search` across a
    /// folder is the one exception: with ripgrep it follows ripgrep's own rule
    /// for binary files. The built-in search uses the same test as these tools.)
    #[test]
    fn an_all_ascii_pdf_is_refused_by_the_text_readers() {
        let (dir, cfg, guard) = setup("readers");
        let path = dir.join("doc.pdf");
        fs::write(&path, ascii_pdf()).unwrap();
        let p = path.to_string_lossy().to_string();

        assert_eq!(
            code(inspect::file_head(&guard, &cfg, &p, Some(5))),
            ErrorCode::BinaryFile
        );
        assert_eq!(
            code(inspect::file_tail(&guard, &cfg, &p, Some(5))),
            ErrorCode::BinaryFile
        );
        assert_eq!(
            code(inspect::file_read_lines(&guard, &cfg, &p, 1, 3)),
            ErrorCode::BinaryFile
        );
        assert_eq!(
            code(compat::read_file(&guard, &cfg, &p)),
            ErrorCode::BinaryFile
        );
        assert_eq!(
            code(compat::read_text_file(
                &guard,
                &cfg,
                &p,
                None,
                None,
                Some(3),
                None
            )),
            ErrorCode::BinaryFile
        );
        let multi = compat::read_multiple_files(&guard, &cfg, vec![p.clone()]).unwrap();
        assert!(multi["files"][0]["content"].is_null(), "{multi}");
        assert!(
            multi["files"][0]["error"]
                .as_str()
                .is_some_and(|e| e.contains("binary")),
            "{multi}"
        );
        assert_eq!(
            code(search::file_grep(
                &guard,
                &cfg,
                &p,
                "obj",
                search::FileGrepOptions::default()
            )),
            ErrorCode::BinaryFile
        );
        assert_eq!(
            code(search::file_search_replace_preview(
                &guard, &cfg, &p, "obj", "x", None, None
            )),
            ErrorCode::BinaryFile
        );
        assert_eq!(
            code(csv_ops::csv_info(&guard, &p, None)),
            ErrorCode::BinaryFile
        );
        assert_eq!(
            code(csv_ops::csv_read(&guard, &p, None, None, None, None)),
            ErrorCode::BinaryFile
        );
        assert_eq!(
            code(csv_ops::csv_query(
                &guard,
                &p,
                "a",
                "eq",
                "b",
                csv_ops::CsvQueryOptions::default()
            )),
            ErrorCode::BinaryFile
        );
        let info = inspect::file_info(&guard, &cfg, &p).unwrap();
        assert_eq!(info["encoding_detected"], "binary");
        assert!(info["line_count"].is_null());

        let _ = fs::remove_dir_all(&dir);
    }

    /// The built-in search (used when ripgrep is absent) skips the PDF too.
    #[test]
    fn the_built_in_search_skips_an_all_ascii_pdf() {
        let (dir, _cfg, _guard) = setup("nativesearch");
        fs::write(dir.join("doc.pdf"), ascii_pdf()).unwrap();
        fs::write(dir.join("notes.txt"), "an obj in plain text\n").unwrap();
        let backend = crate::search_backend::SearchBackend::Native;
        let result = backend
            .search(&crate::search_backend::SearchQuery {
                pattern: "obj",
                path: &dir.to_string_lossy(),
                is_regex: false,
                case_sensitive: true,
                file_globs: &[],
                context_lines: 0,
                max_results: 100,
                respect_gitignore: false,
            })
            .unwrap();
        assert_eq!(result.matches.len(), 1, "only the text file matches");
        assert!(result.matches[0].file.ends_with("notes.txt"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_all_ascii_pdf_is_never_edited_as_text() {
        let (dir, cfg, guard) = setup("mutators");
        let path = dir.join("doc.pdf");
        let original = ascii_pdf();
        fs::write(&path, &original).unwrap();
        let p = path.to_string_lossy().to_string();

        assert_eq!(
            code(mutate::file_replace(
                &guard, &cfg, &p, "Hello", "Bye", None, None
            )),
            ErrorCode::BinaryFile
        );
        assert_eq!(
            code(mutate::file_insert(
                &guard,
                &cfg,
                &p,
                "x",
                json!({"position": "end"}),
                None,
                None
            )),
            ErrorCode::BinaryFile
        );
        assert_eq!(
            code(mutate::file_patch_lines(&guard, &cfg, &p, 1, 1, "x", None)),
            ErrorCode::BinaryFile
        );
        assert_eq!(
            code(mutate::file_batch_edit(
                &guard,
                &cfg,
                &p,
                vec![json!({"op": "delete_lines", "start_line": 1, "end_line": 1})],
                None
            )),
            ErrorCode::BinaryFile
        );
        assert_eq!(
            code(compat::edit_file(
                &guard,
                &cfg,
                &p,
                vec![json!({"oldText": "Hello", "newText": "Bye"})],
                None
            )),
            ErrorCode::BinaryFile
        );
        assert_eq!(fs::read(&path).unwrap(), original, "the PDF was changed");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_suggestion_names_the_tool_for_the_file_type() {
        let s = |p: &str| SurgicalError::binary_file(p).0.suggestion;
        assert!(s("a.pdf").contains("pdf_extract"), "{}", s("a.pdf"));
        assert!(s("C:\\x\\A.DOCX").contains("docx_extract"));
        for deck in ["a.pptx", "a.pptm", "a.ppsx"] {
            assert!(s(deck).contains("pptx_extract"), "{deck}: {}", s(deck));
        }
        for sheet in ["a.xlsx", "a.xlsm", "a.xlsb", "a.xls", "a.ods"] {
            assert!(s(sheet).contains("xlsx_read"), "{sheet}: {}", s(sheet));
        }
        // Old formats are off unless the operator allows them: say so up front.
        assert!(s("a.xls").contains("old spreadsheet formats"));
        for pic in ["a.png", "a.JPG", "a.jpeg", "a.gif", "a.webp", "a.bmp"] {
            assert!(s(pic).contains("read_media_file"), "{pic}: {}", s(pic));
        }
        for other in ["a.bin", "noext", "a.exe"] {
            assert!(s(other).contains("file_info"), "{other}: {}", s(other));
            assert!(!s(other).contains("pdf_extract"));
        }
        // Sent to the model on every refusal: keep it to one short line.
        for p in [
            "a.pdf", "a.docx", "a.pptx", "a.xlsx", "a.xls", "a.png", "a.bin",
        ] {
            assert!(s(p).len() <= 110, "too long ({}): {}", s(p).len(), s(p));
        }
    }

    type Writer = Box<dyn Fn(&PathGuard, &str) -> Result<serde_json::Value, SurgicalError>>;

    /// Every text tool that replaces a whole file, as (tool, call).
    fn replacers(dir: &Path) -> Vec<(&'static str, Writer)> {
        let staging = dir.join("staging-for-stream.txt");
        vec![
            (
                "file_write",
                Box::new(|g, p| manage::file_write(g, p, "text", Some(true))),
            ),
            (
                "write_file",
                Box::new(|g, p| compat::write_file(g, p, "text")),
            ),
            (
                "file_write_chunked",
                Box::new(|g, p| {
                    let mgr = manage::WriteSessionManager::new();
                    manage::file_write_chunked(g, &mgr, p, "start", Some("text"), Some(true))
                }),
            ),
            (
                "csv_write",
                Box::new(|g, p| {
                    csv_ops::csv_write(
                        g,
                        p,
                        Some(vec!["a".into()]),
                        vec![vec!["1".into()]],
                        None,
                        None,
                    )
                }),
            ),
            (
                "file_write_stream",
                Box::new(move |g, p| {
                    fs::write(&staging, "text from a staging file\n").unwrap();
                    manage::file_write_stream(
                        g,
                        &staging.to_string_lossy(),
                        p,
                        Some(true),
                        Some(true),
                        Some(false),
                    )
                }),
            ),
        ]
    }

    /// Every text tool that adds to the end of a file.
    fn extenders() -> Vec<(&'static str, Writer)> {
        vec![
            (
                "file_append",
                Box::new(|g, p| mutate::file_append(g, p, "text", None)),
            ),
            (
                "csv_write append",
                Box::new(|g, p| {
                    csv_ops::csv_write(g, p, None, vec![vec!["1".into()]], Some(true), None)
                }),
            ),
        ]
    }

    fn all_writers(dir: &Path) -> Vec<(&'static str, Writer)> {
        let mut all = replacers(dir);
        all.extend(extenders());
        all
    }

    fn assert_refused(tool: &str, name: &str, result: Result<serde_json::Value, SurgicalError>) {
        match result {
            Err(e) => {
                assert_eq!(e.0.code, ErrorCode::BinaryFile, "{tool} on {name}");
                assert!(
                    e.0.suggestion.contains("file_delete"),
                    "{tool}: the way out is named: {}",
                    e.0.suggestion
                );
            }
            Ok(v) => panic!("{tool} wrote text over {name}: {v}"),
        }
    }

    #[test]
    fn text_write_tools_refuse_a_binary_destination() {
        let (dir, _cfg, guard) = setup("writers");
        for (name, original) in [("deck.pptx", zip_bytes()), ("doc.pdf", ascii_pdf())] {
            let path = dir.join(name);
            let p = path.to_string_lossy().to_string();
            for (tool, write) in all_writers(&dir) {
                fs::write(&path, &original).unwrap();
                assert_refused(tool, name, write(&guard, &p));
                assert_eq!(fs::read(&path).unwrap(), original, "{tool} changed {name}");
            }
            assert!(
                temp_files_beside(&path).is_empty(),
                "temp file left for {name}"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// Each tool gets its own fresh copy of each kind of text file.
    #[test]
    fn text_write_tools_still_replace_and_extend_text_files() {
        let (dir, _cfg, guard) = setup("textdest");
        let path = dir.join("notes.txt");
        let p = path.to_string_lossy().to_string();
        let starts: [&[u8]; 4] = [
            b"old line\n",
            b"",
            b"caf\xE9 au lait\n",
            b"\xEF\xBB\xBFwith a UTF-8 byte-order mark\n",
        ];
        for start in starts {
            for (tool, write) in all_writers(&dir) {
                fs::write(&path, start).unwrap();
                let result = write(&guard, &p);
                assert!(result.is_ok(), "{tool} refused a text file: {result:?}");
                assert_ne!(fs::read(&path).unwrap(), start, "{tool} wrote nothing");
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// UTF-16 text has zero bytes but is text. Replacing it whole is allowed;
    /// adding UTF-8 text to its end would corrupt it and is refused.
    #[test]
    fn utf16_text_may_be_replaced_but_not_extended() {
        let (dir, _cfg, guard) = setup("utf16");
        let path = dir.join("out.txt");
        let p = path.to_string_lossy().to_string();
        for (tool, write) in replacers(&dir) {
            fs::write(&path, utf16_text()).unwrap();
            let result = write(&guard, &p);
            assert!(result.is_ok(), "{tool} refused UTF-16 text: {result:?}");
            assert_ne!(fs::read(&path).unwrap(), utf16_text(), "{tool}");
        }
        for (tool, write) in extenders() {
            fs::write(&path, utf16_text()).unwrap();
            assert_refused(tool, "out.txt", write(&guard, &p));
            assert_eq!(fs::read(&path).unwrap(), utf16_text(), "{tool}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// Putting a binary file in place of another is byte placement, not a text
    /// write: `file_write_stream` still does it.
    #[test]
    fn a_binary_staging_file_may_still_replace_a_binary_file() {
        let (dir, _cfg, guard) = setup("streambin");
        let src = dir.join("new.pptx");
        let dst = dir.join("deck.pptx");
        let mut newer = zip_bytes();
        newer.extend_from_slice(b"newer");
        fs::write(&src, &newer).unwrap();
        fs::write(&dst, zip_bytes()).unwrap();
        manage::file_write_stream(
            &guard,
            &src.to_string_lossy(),
            &dst.to_string_lossy(),
            Some(true),
            Some(false),
            Some(false),
        )
        .unwrap();
        assert_eq!(fs::read(&dst).unwrap(), newer);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A path written with a trailing separator is not accepted as an existing
    /// file, yet it names one. Neither rule may be skipped for it.
    #[test]
    fn a_trailing_separator_does_not_get_past_the_destination_rules() {
        let (dir, _cfg, guard) = setup("trailsep");
        let path = dir.join("doc.pdf");
        let original = ascii_pdf();
        fs::write(&path, &original).unwrap();
        let p = format!("{}{}", path.to_string_lossy(), std::path::MAIN_SEPARATOR);
        let mgr = manage::WriteSessionManager::new();

        for overwrite in [Some(false), None, Some(true)] {
            let r = manage::file_write(&guard, &p, "text", overwrite);
            assert!(
                r.is_err(),
                "file_write({overwrite:?}) wrote through {p}: {r:?}"
            );
            let r = manage::file_write_chunked(&guard, &mgr, &p, "start", Some("text"), overwrite);
            assert!(
                r.is_err(),
                "chunked({overwrite:?}) wrote through {p}: {r:?}"
            );
        }
        let r = compat::write_file(&guard, &p, "text");
        assert!(r.is_err(), "write_file wrote through {p}: {r:?}");
        assert_eq!(fs::read(&path).unwrap(), original);

        // The same spelling for a TEXT file: overwrite=false still protects it.
        let text = dir.join("notes.txt");
        fs::write(&text, "keep me").unwrap();
        let p = format!("{}{}", text.to_string_lossy(), std::path::MAIN_SEPARATOR);
        assert_eq!(
            code(manage::file_write(&guard, &p, "text", Some(false))),
            ErrorCode::FileExists
        );
        assert_eq!(
            code(manage::file_write_chunked(
                &guard,
                &mgr,
                &p,
                "start",
                Some("text"),
                None
            )),
            ErrorCode::FileExists
        );
        assert_eq!(fs::read(&text).unwrap(), b"keep me");
        let _ = fs::remove_dir_all(&dir);
    }

    /// Windows drops a trailing dot when it opens a normal path, so
    /// `\\?\C:\dir\deck.pptx.` reaches `deck.pptx` once the prefix is gone.
    #[cfg(windows)]
    #[test]
    fn a_verbatim_trailing_dot_does_not_get_past_the_destination_rules() {
        let (dir, _cfg, guard) = setup("vdot");
        let path = dir.join("deck.pptx");
        fs::write(&path, zip_bytes()).unwrap();
        let p = format!(r"\\?\{}.", dunce::canonicalize(&path).unwrap().display());
        for (tool, write) in replacers(&dir) {
            let r = write(&guard, &p);
            assert!(r.is_err(), "{tool} wrote through {p}: {r:?}");
            assert_eq!(fs::read(&path).unwrap(), zip_bytes(), "{tool}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_destination_check_passes_whatever_is_not_an_existing_binary_file() {
        let (dir, _cfg, _guard) = setup("destcheck");
        for write in [TextWrite::Replace, TextWrite::Extend] {
            // Not there yet, and a folder (the write itself refuses a folder).
            assert!(refuse_binary_destination(&dir.join("missing.txt"), "m", write).is_ok());
            assert!(refuse_binary_destination(&dir, "dir", write).is_ok());
            for (name, bytes) in [("t.txt", &b"plain"[..]), ("e.txt", &b""[..])] {
                let path = dir.join(name);
                fs::write(&path, bytes).unwrap();
                assert!(
                    refuse_binary_destination(&path, name, write).is_ok(),
                    "{name}"
                );
            }
            let bin = dir.join("b.bin");
            fs::write(&bin, [1u8, 0, 2]).unwrap();
            let err = refuse_binary_destination(&bin, "shown/b.bin", write).unwrap_err();
            assert_eq!(err.0.code, ErrorCode::BinaryFile);
            assert!(err.0.message.contains("shown/b.bin"), "{}", err.0.message);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// A link is never read through to decide: what it points at may lie outside
    /// the allowed folders. The write then replaces the link itself, and the
    /// file it pointed at is left alone.
    #[test]
    fn a_link_is_not_read_through_and_its_target_is_left_alone() {
        let (dir, _cfg, guard) = setup("destlink");
        let outside = temp_dir("destlink-outside");
        let target = outside.join("real.bin");
        fs::write(&target, [0u8; 16]).unwrap();
        let link = dir.join("link.csv");
        if !file_link(&target, &link) {
            return;
        }
        assert!(refuse_binary_destination(&link, "link.csv", TextWrite::Replace).is_ok());
        assert!(refuse_binary_destination(&link, "link.csv", TextWrite::Extend).is_ok());

        csv_ops::csv_write(
            &guard,
            &link.to_string_lossy(),
            Some(vec!["a".into()]),
            vec![vec!["1".into()]],
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            fs::read(&target).unwrap(),
            [0u8; 16],
            "the target was written"
        );
        assert!(
            fs::symlink_metadata(&link).unwrap().is_file(),
            "the link itself was replaced by the new file"
        );
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn file_append_decides_the_newline_from_the_last_byte() {
        let (dir, _cfg, guard) = setup("append");
        let path = dir.join("log.txt");
        let p = path.to_string_lossy().to_string();
        let append = |start: &[u8], text: &str, newline: Option<bool>| {
            fs::write(&path, start).unwrap();
            let r = mutate::file_append(&guard, &p, text, newline).unwrap();
            (
                fs::read(&path).unwrap(),
                r["new_line_count"].as_u64().unwrap(),
            )
        };

        // No trailing newline: one is added first.
        assert_eq!(append(b"abc", "x", None), (b"abc\nx".to_vec(), 2));
        // Trailing newline already there.
        assert_eq!(append(b"abc\n", "x", None), (b"abc\nx".to_vec(), 2));
        // CRLF file.
        assert_eq!(
            append(b"a\r\nb\r\n", "c\r\n", None),
            (b"a\r\nb\r\nc\r\n".to_vec(), 3)
        );
        // Empty file.
        assert_eq!(append(b"", "x\ny", None), (b"x\ny".to_vec(), 2));
        // newline=false joins onto the last line.
        assert_eq!(append(b"abc", "x", Some(false)), (b"abcx".to_vec(), 1));
        // Text that is not UTF-8 (Windows-1252 "caf\xE9"): still a text file, so
        // the newline is added and the lines are counted.
        assert_eq!(append(b"caf\xE9", "x", None), (b"caf\xE9\nx".to_vec(), 2));
        // A file that does not exist is still an error (file_append never creates).
        fs::remove_file(&path).unwrap();
        assert_eq!(
            code(mutate::file_append(&guard, &p, "x", None)),
            ErrorCode::FileNotFound
        );
        assert!(!path.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_append_counts_lines_across_read_chunks() {
        // Larger than one 64 KiB read, last line unfinished.
        let (dir, _cfg, guard) = setup("appendbig");
        let path = dir.join("big.log");
        let mut body = "0123456789abcdef\n".repeat(20_000);
        body.push_str("tail");
        fs::write(&path, &body).unwrap();
        let r = mutate::file_append(&guard, &path.to_string_lossy(), "end", None).unwrap();
        assert_eq!(r["new_line_count"], 20_002);
        assert_eq!(r["bytes_appended"], 4);
        assert!(fs::read_to_string(&path).unwrap().ends_with("tail\nend"));
        let _ = fs::remove_dir_all(&dir);
    }

    /// Past `max_file_size` the text is still appended, but the file is not read
    /// through for a line count: the count comes back as null.
    #[test]
    fn a_file_over_the_size_limit_is_appended_to_but_not_counted() {
        let dir = temp_dir("appendlimit");
        let dirs = vec![dir.to_string_lossy().to_string()];
        let guard = PathGuard::new(&dirs, false, 1024).unwrap();
        let path = dir.join("big.log");
        fs::write(&path, "line\n".repeat(1000)).unwrap(); // 5,000 bytes > 1,024
        let p = path.to_string_lossy().to_string();

        let r = mutate::file_append(&guard, &p, "end", None).unwrap();
        assert!(r["new_line_count"].is_null(), "{r}");
        assert_eq!(r["bytes_appended"], 3);
        assert!(fs::read_to_string(&path).unwrap().ends_with("line\nend"));

        let csv = dir.join("big.csv");
        fs::write(&csv, "a\n".repeat(1000)).unwrap();
        let r = csv_ops::csv_write(
            &guard,
            &csv.to_string_lossy(),
            None,
            vec![vec!["1".into()]],
            Some(true),
            None,
        )
        .unwrap();
        assert!(r["total_rows"].is_null(), "{r}");
        assert_eq!(r["rows_written"], 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn count_lines_within_counts_like_str_lines_and_respects_the_limit() {
        let (dir, _cfg, _guard) = setup("countlines");
        let path = dir.join("f.txt");
        let cases: [&[u8]; 8] = [
            b"",
            b"a",
            b"a\n",
            b"a\nb",
            b"\n",
            b"a\r\nb\r\n",
            b"\n\n\n",
            b"caf\xE9\nx",
        ];
        for bytes in cases {
            fs::write(&path, bytes).unwrap();
            let expected = String::from_utf8_lossy(bytes).lines().count() as u64;
            assert_eq!(
                count_lines_within(&path, 1_000_000),
                Some(expected),
                "{bytes:?}"
            );
        }
        fs::write(&path, b"12345").unwrap();
        assert_eq!(
            count_lines_within(&path, 5),
            Some(1),
            "exactly at the limit"
        );
        assert_eq!(count_lines_within(&path, 4), None, "over the limit");
        assert_eq!(count_lines_within(&dir, 1_000_000), None, "a folder");
        assert_eq!(count_lines_within(&dir.join("missing"), 1_000_000), None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_head_stops_at_8_kb() {
        let (dir, _cfg, _guard) = setup("readhead");
        let path = dir.join("f.txt");
        fs::write(&path, vec![b'a'; 20_000]).unwrap();
        assert_eq!(read_head(&path).unwrap().len(), 8192);
        fs::write(&path, b"short").unwrap();
        assert_eq!(read_head(&path).unwrap(), b"short");
        assert!(read_head(&dir).is_err(), "a folder is not read");
        let _ = fs::remove_dir_all(&dir);
    }
}

/// Where writes land: never through a link, never past `overwrite=false`, and
/// never through a temp file someone else could have put there.
#[cfg(test)]
mod write_path_tests {
    use super::testkit::*;
    use super::*;
    use crate::errors::ErrorCode;
    use serde_json::json;

    /// Before 0.7.1 the temp file of a write had a fixed name,
    /// `<file>.surgicalfs-tmp`, and was opened without looking at what was there.
    /// A link planted at that name sent the new content to the link's target.
    #[test]
    fn a_link_at_the_old_temp_name_does_not_redirect_a_write() {
        let (dir, cfg, guard) = setup("tmplink");
        let outside = temp_dir("tmplink-outside");
        let victim = outside.join("victim.txt");

        type Write<'a> = Box<dyn Fn(&str) -> Result<serde_json::Value, SurgicalError> + 'a>;
        let writes: Vec<(&str, &str, &str, Write)> = vec![
            (
                "file_write",
                "a.txt",
                "old\n",
                Box::new(|p| manage::file_write(&guard, p, "new\n", Some(true))),
            ),
            (
                "file_replace",
                "b.txt",
                "old\n",
                Box::new(|p| mutate::file_replace(&guard, &cfg, p, "old", "new", None, None)),
            ),
            (
                "file_patch_lines",
                "c.txt",
                "old\n",
                Box::new(|p| mutate::file_patch_lines(&guard, &cfg, p, 1, 1, "new", None)),
            ),
            (
                "edit_file",
                "d.txt",
                "old\n",
                Box::new(|p| {
                    compat::edit_file(
                        &guard,
                        &cfg,
                        p,
                        vec![json!({"oldText": "old", "newText": "new"})],
                        None,
                    )
                }),
            ),
            (
                "json_mutate",
                "e.json",
                "{\"k\": \"old\"}",
                Box::new(|p| {
                    json_ops::json_mutate(
                        &guard,
                        p,
                        vec![json!({"op": "set", "query": "$.k", "value": "new"})],
                    )
                }),
            ),
            (
                "csv_write",
                "f.csv",
                "h\nold\n",
                Box::new(|p| {
                    csv_ops::csv_write(
                        &guard,
                        p,
                        Some(vec!["h".into()]),
                        vec![vec!["new".into()]],
                        None,
                        None,
                    )
                }),
            ),
        ];

        for (tool, name, start, write) in &writes {
            let path = dir.join(name);
            fs::write(&path, start).unwrap();
            fs::write(&victim, "victim").unwrap();
            let planted = dir.join(format!("{name}.surgicalfs-tmp"));
            let _ = fs::remove_file(&planted);
            if !file_link(&victim, &planted) {
                return;
            }

            let result = write(&path.to_string_lossy());
            assert!(result.is_ok(), "{tool}: {result:?}");
            assert_eq!(
                fs::read_to_string(&victim).unwrap(),
                "victim",
                "{tool} wrote through the planted link"
            );
            assert!(
                fs::symlink_metadata(&path).unwrap().is_file(),
                "{tool} left a link where the file was"
            );
            assert!(
                fs::read_to_string(&path).unwrap().contains("new"),
                "{tool} did not write the file"
            );
        }
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
    }

    /// A link that points nowhere, given as the destination: copying "into" it
    /// would create its target, wherever that is.
    #[test]
    fn a_link_is_refused_as_the_destination_of_a_copy_or_move() {
        let (dir, _cfg, guard) = setup("dstlink");
        let outside = temp_dir("dstlink-outside");
        let src = dir.join("src.txt");
        let src_s = src.to_string_lossy().to_string();

        for (kind, target) in [
            ("dangling", outside.join("created.txt")),
            ("live", outside.join("existing.txt")),
        ] {
            if kind == "live" {
                fs::write(&target, "existing").unwrap();
            }
            let link = dir.join(format!("{kind}-link.txt"));
            if !file_link(&target, &link) {
                return;
            }
            let link_s = link.to_string_lossy().to_string();
            for overwrite in [None, Some(true)] {
                fs::write(&src, "payload").unwrap();
                let results = [
                    (
                        "file_copy",
                        manage::file_copy(&guard, &src_s, &link_s, overwrite),
                    ),
                    (
                        "file_write_stream",
                        manage::file_write_stream(
                            &guard,
                            &src_s,
                            &link_s,
                            overwrite,
                            Some(false),
                            Some(false),
                        ),
                    ),
                    (
                        "file_move",
                        manage::file_move(&guard, &src_s, &link_s, overwrite),
                    ),
                ];
                for (tool, result) in results {
                    match result {
                        Err(e) => assert_eq!(
                            e.0.code,
                            ErrorCode::PathDenied,
                            "{tool}({overwrite:?}) on a {kind} link"
                        ),
                        Ok(v) => panic!("{tool}({overwrite:?}) accepted a {kind} link: {v}"),
                    }
                }
                assert!(src.exists(), "the source was moved ({kind}, {overwrite:?})");
                if kind == "dangling" {
                    assert!(!target.exists(), "the link's target was created");
                } else {
                    assert_eq!(fs::read_to_string(&target).unwrap(), "existing");
                }
                assert!(
                    fs::symlink_metadata(&link)
                        .unwrap()
                        .file_type()
                        .is_symlink(),
                    "the link was replaced"
                );
            }
        }
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn overwrite_false_holds_for_a_trailing_separator_in_copy_move_and_stream() {
        let (dir, _cfg, guard) = setup("placesep");
        let src = dir.join("src.txt");
        let dst = dir.join("keep.txt");
        let src_s = src.to_string_lossy().to_string();
        let dst_s = format!("{}{}", dst.to_string_lossy(), std::path::MAIN_SEPARATOR);
        fs::write(&dst, "keep").unwrap();

        for overwrite in [None, Some(false)] {
            fs::write(&src, "payload").unwrap();
            assert_eq!(
                code(manage::file_copy(&guard, &src_s, &dst_s, overwrite)),
                ErrorCode::FileExists
            );
            assert_eq!(
                code(manage::file_write_stream(
                    &guard,
                    &src_s,
                    &dst_s,
                    overwrite,
                    Some(true),
                    Some(false)
                )),
                ErrorCode::FileExists
            );
            assert_eq!(
                code(manage::file_move(&guard, &src_s, &dst_s, overwrite)),
                ErrorCode::FileExists
            );
            assert_eq!(fs::read_to_string(&dst).unwrap(), "keep");
            assert_eq!(fs::read_to_string(&src).unwrap(), "payload");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// Copy, move and promote still work on ordinary paths, with and without an
    /// existing destination.
    #[test]
    fn copy_move_and_stream_still_place_files() {
        let (dir, _cfg, guard) = setup("place");
        let src = dir.join("src.txt");
        let dst = dir.join("dst.txt");
        let (src_s, dst_s) = (
            src.to_string_lossy().to_string(),
            dst.to_string_lossy().to_string(),
        );
        for existing in [false, true] {
            let overwrite = if existing { Some(true) } else { None };
            let reset = || {
                fs::write(&src, "payload").unwrap();
                if existing {
                    fs::write(&dst, "old").unwrap();
                } else {
                    let _ = fs::remove_file(&dst);
                }
            };
            reset();
            manage::file_copy(&guard, &src_s, &dst_s, overwrite).unwrap();
            assert_eq!(fs::read_to_string(&dst).unwrap(), "payload");
            reset();
            manage::file_write_stream(&guard, &src_s, &dst_s, overwrite, Some(true), Some(true))
                .unwrap();
            assert_eq!(fs::read_to_string(&dst).unwrap(), "payload");
            assert!(!src.exists(), "the staging file is removed");
            reset();
            manage::file_move(&guard, &src_s, &dst_s, overwrite).unwrap();
            assert_eq!(fs::read_to_string(&dst).unwrap(), "payload");
            assert!(!src.exists());
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// Two writers of the same file never share a temp file: a reader always
    /// sees one writer's complete content, and no temp file stays behind.
    #[test]
    fn two_writers_of_one_file_never_mix_their_content() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (dir, _cfg, _guard) = setup("twowriters");
        let path = dir.join("shared.txt");
        let a = vec![b'a'; 200_000];
        let b = vec![b'b'; 200_000];
        fs::write(&path, &a).unwrap();
        let start = std::sync::Barrier::new(3);
        let written = AtomicUsize::new(0);
        let reads = AtomicUsize::new(0);

        std::thread::scope(|scope| {
            for content in [&a, &b] {
                let (path, start, written) = (&path, &start, &written);
                scope.spawn(move || {
                    start.wait();
                    for _ in 0..40 {
                        // On Windows a rename can lose to the other writer's
                        // rename. That is an error, never a mix.
                        if atomic_write(path, content).is_ok() {
                            written.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                });
            }
            start.wait();
            while written.load(Ordering::Relaxed) < 20 && reads.load(Ordering::Relaxed) < 5_000 {
                if let Ok(seen) = fs::read(&path) {
                    assert!(seen == a || seen == b, "a mixed or partial file was seen");
                }
                reads.fetch_add(1, Ordering::Relaxed);
            }
        });
        let done = written.load(Ordering::Relaxed);
        if cfg!(unix) {
            assert_eq!(done, 80, "on Unix a rename never loses to another rename");
        } else {
            assert!(done >= 20, "only {done} of 80 writes succeeded");
        }
        let last = fs::read(&path).unwrap();
        assert!(last == a || last == b);
        assert!(
            temp_files_beside(&path).is_empty(),
            "a temp file stayed behind"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// What the temp file's safety rests on: creating a file as "must not exist
    /// yet" refuses a link that is already at that name, even one that points
    /// nowhere, and does not create the link's target.
    #[test]
    fn must_not_exist_creation_refuses_a_link_and_leaves_its_target_alone() {
        let (dir, _cfg, _guard) = setup("createnew");
        let outside = temp_dir("createnew-outside");
        let target = outside.join("not-there.txt");
        let link = dir.join("planted");
        if !file_link(&target, &link) {
            return;
        }
        let opened = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&link);
        assert_eq!(
            opened.map(|_| ()).map_err(|e| e.kind()),
            Err(std::io::ErrorKind::AlreadyExists)
        );
        assert!(!target.exists(), "the link's target was created");
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn a_temp_file_is_new_each_time_and_keeps_the_suffix_the_clean_up_looks_for() {
        let (dir, _cfg, _guard) = setup("tmpname");
        // A destination name as long as a name may be: the temp name must not
        // grow with it.
        let dest = dir.join(format!("{}.md", "n".repeat(250)));
        let (first, f1) = create_temp_beside(&dest).unwrap();
        let (second, f2) = create_temp_beside(&dest).unwrap();
        drop((f1, f2));
        assert_ne!(first, second);
        for tmp in [&first, &second] {
            assert_eq!(tmp.parent(), dest.parent(), "in the destination's folder");
            assert_eq!(
                tmp.extension().and_then(|e| e.to_str()),
                Some("surgicalfs-tmp")
            );
            assert_eq!(tmp.file_name().unwrap().len(), 32);
            assert_eq!(fs::read(tmp).unwrap(), b"", "new and empty");
        }
        assert_eq!(temp_files_beside(&dest).len(), 2);
        let _ = fs::remove_dir_all(&dir);
    }

    /// With overwrite on, copy and move replace an ordinary file only. A folder
    /// in the way is an error that says so.
    #[test]
    fn a_folder_is_not_replaced_by_a_copy_and_a_folder_is_not_a_copy_source() {
        let (dir, _cfg, guard) = setup("notafile");
        let src = dir.join("src.txt");
        let folder = dir.join("folder");
        fs::write(&src, "payload").unwrap();
        fs::create_dir(&folder).unwrap();
        let (src_s, folder_s) = (
            src.to_string_lossy().to_string(),
            folder.to_string_lossy().to_string(),
        );
        assert_eq!(
            code(manage::file_copy(&guard, &src_s, &folder_s, Some(true))),
            ErrorCode::InvalidParam
        );
        assert_eq!(
            code(manage::file_move(&guard, &src_s, &folder_s, Some(true))),
            ErrorCode::InvalidParam
        );
        assert_eq!(
            code(manage::file_copy(&guard, &folder_s, &src_s, Some(true))),
            ErrorCode::InvalidParam
        );
        assert!(folder.is_dir());
        assert_eq!(fs::read_to_string(&src).unwrap(), "payload");
        let _ = fs::remove_dir_all(&dir);
    }

    /// The path check for a NEW file looks at the parent folder and then adds
    /// the file name. On Windows a "name" can be more than a name: `D:x` is a
    /// path on a drive, and inside a `\\?\` path a `/` is an ordinary character
    /// until the prefix is dropped, when `x/../../y` climbs out of the folder.
    #[cfg(windows)]
    #[test]
    fn a_name_spelling_never_puts_a_new_file_outside_the_folder() {
        let (dir, _cfg, guard) = setup("spelling");
        let real = dunce::canonicalize(&dir).unwrap();
        let drive = real.to_string_lossy()[..2].to_string();
        let other_drive = if drive.eq_ignore_ascii_case("D:") {
            "E:"
        } else {
            "D:"
        };
        let spellings = [
            format!(r"{}\{}evil.txt", real.display(), drive),
            format!(r"{}\{}evil.txt", real.display(), other_drive),
            format!(r"\\?\{}\x/../evil.txt", real.display()),
            format!(r"\\?\{}\x/../../evil.txt", real.display()),
            format!(r"\\?\{}\/evil.txt", real.display()),
            format!(r"\\?\{}\//host/share/evil.txt", real.display()),
            format!(r"{}\notes.txt:hidden", real.display()),
        ];
        for p in &spellings {
            match guard.validate_new(p) {
                Ok(got) => panic!("{p} was accepted as {}", got.display()),
                Err(e) => assert_eq!(e.0.code, ErrorCode::PathDenied, "{p}"),
            }
        }

        // Through the tools: nothing may appear in the folder above the allowed
        // one (the system temp folder here). Each call is checked on its own.
        let name = format!("sfs-escape-{}.txt", std::process::id());
        let outside = real.parent().unwrap().join(&name);
        let escape = format!(r"\\?\{}\x/../../{}", real.display(), name);
        let src = real.join("src.txt");
        let src_s = src.to_string_lossy().to_string();
        let mgr = manage::WriteSessionManager::new();

        type Call<'a> = Box<dyn Fn() -> Result<serde_json::Value, SurgicalError> + 'a>;
        let attempts: Vec<(&str, Call)> = vec![
            (
                "file_write",
                Box::new(|| manage::file_write(&guard, &escape, "escaped", Some(true))),
            ),
            (
                "write_file",
                Box::new(|| compat::write_file(&guard, &escape, "escaped")),
            ),
            (
                "file_write_chunked",
                Box::new(|| {
                    manage::file_write_chunked(
                        &guard,
                        &mgr,
                        &escape,
                        "start",
                        Some("x"),
                        Some(true),
                    )
                }),
            ),
            (
                "csv_write",
                Box::new(|| {
                    csv_ops::csv_write(&guard, &escape, None, vec![vec!["1".into()]], None, None)
                }),
            ),
            (
                "file_copy",
                Box::new(|| manage::file_copy(&guard, &src_s, &escape, Some(true))),
            ),
            (
                "file_write_stream",
                Box::new(|| {
                    manage::file_write_stream(
                        &guard,
                        &src_s,
                        &escape,
                        Some(true),
                        Some(false),
                        Some(false),
                    )
                }),
            ),
            (
                "file_move",
                Box::new(|| manage::file_move(&guard, &src_s, &escape, Some(true))),
            ),
            (
                "create_directory",
                Box::new(|| compat::create_directory(&guard, &escape)),
            ),
        ];
        let mut escaped = Vec::new();
        for (tool, call) in &attempts {
            fs::write(&src, "payload").unwrap();
            let result = call();
            if outside.exists() {
                escaped.push(*tool);
                let _ = fs::remove_file(&outside);
                let _ = fs::remove_dir(&outside);
            } else {
                assert_eq!(code(result), ErrorCode::PathDenied, "{tool}");
            }
        }
        drop(attempts);
        let _ = fs::remove_dir_all(&dir);
        assert!(
            escaped.is_empty(),
            "wrote outside the allowed folder: {escaped:?}"
        );
    }

    /// `create_directory` checks the nearest folder that exists and then creates
    /// the rest. The rest must be plain names: `..` would climb back out.
    #[test]
    fn create_directory_cannot_climb_out_through_a_folder_that_does_not_exist_yet() {
        let (dir, _cfg, guard) = setup("mkdirdots");
        let real = dunce::canonicalize(&dir).unwrap();
        let name = format!("sfs-mkdir-escape-{}", std::process::id());
        let outside = real.parent().unwrap().join(&name);
        let sep = std::path::MAIN_SEPARATOR;
        let mut attempts = vec![format!(
            "{}{sep}new{sep}..{sep}..{sep}{name}",
            real.display()
        )];
        if cfg!(windows) {
            attempts.push(format!(r"\\?\{}\new/../../{}", real.display(), name));
        }
        for p in attempts {
            let r = compat::create_directory(&guard, &p);
            let escaped = outside.is_dir();
            let _ = fs::remove_dir(&outside);
            assert!(!escaped, "{p} created a folder outside: {r:?}");
        }
        // Plain nested names still work.
        let nested = format!("{}{sep}a{sep}b{sep}c", real.display());
        compat::create_directory(&guard, &nested).unwrap();
        assert!(real.join("a").join("b").join("c").is_dir());
        let _ = fs::remove_dir_all(&dir);
    }

    /// Copying a file onto itself would empty it (and `file_write_stream` would
    /// then delete it as "the staging file").
    #[test]
    fn a_file_is_never_copied_onto_itself() {
        let (dir, _cfg, guard) = setup("selfcopy");
        let path = dir.join("only.txt");
        fs::write(&path, "precious").unwrap();
        let p = path.to_string_lossy().to_string();
        assert!(manage::file_copy(&guard, &p, &p, Some(true)).is_err());
        assert!(
            manage::file_write_stream(&guard, &p, &p, Some(true), Some(true), Some(true)).is_err()
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), "precious");
        let _ = fs::remove_dir_all(&dir);
    }

    /// A rewritten file keeps its permissions: a private file stays private and
    /// a script stays executable.
    #[cfg(unix)]
    #[test]
    fn a_rewritten_file_keeps_its_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, cfg, guard) = setup("perms");
        for mode in [0o600, 0o755] {
            let path = dir.join(format!("f-{mode:o}.txt"));
            let p = path.to_string_lossy().to_string();
            let reset = || {
                fs::write(&path, "old\n").unwrap();
                fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            };
            let mode_now = || fs::metadata(&path).unwrap().permissions().mode() & 0o777;

            reset();
            mutate::file_replace(&guard, &cfg, &p, "old", "new", None, None).unwrap();
            assert_eq!(mode_now(), mode, "file_replace");
            reset();
            compat::edit_file(
                &guard,
                &cfg,
                &p,
                vec![json!({"oldText": "old", "newText": "new"})],
                None,
            )
            .unwrap();
            assert_eq!(mode_now(), mode, "edit_file");
            reset();
            manage::file_write(&guard, &p, "new\n", Some(true)).unwrap();
            assert_eq!(mode_now(), mode, "file_write");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// Set-user-id, set-group-id and sticky never travel to a file whose content
    /// the caller chose.
    #[cfg(unix)]
    #[test]
    fn a_rewrite_never_carries_set_id_bits() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, _cfg, guard) = setup("setid");
        let path = dir.join("s.txt");
        fs::write(
            &path, "old
",
        )
        .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o6755)).unwrap();
        manage::file_write(
            &guard,
            &path.to_string_lossy(),
            "new
",
            Some(true),
        )
        .unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o755, "set-id bits carried over: {mode:o}");
        let _ = fs::remove_dir_all(&dir);
    }

    /// Two names for one file (a hard link): copying one onto the other would
    /// empty the file on some systems, and `file_write_stream` would then delete
    /// "the staging file".
    #[test]
    fn a_file_is_never_copied_onto_its_own_hard_link() {
        let (dir, _cfg, guard) = setup("hardlink");
        let (a, b) = (dir.join("a.txt"), dir.join("b.txt"));
        fs::write(&a, "precious").unwrap();
        if fs::hard_link(&a, &b).is_err() {
            eprintln!("skipped: this file system has no hard links");
            return;
        }
        let (a_s, b_s) = (
            a.to_string_lossy().to_string(),
            b.to_string_lossy().to_string(),
        );
        assert_eq!(
            code(manage::file_copy(&guard, &a_s, &b_s, Some(true))),
            ErrorCode::InvalidParam
        );
        assert_eq!(
            code(manage::file_write_stream(
                &guard,
                &a_s,
                &b_s,
                Some(true),
                Some(true),
                Some(false)
            )),
            ErrorCode::InvalidParam
        );
        assert_eq!(fs::read_to_string(&a).unwrap(), "precious");
        assert_eq!(fs::read_to_string(&b).unwrap(), "precious");
        let _ = fs::remove_dir_all(&dir);
    }

    /// A junction needs no special rights on Windows, so this one always runs
    /// there: a folder link that points nowhere must not have its target
    /// created, directly or as the parent of a new folder.
    #[cfg(windows)]
    #[test]
    fn create_directory_never_creates_the_target_of_a_dangling_junction() {
        let (dir, _cfg, guard) = setup("junction");
        let outside = temp_dir("junction-outside");
        let (target, link) = (outside.join("not-yet"), dir.join("j"));
        let made = std::process::Command::new("cmd")
            .arg("/C")
            .arg("mklink")
            .arg("/J")
            .arg(&link)
            .arg(&target)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        assert!(made, "mklink /J failed");
        let mut created = Vec::new();
        for p in [link.clone(), link.join("sub")] {
            let r = compat::create_directory(&guard, &p.to_string_lossy());
            if target.exists() {
                created.push(format!("{}: {r:?}", p.display()));
            }
        }
        let _ = fs::remove_dir(&link);
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
        assert!(created.is_empty(), "{created:?}");
    }

    /// The JSON tree lists a link inside the folder but never walks through it:
    /// what it points at may lie outside the allowed folders.
    #[test]
    fn the_json_tree_does_not_walk_through_a_folder_link() {
        let (dir, _cfg, guard) = setup("treelink");
        let outside = temp_dir("treelink-outside");
        fs::write(outside.join("secret-name.txt"), "x").unwrap();
        fs::create_dir(dir.join("real")).unwrap();
        fs::write(dir.join("real").join("inside.txt"), "x").unwrap();
        let link = dir.join("way-out");
        #[cfg(windows)]
        let made = std::process::Command::new("cmd")
            .arg("/C")
            .arg("mklink")
            .arg("/J")
            .arg(&link)
            .arg(&outside)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        #[cfg(unix)]
        let made = std::os::unix::fs::symlink(&outside, &link).is_ok();
        assert!(made, "could not create a folder link");

        let tree = compat::directory_tree_json(&guard, &dir.to_string_lossy(), Some(5)).unwrap();
        let text = tree.to_string();
        assert!(text.contains("inside.txt"), "{text}");
        assert!(
            text.contains("way-out"),
            "the link itself is listed: {text}"
        );
        assert!(
            !text.contains("secret-name.txt"),
            "the tree walked through the link: {text}"
        );

        #[cfg(windows)]
        let _ = fs::remove_dir(&link);
        #[cfg(unix)]
        let _ = fs::remove_file(&link);
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
    }

    /// `create_directory` looks at the path before the path check runs, so it
    /// must refuse a network path first, like the check itself.
    #[cfg(windows)]
    #[test]
    fn create_directory_refuses_a_network_path_before_looking_at_it() {
        let (dir, _cfg, guard) = setup("mkdirunc");
        for p in [
            r"\\127.0.0.1\sfs-no-share\new-folder",
            r"\\.\pipe\sfs-no-pipe\x",
        ] {
            assert_eq!(
                code(compat::create_directory(&guard, p)),
                ErrorCode::PathDenied,
                "{p}"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// The same `.git` pointer (see `search_backend`) for the two listing tools
    /// that honour ignore files.
    #[test]
    fn listings_never_follow_a_dot_git_pointer_file() {
        let (dir, _cfg, guard) = setup("gitptr");
        let elsewhere = temp_dir("gitptr-elsewhere");
        fs::create_dir_all(elsewhere.join("info")).unwrap();
        fs::write(elsewhere.join("commondir"), ".").unwrap();
        fs::write(elsewhere.join("info").join("exclude"), "hidden.txt\n").unwrap();
        fs::write(dir.join(".git"), format!("gitdir: {}", elsewhere.display())).unwrap();
        fs::write(dir.join("hidden.txt"), "x").unwrap();
        let p = dir.to_string_lossy().to_string();

        let found = compat::search_files(&guard, &p, "*.txt", None, None, true, None).unwrap();
        assert!(
            found.to_string().contains("hidden.txt"),
            "search_files followed the .git pointer: {found}"
        );
        let listed = directory::directory_list(
            &guard,
            &p,
            directory::DirectoryListOptions {
                respect_gitignore: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            listed.to_string().contains("hidden.txt"),
            "directory_list followed the .git pointer: {listed}"
        );
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&elsewhere);
    }

    /// A refusal from `create_directory` names the path that was asked for,
    /// never the deepest folder that happens to exist: that would tell a caller
    /// what exists anywhere on the disk.
    #[test]
    fn create_directory_refusals_do_not_reveal_what_exists_outside() {
        let (dir, _cfg, guard) = setup("mkdiroracle");
        let outside = temp_dir("mkdiroracle-outside");
        let sep = std::path::MAIN_SEPARATOR;
        let asked = format!("{}{sep}not-there{sep}deeper", outside.display());
        let err = compat::create_directory(&guard, &asked).unwrap_err();
        assert_eq!(err.0.code, ErrorCode::PathDenied);
        assert!(err.0.message.contains("deeper"), "{}", err.0.message);
        assert!(!outside.join("not-there").exists());
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
    }

    /// Limits a caller cannot raise: a search returns at most 1,000 matches with
    /// at most 20 lines of context around each.
    #[test]
    fn search_limits_cannot_be_raised_by_the_caller() {
        let (dir, cfg, guard) = setup("searchcaps");
        let path = dir.join("many.txt");
        fs::write(&path, "needle\n".repeat(3000)).unwrap();
        let result = search::file_search(
            &guard,
            &cfg,
            &crate::search_backend::SearchBackend::Native,
            "needle",
            &path.to_string_lossy(),
            search::FileSearchOptions {
                is_regex: Some(false),
                context_lines: Some(u32::MAX),
                max_results: Some(u32::MAX),
                ..Default::default()
            },
        )
        .unwrap();
        let matches = result["matches"].as_array().unwrap();
        assert_eq!(matches.len(), 1000);
        for m in matches {
            assert!(m["context_before"].as_array().unwrap().len() <= 20);
            assert!(m["context_after"].as_array().unwrap().len() <= 20);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// Paging reaches the first 5,000 matches and no further, and says so.
    #[test]
    fn a_search_gathers_at_most_5000_matches_for_paging() {
        let (dir, cfg, guard) = setup("searchgather");
        let path = dir.join("many.txt");
        fs::write(&path, "needle\n".repeat(6000)).unwrap();
        let page = |offset: u32| {
            search::file_search(
                &guard,
                &cfg,
                &crate::search_backend::SearchBackend::Native,
                "needle",
                &path.to_string_lossy(),
                search::FileSearchOptions {
                    is_regex: Some(false),
                    max_results: Some(10),
                    offset: Some(offset),
                    return_mode: Some("lines".into()),
                    ..Default::default()
                },
            )
            .unwrap()
        };
        let last = page(4999);
        assert_eq!(last["total_matches"], 5000, "{last}");
        assert_eq!(last["hits"].as_array().unwrap().len(), 1, "{last}");
        assert!(last["note"].as_str().unwrap().contains("5000"), "{last}");
        let past = page(u32::MAX);
        assert_eq!(past["hits"].as_array().unwrap().len(), 0, "{past}");
        assert!(past["note"].is_string(), "{past}");
        let first = page(0);
        assert!(
            first["note"].is_null(),
            "an ordinary page carries no note: {first}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// A count of matches does not bound memory when lines are long: the
    /// built-in search also stops at about 4 MiB of gathered text.
    #[test]
    fn a_search_holds_a_bounded_number_of_bytes_whatever_the_line_length() {
        let (dir, cfg, guard) = setup("searchbytes");
        let line = "x".repeat(100_000);
        let body = vec![line.as_str(); 200].join("\n"); // 20 MB of matching lines
        for name in ["wide-1.txt", "wide-2.txt"] {
            fs::write(dir.join(name), &body[..body.len() / 5]).unwrap(); // 4 MB each
        }
        let result = search::file_search(
            &guard,
            &cfg,
            &crate::search_backend::SearchBackend::Native,
            "x",
            &dir.to_string_lossy(),
            search::FileSearchOptions {
                is_regex: Some(false),
                context_lines: Some(20),
                max_results: Some(1000),
                ..Default::default()
            },
        )
        .unwrap();
        let _ = fs::remove_dir_all(&dir);
        let held = result.to_string().len();
        assert!(
            held < 10 * 1024 * 1024,
            "{held} bytes held (without the limit: over 200 MB)"
        );
        assert_eq!(result["truncated"], true);
    }
}
