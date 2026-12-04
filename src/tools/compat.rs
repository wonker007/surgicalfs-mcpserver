//! Backwards-compatible tool wrappers matching the default
//! @modelcontextprotocol/server-filesystem tool names and schemas.

use crate::config::Config;
use crate::encoding;
use crate::errors::{ErrorCode, SurgicalError, SurgicalResult};
use crate::pathguard::PathGuard;
use crate::tools::media::{self, CropArgs, ImageOptions, MediaReply};
use serde_json::json;
use std::fs;
use walkdir::WalkDir;

/// Read the complete contents of a file (default server: `read_file`).
pub fn read_file(
    path_guard: &PathGuard,
    config: &Config,
    path: &str,
) -> SurgicalResult<serde_json::Value> {
    let canonical = path_guard.validate(path)?;
    path_guard.check_size(&canonical)?;

    let bytes = fs::read(&canonical).map_err(|e| SurgicalError::io_error(&e, "Read failed"))?;
    if encoding::is_binary(&bytes) {
        return Err(SurgicalError::binary_file(path));
    }
    let (text, _enc) = encoding::decode_bytes(&bytes, &config.defaults.encoding)?;

    Ok(json!(text))
}

/// Read a text file with optional offset/length/head/tail (default server: `read_text_file`).
pub fn read_text_file(
    path_guard: &PathGuard,
    config: &Config,
    path: &str,
    offset: Option<u64>,
    length: Option<u64>,
    head: Option<u32>,
    tail: Option<u32>,
) -> SurgicalResult<serde_json::Value> {
    let canonical = path_guard.validate(path)?;
    path_guard.check_size(&canonical)?;

    let bytes = fs::read(&canonical).map_err(|e| SurgicalError::io_error(&e, "Read failed"))?;
    if encoding::is_binary(&bytes) {
        return Err(SurgicalError::binary_file(path));
    }
    let (text, _enc) = encoding::decode_bytes(&bytes, &config.defaults.encoding)?;

    // If head is set, return first N lines
    if let Some(n) = head {
        let lines: Vec<&str> = text.lines().take(n as usize).collect();
        return Ok(json!(lines.join("\n")));
    }

    // If tail is set, return last N lines
    if let Some(n) = tail {
        let all_lines: Vec<&str> = text.lines().collect();
        let start = all_lines.len().saturating_sub(n as usize);
        let lines: Vec<&str> = all_lines[start..].to_vec();
        return Ok(json!(lines.join("\n")));
    }

    // If offset/length provided, byte-range read (ensure char-boundary safety)
    if offset.is_some() || length.is_some() {
        let off = offset.unwrap_or(0) as usize;
        let len = length.unwrap_or(text.len() as u64) as usize;
        let end = (off + len).min(text.len());
        if off < text.len() {
            // Adjust to valid char boundaries
            let safe_off = if text.is_char_boundary(off) {
                off
            } else {
                text.char_indices()
                    .map(|(i, _)| i)
                    .find(|&i| i >= off)
                    .unwrap_or(text.len())
            };
            let safe_end = if text.is_char_boundary(end) {
                end
            } else {
                text[..end]
                    .char_indices()
                    .next_back()
                    .map(|(i, _)| i)
                    .unwrap_or(safe_off)
            };
            return Ok(json!(&text[safe_off..safe_end]));
        } else {
            return Ok(json!(""));
        }
    }

    Ok(json!(text))
}

/// Read an image and prepare it for an MCP client (default server: `read_media_file`).
///
/// The result is an image the model can actually see: the original bytes when they
/// are already model-sized, else a (cropped and) downscaled / re-encoded copy within
/// the output budget (see `tools::media`). `info_only` returns just the metadata,
/// `crop` selects a region of the original, SVG comes back as text. Size is checked
/// against `max_image_file_size`.
pub fn read_media_file(
    path_guard: &PathGuard,
    config: &Config,
    path: &str,
    max_dimension: Option<u32>,
    info_only: Option<bool>,
    crop: CropArgs,
) -> SurgicalResult<MediaReply> {
    let canonical = path_guard.validate(path)?;
    // Bad parameters fail before the file is read.
    let opts = ImageOptions::resolve(max_dimension, info_only, crop, &config.defaults)?
        .with_text_budget(config.response_budget.max_response_bytes);
    path_guard.check_image_size(&canonical)?;
    let bytes = media::read_file_bounded(
        &canonical,
        path_guard.effective_image_limit(),
        "max_image_file_size",
    )?;
    let ext = canonical.extension().and_then(|e| e.to_str());
    media::reply_from_bytes(&bytes, ext, &opts)
}

/// Read multiple files in a single call (default server: `read_multiple_files`).
pub fn read_multiple_files(
    path_guard: &PathGuard,
    config: &Config,
    paths: Vec<String>,
) -> SurgicalResult<serde_json::Value> {
    let mut files = Vec::new();

    for p in &paths {
        match read_file_entry(path_guard, config, p) {
            Ok(content) => {
                files.push(json!({
                    "path": p,
                    "content": content,
                }));
            }
            Err(e) => {
                files.push(json!({
                    "path": p,
                    "error": e.0.message,
                }));
            }
        }
    }

    Ok(json!({ "files": files }))
}

fn read_file_entry(
    path_guard: &PathGuard,
    config: &Config,
    path: &str,
) -> Result<String, SurgicalError> {
    let canonical = path_guard.validate(path)?;
    path_guard.check_size(&canonical)?;

    let bytes = fs::read(&canonical).map_err(|e| SurgicalError::io_error(&e, "Read failed"))?;
    if encoding::is_binary(&bytes) {
        return Err(SurgicalError::binary_file(path));
    }
    let (text, _enc) = encoding::decode_bytes(&bytes, &config.defaults.encoding)?;
    Ok(text)
}

/// Create a directory (default server: `create_directory`).
pub fn create_directory(path_guard: &PathGuard, path: &str) -> SurgicalResult<serde_json::Value> {
    // This function looks at the path (does it exist?) before the path check
    // runs, so a path that names another computer or a device is refused here
    // first, as the check itself would.
    if !path_guard.stays_on_this_computer(path) {
        return Err(SurgicalError::path_denied(path));
    }

    // For directories that may not exist yet, find the closest existing ancestor
    // and validate that it's within the allowlist.
    let target = std::path::Path::new(path);

    // Every refusal below names the path that was asked for and nothing else. A
    // message naming the nearest folder that exists would tell the caller what
    // exists anywhere on the disk.
    let denied = || SurgicalError::path_denied(path);

    // If the directory already exists, validate it directly
    if target.exists() {
        let canonical = path_guard.validate(path).map_err(|_| denied())?;
        return Ok(json!({
            "created": true,
            "path": canonical.display().to_string(),
        }));
    }

    // Walk up to find the closest existing ancestor
    let mut ancestor = target.to_path_buf();
    while !ancestor.exists() {
        match ancestor.parent() {
            Some(parent) => ancestor = parent.to_path_buf(),
            None => return Err(denied()),
        }
    }

    // The existing ancestor must be in the allowlist; build the rest under its
    // real path.
    let canonical_ancestor = path_guard
        .validate(&ancestor.to_string_lossy())
        .map_err(|_| denied())?;

    // Compute the remaining relative path. Only the ancestor was checked, so
    // every part still to be created must be one plain name: `..` (or a Windows
    // spelling that hides one) would climb back out of the checked folder.
    let remaining = target.strip_prefix(&ancestor).unwrap_or(target);
    let plain = remaining.components().all(|part| {
        matches!(part, std::path::Component::Normal(name)
            if crate::pathguard::is_plain_file_name(name))
    });
    if !plain {
        return Err(SurgicalError::path_denied(path));
    }
    let full_path = canonical_ancestor.join(remaining);

    fs::create_dir_all(&full_path)
        .map_err(|e| SurgicalError::io_error(&e, "Create directory failed"))?;

    Ok(json!({
        "created": true,
        "path": full_path.display().to_string(),
    }))
}

/// List allowed directories from config (default server: `list_allowed_directories`).
pub fn list_allowed_directories(allowed: &[String]) -> serde_json::Value {
    json!({
        "allowed_directories": allowed,
    })
}

/// Write a file (default server: `write_file` — always overwrites).
pub fn write_file(
    path_guard: &PathGuard,
    path: &str,
    content: &str,
) -> SurgicalResult<serde_json::Value> {
    crate::tools::manage::file_write(path_guard, path, content, Some(true))
}

/// Edit a file using oldText/newText pairs (default server: `edit_file`).
/// Returns a unified diff string.
pub fn edit_file(
    path_guard: &PathGuard,
    config: &Config,
    path: &str,
    edits: Vec<serde_json::Value>,
    dry_run: Option<bool>,
) -> SurgicalResult<serde_json::Value> {
    let canonical = path_guard.validate(path)?;
    path_guard.check_size(&canonical)?;

    let bytes = fs::read(&canonical).map_err(|e| SurgicalError::io_error(&e, "Read failed"))?;
    if encoding::is_binary(&bytes) {
        return Err(SurgicalError::binary_file(path));
    }
    let (original_text, _enc) = encoding::decode_bytes(&bytes, &config.defaults.encoding)?;

    // Apply edits sequentially
    let mut text = original_text.clone();
    for edit in &edits {
        let old_text = edit["oldText"].as_str().unwrap_or("");
        let new_text = edit["newText"].as_str().unwrap_or("");
        if !old_text.is_empty() {
            text = text.replacen(old_text, new_text, 1);
        }
    }

    // Generate unified diff
    let diff = generate_unified_diff(path, &original_text, &text);

    if !dry_run.unwrap_or(false) {
        crate::tools::atomic_write(&canonical, text.as_bytes())?;
    }

    Ok(json!(diff))
}

/// List directory entries in "[FILE] name" / "[DIR] name" format.
pub fn list_directory(path_guard: &PathGuard, path: &str) -> SurgicalResult<serde_json::Value> {
    let canonical = path_guard.validate(path)?;
    if !canonical.is_dir() {
        return Err(SurgicalError::new(
            ErrorCode::NotADirectory,
            format!("'{}' is not a directory.", path),
            "Provide a directory path.",
        ));
    }

    let mut entries: Vec<String> = Vec::new();
    for entry in fs::read_dir(&canonical)
        .map_err(|e| SurgicalError::io_error(&e, "Read dir failed"))?
        .flatten()
    {
        let name = entry.file_name().to_string_lossy().to_string();
        let ft = match entry.file_type() {
            Ok(ft) => ft,
            Err(_) => match fs::metadata(entry.path()) {
                Ok(m) => m.file_type(),
                Err(_) => continue,
            },
        };
        if ft.is_dir() {
            entries.push(format!("[DIR] {}", name));
        } else {
            entries.push(format!("[FILE] {}", name));
        }
    }
    entries.sort();

    Ok(json!(entries.join("\n")))
}

/// List directory entries with sizes.
pub fn list_directory_with_sizes(
    path_guard: &PathGuard,
    path: &str,
) -> SurgicalResult<serde_json::Value> {
    let canonical = path_guard.validate(path)?;
    if !canonical.is_dir() {
        return Err(SurgicalError::new(
            ErrorCode::NotADirectory,
            format!("'{}' is not a directory.", path),
            "Provide a directory path.",
        ));
    }

    let mut entries: Vec<String> = Vec::new();
    for entry in fs::read_dir(&canonical)
        .map_err(|e| SurgicalError::io_error(&e, "Read dir failed"))?
        .flatten()
    {
        let name = entry.file_name().to_string_lossy().to_string();
        let meta = entry.metadata().ok();
        let ft = match entry.file_type() {
            Ok(ft) => ft,
            Err(_) => match fs::metadata(entry.path()) {
                Ok(m) => m.file_type(),
                Err(_) => continue,
            },
        };
        if ft.is_dir() {
            entries.push(format!("[DIR] {}", name));
        } else {
            let size = meta.map(|m| m.len()).unwrap_or(0);
            entries.push(format!("[FILE] {} ({})", name, format_size(size)));
        }
    }
    entries.sort();

    Ok(json!(entries.join("\n")))
}

/// directory_tree returning JSON tree structure (default server format).
pub fn directory_tree_json(
    path_guard: &PathGuard,
    path: &str,
    depth: Option<u32>,
) -> SurgicalResult<serde_json::Value> {
    let canonical = path_guard.validate(path)?;
    if !canonical.is_dir() {
        return Err(SurgicalError::new(
            ErrorCode::NotADirectory,
            format!("'{}' is not a directory.", path),
            "Provide a directory path.",
        ));
    }

    let max_depth = depth.unwrap_or(3) as usize;
    let tree = build_json_tree(&canonical, 0, max_depth);

    Ok(tree)
}

/// One node of the JSON tree. What `path` is comes from the entry itself, never
/// from what a link points at: a link is listed as `"type": "link"` and is not
/// walked through, because its target may lie outside the allowed folders (and
/// two links pointing at each other would never end).
fn build_json_tree(
    path: &std::path::Path,
    current_depth: usize,
    max_depth: usize,
) -> serde_json::Value {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| path.display().to_string());

    let kind = fs::symlink_metadata(path).map(|m| m.file_type());
    let is_link = kind.as_ref().map(|t| t.is_symlink()).unwrap_or(false);
    let is_dir = kind.as_ref().map(|t| t.is_dir()).unwrap_or(false);
    if is_link {
        return json!({
            "name": name,
            "type": "link",
        });
    }
    if !is_dir {
        return json!({
            "name": name,
            "type": "file",
        });
    }

    let mut children = Vec::new();
    if current_depth < max_depth {
        if let Ok(entries) = fs::read_dir(path) {
            let mut sorted: Vec<_> = entries.filter_map(|e| e.ok()).collect();
            sorted.sort_by_key(|e| e.file_name());
            for entry in sorted {
                children.push(build_json_tree(&entry.path(), current_depth + 1, max_depth));
            }
        }
    }

    json!({
        "name": name,
        "type": "directory",
        "children": children,
    })
}

/// Move a file (default server: `move_file` — overwrites by default).
pub fn move_file(
    path_guard: &PathGuard,
    source: &str,
    destination: &str,
) -> SurgicalResult<serde_json::Value> {
    crate::tools::manage::file_move(path_guard, source, destination, Some(true))
}

/// Search for files by glob pattern on filenames (default server: `search_files`).
/// This is NOT content search — it matches filenames.
pub fn search_files(
    path_guard: &PathGuard,
    path: &str,
    pattern: &str,
    exclude_patterns: Option<Vec<String>>,
    max_results: Option<u32>,
    respect_gitignore: bool,
    offset: Option<u32>,
) -> SurgicalResult<serde_json::Value> {
    let canonical = path_guard.validate(path)?;
    let max_results = max_results.unwrap_or(200) as usize;
    let offset = offset.unwrap_or(0) as usize;

    let glob_pattern = glob::Pattern::new(pattern)
        .map_err(|e| SurgicalError::pattern_invalid(pattern, &e.to_string()))?;

    let exclude_globs: Vec<glob::Pattern> = exclude_patterns
        .unwrap_or_default()
        .iter()
        .filter_map(|p| glob::Pattern::new(p).ok())
        .collect();

    let mut results: Vec<String> = Vec::new();

    if respect_gitignore {
        // `.gitignore` and `.ignore` files in the tree only. Git's own exclude
        // list and the account's global ignore file are found through pointers
        // (`.git` can be a file holding `gitdir: <path>`), and following a
        // pointer a caller may have written would open any path it names.
        let walker = ignore::WalkBuilder::new(&canonical)
            .hidden(true)
            .git_ignore(true)
            .git_global(false)
            .git_exclude(false)
            .build();
        for entry in walker.filter_map(|e| e.ok()) {
            let name = entry.file_name().to_string_lossy().to_string();
            let rel_path = entry
                .path()
                .strip_prefix(&canonical)
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|_| entry.path().display().to_string());

            if exclude_globs
                .iter()
                .any(|p| p.matches(&name) || p.matches(&rel_path))
            {
                continue;
            }

            if glob_pattern.matches(&name) || glob_pattern.matches(&rel_path) {
                results.push(entry.path().display().to_string());
            }

            if results.len() >= offset + max_results {
                break;
            }
        }
    } else {
        for entry in WalkDir::new(&canonical).into_iter().filter_map(|e| e.ok()) {
            let name = entry.file_name().to_string_lossy().to_string();
            let rel_path = entry
                .path()
                .strip_prefix(&canonical)
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|_| entry.path().display().to_string());

            if exclude_globs
                .iter()
                .any(|p| p.matches(&name) || p.matches(&rel_path))
            {
                continue;
            }

            if glob_pattern.matches(&name) || glob_pattern.matches(&rel_path) {
                results.push(entry.path().display().to_string());
            }

            if results.len() >= offset + max_results {
                break;
            }
        }
    }

    // Apply pagination
    let paginated: Vec<_> = results.into_iter().skip(offset).take(max_results).collect();

    Ok(json!(paginated))
}

/// Get file info (default server: `get_file_info`).
pub fn get_file_info(path_guard: &PathGuard, path: &str) -> SurgicalResult<serde_json::Value> {
    let canonical = path_guard.validate(path)?;
    let metadata = fs::metadata(&canonical).map_err(|e| {
        SurgicalError::io_error(&e, &format!("Cannot read metadata for '{}'", path))
    })?;

    let modified = metadata.modified().ok().map(|t| {
        let dt: chrono::DateTime<chrono::Utc> = t.into();
        dt.to_rfc3339()
    });
    let created = metadata.created().ok().map(|t| {
        let dt: chrono::DateTime<chrono::Utc> = t.into();
        dt.to_rfc3339()
    });
    let accessed = metadata.accessed().ok().map(|t| {
        let dt: chrono::DateTime<chrono::Utc> = t.into();
        dt.to_rfc3339()
    });

    Ok(json!({
        "size": metadata.len(),
        "created": created,
        "modified": modified,
        "accessed": accessed,
        "isDirectory": metadata.is_dir(),
        "isFile": metadata.is_file(),
        "permissions": if metadata.permissions().readonly() { "readonly" } else { "read-write" },
    }))
}

/// Generate a simple unified diff between two strings.
fn generate_unified_diff(path: &str, old: &str, new: &str) -> String {
    let old_lines: Vec<&str> = old.lines().collect();
    let new_lines: Vec<&str> = new.lines().collect();

    let mut diff = String::new();
    diff.push_str(&format!("--- a/{}\n", path));
    diff.push_str(&format!("+++ b/{}\n", path));

    // Simple line-by-line diff: find changed regions
    let max_len = old_lines.len().max(new_lines.len());
    let mut i = 0;
    while i < max_len {
        let old_line = old_lines.get(i).copied();
        let new_line = new_lines.get(i).copied();

        if old_line != new_line {
            // Found a difference — emit a hunk
            let context_start = i.saturating_sub(3);
            let mut hunk_end = i + 1;
            // Extend hunk to include consecutive changes
            while hunk_end < max_len {
                let ol = old_lines.get(hunk_end).copied();
                let nl = new_lines.get(hunk_end).copied();
                if ol == nl {
                    break;
                }
                hunk_end += 1;
            }
            let context_end = (hunk_end + 3).min(max_len);

            let old_start = context_start + 1;
            let old_count = (context_end)
                .min(old_lines.len())
                .saturating_sub(context_start);
            let new_start = context_start + 1;
            let new_count = (context_end)
                .min(new_lines.len())
                .saturating_sub(context_start);

            diff.push_str(&format!(
                "@@ -{},{} +{},{} @@\n",
                old_start, old_count, new_start, new_count
            ));

            for j in context_start..context_end {
                let ol = old_lines.get(j).copied();
                let nl = new_lines.get(j).copied();

                if j < i || j >= hunk_end {
                    // Context line
                    if let Some(line) = ol.or(nl) {
                        diff.push_str(&format!(" {}\n", line));
                    }
                } else {
                    // Changed line
                    if let Some(line) = ol {
                        diff.push_str(&format!("-{}\n", line));
                    }
                    if let Some(line) = nl {
                        diff.push_str(&format!("+{}\n", line));
                    }
                }
            }

            i = context_end;
        } else {
            i += 1;
        }
    }

    if diff.lines().count() <= 2 {
        // No changes
        "No changes.".to_string()
    } else {
        diff
    }
}

fn format_size(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{} B", bytes)
    } else if bytes < 1_048_576 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else if bytes < 1_073_741_824 {
        format!("{:.1} MB", bytes as f64 / 1_048_576.0)
    } else {
        format!("{:.1} GB", bytes as f64 / 1_073_741_824.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> Config {
        Config {
            security: crate::config::SecurityConfig {
                allowed_directories: vec![std::env::temp_dir().to_string_lossy().to_string()],
                follow_symlinks: false,
                max_file_size: 5_242_880,
                max_pdf_file_size: None,
                max_image_file_size: None,
                max_pptx_file_size: None,
                read_only: false,
                allow_legacy_spreadsheets: false,
            },
            search: Default::default(),
            defaults: Default::default(),
            response_budget: Default::default(),
            tools: Default::default(),
            runtime: Default::default(),
            server: Default::default(),
            logging: Default::default(),
            analytics: Default::default(),
            dashboard: Default::default(),
            oauth: Default::default(),
        }
    }

    fn test_guard() -> PathGuard {
        PathGuard::new(
            &[std::env::temp_dir().to_string_lossy().to_string()],
            false,
            5_242_880,
        )
        .unwrap()
    }

    #[test]
    fn test_read_file() {
        let config = test_config();
        let guard = test_guard();
        let path = std::env::temp_dir().join("surgicalfs_compat_read.txt");
        fs::write(&path, "hello\nworld").unwrap();

        let result = read_file(&guard, &config, &path.to_string_lossy()).unwrap();
        assert_eq!(result.as_str().unwrap(), "hello\nworld");

        fs::remove_file(&path).ok();
    }

    #[test]
    fn test_edit_file_dry_run() {
        let config = test_config();
        let guard = test_guard();
        let path = std::env::temp_dir().join("surgicalfs_compat_edit.txt");
        fs::write(&path, "line one\nline two\nline three").unwrap();

        let edits = vec![json!({"oldText": "line two", "newText": "LINE TWO"})];
        let result =
            edit_file(&guard, &config, &path.to_string_lossy(), edits, Some(true)).unwrap();
        let diff = result.as_str().unwrap();
        assert!(diff.contains("-line two"));
        assert!(diff.contains("+LINE TWO"));

        // Verify file unchanged (dry run)
        let content = fs::read_to_string(&path).unwrap();
        assert!(content.contains("line two"));

        fs::remove_file(&path).ok();
    }

    #[test]
    fn test_edit_file_multiple_edits() {
        let config = test_config();
        let guard = test_guard();
        let path = std::env::temp_dir().join("surgicalfs_compat_multiedit.txt");
        fs::write(&path, "aaa\nbbb\nccc").unwrap();

        let edits = vec![
            json!({"oldText": "aaa", "newText": "AAA"}),
            json!({"oldText": "ccc", "newText": "CCC"}),
        ];
        let result =
            edit_file(&guard, &config, &path.to_string_lossy(), edits, Some(false)).unwrap();
        assert!(result.as_str().unwrap().contains("+AAA"));

        let content = fs::read_to_string(&path).unwrap();
        assert!(content.contains("AAA"));
        assert!(content.contains("CCC"));

        fs::remove_file(&path).ok();
    }

    #[test]
    fn test_search_files_glob() {
        let guard = test_guard();
        let dir = std::env::temp_dir().join("surgicalfs_compat_search");
        fs::create_dir_all(&dir).ok();
        fs::write(dir.join("test.txt"), "hello").ok();
        fs::write(dir.join("test.rs"), "fn main()").ok();
        fs::write(dir.join("data.csv"), "a,b").ok();

        let result = search_files(
            &guard,
            &dir.to_string_lossy(),
            "*.txt",
            None,
            None,
            false,
            None,
        )
        .unwrap();
        let arr = result.as_array().unwrap();
        assert_eq!(arr.len(), 1);
        assert!(arr[0].as_str().unwrap().contains("test.txt"));

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn test_list_directory_format() {
        let guard = test_guard();
        let dir = std::env::temp_dir().join("surgicalfs_compat_listdir");
        fs::create_dir_all(dir.join("subdir")).ok();
        fs::write(dir.join("file.txt"), "x").ok();

        let result = list_directory(&guard, &dir.to_string_lossy()).unwrap();
        let text = result.as_str().unwrap();
        assert!(text.contains("[FILE] file.txt"));
        assert!(text.contains("[DIR] subdir"));

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn test_directory_tree_json_format() {
        let guard = test_guard();
        let dir = std::env::temp_dir().join("surgicalfs_compat_tree");
        fs::create_dir_all(dir.join("sub")).ok();
        fs::write(dir.join("a.txt"), "a").ok();
        fs::write(dir.join("sub").join("b.txt"), "b").ok();

        let result = directory_tree_json(&guard, &dir.to_string_lossy(), Some(2)).unwrap();
        assert_eq!(result["type"], "directory");
        let children = result["children"].as_array().unwrap();
        assert!(children.len() >= 2);

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn test_read_multiple_files_partial() {
        let config = test_config();
        let guard = test_guard();
        let p1 = std::env::temp_dir().join("surgicalfs_multi_1.txt");
        fs::write(&p1, "content1").unwrap();
        let p2 = std::env::temp_dir().join("surgicalfs_multi_nonexistent.txt");
        fs::remove_file(&p2).ok(); // ensure doesn't exist

        let result = read_multiple_files(
            &guard,
            &config,
            vec![
                p1.to_string_lossy().to_string(),
                p2.to_string_lossy().to_string(),
            ],
        )
        .unwrap();
        let files = result["files"].as_array().unwrap();
        assert_eq!(files.len(), 2);
        assert_eq!(files[0]["content"], "content1");
        assert!(files[1].get("error").is_some());

        fs::remove_file(&p1).ok();
    }

    /// Unique temp file name per test (tests run in parallel in one directory).
    fn media_tmp(tag: &str, ext: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "surgicalfs_media_{tag}_{}.{ext}",
            std::process::id()
        ))
    }

    /// `read_media_file` with default options and no crop.
    fn read_default(
        guard: &PathGuard,
        config: &Config,
        path: &std::path::Path,
    ) -> SurgicalResult<MediaReply> {
        read_media_file(
            guard,
            config,
            &path.to_string_lossy(),
            None,
            None,
            CropArgs::default(),
        )
    }

    /// Unwrap an image reply into (parsed metadata, picture).
    fn image_reply(
        r: SurgicalResult<MediaReply>,
    ) -> (serde_json::Value, Option<media::EncodedImage>) {
        match r.unwrap() {
            MediaReply::Image { meta, image } => (serde_json::from_str(&meta).unwrap(), image),
            other => panic!("expected an image reply, got {other:?}"),
        }
    }

    #[test]
    fn test_read_media_file_png() {
        let guard = test_guard();
        let config = test_config();
        let path = media_tmp("png", "png");
        // A 1x1 PNG. (The old hand-typed bytes here had a bad IDAT checksum, which
        // never mattered while the file was only base64-encoded; it is decoded now.)
        let png_bytes = media::testutil::png(&media::testutil::gradient(1, 1));
        fs::write(&path, &png_bytes).unwrap();

        let (meta, image) = image_reply(read_default(&guard, &config, &path));
        assert_eq!(meta["format"], "png");
        assert_eq!(meta["size_bytes"], png_bytes.len());
        // No echo of what the caller sent or the image block carries.
        assert!(meta.get("path").is_none() && meta.get("mime_type").is_none());
        let image = image.expect("picture block");
        assert_eq!(image.mime, "image/png");
        assert_eq!(image.data, png_bytes, "tiny PNG passes through unchanged");
        assert!(!image.base64().is_empty());

        fs::remove_file(&path).ok();
    }

    #[test]
    fn test_read_media_file_detects_format_from_bytes_not_extension() {
        let guard = test_guard();
        let config = test_config();
        // JPEG bytes in a file named .png, and PNG bytes with no extension at all.
        let jpg = media_tmp("liar", "png");
        fs::write(
            &jpg,
            media::testutil::jpeg(&media::testutil::gradient(30, 20), 80),
        )
        .unwrap();
        let noext =
            std::env::temp_dir().join(format!("surgicalfs_media_noext_{}", std::process::id()));
        fs::write(
            &noext,
            media::testutil::png(&media::testutil::gradient(30, 20)),
        )
        .unwrap();

        let (meta, image) = image_reply(read_default(&guard, &config, &jpg));
        assert_eq!(meta["format"], "jpeg");
        assert_eq!(image.unwrap().mime, "image/jpeg");
        let (meta, _) = image_reply(read_default(&guard, &config, &noext));
        assert_eq!(meta["format"], "png");

        fs::remove_file(&jpg).ok();
        fs::remove_file(&noext).ok();
    }

    #[test]
    fn test_read_media_file_info_only_max_dimension_and_crop() {
        let guard = test_guard();
        let config = test_config();
        let path = media_tmp("dims", "png");
        fs::write(
            &path,
            media::testutil::png(&media::testutil::gradient(300, 150)),
        )
        .unwrap();
        let p = path.to_string_lossy().to_string();

        let (meta, image) = image_reply(read_media_file(
            &guard,
            &config,
            &p,
            None,
            Some(true),
            CropArgs::default(),
        ));
        assert!(image.is_none(), "info_only returns no picture");
        assert!(meta.get("returned").is_none());
        assert_eq!(meta["width"], 300);

        // max_dimension below the floor is clamped to 64.
        let (meta, _) = image_reply(read_media_file(
            &guard,
            &config,
            &p,
            Some(1),
            None,
            CropArgs::default(),
        ));
        assert_eq!(meta["returned"], serde_json::json!([64, 32]));

        // A crop is passed through to the pipeline and reported (clamped).
        let (meta, image) = image_reply(read_media_file(
            &guard,
            &config,
            &p,
            None,
            None,
            CropArgs {
                x: Some(250),
                y: Some(0),
                width: Some(100),
                height: Some(40),
            },
        ));
        assert_eq!(meta["crop"], serde_json::json!([250, 0, 50, 40]));
        assert_eq!(meta["returned"], serde_json::json!([50, 40]));
        assert!(image.is_some());

        // A partial crop fails before any file work, with a clear error.
        let err = read_media_file(
            &guard,
            &config,
            &p,
            None,
            None,
            CropArgs {
                x: Some(1),
                ..CropArgs::default()
            },
        )
        .unwrap_err();
        assert_eq!(err.0.code, ErrorCode::InvalidParam);

        fs::remove_file(&path).ok();
    }

    #[test]
    fn test_read_media_file_enforces_image_size_limit_and_path_guard() {
        let config = test_config();
        let path = media_tmp("big", "png");
        let png = media::testutil::png(&media::testutil::noisy(64, 64)); // ~12 KB
        fs::write(&path, &png).unwrap();

        // Image limit below the file size: rejected, error names the image key —
        // even though the general limit would allow it.
        let tight = test_guard().with_max_image_file_size(Some(1_000));
        let err = read_default(&tight, &config, &path).unwrap_err();
        assert_eq!(err.0.code, ErrorCode::FileTooLarge);
        assert!(
            err.0.suggestion.contains("max_image_file_size"),
            "{}",
            err.0.suggestion
        );

        // The image override can also be ABOVE the general limit.
        let strict_general = PathGuard::new(
            &[std::env::temp_dir().to_string_lossy().to_string()],
            false,
            1_000,
        )
        .unwrap()
        .with_max_image_file_size(Some(5_000_000));
        assert!(read_default(&strict_general, &config, &path).is_ok());

        // Outside the allowlist: path denied before any read.
        let other =
            std::env::temp_dir().join(format!("surgicalfs_media_denied_{}", std::process::id()));
        fs::create_dir_all(&other).unwrap();
        let outside_guard =
            PathGuard::new(&[other.to_string_lossy().to_string()], false, 5_242_880).unwrap();
        let err = read_default(&outside_guard, &config, &path).unwrap_err();
        assert_eq!(err.0.code, ErrorCode::PathDenied);

        fs::remove_file(&path).ok();
        fs::remove_dir_all(&other).ok();
    }

    #[test]
    fn test_read_media_file_rejects_non_images_and_serves_svg_as_text() {
        let guard = test_guard();
        let config = test_config();
        let txt = media_tmp("fake", "png");
        fs::write(&txt, b"definitely not a png").unwrap();
        let err = read_default(&guard, &config, &txt).unwrap_err();
        assert_eq!(err.0.code, ErrorCode::BinaryFile);
        assert!(err.0.suggestion.contains("PNG"));

        let svg = media_tmp("vector", "svg");
        fs::write(
            &svg,
            br#"<svg xmlns="http://www.w3.org/2000/svg"><circle r="4"/></svg>"#,
        )
        .unwrap();
        match read_default(&guard, &config, &svg).unwrap() {
            MediaReply::Text(json) => {
                let v: serde_json::Value = serde_json::from_str(&json).unwrap();
                assert_eq!(v["format"], "svg");
                assert!(v["content"].as_str().unwrap().contains("<circle"));
            }
            other => panic!("SVG must come back as text, got {other:?}"),
        }

        fs::remove_file(&txt).ok();
        fs::remove_file(&svg).ok();
    }

    #[test]
    fn test_create_directory_idempotent() {
        let guard = test_guard();
        let dir = std::env::temp_dir()
            .join("surgicalfs_compat_mkdir")
            .join("nested");

        // First call creates
        let result = create_directory(&guard, &dir.to_string_lossy()).unwrap();
        assert_eq!(result["created"], true);
        assert!(dir.exists());

        // Second call succeeds silently
        let result2 = create_directory(&guard, &dir.to_string_lossy()).unwrap();
        assert_eq!(result2["created"], true);

        fs::remove_dir_all(std::env::temp_dir().join("surgicalfs_compat_mkdir")).ok();
    }

    #[test]
    fn test_get_file_info_compat() {
        let guard = test_guard();
        let path = std::env::temp_dir().join("surgicalfs_compat_info.txt");
        fs::write(&path, "test content").unwrap();

        let result = get_file_info(&guard, &path.to_string_lossy()).unwrap();
        assert!(result["size"].as_u64().unwrap() > 0);
        assert_eq!(result["isFile"], true);
        assert_eq!(result["isDirectory"], false);

        fs::remove_file(&path).ok();
    }

    #[test]
    fn test_list_allowed_directories() {
        let dirs = vec!["C:\\Test".to_string(), "D:\\Data".to_string()];
        let result = list_allowed_directories(&dirs);
        let arr = result["allowed_directories"].as_array().unwrap();
        assert_eq!(arr.len(), 2);
    }
}
