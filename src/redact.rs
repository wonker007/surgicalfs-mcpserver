//! Positive-allowlist arg redaction for the `/events` SSE stream (DEC-DRAFT-N).
//! NEVER emit raw file content, search patterns, or replacement text.
//!
//! The activity feed shows *what kind* of call happened, not its payload. Only an
//! explicit allowlist of non-sensitive metadata fields passes through verbatim;
//! paths are reduced to their basename; known content-bearing fields are shown as
//! a byte count; everything else is dropped. This is a positive allowlist (a new
//! tool param can never accidentally leak) plus a redaction list for the common
//! content fields so they at least show a size rather than vanishing silently.
//!
//! The arg map is rmcp's `CallToolRequestParams.arguments`
//! (`Option<serde_json::Map<String, Value>>`), passed straight through from
//! `server::call_tool` before the request is consumed.

/// Produce a compact, safe summary of tool-call arguments.
/// Only non-sensitive metadata fields pass through; everything else is elided.
pub fn summarize_args(
    _tool: &str,
    args: Option<&serde_json::Map<String, serde_json::Value>>,
) -> String {
    let obj = match args {
        Some(o) => o,
        None => return String::new(),
    };

    let mut parts: Vec<String> = Vec::new();

    // Path — basename only (DEC-DRAFT-N: "Paths: basename only by default").
    if let Some(p) = obj.get("path").and_then(|v| v.as_str()) {
        // With no name in it, the path is only separators, dots or a drive.
        let basename = base_name(p).unwrap_or(p);
        // L2: a file name can carry direction overrides too — same sanitiser.
        let basename = crate::oauth::providers::sanitize(basename, MAX_FIELD_CHARS);
        parts.push(format!("path:{basename}"));
    }

    // Safe numeric/string/bool metadata fields (positive allowlist).
    for key in ALLOWED_FIELDS {
        if let Some(v) = obj.get(*key) {
            if let Some(s) = v.as_str() {
                // F8 + R5: format/control characters stripped, then cut to 200
                // characters (the sign-in code's display-name sanitiser).
                let cut = crate::oauth::providers::sanitize(s, MAX_FIELD_CHARS);
                parts.push(format!("{key}:{cut}"));
            } else if v.is_number() || v.is_boolean() {
                parts.push(format!("{key}:{v}"));
            }
        }
    }

    // Typed parameters: emitted only when they carry the type they are defined
    // with, so a caller cannot put arbitrary text into the feed through them.
    for key in NUMERIC_FIELDS {
        if let Some(v) = obj.get(*key).filter(|v| v.is_number()) {
            parts.push(format!("{key}:{v}"));
        }
    }
    for key in BOOLEAN_FIELDS {
        if let Some(v) = obj.get(*key).filter(|v| v.is_boolean()) {
            parts.push(format!("{key}:{v}"));
        }
    }

    // Redacted content fields — show size only, never the value.
    for key in REDACTED_FIELDS {
        if let Some(v) = obj.get(*key) {
            let size = match v {
                serde_json::Value::String(s) => s.len(),
                other => other.to_string().len(),
            };
            parts.push(format!("{key}:<{size} bytes>"));
        }
    }

    parts.join(", ")
}

/// The file name at the end of `p`. The path is split at both `/` and `\` on
/// every system, so a Windows path seen by a Linux build loses its folders
/// too. A leading drive (`C:`), trailing separators and `.` parts are skipped.
/// `None` when no name is left.
fn base_name(p: &str) -> Option<&str> {
    let b = p.as_bytes();
    let rest = if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        &p[2..]
    } else {
        p
    };
    rest.rsplit(['/', '\\'])
        .find(|s| !s.is_empty() && *s != ".")
}

/// Longest allowlisted string value shown in the feed (F8).
const MAX_FIELD_CHARS: usize = 200;

/// Fields safe to emit as-is (non-sensitive metadata, strings cut to 200 chars).
const ALLOWED_FIELDS: &[&str] = &[
    "start_line",
    "end_line",
    "lines",
    "max_results",
    "offset",
    "depth",
    "mode",
    "encoding",
    "key",
    "sheet",
    "range",
    "include_content",
    "case_sensitive",
    "is_regex",
    "recursive",
    "follow_symlinks",
    "return_mode",
    "head",
    "tail",
];

/// Image / PowerPoint parameters that are numbers by definition: emitted only
/// when the caller sent a number.
const NUMERIC_FIELDS: &[&str] = &[
    "max_dimension",
    "start_slide",
    "end_slide",
    "max_slides",
    "crop_x",
    "crop_y",
    "crop_width",
    "crop_height",
];

/// Image / PowerPoint parameters that are booleans by definition: emitted only
/// when the caller sent a boolean.
const BOOLEAN_FIELDS: &[&str] = &["info_only", "include_notes"];

/// Fields that MUST be redacted (sensitive content).
const REDACTED_FIELDS: &[&str] = &[
    "content",
    "find",
    "replace",
    "pattern",
    "value",
    "rows",
    "edits",
    "operations",
    "old_text",
    "new_text",
    "old_content",
    "new_content",
    "file_text",
    "text",
    "contains",
];

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Helper: build a `&Map` from a JSON object literal.
    fn obj(v: serde_json::Value) -> serde_json::Map<String, serde_json::Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn none_args_is_empty() {
        assert_eq!(summarize_args("file_info", None), "");
    }

    #[test]
    fn empty_map_is_empty() {
        let m = obj(json!({}));
        assert_eq!(summarize_args("file_info", Some(&m)), "");
    }

    #[test]
    fn path_is_basename_only() {
        let m = obj(json!({ "path": "C:\\Users\\secret\\projects\\db.sqlite" }));
        let s = summarize_args("file_info", Some(&m));
        assert_eq!(s, "path:db.sqlite");
        // The directory portion (which may be sensitive) must not leak.
        assert!(!s.contains("secret"));
        assert!(!s.contains("Users"));
    }

    #[test]
    fn unix_path_is_basename_only() {
        let m = obj(json!({ "path": "/home/user/.ssh/id_rsa" }));
        let s = summarize_args("read_file", Some(&m));
        assert_eq!(s, "path:id_rsa");
    }

    /// Both separators split on every system; trailing separators, `.` parts
    /// and a drive are skipped; a path with no name in it is shown as it is.
    #[test]
    fn path_basename_edge_cases() {
        let base = |p: &str| summarize_args("t", Some(&obj(json!({ "path": p }))));
        assert_eq!(base(r"C:\Users\u/mixed\name.txt"), "path:name.txt");
        assert_eq!(base(r"D:\dir\sub\\"), "path:sub");
        assert_eq!(base("/srv/data/./"), "path:data");
        assert_eq!(base("C:relative.txt"), "path:relative.txt");
        assert_eq!(base(r"\\server\share"), "path:share");
        assert_eq!(base(r"\\?\C:\x\y.pdf"), "path:y.pdf");
        assert_eq!(base("/a/b/.."), "path:..");
        assert_eq!(base("plain.txt"), "path:plain.txt");
        for bare in ["", "/", r"C:\", "C:", "."] {
            assert_eq!(base(bare), format!("path:{bare}"));
        }
    }

    #[test]
    fn content_is_redacted_to_size() {
        let secret = "TOP SECRET PAYLOAD";
        let m = obj(json!({ "path": "/a/b.txt", "content": secret }));
        let s = summarize_args("file_write", Some(&m));
        assert!(s.contains("path:b.txt"), "got: {s}");
        assert!(
            s.contains(&format!("content:<{} bytes>", secret.len())),
            "got: {s}"
        );
        // The actual content must never appear.
        assert!(!s.contains("SECRET"), "leaked content: {s}");
    }

    #[test]
    fn mixed_allowed_and_redacted_fields() {
        let m = obj(json!({
            "path": "/proj/src/main.rs",
            "start_line": 10,
            "end_line": 20,
            "max_results": 100,
            "case_sensitive": true,
            "mode": "lines",
            "find": "needle",
            "replace": "haystack"
        }));
        let s = summarize_args("file_replace", Some(&m));
        assert!(s.contains("path:main.rs"), "got: {s}");
        assert!(s.contains("start_line:10"), "got: {s}");
        assert!(s.contains("end_line:20"), "got: {s}");
        assert!(s.contains("max_results:100"), "got: {s}");
        assert!(s.contains("case_sensitive:true"), "got: {s}");
        assert!(s.contains("mode:lines"), "got: {s}");
        assert!(s.contains("find:<6 bytes>"), "got: {s}"); // "needle" = 6
        assert!(s.contains("replace:<8 bytes>"), "got: {s}"); // "haystack" = 8
                                                              // Neither the search nor the replacement text may leak.
        assert!(!s.contains("needle"), "leaked find: {s}");
        assert!(!s.contains("haystack"), "leaked replace: {s}");
    }

    #[test]
    fn nested_object_value_is_redacted_by_size() {
        let m = obj(json!({ "value": { "deep": { "secret": 42 } } }));
        let s = summarize_args("json_mutate", Some(&m));
        assert!(s.starts_with("value:<"), "got: {s}");
        assert!(s.ends_with(" bytes>"), "got: {s}");
        assert!(!s.contains("secret"), "leaked nested key: {s}");
        assert!(!s.contains("42"), "leaked nested value: {s}");
    }

    #[test]
    fn unknown_fields_are_dropped() {
        // A field that is neither allowlisted nor in the redaction list (e.g. a
        // future param) must not pass through at all.
        let m = obj(json!({ "surprise_new_param": "leak me", "max_results": 5 }));
        let s = summarize_args("file_search", Some(&m));
        assert_eq!(s, "max_results:5");
        assert!(!s.contains("leak me"), "leaked unknown field: {s}");
    }

    #[test]
    fn image_and_pptx_params_pass_through_but_picture_name_does_not() {
        let m = obj(json!({
            "path": r"C:\Users\victim\decks\board.pptx",
            "name": "ppt/media/image1.png",
            "max_dimension": 1024,
            "start_slide": 3,
            "end_slide": 5,
            "include_notes": false,
            "info_only": true
        }));
        let s = summarize_args("pptx_image", Some(&m));
        assert!(s.contains("path:board.pptx"), "got: {s}");
        assert!(s.contains("max_dimension:1024"), "got: {s}");
        assert!(s.contains("start_slide:3"), "got: {s}");
        assert!(s.contains("end_slide:5"), "got: {s}");
        assert!(s.contains("include_notes:false"), "got: {s}");
        assert!(s.contains("info_only:true"), "got: {s}");
        assert!(!s.contains("victim"), "leaked directory: {s}");
        assert!(
            !s.contains("ppt/media"),
            "picture name is not allowlisted: {s}"
        );
    }

    #[test]
    fn typed_image_and_pptx_params_drop_values_of_the_wrong_type() {
        let m = obj(json!({
            "max_dimension": "SECRET-TEXT",
            "crop_x": {"nested": "SECRET"},
            "start_slide": ["SECRET"],
            "end_slide": null,
            "info_only": "yes SECRET",
            "include_notes": 1,
            "max_slides": 7,
            "crop_width": 12.5,
        }));
        let s = summarize_args("pptx_extract", Some(&m));
        assert!(!s.contains("SECRET"), "leaked: {s}");
        assert!(!s.contains("max_dimension"), "{s}");
        assert!(!s.contains("info_only"), "{s}");
        assert!(
            !s.contains("include_notes"),
            "a number is not a boolean: {s}"
        );
        assert!(s.contains("max_slides:7"), "{s}");
        assert!(s.contains("crop_width:12.5"), "{s}");
    }

    /// F8: an allowlisted string field is cut to 200 characters.
    #[test]
    fn allowlisted_strings_are_cut_to_200_chars() {
        let long = "m".repeat(500);
        let s = summarize_args("t", Some(&obj(serde_json::json!({ "mode": long }))));
        assert_eq!(s, format!("mode:{}", "m".repeat(200)));
    }

    /// R5: direction overrides and zero-width characters are stripped before
    /// the cut; control characters cannot reach the feed either.
    #[test]
    fn feed_strings_lose_format_and_control_characters() {
        let s = summarize_args(
            "t",
            Some(&obj(
                serde_json::json!({ "mode": "ab\u{202E}cd\u{200D}ef\ngh" }),
            )),
        );
        assert_eq!(s, "mode:abcdef?gh");
        assert!(!s.contains('\u{202E}') && !s.contains('\u{200D}'));
    }

    /// L2: the path basename is sanitised like the other text fields.
    #[test]
    fn path_basename_is_sanitised() {
        let s = summarize_args(
            "t",
            Some(&obj(
                serde_json::json!({ "path": "/x/report\u{202E}fdp.exe\u{2028}" }),
            )),
        );
        assert_eq!(s, "path:reportfdp.exe?");
    }
}
