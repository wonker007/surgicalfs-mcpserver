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

/// Atomically write `content` to `path` via temp-file + rename.
///
/// Writes to a sibling temp file in the same directory, then `fs::rename`s it
/// over the destination. `fs::rename` is atomic on the same volume (the temp
/// file is in the same directory, so same-volume is guaranteed), so a hard
/// kill, power loss, or service stop can never leave the destination torn or
/// half-written: it is either the old content or the complete new content. If
/// the write fails the original is untouched; if the rename fails the temp file
/// is cleaned up.
pub fn atomic_write(path: &Path, content: &[u8]) -> Result<(), SurgicalError> {
    let tmp_path = {
        let mut t = path.as_os_str().to_owned();
        t.push(".surgicalfs-tmp");
        std::path::PathBuf::from(t)
    };
    fs::write(&tmp_path, content)
        .map_err(|e| SurgicalError::io_error(&e, "Write to temp file failed"))?;
    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        SurgicalError::io_error(&e, "Atomic rename failed")
    })
}
