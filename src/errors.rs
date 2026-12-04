use serde::Serialize;
use thiserror::Error;

/// Structured error codes for machine-readable error handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum ErrorCode {
    #[serde(rename = "PATH_DENIED")]
    PathDenied,
    #[serde(rename = "FILE_NOT_FOUND")]
    FileNotFound,
    #[serde(rename = "FILE_TOO_LARGE")]
    FileTooLarge,
    #[serde(rename = "BINARY_FILE")]
    BinaryFile,
    #[serde(rename = "PATTERN_INVALID")]
    PatternInvalid,
    #[serde(rename = "JSONPATH_INVALID")]
    JsonPathInvalid,
    #[serde(rename = "JSONPATH_NO_MATCH")]
    JsonPathNoMatch,
    #[serde(rename = "LINE_RANGE_INVALID")]
    LineRangeInvalid,
    #[serde(rename = "ENCODING_ERROR")]
    EncodingError,
    #[serde(rename = "CSV_PARSE_ERROR")]
    CsvParseError,
    #[serde(rename = "PDF_PARSE_ERROR")]
    PdfParseError,
    #[serde(rename = "DOCX_PARSE_ERROR")]
    DocxParseError,
    #[serde(rename = "PPTX_PARSE_ERROR")]
    PptxParseError,
    #[serde(rename = "INVALID_PARAM")]
    InvalidParam,
    #[serde(rename = "IMAGE_PARSE_ERROR")]
    ImageParseError,
    #[serde(rename = "XLSX_PARSE_ERROR")]
    XlsxParseError,
    #[serde(rename = "SHEET_NOT_FOUND")]
    SheetNotFound,
    #[serde(rename = "COLUMN_NOT_FOUND")]
    ColumnNotFound,
    #[serde(rename = "IO_ERROR")]
    IoError,
    #[serde(rename = "WRITE_SESSION_ERROR")]
    WriteSessionError,
    #[serde(rename = "FILE_EXISTS")]
    FileExists,
    #[serde(rename = "NOT_A_DIRECTORY")]
    NotADirectory,
    #[serde(rename = "INTERNAL_ERROR")]
    InternalError,
    /// The call would need more memory or time than one call may use, or the
    /// shared image-memory budget stayed busy.
    #[serde(rename = "RESOURCE_LIMIT")]
    ResourceLimit,
    /// The operator has switched this file format off on this server.
    #[serde(rename = "FORMAT_DISABLED")]
    FormatDisabled,
}

/// Structured error response returned to the MCP client.
#[derive(Debug, Serialize)]
pub struct ToolError {
    pub code: ErrorCode,
    pub message: String,
    pub suggestion: String,
}

impl ToolError {
    pub fn new(code: ErrorCode, message: impl Into<String>, suggestion: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            suggestion: suggestion.into(),
        }
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| {
            format!(
                r#"{{"code":"INTERNAL_ERROR","message":"{}","suggestion":""}}"#,
                self.message
            )
        })
    }
}

#[derive(Debug, Error)]
#[error("{}", .0.message)]
pub struct SurgicalError(pub ToolError);

impl SurgicalError {
    pub fn new(code: ErrorCode, message: impl Into<String>, suggestion: impl Into<String>) -> Self {
        Self(ToolError::new(code, message, suggestion))
    }

    pub fn path_denied(path: &str) -> Self {
        Self::new(
            ErrorCode::PathDenied,
            format!("Path '{}' is not within any allowed directory.", path),
            "Check allowed_directories in surgicalfs.toml.",
        )
    }

    pub fn file_not_found(path: &str) -> Self {
        Self::new(
            ErrorCode::FileNotFound,
            format!("File not found: '{}'", path),
            "Verify the path exists. Use directory_list to browse.",
        )
    }

    pub fn file_too_large(path: &str, size: u64, max: u64, config_key: &str) -> Self {
        let size_mb = size as f64 / 1_048_576.0;
        let max_mb = max as f64 / 1_048_576.0;
        Self::new(
            ErrorCode::FileTooLarge,
            format!(
                "File '{}' is {:.1}MB, exceeding the {:.1}MB limit.",
                path, size_mb, max_mb
            ),
            format!(
                "Use file_read_lines for partial access, or increase {} in config.",
                config_key
            ),
        )
    }

    /// A text tool was asked to read a binary file. The suggestion names the tool
    /// that does read this kind of file (chosen from the extension).
    pub fn binary_file(path: &str) -> Self {
        Self::new(
            ErrorCode::BinaryFile,
            format!("File '{}' appears to be binary.", path),
            binary_suggestion(path),
        )
    }

    /// A text tool was asked to replace or extend a binary file.
    pub fn binary_destination(path: &str) -> Self {
        Self::new(
            ErrorCode::BinaryFile,
            format!(
                "File '{}' is binary; writing text into it would destroy it.",
                path
            ),
            "Write to a new path, or remove the file first with file_delete.",
        )
    }

    pub fn pattern_invalid(pattern: &str, err: &str) -> Self {
        Self::new(
            ErrorCode::PatternInvalid,
            format!("Invalid pattern '{}': {}", pattern, err),
            "Check regex syntax. Use is_regex=false for literal matching.",
        )
    }

    pub fn line_range_invalid(msg: impl Into<String>) -> Self {
        Self::new(
            ErrorCode::LineRangeInvalid,
            msg,
            "Use 1-indexed inclusive ranges. Check total_lines with file_info first.",
        )
    }

    pub fn invalid_param(message: impl Into<String>, suggestion: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidParam, message, suggestion)
    }

    pub fn io_error(err: &std::io::Error, context: &str) -> Self {
        Self::new(
            ErrorCode::IoError,
            format!("{}: {}", context, err),
            "Check file permissions and path.",
        )
    }
}

/// Which tool to use instead of a text tool, from the file extension. One short
/// line: it is sent to the model with every refusal.
fn binary_suggestion(path: &str) -> &'static str {
    let ext = std::path::Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "pdf" => "Use pdf_info or pdf_extract.",
        "docx" => "Use docx_extract.",
        "pptx" | "pptm" | "ppsx" => "Use pptx_info or pptx_extract.",
        "xlsx" | "xlsm" | "xlsb" => "Use xlsx_info, xlsx_read or xlsx_query.",
        "xls" | "ods" => "Use xlsx_info or xlsx_read; the server must allow old spreadsheet formats.",
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp" => "Use read_media_file to view it.",
        _ => "Text tools cannot read it. Use file_info for metadata, or file_copy / file_move to place it.",
    }
}

impl From<SurgicalError> for String {
    fn from(e: SurgicalError) -> String {
        e.0.to_json()
    }
}

pub type SurgicalResult<T> = Result<T, SurgicalError>;
