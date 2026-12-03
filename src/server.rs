use rmcp::{
    handler::server::router::tool::ToolRouter,
    handler::server::tool::ToolCallContext,
    handler::server::wrapper::Parameters,
    model::{
        CallToolRequestParams, CallToolResult, Content, ListToolsResult, PaginatedRequestParams,
        ServerCapabilities, ServerInfo,
    },
    service::RequestContext,
    tool, tool_router, RoleServer, ServerHandler,
};
use schemars::JsonSchema;
use serde::Deserialize;

use crate::config::Config;
use crate::errors::{SurgicalError, SurgicalResult};
use crate::pathguard::PathGuard;
use crate::response_budget::apply_response_budget;
use crate::search_backend::SearchBackend;
use crate::tools::manage::WriteSessionManager;
use crate::tools::media::MediaReply;

/// A tool call still running after this long is reported once in the log (a
/// call cannot be cancelled from outside, so a hang must at least be visible).
const SLOW_CALL_WARNING: std::time::Duration = std::time::Duration::from_secs(60);

/// Tools that triggered a slow-call warning (tests observe this).
#[cfg(test)]
static SLOW_CALLS_WARNED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// The armed slow-call timer of one tool call; dropping it (the call returned,
/// failed or panicked) disarms it.
struct SlowCallTimer(tokio::task::JoinHandle<()>);

impl Drop for SlowCallTimer {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Arm a timer that logs ONE warning with the tool name and the elapsed time if
/// the call is still running after `after`. A lightweight task on the runtime;
/// no effect on the call itself or on cancellation.
fn arm_slow_call_warning(tool: &str, after: std::time::Duration) -> SlowCallTimer {
    let tool = tool.to_string();
    let start = std::time::Instant::now();
    SlowCallTimer(tokio::spawn(async move {
        tokio::time::sleep(after).await;
        let elapsed = start.elapsed().as_secs();
        tracing::warn!(
            tool = %tool,
            elapsed_secs = elapsed,
            "Tool call '{tool}' is still running after {elapsed} s"
        );
        #[cfg(test)]
        SLOW_CALLS_WARNED
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(tool);
    }))
}

// ─── Parameter structs ──────────────────────────────────────────────────────

#[derive(Deserialize, JsonSchema)]
struct PathParam {
    #[schemars(description = "Absolute or relative file path")]
    path: String,
}

#[derive(Deserialize, JsonSchema)]
struct FileHeadParams {
    #[schemars(description = "File path")]
    path: String,
    #[schemars(description = "Number of lines to read (default: 50)")]
    lines: Option<u32>,
}

#[derive(Deserialize, JsonSchema)]
struct FileTailParams {
    #[schemars(description = "File path")]
    path: String,
    #[schemars(description = "Number of lines to read (default: 50)")]
    lines: Option<u32>,
}

#[derive(Deserialize, JsonSchema)]
struct FileReadLinesParams {
    #[schemars(description = "File path")]
    path: String,
    #[schemars(description = "1-indexed start line (inclusive)")]
    start_line: u32,
    #[schemars(description = "1-indexed end line (inclusive)")]
    end_line: u32,
}

// Note on numeric params (offset, max_results, context_lines): These use Option<u32>
// which generates JSON schema `type: integer`. Standard MCP clients send proper JSON
// numbers, so serde deserializes them correctly. The v0.3.4 anchor bug was different —
// `serde_json::Value` has no schema type constraint, so some clients stringified the
// nested object. Numeric primitives with explicit schema types don't have this problem.
#[derive(Deserialize, JsonSchema)]
struct FileSearchParams {
    #[schemars(description = "Search pattern (regex by default)")]
    pattern: String,
    #[schemars(description = "File path or directory to search")]
    path: String,
    #[schemars(description = "Treat pattern as regex (default: true)")]
    is_regex: Option<bool>,
    #[schemars(description = "Case-sensitive matching (default: true)")]
    case_sensitive: Option<bool>,
    #[schemars(description = "Filter by file type globs, e.g. [\"*.md\", \"*.json\"]")]
    file_globs: Option<Vec<String>>,
    #[schemars(
        description = "Lines of context around each match (default: 2, ignored for lines/count modes)"
    )]
    context_lines: Option<u32>,
    #[schemars(description = "Maximum matches returned (default: 100)")]
    max_results: Option<u32>,
    #[schemars(
        description = "Output mode: \"full\" (matching lines + context, default), \"lines\" (line numbers + file paths only), \"count\" (match count per file only)"
    )]
    return_mode: Option<String>,
    #[schemars(
        description = "Skip the first N matches for pagination (default: 0). Combine with max_results for paged access."
    )]
    offset: Option<u32>,
}

#[derive(Deserialize, JsonSchema)]
struct FileGrepParams {
    #[schemars(description = "File path (single file only, not a directory)")]
    path: String,
    #[schemars(description = "Search pattern")]
    pattern: String,
    #[schemars(description = "Treat pattern as regex (default: false)")]
    is_regex: Option<bool>,
    #[schemars(description = "Case-sensitive matching (default: true)")]
    case_sensitive: Option<bool>,
    #[schemars(description = "Maximum matches returned (default: 100)")]
    max_results: Option<u32>,
    #[schemars(
        description = "Include matching line text in results (default: false — returns line numbers only)"
    )]
    include_content: Option<bool>,
    #[schemars(description = "Skip the first N matches for pagination (default: 0)")]
    offset: Option<u32>,
}

#[derive(Deserialize, JsonSchema)]
struct FileSearchReplacePreviewParams {
    #[schemars(description = "File path")]
    path: String,
    #[schemars(description = "Pattern to find")]
    find: String,
    #[schemars(description = "Replacement string")]
    replace: String,
    #[schemars(description = "Treat find as regex (default: false)")]
    is_regex: Option<bool>,
    #[schemars(description = "Max replacements to preview (default: 10)")]
    max_previews: Option<u32>,
}

#[derive(Deserialize, JsonSchema)]
struct FileReplaceParams {
    #[schemars(description = "File path")]
    path: String,
    #[schemars(description = "Text or regex to find")]
    find: String,
    #[schemars(description = "Replacement text (supports capture groups if regex)")]
    replace: String,
    #[schemars(description = "Treat find as regex (default: false)")]
    is_regex: Option<bool>,
    #[schemars(description = "\"all\", \"first\", or \"last\" (default: \"all\")")]
    occurrence: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
struct FileInsertParams {
    #[schemars(description = "File path")]
    path: String,
    #[schemars(description = "Text to insert")]
    content: String,
    #[schemars(
        description = "Anchor: {\"line\": n}, {\"before\": \"pattern\"}, {\"after\": \"pattern\"}, or {\"position\": \"start\"|\"end\"}"
    )]
    anchor: serde_json::Value,
    #[schemars(description = "\"first\" (default) or \"all\"")]
    occurrence: Option<String>,
    #[schemars(
        description = "Optional: for line-number anchors, pass the expected content at that line to verify it hasn't changed. Ignored for pattern anchors (the pattern match itself serves as verification)."
    )]
    expected_content: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
struct FileAppendParams {
    #[schemars(description = "File path")]
    path: String,
    #[schemars(description = "Text to append")]
    content: String,
    #[schemars(description = "Ensure newline before appending (default: true)")]
    newline: Option<bool>,
}

#[derive(Deserialize, JsonSchema)]
struct FilePatchLinesParams {
    #[schemars(description = "File path")]
    path: String,
    #[schemars(description = "1-indexed start line (inclusive)")]
    start_line: u32,
    #[schemars(description = "1-indexed end line (inclusive)")]
    end_line: u32,
    #[schemars(description = "Replacement content for the line range")]
    content: String,
    #[schemars(
        description = "Optional: pass the expected content of the target line range to verify it hasn't changed since you last read it. If verification fails, the edit is rejected with a diff."
    )]
    expected_content: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
struct FileBatchEditParams {
    #[schemars(description = "File path")]
    path: String,
    #[schemars(
        description = "Array of edit operations: replace, insert, patch_lines, delete_lines"
    )]
    edits: Vec<serde_json::Value>,
    #[schemars(description = "If true, preview without modifying (default: false)")]
    dry_run: Option<bool>,
}

#[derive(Deserialize, JsonSchema)]
struct JsonQueryParams {
    #[schemars(description = "Path to JSON file")]
    path: String,
    #[schemars(description = "JSONPath expression (e.g. $.config.key)")]
    query: String,
}

#[derive(Deserialize, JsonSchema)]
struct JsonMutateParams {
    #[schemars(description = "Path to JSON file")]
    path: String,
    #[schemars(description = "Array of mutation operations: set, delete, insert, append")]
    operations: Vec<serde_json::Value>,
}

#[derive(Deserialize, JsonSchema)]
struct FileWriteParams {
    #[schemars(description = "File path")]
    path: String,
    #[schemars(description = "File content")]
    content: String,
    #[schemars(description = "Overwrite if exists (default: false)")]
    overwrite: Option<bool>,
}

#[derive(Deserialize, JsonSchema)]
struct FileWriteChunkedParams {
    #[schemars(description = "File path")]
    path: String,
    #[schemars(description = "Mode: \"start\", \"append\", or \"finish\"")]
    mode: String,
    #[schemars(description = "Text content for this chunk (required for start/append)")]
    content: Option<String>,
    #[schemars(description = "Overwrite if exists (start mode only, default: false)")]
    overwrite: Option<bool>,
}

#[derive(Deserialize, JsonSchema)]
struct FileWriteStreamParams {
    #[schemars(description = "Path to staging/source file")]
    source: String,
    #[schemars(description = "Final destination path")]
    destination: String,
    #[schemars(description = "Overwrite if destination exists (default: false)")]
    overwrite: Option<bool>,
    #[schemars(description = "Delete staging file after copy (default: true)")]
    delete_source: Option<bool>,
    #[schemars(description = "Compute SHA-256 verification (default: true)")]
    verify: Option<bool>,
}

#[derive(Deserialize, JsonSchema)]
struct FileCopyParams {
    #[schemars(description = "Source file path")]
    source: String,
    #[schemars(description = "Destination file path")]
    destination: String,
    #[schemars(description = "Overwrite if destination exists (default: false)")]
    overwrite: Option<bool>,
}

#[derive(Deserialize, JsonSchema)]
struct FileMoveParams {
    #[schemars(description = "Source file path")]
    source: String,
    #[schemars(description = "Destination file path")]
    destination: String,
    #[schemars(description = "Overwrite if destination exists (default: false)")]
    overwrite: Option<bool>,
}

#[derive(Deserialize, JsonSchema)]
struct DirectoryListParams {
    #[schemars(description = "Directory path")]
    path: String,
    #[schemars(description = "Recursion depth (default: 1)")]
    depth: Option<u32>,
    #[schemars(description = "Glob pattern filters")]
    globs: Option<Vec<String>>,
    #[schemars(description = "Include hidden files/dirs (default: false)")]
    show_hidden: Option<bool>,
    #[schemars(description = "Sort by: \"name\", \"size\", \"modified\" (default: \"name\")")]
    sort_by: Option<String>,
    #[schemars(
        description = "Show .gitignore'd entries (default: follows config, typically false)"
    )]
    show_ignored: Option<bool>,
}

#[derive(Deserialize, JsonSchema)]
struct DirectoryTreeParams {
    #[schemars(description = "Directory path")]
    path: String,
    #[schemars(description = "Max depth (default: 3)")]
    depth: Option<u32>,
    #[schemars(description = "Glob pattern filters")]
    globs: Option<Vec<String>>,
    #[schemars(description = "Include hidden items (default: false)")]
    show_hidden: Option<bool>,
    #[schemars(description = "Show file sizes (default: false)")]
    show_size: Option<bool>,
    #[schemars(
        description = "Show .gitignore'd entries (default: follows config, typically false)"
    )]
    show_ignored: Option<bool>,
}

#[derive(Deserialize, JsonSchema)]
struct FileChecksumParams {
    #[schemars(description = "File path")]
    path: String,
    #[schemars(description = "Algorithm: \"sha256\", \"md5\", \"blake3\" (default: \"sha256\")")]
    algorithm: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
struct CsvInfoParams {
    #[schemars(description = "Path to CSV file")]
    path: String,
    #[schemars(description = "Column delimiter character (auto-detected if omitted)")]
    delimiter: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
struct CsvReadParams {
    #[schemars(description = "Path to CSV file")]
    path: String,
    #[schemars(description = "Column names or indices to return")]
    columns: Option<Vec<String>>,
    #[schemars(description = "Start row, 1-indexed after headers (default: 1)")]
    start_row: Option<u32>,
    #[schemars(description = "End row inclusive (default: 50)")]
    end_row: Option<u32>,
    #[schemars(description = "Column delimiter")]
    delimiter: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
struct CsvQueryParams {
    #[schemars(description = "Path to CSV file")]
    path: String,
    #[schemars(description = "Column name to filter on")]
    column: String,
    #[schemars(description = "Operator: eq, neq, contains, gt, lt, gte, lte, regex")]
    operator: String,
    #[schemars(description = "Value to compare against")]
    value: String,
    #[schemars(description = "Columns to include in output")]
    columns: Option<Vec<String>>,
    #[schemars(description = "Maximum rows to return (default: 100)")]
    max_rows: Option<u32>,
    #[schemars(description = "Column delimiter")]
    delimiter: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
struct CsvWriteParams {
    #[schemars(description = "Path to CSV file")]
    path: String,
    #[schemars(description = "Column headers (required for new files)")]
    headers: Option<Vec<String>>,
    #[schemars(description = "Array of row arrays")]
    rows: Vec<Vec<String>>,
    #[schemars(description = "Append to existing file (default: false)")]
    append: Option<bool>,
    #[schemars(description = "Column delimiter")]
    delimiter: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
struct PdfExtractParams {
    #[schemars(description = "Path to PDF file")]
    path: String,
    #[schemars(description = "Start page, 1-indexed (default: 1)")]
    start_page: Option<u32>,
    #[schemars(description = "End page inclusive (default: all)")]
    end_page: Option<u32>,
}

#[derive(Deserialize, JsonSchema)]
struct DocxExtractParams {
    #[schemars(description = "Path to .docx file")]
    path: String,
    #[schemars(description = "Maximum characters to return (default: 50000)")]
    max_chars: Option<u32>,
    #[schemars(description = "Character offset for pagination (default: 0)")]
    offset: Option<u32>,
}

/// Schema for an optional non-negative integer parameter: just
/// `{"type":["integer","null"]}`. The derived schema also carries
/// `"format":"uint32","minimum":0`, which tool listings pay for on every
/// conversation and no caller needs (the server rejects negatives itself).
fn opt_uint(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({ "type": ["integer", "null"] })
}

#[derive(Deserialize, JsonSchema)]
struct PptxInfoParams {
    #[schemars(description = "File path")]
    path: String,
    #[schemars(description = "First slide (default 1)", schema_with = "opt_uint")]
    start_slide: Option<u32>,
    #[schemars(
        description = "Rows per page (default 200, max 500)",
        schema_with = "opt_uint"
    )]
    max_slides: Option<u32>,
}

#[derive(Deserialize, JsonSchema)]
struct PptxExtractParams {
    #[schemars(description = "File path")]
    path: String,
    #[schemars(description = "First slide (default 1)", schema_with = "opt_uint")]
    start_slide: Option<u32>,
    #[schemars(description = "Last slide (default: last)", schema_with = "opt_uint")]
    end_slide: Option<u32>,
    #[schemars(description = "Include speaker notes (default false)")]
    include_notes: Option<bool>,
    #[schemars(description = "Only slides containing this text (case-insensitive)")]
    contains: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
struct PptxImageParams {
    #[schemars(description = "File path")]
    path: String,
    #[schemars(description = "Picture name from pptx_extract")]
    name: String,
    #[schemars(
        description = "Longest side in px (default 1024)",
        schema_with = "opt_uint"
    )]
    max_dimension: Option<u32>,
    #[schemars(
        description = "Crop left, px of the original (give all four crop_*)",
        schema_with = "opt_uint"
    )]
    crop_x: Option<u32>,
    #[schemars(description = "Crop top", schema_with = "opt_uint")]
    crop_y: Option<u32>,
    #[schemars(description = "Crop width", schema_with = "opt_uint")]
    crop_width: Option<u32>,
    #[schemars(description = "Crop height", schema_with = "opt_uint")]
    crop_height: Option<u32>,
}

#[derive(Deserialize, JsonSchema)]
struct XlsxInfoParams {
    #[schemars(description = "Path to .xlsx/.xls/.ods file")]
    path: String,
}

#[derive(Deserialize, JsonSchema)]
struct XlsxReadParams {
    #[schemars(description = "Path to spreadsheet file")]
    path: String,
    #[schemars(description = "Sheet name (default: first sheet)")]
    sheet: Option<String>,
    #[schemars(
        description = "Cell range in Excel notation, e.g. \"B2:D10\" (default: \"A1:Z50\")"
    )]
    range: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
struct XlsxQueryParams {
    #[schemars(description = "Path to spreadsheet file")]
    path: String,
    #[schemars(description = "Sheet name (default: first sheet)")]
    sheet: Option<String>,
    #[schemars(description = "Text or regex to search for")]
    pattern: String,
    #[schemars(description = "Treat pattern as regex (default: false)")]
    is_regex: Option<bool>,
    #[schemars(description = "Maximum matches (default: 50)")]
    max_results: Option<u32>,
}

// ─── Backwards-compatible parameter structs ──────────────────────────────────

#[derive(Deserialize, JsonSchema)]
struct ReadTextFileParams {
    #[schemars(description = "File path")]
    path: String,
    #[schemars(description = "Byte offset to start reading from")]
    offset: Option<u64>,
    #[schemars(description = "Number of bytes to read")]
    length: Option<u64>,
    #[schemars(description = "Return first N lines")]
    head: Option<u32>,
    #[schemars(description = "Return last N lines")]
    tail: Option<u32>,
}

#[derive(Deserialize, JsonSchema)]
struct ReadMediaFileParams {
    #[schemars(description = "File path")]
    path: String,
    #[schemars(
        description = "Longest side in px (default 1024)",
        schema_with = "opt_uint"
    )]
    max_dimension: Option<u32>,
    #[schemars(description = "Metadata only, no picture")]
    info_only: Option<bool>,
    #[schemars(
        description = "Crop left, px of the original (give all four crop_*)",
        schema_with = "opt_uint"
    )]
    crop_x: Option<u32>,
    #[schemars(description = "Crop top", schema_with = "opt_uint")]
    crop_y: Option<u32>,
    #[schemars(description = "Crop width", schema_with = "opt_uint")]
    crop_width: Option<u32>,
    #[schemars(description = "Crop height", schema_with = "opt_uint")]
    crop_height: Option<u32>,
}

#[derive(Deserialize, JsonSchema)]
struct ReadMultipleFilesParams {
    #[schemars(description = "Array of file paths to read")]
    paths: Vec<String>,
}

#[derive(Deserialize, JsonSchema)]
struct WriteFileParams {
    #[schemars(description = "File path")]
    path: String,
    #[schemars(description = "File content")]
    content: String,
}

#[derive(Deserialize, JsonSchema)]
struct EditFileParams {
    #[schemars(description = "File path")]
    path: String,
    #[schemars(description = "Array of {oldText, newText} edit pairs")]
    edits: Vec<serde_json::Value>,
    #[schemars(description = "If true, return diff without modifying file")]
    #[serde(rename = "dryRun")]
    dry_run: Option<bool>,
}

#[derive(Deserialize, JsonSchema)]
struct CompatDirectoryTreeParams {
    #[schemars(description = "Directory path")]
    path: String,
    #[schemars(description = "Max depth (default: 3)")]
    depth: Option<u32>,
}

#[derive(Deserialize, JsonSchema)]
struct MoveFileParams {
    #[schemars(description = "Source file path")]
    source: String,
    #[schemars(description = "Destination file path")]
    destination: String,
}

#[derive(Deserialize, JsonSchema)]
struct SearchFilesParams {
    #[schemars(description = "Directory path to search in")]
    path: String,
    #[schemars(description = "Glob pattern to match filenames (e.g. \"*.rs\")")]
    pattern: String,
    #[schemars(description = "Glob patterns to exclude")]
    #[serde(rename = "excludePatterns")]
    exclude_patterns: Option<Vec<String>>,
    #[schemars(description = "Maximum files to return (default: 200)")]
    max_results: Option<u32>,
    #[schemars(description = "Skip the first N results for pagination (default: 0)")]
    offset: Option<u32>,
}

// ─── Server struct ───────────────────────────────────────────────────────────

#[derive(Clone)]
pub struct SurgicalFsServer {
    config: Config,
    path_guard: PathGuard,
    search_backend: std::sync::Arc<SearchBackend>,
    write_sessions: std::sync::Arc<WriteSessionManager>,
    tool_router: ToolRouter<Self>,
    /// Process-wide shared state (DEC-DRAFT-L): live tool set, activity tracker,
    /// metrics, concurrency limiter, event bus, and config snapshot. Cheap to
    /// clone (`Arc`), so every `SurgicalFsServer` clone observes one instance.
    shared: std::sync::Arc<crate::shared::SharedState>,
}

impl SurgicalFsServer {
    /// Legacy constructor — builds an internal `SharedState`. Used by existing
    /// tests and by stdio mode (which needs no externally-shared state). The
    /// tool-set construction now lives in `SharedState::new`.
    pub fn new(config: Config, path_guard: PathGuard) -> Self {
        // Legacy/stdio path: the config source path isn't threaded here, so the
        // control plane's `config_source` is `None` (HTTP mode supplies it via
        // `new_with_shared` + `SharedState::new`). `shutdown_tx` is `None` — the
        // stdio path never uses the HTTP shutdown channel.
        let shared = std::sync::Arc::new(crate::shared::SharedState::new(&config, None, None));
        Self::new_with_shared(config, path_guard, shared)
    }

    /// HTTP-mode constructor — takes a pre-built `SharedState` so the server and
    /// the process-metrics sampler observe one instance. `search_backend` is an
    /// `Arc` clone of the backend `shared` detected once at startup (no
    /// per-server re-detection).
    pub fn new_with_shared(
        config: Config,
        path_guard: PathGuard,
        shared: std::sync::Arc<crate::shared::SharedState>,
    ) -> Self {
        Self {
            config,
            path_guard,
            search_backend: shared.search_backend.clone(),
            write_sessions: std::sync::Arc::new(WriteSessionManager::new()),
            tool_router: Self::tool_router(),
            shared,
        }
    }

    /// Clone of the activity tracker, handed to the idle watchdog in main().
    pub fn activity_handle(&self) -> std::sync::Arc<crate::lifecycle::ActivityTracker> {
        self.shared.activity.clone()
    }

    /// Shared process state, for the HTTP handler's analytics instrumentation
    /// (Phase 2). The stdio path never calls this.
    pub fn shared(&self) -> &std::sync::Arc<crate::shared::SharedState> {
        &self.shared
    }

    /// Extract every tool's `#[tool(description = …)]` text as a
    /// `tool_name → description` map covering the WHOLE tool surface (all tools,
    /// enabled or not — unlike `list_tools`, which filters by `enabled_tools`).
    /// Called once in `run_http` to populate `SharedState::tool_descriptions` for
    /// the control plane's `GET /admin/tools`. A tool without a description maps to
    /// an empty string.
    pub fn all_tool_descriptions(&self) -> std::collections::HashMap<String, String> {
        self.tool_router
            .list_all()
            .into_iter()
            .map(|t| {
                (
                    t.name.to_string(),
                    t.description.as_deref().unwrap_or("").to_string(),
                )
            })
            .collect()
    }

    /// Apply response budget to tool output.
    fn budget(&self, result: Result<serde_json::Value, SurgicalError>) -> String {
        match result {
            Ok(val) => {
                let text = serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
                apply_response_budget(text, &self.config.response_budget)
            }
            Err(e) => e.0.to_json(),
        }
    }
    /// For tools that already return compact, line-oriented JSON (the PowerPoint
    /// text tools): no pretty-printing, just the response budget as a safety net —
    /// those tools page themselves, so a reply normally fits and is cut, if ever,
    /// at a record boundary. Errors keep the structured-error JSON convention.
    fn compact_budget(&self, result: Result<String, SurgicalError>) -> String {
        match result {
            Ok(text) => apply_response_budget(text, &self.config.response_budget),
            Err(e) => e.0.to_json(),
        }
    }

    /// Turn an image-producing tool's result into an MCP result: a compact JSON
    /// text block of metadata, plus - unless `info_only` - a real `image` content
    /// block the client can show a vision model. The picture deliberately
    /// BYPASSES the text response budget (it is bounded by the image output budget
    /// instead; base64 inside a budgeted text block would be cut off mid-data).
    /// SVG comes back as ordinary budgeted text. Errors keep the existing
    /// convention: the structured error JSON as a text block.
    fn media_result(&self, result: SurgicalResult<MediaReply>) -> CallToolResult {
        match result {
            Ok(MediaReply::Image { meta, image }) => {
                let text = apply_response_budget(meta, &self.config.response_budget);
                let mut content = vec![Content::text(text)];
                if let Some(img) = image {
                    content.push(Content::image(img.base64(), img.mime));
                }
                CallToolResult::success(content)
            }
            Ok(MediaReply::Text(json)) => CallToolResult::success(vec![Content::text(
                apply_response_budget(json, &self.config.response_budget),
            )]),
            Err(e) => CallToolResult::success(vec![Content::text(e.0.to_json())]),
        }
    }
}

// ─── Tool implementations ────────────────────────────────────────────────────

#[tool_router]
impl SurgicalFsServer {
    // ── File Inspection ──

    #[tool(
        description = "Get file metadata (size, line count, encoding, timestamps) without reading content. Always call this before reading large or unknown files."
    )]
    fn file_info(&self, Parameters(p): Parameters<PathParam>) -> String {
        self.budget(crate::tools::inspect::file_info(
            &self.path_guard,
            &self.config,
            &p.path,
        ))
    }

    #[tool(
        description = "Read the first N lines of a file. Returns content with line count and truncation status. Use file_info first to check file size."
    )]
    fn file_head(&self, Parameters(p): Parameters<FileHeadParams>) -> String {
        self.budget(crate::tools::inspect::file_head(
            &self.path_guard,
            &self.config,
            &p.path,
            p.lines,
        ))
    }

    #[tool(
        description = "Read the last N lines of a file. Returns content with start line number."
    )]
    fn file_tail(&self, Parameters(p): Parameters<FileTailParams>) -> String {
        self.budget(crate::tools::inspect::file_tail(
            &self.path_guard,
            &self.config,
            &p.path,
            p.lines,
        ))
    }

    #[tool(
        description = "Read a specific line range from a file (1-indexed, inclusive). Returns only the requested lines. Do not request more lines than needed. Note line numbers for later reference rather than retaining content."
    )]
    fn file_read_lines(&self, Parameters(p): Parameters<FileReadLinesParams>) -> String {
        self.budget(crate::tools::inspect::file_read_lines(
            &self.path_guard,
            &self.config,
            &p.path,
            p.start_line,
            p.end_line,
        ))
    }

    // ── Search ──

    #[tool(
        description = "Search for text patterns across files using ripgrep. Returns matching lines with context. Use return_mode=\"lines\" for just line numbers (lowest token cost) or return_mode=\"count\" for match counts only. Default return_mode=\"full\" includes matching lines with context."
    )]
    fn file_search(&self, Parameters(p): Parameters<FileSearchParams>) -> String {
        let opts = crate::tools::search::FileSearchOptions {
            is_regex: p.is_regex,
            case_sensitive: p.case_sensitive,
            file_globs: p.file_globs,
            context_lines: p.context_lines,
            max_results: p.max_results,
            return_mode: p.return_mode,
            offset: p.offset,
        };
        self.budget(crate::tools::search::file_search(
            &self.path_guard,
            &self.config,
            &self.search_backend,
            &p.pattern,
            &p.path,
            opts,
        ))
    }

    #[tool(
        description = "Lightweight single-file grep. Returns just line numbers by default — the most token-efficient way to locate patterns within a known file. Use include_content=true to also get matching line text. For searching across multiple files or directories, use file_search instead."
    )]
    fn file_grep(&self, Parameters(p): Parameters<FileGrepParams>) -> String {
        let opts = crate::tools::search::FileGrepOptions {
            is_regex: p.is_regex,
            case_sensitive: p.case_sensitive,
            max_results: p.max_results,
            include_content: p.include_content,
            offset: p.offset,
        };
        self.budget(crate::tools::search::file_grep(
            &self.path_guard,
            &self.config,
            &p.path,
            &p.pattern,
            opts,
        ))
    }

    #[tool(
        description = "Dry-run a find-and-replace showing before/after per line without modifying the file. Use this to verify changes before committing them with file_replace."
    )]
    fn file_search_replace_preview(
        &self,
        Parameters(p): Parameters<FileSearchReplacePreviewParams>,
    ) -> String {
        self.budget(crate::tools::search::file_search_replace_preview(
            &self.path_guard,
            &self.config,
            &p.path,
            &p.find,
            &p.replace,
            p.is_regex,
            p.max_previews,
        ))
    }

    // ── Mutation ──

    #[tool(
        description = "Find and replace text in a file in-place. Returns only a summary of changes (count and line numbers), not the modified file content. Do not re-read the file after replacement unless verifying specific lines — the replacement count confirms success."
    )]
    fn file_replace(&self, Parameters(p): Parameters<FileReplaceParams>) -> String {
        self.budget(crate::tools::mutate::file_replace(
            &self.path_guard,
            &self.config,
            &p.path,
            &p.find,
            &p.replace,
            p.is_regex,
            p.occurrence,
        ))
    }

    #[tool(
        description = "Insert text before or after a pattern match, or at a specific line number. Returns inserted line numbers, not file content. Optional: pass expected_content to verify the target line hasn't changed since you last read it."
    )]
    fn file_insert(&self, Parameters(p): Parameters<FileInsertParams>) -> String {
        self.budget(crate::tools::mutate::file_insert(
            &self.path_guard,
            &self.config,
            &p.path,
            &p.content,
            p.anchor,
            p.occurrence,
            p.expected_content,
        ))
    }

    #[tool(description = "Append text to the end of a file. Simple, fast, no context cost.")]
    fn file_append(&self, Parameters(p): Parameters<FileAppendParams>) -> String {
        self.budget(crate::tools::mutate::file_append(
            &self.path_guard,
            &p.path,
            &p.content,
            p.newline,
        ))
    }

    #[tool(
        description = "Replace a specific line range with new content. Returns summary of line changes. Optional: pass expected_content to verify the target lines haven't changed since you last read them."
    )]
    fn file_patch_lines(&self, Parameters(p): Parameters<FilePatchLinesParams>) -> String {
        self.budget(crate::tools::mutate::file_patch_lines(
            &self.path_guard,
            &self.config,
            &p.path,
            p.start_line,
            p.end_line,
            &p.content,
            p.expected_content,
        ))
    }

    #[tool(
        description = "Apply multiple targeted edits to a file in one atomic operation. When making 3 or more changes to a file, always use file_batch_edit instead of multiple individual tool calls. This reduces context window usage by ~90% for multi-edit operations."
    )]
    fn file_batch_edit(&self, Parameters(p): Parameters<FileBatchEditParams>) -> String {
        self.budget(crate::tools::mutate::file_batch_edit(
            &self.path_guard,
            &self.config,
            &p.path,
            p.edits,
            p.dry_run,
        ))
    }

    // ── JSON Operations ──

    #[tool(
        description = "Query a JSON file using JSONPath (RFC 9535). Returns only matched nodes. Do not read the full JSON file to find a value — use a JSONPath query instead."
    )]
    fn json_query(&self, Parameters(p): Parameters<JsonQueryParams>) -> String {
        self.budget(crate::tools::json_ops::json_query(
            &self.path_guard,
            &p.path,
            &p.query,
        ))
    }

    #[tool(
        description = "Modify a JSON file at specific JSONPath locations (set, delete, insert, append). Returns operation results, not the full modified JSON."
    )]
    fn json_mutate(&self, Parameters(p): Parameters<JsonMutateParams>) -> String {
        self.budget(crate::tools::json_ops::json_mutate(
            &self.path_guard,
            &p.path,
            p.operations,
        ))
    }

    // ── File Management ──

    #[tool(
        description = "Create or overwrite a file. Write strategy selection: For files <50 lines, use file_write (this tool). For files 50+ lines where you are generating content linearly, use file_write_chunked. For files 50+ lines assembled from multiple sources, use file_append to build a staging file then file_write_stream to promote it. For editing existing files with 1-2 changes, use file_replace or file_insert. For 3+ changes, use file_batch_edit."
    )]
    fn file_write(&self, Parameters(p): Parameters<FileWriteParams>) -> String {
        self.budget(crate::tools::manage::file_write(
            &self.path_guard,
            &p.path,
            &p.content,
            p.overwrite,
        ))
    }

    #[tool(
        description = "Write a large file in verified chunks. Modes: start (create + write first chunk), append (write next chunk), finish (verify complete file). For files >50 lines, always use this instead of file_write. After each chunk is verified, do not repeat or reference chunk content in subsequent messages — it is confirmed on disk."
    )]
    fn file_write_chunked(&self, Parameters(p): Parameters<FileWriteChunkedParams>) -> String {
        self.budget(crate::tools::manage::file_write_chunked(
            &self.path_guard,
            &self.write_sessions,
            &p.path,
            &p.mode,
            p.content.as_deref(),
            p.overwrite,
        ))
    }

    #[tool(
        description = "Atomically copy/move a staging file to its final destination with optional SHA-256 verification. After verified: true, content is confirmed on disk. Do not retain or re-output written content."
    )]
    fn file_write_stream(&self, Parameters(p): Parameters<FileWriteStreamParams>) -> String {
        self.budget(crate::tools::manage::file_write_stream(
            &self.path_guard,
            &p.source,
            &p.destination,
            p.overwrite,
            p.delete_source,
            p.verify,
        ))
    }

    #[tool(
        description = "Copy a file from source to destination on disk. The content never passes through the conversation — this is the most context-efficient way to duplicate or place a file whose content is already on disk. Use this instead of reading a file and writing it back."
    )]
    fn file_copy(&self, Parameters(p): Parameters<FileCopyParams>) -> String {
        self.budget(crate::tools::manage::file_copy(
            &self.path_guard,
            &p.source,
            &p.destination,
            p.overwrite,
        ))
    }

    #[tool(description = "Delete a file.")]
    fn file_delete(&self, Parameters(p): Parameters<PathParam>) -> String {
        self.budget(crate::tools::manage::file_delete(&self.path_guard, &p.path))
    }

    #[tool(description = "Move or rename a file.")]
    fn file_move(&self, Parameters(p): Parameters<FileMoveParams>) -> String {
        self.budget(crate::tools::manage::file_move(
            &self.path_guard,
            &p.source,
            &p.destination,
            p.overwrite,
        ))
    }

    // ── Directory Operations ──

    #[tool(
        description = "List directory contents with metadata. Supports glob filtering, depth control, sorting, and .gitignore filtering."
    )]
    fn directory_list(&self, Parameters(p): Parameters<DirectoryListParams>) -> String {
        let opts = crate::tools::directory::DirectoryListOptions {
            depth: p.depth,
            globs: p.globs,
            show_hidden: p.show_hidden,
            sort_by: p.sort_by,
            respect_gitignore: self.config.search.respect_gitignore,
            show_ignored: p.show_ignored,
        };
        self.budget(crate::tools::directory::directory_list(
            &self.path_guard,
            &p.path,
            opts,
        ))
    }

    #[tool(
        description = "Generate an ASCII tree representation of a directory structure. Respects .gitignore by default."
    )]
    fn directory_tree(&self, Parameters(p): Parameters<DirectoryTreeParams>) -> String {
        let opts = crate::tools::directory::DirectoryTreeOptions {
            depth: p.depth,
            globs: p.globs,
            show_hidden: p.show_hidden,
            show_size: p.show_size,
            respect_gitignore: self.config.search.respect_gitignore,
            show_ignored: p.show_ignored,
        };
        self.budget(crate::tools::directory::directory_tree(
            &self.path_guard,
            &p.path,
            opts,
        ))
    }

    // ── Utility ──

    #[tool(
        description = "Compute a file checksum (SHA-256, MD5, or BLAKE3) without reading the file into context."
    )]
    fn file_checksum(&self, Parameters(p): Parameters<FileChecksumParams>) -> String {
        self.budget(crate::tools::utility::file_checksum(
            &self.path_guard,
            &p.path,
            p.algorithm,
        ))
    }

    // ── CSV Operations ──

    #[tool(
        description = "Get CSV file structure: column names, row count, delimiter detected. Does not load all data."
    )]
    fn csv_info(&self, Parameters(p): Parameters<CsvInfoParams>) -> String {
        self.budget(crate::tools::csv_ops::csv_info(
            &self.path_guard,
            &p.path,
            p.delimiter,
        ))
    }

    #[tool(
        description = "Read specific rows and/or columns from a CSV file. Never loads the entire file into context."
    )]
    fn csv_read(&self, Parameters(p): Parameters<CsvReadParams>) -> String {
        self.budget(crate::tools::csv_ops::csv_read(
            &self.path_guard,
            &p.path,
            p.columns,
            p.start_row,
            p.end_row,
            p.delimiter,
        ))
    }

    #[tool(
        description = "Filter CSV rows by column value. Operators: eq, neq, contains, gt, lt, gte, lte, regex. Avoids loading unneeded rows into context."
    )]
    fn csv_query(&self, Parameters(p): Parameters<CsvQueryParams>) -> String {
        let opts = crate::tools::csv_ops::CsvQueryOptions {
            columns: p.columns,
            max_rows: p.max_rows,
            delimiter: p.delimiter,
        };
        self.budget(crate::tools::csv_ops::csv_query(
            &self.path_guard,
            &p.path,
            &p.column,
            &p.operator,
            &p.value,
            opts,
        ))
    }

    #[tool(description = "Create a new CSV file or append rows to an existing one.")]
    fn csv_write(&self, Parameters(p): Parameters<CsvWriteParams>) -> String {
        self.budget(crate::tools::csv_ops::csv_write(
            &self.path_guard,
            &p.path,
            p.headers,
            p.rows,
            p.append,
            p.delimiter,
        ))
    }

    // ── Document Extraction ──

    #[tool(description = "Get PDF metadata (page count, file size) without extracting text.")]
    fn pdf_info(&self, Parameters(p): Parameters<PathParam>) -> String {
        self.budget(crate::tools::document::pdf_info(&self.path_guard, &p.path))
    }

    #[tool(
        description = "Extract text from a PDF file by page range. Returns text per page with page numbers."
    )]
    fn pdf_extract(&self, Parameters(p): Parameters<PdfExtractParams>) -> String {
        self.budget(crate::tools::document::pdf_extract_text(
            &self.path_guard,
            &p.path,
            p.start_page,
            p.end_page,
        ))
    }

    #[tool(
        description = "Extract text from a Word document (.docx). Supports pagination via offset/max_chars for large documents."
    )]
    fn docx_extract(&self, Parameters(p): Parameters<DocxExtractParams>) -> String {
        self.budget(crate::tools::document::docx_extract(
            &self.path_guard,
            &p.path,
            p.max_chars,
            p.offset,
        ))
    }

    #[tool(
        description = "PowerPoint overview: slide count and one row per slide (title, text and notes length, pictures). Use it to choose slides for pptx_extract."
    )]
    fn pptx_info(&self, Parameters(p): Parameters<PptxInfoParams>) -> String {
        self.compact_budget(crate::tools::pptx::pptx_info(
            &self.path_guard,
            &self.config,
            &p.path,
            p.start_slide,
            p.max_slides,
        ))
    }

    #[tool(
        description = "Text of PowerPoint slides. Pass a slide range and/or contains to fetch only what you need; returns what fits the response budget plus next_slide."
    )]
    fn pptx_extract(&self, Parameters(p): Parameters<PptxExtractParams>) -> String {
        let req = crate::tools::pptx::ExtractRequest {
            start_slide: p.start_slide,
            end_slide: p.end_slide,
            include_notes: p.include_notes,
            contains: p.contains,
        };
        self.compact_budget(crate::tools::pptx::pptx_extract(
            &self.path_guard,
            &self.config,
            &p.path,
            &req,
        ))
    }

    #[tool(
        description = "View one picture from a PowerPoint (name from pptx_extract). Same options as read_media_file."
    )]
    fn pptx_image(&self, Parameters(p): Parameters<PptxImageParams>) -> CallToolResult {
        self.media_result(crate::tools::pptx::pptx_image(
            &self.path_guard,
            &self.config,
            &p.path,
            &p.name,
            p.max_dimension,
            crate::tools::media::CropArgs {
                x: p.crop_x,
                y: p.crop_y,
                width: p.crop_width,
                height: p.crop_height,
            },
        ))
    }

    // ── Spreadsheet Operations ──

    #[tool(
        description = "Get spreadsheet structure: sheet names and dimensions. Supports .xlsx, .xlsb (.xls, .ods only if enabled)."
    )]
    fn xlsx_info(&self, Parameters(p): Parameters<XlsxInfoParams>) -> String {
        self.budget(crate::tools::spreadsheet::xlsx_info(
            &self.path_guard,
            &p.path,
        ))
    }

    #[tool(
        description = "Read cells from a spreadsheet sheet and range (Excel notation like \"B2:D10\"). Returns headers and data rows."
    )]
    fn xlsx_read(&self, Parameters(p): Parameters<XlsxReadParams>) -> String {
        self.budget(crate::tools::spreadsheet::xlsx_read(
            &self.path_guard,
            &p.path,
            p.sheet,
            p.range,
        ))
    }

    #[tool(
        description = "Search for values across a spreadsheet. Finds cells matching a pattern without loading the full sheet."
    )]
    fn xlsx_query(&self, Parameters(p): Parameters<XlsxQueryParams>) -> String {
        self.budget(crate::tools::spreadsheet::xlsx_query(
            &self.path_guard,
            &p.path,
            p.sheet,
            &p.pattern,
            p.is_regex,
            p.max_results,
        ))
    }

    // ── Backwards-Compatible Tools (default server names) ──

    #[tool(
        description = "Read the complete contents of a file. For large files or when you only need specific sections, prefer file_read_lines or file_head for better context efficiency."
    )]
    fn read_file(&self, Parameters(p): Parameters<PathParam>) -> String {
        self.budget(crate::tools::compat::read_file(
            &self.path_guard,
            &self.config,
            &p.path,
        ))
    }

    #[tool(
        description = "Read a text file with optional byte offset/length or head/tail line counts. For surgical reads, prefer file_read_lines."
    )]
    fn read_text_file(&self, Parameters(p): Parameters<ReadTextFileParams>) -> String {
        self.budget(crate::tools::compat::read_text_file(
            &self.path_guard,
            &self.config,
            &p.path,
            p.offset,
            p.length,
            p.head,
            p.tail,
        ))
    }

    #[tool(
        description = "View an image (PNG, JPEG, GIF, WebP, BMP; SVG as text). Cost grows with pixel area: start with the default or info_only, then crop_* to zoom into a region."
    )]
    fn read_media_file(&self, Parameters(p): Parameters<ReadMediaFileParams>) -> CallToolResult {
        self.media_result(crate::tools::compat::read_media_file(
            &self.path_guard,
            &self.config,
            &p.path,
            p.max_dimension,
            p.info_only,
            crate::tools::media::CropArgs {
                x: p.crop_x,
                y: p.crop_y,
                width: p.crop_width,
                height: p.crop_height,
            },
        ))
    }

    #[tool(
        description = "Read multiple files in a single call. Each path is validated independently; failures are reported per-file without blocking others."
    )]
    fn read_multiple_files(&self, Parameters(p): Parameters<ReadMultipleFilesParams>) -> String {
        self.budget(crate::tools::compat::read_multiple_files(
            &self.path_guard,
            &self.config,
            p.paths,
        ))
    }

    #[tool(
        description = "Create or overwrite a file. For context-efficient writes of large files, prefer file_write_chunked or file_write_stream."
    )]
    fn write_file(&self, Parameters(p): Parameters<WriteFileParams>) -> String {
        self.budget(crate::tools::compat::write_file(
            &self.path_guard,
            &p.path,
            &p.content,
        ))
    }

    #[tool(
        description = "Edit a file using oldText/newText pairs. Returns a unified diff. For surgical edits with more control, prefer file_batch_edit."
    )]
    fn edit_file(&self, Parameters(p): Parameters<EditFileParams>) -> String {
        self.budget(crate::tools::compat::edit_file(
            &self.path_guard,
            &self.config,
            &p.path,
            p.edits,
            p.dry_run,
        ))
    }

    #[tool(
        description = "Create a directory or nested directory structure. Idempotent — succeeds silently if already exists."
    )]
    fn create_directory(&self, Parameters(p): Parameters<PathParam>) -> String {
        self.budget(crate::tools::compat::create_directory(
            &self.path_guard,
            &p.path,
        ))
    }

    #[tool(
        description = "List directory entries as [FILE] or [DIR] prefixed names. For richer metadata, prefer directory_list."
    )]
    fn list_directory(&self, Parameters(p): Parameters<PathParam>) -> String {
        self.budget(crate::tools::compat::list_directory(
            &self.path_guard,
            &p.path,
        ))
    }

    #[tool(
        description = "List directory entries with file sizes. For richer metadata, prefer directory_list with sort_by."
    )]
    fn list_directory_with_sizes(&self, Parameters(p): Parameters<PathParam>) -> String {
        self.budget(crate::tools::compat::list_directory_with_sizes(
            &self.path_guard,
            &p.path,
        ))
    }

    #[tool(
        name = "directory_tree_compat",
        description = "Get a JSON tree structure of a directory. For ASCII tree output, use directory_tree."
    )]
    fn directory_tree_compat(
        &self,
        Parameters(p): Parameters<CompatDirectoryTreeParams>,
    ) -> String {
        self.budget(crate::tools::compat::directory_tree_json(
            &self.path_guard,
            &p.path,
            p.depth,
        ))
    }

    #[tool(description = "Move or rename a file. Overwrites destination by default.")]
    fn move_file(&self, Parameters(p): Parameters<MoveFileParams>) -> String {
        self.budget(crate::tools::compat::move_file(
            &self.path_guard,
            &p.source,
            &p.destination,
        ))
    }

    #[tool(
        description = "Search for files by glob pattern on filenames. This matches file names, not content. For content search, use file_search."
    )]
    fn search_files(&self, Parameters(p): Parameters<SearchFilesParams>) -> String {
        self.budget(crate::tools::compat::search_files(
            &self.path_guard,
            &p.path,
            &p.pattern,
            p.exclude_patterns,
            p.max_results,
            self.config.search.respect_gitignore,
            p.offset,
        ))
    }

    #[tool(
        description = "Get file metadata: size, timestamps, type, permissions. For richer metadata including encoding and line count, prefer file_info."
    )]
    fn get_file_info(&self, Parameters(p): Parameters<PathParam>) -> String {
        self.budget(crate::tools::compat::get_file_info(
            &self.path_guard,
            &p.path,
        ))
    }

    #[tool(description = "List the directories this server is allowed to access.")]
    fn list_allowed_directories(&self) -> String {
        let result = crate::tools::compat::list_allowed_directories(
            &self.config.security.allowed_directories,
        );
        let text = serde_json::to_string_pretty(&result).unwrap_or_else(|_| result.to_string());
        apply_response_budget(text, &self.config.response_budget)
    }
}

/// Length in bytes of `value` serialized as JSON, counted without building the
/// string: tool results can now carry a ~1 MB base64 image, and this runs on the
/// event path whenever the dashboard is watching. The image data itself is never
/// copied into the event (only this length is).
fn serialized_len<T: serde::Serialize>(value: &T) -> usize {
    struct Counter(usize);
    impl std::io::Write for Counter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut counter = Counter(0);
    let _ = serde_json::to_writer(&mut counter, value);
    counter.0
}

impl ServerHandler for SurgicalFsServer {
    fn get_info(&self) -> ServerInfo {
        ServerInfo::new(ServerCapabilities::builder().enable_tools().build())
            .with_instructions("SurgicalFS — high-performance filesystem MCP server. Provides surgical, token-efficient file operations, search, JSON/CSV/XLSX/PDF/DOCX/PPTX processing, image viewing, and context-aware write strategies.")
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, rmcp::ErrorData> {
        self.shared.activity.touch();
        let all_tools = self.tool_router.list_all();
        let enabled = self.shared.enabled_tools.read().unwrap();
        let filtered: Vec<_> = all_tools
            .into_iter()
            .filter(|t| enabled.contains(&*t.name))
            .collect();
        Ok(ListToolsResult {
            tools: filtered,
            meta: None,
            next_cursor: None,
        })
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        // Counts this call as in-flight until the guard drops, then stamps
        // activity — so the idle watchdog never reaps us mid-response.
        let _guard = self.shared.activity.in_flight_guard();

        // Concurrency limiter (DEC-DRAFT-I): reject immediately at capacity. This
        // bounds only tool execution — `/health`, `initialize`, and `tools/list`
        // stay responsive — and surfaces as a JSON-RPC error (HTTP 200 body),
        // consistent with the MCP error model (prompt §4.4 design note).
        let _permit = self.shared.concurrency.try_acquire().map_err(|_| {
            rmcp::ErrorData::new(
                rmcp::model::ErrorCode::INTERNAL_ERROR,
                "Server at capacity, try again later".to_string(),
                None,
            )
        })?;

        // Scope the read lock so it is released before the blocking dispatch
        // below — the lock is never held across `block_in_place`.
        {
            let enabled = self.shared.enabled_tools.read().unwrap();
            if !enabled.contains(&*request.name) {
                // Find which category this tool belongs to
                let name_str: &str = &request.name;
                let category = crate::config::ALL_TOOL_CATEGORIES
                    .iter()
                    .find(|cat| crate::config::tools_in_category(cat).contains(&name_str))
                    .unwrap_or(&"unknown");
                return Err(rmcp::ErrorData::new(
                    rmcp::model::ErrorCode::METHOD_NOT_FOUND,
                    format!(
                        "Tool '{}' is not enabled. Enable the '{}' category in surgicalfs.toml [tools] section.",
                        request.name, category
                    ),
                    None,
                ));
            }
        }

        let tool_name = request.name.to_string();
        // Build the redacted arg summary BEFORE `request` is moved into
        // `ToolCallContext::new`. `arguments` is `Option<JsonObject>`
        // (= `Option<serde_json::Map<String, Value>>`); `redact` never emits raw
        // content (DEC-DRAFT-N).
        let args_summary = crate::redact::summarize_args(&request.name, request.arguments.as_ref());
        let start = std::time::Instant::now();

        let tcc = ToolCallContext::new(self, request, context);
        let slow_call_timer = arm_slow_call_warning(&tool_name, SLOW_CALL_WARNING);
        // Tool bodies are synchronous blocking `std::fs` work (DEC-DRAFT-T,
        // refining DEC-DRAFT-O). Run them on a thread Tokio knows is blocking so
        // a slow/wedged syscall cannot starve the async workers (which would also
        // prevent any request-timeout layer from firing). `block_in_place` keeps
        // `&self` valid (no `'static` requirement) and requires the multi-thread
        // runtime that both transports use (`#[tokio::main]`).
        //
        // A panicking tool body is caught and returned as a JSON-RPC error. Left
        // uncaught it unwinds through the HTTP handler, hyper drops the connection,
        // and the tunnel reports "Bad Gateway" with nothing in the metrics or logs
        // (seen with pdf_extract on malformed PDFs).
        let result = tokio::task::block_in_place(|| {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                tokio::runtime::Handle::current().block_on(self.tool_router.call(tcc))
            }))
            .unwrap_or_else(|payload| {
                let msg = crate::tools::document::panic_message(&*payload);
                tracing::error!("Tool '{tool_name}' panicked: {msg}");
                Err(rmcp::ErrorData::new(
                    rmcp::model::ErrorCode::INTERNAL_ERROR,
                    format!("Tool '{tool_name}' failed with an internal error: {msg}"),
                    None,
                ))
            })
        });

        drop(slow_call_timer);

        // Metrics are always recorded. NOTE: `success` reflects the protocol-level
        // Result, not tool-level success — tool bodies return `String` and surface
        // their own errors as a *successful* CallToolResult whose JSON body carries
        // the error (see `budget()`), so `requests_errors` counts only protocol
        // failures (parse / not-enabled / at-capacity, which return earlier) and
        // reads ~0 in practice. A Stage 3 tool-error rate must come from response
        // content, not this counter.
        let duration = start.elapsed();
        let success = result.is_ok();
        self.shared.metrics.record_call(duration, success);

        // Event emission is best-effort and skipped when no subscriber is attached
        // (none until Stage 3) — this avoids Debug-formatting the (budget-capped,
        // up to ~32 KiB) response on the hot path only to drop the event.
        if self.shared.event_bus.receiver_count() > 0 {
            // Actual serialized JSON length (not Debug-format), matching what the
            // HTTP client receives and what the analytics path measures (Phase 2).
            let result_size = result.as_ref().map(serialized_len).unwrap_or(0);
            let _ = self
                .shared
                .event_bus
                .send(crate::shared::ActivityEvent::ToolCall {
                    tool: tool_name,
                    args_summary,
                    duration_ms: duration.as_millis() as u64,
                    result_size,
                    status: if success { "ok".into() } else { "error".into() },
                });
        }

        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::media::testutil as img;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sfs-server-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn server_for(dir: &std::path::Path) -> SurgicalFsServer {
        let dirs = vec![dir.to_string_lossy().to_string()];
        let cfg = Config::from_directories(dirs.clone()).unwrap();
        let guard = PathGuard::new(&dirs, false, 5_242_880).unwrap();
        SurgicalFsServer::new(cfg, guard)
    }

    /// The `#[tool]` router and the config's category table must list exactly the
    /// same tools — a tool in only one of them is invisible or un-toggleable.
    #[test]
    fn tool_router_matches_the_config_inventory() {
        let dir = temp_dir("inventory");
        let server = server_for(&dir);
        let mut routed: Vec<String> = server
            .tool_router
            .list_all()
            .into_iter()
            .map(|t| t.name.to_string())
            .collect();
        routed.sort();
        let mut configured = crate::config::all_tool_names();
        configured.sort();
        assert_eq!(routed, configured);
        assert_eq!(routed.len(), 50);
        for t in ["pptx_info", "pptx_extract", "pptx_image", "read_media_file"] {
            assert!(routed.contains(&t.to_string()), "{t} not registered");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The image and PowerPoint tools advertise their parameters in the tool schema,
    /// and keep descriptions short (they are sent to the model in every
    /// conversation).
    #[test]
    fn media_tool_schemas_expose_the_parameters_and_stay_short() {
        let dir = temp_dir("schema");
        let server = server_for(&dir);
        let tools = server.tool_router.list_all();
        let props = |name: &str| -> Vec<String> {
            let tool = tools.iter().find(|t| t.name == name).unwrap();
            let mut k: Vec<String> = tool.input_schema["properties"]
                .as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect();
            k.sort();
            k
        };
        let crop = ["crop_height", "crop_width", "crop_x", "crop_y"];
        let sorted = |mut v: Vec<&str>| -> Vec<String> {
            v.sort_unstable();
            v.into_iter().map(String::from).collect()
        };
        assert_eq!(
            props("read_media_file"),
            sorted([&["info_only", "max_dimension", "path"][..], &crop].concat())
        );
        assert_eq!(
            props("pptx_image"),
            sorted([&["max_dimension", "name", "path"][..], &crop].concat())
        );
        assert_eq!(
            props("pptx_info"),
            sorted(vec!["max_slides", "path", "start_slide"])
        );
        assert_eq!(
            props("pptx_extract"),
            sorted(vec![
                "contains",
                "end_slide",
                "include_notes",
                "path",
                "start_slide"
            ])
        );

        // Short descriptions.
        let mut total = 0;
        for name in ["read_media_file", "pptx_info", "pptx_extract", "pptx_image"] {
            let tool = tools.iter().find(|t| t.name == name).unwrap();
            let desc = tool.description.as_deref().unwrap_or("");
            assert!(
                (20..=200).contains(&desc.len()),
                "{name}: {} chars",
                desc.len()
            );
            total += desc.len();
            for (pname, p) in tool.input_schema["properties"].as_object().unwrap() {
                let d = p["description"].as_str().unwrap_or("");
                assert!(d.len() <= 70, "{name}.{pname}: {} chars: {d}", d.len());
                // Integer params carry no format/minimum noise in the listing.
                if p["type"] == serde_json::json!(["integer", "null"]) {
                    assert!(
                        p.get("format").is_none() && p.get("minimum").is_none(),
                        "{name}.{pname}: {p}"
                    );
                }
                total += d.len();
            }
        }
        assert!(total <= 1_200, "descriptions total {total} chars");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_slow_call_is_reported_once_and_a_finished_one_never() {
        let warned = |tool: &str| {
            SLOW_CALLS_WARNED
                .lock()
                .unwrap()
                .iter()
                .filter(|t| *t == tool)
                .count()
        };
        // Still running past the threshold: exactly one warning.
        let slow = arm_slow_call_warning("probe_slow_tool", std::time::Duration::from_millis(20));
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert_eq!(warned("probe_slow_tool"), 1);
        drop(slow);
        // Finished before the threshold: the timer is disarmed, no warning.
        let quick =
            arm_slow_call_warning("probe_quick_tool", std::time::Duration::from_millis(200));
        drop(quick);
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        assert_eq!(warned("probe_quick_tool"), 0);
    }

    /// `media_result` builds the MCP shape: metadata text first, then a real
    /// `{"type":"image","data":…,"mimeType":…}` block that bypasses the text budget.
    #[test]
    fn media_result_emits_text_then_a_real_image_block() {
        let dir = temp_dir("mediares");
        let mut server = server_for(&dir);
        // A text budget far smaller than the picture: the image must not be cut.
        server.config.response_budget.max_response_bytes = 400;
        let png = img::png(&img::noisy(64, 64)); // ~12 KB, base64 ~16 KB
        let path = dir.join("p.png");
        std::fs::write(&path, &png).unwrap();

        let result = server.media_result(crate::tools::compat::read_media_file(
            &server.path_guard,
            &server.config,
            &path.to_string_lossy(),
            None,
            None,
            crate::tools::media::CropArgs::default(),
        ));
        let v = serde_json::to_value(&result).unwrap();
        let content = v["content"].as_array().unwrap();
        assert_eq!(content.len(), 2, "{v}");
        assert_eq!(content[0]["type"], "text");
        let meta: serde_json::Value =
            serde_json::from_str(content[0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(meta["format"], "png");
        assert_eq!(meta["width"], 64);
        assert_eq!(content[1]["type"], "image");
        assert_eq!(content[1]["mimeType"], "image/png");
        let b64 = content[1]["data"].as_str().unwrap();
        assert!(
            b64.len() > 400,
            "the image bypasses the 400-byte text budget"
        );
        use base64::Engine;
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap();
        assert_eq!(decoded, png);
        assert_eq!(v["isError"], false);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn media_result_info_only_error_and_svg_shapes() {
        let dir = temp_dir("mediashapes");
        let server = server_for(&dir);
        let png = dir.join("a.png");
        std::fs::write(&png, img::png(&img::gradient(20, 10))).unwrap();

        // info_only: exactly one (text) block, no image.
        let r = server.media_result(crate::tools::compat::read_media_file(
            &server.path_guard,
            &server.config,
            &png.to_string_lossy(),
            None,
            Some(true),
            crate::tools::media::CropArgs::default(),
        ));
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["content"].as_array().unwrap().len(), 1);
        assert_eq!(v["content"][0]["type"], "text");

        // Error: structured error JSON as text (today's convention), no image.
        let r = server.media_result(crate::tools::compat::read_media_file(
            &server.path_guard,
            &server.config,
            &dir.join("missing.png").to_string_lossy(),
            None,
            None,
            crate::tools::media::CropArgs::default(),
        ));
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["content"].as_array().unwrap().len(), 1);
        let err: serde_json::Value =
            serde_json::from_str(v["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(err["code"], "FILE_NOT_FOUND");

        // SVG: budgeted text, no image block.
        let svg = dir.join("v.svg");
        std::fs::write(
            &svg,
            r#"<svg xmlns="http://www.w3.org/2000/svg"><g/></svg>"#,
        )
        .unwrap();
        let r = server.media_result(crate::tools::compat::read_media_file(
            &server.path_guard,
            &server.config,
            &svg.to_string_lossy(),
            None,
            None,
            crate::tools::media::CropArgs::default(),
        ));
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["content"].as_array().unwrap().len(), 1);
        assert!(v["content"][0]["text"].as_str().unwrap().contains("<svg"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn serialized_len_matches_to_string_without_allocating_it() {
        let value = serde_json::json!({"a": "x".repeat(1000), "b": [1, 2, 3], "c": "é"});
        assert_eq!(
            serialized_len(&value),
            serde_json::to_string(&value).unwrap().len()
        );
    }
}
