use anyhow::{Context, Result};
use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    pub security: SecurityConfig,
    #[serde(default)]
    pub search: SearchConfig,
    #[serde(default)]
    pub defaults: DefaultsConfig,
    #[serde(default)]
    pub response_budget: ResponseBudgetConfig,
    #[serde(default)]
    pub tools: ToolsConfig,
    #[serde(default)]
    pub runtime: RuntimeConfig,
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub logging: LoggingConfig,
    #[serde(default)]
    pub analytics: AnalyticsConfig,
    #[serde(default)]
    pub dashboard: DashboardConfig,
    #[serde(default)]
    pub oauth: OAuthConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SecurityConfig {
    pub allowed_directories: Vec<String>,
    #[serde(default)]
    pub follow_symlinks: bool,
    #[serde(default = "default_max_file_size")]
    pub max_file_size: u64,
    /// Size limit for the PDF tools. `None` = use `max_file_size`.
    #[serde(default)]
    pub max_pdf_file_size: Option<u64>,
    #[serde(default)]
    pub read_only: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SearchConfig {
    #[serde(default = "default_ripgrep_path")]
    pub ripgrep_path: String,
    #[serde(default = "default_max_results")]
    pub max_results: u32,
    #[serde(default = "default_context_lines")]
    pub default_context_lines: u32,
    #[serde(default = "default_respect_gitignore")]
    pub respect_gitignore: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DefaultsConfig {
    #[serde(default = "default_head_lines")]
    pub head_lines: u32,
    #[serde(default = "default_tail_lines")]
    pub tail_lines: u32,
    #[serde(default = "default_max_read_lines")]
    pub max_read_lines: u32,
    #[serde(default = "default_encoding")]
    pub encoding: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ResponseBudgetConfig {
    #[serde(default = "default_max_response_lines")]
    pub max_response_lines: u32,
    #[serde(default = "default_max_response_bytes")]
    pub max_response_bytes: u32,
    #[serde(default = "default_truncation_mode")]
    pub truncation_mode: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ToolsConfig {
    /// Which tool categories to enable. None = all enabled.
    pub enable: Option<Vec<String>>,
}

/// Process runtime / lifecycle settings.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct RuntimeConfig {
    /// Seconds of no tool activity after which the server self-exits (0 = never).
    ///
    /// Intended for the remote `supergateway` deployment, whose stateless mode
    /// spawns a child per request and cannot reap it (see `src/lifecycle.rs`).
    /// A non-zero value lets each orphaned child reap itself once idle, bounding
    /// the live process count. Leave 0 for local stdio clients (Claude Desktop,
    /// IDEs), where an idle pause is normal and stdin-EOF is the real shutdown.
    #[serde(default)]
    pub idle_timeout_secs: u64,
}

/// HTTP / network server settings (DOC-002 §2.2, §5).
///
/// Stage 1 wires `transport`, `bind`, and `auth_token` (the `/mcp` bearer);
/// Stage 2 wires `max_concurrent_requests` as the `SharedState::concurrency`
/// Semaphore (DEC-DRAFT-I — a Semaphore, NOT a tower layer; see prompt §4.4);
/// Stage 3 wires `control_bind` (the control-plane listener). `request_timeout_secs`
/// stays declared-but-unwired (deferred past Stage 2 — `tokio::time::timeout`
/// can't cancel blocking I/O in `block_in_place`).
#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    /// Transport: "stdio" (default) or "http". CLI `--transport` overrides this.
    #[serde(default = "default_transport")]
    pub transport: String,
    /// MCP data-plane bind address for HTTP transport. CLI `--bind` overrides this.
    #[serde(default = "default_bind")]
    pub bind: String,
    /// Control-plane bind address (Stage 3). Localhost-only operator surface,
    /// served by `run_http` on a second listener and copied into `ConfigSnapshot`.
    #[serde(default = "default_control_bind")]
    pub control_bind: String,
    /// Bearer token required on `/mcp` in HTTP mode. Empty = auth disabled.
    #[serde(default)]
    pub auth_token: String,
    /// Per-request timeout in seconds (Stage 2 placeholder; not yet wired).
    /// `allow(dead_code)`: consumed by the Stage 2 tower timeout layer (DEC-DRAFT-I).
    #[serde(default = "default_request_timeout_secs")]
    #[allow(dead_code)]
    pub request_timeout_secs: u64,
    /// Max concurrent in-flight tool calls (DEC-DRAFT-I). Wired in Stage 2 as the
    /// `SharedState::concurrency` Semaphore: `call_tool` `try_acquire`s a permit
    /// and returns a "Server at capacity" JSON-RPC error when exhausted. A value
    /// of 0 therefore rejects every tool call.
    #[serde(default = "default_max_concurrent_requests")]
    pub max_concurrent_requests: usize,
    /// OAuth 2.1 authorization-server surface on the data plane (`src/oauth/`).
    /// "off" (default) = no OAuth routes (discovery probes 404). "auto_approve" =
    /// serve discovery metadata + dynamic client registration + `/authorize` +
    /// `/token`, approving every authorization WITHOUT a login — exists only to
    /// satisfy the Claude.ai connector validator, which insists on OAuth even for
    /// open servers. It adds no protection: the edge IP allowlist stays the boundary.
    /// "full" = real OAuth: `/authorize` requires Google sign-in by an allowlisted
    /// account (`[oauth]` section) and `/mcp` requires a valid issued access token.
    /// The `surgicalfs-oauth.json` sidecar (dashboard) overrides this at boot.
    #[serde(default = "default_oauth_mode")]
    pub oauth_mode: String,
}

/// Structured-logging settings (DOC-002 §6.2). Added in Stage 2 (ACT-DRAFT-C).
/// `log_dir` empty = stderr only (backward compatible with every prior config).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct LoggingConfig {
    /// Directory for rolling daily JSON log files. Empty = no file logging.
    #[serde(default)]
    pub log_dir: String,

    /// Days to retain rotated log files (0 = unlimited). Wired in Phase 3: the
    /// maintenance timer (`run_http`) deletes `surgicalfs.log.*` files older than
    /// this on startup and every 5 minutes (`lifecycle::cleanup_old_log_files`).
    #[serde(default)]
    pub retention_days: u32,
}

/// Full-mode OAuth settings (`[oauth]`). Only read when `oauth_mode = "full"`.
/// The `surgicalfs-oauth.json` sidecar (written by the dashboard) overrides the
/// whole section at boot. `google_client_secret` is a secret: keep the TOML
/// ACL-restricted, or set it from the dashboard (sidecar, owner-only ACL).
#[derive(Clone, Default, Deserialize)]
pub struct OAuthConfig {
    /// Public origin the server is reached at, e.g. `https://mcp.example.com`
    /// (no path, no trailing slash). Used as the OAuth issuer and to derive the
    /// resource (`<issuer>/mcp`) and Google redirect URI
    /// (`<issuer>/oauth/google/callback`).
    #[serde(default)]
    pub issuer: String,
    /// Google Cloud "OAuth client ID" (type: Web application).
    #[serde(default)]
    pub google_client_id: String,
    /// Google Cloud OAuth client secret.
    #[serde(default)]
    pub google_client_secret: String,
    /// Google accounts allowed to authorize (verified email, case-insensitive).
    #[serde(default)]
    pub allowed_emails: Vec<String>,
}

/// Manual `Debug` so the client secret never reaches logs via `{:?}`.
impl std::fmt::Debug for OAuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthConfig")
            .field("issuer", &self.issuer)
            .field("google_client_id", &self.google_client_id)
            .field(
                "google_client_secret",
                &if self.google_client_secret.is_empty() {
                    ""
                } else {
                    "<redacted>"
                },
            )
            .field("allowed_emails", &self.allowed_emails)
            .finish()
    }
}

/// Dashboard display settings (Phase 3). Informational only — does not affect
/// routing or auth.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct DashboardConfig {
    /// Public tunnel URL, shown in the dashboard connection trace. Empty = not
    /// displayed.
    #[serde(default)]
    pub tunnel_url: String,
}

/// Analytics subsystem settings (Phase 2). All optional; the whole section
/// defaults to "disabled" (`log_dir` empty), in which case only in-memory
/// counters run and no JSONL files are written.
#[derive(Debug, Clone, Deserialize)]
pub struct AnalyticsConfig {
    /// Directory for daily JSONL analytics files. Empty = analytics logging
    /// disabled. When set, daily files are `surgicalfs-analytics-YYYY-MM-DD.jsonl`.
    #[serde(default)]
    pub log_dir: String,

    /// Days to retain analytics files. 0 = unlimited. Files older than this are
    /// deleted on startup and daily by the maintenance timer.
    #[serde(default = "default_analytics_retention")]
    pub retention_days: u32,

    /// Characters-per-token estimate for display. Default: 4.
    #[serde(default = "default_chars_per_token")]
    pub chars_per_token: f64,
}

impl Default for AnalyticsConfig {
    fn default() -> Self {
        Self {
            log_dir: String::new(),
            retention_days: default_analytics_retention(),
            chars_per_token: default_chars_per_token(),
        }
    }
}

fn default_analytics_retention() -> u32 {
    90
}
fn default_chars_per_token() -> f64 {
    4.0
}

/// All valid tool category names.
pub const ALL_TOOL_CATEGORIES: &[&str] = &[
    "inspect",
    "search",
    "mutate",
    "json",
    "csv",
    "document",
    "spreadsheet",
    "manage",
    "directory",
    "utility",
    "compat",
];

/// Map a tool category name to the tool function names it contains.
pub fn tools_in_category(category: &str) -> &[&str] {
    match category {
        "inspect" => &["file_info", "file_head", "file_tail", "file_read_lines"],
        "search" => &["file_search", "file_grep", "file_search_replace_preview"],
        "mutate" => &[
            "file_replace",
            "file_insert",
            "file_append",
            "file_patch_lines",
            "file_batch_edit",
        ],
        "json" => &["json_query", "json_mutate"],
        "csv" => &["csv_info", "csv_read", "csv_query", "csv_write"],
        "document" => &["pdf_info", "pdf_extract", "docx_extract"],
        "spreadsheet" => &["xlsx_info", "xlsx_read", "xlsx_query"],
        "manage" => &[
            "file_write",
            "file_write_chunked",
            "file_write_stream",
            "file_copy",
            "file_delete",
            "file_move",
        ],
        "directory" => &["directory_list", "directory_tree"],
        "utility" => &["file_checksum"],
        "compat" => &[
            "read_file",
            "read_text_file",
            "read_media_file",
            "read_multiple_files",
            "write_file",
            "edit_file",
            "create_directory",
            "list_directory",
            "list_directory_with_sizes",
            "directory_tree_compat",
            "move_file",
            "search_files",
            "get_file_info",
            "list_allowed_directories",
        ],
        _ => &[],
    }
}

/// Compute the set of enabled tool names from the config.
pub fn enabled_tool_names(config: &ToolsConfig) -> std::collections::HashSet<String> {
    let categories = match &config.enable {
        Some(cats) => cats.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
        None => ALL_TOOL_CATEGORIES.to_vec(),
    };
    let mut names = std::collections::HashSet::new();
    for cat in categories {
        for name in tools_in_category(cat) {
            names.insert(name.to_string());
        }
    }
    names
}

/// Names of tools that perform write/mutation operations (for read-only mode).
pub const WRITE_TOOL_NAMES: &[&str] = &[
    "file_replace",
    "file_insert",
    "file_append",
    "file_patch_lines",
    "file_batch_edit",
    "file_write",
    "file_write_chunked",
    "file_write_stream",
    "file_copy",
    "file_delete",
    "file_move",
    "json_mutate",
    "csv_write",
    "write_file",
    "edit_file",
    "create_directory",
    "move_file",
];

// Default value functions
fn default_max_file_size() -> u64 {
    5_242_880
}
fn default_ripgrep_path() -> String {
    "auto".into()
}
fn default_max_results() -> u32 {
    100
}
fn default_context_lines() -> u32 {
    2
}
fn default_respect_gitignore() -> bool {
    true
}
fn default_head_lines() -> u32 {
    50
}
fn default_tail_lines() -> u32 {
    50
}
fn default_max_read_lines() -> u32 {
    500
}
fn default_encoding() -> String {
    "auto".into()
}
fn default_max_response_lines() -> u32 {
    200
}
fn default_max_response_bytes() -> u32 {
    32_768
}
fn default_truncation_mode() -> String {
    "smart".into()
}
fn default_transport() -> String {
    "stdio".into()
}
fn default_bind() -> String {
    "127.0.0.1:8787".into()
}
fn default_control_bind() -> String {
    "127.0.0.1:9787".into()
}
fn default_request_timeout_secs() -> u64 {
    120
}
fn default_max_concurrent_requests() -> usize {
    10
}

fn default_oauth_mode() -> String {
    "off".to_string()
}

/// Accepted `[server] oauth_mode` values.
pub const OAUTH_MODES: &[&str] = &["off", "auto_approve", "full"];

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            transport: default_transport(),
            bind: default_bind(),
            control_bind: default_control_bind(),
            auth_token: String::new(),
            request_timeout_secs: default_request_timeout_secs(),
            max_concurrent_requests: default_max_concurrent_requests(),
            oauth_mode: default_oauth_mode(),
        }
    }
}

impl Default for SearchConfig {
    fn default() -> Self {
        Self {
            ripgrep_path: default_ripgrep_path(),
            max_results: default_max_results(),
            default_context_lines: default_context_lines(),
            respect_gitignore: default_respect_gitignore(),
        }
    }
}

impl Default for DefaultsConfig {
    fn default() -> Self {
        Self {
            head_lines: default_head_lines(),
            tail_lines: default_tail_lines(),
            max_read_lines: default_max_read_lines(),
            encoding: default_encoding(),
        }
    }
}

impl Default for ResponseBudgetConfig {
    fn default() -> Self {
        Self {
            max_response_lines: default_max_response_lines(),
            max_response_bytes: default_max_response_bytes(),
            truncation_mode: default_truncation_mode(),
        }
    }
}

impl Config {
    /// Load config from a TOML file path.
    pub fn load(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read config file: {}", path.display()))?;
        let config: Config =
            toml::from_str(&content).with_context(|| "Failed to parse config TOML")?;
        if config.security.allowed_directories.is_empty() {
            anyhow::bail!("Config must specify at least one allowed_directory");
        }
        if !OAUTH_MODES.contains(&config.server.oauth_mode.as_str()) {
            anyhow::bail!(
                "Unknown server.oauth_mode '{}'. Valid values: {:?}",
                config.server.oauth_mode,
                OAUTH_MODES
            );
        }
        // Validate tool category names if specified
        if let Some(ref categories) = config.tools.enable {
            if categories.is_empty() {
                anyhow::bail!(
                    "tools.enable cannot be empty (all tools would be disabled). \
                     Remove the 'enable' key to enable all categories."
                );
            }
            for cat in categories {
                if !ALL_TOOL_CATEGORIES.contains(&cat.as_str()) {
                    anyhow::bail!(
                        "Unknown tool category '{}' in tools.enable. Valid categories: {:?}",
                        cat,
                        ALL_TOOL_CATEGORIES
                    );
                }
            }
        }
        Ok(config)
    }

    /// Create a config from positional directory arguments (fallback mode).
    pub fn from_directories(dirs: Vec<String>) -> Result<Self> {
        if dirs.is_empty() {
            anyhow::bail!(
                "No config file or directories specified. Use --config <path> or pass directory paths."
            );
        }
        Ok(Self {
            security: SecurityConfig {
                allowed_directories: dirs,
                follow_symlinks: false,
                max_file_size: default_max_file_size(),
                max_pdf_file_size: None,
                read_only: false,
            },
            search: SearchConfig::default(),
            defaults: DefaultsConfig::default(),
            response_budget: ResponseBudgetConfig::default(),
            tools: ToolsConfig::default(),
            runtime: RuntimeConfig::default(),
            server: ServerConfig::default(),
            logging: LoggingConfig::default(),
            analytics: AnalyticsConfig::default(),
            dashboard: DashboardConfig::default(),
            oauth: OAuthConfig::default(),
        })
    }

    /// Try to find config in default locations.
    pub fn find_default() -> Option<PathBuf> {
        // Next to executable
        if let Ok(exe) = std::env::current_exe() {
            let beside_exe = exe.parent().map(|p| p.join("surgicalfs.toml"));
            if let Some(p) = beside_exe {
                if p.exists() {
                    return Some(p);
                }
            }
        }
        // %APPDATA%/surgicalfs-mcp/config.toml
        if let Some(config_dir) = dirs::config_dir() {
            let appdata_config = config_dir.join("surgicalfs-mcp").join("config.toml");
            if appdata_config.exists() {
                return Some(appdata_config);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_from_directories() {
        let config =
            Config::from_directories(vec!["C:\\Users\\Test".into()]).expect("should create config");
        assert_eq!(config.security.allowed_directories.len(), 1);
        assert_eq!(config.defaults.head_lines, 50);
        assert_eq!(config.response_budget.max_response_lines, 200);
        // Fallback construction must include [server] defaults (stdio).
        assert_eq!(config.server.transport, "stdio");
    }

    #[test]
    fn test_from_empty_directories_fails() {
        assert!(Config::from_directories(vec![]).is_err());
    }

    #[test]
    fn test_parse_toml() {
        let toml_str = r#"
[security]
allowed_directories = ["C:\\Test"]
follow_symlinks = true
max_file_size = 1000000

[search]
max_results = 50

[defaults]
head_lines = 100
"#;
        let config: Config = toml::from_str(toml_str).unwrap();
        assert!(config.security.follow_symlinks);
        assert_eq!(config.security.max_file_size, 1_000_000);
        assert_eq!(config.security.max_pdf_file_size, None); // default: use max_file_size
        assert_eq!(config.search.max_results, 50);
        assert_eq!(config.defaults.head_lines, 100);
        assert_eq!(config.defaults.tail_lines, 50); // default
        assert_eq!(config.runtime.idle_timeout_secs, 0); // default: idle-reap off
    }

    #[test]
    fn test_max_pdf_file_size_parses() {
        let toml_str = r#"
[security]
allowed_directories = ["C:\\Test"]
max_file_size = 20_971_520
max_pdf_file_size = 41_943_040
"#;
        let config: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(config.security.max_file_size, 20_971_520);
        assert_eq!(config.security.max_pdf_file_size, Some(41_943_040));
    }

    #[test]
    fn test_runtime_idle_timeout_parses() {
        let toml_str = r#"
[security]
allowed_directories = ["C:\\Test"]

[runtime]
idle_timeout_secs = 30
"#;
        let config: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(config.runtime.idle_timeout_secs, 30);
    }

    #[test]
    fn test_server_config_defaults_when_absent() {
        // A config without a [server] section must parse and fall back to
        // defaults — backward compatibility for every pre-v0.5.0 config file.
        let toml_str = r#"
[security]
allowed_directories = ["C:\\Test"]
"#;
        let config: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(config.server.transport, "stdio");
        assert_eq!(config.server.bind, "127.0.0.1:8787");
        assert_eq!(config.server.control_bind, "127.0.0.1:9787");
        assert!(config.server.auth_token.is_empty());
        assert_eq!(config.server.request_timeout_secs, 120);
        assert_eq!(config.server.max_concurrent_requests, 10);
    }

    #[test]
    fn test_server_config_parsed() {
        let toml_str = r#"
[security]
allowed_directories = ["C:\\Test"]

[server]
transport = "http"
bind = "0.0.0.0:9999"
auth_token = "s3cret"
request_timeout_secs = 60
max_concurrent_requests = 5
"#;
        let config: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(config.server.transport, "http");
        assert_eq!(config.server.bind, "0.0.0.0:9999");
        assert_eq!(config.server.auth_token, "s3cret");
        assert_eq!(config.server.request_timeout_secs, 60);
        assert_eq!(config.server.max_concurrent_requests, 5);
        // A field omitted within a present [server] table still defaults.
        assert_eq!(config.server.control_bind, "127.0.0.1:9787");
    }

    #[test]
    fn test_analytics_defaults_and_parse() {
        // Absent section → disabled, default ratio and retention.
        let c1: Config =
            toml::from_str("[security]\nallowed_directories = [\"C:\\\\T\"]\n").unwrap();
        assert!(c1.analytics.log_dir.is_empty());
        assert_eq!(c1.analytics.retention_days, 90);
        assert_eq!(c1.analytics.chars_per_token, 4.0);

        // Present section parses.
        let toml_str = r#"
[security]
allowed_directories = ["C:\\T"]

[analytics]
log_dir = "C:\\logs\\analytics"
retention_days = 30
chars_per_token = 3.5
"#;
        let c2: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(c2.analytics.log_dir, "C:\\logs\\analytics");
        assert_eq!(c2.analytics.retention_days, 30);
        assert_eq!(c2.analytics.chars_per_token, 3.5);
    }
}
