//! Shared, process-wide server state (DEC-DRAFT-L). One `Arc<SharedState>` is
//! built at startup and held by the server — and, in HTTP mode, by the metrics
//! sampler. It centralizes the live tool set, the activity tracker, metrics, the
//! concurrency limiter, the event bus, and a frozen config snapshot, so the data
//! plane (`call_tool`) and the Stage 3 control plane read a single source.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Instant;
use tokio::sync::{broadcast, watch, Mutex, Semaphore};

use crate::analytics::AnalyticsStore;
use crate::config::Config;
use crate::lifecycle::ActivityTracker;
use crate::metrics::MetricsRegistry;
use crate::pathguard::SizeLimits;
use crate::search_backend::SearchBackend;

/// Why the HTTP server is shutting down. Carried by the `run_http` watch channel
/// (`Option<ShutdownReason>`, where `None` = running) so the post-join exit code
/// can distinguish an operator-requested restart from a stop or Ctrl+C:
/// `Restart` → exit 1 (Shawl's `--restart-if-not 0` restarts), everything else
/// → exit 0 (no restart). Only the HTTP path uses this; stdio never touches it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ShutdownReason {
    /// Ctrl+C / SIGINT — graceful drain, no automatic restart (exit 0).
    CtrlC,
    /// Operator clicked "Restart" (`POST /admin/server`) — exit 1 so Shawl
    /// restarts the service automatically.
    Restart,
    /// Operator clicked "Stop" (`POST /admin/server`) — exit 0 so Shawl does NOT
    /// restart; a manual `sc.exe start` is required.
    Stop,
}

pub struct SharedState {
    /// Mutable tool set — `RwLock` for live toggling (Stage 4). The read lock is
    /// held only briefly in `list_tools`/`call_tool` (`HashSet::contains` is O(1)).
    pub enabled_tools: RwLock<HashSet<String>>,

    /// Immutable after startup. Read-only always wins over toggles: write tools
    /// are stripped at construction AND re-stripped by the Stage 4 toggle API
    /// (`POST /admin/tools`), which reads this flag to stay authoritative.
    pub read_only: bool,

    /// Shared activity tracker — `call_tool`'s in-flight guard and `list_tools`'s
    /// touch, plus the idle watchdog in stdio mode.
    pub activity: Arc<ActivityTracker>,

    /// Lock-free counters and latency histogram.
    pub metrics: MetricsRegistry,

    /// SSE event source. Subscribers are added in Stage 3; until then `send`
    /// returns `Err(NoSubscribers)` and the event is dropped (intended).
    pub event_bus: broadcast::Sender<ActivityEvent>,

    /// Concurrency limiter. `try_acquire` in `call_tool` rejects at capacity.
    pub concurrency: Semaphore,

    /// Frozen config subset for the control plane (`/health`, `/ready`,
    /// `/metrics`). Read by `control.rs`.
    pub config_snapshot: ConfigSnapshot,

    /// Search backend — detected once at startup, shared by every server clone.
    pub search_backend: Arc<SearchBackend>,

    /// Sidecar state-file path for tool-toggle persistence (Stage 4, DEC-DRAFT-C).
    /// Derived from the config source path; `None` when that is unknown (stdio /
    /// directory-argument mode), in which case toggles are ephemeral.
    pub state_file_path: Option<PathBuf>,

    /// Serializes `POST /admin/tools` (Stage 4 review fix): held across the
    /// in-memory commit AND the sidecar file write so two concurrent toggles can't
    /// collide on the temp file or invert the persisted-vs-live order.
    pub sidecar_lock: Mutex<()>,

    /// Tool-name → description map for the whole tool surface (every tool,
    /// enabled or not). Initialized empty in `new()` and populated ONCE in
    /// `run_http` from the server's compiled `#[tool(description = …)]` metadata
    /// after the server is built (it is constructed before the server, so the
    /// descriptions can't be wired at construction time). Read by the control
    /// plane's `GET /admin/tools`. `RwLock` only for that one-time post-build write.
    pub tool_descriptions: RwLock<HashMap<String, String>>,

    /// Shutdown signal sender (HTTP mode only). `Some` in the HTTP path so the
    /// control plane's `POST /admin/server` can trigger a graceful shutdown with a
    /// reason; `None` in stdio/legacy/test paths, which never use it. `None` carried
    /// by the channel means "running"; a `Some(reason)` is the shutdown trigger.
    pub shutdown_tx: Option<watch::Sender<Option<ShutdownReason>>>,

    /// Analytics subsystem (Phase 2): per-tool/per-repo byte accounting,
    /// presentation-vs-content split, and the daily JSONL audit log. Recorded into
    /// only from the HTTP handler (`handler.rs`); inert under stdio.
    pub analytics: AnalyticsStore,

    /// Live file-size limits. `run_http` hands this `Arc` to the `PathGuard`
    /// (`with_size_limits`), so `POST /admin/limits` changes take effect on the
    /// next tool call. Seeded from the TOML, then overlaid by the limits sidecar.
    pub size_limits: Arc<SizeLimits>,

    /// `surgicalfs-limits.json` path, derived like `state_file_path`; `None` when
    /// the config source is unknown (limit changes are then live-only).
    pub limits_file_path: Option<PathBuf>,

    /// Serializes `POST /admin/limits` across the sidecar write AND the live store,
    /// so concurrent changes can't leave the file and the atomics disagreeing.
    pub limits_lock: Mutex<()>,

    /// OAuth runtime (mode/settings the server booted with, plus the full-mode
    /// state for dashboard stats and "sign out all clients"). Set once by
    /// `run_http`; unset under stdio.
    pub oauth: std::sync::OnceLock<crate::oauth::Runtime>,

    /// What this start made of the allowed folders (0.7.3, part B): where the list
    /// came from, the config's own list, what the dashboard's file held, and the
    /// entries left out. Set once by `run_http` (before the control port is bound);
    /// unset in tests and under stdio, where `/admin/folders` then reports the
    /// config's list as it was. Read by `GET /admin/folders`.
    pub folders: std::sync::OnceLock<crate::folders::StartFacts>,

    /// Serializes `POST /admin/folders` `save` and `config` across the check, the
    /// file write and the answer, so two changes cannot interleave.
    pub folders_lock: Mutex<()>,

    /// At most this many folder listings (`GET /admin/folders/list`) run at once;
    /// one more is answered 429. A listing is disk work on a blocking thread, and a
    /// folder that hangs (a dead network mount on Linux) holds its thread for good.
    pub folders_list_gate: Arc<Semaphore>,
}

/// How many folder listings run at once (see `SharedState::folders_list_gate`).
pub const FOLDER_LISTINGS_AT_ONCE: usize = 2;

impl SharedState {
    /// Build the shared state. `source_path` is the filesystem path the config was
    /// loaded from (for the control plane's `/ready` `config_source`); `None` in
    /// stdio/legacy/directory-argument paths where it is unknown or irrelevant.
    /// `shutdown_tx` is the HTTP-path shutdown signal sender (`Some` only in
    /// `run_http`); stdio/legacy/test paths pass `None`.
    pub fn new(
        config: &Config,
        source_path: Option<PathBuf>,
        shutdown_tx: Option<watch::Sender<Option<ShutdownReason>>>,
    ) -> Self {
        // Tool-set construction (incl. read-only stripping) lives here so the
        // server's `new()`/`new_with_shared()` stay thin and both transports
        // build the same set.
        let mut enabled_tools = crate::config::enabled_tool_names(&config.tools);

        // Sidecar path derived from the config source path (Stage 4).
        let state_file_path = source_path
            .as_ref()
            .map(|p| crate::state::sidecar_path(Some(p.as_path())));

        // Overlay the sidecar (runtime state) over the TOML defaults if present
        // (DEC-DRAFT-C: TOML = boot default, sidecar = runtime overlay). A corrupt
        // sidecar is logged and ignored — never abort startup. Deliberate reset is
        // "delete the sidecar".
        if let Some(ref sfp) = state_file_path {
            match crate::state::read_sidecar(sfp) {
                Ok(Some(sidecar)) => {
                    let sidecar_tools = sidecar.enabled_set();
                    if sidecar_tools.is_empty() {
                        tracing::warn!(
                            "Sidecar at {} enables ZERO tools — the server will expose none. \
                             Delete it to reset to the config defaults.",
                            sfp.display()
                        );
                    }
                    tracing::info!(
                        "Loaded sidecar tool state from {} ({} tools)",
                        sfp.display(),
                        sidecar_tools.len()
                    );
                    // A tool the sidecar has never heard of (added by an upgrade) takes
                    // its config default instead of booting disabled: a sidecar only
                    // lists what is ENABLED, so absence alone cannot tell "new" from
                    // "switched off" — `known_tools` can. Legacy (v1) sidecars are
                    // treated as knowing every pre-v0.7 tool. The operator's intent
                    // for the category wins: if every known tool of the new tool's
                    // category is off, the new one stays off too.
                    let (merged, added) = sidecar.overlay(&enabled_tools);
                    for t in &added {
                        tracing::info!(
                            "Tool '{t}' is new since the sidecar was written; enabling it per the config default"
                        );
                    }
                    enabled_tools = merged;
                }
                Ok(None) => {
                    tracing::debug!("No sidecar tool state at {}", sfp.display());
                }
                Err(e) => {
                    tracing::warn!("Ignoring corrupt sidecar: {e}");
                }
            }
        }

        let read_only = config.security.read_only;

        // Read-only is applied AFTER the sidecar overlay — read-only always wins.
        if read_only {
            for name in crate::config::WRITE_TOOL_NAMES {
                enabled_tools.remove(*name);
            }
            tracing::info!("Read-only mode: write tools disabled");
        }

        tracing::info!(
            "Enabled tools: {} of {} total",
            enabled_tools.len(),
            crate::config::ALL_TOOL_CATEGORIES
                .iter()
                .flat_map(|c| crate::config::tools_in_category(c))
                .count()
        );

        // File-size limits: TOML values, overlaid by the limits sidecar if present
        // and valid (a corrupt / out-of-range sidecar is logged and ignored).
        let size_limits = Arc::new(SizeLimits::new(
            config.security.max_file_size,
            config.security.max_pdf_file_size,
            config.security.max_image_file_size,
            config.security.max_pptx_file_size,
        ));
        let limits_file_path = source_path
            .as_ref()
            .map(|p| crate::state::limits_sidecar_path(Some(p.as_path())));
        if let Some(ref lfp) = limits_file_path {
            match crate::state::read_limits_sidecar(lfp) {
                Ok(Some(sc)) => {
                    // Image / deck keys a pre-v0.7 sidecar never recorded (`None`) keep
                    // their TOML value; `null` (`Some(None)`) means "follow max_file_size".
                    let image = sc
                        .max_image_file_size
                        .unwrap_or(config.security.max_image_file_size);
                    let pptx = sc
                        .max_pptx_file_size
                        .unwrap_or(config.security.max_pptx_file_size);
                    size_limits.set(sc.max_file_size, sc.max_pdf_file_size, image, pptx);
                    tracing::info!(
                        "Loaded size limits from {} (max_file_size={}, max_pdf_file_size={:?}, \
                         max_image_file_size={:?}, max_pptx_file_size={:?})",
                        lfp.display(),
                        sc.max_file_size,
                        sc.max_pdf_file_size,
                        image,
                        pptx
                    );
                }
                Ok(None) => {}
                Err(e) => tracing::warn!("Ignoring limits sidecar: {e}"),
            }
        }

        // 256 buffered events; with no subscribers, sends are dropped (intended).
        let (event_tx, _) = broadcast::channel(256);

        Self {
            enabled_tools: RwLock::new(enabled_tools),
            read_only,
            activity: ActivityTracker::new(),
            metrics: MetricsRegistry::new(),
            event_bus: event_tx,
            concurrency: Semaphore::new(config.server.max_concurrent_requests),
            config_snapshot: ConfigSnapshot::from_config(config, source_path),
            search_backend: Arc::new(SearchBackend::detect(&config.search.ripgrep_path)),
            state_file_path,
            sidecar_lock: Mutex::new(()),
            tool_descriptions: RwLock::new(HashMap::new()),
            shutdown_tx,
            analytics: AnalyticsStore::new(&config.analytics, &config.security.allowed_directories),
            size_limits,
            limits_file_path,
            limits_lock: Mutex::new(()),
            oauth: std::sync::OnceLock::new(),
            folders: std::sync::OnceLock::new(),
            folders_lock: Mutex::new(()),
            folders_list_gate: Arc::new(Semaphore::new(FOLDER_LISTINGS_AT_ONCE)),
        }
    }
}

/// Frozen config subset for the control plane (Stage 3). Populated at startup;
/// every field is read by `control.rs` (`/health`, `/ready`, `/metrics`).
pub struct ConfigSnapshot {
    pub config_source: Option<PathBuf>,
    pub allowed_directories: Vec<String>,
    pub read_only: bool,
    pub mcp_bind: String,
    pub control_bind: String,
    pub auth_enabled: bool,
    /// Rolling-JSON log directory (`[logging] log_dir`), or empty when file logging
    /// is off. Surfaced by `/ready` so the dashboard recovery panel can point an
    /// operator at the logs (Phase 1, §6.2). Phase 3 also drives `/logs`.
    pub log_dir: String,
    /// Tracing-log retention in days (`[logging] retention_days`, 0 = unlimited).
    /// Reported by `/ready`/`/logs` (Phase 3).
    pub retention_days: u32,
    /// Public tunnel URL (`[dashboard] tunnel_url`), empty when unset. Shown in the
    /// dashboard connection trace (Phase 3).
    pub tunnel_url: String,
    pub version: &'static str,
    /// Configured concurrency ceiling (the `concurrency` Semaphore's initial
    /// permits). Used by `/metrics` to report `in_flight` = max − available.
    pub max_concurrent_requests: usize,
    /// Process start instant — set when `SharedState` is built. `/health` reports
    /// `uptime_secs` as its elapsed time.
    pub start_time: Instant,
    /// TOML `[security]` size limits (the boot defaults that `POST /admin/limits`
    /// `reset` restores). The LIVE values are in `SharedState::size_limits`.
    pub max_file_size: u64,
    pub max_pdf_file_size: Option<u64>,
    pub max_image_file_size: Option<u64>,
    pub max_pptx_file_size: Option<u64>,
}

impl ConfigSnapshot {
    pub fn from_config(config: &Config, source_path: Option<PathBuf>) -> Self {
        Self {
            config_source: source_path,
            allowed_directories: config.security.allowed_directories.clone(),
            read_only: config.security.read_only,
            mcp_bind: config.server.bind.clone(),
            control_bind: config.server.control_bind.clone(),
            auth_enabled: !config.server.auth_token.is_empty(),
            log_dir: config.logging.log_dir.clone(),
            retention_days: config.logging.retention_days,
            tunnel_url: config.dashboard.tunnel_url.clone(),
            version: env!("CARGO_PKG_VERSION"),
            max_concurrent_requests: config.server.max_concurrent_requests,
            start_time: Instant::now(),
            max_file_size: config.security.max_file_size,
            max_pdf_file_size: config.security.max_pdf_file_size,
            max_image_file_size: config.security.max_image_file_size,
            max_pptx_file_size: config.security.max_pptx_file_size,
        }
    }
}

/// Events emitted by the server for the `/events` SSE stream (Stage 3).
///
/// Serialized to JSON for the SSE `data:` payload. Internally tagged with `kind`
/// (`"tool_call"` / `"health"`) so the dashboard can read fields directly without
/// unwrapping a variant name; the SSE `event:` type mirrors that tag. `ToolCall`
/// is emitted by `call_tool`; `Health` by the process-metrics sampler — both
/// only when a subscriber is attached.
#[derive(Clone, Debug, serde::Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ActivityEvent {
    ToolCall {
        tool: String,
        /// Redacted, allowlisted arg summary (DEC-DRAFT-N) — never raw content.
        args_summary: String,
        duration_ms: u64,
        result_size: usize,
        status: String,
    },
    /// Periodic health snapshot — emitted by the process-metrics sampler.
    Health {
        rss_bytes: u64,
        handle_count: u32,
        in_flight: u32,
    },
    /// A control-plane tool toggle (Stage 4) — fanned out so the dashboard can
    /// refresh its tool panel live instead of polling. Serializes with
    /// `kind: "tool_toggle"`.
    ToolToggle {
        action: String,
        targets: Vec<String>,
        enabled_count: usize,
        total_count: usize,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_call_serializes_with_kind_tag() {
        let ev = ActivityEvent::ToolCall {
            tool: "file_read_lines".into(),
            args_summary: "path:main.rs, start_line:1".into(),
            duration_ms: 7,
            result_size: 1234,
            status: "ok".into(),
        };
        let v: serde_json::Value = serde_json::to_value(&ev).unwrap();
        assert_eq!(v["kind"], "tool_call");
        assert_eq!(v["tool"], "file_read_lines");
        assert_eq!(v["args_summary"], "path:main.rs, start_line:1");
        assert_eq!(v["duration_ms"], 7);
        assert_eq!(v["result_size"], 1234);
        assert_eq!(v["status"], "ok");
    }

    #[test]
    fn health_serializes_with_kind_tag() {
        let ev = ActivityEvent::Health {
            rss_bytes: 42_000,
            handle_count: 321,
            in_flight: 2,
        };
        let v: serde_json::Value = serde_json::to_value(&ev).unwrap();
        assert_eq!(v["kind"], "health");
        assert_eq!(v["rss_bytes"], 42_000);
        assert_eq!(v["handle_count"], 321);
        assert_eq!(v["in_flight"], 2);
    }

    /// End-to-end of the `/events` security contract: the redacted summary that
    /// `call_tool` builds, pushed through the broadcast bus and serialized exactly
    /// as the SSE handler does, must show the path basename and a byte count — and
    /// must NEVER carry the raw content or the directory portion of the path.
    #[tokio::test(flavor = "multi_thread")]
    async fn tool_call_event_through_bus_leaks_no_content() {
        let tmp = std::env::temp_dir().to_string_lossy().to_string();
        let cfg = Config::from_directories(vec![tmp]).unwrap();
        let shared = SharedState::new(&cfg, None, None);
        let mut rx = shared.event_bus.subscribe();

        // Mirror call_tool's emission path with a content-bearing write.
        let args = serde_json::json!({
            "path": "C:\\Users\\victim\\secret\\creds.txt",
            "content": "SUPER SECRET VALUE"
        });
        let summary = crate::redact::summarize_args("file_write", args.as_object());
        shared
            .event_bus
            .send(ActivityEvent::ToolCall {
                tool: "file_write".into(),
                args_summary: summary,
                duration_ms: 3,
                result_size: 40,
                status: "ok".into(),
            })
            .expect("send should succeed with a live subscriber");

        let ev = rx.recv().await.expect("event should arrive");
        let json = serde_json::to_string(&ev).unwrap();

        assert!(json.contains("\"kind\":\"tool_call\""), "json: {json}");
        assert!(json.contains("path:creds.txt"), "basename missing: {json}");
        assert!(
            json.contains("content:<18 bytes>"),
            "content size missing: {json}"
        );
        // The two things that must never leak onto the wire:
        assert!(
            !json.contains("SUPER SECRET VALUE"),
            "raw content leaked: {json}"
        );
        assert!(!json.contains("victim"), "path dir leaked: {json}");
    }

    #[test]
    fn tool_toggle_serializes_with_kind_tag() {
        let ev = ActivityEvent::ToolToggle {
            action: "disable".into(),
            targets: vec!["compat".into()],
            enabled_count: 33,
            total_count: 47,
        };
        let v: serde_json::Value = serde_json::to_value(&ev).unwrap();
        assert_eq!(v["kind"], "tool_toggle");
        assert_eq!(v["action"], "disable");
        assert_eq!(v["targets"][0], "compat");
        assert_eq!(v["enabled_count"], 33);
        assert_eq!(v["total_count"], 47);
    }

    #[test]
    fn shutdown_reason_enum_values() {
        // Each variant is distinct — the exit-code mapping in `run_http` relies on
        // `Restart` being separable from `Stop` and `CtrlC`.
        assert_ne!(ShutdownReason::Restart, ShutdownReason::Stop);
        assert_ne!(ShutdownReason::Restart, ShutdownReason::CtrlC);
        assert_ne!(ShutdownReason::Stop, ShutdownReason::CtrlC);
        // Copy + PartialEq round-trip (used via `*watch_sender.borrow()`).
        let r = ShutdownReason::Restart;
        let copy = r;
        assert_eq!(r, copy);
    }

    /// Build a config whose source path is `dir/surgicalfs.toml` (so the sidecar
    /// resolves to `dir/surgicalfs-state.json`), allowing one allowed directory.
    fn cfg_with_source(dir: &std::path::Path) -> (Config, PathBuf) {
        let cfg = Config::from_directories(vec![dir.to_string_lossy().to_string()]).unwrap();
        (cfg, dir.join("surgicalfs.toml"))
    }

    #[test]
    fn sidecar_overlay_replaces_toml_defaults() {
        let dir = std::env::temp_dir().join(format!(
            "sfs-overlay-test-{}-{}",
            std::process::id(),
            crate::state::generate_ctl_token().get(..8).unwrap_or("x")
        ));
        std::fs::create_dir_all(&dir).unwrap();
        // Sidecar enables only two tools — a strict subset of the TOML default (all).
        let sidecar = dir.join("surgicalfs-state.json");
        let want: HashSet<String> = ["file_info", "json_query"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        crate::state::write_sidecar(&sidecar, &want).unwrap();

        let (cfg, source) = cfg_with_source(&dir);
        let shared = SharedState::new(&cfg, Some(source), None);
        let enabled = shared.enabled_tools.read().unwrap().clone();
        assert_eq!(enabled, want, "sidecar should override the TOML defaults");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sidecar_overlay_then_readonly_strips_write_tools() {
        let dir = std::env::temp_dir().join(format!(
            "sfs-overlay-ro-test-{}-{}",
            std::process::id(),
            crate::state::generate_ctl_token().get(..8).unwrap_or("x")
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let sidecar = dir.join("surgicalfs-state.json");
        // Sidecar contains a write tool AND a read tool.
        let stored: HashSet<String> = ["file_write", "file_info"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        crate::state::write_sidecar(&sidecar, &stored).unwrap();

        let (mut cfg, source) = cfg_with_source(&dir);
        cfg.security.read_only = true; // read-only must win over the sidecar
        let shared = SharedState::new(&cfg, Some(source), None);
        let enabled = shared.enabled_tools.read().unwrap().clone();
        assert!(
            !enabled.contains("file_write"),
            "read-only must strip write tools"
        );
        assert!(enabled.contains("file_info"), "read tool should survive");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn limits_sidecar_overlays_toml_and_bad_sidecar_is_ignored() {
        let dir = std::env::temp_dir().join(format!(
            "sfs-limits-overlay-{}-{}",
            std::process::id(),
            crate::state::generate_ctl_token().get(..8).unwrap_or("x")
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let (cfg, source) = cfg_with_source(&dir);

        // No sidecar → TOML values.
        let shared = SharedState::new(&cfg, Some(source.clone()), None);
        assert_eq!(
            shared.size_limits.max_file_size(),
            cfg.security.max_file_size
        );
        assert_eq!(shared.size_limits.pdf_override(), None);

        // Valid sidecar → overlaid; the snapshot keeps the TOML defaults.
        let sidecar = dir.join("surgicalfs-limits.json");
        crate::state::write_limits_sidecar(
            &sidecar,
            &crate::state::LimitsSidecar {
                max_file_size: 20 << 20,
                max_pdf_file_size: Some(40 << 20),
                max_image_file_size: Some(Some(30 << 20)),
                max_pptx_file_size: Some(None),
            },
        )
        .unwrap();
        let shared = SharedState::new(&cfg, Some(source.clone()), None);
        assert_eq!(shared.size_limits.max_file_size(), 20 << 20);
        assert_eq!(shared.size_limits.pdf_override(), Some(40 << 20));
        assert_eq!(shared.size_limits.image_override(), Some(30 << 20));
        assert_eq!(shared.size_limits.pptx_override(), None);
        assert_eq!(
            shared.config_snapshot.max_file_size,
            cfg.security.max_file_size
        );

        // Out-of-range sidecar → ignored, TOML values stand.
        std::fs::write(&sidecar, r#"{"max_file_size": 1}"#).unwrap();
        let shared = SharedState::new(&cfg, Some(source), None);
        assert_eq!(
            shared.size_limits.max_file_size(),
            cfg.security.max_file_size
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// TOML `max_image_file_size` / `max_pptx_file_size` seed the live limits and the
    /// snapshot; a sidecar overlays them — but a sidecar written before v0.7 (keys
    /// absent) must NOT discard the TOML values, while an explicit `null` means
    /// "follow max_file_size".
    #[test]
    fn image_and_pptx_limits_from_toml_and_sidecar_overlay() {
        let dir = std::env::temp_dir().join(format!(
            "sfs-img-limits-{}-{}",
            std::process::id(),
            crate::state::generate_ctl_token().get(..8).unwrap_or("x")
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut cfg, source) = cfg_with_source(&dir);
        cfg.security.max_image_file_size = Some(25 << 20);
        cfg.security.max_pptx_file_size = Some(60 << 20);

        // No sidecar: the TOML values are live and in the snapshot.
        let shared = SharedState::new(&cfg, Some(source.clone()), None);
        assert_eq!(shared.size_limits.image_override(), Some(25 << 20));
        assert_eq!(shared.size_limits.pptx_override(), Some(60 << 20));
        assert_eq!(shared.config_snapshot.max_image_file_size, Some(25 << 20));
        assert_eq!(shared.config_snapshot.max_pptx_file_size, Some(60 << 20));

        // Pre-v0.7 sidecar (no image/pptx keys): TOML values survive.
        let sidecar = dir.join("surgicalfs-limits.json");
        std::fs::write(&sidecar, r#"{"max_file_size": 8388608}"#).unwrap();
        let shared = SharedState::new(&cfg, Some(source.clone()), None);
        assert_eq!(shared.size_limits.max_file_size(), 8 << 20);
        assert_eq!(shared.size_limits.image_override(), Some(25 << 20));
        assert_eq!(shared.size_limits.pptx_override(), Some(60 << 20));

        // Explicit null → follow the general limit; a number → that override.
        std::fs::write(
            &sidecar,
            r#"{"max_file_size": 8388608, "max_image_file_size": null, "max_pptx_file_size": 3145728}"#,
        )
        .unwrap();
        let shared = SharedState::new(&cfg, Some(source), None);
        assert_eq!(shared.size_limits.image_override(), None);
        assert_eq!(shared.size_limits.effective_image_file_size(), 8 << 20);
        assert_eq!(shared.size_limits.pptx_override(), Some(3 << 20));
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn tool_state_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sfs-toolstate-{tag}-{}-{}",
            std::process::id(),
            crate::state::generate_ctl_token().get(..8).unwrap_or("x")
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    const PPTX_TOOLS: [&str; 3] = ["pptx_info", "pptx_extract", "pptx_image"];

    /// A legacy (v1) tool-state sidecar from before v0.7 lists only enabled tools.
    /// After an upgrade the three new pptx tools must come up ENABLED (config
    /// default), while a tool the operator had switched off stays off.
    #[test]
    fn legacy_sidecar_enables_new_tools_but_keeps_disabled_ones_off() {
        let dir = tool_state_dir("legacy");
        // Pre-v0.7 world: all 47 old tools minus one the operator disabled.
        let mut enabled: Vec<String> = crate::config::legacy_known_tool_names()
            .into_iter()
            .filter(|t| t != "file_checksum")
            .collect();
        enabled.sort();
        let legacy = serde_json::json!({
            "version": 1,
            "enabled_tools": enabled,
            "updated_at": "2026-01-01T00:00:00Z",
        });
        std::fs::write(dir.join("surgicalfs-state.json"), legacy.to_string()).unwrap();

        let (cfg, source) = cfg_with_source(&dir);
        let shared = SharedState::new(&cfg, Some(source), None);
        let on = shared.enabled_tools.read().unwrap().clone();
        for t in PPTX_TOOLS {
            assert!(on.contains(t), "{t} should default on after the upgrade");
        }
        assert!(
            !on.contains("file_checksum"),
            "an operator-disabled tool must stay off"
        );
        assert!(on.contains("pdf_info"));
        assert_eq!(on.len(), 49); // 50 tools minus file_checksum
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A v2 sidecar records `known_tools`: a known tool the operator disabled stays
    /// off — including a pptx tool — while a tool it has never heard of defaults on.
    #[test]
    fn v2_sidecar_keeps_known_disabled_tool_off_and_enables_unknown_one() {
        let dir = tool_state_dir("v2");
        let all = crate::config::all_tool_names();
        // The sidecar knows every tool except `pptx_image` (as if that tool were
        // added after it was written) and has `pptx_info` switched off.
        let known: Vec<&String> = all.iter().filter(|t| *t != "pptx_image").collect();
        let enabled: Vec<&String> = known
            .iter()
            .copied()
            .filter(|t| *t != "pptx_info")
            .collect();
        let v2 = serde_json::json!({
            "version": 2,
            "enabled_tools": enabled,
            "known_tools": known,
            "updated_at": "2026-12-01T00:00:00Z",
        });
        std::fs::write(dir.join("surgicalfs-state.json"), v2.to_string()).unwrap();

        let (cfg, source) = cfg_with_source(&dir);
        let shared = SharedState::new(&cfg, Some(source), None);
        let on = shared.enabled_tools.read().unwrap().clone();
        assert!(
            !on.contains("pptx_info"),
            "known + disabled in a v2 sidecar must stay off"
        );
        assert!(on.contains("pptx_extract"));
        assert!(
            on.contains("pptx_image"),
            "unknown to the sidecar → config default"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// New tools take the CONFIG default: with the `document` category excluded
    /// from `[tools] enable`, the pptx tools stay off even though the sidecar has
    /// never heard of them; and read-only mode still strips write tools.
    #[test]
    fn new_tools_follow_config_default_and_read_only_still_wins() {
        let dir = tool_state_dir("cfgdefault");
        let legacy = serde_json::json!({
            "version": 1,
            "enabled_tools": ["file_info", "file_write"],
            "updated_at": "x",
        });
        std::fs::write(dir.join("surgicalfs-state.json"), legacy.to_string()).unwrap();

        let (mut cfg, source) = cfg_with_source(&dir);
        cfg.tools.enable = Some(vec!["inspect".to_string()]);
        let shared = SharedState::new(&cfg, Some(source.clone()), None);
        let on = shared.enabled_tools.read().unwrap().clone();
        for t in PPTX_TOOLS {
            assert!(!on.contains(t), "{t}: document category is not enabled");
        }

        // All categories on + read-only: pptx tools (read-only tools) come on when
        // the operator kept a document tool on; write tools are stripped.
        let legacy = serde_json::json!({
            "version": 1,
            "enabled_tools": ["file_info", "file_write", "pdf_info"],
            "updated_at": "x",
        });
        std::fs::write(dir.join("surgicalfs-state.json"), legacy.to_string()).unwrap();
        cfg.tools.enable = None;
        cfg.security.read_only = true;
        let shared = SharedState::new(&cfg, Some(source), None);
        let on = shared.enabled_tools.read().unwrap().clone();
        for t in PPTX_TOOLS {
            assert!(on.contains(t), "{t} is read-only and must be available");
        }
        assert!(!on.contains("file_write"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// F7: the operator's intent for a category carries over to the tools an
    /// upgrade adds to it.
    #[test]
    fn new_tools_stay_off_when_their_whole_category_was_off() {
        let dir = tool_state_dir("category");
        // Every pre-v0.7 tool EXCEPT the document category (pdf_info, pdf_extract,
        // docx_extract) was left on.
        let document = crate::config::tools_in_category("document");
        let enabled: Vec<String> = crate::config::legacy_known_tool_names()
            .into_iter()
            .filter(|t| !document.contains(&t.as_str()))
            .collect();
        let legacy = serde_json::json!({
            "version": 1,
            "enabled_tools": enabled,
            "updated_at": "x",
        });
        std::fs::write(dir.join("surgicalfs-state.json"), legacy.to_string()).unwrap();
        let (cfg, source) = cfg_with_source(&dir);
        let on = SharedState::new(&cfg, Some(source.clone()), None)
            .enabled_tools
            .read()
            .unwrap()
            .clone();
        for t in PPTX_TOOLS {
            assert!(!on.contains(t), "{t}: the operator had documents off");
        }
        // One document tool on is enough to bring the new ones in.
        let mut with_docx = enabled.clone();
        with_docx.push("docx_extract".to_string());
        let legacy =
            serde_json::json!({"version": 1, "enabled_tools": with_docx, "updated_at": "x"});
        std::fs::write(dir.join("surgicalfs-state.json"), legacy.to_string()).unwrap();
        let on = SharedState::new(&cfg, Some(source.clone()), None)
            .enabled_tools
            .read()
            .unwrap()
            .clone();
        for t in PPTX_TOOLS {
            assert!(on.contains(t), "{t}");
        }
        // A version-2 file with an EMPTY known_tools list is treated as legacy,
        // not as "knows nothing" (which would switch every disabled tool back on).
        let v2 = serde_json::json!({
            "version": 2,
            "enabled_tools": ["file_info"],
            "known_tools": [],
            "updated_at": "x",
        });
        std::fs::write(dir.join("surgicalfs-state.json"), v2.to_string()).unwrap();
        let on = SharedState::new(&cfg, Some(source), None)
            .enabled_tools
            .read()
            .unwrap()
            .clone();
        assert!(on.contains("file_info"));
        assert!(
            !on.contains("file_head"),
            "a known, disabled tool stays off"
        );
        assert!(!on.contains("pptx_info"), "documents were off");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Writing the sidecar (what `POST /admin/tools` does) upgrades it to v2 and
    /// records the full current tool list, so the next boot sees no "new" tools.
    #[test]
    fn written_sidecar_round_trips_through_boot_without_resurrecting_disabled_tools() {
        let dir = tool_state_dir("roundtrip");
        let (cfg, source) = cfg_with_source(&dir);
        let mut want: HashSet<String> = crate::config::all_tool_names().into_iter().collect();
        want.remove("pptx_info");
        want.remove("file_checksum");
        crate::state::write_sidecar(&dir.join("surgicalfs-state.json"), &want).unwrap();

        let shared = SharedState::new(&cfg, Some(source), None);
        let on = shared.enabled_tools.read().unwrap().clone();
        assert_eq!(on, want, "a tool disabled via the sidecar stays disabled");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
