// `auth::bearer_auth` (the Stage 1 middleware) is retained for potential future
// use but is no longer in the `/mcp` request path — Stage 1.5 checks the bearer
// inline in `handler::mcp_handler` to avoid an axum `State`-type conflict. The
// module-level allow keeps it compiled (per the prompt's "keep auth.rs") without
// tripping `clippy -D warnings` on the now-unused fn.
mod analytics;
#[allow(dead_code)]
mod auth;
mod config;
mod control;
mod encoding;
mod errors;
mod handler;
mod lifecycle;
mod metrics;
mod oauth;
mod pathguard;
mod redact;
mod response_budget;
mod search_backend;
mod server;
mod shared;
mod state;
mod tools;

use anyhow::Result;
use clap::Parser;
use rmcp::ServiceExt;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "surgicalfs-mcp",
    about = "High-performance filesystem MCP server"
)]
struct Cli {
    /// Path to surgicalfs.toml config file
    #[arg(long)]
    config: Option<PathBuf>,

    /// Log level (error, warn, info, debug, trace)
    #[arg(long, default_value = "info")]
    log_level: String,

    /// Disable all write/mutation tools (read-only mode)
    #[arg(long)]
    read_only: bool,

    /// Transport to serve on: "stdio" (default) or "http". Overrides the
    /// `[server] transport` config value.
    #[arg(long)]
    transport: Option<String>,

    /// HTTP bind address, e.g. 127.0.0.1:8787 (HTTP transport only). Overrides
    /// the `[server] bind` config value.
    #[arg(long)]
    bind: Option<String>,

    /// Exit after N seconds with no tool activity (0 = never). Overrides the
    /// `[runtime] idle_timeout_secs` config value. Needed for the remote
    /// supergateway deployment to reap orphaned children — see `src/lifecycle.rs`.
    #[arg(long)]
    idle_timeout_secs: Option<u64>,

    /// Allowed directories (fallback if no config file)
    #[arg(trailing_var_arg = true)]
    directories: Vec<String>,

    /// Internal: run as the contained PDF helper (one request on stdin, one
    /// reply on stdout). Started by the server itself; see `tools::pdfworker`.
    #[arg(long, hide = true)]
    pdf_worker: bool,
}

/// The allocator: the system's, except that in PDF-helper mode a refused
/// allocation (the helper's memory limit) ends the helper with a distinct exit
/// code (see `tools::pdfworker::WorkerAlloc`).
#[global_allocator]
static ALLOCATOR: tools::pdfworker::WorkerAlloc = tools::pdfworker::WorkerAlloc;

fn main() -> Result<()> {
    let cli = Cli::parse();
    if cli.pdf_worker {
        // Helper mode does nothing else: no config, logging, runtime or server.
        std::process::exit(tools::pdfworker::worker_main());
    }
    // The PDF helper is this same executable, captured once at start.
    tools::pdfworker::set_worker_exe(std::env::current_exe().ok());
    // Helpers inherit only the pipes they are given (see `seal_std_handles`).
    tools::pdfworker::seal_std_handles();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run_server(cli))
}

async fn run_server(cli: Cli) -> Result<()> {
    // Load config BEFORE initializing logging: structured file logging needs
    // `cfg.logging.log_dir`. The config source is captured here and logged once
    // below, after the subscriber is up, so the breadcrumb isn't lost.
    let config_source: String;
    let mut loaded_path: Option<PathBuf> = None;
    let mut cfg = if let Some(config_path) = &cli.config {
        config_source = format!("config file {}", config_path.display());
        loaded_path = Some(config_path.clone());
        config::Config::load(config_path)?
    } else if !cli.directories.is_empty() {
        config_source = format!("directory arguments {:?}", cli.directories);
        config::Config::from_directories(cli.directories.clone())?
    } else if let Some(default_path) = config::Config::find_default() {
        config_source = format!("default config {}", default_path.display());
        loaded_path = Some(default_path.clone());
        config::Config::load(&default_path)?
    } else {
        anyhow::bail!(
            "No config file or directories specified.\n\
             Usage:\n  \
             surgicalfs-mcp --config surgicalfs.toml\n  \
             surgicalfs-mcp C:\\path\\to\\allowed\\dir"
        );
    };
    // `loaded_path` records where the config came from (passed into `run_http`
    // so the control plane's `/ready` can report it as `config_source`; `None`
    // for directory-argument mode).

    // CLI --read-only overrides config
    if cli.read_only {
        cfg.security.read_only = true;
    }
    // CLI --idle-timeout-secs overrides config
    if let Some(secs) = cli.idle_timeout_secs {
        cfg.runtime.idle_timeout_secs = secs;
    }

    // Logging sidecar (Phase 4): `surgicalfs-logging.json` next to the config
    // overrides `[logging] log_dir`/`retention_days`, letting the dashboard
    // enable/disable file logging without rewriting the TOML. It MUST be read
    // before `setup_logging` (tracing-appender needs the final `log_dir`). The
    // chosen source is logged after the subscriber is up.
    let mut analytics_source = "config";
    let logging_source =
        match state::read_logging_sidecar(&state::logging_sidecar_path(loaded_path.as_deref())) {
            Some(mut sc) => {
                // Phase 4.6: default analytics to the tracing-log dir when the
                // sidecar enables file logging but omits analytics (e.g. a
                // pre-4.5 sidecar), so "Enable Logging" always turns on BOTH
                // subsystems — no manual `[analytics] log_dir` ever required.
                sc.apply_analytics_fallback();
                cfg.logging.log_dir = sc.log_dir;
                cfg.logging.retention_days = sc.retention_days;
                // Phase 4.5: the same sidecar also overrides analytics logging, so
                // the dashboard's single toggle enables BOTH subsystems.
                if !sc.analytics_log_dir.is_empty() {
                    cfg.analytics.log_dir = sc.analytics_log_dir;
                    cfg.analytics.retention_days = sc.analytics_retention_days;
                    analytics_source = "sidecar";
                }
                "sidecar"
            }
            None => "config",
        };

    // Initialize logging: stderr always (stdout reserved for MCP JSON-RPC), plus
    // a rolling daily JSON file when `[logging] log_dir` is set. The guard MUST
    // live for the whole process (dropping it stops the background writer and
    // loses buffered entries), so it stays in `main`'s scope.
    let _log_guard = setup_logging(&cli.log_level, &cfg.logging.log_dir);

    tracing::info!("SurgicalFS MCP server starting...");
    tracing::info!("Loaded {config_source}");
    tracing::info!(
        "Logging config from {logging_source} ({})",
        if cfg.logging.log_dir.is_empty() {
            "stderr only".to_string()
        } else {
            format!("file logging → {}", cfg.logging.log_dir)
        }
    );
    tracing::info!(
        "Analytics config from {analytics_source} ({})",
        if cfg.analytics.log_dir.is_empty() {
            "disabled".to_string()
        } else {
            format!("JSONL → {}", cfg.analytics.log_dir)
        }
    );
    tracing::info!(
        "Allowed directories: {:?}",
        cfg.security.allowed_directories
    );

    // Determine the transport (CLI `--transport` overrides `[server] transport`)
    // and the HTTP bind address (CLI `--bind` overrides `[server] bind`).
    let transport = cli
        .transport
        .clone()
        .unwrap_or_else(|| cfg.server.transport.clone());
    let bind = cli.bind.clone().unwrap_or_else(|| cfg.server.bind.clone());

    // Create path guard
    let path_guard = pathguard::PathGuard::new(
        &cfg.security.allowed_directories,
        cfg.security.follow_symlinks,
        cfg.security.max_file_size,
    )
    .map_err(|e| anyhow::anyhow!("{}", e.0.message))?
    .with_max_pdf_file_size(cfg.security.max_pdf_file_size)
    .with_max_image_file_size(cfg.security.max_image_file_size)
    .with_max_pptx_file_size(cfg.security.max_pptx_file_size)
    .with_allow_legacy_spreadsheets(cfg.security.allow_legacy_spreadsheets);

    match transport.as_str() {
        // stdio path is UNCHANGED: it returns `Result<()>` and `main` exits
        // naturally on return (the WorkerGuard drops at end of `main` and flushes).
        "stdio" => run_stdio(cfg, path_guard).await,
        "http" => {
            // The idle self-reap is a stdio-only mechanism. In HTTP mode a
            // periodic self-exit would trigger a supervisor restart storm and
            // tear down long-lived SSE streams (v0.5.0 review, High-reliability
            // finding), so force it off and warn if a value was supplied.
            if cfg.runtime.idle_timeout_secs > 0 {
                tracing::warn!(
                    "idle_timeout_secs = {} is ignored in HTTP transport (it would cause a \
                     restart storm); forcing 0.",
                    cfg.runtime.idle_timeout_secs
                );
                cfg.runtime.idle_timeout_secs = 0;
            }
            // `run_http` returns the desired exit code (1 = restart → Shawl
            // restarts; 0 otherwise). Drop the logging WorkerGuard FIRST — it
            // flushes the rolling-file writer — because `std::process::exit` runs
            // no destructors. With stderr-only logging the guard is `None` (no-op).
            let exit_code = run_http(cfg, path_guard, bind, loaded_path).await?;
            drop(_log_guard);
            std::process::exit(exit_code);
        }
        other => anyhow::bail!(
            "Unknown transport '{}'. Valid values: \"stdio\" or \"http\".",
            other
        ),
    }
}

/// Initialize tracing. Always logs to stderr (stdout is reserved for MCP
/// JSON-RPC). When `log_dir` is non-empty, additionally writes a rolling daily
/// JSON log file (`surgicalfs.log`) through a non-blocking background writer;
/// the returned `WorkerGuard` must be held for the process lifetime (see the
/// call site in `main`). `RUST_LOG` overrides `log_level` when set.
fn setup_logging(
    log_level: &str,
    log_dir: &str,
) -> Option<tracing_appender::non_blocking::WorkerGuard> {
    use tracing_subscriber::{fmt, prelude::*, EnvFilter};

    let env_filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(log_level));

    if log_dir.is_empty() {
        // Stderr only — backward-compatible with every prior release.
        tracing_subscriber::registry()
            .with(env_filter)
            .with(fmt::layer().with_writer(std::io::stderr))
            .init();
        None
    } else {
        let file_appender = tracing_appender::rolling::daily(log_dir, "surgicalfs.log");
        let (non_blocking, guard) = tracing_appender::non_blocking(file_appender);
        tracing_subscriber::registry()
            .with(env_filter)
            .with(fmt::layer().with_writer(std::io::stderr))
            .with(fmt::layer().json().with_writer(non_blocking))
            .init();
        Some(guard)
    }
}

/// Serve over stdio (the default, backward-compatible transport). This is the
/// original `main()` body extracted verbatim — no behavior changes.
async fn run_stdio(cfg: config::Config, path_guard: pathguard::PathGuard) -> Result<()> {
    // Capture lifecycle settings before cfg is moved into the server.
    let idle_timeout_secs = cfg.runtime.idle_timeout_secs;

    // Create server
    let server = server::SurgicalFsServer::new(cfg, path_guard);

    // Start the idle self-reap watchdog as an INDEPENDENT task before serving.
    //
    // It must NOT live inside the post-serve select below: serve() does not
    // return until the client's MCP initialize handshake completes, so a
    // watchdog placed after it would never run for a child stuck before or
    // during init (e.g. a connection the gateway dropped mid-handshake) — the
    // very orphan we must reap under supergateway. As a standalone task it
    // covers every phase (pre-init, idle-between-calls, post-call); the
    // in-flight guard in ActivityTracker still prevents reaping mid-response.
    if idle_timeout_secs > 0 {
        let activity = server.activity_handle();
        tokio::spawn(async move {
            lifecycle::idle_watchdog(activity, idle_timeout_secs).await;
            tracing::info!(
                "Idle for {idle_timeout_secs}s with no tool activity; self-reaping orphaned child."
            );
            std::process::exit(0);
        });
    }

    // Serve over stdio
    tracing::info!("Server ready, listening on stdio...");
    let service = server.serve(rmcp::transport::stdio()).await?;

    // Shut down on the first of these lifecycle triggers. See `src/lifecycle.rs`
    // for the full rationale; in short, the idle self-reap is the only trigger
    // that fires when an alive-but-negligent supervisor (supergateway stateless
    // mode) leaves this child orphaned with its stdin pipe held open.
    tokio::select! {
        result = service.waiting() => {
            result?;
            tracing::info!("MCP session ended, shutting down.");
        }
        _ = tokio::signal::ctrl_c() => {
            tracing::info!("Ctrl+C received, shutting down.");
        }
        _ = lifecycle::stdin_pipe_broken() => {
            tracing::info!("Stdin pipe broken (parent exited), shutting down.");
        }
    }

    Ok(())
}

/// Serve over a stateless MCP-over-HTTP handler (Stage 1.5, ACT-DRAFT-B amended;
/// DOC-002 §2.2, §5). Mounts a bearer-authed `/mcp` (DEC-DRAFT-F, checked inline
/// in `handler::mcp_handler`) and an unauthenticated `/health` probe (DOC-002 §7.3).
///
/// This replaces rmcp's `StreamableHttpService` (DEC-DRAFT-K): the DEC-DRAFT-R
/// production gate showed its SSE/session transport's server→client stream is torn
/// down by cloudflared (~13ms), so the tool-call request channel never formed.
/// The stateless handler answers each POST with buffered `application/json` — no
/// SSE, no sessions — while reusing the full tool-dispatch chain via the server's
/// existing `ServerHandler` methods. See `docs/reports/custom-http-handler-feasibility.md`.
/// Returns the desired process exit code (`1` for a `Restart` request so Shawl
/// restarts the service, `0` otherwise). The caller (`main`) drops the logging
/// guard to flush the rolling-file writer BEFORE calling `std::process::exit`,
/// since `process::exit` runs no destructors.
async fn run_http(
    cfg: config::Config,
    path_guard: pathguard::PathGuard,
    bind: String,
    config_path: Option<PathBuf>,
) -> Result<i32> {
    use axum::extract::DefaultBodyLimit;
    use axum::routing::{get, post};
    use axum::Router;

    // Capture the control-plane bind before `cfg` is consumed below.
    let control_bind = cfg.server.control_bind.clone();
    // F4: the control plane only ever listens on this computer.
    config::validate_control_bind(&control_bind).map_err(|e| anyhow::anyhow!(e))?;

    // Control-plane token (DEC-DRAFT-M): minted per boot, written to disk with a
    // restricted ACL on Windows, injected into `/dashboard`, and NEVER logged.
    let ctl_token_path = state::ctl_token_path(config_path.as_deref());
    let ctl_token = state::generate_ctl_token();
    write_ctl_token_nonfatal(&ctl_token_path, &ctl_token);

    // Dual-shutdown watch channel, created up-front (before `SharedState`) so the
    // Sender can be handed to `SharedState`: the control plane's `POST /admin/server`
    // route uses it to trigger a graceful shutdown with a reason, and the exit code
    // read after both listeners join distinguishes restart (exit 1 → Shawl restarts)
    // from stop / Ctrl+C (exit 0 → no restart). `None` = running.
    let (shutdown_tx, _) = tokio::sync::watch::channel(None::<shared::ShutdownReason>);

    // SharedState is created BEFORE the server so the server, the process
    // metrics sampler, and the control plane observe one instance (DEC-DRAFT-L).
    // The config source path feeds the control plane's `/ready` `config_source`;
    // the shutdown Sender lets `/admin/server` request a graceful exit.
    let shared = std::sync::Arc::new(shared::SharedState::new(
        &cfg,
        config_path,
        Some(shutdown_tx.clone()),
    ));

    // Share the live size limits (TOML + limits sidecar) with the PathGuard, so
    // `POST /admin/limits` changes apply to the next tool call without a restart.
    let path_guard = path_guard.with_size_limits(shared.size_limits.clone());

    // Process metrics sampler (HTTP mode only): refreshes RSS + handle count
    // every 10s into `shared.metrics`, and bridges each sample onto the SSE bus
    // as a `Health` event when the dashboard is watching.
    {
        let shared_for_sampler = shared.clone();
        tokio::spawn(async move {
            metrics::process_metrics_sampler(shared_for_sampler).await;
        });
    }

    // Self-maintenance (Stage 5, DOC-002 §7.4): sweep orphaned `.surgicalfs-tmp`
    // files left behind by a hard kill mid-atomic-write — once at startup (to clear
    // prior-crash orphans promptly) and then every 5 minutes. The sweep is
    // blocking tree-walk I/O, so it runs on the blocking pool via `spawn_blocking`
    // to keep it off the async workers (same discipline as `call_tool`'s
    // `block_in_place` and `stdin_pipe_broken`'s `spawn_blocking`). It only reaps
    // files older than its age threshold, so it never races an in-flight write.
    {
        let dirs = cfg.security.allowed_directories.clone();
        // Analytics retention (Phase 2) + tracing-log retention (Phase 3): delete
        // files older than each `retention_days`, on the same 5-minute cadence +
        // once at startup.
        let analytics_dir = cfg.analytics.log_dir.clone();
        let analytics_retention = cfg.analytics.retention_days;
        let log_dir = cfg.logging.log_dir.clone();
        let log_retention = cfg.logging.retention_days;
        tokio::spawn(async move {
            // One retention pass over both the analytics JSONL dir and the tracing
            // log dir. Cheap directory scans; run on the blocking pool.
            let retention_pass = {
                let analytics_dir = analytics_dir.clone();
                let log_dir = log_dir.clone();
                move || {
                    if !analytics_dir.is_empty() {
                        analytics::cleanup_old_analytics_files(
                            std::path::Path::new(&analytics_dir),
                            analytics_retention,
                        );
                    }
                    lifecycle::cleanup_old_log_files(&log_dir, log_retention);
                }
            };
            // Startup pass.
            let _ = tokio::task::spawn_blocking(retention_pass.clone()).await;
            loop {
                let d = dirs.clone();
                let _ = tokio::task::spawn_blocking(move || lifecycle::sweep_tmp_files(&d)).await;
                let _ = tokio::task::spawn_blocking(retention_pass.clone()).await;
                tokio::time::sleep(std::time::Duration::from_secs(300)).await;
            }
        });
    }

    // MCP auth token: the `surgicalfs-auth.token` sidecar OVERRIDES the TOML
    // `[server] auth_token` if present (Phase 3). Present+non-empty → that token;
    // present+empty → disabled; absent → the TOML default. `config_source` was
    // threaded into the snapshot above, so reuse it to locate the sidecar.
    let (auth_token, auth_src) = match state::read_auth_sidecar(&state::auth_sidecar_path(
        shared.config_snapshot.config_source.as_deref(),
    )) {
        Some(t) => (t, "sidecar"),
        None => (cfg.server.auth_token.clone(), "config"),
    };
    // What /mcp runs with, so /admin/auth can report a staged change
    // (restart_required) without ever returning either value.
    let mcp_auth = control::McpAuth {
        running: auth_token.clone(),
        config_default: cfg.server.auth_token.clone(),
    };
    // OAuth mode: the `surgicalfs-oauth.json` sidecar (dashboard) overrides
    // `[server] oauth_mode` + `[oauth]`. A sidecar that EXISTS but can't be read
    // or parsed FAILS CLOSED (full mode, misconfigured: no sign-ins, /mcp
    // rejects OAuth tokens) — never a silent downgrade to the TOML mode, which
    // could leave /mcp open when the operator believes full OAuth is on.
    let config_source = shared.config_snapshot.config_source.clone();
    let oauth_toml_settings = oauth::settings_from_toml(&cfg.server.oauth_mode, &cfg.oauth);
    let (oauth_settings, oauth_src, oauth_sidecar_error) =
        match state::read_oauth_sidecar(&state::oauth_sidecar_path(config_source.as_deref())) {
            Ok(sc) => {
                let (s, src) = oauth::resolve_settings(&cfg.server.oauth_mode, &cfg.oauth, sc);
                (s, src, None)
            }
            Err(e) => (
                state::OAuthSettings {
                    mode: "full".into(),
                    ..Default::default()
                },
                "sidecar (unreadable)",
                Some(e),
            ),
        };
    let oauth_mode = oauth_settings.mode.clone();
    // The LIVE access lists (apps + people), shared by the OAuth routers and the
    // control plane. Invalid entries are dropped (logged) — they never grant.
    let oauth_policy = std::sync::Arc::new(oauth::policy::Policy::from_settings(&oauth_settings));
    // The ONE persist-then-apply path for OAuth settings writes (dashboard AND
    // invite enrolment on the data plane); it also derives the live set of
    // blocked providers.
    let oauth_writer = std::sync::Arc::new(oauth::writer::SettingsWriter::new(
        state::oauth_sidecar_path(config_source.as_deref()),
        oauth_settings.clone(),
        oauth_toml_settings,
        oauth_policy.clone(),
    ));
    let oauth_full: Option<std::sync::Arc<oauth::full::FullState>> = match oauth_mode.as_str() {
        "auto_approve" => {
            tracing::warn!(
                "OAuth: AUTO-APPROVE (from {oauth_src}) - /.well-known/*, /register, /authorize, \
                 /token; every authorization is granted without login; NOT an auth boundary."
            );
            if !auth_token.is_empty() {
                tracing::warn!(
                    "OAuth auto-approve + static bearer token: OAuth-issued tokens will NOT pass \
                     the static /mcp bearer check, so OAuth-only clients will be rejected."
                );
            }
            None
        }
        "full" => {
            let fs = std::sync::Arc::new(match &oauth_sidecar_error {
                Some(e) => oauth::full::FullState::failed(
                    format!(
                        "OAuth settings file is unreadable ({e}) - fix it, or reset it in the dashboard"
                    ),
                    oauth_policy.clone(),
                ),
                None => {
                    // No config path → keep tokens in memory rather than in a
                    // shared temp dir (a restart then signs clients out).
                    let store = match config_source.as_deref() {
                        Some(p) => oauth::store::Store::load(state::oauth_store_path(Some(p))),
                        None => oauth::store::Store::in_memory(),
                    };
                    oauth::full::FullState::new(&oauth_settings, store, oauth_policy.clone())
                        .with_writer(oauth_writer.clone())
                }
            });
            match fs.misconfigured() {
                None => tracing::info!(
                    "OAuth: FULL (from {oauth_src}) - sign-in providers [{}], issuer {}; /mcp \
                     requires a valid access token{}",
                    oauth_settings
                        .providers
                        .iter()
                        .filter(|p| p.enabled)
                        .map(|p| p.id.as_str())
                        .collect::<Vec<_>>()
                        .join(", "),
                    fs.issuer(),
                    if auth_token.is_empty() { "" } else { " (or the static bearer token)" }
                ),
                Some(why) => tracing::error!(
                    "OAuth: FULL mode is MISCONFIGURED ({why}) - every authorization is refused and \
                     /mcp accepts no OAuth token until fixed - fix it on the dashboard's Access tab"
                ),
            }
            Some(fs)
        }
        _ => None,
    };
    // The access-token line is decided only now, once the sign-in mode is
    // known (full mode protects /mcp even with no token — misconfigured full
    // mode fails closed). The token itself is never logged.
    match (auth_token.is_empty(), oauth_mode == "full") {
        (true, true) => tracing::info!("Access token: none - /mcp requires sign-in"),
        (true, false) => tracing::warn!(
            "/mcp is open to anyone who can reach it (no access token, no sign-in required). \
             Do not expose it beyond this computer without a firewall in front."
        ),
        (false, true) => tracing::info!(
            "Access token: set (from {auth_src}); accepted on /mcp alongside sign-in"
        ),
        (false, false) => tracing::info!("Access token: required (from {auth_src})"),
    }
    let oauth_issuer = oauth_settings.issuer.clone();
    let _ = shared.oauth.set(oauth::Runtime {
        settings: oauth_settings,
        source: oauth_src,
        full: oauth_full.clone(),
        policy: oauth_policy.clone(),
        writer: oauth_writer,
    });

    // Mint an inert `Peer<RoleServer>` once. No tool method reads it, but rmcp's
    // `call_tool`/`list_tools` require a `RequestContext` that carries one
    // (REP-DRAFT-A §3). `serve_directly` is a public, synchronous free function
    // that skips the MCP init handshake; we run it over a throwaway in-process
    // duplex transport purely to obtain the Peer, then clone it per request.
    let (dr, dw) = tokio::io::duplex(4096);
    let throwaway = server::SurgicalFsServer::new(cfg.clone(), path_guard.clone());
    let throwaway_rs = rmcp::service::serve_directly(throwaway, (dr, dw), None);
    let peer = throwaway_rs.peer().clone();
    // Keep the throwaway service alive in the background. Dropping it would cancel
    // its task (harmless — the Peer is never exercised), but keeping it alive is
    // more robust against future rmcp versions adding Peer liveness checks.
    tokio::spawn(async move {
        let _ = throwaway_rs.waiting().await;
    });

    // Stage 2: build the real server from the pre-created SharedState.
    let server = std::sync::Arc::new(server::SurgicalFsServer::new_with_shared(
        cfg,
        path_guard,
        shared.clone(),
    ));

    // Populate the control plane's tool-description map ONCE from the server's
    // compiled `#[tool(description = …)]` metadata. `SharedState` is built before
    // the server, so the descriptions can't be wired at construction; this is the
    // single post-build write, after which the map is read-only. Covers ALL tools
    // (enabled or not) for `GET /admin/tools`.
    *shared.tool_descriptions.write().unwrap() = server.all_tool_descriptions();

    let app_state = handler::AppState {
        server,
        peer,
        auth_token,
        oauth_guard: oauth_full.clone(),
    };

    // MCP data-plane router (unchanged): `/mcp` POST → stateless handler (auth
    // checked inline), 1 MiB body cap, and an unauthenticated `/health` probe
    // (DOC-002 §7.3).
    let mcp_app = Router::new()
        .route("/mcp", post(handler::mcp_handler))
        .layer(DefaultBodyLimit::max(1_048_576))
        .route("/health", get(health_handler))
        .with_state(app_state);
    // OAuth surface (opt-in, `[server] oauth_mode`): discovery + DCR + authorize
    // + token. Off → those paths 404.
    let mcp_app = match (&oauth_full, oauth_mode.as_str()) {
        (Some(fs), _) => mcp_app.merge(oauth::full::router(fs.clone())),
        (None, "auto_approve") => mcp_app.merge(oauth::router(oauth_policy, &oauth_issuer)),
        _ => mcp_app,
    };
    // Access log wraps everything incl. unmatched paths (404s such as OAuth
    // discovery probes) — `Router::layer` also applies to the fallback.
    let mcp_app = mcp_app.layer(axum::middleware::from_fn(handler::access_log));

    // Control-plane router (Stage 3): localhost-only operator surface on a
    // separate listener (DEC-DRAFT-A). Never routed through the Cloudflare Tunnel.
    let ctl_app = control::control_router(shared, ctl_token, &control_bind, mcp_auth);

    // Bind both listeners up front so a bind failure aborts startup cleanly.
    let mcp_listener = tokio::net::TcpListener::bind(&bind)
        .await
        .map_err(|e| anyhow::anyhow!("failed to bind MCP listener on {bind}: {e}"))?;
    tracing::info!(
        "MCP data plane ready (stateless JSON-RPC) on http://{bind} (routes: /mcp, /health{})",
        match oauth_mode.as_str() {
            "auto_approve" => ", OAuth auto-approve",
            "full" => ", OAuth full",
            _ => "",
        }
    );
    let ctl_listener = tokio::net::TcpListener::bind(&control_bind)
        .await
        .map_err(|e| anyhow::anyhow!("failed to bind control plane on {control_bind}: {e}"))?;
    // R4: the address actually bound must be loopback, whatever the name
    // resolved to; otherwise close the listener and stop.
    let bound = ctl_listener.local_addr()?;
    if let Err(e) = config::check_bound_control_addr(bound, &control_bind) {
        drop(ctl_listener);
        anyhow::bail!(e);
    }
    tracing::info!("Control plane ready on http://{control_bind}/dashboard");

    // Dual graceful shutdown: a single Ctrl+C fans out to both servers via the
    // watch channel created up-front above, so both drain together (STOP condition
    // §13.6). The control plane's `/admin/server` route can ALSO signal this same
    // channel (with `Restart`/`Stop`); any `Some(reason)` is a change the listener
    // subscribers below react to.
    {
        let tx = shutdown_tx.clone();
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            tracing::info!("Ctrl+C received, shutting down both listeners...");
            let _ = tx.send(Some(shared::ShutdownReason::CtrlC));
        });
    }

    // Each listener gets a BOUNDED graceful drain. A single Ctrl+C starts the
    // graceful shutdown, but an open `/events` SSE stream is an infinite response
    // that axum's `with_graceful_shutdown` would wait on forever (it drains every
    // in-flight connection), so the process would hang with a dashboard tab open.
    // We therefore race the graceful serve against a hard deadline measured from
    // the shutdown signal: quick connections (MCP tool calls) drain cleanly; a
    // wedged SSE connection is abandoned after the grace period and the process
    // exits (STOP condition §13.6 — both listeners stop on Ctrl+C).
    const SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

    let mut mcp_rx = shutdown_tx.subscribe();
    let mut mcp_deadline_rx = shutdown_tx.subscribe();
    let mcp_handle = tokio::spawn(async move {
        tokio::select! {
            r = axum::serve(mcp_listener, mcp_app)
                .with_graceful_shutdown(async move { let _ = mcp_rx.changed().await; }) => r,
            _ = async move {
                let _ = mcp_deadline_rx.changed().await;
                tokio::time::sleep(SHUTDOWN_GRACE).await;
            } => Ok(()),
        }
    });

    let mut ctl_rx = shutdown_tx.subscribe();
    let mut ctl_deadline_rx = shutdown_tx.subscribe();
    let ctl_handle = tokio::spawn(async move {
        tokio::select! {
            r = axum::serve(ctl_listener, ctl_app)
                .with_graceful_shutdown(async move { let _ = ctl_rx.changed().await; }) => r,
            _ = async move {
                let _ = ctl_deadline_rx.changed().await;
                tokio::time::sleep(SHUTDOWN_GRACE).await;
            } => Ok(()),
        }
    });

    let (mcp_result, ctl_result) = tokio::join!(mcp_handle, ctl_handle);
    match mcp_result {
        Ok(Ok(())) => {}
        Ok(Err(e)) => tracing::error!("MCP server error: {e}"),
        Err(e) => tracing::error!("MCP server task panicked: {e}"),
    }
    match ctl_result {
        Ok(Ok(())) => {}
        Ok(Err(e)) => tracing::error!("Control server error: {e}"),
        Err(e) => tracing::error!("Control server task panicked: {e}"),
    }

    // Map the shutdown reason to a process exit code (DEC: restart vs stop). Shawl
    // is installed with `--restart-if-not 0`, so exit 1 restarts the service and
    // exit 0 does not. A `Restart` request → 1; `Stop`, `CtrlC`, or no reason → 0.
    // The actual `process::exit` happens in `main` AFTER the logging guard is
    // dropped, so this final diagnostic is flushed to the rolling log file.
    let reason = *shutdown_tx.borrow();
    let exit_code = match reason {
        Some(shared::ShutdownReason::Restart) => 1,
        _ => 0,
    };
    tracing::info!("Both listeners stopped (reason: {reason:?}); exiting with code {exit_code}.");
    Ok(exit_code)
}

/// Unauthenticated health probe. Returns only non-sensitive process status
/// (DOC-002 §7.3): no allowed paths, no tool names, no config values.
async fn health_handler() -> axum::Json<serde_json::Value> {
    axum::Json(serde_json::json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "transport": "http",
        "pid": std::process::id(),
    }))
}

/// Write the control-token file; a failure is logged and NOT fatal (F6.4): the
/// dashboard carries the token, only scripts that read the file are affected.
/// Returns whether the file was written.
fn write_ctl_token_nonfatal(path: &std::path::Path, token: &str) -> bool {
    match state::write_ctl_token(path, token) {
        Ok(()) => {
            tracing::info!(
                "Control-plane token written to {} (value not logged)",
                path.display()
            );
            true
        }
        Err(e) => {
            tracing::error!(
                "Could not write the control-plane token file {}: {e} — the dashboard still \
                 works; scripts that read the token file will not",
                path.display()
            );
            false
        }
    }
}

#[cfg(test)]
mod token_file_tests {
    /// F6.4: an unwritable token file is reported, not fatal.
    #[test]
    fn token_file_failure_is_not_fatal() {
        let dir = std::env::temp_dir().join(format!("sfs-main-tok-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // The parent "directory" is a FILE, so nothing can be created under it.
        let blocker = dir.join("not-a-dir");
        std::fs::write(&blocker, b"x").unwrap();
        assert!(!super::write_ctl_token_nonfatal(
            &blocker.join("surgicalfs-ctl.token"),
            "t"
        ));
        // No private folder at all (empty path): also just reported.
        assert!(!super::write_ctl_token_nonfatal(
            std::path::Path::new(""),
            "t"
        ));
        assert!(super::write_ctl_token_nonfatal(
            &dir.join("surgicalfs-ctl.token"),
            "t"
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
