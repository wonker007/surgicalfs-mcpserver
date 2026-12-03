//! Control-plane routes, auth, and CORS (DOC-002 §4; DEC-DRAFT-A/H/M/N).
//!
//! A second axum listener (separate from `/mcp`) bound localhost-only
//! (DEC-DRAFT-A) and NEVER routed through the Cloudflare Tunnel. It serves a
//! read-only operator surface:
//!
//! | Route          | Auth                         | Purpose |
//! |----------------|------------------------------|---------|
//! | `GET /health`  | bearer + `X-SurgicalFS-Ctl`  | status, version, uptime, RSS, handles |
//! | `GET /ready`   | bearer + `X-SurgicalFS-Ctl`  | config snapshot + directory reachability |
//! | `GET /metrics` | bearer + `X-SurgicalFS-Ctl`  | request counters, latency buckets, process |
//! | `GET /events`  | bearer + `X-SurgicalFS-Ctl`  | SSE activity feed (redacted) |
//! | `GET /admin/tools` | bearer + `X-SurgicalFS-Ctl` | tool inventory by category |
//! | `GET /dashboard`, `.css`, `.js` | none (the page embeds the token) | the UI |
//! | everything else (`/admin/*`, `/analytics*`, `/logs*`) | bearer + `X-SurgicalFS-Ctl` | operator actions |
//!
//! Auth is a per-boot CSPRNG token (`state::generate_ctl_token`). Every authed
//! route requires `Authorization: Bearer <token>` plus a custom
//! `X-SurgicalFS-Ctl: 1` header (CSRF defense — a cross-origin page can't set it
//! without a CORS preflight, which the strict policy blocks). `/events` is no
//! exception: the dashboard reads it with `fetch` + a stream reader, so it sends
//! the same two headers (there is no query-string token).
//!
//! In front of ALL of that (dashboard and assets included) sits the own-address
//! guard [`ctl_host_guard`]: a request whose `Host` is not one of the control
//! plane's own names (`127.0.0.1:<port>`, `localhost:<port>`, `[::1]:<port>`,
//! or the loopback `control_bind` itself) gets 403 — the
//! defence against DNS rebinding, where a web page re-points its own hostname at
//! 127.0.0.1 to become "same-origin" and read the token from `/dashboard`. A
//! state-changing request with a foreign `Origin` is refused the same way.
//!
//! Outermost of all, [`security_headers`] stamps every response (every route
//! and status, guard refusals and CORS preflights included) with no-framing,
//! CSP, nosniff, no-referrer, COOP/CORP and `Cache-Control: no-store`.
//!
//! Accepted limitation (owner's decision): `GET /dashboard` is unauthenticated
//! and carries the token — the server trusts the programs and accounts on its
//! own computer.

use std::sync::Arc;

use axum::{
    extract::{Query, State},
    http::{header, HeaderMap, HeaderName, Method, StatusCode},
    middleware::Next,
    response::{sse::Event, sse::KeepAlive, sse::Sse, IntoResponse, Json, Response},
    routing::{get, post},
    Router,
};
use serde_json::json;
use std::time::Duration;
use tokio_stream::{wrappers::BroadcastStream, Stream, StreamExt};
use tower_http::cors::{AllowOrigin, CorsLayer};

use crate::pathguard::SizeLimits;
use crate::shared::SharedState;

// ─── Auth middleware ─────────────────────────────────────────────────────────

/// Validate control-plane auth: EVERY authed route (`/events` included)
/// requires `Authorization: Bearer <token>` and `X-SurgicalFS-Ctl: 1`.
async fn ctl_auth(
    State(ctl_token): State<String>,
    headers: HeaderMap,
    req: axum::extract::Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let auth_ok = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|t| constant_time_eq(t.as_bytes(), ctl_token.as_bytes()))
        .unwrap_or(false);
    if !auth_ok {
        return Err(StatusCode::UNAUTHORIZED);
    }
    // CSRF defense: the custom header cannot be sent cross-origin without a
    // preflight, which the strict CORS policy refuses.
    let has_ctl_header = headers
        .get("x-surgicalfs-ctl")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v == "1");
    if !has_ctl_header {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(next.run(req).await)
}

/// Constant-time byte comparison (XOR fold, no early exit). Third copy in the
/// tree (`handler.rs`, `auth.rs`); not extracted because those files are out of
/// scope for this change. Length is compared first and is not secret.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b.iter())
            .fold(0u8, |acc, (x, y)| acc | (*x ^ *y))
            == 0
}

// ─── Own-address guard (DNS-rebinding defence) ─────────────────────────────────

/// The `host:port` names this control plane answers to, lowercase: the three
/// loopback spellings on the `control_bind` port, plus `control_bind` itself
/// when it is another loopback literal (e.g. `127.0.0.2`). `control_bind` is
/// validated as loopback at load (F4), and only a valid one is ever added here.
/// The SINGLE source for the Host check, the Origin check and the CORS
/// allow-list (so they cannot drift).
fn ctl_authorities(control_bind: &str) -> Vec<String> {
    let bind = control_bind.trim().to_ascii_lowercase();
    let (host, port) = bind.rsplit_once(':').unwrap_or((bind.as_str(), ""));
    let mut names: Vec<String> = ["127.0.0.1", "localhost", "[::1]"]
        .iter()
        .map(|h| format!("{h}:{port}"))
        .collect();
    if crate::config::validate_control_bind(&bind).is_ok() {
        let own = format!("{host}:{port}");
        if !names.contains(&own) {
            names.push(own);
        }
    }
    names
}

/// `http://<authority>` for every name in [`ctl_authorities`].
fn ctl_origins(control_bind: &str) -> Vec<String> {
    ctl_authorities(control_bind)
        .into_iter()
        .map(|a| format!("http://{a}"))
        .collect()
}

/// What [`ctl_host_guard`] accepts, precomputed once per router.
#[derive(Clone)]
struct OwnAddress {
    authorities: Arc<Vec<String>>,
    origins: Arc<Vec<String>>,
}

impl OwnAddress {
    fn new(control_bind: &str) -> Self {
        let authorities = ctl_authorities(control_bind);
        // Port 80 is the HTTP default: browsers then send the host without it.
        let mut accepted = authorities.clone();
        for a in &authorities {
            if let Some(h) = a.strip_suffix(":80") {
                accepted.push(h.to_string());
            }
        }
        Self {
            authorities: Arc::new(accepted),
            origins: Arc::new(ctl_origins(control_bind)),
        }
    }
}

const NOT_ADDRESSED_TO_US: &str =
    "This control panel only answers requests addressed to its own local address.";
const FOREIGN_ORIGIN: &str = "This control panel only accepts changes from its own pages.";

/// Printable ASCII only, at most 100 chars — safe for one log line.
fn log_safe(s: &str) -> String {
    s.chars()
        .take(100)
        .map(|c| if c.is_ascii_graphic() { c } else { '?' })
        .collect()
}

fn refuse(body: &'static str) -> Response {
    (
        StatusCode::FORBIDDEN,
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response()
}

/// The authority a request is addressed to: the single `Host` header (HTTP/1),
/// else the URI authority (HTTP/2 `:authority`). When both are present they
/// must agree. Missing, empty, duplicated or non-ASCII → `Err(raw value)`.
fn request_authority(req: &axum::extract::Request) -> Result<String, String> {
    let mut hosts = req.headers().get_all(header::HOST).iter();
    let host = match (hosts.next(), hosts.next()) {
        (Some(_), Some(_)) => return Err("<several Host headers>".into()),
        (Some(v), None) => Some(
            v.to_str()
                .map_err(|_| "<non-ASCII Host>".to_string())?
                .trim()
                .to_ascii_lowercase(),
        ),
        (None, _) => None,
    };
    let uri_auth = req
        .uri()
        .authority()
        .map(|a| a.as_str().to_ascii_lowercase());
    match (host, uri_auth) {
        (Some(h), Some(u)) if h != u => Err(format!("{h} (request line says {u})")),
        (Some(h), _) if !h.is_empty() => Ok(h),
        (Some(h), _) => Err(h),
        (None, Some(u)) if !u.is_empty() => Ok(u),
        _ => Err("<no Host>".into()),
    }
}

/// Outermost control-plane middleware (dashboard, assets, `/events` and every
/// API route): refuse a request whose Host is not one of our own names, so a
/// DNS-rebound web page can never become same-origin with the control plane
/// and read the token from `/dashboard`. Also refuse a state-changing request
/// (anything but GET/HEAD) whose `Origin` is present and foreign.
async fn ctl_host_guard(
    State(own): State<OwnAddress>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    let host_ok = match request_authority(&req) {
        Ok(a) => own.authorities.contains(&a),
        Err(raw) => {
            tracing::warn!(
                host = log_safe(&raw).as_str(),
                "control plane: refused a request without a usable Host header"
            );
            return refuse(NOT_ADDRESSED_TO_US);
        }
    };
    if !host_ok {
        let raw = request_authority(&req).unwrap_or_default();
        tracing::warn!(
            host = log_safe(&raw).as_str(),
            "control plane: refused a request not addressed to it (possible DNS rebinding)"
        );
        return refuse(NOT_ADDRESSED_TO_US);
    }
    if req.method() != Method::GET && req.method() != Method::HEAD {
        let mut origins = req.headers().get_all(header::ORIGIN).iter();
        let origin_ok = match (origins.next(), origins.next()) {
            (None, _) => true,
            (Some(v), None) => v
                .to_str()
                .map(|o| {
                    let o = o.trim().to_ascii_lowercase();
                    own.origins.contains(&o)
                })
                .unwrap_or(false),
            _ => false,
        };
        if !origin_ok {
            let raw = req
                .headers()
                .get(header::ORIGIN)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("<invalid>");
            tracing::warn!(
                origin = log_safe(raw).as_str(),
                "control plane: refused a change from a foreign Origin"
            );
            return refuse(FOREIGN_ORIGIN);
        }
    }
    next.run(req).await
}

// ─── CORS ────────────────────────────────────────────────────────────────────

/// Strict CORS allowing only the control plane's own origins — the same list
/// the Origin check uses ([`ctl_origins`]). Same-origin requests (the
/// dashboard's own fetches) bypass CORS entirely; this only constrains
/// cross-origin callers, which we deny.
fn ctl_cors(control_bind: &str) -> CorsLayer {
    use axum::http::HeaderValue;
    let origins: Vec<HeaderValue> = ctl_origins(control_bind)
        .iter()
        .filter_map(|o| o.parse::<HeaderValue>().ok())
        .collect();
    CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
        .allow_headers([
            HeaderName::from_static("authorization"),
            HeaderName::from_static("content-type"),
            HeaderName::from_static("x-surgicalfs-ctl"),
        ])
        .allow_credentials(false)
}

// ─── Route handlers ──────────────────────────────────────────────────────────

/// `GET /health` — status + process snapshot (more detailed than the MCP one).
async fn health_handler(State(shared): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    let snap = shared.metrics.process_snapshot.read().unwrap();
    let cs = &shared.config_snapshot;
    Json(json!({
        "status": "ok",
        "version": cs.version,
        "transport": "http",
        "uptime_secs": cs.start_time.elapsed().as_secs(),
        "pid": std::process::id(),
        "rss_bytes": snap.rss_bytes,
        "handle_count": snap.handle_count,
    }))
}

/// Resolve the EFFECTIVE MCP-auth state (Phase 3): the `surgicalfs-auth.token`
/// sidecar overrides the TOML default. Returns `(enabled, source, sidecar_exists)`
/// where `source` is `"sidecar"`, `"config"`, or `"none"`. Reads the sidecar fresh
/// so the dashboard reflects staged changes (a restart applies them).
fn auth_status(shared: &SharedState) -> (bool, &'static str, bool) {
    let path = crate::state::auth_sidecar_path(shared.config_snapshot.config_source.as_deref());
    match crate::state::read_auth_sidecar(&path) {
        Some(token) => (!token.is_empty(), "sidecar", true),
        None => {
            let toml_enabled = shared.config_snapshot.auth_enabled;
            (
                toml_enabled,
                if toml_enabled { "config" } else { "none" },
                false,
            )
        }
    }
}

/// `GET /ready` — frozen config snapshot + per-directory reachability.
async fn ready_handler(State(shared): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    let cs = &shared.config_snapshot;
    let dirs: Vec<serde_json::Value> = cs
        .allowed_directories
        .iter()
        .map(|d| {
            let reachable = std::path::Path::new(d).exists();
            json!({ "path": d, "reachable": reachable })
        })
        .collect();
    let (auth_enabled, _src, _exists) = auth_status(&shared);

    Json(json!({
        "ready": true,
        "config_source": cs.config_source,
        "allowed_directories": dirs,
        "mcp_bind": cs.mcp_bind,
        "control_bind": cs.control_bind,
        "read_only": cs.read_only,
        "auth_enabled": auth_enabled,
        "log_dir": cs.log_dir,
        "retention_days": cs.retention_days,
        "tunnel_url": cs.tunnel_url,
    }))
}

/// `GET /metrics` — request counters, latency histogram, process + tool counts.
async fn metrics_handler(State(shared): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    use std::sync::atomic::Ordering;
    let m = &shared.metrics;
    let snap = m.process_snapshot.read().unwrap();
    let enabled_count = shared.enabled_tools.read().unwrap().len();
    let total_count = crate::config::ALL_TOOL_CATEGORIES
        .iter()
        .flat_map(|c| crate::config::tools_in_category(c))
        .count();
    let max = shared.config_snapshot.max_concurrent_requests;
    let in_flight = max.saturating_sub(shared.concurrency.available_permits());

    Json(json!({
        "requests": {
            "total": m.requests_total.load(Ordering::Relaxed),
            "errors": m.requests_errors.load(Ordering::Relaxed),
            "in_flight": in_flight,
            "max_concurrent": max,
        },
        "latency": {
            "sum_us": m.latency_sum_us.load(Ordering::Relaxed),
            "buckets": {
                "lt_1ms": m.latency_buckets[0].load(Ordering::Relaxed),
                "lt_10ms": m.latency_buckets[1].load(Ordering::Relaxed),
                "lt_50ms": m.latency_buckets[2].load(Ordering::Relaxed),
                "lt_100ms": m.latency_buckets[3].load(Ordering::Relaxed),
                "lt_500ms": m.latency_buckets[4].load(Ordering::Relaxed),
                "lt_1s": m.latency_buckets[5].load(Ordering::Relaxed),
                "lt_5s": m.latency_buckets[6].load(Ordering::Relaxed),
                "gte_5s": m.latency_buckets[7].load(Ordering::Relaxed),
            },
        },
        "process": {
            "rss_bytes": snap.rss_bytes,
            "handle_count": snap.handle_count,
            "sampled_at_secs_ago": snap.sampled_at.elapsed().as_secs(),
        },
        "tools": {
            "enabled": enabled_count,
            "total": total_count,
        },
    }))
}

/// `GET /events` — SSE activity feed. Emits redacted `tool_call` events and
/// periodic `health` events; keep-alive pings hold the connection open.
async fn events_handler(
    State(shared): State<Arc<SharedState>>,
) -> Sse<impl Stream<Item = Result<Event, std::convert::Infallible>>> {
    let rx = shared.event_bus.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(|result| match result {
        Ok(event) => {
            let event_type = match &event {
                crate::shared::ActivityEvent::ToolCall { .. } => "tool_call",
                crate::shared::ActivityEvent::Health { .. } => "health",
                crate::shared::ActivityEvent::ToolToggle { .. } => "tool_toggle",
            };
            let data = serde_json::to_string(&event).unwrap_or_default();
            Some(Ok(Event::default().event(event_type).data(data)))
        }
        // Lagged (slow consumer dropped messages) — skip, keep streaming.
        Err(_) => None,
    });
    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("ping"),
    )
}

/// `POST /admin/tools` request: an action plus targets (category names and/or
/// individual tool names). `set` replaces the whole enabled set with `targets`.
#[derive(serde::Deserialize)]
struct ToolToggleRequest {
    action: String,
    targets: Vec<String>,
}

/// `POST /admin/tools` response: the resulting enabled set + counts + whether the
/// change was persisted to the sidecar.
#[derive(serde::Serialize)]
struct ToolToggleResponse {
    enabled_tools: Vec<String>,
    enabled_count: usize,
    total_count: usize,
    persisted: bool,
}

/// `POST /admin/tools` — enable/disable/set tools at runtime (Stage 4,
/// DEC-DRAFT-B/C). Resolves category names to their constituent tools, applies
/// the action to the live `enabled_tools` set, re-enforces read-only, persists the
/// result to the sidecar (lock released BEFORE I/O), and fans a `ToolToggle` event
/// to the dashboard. `tools/list`/`tools/call` on the MCP plane see the change
/// immediately (they read the same RwLock); MCP clients pick up the new list on
/// their next `tools/list` (no push channel exists — see prompt §1).
async fn toggle_tools_handler(
    State(shared): State<Arc<SharedState>>,
    Json(req): Json<ToolToggleRequest>,
) -> Result<Json<ToolToggleResponse>, (StatusCode, String)> {
    // 1. Resolve targets: expand category names, validate individual tool names.
    let mut resolved: std::collections::HashSet<String> = std::collections::HashSet::new();
    for target in &req.targets {
        let tools = crate::config::tools_in_category(target);
        if tools.is_empty() {
            // Not a category — must be a known individual tool name.
            let exists = crate::config::ALL_TOOL_CATEGORIES
                .iter()
                .flat_map(|c| crate::config::tools_in_category(c))
                .any(|t| *t == target.as_str());
            if !exists {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!("Unknown tool or category: {target}"),
                ));
            }
            resolved.insert(target.clone());
        } else {
            resolved.extend(tools.iter().map(|s| s.to_string()));
        }
    }

    // Serialize the whole mutate+persist critical section so two concurrent POSTs
    // (e.g. two dashboard tabs) can't race the sidecar — neither colliding on the
    // temp file nor inverting persisted-vs-live order (Stage 4 review fix). The
    // tokio Mutex is held across the sync commit and the (sync) file write; the
    // only `.await` is this acquire, so no lock is ever held across an await.
    let _persist_guard = shared.sidecar_lock.lock().await;

    // 2. Compute the CANDIDATE set, validate it, then commit — so a rejected
    //    request (unknown action / would-be-empty) never mutates the live set.
    let snapshot = {
        let mut enabled = shared.enabled_tools.write().unwrap();
        let mut candidate: std::collections::HashSet<String> = match req.action.as_str() {
            "enable" => {
                let mut s = enabled.clone();
                s.extend(resolved.iter().cloned());
                s
            }
            "disable" => {
                let mut s = enabled.clone();
                for tool in &resolved {
                    s.remove(tool);
                }
                s
            }
            "set" => resolved.clone(),
            other => {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!("Unknown action: {other}. Use 'enable', 'disable', or 'set'."),
                ));
            }
        };

        // 3. Read-only invariant: write tools can never be enabled (read-only wins).
        if shared.read_only {
            for name in crate::config::WRITE_TOOL_NAMES {
                candidate.remove(*name);
            }
        }

        // Guard against leaving the server with zero tools — mirrors the config
        // layer's empty-`tools.enable` rejection (config.rs). Returning here keeps
        // the live set unchanged (we have not committed `candidate` yet). To
        // disable everything deliberately, delete the sidecar to reset.
        if candidate.is_empty() {
            return Err((
                StatusCode::BAD_REQUEST,
                "Refusing to leave zero tools enabled. Delete the sidecar to reset \
                 to the config defaults."
                    .to_string(),
            ));
        }

        // Commit the validated candidate to the live set.
        *enabled = candidate.clone();
        candidate
        // write lock released here (before any file I/O)
    };

    let enabled_count = snapshot.len();
    let enabled_list: Vec<String> = {
        let mut v: Vec<String> = snapshot.iter().cloned().collect();
        v.sort();
        v
    };
    let total_count = crate::config::ALL_TOOL_CATEGORIES
        .iter()
        .flat_map(|c| crate::config::tools_in_category(c))
        .count();

    // 4. Persist to the sidecar (write lock already released; still serialized by
    //    `_persist_guard`).

    let persisted = if let Some(ref path) = shared.state_file_path {
        match crate::state::write_sidecar(path, &snapshot) {
            Ok(()) => {
                tracing::info!("Tool state persisted to {}", path.display());
                true
            }
            Err(e) => {
                tracing::error!("Failed to persist tool state: {e}");
                false
            }
        }
    } else {
        tracing::warn!("No state file path configured — tool toggle is ephemeral");
        false
    };

    // 5. Fan a redacted toggle event to the dashboard (best-effort).
    if shared.event_bus.receiver_count() > 0 {
        let _ = shared
            .event_bus
            .send(crate::shared::ActivityEvent::ToolToggle {
                action: req.action.clone(),
                targets: req.targets.clone(),
                enabled_count,
                total_count,
            });
    }

    Ok(Json(ToolToggleResponse {
        enabled_tools: enabled_list,
        enabled_count,
        total_count,
        persisted,
    }))
}

/// `GET /admin/tools` — read-only tool inventory by category. Each tool carries
/// its `description` (from `SharedState::tool_descriptions`, populated at startup
/// from the compiled `#[tool(description = …)]` metadata); an unknown tool maps to
/// an empty string.
async fn tools_handler(State(shared): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    let enabled = shared.enabled_tools.read().unwrap();
    let descriptions = shared.tool_descriptions.read().unwrap();
    let categories: Vec<serde_json::Value> = crate::config::ALL_TOOL_CATEGORIES
        .iter()
        .map(|cat| {
            let names = crate::config::tools_in_category(cat);
            let tools: Vec<serde_json::Value> = names
                .iter()
                .map(|t| {
                    json!({
                        "name": t,
                        "enabled": enabled.contains(*t),
                        "description": descriptions.get(*t).map(String::as_str).unwrap_or(""),
                    })
                })
                .collect();
            let enabled_in_cat = names.iter().filter(|t| enabled.contains(**t)).count();
            json!({
                "category": cat,
                "tools": tools,
                "enabled_count": enabled_in_cat,
                "total_count": names.len(),
            })
        })
        .collect();

    let enabled_count = enabled.len();
    drop(enabled); // release the read lock before building the response

    Json(json!({
        "categories": categories,
        "enabled_count": enabled_count,
        "total_count": crate::config::ALL_TOOL_CATEGORIES
            .iter()
            .flat_map(|c| crate::config::tools_in_category(c))
            .count(),
    }))
}

/// `POST /admin/server` request: an action (`restart` or `stop`).
#[derive(serde::Deserialize)]
struct ServerControlRequest {
    action: String,
}

/// `POST /admin/server` — trigger a graceful server shutdown. `restart` exits the
/// process with code 1 so Shawl restarts the service; `stop` exits with code 0 so
/// it does not (manual restart required). Both signal the same `run_http` watch
/// channel (`SharedState::shutdown_tx`); the actual exit code is applied after both
/// listeners drain. Auth-protected by `ctl_auth` like every other admin route.
///
/// Action is validated BEFORE the channel is touched, so an unknown action is a
/// clean 400 even on a build with no shutdown channel (stdio/tests). A missing
/// channel (should never happen on the control plane, which only runs in HTTP mode)
/// is a defensive 500.
async fn server_control_handler(
    State(shared): State<Arc<SharedState>>,
    Json(req): Json<ServerControlRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let (reason, status, message) = match req.action.as_str() {
        "restart" => (
            crate::shared::ShutdownReason::Restart,
            "restarting",
            "Server is shutting down. Shawl will restart it automatically.",
        ),
        "stop" => (
            crate::shared::ShutdownReason::Stop,
            "stopping",
            "Server is shutting down. Manual restart required (sc.exe start SurgicalFS-MCP).",
        ),
        other => {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("Unknown action: {other}. Use 'restart' or 'stop'."),
            ));
        }
    };

    let tx = shared.shutdown_tx.as_ref().ok_or((
        StatusCode::INTERNAL_SERVER_ERROR,
        "Shutdown channel not configured (server not running in HTTP mode)".to_string(),
    ))?;
    // Best-effort: a send failure means every receiver was already dropped, i.e. a
    // shutdown is already in progress — nothing more to do.
    let _ = tx.send(Some(reason));
    tracing::info!("Control plane requested shutdown: {reason:?}");

    Ok(Json(json!({ "status": status, "message": message })))
}

/// `GET /analytics` — aggregated analytics (Phase 2): session totals, on-demand
/// day/week/month rollups (read from the daily JSONL files), per-tool and per-repo
/// breakdowns, and the presentation-vs-content split. The file reads run on the
/// blocking pool (`spawn_blocking`) so the rollup never stalls an async worker.
/// FULL paths flow through here — operator-only by design (localhost + ctl auth).
async fn analytics_handler(State(shared): State<Arc<SharedState>>) -> Response {
    let s = shared.clone();
    match tokio::task::spawn_blocking(move || s.analytics.aggregate()).await {
        Ok(r) => Json(serde_json::to_value(r).unwrap_or(serde_json::Value::Null)).into_response(),
        Err(e) => {
            // Return a non-2xx so the dashboard's `if (!r.ok)` path surfaces the
            // failure instead of silently rendering an empty panel.
            tracing::error!("analytics aggregation task failed: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "aggregation failed" })),
            )
                .into_response()
        }
    }
}

/// `GET /analytics/export?range=today|week|month|all` query.
#[derive(serde::Deserialize)]
struct ExportQuery {
    range: Option<String>,
}

/// `GET /analytics/export` — raw JSONL download for offline analysis. Returns the
/// concatenated daily files for the requested range as `application/x-ndjson` with
/// an attachment disposition. Empty body when logging is disabled.
async fn analytics_export_handler(
    State(shared): State<Arc<SharedState>>,
    Query(q): Query<ExportQuery>,
) -> Response {
    let range = q.range.unwrap_or_else(|| "today".to_string());
    let s = shared.clone();
    let body = tokio::task::spawn_blocking(move || s.analytics.export_range(&range))
        .await
        .unwrap_or_default();
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/x-ndjson"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"surgicalfs-analytics.jsonl\"",
            ),
        ],
        body,
    )
        .into_response()
}

// ─── Activity log viewer (Phase 3) ─────────────────────────────────────────────

/// `GET /logs?lines=N` query (default 100, capped at 500).
#[derive(serde::Deserialize)]
struct LogsQuery {
    lines: Option<usize>,
}

/// `GET /logs` — list `surgicalfs.log.*` files (newest first) + the tail of the
/// current day's file. Returns `{enabled:false,...}` when file logging is off. The
/// directory scan + file read run on the blocking pool.
async fn logs_handler(
    State(shared): State<Arc<SharedState>>,
    Query(q): Query<LogsQuery>,
) -> Json<serde_json::Value> {
    let log_dir = shared.config_snapshot.log_dir.clone();
    let lines = q.lines.unwrap_or(100).min(500);
    let v = tokio::task::spawn_blocking(move || read_logs(&log_dir, lines))
        .await
        .unwrap_or_else(|_| json!({ "enabled": false, "files": [], "tail": [] }));
    Json(v)
}

/// Blocking: enumerate `surgicalfs.log.YYYY-MM-DD` files and tail the newest.
fn read_logs(log_dir: &str, lines: usize) -> serde_json::Value {
    if log_dir.is_empty() {
        return json!({ "enabled": false, "log_dir": "", "files": [], "tail": [] });
    }
    let dir = std::path::Path::new(log_dir);
    // (name, size, date) for each valid log file.
    let mut files: Vec<(String, u64, String)> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if let Some(date) = name.strip_prefix("surgicalfs.log.") {
                if chrono::NaiveDate::parse_from_str(date, "%Y-%m-%d").is_ok() {
                    let date_owned = date.to_string();
                    let size = e.metadata().map(|m| m.len()).unwrap_or(0);
                    files.push((name, size, date_owned));
                }
            }
        }
    }
    files.sort_by(|a, b| b.2.cmp(&a.2)); // date descending → newest first

    // Tail the newest file. Daily rotation bounds each file's TIME span (one day),
    // not its size; reading it whole is fine for this low-volume operator log on a
    // localhost-only endpoint (a busy day could be optimized to a bounded tail read).
    let tail: Vec<String> = match files.first() {
        Some((name, _, _)) => match std::fs::read_to_string(dir.join(name)) {
            Ok(content) => {
                let all: Vec<&str> = content.lines().collect();
                let start = all.len().saturating_sub(lines);
                all[start..].iter().map(|s| s.to_string()).collect()
            }
            Err(_) => Vec::new(),
        },
        None => Vec::new(),
    };

    let files_json: Vec<serde_json::Value> = files
        .iter()
        .map(|(n, s, d)| json!({ "name": n, "size_bytes": s, "date": d }))
        .collect();
    json!({ "enabled": true, "log_dir": log_dir, "files": files_json, "tail": tail })
}

/// `GET /logs/download?file=...` query.
#[derive(serde::Deserialize)]
struct LogDownloadQuery {
    file: String,
}

/// `YYYY-MM-DD` with exactly four, two and two ASCII digits (no sign, no
/// padding tricks) and a real calendar date.
fn is_log_date(d: &str) -> bool {
    let b = d.as_bytes();
    b.len() == 10
        && b.iter().enumerate().all(|(i, c)| {
            if i == 4 || i == 7 {
                *c == b'-'
            } else {
                c.is_ascii_digit()
            }
        })
        && chrono::NaiveDate::parse_from_str(d, "%Y-%m-%d").is_ok()
}

/// `GET /logs/download` — download one log file as `text/plain` attachment. The
/// filename is strictly validated (`surgicalfs.log.YYYY-MM-DD`, no separators or
/// `..`) to block path traversal; unknown files 404.
async fn logs_download_handler(
    State(shared): State<Arc<SharedState>>,
    Query(q): Query<LogDownloadQuery>,
) -> Response {
    let file = q.file;
    // Validate: exact prefix + a parseable date, and no path components.
    let valid = !file.contains('/')
        && !file.contains('\\')
        && !file.contains("..")
        && file
            .strip_prefix("surgicalfs.log.")
            .is_some_and(is_log_date);
    if !valid {
        return (StatusCode::BAD_REQUEST, "invalid log filename").into_response();
    }
    let log_dir = shared.config_snapshot.log_dir.clone();
    if log_dir.is_empty() {
        return (StatusCode::NOT_FOUND, "logging disabled").into_response();
    }
    let path = std::path::Path::new(&log_dir).join(&file);
    match tokio::task::spawn_blocking(move || std::fs::read(path)).await {
        Ok(Ok(bytes)) => (
            StatusCode::OK,
            [
                (
                    header::CONTENT_TYPE,
                    "text/plain; charset=utf-8".to_string(),
                ),
                (
                    header::CONTENT_DISPOSITION,
                    format!("attachment; filename=\"{file}\""),
                ),
            ],
            bytes,
        )
            .into_response(),
        _ => (StatusCode::NOT_FOUND, "log file not found").into_response(),
    }
}

// ─── MCP auth-token management (Phase 3) ───────────────────────────────────────

const AUTH_NOTE: &str = "Some web-based AI apps cannot send a custom Authorization header — for \
     those, use sign-in instead. This token works for desktop apps, command-line tools and API \
     clients that let you set a header.";

/// The MCP-access (static bearer) token the data plane RUNS with, and the
/// config-file default the next boot falls back to when no sidecar exists. Held
/// only to answer "is a change waiting for a restart?" — never returned.
#[derive(Clone, Default)]
pub struct McpAuth {
    pub running: String,
    pub config_default: String,
}

impl McpAuth {
    /// The staged value (sidecar, else config default) differs from the running
    /// one. Constant-time comparison; neither value leaves this function.
    fn restart_required(&self, shared: &SharedState) -> bool {
        let path = crate::state::auth_sidecar_path(shared.config_snapshot.config_source.as_deref());
        let staged =
            crate::state::read_auth_sidecar(&path).unwrap_or_else(|| self.config_default.clone());
        !constant_time_eq(staged.as_bytes(), self.running.as_bytes())
    }
}

/// `GET /admin/auth` — current MCP-auth status (enabled / source /
/// sidecar_exists) plus `restart_required` (staged ≠ running; F5.1).
async fn admin_auth_get_handler(
    State(shared): State<Arc<SharedState>>,
    axum::Extension(mcp): axum::Extension<McpAuth>,
) -> Json<serde_json::Value> {
    let (enabled, source, sidecar_exists) = auth_status(&shared);
    Json(json!({
        "enabled": enabled,
        "source": source,
        "sidecar_exists": sidecar_exists,
        "restart_required": mcp.restart_required(&shared),
        "note": AUTH_NOTE,
    }))
}

/// `POST /admin/auth` request: an action plus an optional token (for `set`).
#[derive(serde::Deserialize)]
struct AuthActionRequest {
    action: String,
    token: Option<String>,
}

/// `POST /admin/auth` — manage the MCP-auth sidecar. `generate` mints a random
/// token, `set` writes a provided one, `clear` removes the sidecar (reset to the
/// TOML default). All require a server restart to take effect (the token is read
/// at startup into `AppState`), so every success carries `restart_required: true`.
async fn admin_auth_post_handler(
    State(shared): State<Arc<SharedState>>,
    Json(req): Json<AuthActionRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let path = crate::state::auth_sidecar_path(shared.config_snapshot.config_source.as_deref());
    match req.action.as_str() {
        "generate" => {
            let token = crate::state::generate_ctl_token();
            crate::state::write_auth_sidecar(&path, &token).map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("write failed: {e}"),
                )
            })?;
            Ok(Json(
                json!({ "action": "generate", "token": token, "restart_required": true }),
            ))
        }
        "set" => {
            let token = req.token.unwrap_or_default();
            if token.is_empty() {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "set requires a non-empty 'token' (use 'clear' to disable auth)".to_string(),
                ));
            }
            crate::state::write_auth_sidecar(&path, &token).map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("write failed: {e}"),
                )
            })?;
            // F5.3: the typed token is not echoed back.
            Ok(Json(json!({ "action": "set", "restart_required": true })))
        }
        "clear" => {
            crate::state::clear_auth_sidecar(&path).map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("clear failed: {e}"),
                )
            })?;
            Ok(Json(json!({ "action": "clear", "restart_required": true })))
        }
        other => Err((
            StatusCode::BAD_REQUEST,
            format!("Unknown action: {other}. Use 'generate', 'set', or 'clear'."),
        )),
    }
}

// ─── OAuth management (dashboard OAuth panel) ──────────────────────────────────
//
// Restart-applied (sidecar → next boot): mode, this server's issuer, the
// sign-in provider list. LIVE (sidecar written FIRST, then `oauth::Policy`
// updated): allowed app redirect URIs, the loopback flag, allowed identities;
// plus the in-memory queues, invite codes, client removal and "sign out all".
// Every write goes through `Runtime::writer` (oauth::writer — the same
// persist-then-apply path the data plane's invite enrolment uses). Provider
// client secrets are write-only: never returned, only `client_secret_set`.
// People are admitted ONLY by an invite LINK opened in their own browser (or
// a deliberate add_person by verified email) — never by clicking a row of the
// turned-away list, and no sign-in page ever asks for a code.

type CtlErr = (StatusCode, String);

/// Secret-free view of one provider. `status` only for the running list.
fn oauth_provider_view(
    p: &crate::state::ProviderSettings,
    server_issuer: &str,
    status: Option<(String, Option<&'static str>)>,
) -> serde_json::Value {
    let p = crate::oauth::providers::normalize_provider(p);
    let issuer = server_issuer.trim().trim_end_matches('/');
    let mut v = json!({
        "id": p.id,
        "kind": p.kind,
        "name": p.name,
        "issuer": p.issuer,
        "base_url": p.base_url,
        "api_url": p.api_url,
        "client_id": p.client_id,
        "client_secret_set": !p.client_secret.is_empty(),
        "enabled": p.enabled,
        "callback_url": (!issuer.is_empty())
            .then(|| format!("{issuer}{}", crate::oauth::full::callback_path(&p.id))),
    });
    if let Some((s, blocked)) = status {
        v["status"] = json!(s);
        v["blocked"] = json!(blocked.is_some());
        // "turned off" | "removed" | "changed — restart to apply" | null
        v["blocked_reason"] = json!(blocked);
    }
    v
}

/// Host plus path (tenant) of a pinned identity's issuer, for display.
fn oauth_issuer_display(issuer: &str) -> String {
    match reqwest::Url::parse(issuer) {
        Ok(u) => {
            let path = u.path().trim_end_matches('/');
            format!("{}{path}", u.host_str().unwrap_or(""))
        }
        Err(_) => issuer.chars().take(120).collect(),
    }
}

/// The invite link: `{issuer}/authorize?invite=CODE` (null without an issuer).
fn oauth_invite_url(issuer: &str, code: &str) -> Option<String> {
    let issuer = issuer.trim().trim_end_matches('/');
    (!issuer.is_empty()).then(|| format!("{issuer}/authorize?invite={code}"))
}

/// Do two settings differ in a RESTART-applied field (mode, issuer, providers)?
fn oauth_restart_fields_differ(
    a: &crate::state::OAuthSettings,
    b: &crate::state::OAuthSettings,
) -> bool {
    let norm = |s: &crate::state::OAuthSettings| {
        (
            s.mode.clone(),
            s.issuer.trim().trim_end_matches('/').to_string(),
            s.providers
                .iter()
                .map(crate::oauth::providers::normalize_provider)
                .collect::<Vec<_>>(),
        )
    };
    norm(a) != norm(b)
}

/// The paths a firewall must let browsers reach for `s`.
fn oauth_browser_paths(s: &crate::state::OAuthSettings) -> Vec<String> {
    match s.mode.as_str() {
        "full" => std::iter::once("/authorize".to_string())
            .chain(
                s.providers
                    .iter()
                    .map(crate::oauth::providers::normalize_provider)
                    .filter(|p| p.enabled)
                    .map(|p| crate::oauth::full::callback_path(&p.id)),
            )
            .collect(),
        "auto_approve" => vec!["/authorize".to_string()],
        _ => Vec::new(),
    }
}

fn oauth_status(shared: &SharedState) -> serde_json::Value {
    let path = crate::state::oauth_sidecar_path(shared.config_snapshot.config_source.as_deref());
    let sidecar = crate::state::read_oauth_sidecar(&path);
    let static_auth = auth_status(shared).0;
    let Some(rt) = shared.oauth.get() else {
        // stdio: OAuth is HTTP-only.
        return json!({
            "running": null, "pending": null, "restart_required": false,
            "access": null, "requests": { "apps": [], "apps_hidden": 0, "people": [] },
            "clients": [], "stats": { "clients": 0, "active_sessions": 0 },
            "browser_paths": [], "presets": crate::oauth::providers::presets_json(),
            "invites": [],
            "static_auth_enabled": static_auth,
            "pending_error": sidecar.as_ref().err(),
        });
    };
    let running = &rt.settings;
    let full = rt.full.as_ref();
    let live = rt.policy.snapshot();
    // What the NEXT boot applies: the sidecar, else the TOML.
    let next = match &sidecar {
        Ok(Some(s)) => Some(s.clone()),
        Ok(None) => Some(rt.writer.toml().clone()),
        Err(_) => None,
    };
    let restart_required = next.as_ref().is_some_and(|n| {
        oauth_restart_fields_differ(running, n)
            || crate::oauth::policy::PolicyData::from_settings(n) != live
    });
    let pending = next.as_ref().filter(|_| restart_required).map(|n| {
        json!({
            "mode": n.mode,
            "issuer": n.issuer,
            "providers": n.providers.iter().map(|p| oauth_provider_view(p, &n.issuer, None)).collect::<Vec<_>>(),
        })
    });
    let providers: Vec<serde_json::Value> = running
        .providers
        .iter()
        .map(|p| {
            let status = full
                .and_then(|f| f.provider_status(p.id.trim()))
                .unwrap_or_else(|| "unchecked".into());
            let blocked = rt.policy.blocked_reason(p.id.trim());
            oauth_provider_view(p, running.issuer.as_str(), Some((status, blocked)))
        })
        .collect();
    let identities: Vec<serde_json::Value> = live
        .identities
        .iter()
        .map(|e| {
            json!({
                "key": crate::oauth::policy::identity_key(e),
                "provider": e.provider,
                "pinned": e.issuer.is_some() && e.subject.is_some(),
                "email": e.email,
                "label": e.label,
                "added_at": e.added_at,
                // Entries saved before provenance was recorded: email entries
                // report "email", pinned ones "config".
                "via": e.via.clone().unwrap_or_else(|| {
                    if e.email.is_some() { "email" } else { "config" }.to_string()
                }),
                "issuer_display": e.issuer.as_deref().map(oauth_issuer_display),
            })
        })
        .collect();
    let apps: Vec<serde_json::Value> = rt
        .policy
        .app_requests()
        .into_iter()
        .map(|a| {
            json!({
                "redirect_uri": a.redirect_uri, "target": a.target, "display": a.display,
                "one_click": a.one_click, "client_name": a.client_name,
                "first_seen": a.first_seen, "last_seen": a.last_seen, "count": a.count,
            })
        })
        .collect();
    let people: Vec<serde_json::Value> = rt
        .policy
        .people_requests()
        .into_iter()
        .map(|p| {
            // Informational ("recent sign-in attempts that were turned
            // away"): honest fields only — never the subject, never an
            // unverified email or self-chosen name.
            json!({
                "ref": p.reference, "provider": p.provider, "issuer_host": p.issuer_host,
                "display": p.display, "email": p.email, "verified": p.verified,
                "first_seen": p.first_seen, "last_seen": p.last_seen, "count": p.count,
            })
        })
        .collect();
    let clients: Vec<serde_json::Value> = full
        .map(|f| f.store.list_clients())
        .unwrap_or_default()
        .into_iter()
        .map(|c| {
            let mut targets: Vec<String> = Vec::new();
            for u in &c.redirect_uris {
                let t = crate::oauth::policy::redirect_target(u);
                if !targets.contains(&t) {
                    targets.push(t);
                }
            }
            json!({
                "client_id": c.client_id, "name": c.name, "redirect_targets": targets,
                "created_at": c.created_at, "active_sessions": c.active_sessions,
            })
        })
        .collect();
    let (n_clients, n_sessions) = full.map(|f| f.store.stats()).unwrap_or((0, 0));
    let invites: Vec<serde_json::Value> = rt
        .policy
        .invites()
        .into_iter()
        .map(|i| {
            json!({
                "code": i.display_code(),
                "url": oauth_invite_url(&running.issuer, &i.display_code()),
                "label": i.label,
                "expires_at": i.expires_at,
                "claimed": i.claimed_by.is_some(),
            })
        })
        .collect();
    // The firewall hint follows what the operator is configuring (staged wins).
    let paths_for = match (&next, restart_required) {
        (Some(n), true) => n,
        _ => running,
    };
    json!({
        "running": {
            "mode": running.mode,
            "issuer": running.issuer,
            "source": rt.source,
            "misconfigured": full.and_then(|f| f.misconfigured()),
            "providers": providers,
        },
        "pending": pending,
        "restart_required": restart_required,
        "access": {
            "allow_loopback_redirects": live.allow_loopback_redirects,
            "allowed_redirect_uris": live.allowed_redirect_uris,
            "identities": identities,
        },
        "requests": { "apps": apps, "apps_hidden": rt.policy.apps_hidden(), "people": people },
        "clients": clients,
        "stats": { "clients": n_clients, "active_sessions": n_sessions },
        "browser_paths": oauth_browser_paths(paths_for),
        "presets": crate::oauth::providers::presets_json(),
        "invites": invites,
        "static_auth_enabled": static_auth,
        "pending_error": sidecar.as_ref().err(),
    })
}

/// `GET /admin/oauth` — running vs staged settings, live access lists,
/// request queues, clients (all secret-free).
async fn admin_oauth_get_handler(
    State(shared): State<Arc<SharedState>>,
) -> Json<serde_json::Value> {
    Json(oauth_status(&shared))
}

/// `POST /admin/oauth` request (fields per action; see `apply_oauth_action`).
#[derive(serde::Deserialize, Default)]
struct OAuthActionRequest {
    action: String,
    mode: Option<String>,
    /// `set_issuer`: this server's origin; `put_provider`: the provider's issuer.
    issuer: Option<String>,
    id: Option<String>,
    kind: Option<String>,
    name: Option<String>,
    base_url: Option<String>,
    api_url: Option<String>,
    client_id: Option<String>,
    /// Absent or empty = keep the stored secret.
    client_secret: Option<String>,
    enabled: Option<bool>,
    redirect_uri: Option<String>,
    allow: Option<bool>,
    #[serde(rename = "ref")]
    reference: Option<String>,
    provider: Option<String>,
    email: Option<String>,
    label: Option<String>,
    key: Option<String>,
    /// `allow_app`: required (true) for a dotless private-use scheme.
    manual: Option<bool>,
    /// `revoke_invite`.
    code: Option<String>,
}

fn bad(msg: impl Into<String>) -> CtlErr {
    (StatusCode::BAD_REQUEST, msg.into())
}

fn required<'a>(v: &'a Option<String>, what: &str) -> Result<&'a str, CtlErr> {
    v.as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| bad(format!("{what} is required")))
}

/// Apply one sidecar-changing action to `base`. Returns the new settings,
/// whether the LIVE lists changed, and extra response fields. Pure — nothing
/// is written or applied here.
fn apply_oauth_action(
    base: &crate::state::OAuthSettings,
    rt: &crate::oauth::Runtime,
    req: &OAuthActionRequest,
) -> Result<(crate::state::OAuthSettings, bool, serde_json::Value), CtlErr> {
    use crate::oauth::{full, policy, providers};
    let mut new = base.clone();
    new.version = crate::state::OAUTH_SETTINGS_VERSION;
    let mut extra = json!({});
    let live = match req.action.as_str() {
        "set_mode" => {
            let mode = required(&req.mode, "mode")?;
            if !crate::config::OAUTH_MODES.contains(&mode) {
                return Err(bad(format!(
                    "mode must be one of {:?}",
                    crate::config::OAUTH_MODES
                )));
            }
            new.mode = mode.to_string();
            if new.mode == "full" {
                full::validate(&new).map_err(bad)?;
            }
            false
        }
        "set_issuer" => {
            let issuer = req.issuer.as_deref().unwrap_or("").trim();
            if issuer.is_empty() {
                if new.mode == "full" {
                    return Err(bad("full mode needs an issuer"));
                }
                new.issuer = String::new();
            } else {
                new.issuer = crate::oauth::validate_issuer(issuer).map_err(bad)?;
            }
            false
        }
        "put_provider" => {
            let id = required(&req.id, "id")?.to_string();
            let existing = new
                .providers
                .iter()
                .position(|p| providers::normalize_provider(p).id == id);
            let old = existing.map(|i| providers::normalize_provider(&new.providers[i]));
            let mut p = old.clone().unwrap_or(crate::state::ProviderSettings {
                id: id.clone(),
                enabled: true,
                ..Default::default()
            });
            if let Some(k) = &req.kind {
                p.kind = k.clone();
            }
            if p.kind.trim().is_empty() {
                return Err(bad("kind is required"));
            }
            if let Some(v) = &req.name {
                p.name = v.clone();
            }
            if let Some(v) = &req.issuer {
                p.issuer = v.clone();
            }
            if let Some(v) = &req.base_url {
                p.base_url = v.clone();
            }
            if let Some(v) = &req.api_url {
                p.api_url = v.clone();
            }
            if let Some(v) = &req.client_id {
                p.client_id = v.clone();
            }
            if let Some(s) = req.client_secret.as_deref().filter(|s| !s.is_empty()) {
                p.client_secret = s.to_string();
            }
            if let Some(e) = req.enabled {
                p.enabled = e;
            }
            // A kind change resets URL fields that belong to the other kind.
            if old.as_ref().is_some_and(|o| o.kind != p.kind.trim().to_ascii_lowercase()) {
                if req.base_url.is_none() {
                    p.base_url.clear();
                }
                if req.api_url.is_none() {
                    p.api_url.clear();
                }
                if req.issuer.is_none() {
                    p.issuer.clear();
                }
            }
            let p = providers::normalize_provider(&p);
            providers::validate_provider_settings(&p, p.enabled).map_err(bad)?;
            if let Some(o) = &old {
                // Where subjects come from: kind, issuer, web base AND the API
                // base (GitHub reads the user id from api_url) — F10.
                let identity_changing = o.kind != p.kind
                    || o.issuer != p.issuer
                    || o.base_url != p.base_url
                    || o.api_url != p.api_url;
                let n = new
                    .identities
                    .iter()
                    .filter(|i| i.provider.trim() == id)
                    .count();
                if identity_changing && n > 0 {
                    return Err((
                        StatusCode::CONFLICT,
                        format!(
                            "provider '{id}' has {n} allowed identit{} — changing its kind, issuer, base URL or API URL would make them mean different people. Remove those identities first (or add a new provider with a different id).",
                            if n == 1 { "y" } else { "ies" }
                        ),
                    ));
                }
            }
            match existing {
                Some(i) => new.providers[i] = p,
                None => {
                    if new.providers.len() >= full::MAX_PROVIDERS {
                        return Err(bad(format!("at most {} providers", full::MAX_PROVIDERS)));
                    }
                    new.providers.push(p)
                }
            }
            full::validate_providers(&new.providers).map_err(bad)?;
            false
        }
        "delete_provider" => {
            let id = required(&req.id, "id")?;
            let before = new.providers.len();
            new.providers
                .retain(|p| providers::normalize_provider(p).id != id);
            if new.providers.len() == before {
                return Err((StatusCode::NOT_FOUND, format!("no provider '{id}'")));
            }
            let n_before = new.identities.len();
            new.identities.retain(|i| i.provider.trim() != id);
            extra["removed_identities"] = json!(n_before - new.identities.len());
            n_before != new.identities.len()
        }
        "allow_app" => {
            let uri = required(&req.redirect_uri, "redirect_uri")?;
            policy::allowlist_eligible(uri).map_err(bad)?;
            // F6: a dotless app scheme is ambiguous — only a deliberate,
            // manual addition (the dashboard warns first).
            if policy::is_dotless_private_scheme(uri) && req.manual != Some(true) {
                return Err(bad(
                    "this app scheme has no dot (not reverse-DNS style), so it can't be approved with one click; add it manually (\"manual\": true) if you are sure",
                ));
            }
            if !new.allowed_redirect_uris.iter().any(|u| u == uri) {
                if new.allowed_redirect_uris.len() >= policy::MAX_ALLOWED_REDIRECT_URIS {
                    return Err(bad(format!(
                        "at most {} allowed redirect URIs",
                        policy::MAX_ALLOWED_REDIRECT_URIS
                    )));
                }
                new.allowed_redirect_uris.push(uri.to_string());
            }
            true
        }
        "remove_app" => {
            let uri = required(&req.redirect_uri, "redirect_uri")?;
            let before = new.allowed_redirect_uris.len();
            new.allowed_redirect_uris.retain(|u| u != uri);
            if new.allowed_redirect_uris.len() == before {
                return Err((StatusCode::NOT_FOUND, "redirect URI is not on the list".into()));
            }
            true
        }
        "set_loopback" => {
            new.allow_loopback_redirects = req.allow.ok_or_else(|| bad("allow is required"))?;
            true
        }
        "add_person" => {
            let provider = required(&req.provider, "provider")?;
            let email = required(&req.email, "email")?;
            let Some(staged_p) = new
                .providers
                .iter()
                .map(providers::normalize_provider)
                .find(|p| p.id == provider)
            else {
                return Err(bad(format!("no provider '{provider}'")));
            };
            // F7: email entries match only the provider's fixed issuer; a
            // tenant-templated provider never matches by email — say so
            // instead of creating a dead entry.
            let templated = staged_p.issuer.contains("{tenantid}")
                || rt
                    .full
                    .as_ref()
                    .and_then(|f| f.provider_templated(provider))
                    == Some(true);
            if templated {
                return Err(bad(format!(
                    "provider '{provider}' is multi-tenant: an email entry can never match its sign-ins. Admit people with an invite link instead."
                )));
            }
            let entry = policy::validate_identity(&crate::state::IdentityEntry {
                provider: provider.to_string(),
                issuer: None,
                subject: None,
                email: Some(email.to_string()),
                label: req.label.clone().unwrap_or_default(),
                added_at: Some(chrono::Utc::now().timestamp()),
                via: Some("email".into()),
            })
            .map_err(bad)?;
            policy::add_identity(&mut new, entry).map_err(bad)?;
            true
        }
        "remove_person" => {
            let key = required(&req.key, "key")?;
            let before = new.identities.len();
            new.identities.retain(|e| {
                let norm = policy::validate_identity(e).unwrap_or_else(|_| e.clone());
                policy::identity_key(&norm) != key
            });
            if new.identities.len() == before {
                return Err((StatusCode::NOT_FOUND, "no such identity".into()));
            }
            true
        }
        other => {
            return Err(bad(format!(
                "Unknown action: {other}. Use set_mode, set_issuer, put_provider, delete_provider, test_provider, allow_app, remove_app, dismiss_app, clear_app_requests, set_loopback, create_invite, revoke_invite, add_person, remove_person, dismiss_person, remove_client, revoke_all or reset."
            )))
        }
    };
    if new.mode == "full" {
        if let Err(e) = full::validate(&new) {
            extra["warning"] = json!(format!(
                "full mode would not start with these settings ({e}); it stays fail-closed until fixed"
            ));
        }
    }
    Ok((new, live, extra))
}

/// `POST /admin/oauth` — see the action table in the module docs / spec §7.
async fn admin_oauth_post_handler(
    State(shared): State<Arc<SharedState>>,
    Json(req): Json<OAuthActionRequest>,
) -> Result<Json<serde_json::Value>, CtlErr> {
    let Some(rt) = shared.oauth.get() else {
        return Err((
            StatusCode::CONFLICT,
            "OAuth is only available in HTTP mode".to_string(),
        ));
    };
    match req.action.as_str() {
        "test_provider" => {
            let id = required(&req.id, "id")?.to_string();
            let staged = rt.writer.lock().await.staged()?;
            let p = staged
                .providers
                .iter()
                .map(crate::oauth::providers::normalize_provider)
                .find(|p| p.id == id)
                .ok_or((StatusCode::NOT_FOUND, format!("no provider '{id}'")))?;
            // Test the STAGED config (complete or not) with a fresh client.
            let outcome = match crate::oauth::providers::http_client().and_then(|http| {
                let mut p = p.clone();
                p.enabled = true;
                crate::oauth::providers::Provider::from_settings(&p, http)
            }) {
                Ok(provider) => match provider.check().await {
                    Ok(detail) => json!({ "ok": true, "detail": detail }),
                    Err(e) => json!({ "ok": false, "detail": e.to_string() }),
                },
                Err(e) => json!({ "ok": false, "detail": e }),
            };
            let mut v = oauth_status(&shared);
            v["test"] = outcome;
            Ok(Json(v))
        }
        "revoke_all" => {
            let _g = rt.writer.lock().await;
            let Some(full) = rt.full.clone() else {
                return Err((
                    StatusCode::CONFLICT,
                    "full OAuth is not running; nothing to revoke".to_string(),
                ));
            };
            let n = full.revoke_all();
            tracing::warn!(
                revoked_refresh_tokens = n,
                "OAuth: all clients signed out via dashboard"
            );
            let persisted = full.store.persist().await;
            let mut v = oauth_status(&shared);
            v["revoked_refresh_tokens"] = json!(n);
            if let Err(e) = persisted {
                // Revocation is live in memory, but a restart would reload the
                // old key/tokens from disk — tell the operator.
                v["persist_error"] = json!(format!(
                    "revoked in memory, but saving failed ({e}); a restart would restore the old sessions"
                ));
            }
            Ok(Json(v))
        }
        "remove_client" => {
            let client_id = required(&req.client_id, "client_id")?.to_string();
            let _g = rt.writer.lock().await;
            let Some(full) = rt.full.clone() else {
                return Err((
                    StatusCode::CONFLICT,
                    "full OAuth is not running; there are no clients".to_string(),
                ));
            };
            if !full.store.remove_client(&client_id) {
                return Err((StatusCode::NOT_FOUND, "no such client".to_string()));
            }
            tracing::warn!("OAuth: a client was removed via dashboard");
            let persisted = full.store.persist().await;
            let mut v = oauth_status(&shared);
            if let Err(e) = persisted {
                v["persist_error"] = json!(format!(
                    "removed in memory, but saving failed ({e}); a restart would restore the client"
                ));
            }
            Ok(Json(v))
        }
        "dismiss_app" => {
            let uri = required(&req.redirect_uri, "redirect_uri")?.to_string();
            let _g = rt.writer.lock().await;
            if !rt.policy.dismiss_app(&uri) {
                return Err((StatusCode::NOT_FOUND, "no such request".to_string()));
            }
            Ok(Json(oauth_status(&shared)))
        }
        "clear_app_requests" => {
            let _g = rt.writer.lock().await;
            rt.policy.clear_app_requests();
            Ok(Json(oauth_status(&shared)))
        }
        "dismiss_person" => {
            let r = required(&req.reference, "ref")?.to_string();
            let _g = rt.writer.lock().await;
            if !rt.policy.dismiss_person(&r) {
                return Err((StatusCode::NOT_FOUND, "no such request".to_string()));
            }
            Ok(Json(oauth_status(&shared)))
        }
        "create_invite" => {
            let _g = rt.writer.lock().await;
            let inv = rt.policy.create_invite(req.label.as_deref().unwrap_or(""));
            // The code is shown to the operator (authenticated control plane)
            // and never logged.
            tracing::info!("OAuth: invite created via dashboard");
            let mut v = oauth_status(&shared);
            v["invite"] = json!({
                "code": inv.display_code(),
                "url": oauth_invite_url(&rt.settings.issuer, &inv.display_code()),
                "expires_at": inv.expires_at,
            });
            Ok(Json(v))
        }
        "revoke_invite" => {
            let code = required(&req.code, "code")?.to_string();
            let _g = rt.writer.lock().await;
            if !rt.policy.revoke_invite(&code) {
                return Err((StatusCode::NOT_FOUND, "no such active invite".to_string()));
            }
            Ok(Json(oauth_status(&shared)))
        }
        "reset" => {
            rt.writer.lock().await.reset()?;
            tracing::info!("OAuth settings reset via dashboard (TOML applies at next restart)");
            Ok(Json(oauth_status(&shared)))
        }
        _ => {
            let guard = rt.writer.lock().await;
            let base = guard.staged()?;
            let (new, live_change, extra) = apply_oauth_action(&base, rt, &req)?;
            // Persist FIRST; only then apply live (a failed write changes
            // nothing live).
            guard.commit(&new, live_change).await?;
            drop(guard);
            tracing::info!(
                action = req.action.as_str(),
                live = live_change,
                "OAuth settings changed via dashboard{}",
                if live_change {
                    ""
                } else {
                    " (restart to apply)"
                }
            );
            let mut v = oauth_status(&shared);
            if let Some(m) = extra.as_object() {
                for (k, x) in m {
                    v[k] = x.clone();
                }
            }
            Ok(Json(v))
        }
    }
}

// ─── Logging management (Phase 4) ──────────────────────────────────────────────

/// The PENDING logging state recorded in the `surgicalfs-logging.json` sidecar,
/// read fresh on every call. `None` when no sidecar exists (the server boots
/// from the TOML `[logging]` default). `enabled` is true when `log_dir` is
/// non-empty; an empty-dir sidecar is the explicit "off" written by the disable
/// action (Phase 4.6). `apply_analytics_fallback` mirrors boot so the reported
/// analytics dir matches what the server will actually do on the next restart.
struct PendingLogging {
    enabled: bool,
    log_dir: String,
    analytics_log_dir: String,
    retention_days: u32,
}

fn pending_logging(shared: &SharedState) -> Option<PendingLogging> {
    let cs = &shared.config_snapshot;
    let path = crate::state::logging_sidecar_path(cs.config_source.as_deref());
    let mut sc = crate::state::read_logging_sidecar(&path)?;
    sc.apply_analytics_fallback();
    Some(PendingLogging {
        enabled: !sc.log_dir.is_empty(),
        log_dir: sc.log_dir,
        analytics_log_dir: sc.analytics_log_dir,
        retention_days: sc.retention_days,
    })
}

/// `GET /admin/logging` — the RUNNING (boot-effective) logging state PLUS the
/// PENDING on-disk sidecar state, so the dashboard can show "currently X,
/// pending Y (restart to apply)" and resolve any number of enable/disable
/// clicks with a single restart (Phase 4.6). `restart_required` is true when a
/// sidecar is staged whose effective state differs from the running state.
async fn admin_logging_get_handler(
    State(shared): State<Arc<SharedState>>,
) -> Json<serde_json::Value> {
    let cs = &shared.config_snapshot;
    let run_enabled = !cs.log_dir.is_empty();
    let pending = pending_logging(&shared);
    let (pending_json, restart_required) = match &pending {
        Some(p) => (
            json!({
                "enabled": p.enabled,
                "log_dir": p.log_dir.clone(),
                "analytics_log_dir": p.analytics_log_dir.clone(),
                "retention_days": p.retention_days,
            }),
            p.enabled != run_enabled || p.log_dir != cs.log_dir,
        ),
        None => (serde_json::Value::Null, false),
    };
    Json(json!({
        "enabled": run_enabled,
        "log_dir": cs.log_dir.clone(),
        "retention_days": cs.retention_days,
        "source": if pending.is_some() { "sidecar" } else { "config" },
        "sidecar_exists": pending.is_some(),
        "pending": pending_json,
        "restart_required": restart_required,
    }))
}

/// `POST /admin/logging` request: `enable` (optionally with a dir/retention) or
/// `disable`.
#[derive(serde::Deserialize)]
struct LoggingActionRequest {
    action: String,
    log_dir: Option<String>,
    retention_days: Option<u32>,
}

/// `POST /admin/logging` — enable/disable file logging via the sidecar. `enable`
/// defaults to `<config parent>/logs` with 30-day retention, creating the dir;
/// `disable` deletes the sidecar (reset to the TOML default). Both need a restart
/// (logging is initialized at startup), so they carry `restart_required: true`.
async fn admin_logging_post_handler(
    State(shared): State<Arc<SharedState>>,
    Json(req): Json<LoggingActionRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let cs = &shared.config_snapshot;
    let path = crate::state::logging_sidecar_path(cs.config_source.as_deref());
    match req.action.as_str() {
        "enable" => {
            let default_dir = cs
                .config_source
                .as_deref()
                .and_then(|p| p.parent())
                .map(|p| p.join("logs"))
                .unwrap_or_else(|| std::env::temp_dir().join("surgicalfs-logs"));
            let log_dir = req
                .log_dir
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| default_dir.to_string_lossy().to_string());
            let retention = req.retention_days.unwrap_or(30);
            // Phase 4.5: enable BOTH tracing logs and analytics JSONL from one
            // toggle. They share the directory (distinct file naming:
            // surgicalfs.log.* vs surgicalfs-analytics-*.jsonl). Analytics keeps its
            // own 90-day default retention.
            let analytics_dir = log_dir.clone();
            let analytics_retention = 90;
            // Create the directory now so logging works on the next boot.
            std::fs::create_dir_all(&log_dir).map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("could not create log dir: {e}"),
                )
            })?;
            crate::state::write_logging_sidecar(
                &path,
                &log_dir,
                retention,
                &analytics_dir,
                analytics_retention,
            )
            .map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("write failed: {e}"),
                )
            })?;
            Ok(Json(json!({
                "action": "enable",
                "log_dir": log_dir,
                "analytics_log_dir": analytics_dir,
                "retention_days": retention,
                "restart_required": true,
            })))
        }
        "disable" => {
            // Phase 4.6: record the "off" intent as an explicit empty-log_dir
            // sidecar instead of DELETING it. A deleted sidecar fell back to the
            // running state, so GET looked like a no-op and the operator
            // restarted twice. With the empty sidecar on disk, GET reports
            // `pending: {enabled:false}` and the dashboard shows one
            // "pending: disabled (restart to apply)" banner. The next boot reads
            // the empty sidecar and starts with logging (and analytics) off.
            crate::state::write_logging_sidecar(&path, "", 30, "", 90).map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("write failed: {e}"),
                )
            })?;
            Ok(Json(
                json!({ "action": "disable", "restart_required": true }),
            ))
        }
        other => Err((
            StatusCode::BAD_REQUEST,
            format!("Unknown action: {other}. Use 'enable' or 'disable'."),
        )),
    }
}

// ─── File-size limits (live — no restart) ─────────────────────────────────────

/// Live limits, the TOML defaults, and the accepted bounds — the body of both
/// `GET` and `POST /admin/limits`. `source` is `"sidecar"` only when a valid
/// `surgicalfs-limits.json` is on disk (the same check boot applies).
fn limits_status(shared: &SharedState) -> serde_json::Value {
    let l = &shared.size_limits;
    let cs = &shared.config_snapshot;
    let from_sidecar = shared
        .limits_file_path
        .as_deref()
        .is_some_and(|p| matches!(crate::state::read_limits_sidecar(p), Ok(Some(_))));
    json!({
        "max_file_size": l.max_file_size(),
        "max_pdf_file_size": l.pdf_override(),
        "effective_pdf_file_size": l.effective_pdf_file_size(),
        "max_image_file_size": l.image_override(),
        "effective_image_file_size": l.effective_image_file_size(),
        "max_pptx_file_size": l.pptx_override(),
        "effective_pptx_file_size": l.effective_pptx_file_size(),
        "config": {
            "max_file_size": cs.max_file_size,
            "max_pdf_file_size": cs.max_pdf_file_size,
            "max_image_file_size": cs.max_image_file_size,
            "max_pptx_file_size": cs.max_pptx_file_size,
        },
        "source": if from_sidecar { "sidecar" } else { "config" },
        "persisted": shared.limits_file_path.is_some(),
        "min": SizeLimits::MIN,
        "max": SizeLimits::MAX,
        "restart_required": false,
    })
}

/// `GET /admin/limits` — the live file-size limits.
async fn admin_limits_get_handler(
    State(shared): State<Arc<SharedState>>,
) -> Json<serde_json::Value> {
    Json(limits_status(&shared))
}

/// `POST /admin/limits` request. `set` takes byte values.
///
/// - `max_file_size`: required for `set`.
/// - `max_pdf_file_size`: absent or `null` = PDFs follow `max_file_size`; a number
///   = override. (Unchanged semantics: `set` always replaces the PDF override.)
/// - `max_image_file_size` / `max_pptx_file_size` (v0.7): key ABSENT = leave the
///   current value unchanged; `null` = follow `max_file_size`; a number = override.
///   Hence the double `Option`: outer = "was the key sent", inner = its value.
///
/// `reset` takes no values.
#[derive(serde::Deserialize)]
struct LimitsRequest {
    action: String,
    max_file_size: Option<u64>,
    max_pdf_file_size: Option<u64>,
    #[serde(default, deserialize_with = "crate::state::present_or_null")]
    max_image_file_size: Option<Option<u64>>,
    #[serde(default, deserialize_with = "crate::state::present_or_null")]
    max_pptx_file_size: Option<Option<u64>>,
}

/// `POST /admin/limits` — change the size limits LIVE (the `SizeLimits` atomics
/// are shared with the PathGuard, so the next tool call sees them) and persist
/// them to the limits sidecar so they survive a restart. `reset` deletes the
/// sidecar and restores the TOML values. The sidecar is written BEFORE the live
/// store, so a failed write leaves the running limits unchanged; `limits_lock`
/// serializes the pair across concurrent requests.
async fn admin_limits_post_handler(
    State(shared): State<Arc<SharedState>>,
    Json(req): Json<LimitsRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let _guard = shared.limits_lock.lock().await;
    let write_err = |e: std::io::Error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("limits sidecar update failed: {e}"),
        )
    };
    match req.action.as_str() {
        "set" => {
            let max = req.max_file_size.ok_or((
                StatusCode::BAD_REQUEST,
                "'set' requires max_file_size (bytes).".to_string(),
            ))?;
            // Absent key = keep what is live now; null = follow max_file_size. A
            // kept value is clamped into MIN..=MAX (and reported) so the sidecar
            // written below always loads at the next boot.
            let live = &shared.size_limits;
            let mut clamped: Vec<&str> = Vec::new();
            let mut keep = |key: &'static str, sent: Option<Option<u64>>, current: Option<u64>| {
                sent.unwrap_or_else(|| {
                    current.map(|v| {
                        let c = v.clamp(SizeLimits::MIN, SizeLimits::MAX);
                        if c != v {
                            clamped.push(key);
                        }
                        c
                    })
                })
            };
            let image = keep(
                "max_image_file_size",
                req.max_image_file_size,
                live.image_override(),
            );
            let pptx = keep(
                "max_pptx_file_size",
                req.max_pptx_file_size,
                live.pptx_override(),
            );
            let out_of_range: Vec<&str> = [
                ("max_file_size", Some(max)),
                ("max_pdf_file_size", req.max_pdf_file_size),
                ("max_image_file_size", req.max_image_file_size.flatten()),
                ("max_pptx_file_size", req.max_pptx_file_size.flatten()),
            ]
            .into_iter()
            .filter(|(_, v)| v.is_some_and(|v| !SizeLimits::in_bounds(v)))
            .map(|(k, _)| k)
            .collect();
            if !out_of_range.is_empty() {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!(
                        "{} must be between {} and {} bytes (1 MiB – 1 GiB).",
                        out_of_range.join(", "),
                        SizeLimits::MIN,
                        SizeLimits::MAX
                    ),
                ));
            }
            if let Some(ref path) = shared.limits_file_path {
                crate::state::write_limits_sidecar(
                    path,
                    &crate::state::LimitsSidecar {
                        max_file_size: max,
                        max_pdf_file_size: req.max_pdf_file_size,
                        max_image_file_size: Some(image),
                        max_pptx_file_size: Some(pptx),
                    },
                )
                .map_err(write_err)?;
            }
            shared
                .size_limits
                .set(max, req.max_pdf_file_size, image, pptx);
            tracing::info!(
                "Size limits changed via control plane: max_file_size={max}, \
                 max_pdf_file_size={:?}, max_image_file_size={image:?}, \
                 max_pptx_file_size={pptx:?}",
                req.max_pdf_file_size
            );
            if !clamped.is_empty() {
                let mut body = limits_status(&shared);
                body["clamped"] = json!(clamped);
                return Ok(Json(body));
            }
        }
        "reset" => {
            if let Some(ref path) = shared.limits_file_path {
                crate::state::clear_limits_sidecar(path).map_err(write_err)?;
            }
            let cs = &shared.config_snapshot;
            shared.size_limits.set(
                cs.max_file_size,
                cs.max_pdf_file_size,
                cs.max_image_file_size,
                cs.max_pptx_file_size,
            );
            tracing::info!("Size limits reset to config defaults via control plane");
        }
        other => {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("Unknown action: {other}. Use 'set' or 'reset'."),
            ))
        }
    }
    Ok(Json(limits_status(&shared)))
}

// ─── Dashboard assets (Phase 4: CSS/JS externalized from the HTML) ─────────────

/// `Cache-Control: no-store` for the dashboard assets (the outer
/// [`security_headers`] layer sets it on every response anyway).
const DASH_CACHE: &str = "no-store";

/// `GET /dashboard` — serve the slim HTML skeleton with the per-boot token injected.
/// Unauthenticated by design: the page *is* how the operator obtains the token.
/// Template injection is not an auth bypass — the control routes still validate
/// every request's bearer token. The token sits in a `<meta>` tag (no inline
/// script — the CSP forbids it).
async fn dashboard_handler(State(ctl_token): State<String>, headers: HeaderMap) -> Response {
    if !navigation_made_by_operator(&headers) {
        // R1: never hand the token-bearing page to a navigation started by
        // another page (cross-site, or same-site — e.g. another local service).
        return (
            StatusCode::FORBIDDEN,
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            OPENED_FROM_ANOTHER_PAGE,
        )
            .into_response();
    }
    let html = include_str!("../dashboard.html").replace("__SURGICALFS_CTL_TOKEN__", &ctl_token);
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, DASH_CACHE),
        ],
        html,
    )
        .into_response()
}

const OPENED_FROM_ANOTHER_PAGE: &str = "The dashboard does not open from links on other pages. \
     Type or paste its address into the address bar, or use a bookmark.";

/// R1: was this `GET /dashboard` a navigation the operator made themselves?
/// `Sec-Fetch-Site` absent (older browsers, curl, scripts), `none` (typed
/// address, bookmark, link opened by another program) or `same-origin` (the
/// dashboard reloading itself) → yes; anything else (`cross-site`,
/// `same-site`, unknown values, several headers) → no.
fn navigation_made_by_operator(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all("sec-fetch-site").iter();
    match (values.next(), values.next()) {
        (None, _) => true,
        (Some(v), None) => v
            .to_str()
            .map(|s| {
                matches!(
                    s.trim().to_ascii_lowercase().as_str(),
                    "none" | "same-origin"
                )
            })
            .unwrap_or(false),
        _ => false,
    }
}

/// `GET /dashboard.css` — static stylesheet (unauthenticated, like `/dashboard`).
async fn dashboard_css_handler() -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, DASH_CACHE),
        ],
        include_str!("../dashboard.css"),
    )
        .into_response()
}

/// `GET /dashboard.js` — static script (unauthenticated, like `/dashboard`).
async fn dashboard_js_handler() -> Response {
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                "application/javascript; charset=utf-8",
            ),
            (header::CACHE_CONTROL, DASH_CACHE),
        ],
        include_str!("../dashboard.js"),
    )
        .into_response()
}

// ─── Response headers (F1) ────────────────────────────────────────────────────

/// The Content-Security-Policy of every control-plane response.
const CTL_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
     connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; \
     frame-ancestors 'none'";

/// Outermost layer: stamp EVERY response — every route and status, guard
/// refusals, CORS preflights, SSE and downloads — with no-framing, CSP,
/// nosniff, no-referrer, COOP/CORP and `no-store` (overriding any handler value).
async fn security_headers(req: axum::extract::Request, next: Next) -> Response {
    use axum::http::HeaderValue;
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    for (name, value) in [
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::CONTENT_SECURITY_POLICY, CTL_CSP),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        (
            HeaderName::from_static("cross-origin-opener-policy"),
            "same-origin",
        ),
        (
            HeaderName::from_static("cross-origin-resource-policy"),
            "same-origin",
        ),
        (header::CACHE_CONTROL, "no-store"),
    ] {
        h.insert(name, HeaderValue::from_static(value));
    }
    resp
}

// ─── Router assembly ─────────────────────────────────────────────────────────

/// Build the control-plane router. Authed routes carry `State<Arc<SharedState>>`
/// and the `ctl_auth` + CORS layers; `/dashboard` is a separate sub-router with
/// `State<String>` (the token). Both sub-routers fully apply their state before
/// the merge, so axum sees one `Router<()>`.
pub fn control_router(
    shared: Arc<SharedState>,
    ctl_token: String,
    control_bind: &str,
    mcp_auth: McpAuth,
) -> Router {
    let authed = Router::new()
        .route("/health", get(health_handler))
        .route("/ready", get(ready_handler))
        .route("/metrics", get(metrics_handler))
        .route("/events", get(events_handler))
        .route(
            "/admin/tools",
            get(tools_handler).post(toggle_tools_handler),
        )
        .route("/admin/server", post(server_control_handler))
        .route(
            "/admin/auth",
            get(admin_auth_get_handler).post(admin_auth_post_handler),
        )
        .route(
            "/admin/logging",
            get(admin_logging_get_handler).post(admin_logging_post_handler),
        )
        .route(
            "/admin/limits",
            get(admin_limits_get_handler).post(admin_limits_post_handler),
        )
        .route(
            "/admin/oauth",
            get(admin_oauth_get_handler).post(admin_oauth_post_handler),
        )
        .route("/analytics", get(analytics_handler))
        .route("/analytics/export", get(analytics_export_handler))
        .route("/logs", get(logs_handler))
        .route("/logs/download", get(logs_download_handler))
        .layer(axum::middleware::from_fn_with_state(
            ctl_token.clone(),
            ctl_auth,
        ))
        .layer(axum::Extension(mcp_auth))
        .layer(ctl_cors(control_bind))
        .with_state(shared);

    // Unauthenticated dashboard assets (the page is how the operator gets the
    // token). CSS/JS handlers ignore the `State<String>` token.
    let public = Router::new()
        .route("/dashboard", get(dashboard_handler))
        .route("/dashboard.css", get(dashboard_css_handler))
        .route("/dashboard.js", get(dashboard_js_handler))
        .with_state(ctl_token);

    // Outermost: the own-address guard covers EVERY route (authed and public),
    // before CORS and auth, so a rebound page never reaches the token.
    authed
        .merge(public)
        .layer(axum::middleware::from_fn_with_state(
            OwnAddress::new(control_bind),
            ctl_host_guard,
        ))
        // Outermost: every response, refusals included, carries the headers.
        .layer(axum::middleware::from_fn(security_headers))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use tower::ServiceExt; // for `oneshot`

    const TOK: &str = "test-ctl-token-AZ09-_";
    /// The Host every test request carries: the control plane's own address.
    const OWN_HOST: &str = "127.0.0.1:9787";

    fn test_shared() -> Arc<SharedState> {
        let tmp = std::env::temp_dir().to_string_lossy().to_string();
        let cfg = crate::config::Config::from_directories(vec![tmp]).unwrap();
        Arc::new(SharedState::new(&cfg, None, None))
    }

    fn app() -> Router {
        control_router(
            test_shared(),
            TOK.to_string(),
            "127.0.0.1:9787",
            McpAuth::default(),
        )
    }

    /// Build a GET request with optional bearer + X-SurgicalFS-Ctl headers.
    fn req(uri: &str, bearer: Option<&str>, ctl_header: bool) -> Request<Body> {
        let mut b = Request::builder()
            .uri(uri)
            .method("GET")
            .header("host", OWN_HOST);
        if let Some(t) = bearer {
            b = b.header("authorization", format!("Bearer {t}"));
        }
        if ctl_header {
            b = b.header("x-surgicalfs-ctl", "1");
        }
        b.body(Body::empty()).unwrap()
    }

    async fn body_json(resp: Response) -> serde_json::Value {
        let bytes = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
    }

    // ── constant_time_eq ──

    #[test]
    fn constant_time_eq_matches_only_identical() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab")); // length differs
        assert!(constant_time_eq(b"", b""));
    }

    // ── auth matrix ──

    #[tokio::test]
    async fn health_ok_with_bearer_and_ctl_header() {
        let resp = app()
            .oneshot(req("/health", Some(TOK), true))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let v = body_json(resp).await;
        assert_eq!(v["status"], "ok");
        assert_eq!(v["transport"], "http");
        assert!(v["version"].is_string());
        assert!(v["uptime_secs"].is_number());
    }

    #[tokio::test]
    async fn unauthorized_without_token() {
        let resp = app().oneshot(req("/health", None, true)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn unauthorized_with_wrong_token() {
        let resp = app()
            .oneshot(req("/health", Some("wrong"), true))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn forbidden_without_ctl_header() {
        let resp = app()
            .oneshot(req("/health", Some(TOK), false))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    // ── /ready ──

    #[tokio::test]
    async fn ready_reports_config_snapshot_and_reachability() {
        let resp = app().oneshot(req("/ready", Some(TOK), true)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let v = body_json(resp).await;
        assert_eq!(v["ready"], true);
        assert_eq!(v["control_bind"], "127.0.0.1:9787");
        let dirs = v["allowed_directories"].as_array().unwrap();
        assert!(!dirs.is_empty());
        // The temp dir exists, so it must be reported reachable.
        assert_eq!(dirs[0]["reachable"], true);
    }

    // ── /metrics ──

    #[tokio::test]
    async fn metrics_reports_counters_buckets_process() {
        let resp = app()
            .oneshot(req("/metrics", Some(TOK), true))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let v = body_json(resp).await;
        assert_eq!(v["requests"]["total"], 0);
        assert_eq!(v["requests"]["in_flight"], 0);
        assert!(v["requests"]["max_concurrent"].is_number());
        assert!(v["latency"]["buckets"]["lt_1ms"].is_number());
        assert!(v["latency"]["buckets"]["gte_5s"].is_number());
        assert!(v["process"]["rss_bytes"].is_number());
        assert!(v["tools"]["total"].as_u64().unwrap() >= 1);
    }

    // ── /admin/tools ──

    #[tokio::test]
    async fn admin_tools_lists_categories() {
        let resp = app()
            .oneshot(req("/admin/tools", Some(TOK), true))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let v = body_json(resp).await;
        let cats = v["categories"].as_array().unwrap();
        assert_eq!(cats.len(), crate::config::ALL_TOOL_CATEGORIES.len());
        // All categories enabled by default (no [tools] enable).
        assert_eq!(v["enabled_count"], v["total_count"]);
        // Each category reports a name and a tools array.
        assert!(cats[0]["category"].is_string());
        assert!(cats[0]["tools"].is_array());
        // v0.7: 50 tools, with the three PowerPoint tools in `document` and enabled.
        assert_eq!(v["total_count"], 50);
        let document = cats.iter().find(|c| c["category"] == "document").unwrap();
        let names: Vec<&str> = document["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        for t in ["pptx_info", "pptx_extract", "pptx_image"] {
            assert!(names.contains(&t), "{t} missing from document: {names:?}");
        }
        for t in document["tools"].as_array().unwrap() {
            assert_eq!(t["enabled"], true, "{t}");
        }
    }

    // ── /dashboard ──

    #[tokio::test]
    async fn dashboard_injects_token_and_needs_no_auth() {
        let resp = app().oneshot(req("/dashboard", None, false)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        let html = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(html.contains(TOK), "token not injected into dashboard");
        assert!(
            !html.contains("__SURGICALFS_CTL_TOKEN__"),
            "placeholder left unreplaced"
        );
    }

    // ── /events ──

    /// F5.2: `/events` takes the same bearer + header as every other route.
    #[tokio::test]
    async fn events_needs_bearer_and_ctl_header() {
        let resp = app()
            .oneshot(req("/events", Some(TOK), true))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let ct = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(ct.starts_with("text/event-stream"), "content-type: {ct}");
    }

    #[tokio::test]
    async fn events_rejects_missing_token() {
        let resp = app().oneshot(req("/events", None, false)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    /// The old query-string token is gone: it opens nothing.
    #[tokio::test]
    async fn events_query_token_no_longer_works() {
        let resp = app()
            .oneshot(req(&format!("/events?token={TOK}"), None, false))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        // Bearer without the custom header is refused like on every route.
        let resp = app()
            .oneshot(req("/events", Some(TOK), false))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    // ── CORS ──

    #[tokio::test]
    async fn cors_preflight_allows_localhost_origin() {
        let preflight = Request::builder()
            .uri("/health")
            .method("OPTIONS")
            .header("host", OWN_HOST)
            .header("origin", "http://127.0.0.1:9787")
            .header("access-control-request-method", "GET")
            .body(Body::empty())
            .unwrap();
        let resp = app().oneshot(preflight).await.unwrap();
        // Preflight is short-circuited by the CORS layer (outermost), before auth.
        let acao = resp
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok());
        assert_eq!(acao, Some("http://127.0.0.1:9787"));
    }

    #[tokio::test]
    async fn cors_rejects_foreign_origin() {
        let preflight = Request::builder()
            .uri("/health")
            .method("OPTIONS")
            .header("host", OWN_HOST)
            .header("origin", "http://evil.example.com")
            .header("access-control-request-method", "GET")
            .body(Body::empty())
            .unwrap();
        let resp = app().oneshot(preflight).await.unwrap();
        // A disallowed origin gets no allow-origin header echoed back.
        assert!(resp.headers().get("access-control-allow-origin").is_none());
    }

    // ── POST /admin/tools (Stage 4) ──

    /// Build a POST request to `/admin/tools` with auth + JSON body.
    fn post_req(uri: &str, bearer: Option<&str>, ctl_header: bool, body: &str) -> Request<Body> {
        let mut b = Request::builder()
            .uri(uri)
            .method("POST")
            .header("host", OWN_HOST)
            .header("content-type", "application/json");
        if let Some(t) = bearer {
            b = b.header("authorization", format!("Bearer {t}"));
        }
        if ctl_header {
            b = b.header("x-surgicalfs-ctl", "1");
        }
        b.body(Body::from(body.to_string())).unwrap()
    }

    /// Read-only SharedState (no source path → toggles ephemeral).
    fn shared_ro() -> Arc<SharedState> {
        let tmp = std::env::temp_dir().to_string_lossy().to_string();
        let mut cfg = crate::config::Config::from_directories(vec![tmp]).unwrap();
        cfg.security.read_only = true;
        Arc::new(SharedState::new(&cfg, None, None))
    }

    async fn post_toggle(shared: Arc<SharedState>, body: &str) -> (StatusCode, serde_json::Value) {
        let router = control_router(
            shared,
            TOK.to_string(),
            "127.0.0.1:9787",
            McpAuth::default(),
        );
        let resp = router
            .oneshot(post_req("/admin/tools", Some(TOK), true, body))
            .await
            .unwrap();
        let status = resp.status();
        (status, body_json(resp).await)
    }

    #[tokio::test]
    async fn post_disable_category_removes_its_tools() {
        // 'utility' has exactly one tool: file_checksum.
        let (st, v) = post_toggle(
            test_shared(),
            r#"{"action":"disable","targets":["utility"]}"#,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(v["enabled_count"], 49); // 50 - 1
        assert_eq!(v["total_count"], 50);
        let list = v["enabled_tools"].as_array().unwrap();
        assert!(!list.iter().any(|t| t == "file_checksum"));
        assert_eq!(v["persisted"], false); // no state_file_path on test_shared
    }

    #[tokio::test]
    async fn post_set_replaces_entire_set() {
        // 'json' category → json_query + json_mutate only.
        let (st, v) = post_toggle(test_shared(), r#"{"action":"set","targets":["json"]}"#).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(v["enabled_count"], 2);
        let mut list: Vec<String> = v["enabled_tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t.as_str().unwrap().to_string())
            .collect();
        list.sort();
        assert_eq!(list, vec!["json_mutate", "json_query"]);
    }

    #[tokio::test]
    async fn post_enable_adds_to_existing_set() {
        // Reduce to a known small set, then enable one more individual tool.
        let shared = test_shared();
        let (_st, _v) = post_toggle(shared.clone(), r#"{"action":"set","targets":["json"]}"#).await;
        let (st, v) = post_toggle(shared, r#"{"action":"enable","targets":["file_info"]}"#).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(v["enabled_count"], 3); // json_query, json_mutate, file_info
        let list = v["enabled_tools"].as_array().unwrap();
        assert!(list.iter().any(|t| t == "file_info"));
    }

    #[tokio::test]
    async fn post_set_empty_is_rejected() {
        // Leaving zero tools enabled is refused (mirrors the config empty-set guard).
        let (st, _v) = post_toggle(test_shared(), r#"{"action":"set","targets":[]}"#).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn post_readonly_enabling_only_write_tools_is_rejected() {
        // In read-only mode, 'set' to only write tools strips to empty → 400.
        let (st, _v) = post_toggle(shared_ro(), r#"{"action":"set","targets":["manage"]}"#).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn post_disabling_everything_is_rejected_and_live_set_unchanged() {
        // Disabling every category would leave zero tools → 400, and the live set
        // must be untouched (compute-then-validate-then-commit).
        let shared = test_shared();
        let all: Vec<&str> = crate::config::ALL_TOOL_CATEGORIES.to_vec();
        let body = format!(
            r#"{{"action":"disable","targets":{}}}"#,
            serde_json::to_string(&all).unwrap()
        );
        let (st, _v) = post_toggle(shared.clone(), &body).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        // Live set unchanged: GET still reports all 50 enabled.
        let router = control_router(
            shared,
            TOK.to_string(),
            "127.0.0.1:9787",
            McpAuth::default(),
        );
        let resp = router
            .oneshot(req("/admin/tools", Some(TOK), true))
            .await
            .unwrap();
        let v = body_json(resp).await;
        assert_eq!(v["enabled_count"], 50);
    }

    #[tokio::test]
    async fn post_get_reflects_toggle() {
        let shared = test_shared();
        let (_st, _v) = post_toggle(
            shared.clone(),
            r#"{"action":"disable","targets":["compat"]}"#,
        )
        .await;
        // GET on the same shared must now show compat fully disabled.
        let router = control_router(
            shared,
            TOK.to_string(),
            "127.0.0.1:9787",
            McpAuth::default(),
        );
        let resp = router
            .oneshot(req("/admin/tools", Some(TOK), true))
            .await
            .unwrap();
        let v = body_json(resp).await;
        let compat = v["categories"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["category"] == "compat")
            .unwrap();
        assert_eq!(compat["enabled_count"], 0);
    }

    #[tokio::test]
    async fn post_unknown_target_is_400() {
        let (st, _v) = post_toggle(
            test_shared(),
            r#"{"action":"enable","targets":["not_a_real_tool"]}"#,
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn post_unknown_action_is_400() {
        let (st, _v) = post_toggle(
            test_shared(),
            r#"{"action":"frobnicate","targets":["json"]}"#,
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn post_readonly_strips_write_tools() {
        // Try to enable the 'manage' category (all write tools) in read-only mode.
        let (st, v) = post_toggle(shared_ro(), r#"{"action":"enable","targets":["manage"]}"#).await;
        assert_eq!(st, StatusCode::OK);
        let list = v["enabled_tools"].as_array().unwrap();
        for write_tool in crate::config::WRITE_TOOL_NAMES {
            assert!(
                !list.iter().any(|t| t == *write_tool),
                "read-only must strip write tool {write_tool}"
            );
        }
    }

    #[tokio::test]
    async fn post_requires_bearer_token() {
        let router = control_router(
            test_shared(),
            TOK.to_string(),
            "127.0.0.1:9787",
            McpAuth::default(),
        );
        let resp = router
            .oneshot(post_req(
                "/admin/tools",
                None,
                true,
                r#"{"action":"disable","targets":["json"]}"#,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn post_requires_ctl_header() {
        let router = control_router(
            test_shared(),
            TOK.to_string(),
            "127.0.0.1:9787",
            McpAuth::default(),
        );
        let resp = router
            .oneshot(post_req(
                "/admin/tools",
                Some(TOK),
                false,
                r#"{"action":"disable","targets":["json"]}"#,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn post_persists_to_sidecar_when_configured() {
        let dir = std::env::temp_dir().join(format!(
            "sfs-toggle-persist-{}-{}",
            std::process::id(),
            crate::state::generate_ctl_token().get(..8).unwrap_or("x")
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = crate::config::Config::from_directories(vec![dir.to_string_lossy().to_string()])
            .unwrap();
        let shared = Arc::new(SharedState::new(
            &cfg,
            Some(dir.join("surgicalfs.toml")),
            None,
        ));

        let (st, v) = post_toggle(shared, r#"{"action":"set","targets":["json"]}"#).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(v["persisted"], true);

        // The sidecar must exist and reload to the same set.
        let sidecar = dir.join("surgicalfs-state.json");
        assert!(sidecar.exists(), "sidecar not written");
        let reloaded = crate::state::read_sidecar(&sidecar).unwrap().unwrap();
        let expected: std::collections::HashSet<String> = ["json_query", "json_mutate"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(reloaded.enabled_set(), expected);
        // The write records the full tool list so a later upgrade can tell new tools
        // from ones the operator switched off.
        assert_eq!(reloaded.version, 2);
        assert_eq!(
            reloaded.known_set().len(),
            crate::config::all_tool_names().len()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ── GET /admin/tools descriptions (Phase 1) ──

    #[tokio::test]
    async fn admin_tools_includes_descriptions() {
        let shared = test_shared();
        // Populate one known description (run_http does this from compiled metadata).
        shared.tool_descriptions.write().unwrap().insert(
            "file_info".to_string(),
            "Get file metadata (test)".to_string(),
        );

        let router = control_router(
            shared,
            TOK.to_string(),
            "127.0.0.1:9787",
            McpAuth::default(),
        );
        let resp = router
            .oneshot(req("/admin/tools", Some(TOK), true))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let v = body_json(resp).await;

        let inspect = v["categories"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["category"] == "inspect")
            .unwrap();
        let file_info = inspect["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == "file_info")
            .unwrap();
        assert_eq!(file_info["description"], "Get file metadata (test)");
        // Tools without a populated description fall back to an empty string.
        let file_head = inspect["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == "file_head")
            .unwrap();
        assert_eq!(file_head["description"], "");
    }

    // ── POST /admin/server (Phase 1) ──

    /// SharedState wired with a shutdown channel; returns the live receiver so the
    /// test can observe the signal the handler sends.
    fn shared_with_shutdown() -> (
        Arc<SharedState>,
        tokio::sync::watch::Receiver<Option<crate::shared::ShutdownReason>>,
    ) {
        let (tx, rx) = tokio::sync::watch::channel(None::<crate::shared::ShutdownReason>);
        let tmp = std::env::temp_dir().to_string_lossy().to_string();
        let cfg = crate::config::Config::from_directories(vec![tmp]).unwrap();
        (Arc::new(SharedState::new(&cfg, None, Some(tx))), rx)
    }

    #[tokio::test]
    async fn admin_server_restart_sends_shutdown() {
        let (shared, mut rx) = shared_with_shutdown();
        let router = control_router(
            shared,
            TOK.to_string(),
            "127.0.0.1:9787",
            McpAuth::default(),
        );
        let resp = router
            .oneshot(post_req(
                "/admin/server",
                Some(TOK),
                true,
                r#"{"action":"restart"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let v = body_json(resp).await;
        assert_eq!(v["status"], "restarting");
        rx.changed().await.unwrap();
        assert_eq!(*rx.borrow(), Some(crate::shared::ShutdownReason::Restart));
    }

    #[tokio::test]
    async fn admin_server_stop_sends_shutdown() {
        let (shared, mut rx) = shared_with_shutdown();
        let router = control_router(
            shared,
            TOK.to_string(),
            "127.0.0.1:9787",
            McpAuth::default(),
        );
        let resp = router
            .oneshot(post_req(
                "/admin/server",
                Some(TOK),
                true,
                r#"{"action":"stop"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let v = body_json(resp).await;
        assert_eq!(v["status"], "stopping");
        rx.changed().await.unwrap();
        assert_eq!(*rx.borrow(), Some(crate::shared::ShutdownReason::Stop));
    }

    #[tokio::test]
    async fn admin_server_unknown_action_returns_400() {
        // Action is validated before the channel is touched, so even test_shared
        // (no shutdown channel) yields a clean 400, not a 500.
        let router = control_router(
            test_shared(),
            TOK.to_string(),
            "127.0.0.1:9787",
            McpAuth::default(),
        );
        let resp = router
            .oneshot(post_req(
                "/admin/server",
                Some(TOK),
                true,
                r#"{"action":"explode"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn admin_server_requires_auth() {
        let router = control_router(
            test_shared(),
            TOK.to_string(),
            "127.0.0.1:9787",
            McpAuth::default(),
        );
        let resp = router
            .oneshot(post_req(
                "/admin/server",
                None,
                true,
                r#"{"action":"restart"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn admin_server_requires_ctl_header() {
        // CSRF defense: a valid bearer without `X-SurgicalFS-Ctl: 1` is forbidden —
        // pins the requirement for the state-changing restart/stop route.
        let router = control_router(
            test_shared(),
            TOK.to_string(),
            "127.0.0.1:9787",
            McpAuth::default(),
        );
        let resp = router
            .oneshot(post_req(
                "/admin/server",
                Some(TOK),
                false,
                r#"{"action":"restart"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    // ── GET /analytics + /analytics/export (Phase 2) ──

    #[tokio::test]
    async fn analytics_endpoint_returns_session_data() {
        let resp = app()
            .oneshot(req("/analytics", Some(TOK), true))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let v = body_json(resp).await;
        // Session is always present; per-tool/per-repo are arrays; presentation
        // and logging status are present. Logging is disabled on test_shared.
        assert!(v["session"]["total_calls"].is_number());
        assert!(v["per_tool"].is_array());
        assert!(v["per_repo"].is_array());
        assert!(v["presentation"]["calls"].is_number());
        assert_eq!(v["logging_enabled"], false);
        // Day/week/month are null when logging is disabled.
        assert!(v["today"].is_null());
        assert!(v["chars_per_token"].as_f64().unwrap() > 0.0);
    }

    #[tokio::test]
    async fn analytics_export_returns_ndjson() {
        let resp = app()
            .oneshot(req("/analytics/export?range=today", Some(TOK), true))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let ct = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(ct.starts_with("application/x-ndjson"), "content-type: {ct}");
    }

    #[tokio::test]
    async fn analytics_requires_auth() {
        let resp = app().oneshot(req("/analytics", None, true)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    // ── /logs + /admin/auth (Phase 3) ──

    /// Unique temp dir per test (avoids cross-test races on the sidecar/log files).
    fn unique_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sfs-ctl-p3-{tag}-{}-{}",
            std::process::id(),
            crate::state::generate_ctl_token().get(..8).unwrap_or("x")
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// SharedState whose config has `[logging] log_dir` = `dir` and config source =
    /// `dir/surgicalfs.toml` (so the auth sidecar resolves next to it).
    fn shared_with_logdir(dir: &std::path::Path) -> Arc<SharedState> {
        let tmp = std::env::temp_dir().to_string_lossy().to_string();
        let mut cfg = crate::config::Config::from_directories(vec![tmp]).unwrap();
        cfg.logging.log_dir = dir.to_string_lossy().to_string();
        cfg.logging.retention_days = 30;
        Arc::new(SharedState::new(
            &cfg,
            Some(dir.join("surgicalfs.toml")),
            None,
        ))
    }

    #[tokio::test]
    async fn logs_endpoint_returns_file_list() {
        let dir = unique_dir("logs");
        // Two daily log files; the newer one is tailed.
        std::fs::write(
            dir.join("surgicalfs.log.2026-06-13"),
            "old line 1\nold line 2\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("surgicalfs.log.2026-06-14"),
            "{\"level\":\"INFO\",\"message\":\"hello\"}\n{\"level\":\"WARN\",\"message\":\"bye\"}\n",
        )
        .unwrap();
        let router = control_router(
            shared_with_logdir(&dir),
            TOK.to_string(),
            "127.0.0.1:9787",
            McpAuth::default(),
        );
        let resp = router
            .oneshot(req("/logs?lines=50", Some(TOK), true))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let v = body_json(resp).await;
        assert_eq!(v["enabled"], true);
        let files = v["files"].as_array().unwrap();
        assert_eq!(files.len(), 2);
        // Newest first.
        assert_eq!(files[0]["name"], "surgicalfs.log.2026-06-14");
        assert!(files[0]["size_bytes"].as_u64().unwrap() > 0);
        let tail = v["tail"].as_array().unwrap();
        assert_eq!(tail.len(), 2); // the newest file has 2 lines
        assert!(tail[1].as_str().unwrap().contains("bye"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn logs_endpoint_disabled_when_no_log_dir() {
        let resp = app().oneshot(req("/logs", Some(TOK), true)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let v = body_json(resp).await;
        assert_eq!(v["enabled"], false);
        assert_eq!(v["files"].as_array().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn logs_download_validates_filename() {
        // Path traversal attempt → 400, never touches the filesystem.
        let resp = app()
            .oneshot(req("/logs/download?file=../../etc/passwd", Some(TOK), true))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        // A bogus-but-shaped name → also rejected (not a valid date).
        let resp2 = app()
            .oneshot(req(
                "/logs/download?file=surgicalfs.log.not-a-date",
                Some(TOK),
                true,
            ))
            .await
            .unwrap();
        assert_eq!(resp2.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn admin_auth_get_reports_status() {
        // Fresh dir (no sidecar) + no TOML auth_token → disabled / none.
        let dir = unique_dir("authget");
        let router = control_router(
            shared_with_logdir(&dir),
            TOK.to_string(),
            "127.0.0.1:9787",
            McpAuth::default(),
        );
        let resp = router
            .oneshot(req("/admin/auth", Some(TOK), true))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let v = body_json(resp).await;
        assert_eq!(v["enabled"], false);
        assert_eq!(v["source"], "none");
        assert_eq!(v["sidecar_exists"], false);
        let note = v["note"].as_str().unwrap();
        assert!(
            note.contains("cannot send a custom Authorization header"),
            "{note}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn admin_auth_generate_writes_sidecar() {
        let dir = unique_dir("authgen");
        let shared = shared_with_logdir(&dir);
        let router = control_router(
            shared,
            TOK.to_string(),
            "127.0.0.1:9787",
            McpAuth::default(),
        );
        let resp = router
            .oneshot(post_req(
                "/admin/auth",
                Some(TOK),
                true,
                r#"{"action":"generate"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let v = body_json(resp).await;
        assert_eq!(v["action"], "generate");
        assert_eq!(v["restart_required"], true);
        assert!(v["token"].as_str().unwrap().len() >= 40);
        // The sidecar file was written next to the config.
        let sidecar = dir.join("surgicalfs-auth.token");
        assert!(sidecar.exists(), "auth sidecar not written");
        assert_eq!(
            std::fs::read_to_string(&sidecar).unwrap(),
            v["token"].as_str().unwrap()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn admin_auth_clear_removes_sidecar() {
        let dir = unique_dir("authclear");
        // Pre-write a sidecar.
        crate::state::write_auth_sidecar(&dir.join("surgicalfs-auth.token"), "preset").unwrap();
        let shared = shared_with_logdir(&dir);
        let router = control_router(
            shared,
            TOK.to_string(),
            "127.0.0.1:9787",
            McpAuth::default(),
        );
        let resp = router
            .oneshot(post_req(
                "/admin/auth",
                Some(TOK),
                true,
                r#"{"action":"clear"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_json(resp).await["action"], "clear");
        assert!(
            !dir.join("surgicalfs-auth.token").exists(),
            "auth sidecar should be removed"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ── /admin/oauth ──

    /// Shared state with a config dir and an OAuth runtime.
    fn oauth_shared(
        dir: &std::path::Path,
        settings: crate::state::OAuthSettings,
        with_full: bool,
    ) -> (Arc<SharedState>, Option<Arc<crate::oauth::full::FullState>>) {
        oauth_shared_with(dir, settings.clone(), settings, with_full)
    }

    /// Like `oauth_shared`, with distinct running and TOML settings.
    fn oauth_shared_with(
        dir: &std::path::Path,
        settings: crate::state::OAuthSettings,
        toml: crate::state::OAuthSettings,
        with_full: bool,
    ) -> (Arc<SharedState>, Option<Arc<crate::oauth::full::FullState>>) {
        let tmp = std::env::temp_dir().to_string_lossy().to_string();
        let cfg = crate::config::Config::from_directories(vec![tmp]).unwrap();
        let shared = Arc::new(SharedState::new(
            &cfg,
            Some(dir.join("surgicalfs.toml")),
            None,
        ));
        let policy = Arc::new(crate::oauth::policy::Policy::from_settings(&settings));
        let writer = Arc::new(crate::oauth::writer::SettingsWriter::new(
            dir.join("surgicalfs-oauth.json"),
            settings.clone(),
            toml,
            policy.clone(),
        ));
        let full = with_full.then(|| {
            Arc::new(
                crate::oauth::full::FullState::new(
                    &settings,
                    crate::oauth::store::Store::in_memory(),
                    policy.clone(),
                )
                .with_writer(writer.clone()),
            )
        });
        assert!(shared
            .oauth
            .set(crate::oauth::Runtime {
                settings,
                source: "config",
                full: full.clone(),
                policy,
                writer,
            })
            .is_ok());
        (shared, full)
    }

    fn fresh_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("sfs-ctl-oauth-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    async fn oauth_post(app: Router, body: serde_json::Value) -> (StatusCode, String) {
        let resp = app
            .oneshot(post_req("/admin/oauth", Some(TOK), true, &body.to_string()))
            .await
            .unwrap();
        let status = resp.status();
        let raw = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        (status, String::from_utf8_lossy(&raw).into_owned())
    }

    /// GET shape (spec §7) in auto mode, and the ctl-auth requirement.
    #[tokio::test]
    async fn admin_oauth_get_shape() {
        let dir = fresh_dir("shape");
        let settings = crate::state::OAuthSettings {
            mode: "auto_approve".into(),
            ..Default::default()
        };
        let (shared, _) = oauth_shared(&dir, settings, false);
        let app = || {
            control_router(
                shared.clone(),
                TOK.to_string(),
                "127.0.0.1:9787",
                McpAuth::default(),
            )
        };
        let v = body_json(
            app()
                .oneshot(req("/admin/oauth", Some(TOK), true))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(v["running"]["mode"], "auto_approve");
        assert_eq!(v["running"]["source"], "config");
        assert!(v["running"]["misconfigured"].is_null());
        assert!(v["running"]["providers"].as_array().unwrap().is_empty());
        assert!(v["pending"].is_null());
        assert_eq!(v["restart_required"], false);
        assert_eq!(v["access"]["allow_loopback_redirects"], true);
        assert!(v["access"]["allowed_redirect_uris"]
            .as_array()
            .unwrap()
            .is_empty());
        assert!(v["access"]["identities"].as_array().unwrap().is_empty());
        assert!(v["requests"]["apps"].as_array().unwrap().is_empty());
        assert!(v["requests"]["people"].as_array().unwrap().is_empty());
        assert!(v["clients"].as_array().unwrap().is_empty());
        assert_eq!(v["stats"]["clients"], 0);
        assert_eq!(v["stats"]["active_sessions"], 0);
        assert_eq!(v["browser_paths"], json!(["/authorize"]));
        assert_eq!(v["presets"].as_array().unwrap().len(), 4);
        assert_eq!(v["invites"], json!([]));
        assert_eq!(v["static_auth_enabled"], false);
        // revoke_all / remove_client need full mode running → 409.
        let (s, _) = oauth_post(app(), json!({"action": "revoke_all"})).await;
        assert_eq!(s, StatusCode::CONFLICT);
        let (s, _) = oauth_post(app(), json!({"action": "remove_client", "client_id": "x"})).await;
        assert_eq!(s, StatusCode::CONFLICT);
        // Unknown action → 400; no ctl auth → 401.
        let (s, _) = oauth_post(app(), json!({"action": "nope"})).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let resp = app()
            .oneshot(post_req(
                "/admin/oauth",
                None,
                true,
                r#"{"action":"reset"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Every `/admin/oauth` action against a running full-mode server, with
    /// secrets never returned and live changes taking effect immediately.
    #[tokio::test]
    async fn admin_oauth_every_action_full_mode() {
        use crate::oauth::full::tests as ft;
        let dir = fresh_dir("full");
        let idp = ft::mock_idp().await;
        let settings = crate::state::OAuthSettings {
            mode: "full".into(),
            issuer: ft::ISSUER.into(),
            providers: vec![ft::oidc_provider("idp", &idp)],
            ..Default::default()
        };
        let (shared, full) = oauth_shared(&dir, settings, true);
        let full = full.unwrap();
        assert!(
            full.misconfigured().is_none(),
            "zero identities is a valid first run"
        );
        let rt = shared.oauth.get().unwrap();
        let app = || {
            control_router(
                shared.clone(),
                TOK.to_string(),
                "127.0.0.1:9787",
                McpAuth::default(),
            )
        };
        let sidecar = dir.join("surgicalfs-oauth.json");

        // GET: provider view is secret-free and carries callback + status.
        let (s, text) = oauth_post(app(), json!({"action": "test_provider", "id": "idp"})).await;
        assert_eq!(s, StatusCode::OK, "{text}");
        assert!(!text.contains("fake-idp-secret"), "secret leaked: {text}");
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["test"]["ok"], true, "{}", v["test"]);
        let p = &v["running"]["providers"][0];
        assert_eq!(p["id"], "idp");
        assert_eq!(p["client_secret_set"], true);
        assert!(p.get("client_secret").is_none());
        assert_eq!(
            p["callback_url"],
            "https://mcp.example.com/oauth/idp/callback"
        );
        assert!(p["status"].is_string());
        assert_eq!(
            v["browser_paths"],
            json!(["/authorize", "/oauth/idp/callback"])
        );
        assert!(!sidecar.exists(), "test_provider writes nothing");
        let (s, _) = oauth_post(app(), json!({"action": "test_provider", "id": "nope"})).await;
        assert_eq!(s, StatusCode::NOT_FOUND);

        // Restart-applied: set_issuer / set_mode / put_provider → pending.
        let (s, _) = oauth_post(
            app(),
            json!({"action": "set_issuer", "issuer": "not-a-url"}),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert!(!sidecar.exists(), "rejected change writes nothing");
        let (s, _) = oauth_post(app(), json!({"action": "set_mode", "mode": "bogus"})).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, text) = oauth_post(
            app(),
            json!({"action": "put_provider", "id": "gh", "kind": "github", "name": "Code Host",
                   "client_id": "gh-id", "client_secret": "GH-TOP-SECRET"}),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{text}");
        assert!(!text.contains("GH-TOP-SECRET"), "secret leaked: {text}");
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["restart_required"], true);
        let gh = &v["pending"]["providers"][1];
        assert_eq!(gh["id"], "gh");
        assert_eq!(gh["client_secret_set"], true);
        assert!(gh.get("status").is_none());
        assert_eq!(
            gh["base_url"],
            crate::oauth::providers::github::DEFAULT_BASE_URL
        );
        assert_eq!(
            v["browser_paths"],
            json!(["/authorize", "/oauth/idp/callback", "/oauth/gh/callback"])
        );
        // Re-put without a secret keeps the stored one.
        let (s, _) = oauth_post(
            app(),
            json!({"action": "put_provider", "id": "gh", "name": "Renamed"}),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let stored = crate::state::read_oauth_sidecar(&sidecar).unwrap().unwrap();
        let gh = stored.providers.iter().find(|p| p.id == "gh").unwrap();
        assert_eq!(gh.client_secret, "GH-TOP-SECRET");
        assert_eq!(gh.name, "Renamed");
        for bad in [
            json!({"action": "put_provider", "id": "Bad Id", "kind": "oidc"}),
            json!({"action": "put_provider", "id": "x", "kind": "saml"}),
            json!({"action": "put_provider", "id": "x", "kind": "oidc", "issuer": "http://idp.example.com", "client_id": "c", "client_secret": "s"}),
            json!({"action": "put_provider", "id": "x", "kind": "oidc", "issuer": "https://idp.example.com"}),
        ] {
            let (s, t) = oauth_post(app(), bad.clone()).await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}: {t}");
        }
        let (s, text) = oauth_post(
            app(),
            json!({"action": "set_issuer", "issuer": "https://new.example.com/"}),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["pending"]["issuer"], "https://new.example.com");
        assert_eq!(
            v["running"]["issuer"],
            ft::ISSUER,
            "running unchanged until restart"
        );
        let (s, _) = oauth_post(app(), json!({"action": "set_mode", "mode": "full"})).await;
        assert_eq!(s, StatusCode::OK);

        // Live: apps.
        let pol = &rt.policy;
        assert!(pol.record_app_request("https://app.example.com/cb", "Some App"));
        let (s, text) = oauth_post(
            app(),
            json!({"action": "allow_app", "redirect_uri": "https://app.example.com/cb"}),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{text}");
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            v["access"]["allowed_redirect_uris"],
            json!(["https://app.example.com/cb"])
        );
        assert!(
            v["requests"]["apps"].as_array().unwrap().is_empty(),
            "approved request leaves the queue"
        );
        assert!(
            pol.redirect_allowed("https://app.example.com/cb"),
            "applied live"
        );
        for bad in [
            "javascript:alert(1)",
            "http://evil.example.com/cb",
            "https://a.example.com/#x",
        ] {
            let (s, _) =
                oauth_post(app(), json!({"action": "allow_app", "redirect_uri": bad})).await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}");
        }
        let (s, _) = oauth_post(
            app(),
            json!({"action": "remove_app", "redirect_uri": "https://app.example.com/cb"}),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert!(!pol.redirect_allowed("https://app.example.com/cb"));
        let (s, _) = oauth_post(
            app(),
            json!({"action": "remove_app", "redirect_uri": "https://app.example.com/cb"}),
        )
        .await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        assert!(pol.record_app_request("https://other.example.com/cb", ""));
        let (s, _) = oauth_post(
            app(),
            json!({"action": "dismiss_app", "redirect_uri": "https://other.example.com/cb"}),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert!(pol.app_requests().is_empty());
        let (s, _) = oauth_post(
            app(),
            json!({"action": "dismiss_app", "redirect_uri": "https://other.example.com/cb"}),
        )
        .await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        let (s, text) = oauth_post(app(), json!({"action": "set_loopback", "allow": false})).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&text).unwrap()["access"]
                ["allow_loopback_redirects"],
            false
        );
        assert!(!pol.redirect_allowed("http://127.0.0.1:9/cb"));
        let (s, _) = oauth_post(app(), json!({"action": "set_loopback"})).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);

        // Live: people. add_person (email) → token works; remove_person → dead.
        let (s, _) = oauth_post(
            app(),
            json!({"action": "add_person", "provider": "nope", "email": "me@example.com"}),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, _) = oauth_post(
            app(),
            json!({"action": "add_person", "provider": "idp", "email": "not-an-email"}),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, text) = oauth_post(
            app(),
            json!({"action": "add_person", "provider": "idp", "email": "Me@Example.com"}),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{text}");
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        let ident = v["access"]["identities"][0].clone();
        assert_eq!(ident["email"], "me@example.com");
        assert_eq!(ident["pinned"], false);
        assert_eq!(ident["provider"], "idp");
        assert_eq!(ident["via"], "email");
        assert!(ident["added_at"].as_i64().unwrap() > 0);
        assert!(ident["issuer_display"].is_null());
        let app2 = "https://app2.example.com/cb";
        let (s, _) = oauth_post(app(), json!({"action": "allow_app", "redirect_uri": app2})).await;
        assert_eq!(s, StatusCode::OK);
        let (cid, _) = full
            .store
            .register_client(vec![app2.into()], "App".into(), "none".into())
            .unwrap();
        let me = crate::oauth::store::TokenIdentity {
            pid: "idp".into(),
            uiss: idp.base.clone(),
            sub: "user-1".into(),
            email: "me@example.com".into(),
        };
        let tok = full
            .store
            .issue_tokens(
                &me,
                &cid,
                app2,
                &format!("{}/mcp", ft::ISSUER),
                None,
                full.store.epoch(),
            )
            .unwrap()
            .access_token;
        let bearer = format!("Bearer {tok}");
        assert!(full.check_bearer(Some(&bearer)));
        // put_provider that would re-point idp's identities is refused.
        let (s, text) = oauth_post(app(), json!({"action": "put_provider", "id": "idp", "issuer": "https://elsewhere.example.com"})).await;
        assert_eq!(s, StatusCode::CONFLICT, "{text}");
        let (s, _) = oauth_post(
            app(),
            json!({"action": "put_provider", "id": "idp", "kind": "github"}),
        )
        .await;
        assert_eq!(s, StatusCode::CONFLICT);
        let (s, _) = oauth_post(
            app(),
            json!({"action": "put_provider", "id": "idp", "name": "Renamed IdP"}),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "a label change is fine");
        let key = ident["key"].as_str().unwrap().to_string();
        let (s, _) = oauth_post(app(), json!({"action": "remove_person", "key": key})).await;
        assert_eq!(s, StatusCode::OK);
        assert!(
            !full.check_bearer(Some(&bearer)),
            "removed person rejected immediately"
        );
        let (s, _) = oauth_post(app(), json!({"action": "remove_person", "key": key})).await;
        assert_eq!(s, StatusCode::NOT_FOUND);

        // Turned-away sign-ins (F1.3): informational, honest fields only, no
        // subject, no unverified email or claimed name — and NO way to grant
        // from a row (`allow_person` no longer exists).
        let who = |sub: &str, email: Option<&str>| crate::oauth::providers::VerifiedIdentity {
            issuer: idp.base.clone(),
            subject: sub.into(),
            email: email.map(String::from),
            email_verified: email.is_some(),
            display: email
                .map(String::from)
                .unwrap_or_else(|| crate::oauth::providers::neutral_display(sub, &idp.base)),
            claimed_name: Some("The Real Operator".into()),
        };
        pol.record_person_request("idp", &who("secret-subject-123", None));
        pol.record_person_request("idp", &who("other-subject-456", Some("v@example.com")));
        let v = body_json(
            app()
                .oneshot(req("/admin/oauth", Some(TOK), true))
                .await
                .unwrap(),
        )
        .await;
        let text = v.to_string();
        assert!(
            !text.contains("secret-subject-123"),
            "subjects are not returned"
        );
        assert!(
            !text.contains("The Real Operator"),
            "claimed names are not returned"
        );
        let people = v["requests"]["people"].as_array().unwrap().clone();
        assert_eq!(people.len(), 2);
        let p0 = &people[0];
        assert_eq!(p0["display"], "account secret-s… at 127.0.0.1");
        assert_eq!(p0["issuer_host"], "127.0.0.1");
        assert!(p0["email"].is_null());
        assert_eq!(p0["verified"], false);
        assert!(p0.get("email_verified").is_none() && p0.get("subject").is_none());
        assert_eq!(people[1]["email"], "v@example.com");
        assert_eq!(people[1]["verified"], true);
        let r = p0["ref"].as_str().unwrap().to_string();
        // No queue row can grant access: the old action is gone.
        let (s, text) = oauth_post(app(), json!({"action": "allow_person", "ref": r})).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{text}");
        assert!(text.contains("Unknown action"));
        let (s, _) = oauth_post(app(), json!({"action": "dismiss_person", "ref": r})).await;
        assert_eq!(s, StatusCode::OK);
        let (s, _) = oauth_post(app(), json!({"action": "dismiss_person", "ref": r})).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        assert_eq!(pol.people_requests().len(), 1);

        // Invites (F1.1): create (code shown once in the response and in the
        // list), revoke, 404 for unknown.
        let (s, text) =
            oauth_post(app(), json!({"action": "create_invite", "label": "Kate"})).await;
        assert_eq!(s, StatusCode::OK, "{text}");
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        let code = v["invite"]["code"].as_str().unwrap().to_string();
        assert_eq!(code.len(), 11);
        assert_eq!(&code[5..6], "-");
        assert!(v["invite"]["expires_at"].as_i64().unwrap() > chrono::Utc::now().timestamp());
        assert_eq!(v["invites"][0]["code"], code.as_str());
        assert_eq!(v["invites"][0]["label"], "Kate");
        let url = format!("{}/authorize?invite={code}", ft::ISSUER);
        assert_eq!(v["invite"]["url"], url.as_str());
        assert_eq!(v["invites"][0]["url"], url.as_str());
        assert_eq!(v["invites"][0]["claimed"], false);
        // Claimed once used in a browser (the claim is a POST).
        let (_, _) = {
            let inv = rt.policy.invites();
            let st = full.clone();
            let resp = crate::oauth::full::router(st)
                .oneshot(
                    axum::http::Request::post("/authorize")
                        .header("content-type", "application/x-www-form-urlencoded")
                        .body(Body::from(format!("invite={}", inv[0].code)))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            ((), ())
        };
        let v = body_json(
            app()
                .oneshot(req("/admin/oauth", Some(TOK), true))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(v["invites"][0]["claimed"], true);
        let (s, _) = oauth_post(
            app(),
            json!({"action": "revoke_invite", "code": code.to_ascii_lowercase()}),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert!(rt.policy.invites().is_empty());
        let (s, _) = oauth_post(app(), json!({"action": "revoke_invite", "code": code})).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        let (s, _) = oauth_post(app(), json!({"action": "revoke_invite"})).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);

        // An identity for the delete_provider count below.
        let (s, _) = oauth_post(
            app(),
            json!({"action": "add_person", "provider": "idp", "email": "you@example.com"}),
        )
        .await;
        assert_eq!(s, StatusCode::OK);

        // Clients: listing + remove_client (token rejected at once).
        let v = body_json(
            app()
                .oneshot(req("/admin/oauth", Some(TOK), true))
                .await
                .unwrap(),
        )
        .await;
        let c = v["clients"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["client_id"] == cid.as_str())
            .unwrap()
            .clone();
        assert_eq!(c["name"], "App");
        assert_eq!(c["redirect_targets"], json!(["app2.example.com"]));
        assert_eq!(v["stats"]["clients"], 1);
        let (s, _) = oauth_post(app(), json!({"action": "remove_client", "client_id": cid})).await;
        assert_eq!(s, StatusCode::OK);
        assert!(!full.check_bearer(Some(&format!("Bearer {tok}"))));
        let (s, _) = oauth_post(app(), json!({"action": "remove_client", "client_id": cid})).await;
        assert_eq!(s, StatusCode::NOT_FOUND);

        // delete_provider removes its identities (and says how many), live.
        let (s, text) = oauth_post(app(), json!({"action": "delete_provider", "id": "gh"})).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&text).unwrap()["removed_identities"],
            0
        );
        let (s, text) = oauth_post(app(), json!({"action": "delete_provider", "id": "idp"})).await;
        assert_eq!(s, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["removed_identities"], 1);
        assert!(v["access"]["identities"].as_array().unwrap().is_empty());
        assert!(
            v["warning"].is_string(),
            "staged full mode without providers is flagged"
        );
        let (s, _) = oauth_post(app(), json!({"action": "delete_provider", "id": "idp"})).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        // set_mode full now refuses (no provider).
        let (s, _) = oauth_post(app(), json!({"action": "set_mode", "mode": "full"})).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);

        // revoke_all (live).
        let _rt = full.store.issue_refresh_token("c", &me, app2);
        let (s, text) = oauth_post(app(), json!({"action": "revoke_all"})).await;
        assert_eq!(s, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["revoked_refresh_tokens"], 1);
        assert_eq!(v["stats"]["active_sessions"], 0);

        // reset → sidecar deleted; the TOML applies at the next boot (its
        // loopback flag differs from the live one → restart required).
        let (s, text) = oauth_post(app(), json!({"action": "reset"})).await;
        assert_eq!(s, StatusCode::OK);
        assert!(!sidecar.exists());
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["restart_required"], true);
        assert_eq!(v["pending"]["mode"], "full");
        assert_eq!(v["pending"]["issuer"], ft::ISSUER);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// F4 (port of sr_reset_then_live_action_resurrects_running_mode): after
    /// `reset`, a live change stages the NEXT BOOT's restart fields (the
    /// TOML), not the running ones — the reset is not undone, and `pending`
    /// keeps showing it.
    #[tokio::test]
    async fn reset_then_live_action_keeps_the_reset() {
        let dir = fresh_dir("f4");
        let running = crate::state::OAuthSettings {
            mode: "auto_approve".into(),
            ..Default::default()
        };
        let toml = crate::state::OAuthSettings {
            mode: "full".into(),
            issuer: "https://mcp.example.com".into(),
            ..Default::default()
        };
        let (shared, _) = oauth_shared_with(&dir, running.clone(), toml, false);
        let path = dir.join("surgicalfs-oauth.json");
        crate::state::write_oauth_sidecar(&path, &running).unwrap();
        let app = || {
            control_router(
                shared.clone(),
                TOK.to_string(),
                "127.0.0.1:9787",
                McpAuth::default(),
            )
        };
        let (s, body) = oauth_post(app(), json!({"action": "reset"})).await;
        assert_eq!(s, StatusCode::OK, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["pending"]["mode"], "full", "reset staged the TOML (full)");
        let (s, body) = oauth_post(
            app(),
            json!({"action": "allow_app", "redirect_uri": "https://app.example.com/cb"}),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{body}");
        let sc = crate::state::read_oauth_sidecar(&path).unwrap().unwrap();
        assert_eq!(sc.mode, "full", "the reset is NOT undone");
        assert_eq!(sc.issuer, "https://mcp.example.com");
        assert_eq!(
            sc.allowed_redirect_uris,
            vec!["https://app.example.com/cb".to_string()]
        );
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            v["pending"]["mode"], "full",
            "dashboard still shows the change"
        );
        assert_eq!(v["restart_required"], true);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// F10 (port of sr_github_api_url_change_not_refused_with_pinned_identities):
    /// changing a GitHub provider's api_url while it has identities is refused
    /// like kind/issuer/base_url.
    #[tokio::test]
    async fn github_api_url_change_refused_with_identities() {
        let dir = fresh_dir("f10");
        let settings = crate::state::OAuthSettings {
            mode: "full".into(),
            issuer: "https://mcp.example.com".into(),
            providers: vec![crate::state::ProviderSettings {
                id: "gh".into(),
                kind: "github".into(),
                client_id: "c".into(),
                client_secret: "fake".into(),
                enabled: true,
                ..Default::default()
            }],
            identities: vec![crate::state::IdentityEntry {
                provider: "gh".into(),
                issuer: Some("https://github.com".into()),
                subject: Some("42".into()),
                ..Default::default()
            }],
            ..Default::default()
        };
        let (shared, _) = oauth_shared(&dir, settings, false);
        let app = || {
            control_router(
                shared.clone(),
                TOK.to_string(),
                "127.0.0.1:9787",
                McpAuth::default(),
            )
        };
        for change in [
            json!({"action": "put_provider", "id": "gh", "kind": "github", "api_url": "https://api.other-host.example"}),
            json!({"action": "put_provider", "id": "gh", "kind": "github", "base_url": "https://ghe.example"}),
        ] {
            let (s, body) = oauth_post(app(), change.clone()).await;
            assert_eq!(s, StatusCode::CONFLICT, "{change}: {body}");
            assert!(body.contains("API URL"), "{body}");
        }
        let (s, _) = oauth_post(
            app(),
            json!({"action": "put_provider", "id": "gh", "name": "Renamed"}),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        // Identity provenance in the view: a pinned entry with no stored
        // provenance reports via=config and its issuer host(+path).
        let v = body_json(
            app()
                .oneshot(req("/admin/oauth", Some(TOK), true))
                .await
                .unwrap(),
        )
        .await;
        let ident = &v["access"]["identities"][0];
        assert_eq!(ident["via"], "config");
        assert_eq!(ident["issuer_display"], "github.com");
        assert!(ident["added_at"].is_null());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// F6 + F7 on the control plane: dotless app schemes need `manual`;
    /// app rows carry `display` + `one_click`; an email person for a
    /// templated provider is refused; disabling / deleting a RUNNING
    /// provider blocks it immediately (and `blocked` is reported).
    #[tokio::test]
    async fn manual_apps_templated_people_and_blocked_providers() {
        use crate::oauth::full::tests as ft;
        let dir = fresh_dir("f6f7");
        let idp = ft::mock_idp().await;
        let mut multi = ft::oidc_provider("multi", &idp);
        multi.issuer = "https://login.example.net/{tenantid}/v2.0".into();
        let settings = crate::state::OAuthSettings {
            mode: "full".into(),
            issuer: ft::ISSUER.into(),
            providers: vec![ft::oidc_provider("idp", &idp)],
            ..Default::default()
        };
        let (shared, full) = oauth_shared(&dir, settings, true);
        let full = full.unwrap();
        let rt = shared.oauth.get().unwrap();
        let app = || {
            control_router(
                shared.clone(),
                TOK.to_string(),
                "127.0.0.1:9787",
                McpAuth::default(),
            )
        };

        let (s, body) = oauth_post(
            app(),
            json!({"action": "allow_app", "redirect_uri": "myapp://cb"}),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
        let (s, _) = oauth_post(
            app(),
            json!({"action": "allow_app", "redirect_uri": "myapp://cb", "manual": true}),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert!(rt.policy.redirect_allowed("myapp://cb"));
        let (s, _) = oauth_post(app(), json!({"action": "allow_app", "redirect_uri": "microsoft-edge:https://x.example/cb", "manual": true})).await;
        assert_eq!(
            s,
            StatusCode::BAD_REQUEST,
            "handler schemes are never allowed"
        );
        assert!(rt.policy.record_app_request("com.example.app:/cb", "App"));
        let v = body_json(
            app()
                .oneshot(req("/admin/oauth", Some(TOK), true))
                .await
                .unwrap(),
        )
        .await;
        let row = &v["requests"]["apps"][0];
        assert_eq!(row["display"], "com.example.app:/cb");
        assert_eq!(row["target"], "com.example.app:/cb");
        assert_eq!(row["one_click"], true);
        assert_eq!(v["running"]["providers"][0]["blocked"], false);

        // A provider whose configured issuer is a template can't take email
        // people (they could never match) — refused with an explanation.
        let (s, body) = oauth_post(app(), json!({"action": "put_provider", "id": "multi", "kind": "oidc", "issuer": multi.issuer, "client_id": "c", "client_secret": "s"})).await;
        assert_eq!(s, StatusCode::OK, "{body}");
        let (s, body) = oauth_post(
            app(),
            json!({"action": "add_person", "provider": "multi", "email": "me@example.com"}),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
        assert!(body.contains("multi-tenant"), "{body}");
        // …and one KNOWN from (cached) discovery to be multi-tenant too.
        idp.doc.lock().unwrap()["issuer"] = json!(format!("{}/{{tenantid}}/v2.0", idp.base));
        let mut p = ft::oidc_provider("tenanted", &idp);
        p.issuer = format!("{}/common/v2.0", idp.base);
        let s2 = crate::state::OAuthSettings {
            mode: "full".into(),
            issuer: ft::ISSUER.into(),
            providers: vec![p],
            ..Default::default()
        };
        let dir2 = fresh_dir("f7t");
        let (shared2, full2) = oauth_shared(&dir2, s2, true);
        let full2 = full2.unwrap();
        let app2 = || {
            control_router(
                shared2.clone(),
                TOK.to_string(),
                "127.0.0.1:9787",
                McpAuth::default(),
            )
        };
        assert_eq!(
            full2.provider_templated("tenanted"),
            None,
            "unknown before discovery"
        );
        assert!(full2.check_provider("tenanted").await.unwrap().is_ok());
        assert_eq!(full2.provider_templated("tenanted"), Some(true));
        let (s, body) = oauth_post(
            app2(),
            json!({"action": "add_person", "provider": "tenanted", "email": "me@example.com"}),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
        idp.doc.lock().unwrap()["issuer"] = json!(idp.base.clone());
        let _ = std::fs::remove_dir_all(&dir2);

        // Disabling a running provider blocks it at once (restart re-enables).
        let (cid, _) = full
            .store
            .register_client(
                vec!["http://127.0.0.1:9/cb".into()],
                "A".into(),
                "none".into(),
            )
            .unwrap();
        let me = crate::oauth::store::TokenIdentity {
            pid: "idp".into(),
            uiss: idp.base.clone(),
            sub: "user-1".into(),
            email: String::new(),
        };
        let (s, _) = oauth_post(
            app(),
            json!({"action": "add_person", "provider": "idp", "email": "me@example.com"}),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        // Pin the identity so the email/issuer rule is irrelevant here.
        {
            let mut d = rt.policy.snapshot();
            d.identities.push(crate::state::IdentityEntry {
                provider: "idp".into(),
                issuer: Some(idp.base.clone()),
                subject: Some("user-1".into()),
                ..Default::default()
            });
            rt.policy.replace(d);
        }
        let tok = full
            .store
            .issue_tokens(
                &me,
                &cid,
                "http://127.0.0.1:9/cb",
                &format!("{}/mcp", ft::ISSUER),
                None,
                full.store.epoch(),
            )
            .unwrap()
            .access_token;
        let bearer = format!("Bearer {tok}");
        assert!(full.check_bearer(Some(&bearer)));
        let (s, body) = oauth_post(
            app(),
            json!({"action": "put_provider", "id": "idp", "enabled": false}),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["running"]["providers"][0]["blocked"], true);
        assert_eq!(v["running"]["providers"][0]["blocked_reason"], "turned off");
        assert!(rt.policy.is_blocked("idp"));
        assert!(
            !full.check_bearer(Some(&bearer)),
            "blocked provider denied immediately"
        );
        let (s, _) = oauth_post(
            app(),
            json!({"action": "put_provider", "id": "idp", "enabled": true}),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert!(
            full.check_bearer(Some(&bearer)),
            "re-enabled before restart → unblocked"
        );
        let v = body_json(
            app()
                .oneshot(req("/admin/oauth", Some(TOK), true))
                .await
                .unwrap(),
        )
        .await;
        assert!(v["running"]["providers"][0]["blocked_reason"].is_null());
        // N1: re-pointing the running provider (client_id) blocks it live.
        let (s, body) = oauth_post(
            app(),
            json!({"action": "put_provider", "id": "idp", "client_id": "another-client"}),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            v["running"]["providers"][0]["blocked_reason"],
            "changed — restart to apply"
        );
        assert!(
            !full.check_bearer(Some(&bearer)),
            "re-pointed provider denied live"
        );
        let (s, _) = oauth_post(
            app(),
            json!({"action": "put_provider", "id": "idp", "client_id": "client-id-at-idp"}),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert!(
            full.check_bearer(Some(&bearer)),
            "back to the running entry → unblocked"
        );
        let (s, body) = oauth_post(
            app(),
            json!({"action": "put_provider", "id": "multi", "client_id": "c2"}),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{body}");
        assert!(
            !rt.policy.is_blocked("multi"),
            "not running → never 'blocked'"
        );
        let (s, _) = oauth_post(app(), json!({"action": "delete_provider", "id": "idp"})).await;
        assert_eq!(s, StatusCode::OK);
        assert!(
            !full.check_bearer(Some(&bearer)),
            "deleted provider denied immediately"
        );
        let v = body_json(
            app()
                .oneshot(req("/admin/oauth", Some(TOK), true))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(v["running"]["providers"][0]["blocked_reason"], "removed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An existing-but-unreadable sidecar refuses every change except reset;
    /// a failed sidecar write leaves the live policy untouched.
    #[tokio::test]
    async fn admin_oauth_unreadable_sidecar_and_failed_write() {
        let dir = fresh_dir("corrupt");
        let (shared, _) = oauth_shared(&dir, crate::state::OAuthSettings::default(), false);
        let app = || {
            control_router(
                shared.clone(),
                TOK.to_string(),
                "127.0.0.1:9787",
                McpAuth::default(),
            )
        };
        let sidecar = dir.join("surgicalfs-oauth.json");
        std::fs::write(&sidecar, "not json").unwrap();
        let (s, _) = oauth_post(
            app(),
            json!({"action": "allow_app", "redirect_uri": "https://a.example.com/cb"}),
        )
        .await;
        assert_eq!(s, StatusCode::CONFLICT);
        assert_eq!(
            std::fs::read_to_string(&sidecar).unwrap(),
            "not json",
            "file untouched"
        );
        let v = body_json(
            app()
                .oneshot(req("/admin/oauth", Some(TOK), true))
                .await
                .unwrap(),
        )
        .await;
        assert!(v["pending_error"].is_string());
        let (s, _) = oauth_post(app(), json!({"action": "reset"})).await;
        assert_eq!(s, StatusCode::OK);
        assert!(!sidecar.exists());

        // Write failure (the .tmp path is a directory) → 500, nothing live.
        std::fs::create_dir_all(dir.join("surgicalfs-oauth.json.tmp")).unwrap();
        let (s, _) = oauth_post(
            app(),
            json!({"action": "allow_app", "redirect_uri": "https://a.example.com/cb"}),
        )
        .await;
        assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
        let rt = shared.oauth.get().unwrap();
        assert!(
            !rt.policy.redirect_allowed("https://a.example.com/cb"),
            "live state unchanged"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn admin_auth_requires_auth() {
        // The state-changing route must be behind ctl auth.
        let resp = app()
            .oneshot(post_req(
                "/admin/auth",
                None,
                true,
                r#"{"action":"generate"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    // ── Dashboard assets + /admin/logging (Phase 4) ──

    fn content_type(resp: &Response) -> String {
        resp.headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string()
    }

    #[tokio::test]
    async fn dashboard_css_serves_content_type() {
        // Unauthenticated (None bearer, no ctl header), like /dashboard.
        let resp = app()
            .oneshot(req("/dashboard.css", None, false))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(content_type(&resp).starts_with("text/css"));
        let bytes = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        assert!(!bytes.is_empty(), "css body should be non-empty");
    }

    #[tokio::test]
    async fn dashboard_js_serves_content_type() {
        let resp = app()
            .oneshot(req("/dashboard.js", None, false))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(content_type(&resp).starts_with("application/javascript"));
    }

    #[tokio::test]
    async fn dashboard_assets_need_no_auth() {
        // Both assets are reachable with NO auth headers at all (200, not 401/403).
        for path in ["/dashboard.css", "/dashboard.js"] {
            let resp = app().oneshot(req(path, None, false)).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{path} should need no auth");
            // And are never stored.
            let cc = resp
                .headers()
                .get("cache-control")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            assert_eq!(cc, "no-store", "{path} cache-control");
        }
    }

    #[tokio::test]
    async fn admin_logging_get_reports_status() {
        // shared_with_logdir sets [logging] log_dir → enabled, source "config".
        let dir = unique_dir("logget");
        let router = control_router(
            shared_with_logdir(&dir),
            TOK.to_string(),
            "127.0.0.1:9787",
            McpAuth::default(),
        );
        let resp = router
            .oneshot(req("/admin/logging", Some(TOK), true))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let v = body_json(resp).await;
        assert_eq!(v["enabled"], true);
        assert_eq!(v["source"], "config");
        assert_eq!(v["sidecar_exists"], false);
        assert!(v["log_dir"].is_string());
        assert!(v["retention_days"].is_number());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn admin_logging_enable_writes_sidecar() {
        let dir = unique_dir("logenable");
        let router = control_router(
            shared_with_logdir(&dir),
            TOK.to_string(),
            "127.0.0.1:9787",
            McpAuth::default(),
        );
        let resp = router
            .oneshot(post_req(
                "/admin/logging",
                Some(TOK),
                true,
                r#"{"action":"enable"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let v = body_json(resp).await;
        assert_eq!(v["action"], "enable");
        assert_eq!(v["restart_required"], true);
        assert!(v["log_dir"].as_str().unwrap().ends_with("logs"));
        // Phase 4.5: enable also sets analytics (same dir) and reports it back.
        assert_eq!(v["analytics_log_dir"], v["log_dir"]);
        // The sidecar was written next to the config, with both subsystems set.
        let sidecar = dir.join("surgicalfs-logging.json");
        assert!(sidecar.exists(), "logging sidecar not written");
        let sc = crate::state::read_logging_sidecar(&sidecar).unwrap();
        assert!(
            !sc.analytics_log_dir.is_empty(),
            "analytics dir not persisted"
        );
        assert_eq!(sc.analytics_log_dir, sc.log_dir);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn admin_logging_disable_writes_empty_sidecar() {
        let dir = unique_dir("logdisable");
        // Pre-write an "enabled" sidecar.
        crate::state::write_logging_sidecar(&dir.join("surgicalfs-logging.json"), "X", 10, "X", 90)
            .unwrap();
        let router = control_router(
            shared_with_logdir(&dir),
            TOK.to_string(),
            "127.0.0.1:9787",
            McpAuth::default(),
        );
        let resp = router
            .oneshot(post_req(
                "/admin/logging",
                Some(TOK),
                true,
                r#"{"action":"disable"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_json(resp).await["action"], "disable");
        // Phase 4.6: disable RECORDS the off-intent as an empty-log_dir sidecar
        // (not a delete), so GET can report pending:disabled and the next boot
        // starts with logging off.
        let sidecar = dir.join("surgicalfs-logging.json");
        assert!(
            sidecar.exists(),
            "disable should leave an explicit off sidecar"
        );
        let sc = crate::state::read_logging_sidecar(&sidecar).unwrap();
        assert!(
            sc.log_dir.is_empty(),
            "disable sidecar must have empty log_dir"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn admin_logging_get_includes_pending() {
        let dir = unique_dir("logpending");
        // Running state = enabled via [logging] log_dir (shared_with_logdir).
        // Pre-write a DISABLE sidecar (empty log_dir) → pending is disabled,
        // differs from the running (enabled) state → restart_required true.
        crate::state::write_logging_sidecar(&dir.join("surgicalfs-logging.json"), "", 0, "", 90)
            .unwrap();
        let router = control_router(
            shared_with_logdir(&dir),
            TOK.to_string(),
            "127.0.0.1:9787",
            McpAuth::default(),
        );
        let resp = router
            .oneshot(req("/admin/logging", Some(TOK), true))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let v = body_json(resp).await;
        // Running stays enabled (boot config); pending reflects the sidecar.
        assert_eq!(v["enabled"], true, "running state stays enabled");
        assert!(v["pending"].is_object(), "pending must reflect the sidecar");
        assert_eq!(
            v["pending"]["enabled"], false,
            "empty-dir sidecar = pending disabled"
        );
        assert_eq!(
            v["restart_required"], true,
            "pending differs from running → restart required"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ── /admin/limits (live file-size limits) ──

    /// SharedState with config source `dir/surgicalfs.toml` (limits sidecar → dir).
    fn shared_with_source(dir: &std::path::Path) -> Arc<SharedState> {
        let cfg = crate::config::Config::from_directories(vec![dir.to_string_lossy().to_string()])
            .unwrap();
        Arc::new(SharedState::new(
            &cfg,
            Some(dir.join("surgicalfs.toml")),
            None,
        ))
    }

    async fn post_limits(shared: Arc<SharedState>, body: &str) -> (StatusCode, serde_json::Value) {
        let router = control_router(
            shared,
            TOK.to_string(),
            "127.0.0.1:9787",
            McpAuth::default(),
        );
        let resp = router
            .oneshot(post_req("/admin/limits", Some(TOK), true, body))
            .await
            .unwrap();
        let status = resp.status();
        (status, body_json(resp).await)
    }

    #[tokio::test]
    async fn admin_limits_get_reports_config_defaults() {
        let resp = app()
            .oneshot(req("/admin/limits", Some(TOK), true))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let v = body_json(resp).await;
        assert_eq!(v["max_file_size"], 5_242_880);
        assert!(v["max_pdf_file_size"].is_null());
        assert_eq!(v["effective_pdf_file_size"], 5_242_880);
        assert!(v["max_image_file_size"].is_null());
        assert_eq!(v["effective_image_file_size"], 5_242_880);
        assert!(v["max_pptx_file_size"].is_null());
        assert_eq!(v["effective_pptx_file_size"], 5_242_880);
        assert!(v["config"]["max_image_file_size"].is_null());
        assert!(v["config"]["max_pptx_file_size"].is_null());
        assert_eq!(v["config"]["max_file_size"], 5_242_880);
        assert_eq!(v["source"], "config");
        assert_eq!(v["persisted"], false); // no config source → live-only
        assert_eq!(v["restart_required"], false);
    }

    #[tokio::test]
    async fn admin_limits_requires_auth() {
        let resp = app()
            .oneshot(post_req(
                "/admin/limits",
                None,
                true,
                r#"{"action":"reset"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn admin_limits_set_applies_live_and_persists_then_reset_restores() {
        let dir = unique_dir("limits");
        let shared = shared_with_source(&dir);
        let sidecar = dir.join("surgicalfs-limits.json");

        let (st, v) = post_limits(
            shared.clone(),
            r#"{"action":"set","max_file_size":20971520,"max_pdf_file_size":41943040}"#,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        // Live: the shared atomics (what the PathGuard reads) changed.
        assert_eq!(shared.size_limits.max_file_size(), 20_971_520);
        assert_eq!(shared.size_limits.pdf_override(), Some(41_943_040));
        assert_eq!(v["source"], "sidecar");
        assert_eq!(v["persisted"], true);
        assert_eq!(v["restart_required"], false);
        // Persisted: the sidecar reloads to the same values.
        let sc = crate::state::read_limits_sidecar(&sidecar)
            .unwrap()
            .unwrap();
        assert_eq!(sc.max_file_size, 20_971_520);
        assert_eq!(sc.max_pdf_file_size, Some(41_943_040));

        // null PDF limit → PDFs follow the global limit.
        let (st, v) = post_limits(
            shared.clone(),
            r#"{"action":"set","max_file_size":10485760,"max_pdf_file_size":null}"#,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(v["max_pdf_file_size"].is_null());
        assert_eq!(v["effective_pdf_file_size"], 10_485_760);

        // Reset: sidecar removed, TOML values restored live.
        let (st, v) = post_limits(shared.clone(), r#"{"action":"reset"}"#).await;
        assert_eq!(st, StatusCode::OK);
        assert!(!sidecar.exists(), "reset must delete the sidecar");
        assert_eq!(shared.size_limits.max_file_size(), 5_242_880);
        assert_eq!(shared.size_limits.pdf_override(), None);
        assert_eq!(v["source"], "config");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn admin_limits_rejects_bad_requests_without_changing_limits() {
        let shared = test_shared();
        for body in [
            r#"{"action":"set","max_file_size":1024}"#, // below 1 MiB
            r#"{"action":"set","max_file_size":2147483648}"#, // above 1 GiB
            r#"{"action":"set","max_file_size":10485760,"max_pdf_file_size":0}"#,
            r#"{"action":"set","max_file_size":10485760,"max_image_file_size":0}"#,
            r#"{"action":"set","max_file_size":10485760,"max_image_file_size":1024}"#,
            r#"{"action":"set","max_file_size":10485760,"max_pptx_file_size":2147483648}"#,
            r#"{"action":"set"}"#, // missing max_file_size
            r#"{"action":"bogus"}"#,
        ] {
            let (st, _) = post_limits(shared.clone(), body).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
        }
        assert_eq!(shared.size_limits.max_file_size(), 5_242_880);
        assert_eq!(shared.size_limits.pdf_override(), None);
        assert_eq!(shared.size_limits.image_override(), None);
        assert_eq!(shared.size_limits.pptx_override(), None);
    }

    /// The error for an out-of-range per-type limit names the offending key.
    #[tokio::test]
    async fn admin_limits_bad_value_error_names_the_key() {
        let router = control_router(
            test_shared(),
            TOK.to_string(),
            "127.0.0.1:9787",
            McpAuth::default(),
        );
        let resp = router
            .oneshot(post_req(
                "/admin/limits",
                Some(TOK),
                true,
                r#"{"action":"set","max_file_size":10485760,"max_pptx_file_size":5}"#,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let msg = String::from_utf8_lossy(&body);
        assert!(msg.contains("max_pptx_file_size"), "{msg}");
        assert!(!msg.contains("max_image_file_size"), "{msg}");
    }

    /// v0.7 per-type limits over `/admin/limits`: ABSENT key = unchanged, `null` =
    /// follow `max_file_size`, number = override; applied live, persisted, and
    /// restored by `reset` (to the TOML values, which here are non-default).
    #[tokio::test]
    async fn admin_limits_never_writes_an_out_of_range_inherited_value() {
        // A live image override outside MIN..=MAX (only possible from a config built
        // in code; TOML loading refuses it) must not be copied into the sidecar,
        // where it would make the file unloadable at the next boot.
        let dir = unique_dir("limits-clamp");
        let mut cfg =
            crate::config::Config::from_directories(vec![dir.to_string_lossy().to_string()])
                .unwrap();
        cfg.security.max_image_file_size = Some(2 << 30);
        cfg.security.max_pptx_file_size = Some(1 << 10);
        let shared = Arc::new(SharedState::new(
            &cfg,
            Some(dir.join("surgicalfs.toml")),
            None,
        ));
        let (st, v) = post_limits(
            shared.clone(),
            r#"{"action":"set","max_file_size":10485760}"#,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(
            v["clamped"],
            json!(["max_image_file_size", "max_pptx_file_size"])
        );
        assert_eq!(v["max_image_file_size"], SizeLimits::MAX);
        assert_eq!(v["max_pptx_file_size"], SizeLimits::MIN);
        let sc = crate::state::read_limits_sidecar(&dir.join("surgicalfs-limits.json"))
            .expect("the sidecar loads")
            .unwrap();
        assert_eq!(sc.max_image_file_size, Some(Some(SizeLimits::MAX)));
        assert_eq!(sc.max_pptx_file_size, Some(Some(SizeLimits::MIN)));
        // In-range values are never reported as clamped.
        let (_, v) = post_limits(
            shared.clone(),
            r#"{"action":"set","max_file_size":10485760}"#,
        )
        .await;
        assert!(v.get("clamped").is_none(), "{v}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn admin_limits_image_and_pptx_tristate_live_persist_and_reset() {
        let dir = unique_dir("limits-img");
        let mut cfg =
            crate::config::Config::from_directories(vec![dir.to_string_lossy().to_string()])
                .unwrap();
        cfg.security.max_image_file_size = Some(12 << 20);
        let shared = Arc::new(SharedState::new(
            &cfg,
            Some(dir.join("surgicalfs.toml")),
            None,
        ));
        let sidecar = dir.join("surgicalfs-limits.json");
        assert_eq!(shared.size_limits.image_override(), Some(12 << 20)); // from TOML

        // Numbers: both overrides applied live and reported with their effective values.
        let (st, v) = post_limits(
            shared.clone(),
            r#"{"action":"set","max_file_size":10485760,"max_image_file_size":31457280,"max_pptx_file_size":52428800}"#,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(shared.size_limits.image_override(), Some(30 << 20));
        assert_eq!(shared.size_limits.pptx_override(), Some(50 << 20));
        assert_eq!(v["max_image_file_size"], 31_457_280);
        assert_eq!(v["effective_image_file_size"], 31_457_280);
        assert_eq!(v["effective_pptx_file_size"], 52_428_800);
        assert_eq!(v["config"]["max_image_file_size"], 12_582_912);
        assert!(v["config"]["max_pptx_file_size"].is_null());
        let sc = crate::state::read_limits_sidecar(&sidecar)
            .unwrap()
            .unwrap();
        assert_eq!(sc.max_image_file_size, Some(Some(30 << 20)));
        assert_eq!(sc.max_pptx_file_size, Some(Some(50 << 20)));

        // Keys ABSENT: both stay as they are (only max_file_size changes).
        let (st, v) = post_limits(
            shared.clone(),
            r#"{"action":"set","max_file_size":20971520}"#,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(shared.size_limits.max_file_size(), 20 << 20);
        assert_eq!(shared.size_limits.image_override(), Some(30 << 20));
        assert_eq!(shared.size_limits.pptx_override(), Some(50 << 20));

        // The existing PDF key keeps its old meaning: absent = follow max_file_size.
        let (st, _) = post_limits(
            shared.clone(),
            r#"{"action":"set","max_file_size":20971520,"max_pdf_file_size":41943040}"#,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(shared.size_limits.pdf_override(), Some(40 << 20));
        let (st, _) = post_limits(
            shared.clone(),
            r#"{"action":"set","max_file_size":20971520}"#,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(shared.size_limits.pdf_override(), None);
        assert_eq!(shared.size_limits.image_override(), Some(30 << 20));

        // null: follow the general limit.
        let (st, v) = post_limits(
            shared.clone(),
            r#"{"action":"set","max_file_size":20971520,"max_image_file_size":null}"#,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert!(v["max_image_file_size"].is_null());
        assert_eq!(v["effective_image_file_size"], 20_971_520);
        assert_eq!(shared.size_limits.pptx_override(), Some(50 << 20)); // untouched
        let sc = crate::state::read_limits_sidecar(&sidecar)
            .unwrap()
            .unwrap();
        assert_eq!(sc.max_image_file_size, Some(None));

        // Reset: sidecar gone; the TOML image value returns, pptx back to follow-general.
        let (st, v) = post_limits(shared.clone(), r#"{"action":"reset"}"#).await;
        assert_eq!(st, StatusCode::OK);
        assert!(!sidecar.exists());
        assert_eq!(shared.size_limits.image_override(), Some(12 << 20));
        assert_eq!(shared.size_limits.pptx_override(), None);
        assert_eq!(shared.size_limits.max_file_size(), 5_242_880);
        assert_eq!(v["source"], "config");
        assert_eq!(v["effective_pptx_file_size"], 5_242_880);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ── Own-address guard (DNS rebinding) ──

    /// The three representative routes: the unauthenticated page (which embeds
    /// the token), an authed API route, and the SSE feed.
    fn guard_routes() -> [String; 3] {
        [
            "/dashboard".to_string(),
            "/health".to_string(),
            "/events".to_string(),
        ]
    }

    /// GET `uri` with the given Host header values (none, one or several) plus
    /// the auth headers an API route needs.
    fn req_with_hosts(uri: &str, hosts: &[&str]) -> Request<Body> {
        let mut b = Request::builder()
            .uri(uri)
            .method("GET")
            .header("authorization", format!("Bearer {TOK}"))
            .header("x-surgicalfs-ctl", "1");
        for h in hosts {
            b = b.header("host", *h);
        }
        b.body(Body::empty()).unwrap()
    }

    #[tokio::test]
    async fn own_address_hosts_are_accepted_on_every_kind_of_route() {
        for host in [
            "127.0.0.1:9787",
            "localhost:9787",
            "[::1]:9787",
            "LocalHost:9787",
        ] {
            for uri in guard_routes() {
                let resp = app().oneshot(req_with_hosts(&uri, &[host])).await.unwrap();
                assert_eq!(resp.status(), StatusCode::OK, "{host} {uri}");
            }
        }
    }

    /// F4: a non-loopback bind contributes no name (it is refused at load
    /// anyway); another loopback literal does.
    #[test]
    fn authorities_are_loopback_only() {
        let a = ctl_authorities("192.168.1.5:9787");
        assert!(!a.iter().any(|n| n.starts_with("192.168.")), "{a:?}");
        assert_eq!(a.len(), 3);
        let a = ctl_authorities("127.0.0.2:9787");
        assert!(a.contains(&"127.0.0.2:9787".to_string()), "{a:?}");
    }

    #[tokio::test]
    async fn foreign_and_malformed_hosts_are_refused_everywhere() {
        let bad: [&[&str]; 9] = [
            &["attacker.example:9787"],
            &["127.0.0.1.attacker.example:9787"],
            &["127.0.0.1:9788"],
            &["127.0.0.1"],
            &[""],
            &["127.0.0.1.:9787"],
            &["user@127.0.0.1:9787"],
            &[],
            &["127.0.0.1:9787", "attacker.example:9787"],
        ];
        for hosts in bad {
            for uri in guard_routes() {
                let resp = app().oneshot(req_with_hosts(&uri, hosts)).await.unwrap();
                assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{hosts:?} {uri}");
                assert_eq!(
                    resp.headers()
                        .get("cache-control")
                        .and_then(|v| v.to_str().ok()),
                    Some("no-store")
                );
                let body = to_bytes(resp.into_body(), 1 << 16).await.unwrap();
                let body = String::from_utf8_lossy(&body);
                assert!(!body.contains(TOK), "token leaked for {hosts:?} {uri}");
                assert!(body.contains("only answers requests addressed to its own local address"));
            }
        }
    }

    #[tokio::test]
    async fn absolute_form_uri_must_agree_with_host() {
        let resp = app()
            .oneshot(req_with_hosts(
                "http://attacker.example:9787/dashboard",
                &["127.0.0.1:9787"],
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        // HTTP/2 style: no Host header, authority in the URI.
        let resp = app()
            .oneshot(req_with_hosts("http://127.0.0.1:9787/dashboard", &[]))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    fn post_with_origin(origin: Option<&str>) -> Request<Body> {
        let mut b = Request::builder()
            .uri("/admin/tools")
            .method("POST")
            .header("host", OWN_HOST)
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {TOK}"))
            .header("x-surgicalfs-ctl", "1");
        if let Some(o) = origin {
            b = b.header("origin", o);
        }
        b.body(Body::from(r#"{"action":"enable","targets":["inspect"]}"#))
            .unwrap()
    }

    #[tokio::test]
    async fn changes_from_a_foreign_origin_are_refused_even_with_the_token() {
        for origin in [
            "http://attacker.example:9787",
            "null",
            "http://127.0.0.1:9788",
        ] {
            let resp = app().oneshot(post_with_origin(Some(origin))).await.unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{origin}");
        }
        for origin in [
            None,
            Some("http://127.0.0.1:9787"),
            Some("http://localhost:9787"),
            Some("http://[::1]:9787"),
        ] {
            let resp = app().oneshot(post_with_origin(origin)).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{origin:?}");
        }
    }

    #[test]
    fn cors_and_origin_check_share_one_list() {
        let o = ctl_origins("127.0.0.1:9787");
        assert_eq!(
            o,
            vec![
                "http://127.0.0.1:9787",
                "http://localhost:9787",
                "http://[::1]:9787"
            ]
        );
        assert_eq!(OwnAddress::new("127.0.0.1:9787").origins.as_slice(), o);
        assert!(!ctl_origins("0.0.0.0:9000").contains(&"http://0.0.0.0:9000".to_string()));
        assert_eq!(log_safe("a\u{202E}b\nc"), "a?b?c");
    }

    #[tokio::test]
    async fn cors_preflight_allows_the_ipv6_loopback_origin() {
        let preflight = Request::builder()
            .uri("/health")
            .method("OPTIONS")
            .header("host", "[::1]:9787")
            .header("origin", "http://[::1]:9787")
            .header("access-control-request-method", "GET")
            .body(Body::empty())
            .unwrap();
        let resp = app().oneshot(preflight).await.unwrap();
        assert_eq!(
            resp.headers()
                .get("access-control-allow-origin")
                .and_then(|v| v.to_str().ok()),
            Some("http://[::1]:9787")
        );
    }

    // ── Part 4: response headers, no inline script, auth fields ──

    const SEVEN: [(&str, &str); 7] = [
        ("x-frame-options", "DENY"),
        ("content-security-policy", CTL_CSP),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-resource-policy", "same-origin"),
        ("cache-control", "no-store"),
    ];

    fn assert_seven(resp: &Response, what: &str) {
        for (name, want) in SEVEN {
            let got = resp
                .headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("<missing>");
            assert_eq!(got, want, "{what}: {name}");
        }
    }

    /// F1.1: every route and every status carries the seven headers.
    #[tokio::test]
    async fn every_response_carries_the_security_headers() {
        let cases: Vec<(Request<Body>, StatusCode, &str)> = vec![
            (req("/dashboard", None, false), StatusCode::OK, "dashboard"),
            (req("/dashboard.css", None, false), StatusCode::OK, "css"),
            (req("/dashboard.js", None, false), StatusCode::OK, "js"),
            (req("/health", Some(TOK), true), StatusCode::OK, "api 200"),
            (req("/events", Some(TOK), true), StatusCode::OK, "sse"),
            (req("/health", None, false), StatusCode::UNAUTHORIZED, "401"),
            (
                req("/health", Some(TOK), false),
                StatusCode::FORBIDDEN,
                "403 no ctl header",
            ),
            (req("/nope", Some(TOK), true), StatusCode::NOT_FOUND, "404"),
            (
                req("/logs/download?file=bad", Some(TOK), true),
                StatusCode::BAD_REQUEST,
                "400",
            ),
            (
                req_with_hosts("/dashboard", &["attacker.example:9787"]),
                StatusCode::FORBIDDEN,
                "host guard",
            ),
            (
                Request::builder()
                    .uri("/health")
                    .method("OPTIONS")
                    .header("host", OWN_HOST)
                    .header("origin", "http://127.0.0.1:9787")
                    .header("access-control-request-method", "GET")
                    .body(Body::empty())
                    .unwrap(),
                StatusCode::OK,
                "preflight",
            ),
        ];
        for (r, status, what) in cases {
            let resp = app().oneshot(r).await.unwrap();
            assert_eq!(resp.status(), status, "{what}");
            assert_seven(&resp, what);
        }
    }

    /// F1.2: the embedded page has no inline script, no on* handler attribute
    /// and no style attribute; the token lives in a meta tag.
    #[test]
    fn dashboard_html_has_no_inline_script_handlers_or_styles() {
        let html = include_str!("../dashboard.html");
        let lower = html.to_ascii_lowercase();
        let mut at = 0;
        while let Some(i) = lower[at..].find("<script") {
            let tag_end = lower[at + i..].find('>').unwrap() + at + i;
            assert!(
                lower[at + i..tag_end].contains(" src="),
                "inline <script> at byte {}",
                at + i
            );
            at = tag_end;
        }
        let bytes = lower.as_bytes();
        for (i, w) in bytes.windows(3).enumerate() {
            if w[0].is_ascii_whitespace() && w[1] == b'o' && w[2] == b'n' {
                let rest = &lower[i + 3..];
                let name: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphabetic())
                    .collect();
                assert!(
                    name.is_empty() || !rest[name.len()..].trim_start().starts_with('='),
                    "on{name}= handler attribute at byte {i}"
                );
            }
        }
        assert!(!lower.contains("style="), "style attribute present");
        assert!(html.contains(r#"<meta name="sfs-ctl-token" content="__SURGICALFS_CTL_TOKEN__">"#));
    }

    /// F1.2: the served page carries the real token in the meta tag and no
    /// placeholder.
    #[tokio::test]
    async fn served_dashboard_has_token_in_meta_and_no_placeholder() {
        let resp = app().oneshot(req("/dashboard", None, false)).await.unwrap();
        let html =
            String::from_utf8(to_bytes(resp.into_body(), 1 << 20).await.unwrap().to_vec()).unwrap();
        assert!(!html.contains("__SURGICALFS_CTL_TOKEN__"));
        assert!(html.contains(&format!(r#"<meta name="sfs-ctl-token" content="{TOK}">"#)));
    }

    /// F5.1 / F5.3: `restart_required` reflects staged ≠ running (no value is
    /// returned), and `set` does not echo the typed token.
    #[tokio::test]
    async fn admin_auth_reports_restart_required_and_set_does_not_echo() {
        let dir = std::env::temp_dir().join(format!("sfs-ctl-auth-rr-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let tmp = std::env::temp_dir().to_string_lossy().to_string();
        let cfg = crate::config::Config::from_directories(vec![tmp]).unwrap();
        let shared = Arc::new(SharedState::new(
            &cfg,
            Some(dir.join("surgicalfs.toml")),
            None,
        ));
        let mcp = McpAuth {
            running: "running-tok".into(),
            config_default: "running-tok".into(),
        };
        let router = || {
            control_router(
                shared.clone(),
                TOK.to_string(),
                "127.0.0.1:9787",
                mcp.clone(),
            )
        };
        let get = || async {
            body_json(
                router()
                    .oneshot(req("/admin/auth", Some(TOK), true))
                    .await
                    .unwrap(),
            )
            .await
        };
        let v = get().await;
        assert_eq!(v["restart_required"], false);
        assert!(!v.to_string().contains("running-tok"));
        let resp = router()
            .oneshot(post_req(
                "/admin/auth",
                Some(TOK),
                true,
                r#"{"action":"set","token":"typed-secret-1"}"#,
            ))
            .await
            .unwrap();
        let body =
            String::from_utf8(to_bytes(resp.into_body(), 1 << 16).await.unwrap().to_vec()).unwrap();
        assert!(
            !body.contains("typed-secret-1"),
            "set echoed the token: {body}"
        );
        let v = get().await;
        assert_eq!(v["restart_required"], true);
        assert!(!v.to_string().contains("typed-secret-1"));
        // Setting it back to the running value: nothing waits for a restart.
        router()
            .oneshot(post_req(
                "/admin/auth",
                Some(TOK),
                true,
                r#"{"action":"set","token":"running-tok"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(get().await["restart_required"], false);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// F8: the download name's date must be exactly DDDD-DD-DD digits.
    #[test]
    fn log_date_must_be_plain_digits() {
        assert!(is_log_date("2026-12-02"));
        for bad in [
            "+2026-12-02",
            "2026-12-2",
            "2026-13-02",
            "２０２６-12-02",
            "2026-12-02x",
            "202a-12-02",
        ] {
            assert!(!is_log_date(bad), "{bad}");
        }
    }

    /// F2 contract: `requests.apps_hidden` and `clear_app_requests`.
    #[tokio::test]
    async fn app_requests_hidden_count_and_clear() {
        let dir = fresh_dir("apps-hidden");
        let settings = crate::state::OAuthSettings {
            mode: "auto_approve".into(),
            ..Default::default()
        };
        let (shared, _) = oauth_shared(&dir, settings, false);
        let rt = shared.oauth.get().unwrap();
        for i in 0..crate::oauth::policy::MAX_REQUESTS + 2 {
            rt.policy
                .record_app_request(&format!("https://h{i}.example.com/cb"), "x");
        }
        let app = || {
            control_router(
                shared.clone(),
                TOK.to_string(),
                "127.0.0.1:9787",
                McpAuth::default(),
            )
        };
        let v = body_json(
            app()
                .oneshot(req("/admin/oauth", Some(TOK), true))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(v["requests"]["apps_hidden"], 2);
        assert_eq!(
            v["requests"]["apps"].as_array().unwrap().len(),
            crate::oauth::policy::MAX_REQUESTS
        );
        let (status, body) = oauth_post(app(), json!({"action": "clear_app_requests"})).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["requests"]["apps_hidden"], 0);
        assert!(v["requests"]["apps"].as_array().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ── Part 5 (R1): /dashboard only for navigations the operator made ──

    fn dashboard_req(sec_fetch_site: Option<&str>) -> Request<Body> {
        let mut b = Request::builder()
            .uri("/dashboard")
            .method("GET")
            .header("host", OWN_HOST);
        if let Some(v) = sec_fetch_site {
            b = b.header("sec-fetch-site", v);
        }
        b.body(Body::empty()).unwrap()
    }

    #[tokio::test]
    async fn dashboard_is_served_only_to_the_operators_own_navigation() {
        for (sfs, ok) in [
            (None, true),
            (Some("none"), true),
            (Some("same-origin"), true),
            (Some("cross-site"), false),
            (Some("same-site"), false),
        ] {
            let resp = app().oneshot(dashboard_req(sfs)).await.unwrap();
            let status = resp.status();
            assert_seven(&resp, "dashboard");
            let body =
                String::from_utf8(to_bytes(resp.into_body(), 1 << 20).await.unwrap().to_vec())
                    .unwrap();
            if ok {
                assert_eq!(status, StatusCode::OK, "{sfs:?}");
                assert!(body.contains(TOK), "{sfs:?}");
            } else {
                assert_eq!(status, StatusCode::FORBIDDEN, "{sfs:?}");
                assert!(!body.contains(TOK), "token leaked for {sfs:?}");
                assert!(!body.contains("__SURGICALFS_CTL_TOKEN__"));
                assert!(body.contains("does not open from links on other pages"));
            }
        }
        // Only /dashboard is gated: the assets carry no secret.
        let resp = app()
            .oneshot(
                Request::builder()
                    .uri("/dashboard.js")
                    .header("host", OWN_HOST)
                    .header("sec-fetch-site", "cross-site")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }
}
