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
//! | `GET /dashboard`, `.css`, `.js` | none (they hold no secret) | the UI |
//! | `POST /session` | a proof made with the dashboard key | the control token of this start |
//! | everything else (`/admin/*`, `/analytics*`, `/logs*`) | bearer + `X-SurgicalFS-Ctl` | operator actions |
//!
//! Auth is a per-boot CSPRNG token (`state::generate_ctl_token`), held in one
//! place ([`ControlToken`]). A browser gets it only at `POST /session`, by
//! answering the server's question with a proof that only the holder of the
//! dashboard key can make (0.7.3; [`DashboardKey`]: the key itself never
//! travels); scripts that run as the server's own account may also read it from
//! `surgicalfs-ctl.token`. "Unlink all browsers" makes a new key AND a new token.
//! Every authed route requires `Authorization: Bearer <token>` plus a custom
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
//! 127.0.0.1 to become "same-origin" and drive the control plane. A
//! state-changing request with a foreign `Origin` is refused the same way
//! (`POST /session` included).
//!
//! Outermost of all, [`security_headers`] stamps every response (every route
//! and status, guard refusals and CORS preflights included) with no-framing,
//! CSP, nosniff, no-referrer, COOP/CORP and `Cache-Control: no-store`.
//!
//! What still holds (0.7.3): a program that can read the dashboard key file can
//! use the dashboard. Before 0.7.3 the page carried the token, so any program on
//! the computer could. A page's script cannot read the key out of a linked
//! browser's storage (the browser keeps it as a key that cannot be exported), and
//! neither can a false page that another program serves at the dashboard's
//! address. But the browser writes the key into its profile folder, so a program
//! that runs as the operator and can read that folder can read it, the way it can
//! read the key file. A program that holds the dashboard's address while the server
//! is down can serve its own page there; it cannot learn the key.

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
use tokio_stream::{
    wrappers::{BroadcastStream, WatchStream},
    Stream, StreamExt,
};
use tower_http::cors::{AllowOrigin, CorsLayer};

use crate::pathguard::SizeLimits;
use crate::shared::SharedState;

// ─── Auth middleware ─────────────────────────────────────────────────────────

/// Validate control-plane auth: EVERY authed route (`/events` included)
/// requires `Authorization: Bearer <token>` and `X-SurgicalFS-Ctl: 1`.
async fn ctl_auth(
    State(ctl_token): State<ControlToken>,
    headers: HeaderMap,
    req: axum::extract::Request,
    next: Next,
) -> Result<Response, StatusCode> {
    if !bearer_is_current(&headers, &ctl_token) {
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

/// Does the request carry `Authorization: Bearer <the control token as it is now>`?
fn bearer_is_current(headers: &HeaderMap, token: &ControlToken) -> bool {
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|t| token.accepts(t.as_bytes()))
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
    // Port 80 is the HTTP default: a browser writes the host without it, in `Host`
    // and in `Origin`. Both forms are our own.
    if port == "80" {
        let bare: Vec<String> = names
            .iter()
            .filter_map(|n| n.strip_suffix(":80").map(str::to_string))
            .collect();
        names.extend(bare);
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

/// What [`ctl_host_guard`] accepts, precomputed once per router, and the
/// counters that keep its refusals from filling the log.
#[derive(Clone)]
struct OwnAddress {
    authorities: Arc<Vec<String>>,
    origins: Arc<Vec<String>>,
    host_refusals: SharedThrottle,
    origin_refusals: SharedThrottle,
}

impl OwnAddress {
    fn new(control_bind: &str) -> Self {
        Self {
            authorities: Arc::new(ctl_authorities(control_bind)),
            origins: Arc::new(ctl_origins(control_bind)),
            host_refusals: SharedThrottle::default(),
            origin_refusals: SharedThrottle::default(),
        }
    }
}

/// At most one log line a minute for something a program on this computer can
/// make happen as often as it likes (a refused request): the line says how many
/// there were since the last one.
#[derive(Default)]
struct Throttle {
    since_last_line: u64,
    last_line: Option<std::time::Instant>,
}

impl Throttle {
    /// Count one. `Some(n)` when a line is due now (`n` counted since the last
    /// line, this one included): at most one a minute.
    fn count(&mut self, now: std::time::Instant) -> Option<u64> {
        self.since_last_line += 1;
        match self.last_line {
            Some(t) if now.saturating_duration_since(t) < Duration::from_secs(60) => None,
            _ => {
                self.last_line = Some(now);
                Some(std::mem::take(&mut self.since_last_line))
            }
        }
    }
}

/// A [`Throttle`] that the clones of a router share.
#[derive(Clone, Default)]
struct SharedThrottle(Arc<std::sync::Mutex<Throttle>>);

impl SharedThrottle {
    fn count(&self, now: std::time::Instant) -> Option<u64> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).count(now)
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
/// (before 0.7.3 it would have read the token from `/dashboard`). Also refuse a
/// state-changing request (anything but GET/HEAD) whose `Origin` is present and
/// foreign, `POST /session` included.
async fn ctl_host_guard(
    State(own): State<OwnAddress>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    // A refused Host or Origin is logged at most once a minute, with the count: a
    // program on this computer can send these as fast as it likes.
    let host_ok = match request_authority(&req) {
        Ok(a) => own.authorities.contains(&a),
        Err(raw) => {
            if let Some(n) = own.host_refusals.count(std::time::Instant::now()) {
                tracing::warn!(
                    host = log_safe(&raw).as_str(),
                    refused = n,
                    "control plane: refused a request without a usable Host header \
                     ({n} such refusals since the last line)"
                );
            }
            return refuse(NOT_ADDRESSED_TO_US);
        }
    };
    if !host_ok {
        if let Some(n) = own.host_refusals.count(std::time::Instant::now()) {
            let raw = request_authority(&req).unwrap_or_default();
            tracing::warn!(
                host = log_safe(&raw).as_str(),
                refused = n,
                "control plane: refused a request not addressed to it (possible DNS \
                 rebinding; {n} such refusals since the last line)"
            );
        }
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
            if let Some(n) = own.origin_refusals.count(std::time::Instant::now()) {
                let raw = req
                    .headers()
                    .get(header::ORIGIN)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("<invalid>");
                tracing::warn!(
                    origin = log_safe(raw).as_str(),
                    refused = n,
                    "control plane: refused a change from a foreign Origin ({n} such \
                     refusals since the last line)"
                );
            }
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
/// periodic `health` events; keep-alive pings hold the connection open. The
/// stream ENDS when the control token changes ("Unlink all browsers"): a stream
/// was let in by the old token, and an open stream would otherwise outlive it.
async fn events_handler(
    State(shared): State<Arc<SharedState>>,
    axum::Extension(token): axum::Extension<ControlToken>,
    headers: HeaderMap,
) -> Result<Sse<impl Stream<Item = Result<Event, std::convert::Infallible>>>, StatusCode> {
    let rx = shared.event_bus.subscribe();
    // Listen for a change first, then look at the bearer again: a token that
    // changed between the check in `ctl_auth` and here must not let this stream
    // in, and one that changes later ends it.
    let changes = WatchStream::from_changes(token.changes());
    if !bearer_is_current(&headers, &token) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let events = BroadcastStream::new(rx)
        .filter_map(|result| match result {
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
        })
        .map(Some);
    // `None` is the end of the stream: the token changed.
    let ended = changes.map(|_| None);
    let stream = events.merge(ended).map_while(|item| item);
    Ok(Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("ping"),
    ))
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
                "manual": c.manual,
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
                "Unknown action: {other}. Use set_mode, set_issuer, put_provider, delete_provider, test_provider, allow_app, add_app_by_hand, remove_app, dismiss_app, clear_app_requests, set_loopback, create_invite, revoke_invite, add_person, remove_person, dismiss_person, remove_client, revoke_all or reset."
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

/// Refusal of `add_app_by_hand` outside a running, working "Sign-in required".
const BY_HAND_NEEDS_FULL: &str = "An app with a client ID and secret can be added only while “Sign-in required” is running. Choose it under Sign-in, restart the server, then add the app.";
const BY_HAND_NEEDS_WORKING_FULL: &str = "“Sign-in required” is running but not set up correctly, so the app could not sign in. Fix the sign-in settings and restart, then add the app.";
/// Refusal of `add_app_by_hand` when the store has no file (no config file).
const BY_HAND_NEEDS_A_FILE: &str = "This server keeps its sign-in data in memory only (it was started without a config file), so an app added by hand would be gone after the next restart. Start the server with a config file, then add the app.";

/// `POST /admin/oauth {"action":"add_app_by_hand","name","redirect_uri"}` —
/// an app added BY HAND for an AI service that wants a client ID and a secret
/// typed into its own settings (it does not register itself). Needs "Sign-in
/// required" running and working, and a store with a file (a server started
/// with a config file; else the app would be gone after a restart, and the
/// action is refused before anything is allowed or made). Under the writer
/// lock: the redirect address
/// is allowed first (when it is not yet), through the same persist-then-apply
/// path as `allow_app`; then the client is made and the store saved. The
/// secret is in THIS answer only (`added_app.client_secret`): never in
/// `GET /admin/oauth`, a log line or the event feed.
async fn add_app_by_hand(
    shared: &SharedState,
    rt: &crate::oauth::Runtime,
    req: &OAuthActionRequest,
) -> Result<Json<serde_json::Value>, CtlErr> {
    use crate::oauth::{policy, providers, store};
    let Some(full) = rt.full.clone() else {
        return Err((StatusCode::CONFLICT, BY_HAND_NEEDS_FULL.to_string()));
    };
    if full.misconfigured().is_some() {
        return Err((StatusCode::CONFLICT, BY_HAND_NEEDS_WORKING_FULL.to_string()));
    }
    // With no config file the store has no file: the app made below, and the
    // client ID and secret handed out, would be unknown after a restart. So
    // nothing is allowed or made.
    if !full.store.is_persistent() {
        return Err((StatusCode::CONFLICT, BY_HAND_NEEDS_A_FILE.to_string()));
    }
    // The usual cleaning (format characters removed, controls shown as '?').
    let name = providers::sanitize(req.name.as_deref().unwrap_or("").trim(), 1000)
        .trim()
        .to_string();
    if name.is_empty() {
        return Err(bad("name is required"));
    }
    if name.chars().count() > store::MAX_CLIENT_NAME_CHARS {
        return Err(bad(format!(
            "the name may have at most {} characters",
            store::MAX_CLIENT_NAME_CHARS
        )));
    }
    let uri = required(&req.redirect_uri, "redirect_uri")?.to_string();
    if !uri.starts_with("https://") {
        return Err(bad(
            "the redirect address must start with https:// (the address the AI service shows for its redirect or callback URL)",
        ));
    }
    policy::allowlist_eligible(&uri).map_err(bad)?;
    let guard = rt.writer.lock().await;
    // Checked before anything is saved: a refused app allows nothing.
    if full.store.manual_client_count() >= store::MAX_MANUAL_CLIENTS {
        return Err(bad(format!(
            "at most {} apps can be added by hand; remove one under Connected apps first",
            store::MAX_MANUAL_CLIENTS
        )));
    }
    let base = guard.staged()?;
    if !base.allowed_redirect_uris.contains(&uri) || !rt.policy.redirect_allowed(&uri) {
        let allow = OAuthActionRequest {
            action: "allow_app".into(),
            redirect_uri: Some(uri.clone()),
            ..Default::default()
        };
        let (new, _, _) = apply_oauth_action(&base, rt, &allow)?;
        // Persist FIRST; only then apply live.
        guard.commit(&new, true).await?;
    }
    let (client_id, secret) = full.store.create_manual_client(&name, &uri).map_err(bad)?;
    if let Err(e) = full.store.persist().await {
        // The store has a file (checked above) but the save failed: the
        // client exists in memory only and would be unknown after a restart.
        // It is taken out again and neither its ID nor its secret is handed
        // out. The redirect address was allowed first and stays on the list.
        full.store.remove_client(&client_id);
        let _ = full.store.persist().await;
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("saving the app failed ({e}); no app was added. The redirect address stays on the allowed list; remove it under AI apps if nothing else uses it."),
        ));
    }
    drop(guard);
    // Neither the secret nor the client ID is logged.
    tracing::info!(
        name = name.as_str(),
        "OAuth: an app with a client ID and secret was added by hand via dashboard"
    );
    let issuer = full.issuer().to_string();
    let mut v = oauth_status(shared);
    v["added_app"] = json!({
        "name": name,
        "client_id": client_id,
        "client_secret": secret,
        "redirect_uri": uri,
        "authorization_url": format!("{issuer}/authorize"),
        "token_url": format!("{issuer}/token"),
    });
    Ok(Json(v))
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
        "add_app_by_hand" => add_app_by_hand(&shared, rt, &req).await,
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

// ─── Allowed folders (the dashboard's list; applies at the next restart) ─────

/// What this start made of the allowed folders: what `run_http` recorded, else
/// (a router built without it, as the tests do) the config's list as it was.
fn folders_facts(shared: &SharedState) -> crate::folders::StartFacts {
    shared.folders.get().cloned().unwrap_or_else(|| {
        crate::folders::StartFacts::config_only(&shared.config_snapshot.allowed_directories)
    })
}

/// Where the dashboard's file lives: next to the config file, named after its real
/// name (asks the system: blocking work). `None` for a start with folders on the
/// command line (no file is read or written), for a start with no config file at all,
/// and for a config file whose name cannot name a list.
fn folders_file(
    shared: &SharedState,
    facts: &crate::folders::StartFacts,
) -> Option<std::path::PathBuf> {
    if !facts.can_change() {
        return None;
    }
    let config = shared.config_snapshot.config_source.as_deref()?;
    // No name can be made for the list of this config file (its own name is not a plain
    // one): there is no list file, as for a start with no config file at all.
    Some(crate::state::folders_file_path(Some(config))).filter(|file| !file.as_os_str().is_empty())
}

/// The answer of `GET /admin/folders` (and of `save` and `config`): this start's
/// facts set against the file as it is now. Looks at the disk: blocking work.
fn folders_status(shared: &SharedState) -> serde_json::Value {
    let facts = folders_facts(shared);
    let file = folders_file(shared, &facts);
    crate::folders::status_json(
        &facts,
        file.as_deref(),
        shared.config_snapshot.config_source.as_deref(),
    )
}

/// Run blocking disk work off the async threads.
async fn folders_blocking<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, CtlErr> {
    tokio::task::spawn_blocking(work).await.map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "The folders could not be looked at.".to_string(),
        )
    })
}

/// `GET /admin/folders` — the folders this start runs with, what the dashboard's
/// file holds now, and everything the page needs to draw its marks (see
/// `folders::status_json`).
async fn admin_folders_get_handler(
    State(shared): State<Arc<SharedState>>,
) -> Result<Json<serde_json::Value>, CtlErr> {
    folders_blocking(move || folders_status(&shared))
        .await
        .map(Json)
}

/// `POST /admin/folders`: `{"action": "check", "folders": [...]}` (saves nothing),
/// `{"action": "save", "folders": [...]}` and `{"action": "config"}` ("back to the
/// config file": removes the dashboard's file).
#[derive(serde::Deserialize)]
struct FoldersRequest {
    action: String,
    folders: Option<Vec<String>>,
}

/// `POST /admin/folders` — a change applies at the next restart; nothing here
/// changes the running list. `check` answers what `save` would write; `save` makes
/// the same check, writes the file, and answers as `GET` does; a refusal names its
/// entry and its reason and writes nothing. `save` and `config` are refused (409)
/// while the folders were given on the command line. The disk work runs off the
/// async threads, and `save` and `config` one at a time.
async fn admin_folders_post_handler(
    State(shared): State<Arc<SharedState>>,
    Json(req): Json<FoldersRequest>,
) -> Result<Json<serde_json::Value>, CtlErr> {
    use crate::folders::{self, SaveError};
    let config = shared.config_snapshot.config_source.clone();
    match req.action.as_str() {
        "check" => {
            let entries = req
                .folders
                .ok_or_else(|| bad("'check' needs folders: a list of full paths."))?;
            let checked = folders_blocking(move || {
                folders::check_list(&entries, &folders::protected_places(config.as_deref()))
            })
            .await?;
            checked
                .map(|c| Json(c.to_json()))
                .map_err(|refusal| (StatusCode::BAD_REQUEST, refusal.0))
        }
        "save" | "config" => {
            let _one_at_a_time = shared.folders_lock.lock().await;
            let facts = folders_facts(&shared);
            if !facts.can_change() {
                return Err((
                    StatusCode::CONFLICT,
                    folders::WHY_NOT_COMMAND_LINE.to_string(),
                ));
            }
            // (The real name of the config file is asked of the system: blocking work.)
            let file_of = shared.clone();
            let file_facts = facts.clone();
            let file = folders_blocking(move || folders_file(&file_of, &file_facts)).await?;
            let Some(file) = file else {
                return Err((
                    StatusCode::CONFLICT,
                    format!(
                        "The folders cannot be changed here: {}.",
                        crate::state::NO_STATE_DIR
                    ),
                ));
            };
            if req.action == "config" {
                // The way back is open only while the server would start from the
                // config file as it is on disk now: a restart that cannot start
                // leaves no dashboard (under a service, a restart loop).
                let config_for_now = config.clone();
                let now = folders_blocking(move || folders::config_now(config_for_now.as_deref()))
                    .await?;
                if let Some(why) = now.and_then(|c| c.refusal()) {
                    return Err((StatusCode::CONFLICT, why));
                }
                let removed = folders_blocking(move || folders::clear_file(&file)).await?;
                removed.map_err(|e| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!(
                            "The dashboard's list could not be removed ({e}). Nothing was changed."
                        ),
                    )
                })?;
                tracing::info!(
                    "The dashboard's list of allowed folders was removed: the config file's \
                     list applies from the next restart"
                );
            } else {
                let entries = req
                    .folders
                    .ok_or_else(|| bad("'save' needs folders: a list of full paths."))?;
                let saved = folders_blocking(move || {
                    folders::save(
                        &file,
                        &entries,
                        &folders::protected_places(config.as_deref()),
                    )
                })
                .await?;
                match saved {
                    Ok(checked) => tracing::info!(
                        "Allowed folders saved from the dashboard: {:?} (they apply from the \
                         next restart)",
                        checked.folders
                    ),
                    Err(SaveError::Refused(refusal)) => {
                        return Err((StatusCode::BAD_REQUEST, refusal.0))
                    }
                    Err(SaveError::NotAsChecked) => {
                        return Err((StatusCode::CONFLICT, folders::NOT_AS_CHECKED.to_string()))
                    }
                    Err(SaveError::NotSaved(why)) => {
                        return Err((
                            StatusCode::INTERNAL_SERVER_ERROR,
                            format!("The folders could not be saved ({why}). Nothing was changed."),
                        ))
                    }
                }
            }
            // The answer is made while the turn is still held, so it shows what this
            // change made.
            let answer_from = shared.clone();
            folders_blocking(move || folders_status(&answer_from))
                .await
                .map(Json)
        }
        other => Err(bad(format!(
            "Unknown action: {other}. Use 'check', 'save' or 'config'."
        ))),
    }
}

/// `GET /admin/folders/list?path=...`.
#[derive(serde::Deserialize)]
struct FoldersListQuery {
    path: Option<String>,
}

/// `GET /admin/folders/list` — the folders directly inside `path` (names only,
/// never files), or, with no `path`, the computer's drives (or `/`). A path on
/// another computer, a device or a raw system path, and a path that goes through a
/// link, is refused from its text and its links alone. At most two listings run at
/// once; one more is a 429. See `folders::list`.
async fn admin_folders_list_handler(
    State(shared): State<Arc<SharedState>>,
    Query(q): Query<FoldersListQuery>,
) -> Result<Json<serde_json::Value>, CtlErr> {
    let Ok(place) = shared.folders_list_gate.clone().try_acquire_owned() else {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "Two folder listings are already running. Wait a moment, then try again.".to_string(),
        ));
    };
    // The place is held by the work itself, so that a listing whose caller went away
    // (and one that hangs on a dead mount) still counts until it ends.
    let listed = folders_blocking(move || {
        let _place = place;
        crate::folders::list(q.path.as_deref())
    })
    .await?;
    listed.map(|l| Json(l.to_json())).map_err(bad)
}

// ─── The control token ───────────────────────────────────────────────────────

/// The control token of this start, in ONE place that `ctl_auth` (every authed
/// route), `POST /session` (which gives it out), `/events` (whose streams end when
/// it changes) and "Unlink all browsers" (which changes it) all use. Clones share
/// it.
#[derive(Clone)]
pub struct ControlToken {
    inner: Arc<ControlTokenInner>,
}

struct ControlTokenInner {
    /// Read for a moment by every request and written for a moment when it
    /// changes: never held across disk work.
    current: std::sync::RwLock<String>,
    /// `surgicalfs-ctl.token`: where a new token is written (empty = no private
    /// folder, so nothing is written).
    file: std::path::PathBuf,
    /// Counts the changes of the token; the open `/events` streams listen.
    changed: tokio::sync::watch::Sender<u64>,
}

impl ControlToken {
    /// `token` is this start's token; `file` is where it is kept for scripts (and
    /// where a new one is written).
    pub fn new(token: String, file: std::path::PathBuf) -> Self {
        Self {
            inner: Arc::new(ControlTokenInner {
                current: std::sync::RwLock::new(token),
                file,
                changed: tokio::sync::watch::channel(0).0,
            }),
        }
    }

    /// The token as it is now (a copy: nothing keeps it across a change).
    fn current(&self) -> String {
        self.inner
            .current
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Is `sent` the token as it is now? Constant time; an empty token never
    /// matches.
    fn accepts(&self, sent: &[u8]) -> bool {
        let current = self.inner.current.read().unwrap_or_else(|e| e.into_inner());
        !current.is_empty() && constant_time_eq(sent, current.as_bytes())
    }

    /// A receiver that is told when the token changes.
    fn changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.inner.changed.subscribe()
    }

    /// Make `new` the token and tell everyone who listens.
    fn replace(&self, new: String) {
        *self
            .inner
            .current
            .write()
            .unwrap_or_else(|e| e.into_inner()) = new;
        self.inner.changed.send_modify(|n| *n += 1);
    }
}

// ─── The dashboard key and `POST /session` (0.7.3) ─────────────────────────────

/// What the proof is made over: this line, a line feed, and the nonce.
const PROOF_PREFIX: &str = "surgicalfs dashboard session v1\n";

/// What a nonce is sealed with (a different purpose from the proof, so that the
/// two can never be mistaken for each other).
const NONCE_PREFIX: &[u8] = b"surgicalfs dashboard nonce v1";

/// How long a nonce is good for.
const NONCE_SECONDS: u64 = 60;

type HmacSha256 = hmac::Hmac<sha2::Sha256>;

/// The dashboard key this start accepts a proof of at `POST /session`, the file it
/// is kept in, the command that prints it (shown to a browser that is not
/// linked), and the key that seals this start's nonces. One per router; clones
/// share it.
#[derive(Clone)]
pub struct DashboardKey {
    inner: Arc<DashboardKeyInner>,
}

struct DashboardKeyInner {
    /// The key as it stands in its file. Read for a moment by `/session`;
    /// written for a moment by "Unlink all browsers". Never held across disk work.
    current: std::sync::RwLock<String>,
    /// Makes "Unlink all browsers" one at a time. Held across the disk work of
    /// the new key, which runs on a blocking thread; `/session` never takes it.
    replace_lock: std::sync::Mutex<()>,
    file: std::path::PathBuf,
    command: String,
    /// Seals the nonces: random, made at this start, kept in memory only. A nonce
    /// of an earlier start (or of another server) does not carry this tag.
    nonce_key: [u8; 32],
    refusals: SharedThrottle,
    /// Only for a start that could not read the key file (a key in memory that
    /// nobody knows): read the file again when a proof is refused. `None` for every
    /// other start.
    reread: Option<Reread>,
}

/// What a start that could not read its key file does when a proof is refused: read
/// the file again, at most once in `every`, and once it reads and holds a key make
/// that the key, for good.
struct Reread {
    every: Duration,
    /// Reads the key file (`state::read_dashboard_key`; a test gives its own).
    read: KeyReader,
    state: std::sync::Mutex<RereadState>,
}

struct RereadState {
    /// The file's key (or a new one made by "Unlink all browsers") is the key: no
    /// more reading.
    done: bool,
    /// When the file was last read (or its reading started).
    last: Option<std::time::Instant>,
}

/// Reads the dashboard key file: `Ok(None)` when there is none.
type KeyReader = Box<dyn Fn(&std::path::Path) -> std::io::Result<Option<String>> + Send + Sync>;

/// How long apart a start that could not read its key file reads it again.
const KEY_REREAD_EVERY: Duration = Duration::from_secs(5);

/// The proof of `key` for `nonce`: HMAC-SHA256 over [`PROOF_PREFIX`] and the nonce
/// text, keyed with the bytes of the key's text exactly as it stands in its file
/// (no decoding), as 64 lower-case hex digits.
fn proof_for(key: &str, nonce: &str) -> String {
    use hmac::Mac as _;
    let mut mac = HmacSha256::new_from_slice(key.as_bytes()).expect("HMAC accepts any key length");
    mac.update(PROOF_PREFIX.as_bytes());
    mac.update(nonce.as_bytes());
    let tag = mac.finalize().into_bytes();
    let mut hex = String::with_capacity(64);
    for b in tag {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

/// Seconds since the epoch (a nonce carries the time it ends).
fn unix_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl DashboardKey {
    /// `file` is where "Unlink all browsers" saves a new key (empty = no
    /// private folder, so a new key cannot be saved); `command` is the command
    /// that prints the key, as the operator types it.
    pub fn new(key: String, file: std::path::PathBuf, command: String) -> Self {
        Self::build(key, file, command, None)
    }

    /// The key of a start that could not read its key file: `key` is a key made in
    /// memory that nobody knows. When a proof is refused, the file is read again (at
    /// most every [`KEY_REREAD_EVERY`]); once it reads and holds a key, that key is
    /// the key from then on. (Without this a passing fault, such as another program
    /// holding the file for a moment, would shut the operator out until the next
    /// start of the server.)
    pub fn unreadable_at_start(key: String, file: std::path::PathBuf, command: String) -> Self {
        let reread = Reread {
            every: KEY_REREAD_EVERY,
            read: Box::new(crate::state::read_dashboard_key),
            state: std::sync::Mutex::new(RereadState {
                done: false,
                last: None,
            }),
        };
        Self::build(key, file, command, Some(reread))
    }

    fn build(
        key: String,
        file: std::path::PathBuf,
        command: String,
        reread: Option<Reread>,
    ) -> Self {
        use rand::Rng as _;
        Self {
            inner: Arc::new(DashboardKeyInner {
                current: std::sync::RwLock::new(key),
                replace_lock: std::sync::Mutex::new(()),
                file,
                command,
                nonce_key: rand::rng().random(),
                refusals: SharedThrottle::default(),
                reread,
            }),
        }
    }

    fn mac_for_nonce(&self, raw: &[u8]) -> HmacSha256 {
        use hmac::Mac as _;
        let mut mac =
            HmacSha256::new_from_slice(&self.inner.nonce_key).expect("HMAC accepts any key length");
        mac.update(NONCE_PREFIX);
        mac.update(raw);
        mac
    }

    /// A new nonce, good for [`NONCE_SECONDS`] from `now` (seconds since the
    /// epoch): 16 random bytes and the time it ends, then a tag that only this
    /// start can make, all as URL-safe text (76 characters). It needs no memory on
    /// the server.
    ///
    /// A nonce is NOT single-use, on purpose: it keeps no state. That costs
    /// nothing, because a proof is useful only to whoever can send it to this
    /// server, and the only program that can get a proof for this server's nonce
    /// is a page (or script) that holds the key and is asked with that nonce; the
    /// key itself never leaves it. A proof for the nonce of another server, or of
    /// an earlier start of this one, opens nothing here: that nonce does not carry
    /// this start's tag.
    fn nonce_at(&self, now: u64) -> String {
        use base64::Engine as _;
        use hmac::Mac as _;
        use rand::Rng as _;
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let mut raw = [0u8; 24];
        rand::rng().fill(&mut raw[..16]);
        raw[16..].copy_from_slice(&(now + NONCE_SECONDS).to_be_bytes());
        let tag = self.mac_for_nonce(&raw).finalize().into_bytes();
        format!("{}.{}", b64.encode(raw), b64.encode(tag))
    }

    /// Is `nonce` one this start made, and not over its time at `now`? The tag is
    /// checked in constant time.
    fn nonce_is_good_at(&self, nonce: &str, now: u64) -> bool {
        use base64::Engine as _;
        use hmac::Mac as _;
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        if nonce.len() > MAX_NONCE_LEN {
            return false;
        }
        let Some((raw, tag)) = nonce.split_once('.') else {
            return false;
        };
        let (Ok(raw), Ok(tag)) = (b64.decode(raw), b64.decode(tag)) else {
            return false;
        };
        if raw.len() != 24 || self.mac_for_nonce(&raw).verify_slice(&tag).is_err() {
            return false;
        }
        let Ok(ends) = <[u8; 8]>::try_from(&raw[16..]) else {
            return false;
        };
        let ends = u64::from_be_bytes(ends);
        // Not over its time, and not further away than one lifetime (a clock that
        // was put back must not keep a nonce alive for hours).
        now <= ends && ends <= now.saturating_add(NONCE_SECONDS)
    }

    /// Is `proof` the proof of the dashboard key this start holds for `nonce`?
    /// Compared in constant time; there is no proof for an empty key.
    fn proof_is_right(&self, nonce: &str, proof: &str) -> bool {
        let current = self.inner.current.read().unwrap_or_else(|e| e.into_inner());
        !current.is_empty()
            && constant_time_eq(proof_for(&current, nonce).as_bytes(), proof.as_bytes())
    }

    /// Count one refused ask. `Some(n)` when a warning line is due now (`n`
    /// refused since the last line, this one included): at most one a minute.
    fn refusal_line_due(&self, now: std::time::Instant) -> Option<u64> {
        self.inner.refusals.count(now)
    }

    /// Is a read of the key file due at `now`? Only for a start that could not read
    /// it, only until a read has given a key, and at most once in the interval
    /// (this call counts as the read).
    fn reread_due_at(&self, now: std::time::Instant) -> bool {
        let Some(r) = &self.inner.reread else {
            return false;
        };
        let mut state = r.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.done
            || state
                .last
                .is_some_and(|t| now.saturating_duration_since(t) < r.every)
        {
            return false;
        }
        state.last = Some(now);
        true
    }

    /// Blocking: read the key file, and when it reads and holds a key make that the
    /// key and leave the state for good. Takes the turn of "Unlink all browsers", so
    /// a stale read can never put back a key that was just replaced. `true` when
    /// the key is now the file's.
    fn take_the_files_key(&self) -> bool {
        let Some(r) = &self.inner.reread else {
            return false;
        };
        let _one_at_a_time = self
            .inner
            .replace_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut state = r.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.done {
            return false;
        }
        match (r.read)(&self.inner.file) {
            Ok(Some(file_key)) if crate::state::is_dashboard_key(&file_key) => {
                *self
                    .inner
                    .current
                    .write()
                    .unwrap_or_else(|e| e.into_inner()) = file_key;
                state.done = true;
                true
            }
            _ => false,
        }
    }

    /// Is `proof` right for `nonce`? When it is not, and this start could not read
    /// its key file, the file is read again (if that is due), off the async threads,
    /// and the proof is judged against the key it gives.
    async fn proof_is_right_after_a_reread(&self, nonce: &str, proof: &str) -> bool {
        if self.proof_is_right(nonce, proof) {
            return true;
        }
        if self.reread_due_at(std::time::Instant::now()) {
            let this = self.clone();
            if let Ok(true) = tokio::task::spawn_blocking(move || this.take_the_files_key()).await {
                tracing::info!(
                    "The dashboard key file {} can be read now: this start uses the key it holds \
                     from here on (value not logged)",
                    self.inner.file.display()
                );
            }
        }
        // (Also judged once more when another request took the file's key a moment ago.)
        self.proof_is_right(nonce, proof)
    }
}

/// The one body of every refused `POST /session`, whatever was wrong.
const KEY_NOT_ACCEPTED: &str = "The dashboard key was not accepted.";

/// The answer to a nonce that is not this start's, is malformed or is over its time.
const OUT_OF_DATE: &str = "This step is out of date. Begin again.";

/// The most a `POST /session` body may hold (the answer, with a nonce of 76
/// characters and a proof of 64, is about 170 bytes).
const MAX_SESSION_BODY: usize = 4096;

/// The longest nonce text that is looked at (ours are 76 characters).
const MAX_NONCE_LEN: usize = 128;

/// Where the server puts the command that prints the key into the page.
const LINK_COMMAND_SLOT: &str = "__SURGICALFS_LINK_COMMAND__";

/// Where the server puts its own address into the page.
const OWN_ADDRESS_SLOT: &str = "__SURGICALFS_OWN_ADDRESS__";

/// The server's own address: where it listens, as numbers (`http://127.0.0.1:9787`,
/// an IPv6 address in brackets). Known only after the listener is bound. The page
/// links, keeps and uses a key only at this address, and `POST /session` answers
/// only a request addressed to it: a name such as `localhost` can lead a browser to
/// another program that listens on the name's other address.
#[derive(Clone)]
struct OwnServer {
    /// `http://127.0.0.1:9787`.
    address: Arc<str>,
    /// `127.0.0.1:9787`: what a `Host` header says.
    authority: Arc<str>,
}

/// The server's own address as a browser writes it: no port after the host for
/// port 80, `:<port>` otherwise (`http://127.0.0.1`, `http://[::1]:9787`). What the
/// page is given, and what the browser then calls its origin.
pub fn own_address_text(bound: std::net::SocketAddr) -> String {
    let host = match bound.ip() {
        std::net::IpAddr::V4(a) => a.to_string(),
        std::net::IpAddr::V6(a) => format!("[{a}]"),
    };
    if bound.port() == 80 {
        format!("http://{host}")
    } else {
        format!("http://{host}:{}", bound.port())
    }
}

/// Does this authority (`127.0.0.1`, `127.0.0.1:9787`, `[::1]`, `[::1]:9787`) name a port?
fn authority_names_a_port(authority: &str) -> bool {
    authority
        .rsplit_once(':')
        .is_some_and(|(_, port)| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()))
}

impl OwnServer {
    /// `address` is written as a browser writes it ([`own_address_text`]): an
    /// address with no port is port 80.
    fn new(address: &str) -> Self {
        let authority = address
            .strip_prefix("http://")
            .unwrap_or(address)
            .to_ascii_lowercase();
        let authority = if authority_names_a_port(&authority) {
            authority
        } else {
            format!("{authority}:80")
        };
        Self {
            address: address.into(),
            authority: authority.into(),
        }
    }

    /// Is `authority` (a `Host` value, in lower case) this server's own address?
    /// On port 80 a browser leaves the port out.
    fn is_addressed_by(&self, authority: &str) -> bool {
        authority == &*self.authority
            || self
                .authority
                .strip_suffix(":80")
                .is_some_and(|host| authority == host)
    }
}

/// The page's state: the control token of this start (given only at
/// `POST /session`), the dashboard key, and the server's own address.
#[derive(Clone)]
struct Public {
    token: ControlToken,
    key: DashboardKey,
    own: OwnServer,
    /// The refusals of `/session` for a `Host` that is not the own address.
    host_refusals: SharedThrottle,
}

/// What a `POST /session` body asks.
#[derive(Debug, PartialEq)]
enum SessionAsk {
    /// `{"begin": true}`: a nonce, please.
    Begin,
    /// `{"nonce": "…", "proof": "…"}`: here is my proof for that nonce.
    Answer { nonce: String, proof: String },
    /// Anything else (a `key` field included: nothing accepts the key itself).
    Other,
}

/// Read a body strictly: exactly one of the two forms, with exactly their fields.
fn read_session_ask(bytes: &[u8]) -> SessionAsk {
    let Ok(serde_json::Value::Object(fields)) = serde_json::from_slice(bytes) else {
        return SessionAsk::Other;
    };
    if fields.len() == 1 && fields.get("begin") == Some(&serde_json::Value::Bool(true)) {
        return SessionAsk::Begin;
    }
    if fields.len() == 2 {
        if let (Some(serde_json::Value::String(nonce)), Some(serde_json::Value::String(proof))) =
            (fields.get("nonce"), fields.get("proof"))
        {
            return SessionAsk::Answer {
                nonce: nonce.clone(),
                proof: proof.clone(),
            };
        }
    }
    SessionAsk::Other
}

fn plain_text(status: StatusCode, body: impl Into<String>) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        body.into(),
    )
        .into_response()
}

/// `POST /session` — a question and an answer; the key itself never travels.
///
/// - `{"begin": true}` gives `{"nonce": "…"}`.
/// - `{"nonce": "…", "proof": "…"}` gives `{"token": "<control token of this
///   start>"}` when the nonce is this start's and within its time, and the proof is
///   HMAC-SHA256 over [`PROOF_PREFIX`] and the nonce, keyed with the dashboard key.
///
/// It needs no bearer (it is how one is got) and sits behind the same guards as the
/// page: `Host` must be ours, and so must a POST's `Origin`. Beyond that it answers
/// only a request addressed to the server's OWN numeric address. A nonce that is not
/// this start's, is malformed or over its time is 400 with one fixed text (the page
/// begins again); a wrong proof, and anything else (a body with a `key` field, no
/// body, a body over 4 KiB, other JSON) is 401 with one fixed text, and a warning at
/// most once a minute. The key, a proof and a nonce are never logged.
async fn session_handler(State(p): State<Public>, req: axum::extract::Request) -> Response {
    let authority = request_authority(&req).unwrap_or_default();
    if !p.own.is_addressed_by(&authority) {
        if let Some(n) = p.host_refusals.count(std::time::Instant::now()) {
            tracing::warn!(
                host = log_safe(&authority).as_str(),
                refused = n,
                "control plane: refused /session at a name other than the server's own address \
                 ({n} since the last such line)"
            );
        }
        return plain_text(
            StatusCode::FORBIDDEN,
            format!(
                "The dashboard links a browser only at its own address, {}. Open the \
                 dashboard there.",
                p.own.address
            ),
        );
    }
    let ask = match axum::body::to_bytes(req.into_body(), MAX_SESSION_BODY).await {
        Ok(bytes) => read_session_ask(&bytes),
        Err(_) => SessionAsk::Other,
    };
    match ask {
        SessionAsk::Begin => {
            Json(json!({ "nonce": p.key.nonce_at(unix_seconds()) })).into_response()
        }
        SessionAsk::Answer { nonce, proof } => {
            if !p.key.nonce_is_good_at(&nonce, unix_seconds()) {
                return plain_text(StatusCode::BAD_REQUEST, OUT_OF_DATE);
            }
            if p.key.proof_is_right_after_a_reread(&nonce, &proof).await {
                tracing::info!(
                    "control plane: a proof of the dashboard key was accepted; this start's \
                     control token was given out"
                );
                return Json(json!({ "token": p.token.current() })).into_response();
            }
            session_refused(&p.key)
        }
        SessionAsk::Other => session_refused(&p.key),
    }
}

/// The one answer to a refused ask, and the warning (at most once a minute).
fn session_refused(key: &DashboardKey) -> Response {
    if let Some(n) = key.refusal_line_due(std::time::Instant::now()) {
        tracing::warn!(
            refused = n,
            "control plane: refused a dashboard-key proof at /session ({n} since the last such \
             line; keys, proofs and nonces are never logged)"
        );
    }
    plain_text(StatusCode::UNAUTHORIZED, KEY_NOT_ACCEPTED)
}

/// `POST /admin/dashboard-key` request: `new` is the one action.
#[derive(serde::Deserialize)]
struct DashboardKeyRequest {
    action: String,
}

/// What "Unlink all browsers" made (never the key or the token themselves: they
/// leave their files only through `--dashboard-link` and `POST /session`).
struct Unlinked {
    access: crate::state::KeyAccess,
    /// `Err` when the new token could not be written to its file (scripts that
    /// read the file then hold the old token; the dashboard is not affected).
    token_file: std::io::Result<()>,
}

/// Why "Unlink all browsers" did not happen.
enum Unlink {
    /// The request's bearer is not the control token as it is NOW: another request
    /// took its turn first and changed it. Nothing was changed.
    NotLetIn,
    /// The new key could not be saved. Nothing was changed.
    NotSaved(std::io::Error),
}

/// "Unlink all browsers": a new dashboard key AND a new control token. One at a
/// time; **once a request has taken its turn, its bearer is looked at again**, so a
/// request that waited behind another one (which changed the token) is refused and
/// changes nothing. The key is saved FIRST, and a key that cannot be saved is not
/// used (nothing changes). Then the token is made and written to its file (a
/// failure of that is returned, not fatal, as at start-up). Only then do both go
/// live: the key first, so that no proof of the old key is accepted from then on,
/// then the token, so that every session the old key made ends (and the open
/// `/events` streams end with it). Blocking work: it runs on a blocking thread.
fn unlink_all_browsers(
    key: &DashboardKey,
    token: &ControlToken,
    headers: &HeaderMap,
) -> Result<Unlinked, Unlink> {
    let _one_at_a_time = key
        .inner
        .replace_lock
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if !bearer_is_current(headers, token) {
        return Err(Unlink::NotLetIn);
    }
    let new_key = crate::state::generate_ctl_token();
    let access =
        crate::state::write_dashboard_key(&key.inner.file, &new_key).map_err(Unlink::NotSaved)?;
    let new_token = crate::state::generate_ctl_token();
    let token_file = crate::state::write_ctl_token(&token.inner.file, &new_token);
    *key.inner.current.write().unwrap_or_else(|e| e.into_inner()) = new_key;
    // A start that could not read its key file now has a key that is in the file:
    // there is nothing left to read again.
    if let Some(r) = &key.inner.reread {
        r.state.lock().unwrap_or_else(|e| e.into_inner()).done = true;
    }
    token.replace(new_token);
    Ok(Unlinked { access, token_file })
}

/// `POST /admin/dashboard-key` — `{"action":"new"}` ("Unlink all browsers"): a new
/// dashboard key and a new control token. The answer is `{"action":"new"}` and
/// nothing else: no key and no token (a token that was held for a moment must not
/// become the lasting key, and the key reaches a person only through
/// `--dashboard-link`). Every browser is unlinked, the asking one too, and every
/// session ends. The operator's scripts read the new key from its file.
async fn admin_dashboard_key_handler(
    axum::Extension(key): axum::Extension<DashboardKey>,
    axum::Extension(token): axum::Extension<ControlToken>,
    headers: HeaderMap,
    Json(req): Json<DashboardKeyRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    match req.action.as_str() {
        "new" => {
            // The disk work (a new file, an access list through another program)
            // runs off the async threads.
            let (k, t) = (key.clone(), token.clone());
            let done =
                tokio::task::spawn_blocking(move || unlink_all_browsers(&k, &t, &headers)).await;
            match done {
                Ok(Err(Unlink::NotLetIn)) => Err((StatusCode::UNAUTHORIZED, String::new())),
                Ok(Ok(u)) => {
                    tracing::warn!(
                        "Dashboard key replaced from the dashboard: every browser, the one that \
                         asked included, must be linked again, and the control token of this \
                         start was changed too, so every open session has ended"
                    );
                    tracing::info!(
                        "{}",
                        crate::state::describe_key_access(&key.inner.file, &u.access)
                    );
                    match &u.token_file {
                        Ok(()) => tracing::info!(
                            "Control-plane token written to {} (value not logged)",
                            token.inner.file.display()
                        ),
                        Err(e) => tracing::error!(
                            "Could not write the control-plane token file {}: {e} — the \
                             dashboard still works; scripts that read the token file will not \
                             until the server is started again",
                            token.inner.file.display()
                        ),
                    }
                    Ok(Json(json!({ "action": "new" })))
                }
                Ok(Err(Unlink::NotSaved(e))) => Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("The new key could not be saved ({e}). The old key still works."),
                )),
                Err(_) => Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "The new key could not be made. The old key still works.".to_string(),
                )),
            }
        }
        other => Err((
            StatusCode::BAD_REQUEST,
            format!("Unknown action: {other}. Use 'new'."),
        )),
    }
}

/// Text for an HTML text node or attribute: nothing in it can become markup.
fn html_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

// ─── Dashboard assets (Phase 4: CSS/JS externalized from the HTML) ─────────────

/// `Cache-Control: no-store` for the dashboard assets (the outer
/// [`security_headers`] layer sets it on every response anyway).
const DASH_CACHE: &str = "no-store";

/// `GET /dashboard` — serve the slim HTML skeleton. Unauthenticated, and it holds
/// no secret (0.7.3): a linked browser's script proves the dashboard key at
/// `POST /session` and gets the control token. Two things are put into the page, as
/// text: the server's own address (the page links and uses a key only there) and
/// the command that prints the key (shown to a browser that is not linked).
async fn dashboard_handler(State(p): State<Public>, headers: HeaderMap) -> Response {
    if !navigation_made_by_operator(&headers) {
        // R1: never hand the page to a navigation started by another page
        // (cross-site, or same-site — e.g. another local service). The page no
        // longer carries a secret; the rule stays.
        return (
            StatusCode::FORBIDDEN,
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            OPENED_FROM_ANOTHER_PAGE,
        )
            .into_response();
    }
    let html = include_str!("../dashboard.html")
        .replace(OWN_ADDRESS_SLOT, &html_text(&p.own.address))
        .replace(LINK_COMMAND_SLOT, &html_text(&p.key.inner.command));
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
/// and the `ctl_auth` + CORS layers; the page, its two files and `/session` are a
/// separate sub-router with `State<Public>` (the control token, the dashboard key
/// and the server's own address). Both sub-routers fully apply their state before
/// the merge, so axum sees one `Router<()>`.
///
/// `own_address` is where the control listener really listens, as numbers
/// (`http://127.0.0.1:9787`): known only after the bind, so the router is built
/// after it.
pub fn control_router(
    shared: Arc<SharedState>,
    ctl_token: ControlToken,
    control_bind: &str,
    mcp_auth: McpAuth,
    dashboard_key: DashboardKey,
    own_address: &str,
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
        .route(
            "/admin/folders",
            get(admin_folders_get_handler).post(admin_folders_post_handler),
        )
        .route("/admin/folders/list", get(admin_folders_list_handler))
        .route("/analytics", get(analytics_handler))
        .route("/analytics/export", get(analytics_export_handler))
        .route("/logs", get(logs_handler))
        .route("/logs/download", get(logs_download_handler))
        .route("/admin/dashboard-key", post(admin_dashboard_key_handler))
        .layer(axum::middleware::from_fn_with_state(
            ctl_token.clone(),
            ctl_auth,
        ))
        .layer(axum::Extension(mcp_auth))
        .layer(axum::Extension(dashboard_key.clone()))
        .layer(axum::Extension(ctl_token.clone()))
        .layer(ctl_cors(control_bind))
        .with_state(shared);

    // Unauthenticated: the dashboard page and its two files (they hold no
    // secret), and `POST /session`, where a linked browser exchanges the
    // dashboard key for the control token. CSS/JS handlers ignore the state.
    let public = Router::new()
        .route("/dashboard", get(dashboard_handler))
        .route("/dashboard.css", get(dashboard_css_handler))
        .route("/dashboard.js", get(dashboard_js_handler))
        .route("/session", post(session_handler))
        .with_state(Public {
            token: ctl_token,
            key: dashboard_key,
            own: OwnServer::new(own_address),
            host_refusals: SharedThrottle::default(),
        });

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
    /// The fake dashboard key every test router accepts (43 characters).
    const DASH_KEY: &str = "test-dashboard-key-0123456789-ABCDEFGHIJKLM";
    /// The command a test router shows to a browser that is not linked.
    const LINK_CMD: &str = "& 'C:\\Program Files\\sfs\\surgicalfs-mcp.exe' --dashboard-link";
    /// The address every test router names as its own (the one `OWN_HOST` is).
    const OWN_ADDRESS: &str = "http://127.0.0.1:9787";

    fn test_key() -> DashboardKey {
        DashboardKey::new(
            DASH_KEY.to_string(),
            std::path::PathBuf::new(),
            LINK_CMD.to_string(),
        )
    }

    /// A control token with no file (nothing is written when it changes).
    fn test_token(token: &str) -> ControlToken {
        ControlToken::new(token.to_string(), std::path::PathBuf::new())
    }

    /// Every test router accepts [`DASH_KEY`]. (Shadows the real
    /// `control_router`, which also takes the key and the own address, so that the
    /// tests written before 0.7.3 build their routers as they did.)
    fn control_router(
        shared: Arc<SharedState>,
        ctl_token: String,
        control_bind: &str,
        mcp_auth: McpAuth,
    ) -> Router {
        super::control_router(
            shared,
            test_token(&ctl_token),
            control_bind,
            mcp_auth,
            test_key(),
            OWN_ADDRESS,
        )
    }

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

    /// 0.7.3: the page needs no auth and holds no secret (before, it carried the
    /// control token).
    #[tokio::test]
    async fn dashboard_needs_no_auth_and_holds_no_secret() {
        let resp = app().oneshot(req("/dashboard", None, false)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        let html = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(!html.contains(TOK), "the page carries the control token");
        assert!(
            !html.contains(DASH_KEY),
            "the page carries the dashboard key"
        );
        assert!(
            !html.contains("__SURGICALFS_"),
            "placeholder left unreplaced"
        );
        assert!(!html.contains("sfs-ctl-token"), "the old token tag is back");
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
        oauth_shared_in(
            dir,
            settings,
            toml,
            with_full.then(crate::oauth::store::Store::in_memory),
        )
    }

    /// A store with a file in `dir`, as a server started with a config file
    /// has (an app added by hand needs one).
    fn store_with_file(dir: &std::path::Path) -> crate::oauth::store::Store {
        crate::oauth::store::Store::load(dir.join("surgicalfs-oauth-store.json"))
    }

    /// Like `oauth_shared_with` with the full-mode store given (`None`: no
    /// sign-in state at all).
    fn oauth_shared_in(
        dir: &std::path::Path,
        settings: crate::state::OAuthSettings,
        toml: crate::state::OAuthSettings,
        store: Option<crate::oauth::store::Store>,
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
        let full = store.map(|store| {
            Arc::new(
                crate::oauth::full::FullState::new(&settings, store, policy.clone())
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

    // ── /admin/oauth add_app_by_hand (0.7.2) ──

    /// `add_app_by_hand` in a running "Sign-in required" server: every
    /// refusal; the answer's fields; the redirect address allowed through the
    /// persist-then-apply path; the client listed with its mark; the secret
    /// in this one answer only (never in GET, never in the log); the 21st
    /// app refused without allowing anything; removal works as for any app.
    #[tokio::test(flavor = "multi_thread")]
    async fn add_app_by_hand_full_mode() {
        use crate::oauth::full::tests as ft;
        use std::io::Write;
        #[derive(Clone, Default)]
        struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);
        impl Write for Captured {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let captured = Captured::default();
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let dir = fresh_dir("byhand");
        let idp = ft::mock_idp().await;
        let settings = crate::state::OAuthSettings {
            mode: "full".into(),
            issuer: ft::ISSUER.into(),
            providers: vec![ft::oidc_provider("idp", &idp)],
            ..Default::default()
        };
        // An app added by hand needs a store with a file (a config file).
        let (shared, full) = oauth_shared_in(
            &dir,
            settings.clone(),
            settings,
            Some(store_with_file(&dir)),
        );
        let full = full.unwrap();
        assert!(full.store.is_persistent());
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
        let uri = "https://service.example.com/oauth/callback";
        let add = |name: &str, uri: &str| json!({"action": "add_app_by_hand", "name": name, "redirect_uri": uri});

        for (body, words) in [
            (
                json!({"action": "add_app_by_hand", "redirect_uri": uri}),
                "name is required",
            ),
            (add(" \u{200B} \t ", uri), "name is required"),
            (add(&"n".repeat(41), uri), "at most 40 characters"),
            (
                json!({"action": "add_app_by_hand", "name": "App"}),
                "redirect_uri is required",
            ),
            (add("App", "http://service.example.com/cb"), "https://"),
            (add("App", "com.example.app:/cb"), "https://"),
            (add("App", "https://service.example.com/#x"), "redirect URI"),
            (add("App", "https://Service.Example.com/cb"), "host"),
        ] {
            let (s, text) = oauth_post(app(), body.clone()).await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "{body}: {text}");
            assert!(text.contains(words), "{body}: {text}");
        }
        assert!(!sidecar.exists(), "a refused action writes nothing");
        assert_eq!(full.store.manual_client_count(), 0);

        let (s, text) = oauth_post(app(), add("  Work assistant ", uri)).await;
        assert_eq!(s, StatusCode::OK, "{text}");
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        let a = &v["added_app"];
        let cid = a["client_id"].as_str().unwrap().to_string();
        let secret = a["client_secret"].as_str().unwrap().to_string();
        assert!(cid.starts_with("sfsapp_") && cid.len() == 31, "{cid}");
        assert_eq!(secret.len(), 43);
        assert_eq!(a["name"], "Work assistant");
        assert_eq!(a["redirect_uri"], uri);
        assert_eq!(a["authorization_url"], format!("{}/authorize", ft::ISSUER));
        assert_eq!(a["token_url"], format!("{}/token", ft::ISSUER));
        // The redirect address: saved first, then live.
        assert!(rt.policy.redirect_allowed(uri));
        assert_eq!(
            crate::state::read_oauth_sidecar(&sidecar)
                .unwrap()
                .unwrap()
                .allowed_redirect_uris,
            vec![uri.to_string()]
        );
        assert_eq!(v["access"]["allowed_redirect_uris"], json!([uri]));
        let c = full.store.established_client(&cid).unwrap();
        assert!(c.manual);
        assert_eq!(
            c.secret_sha256.as_deref(),
            Some(crate::oauth::store::sha256_hex(&secret).as_str())
        );
        // GET: listed with its mark; the secret is nowhere.
        let g = body_json(
            app()
                .oneshot(req("/admin/oauth", Some(TOK), true))
                .await
                .unwrap(),
        )
        .await;
        assert!(!g.to_string().contains(&secret), "secret in GET");
        assert!(g.get("added_app").is_none());
        // The app is on disk before it is handed out: its secret's hash, never the secret.
        let on_disk = std::fs::read_to_string(dir.join("surgicalfs-oauth-store.json")).unwrap();
        assert!(on_disk.contains(&crate::oauth::store::sha256_hex(&secret)));
        assert!(
            !on_disk.contains(&secret),
            "the secret reached the store file"
        );
        let row = g["clients"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["client_id"] == cid.as_str())
            .unwrap()
            .clone();
        assert_eq!(row["manual"], true);
        assert_eq!(row["name"], "Work assistant");
        assert_eq!(row["redirect_targets"], json!(["service.example.com"]));
        // A self-registered client is listed without the mark.
        let (sealed, _) = full
            .store
            .register_client(vec![uri.into()], "Self".into(), "none".into())
            .unwrap();
        let me = crate::oauth::store::TokenIdentity {
            pid: "idp".into(),
            uiss: idp.base.clone(),
            sub: "user-1".into(),
            email: String::new(),
        };
        full.store
            .issue_tokens(
                &me,
                &sealed,
                uri,
                &format!("{}/mcp", ft::ISSUER),
                None,
                full.store.epoch(),
            )
            .unwrap();
        let g = body_json(
            app()
                .oneshot(req("/admin/oauth", Some(TOK), true))
                .await
                .unwrap(),
        )
        .await;
        let row = g["clients"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["client_id"] == sealed.as_str())
            .unwrap()
            .clone();
        assert_eq!(row["manual"], false);

        // 20 in all; the 21st is refused, and its new address is NOT allowed.
        for n in 1..crate::oauth::store::MAX_MANUAL_CLIENTS {
            let (s, text) = oauth_post(app(), add(&format!("App {n}"), uri)).await;
            assert_eq!(s, StatusCode::OK, "{text}");
        }
        let other = "https://other.example.com/cb";
        let (s, text) = oauth_post(app(), add("One more", other)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{text}");
        assert!(text.contains("at most 20"), "{text}");
        assert!(!rt.policy.redirect_allowed(other), "nothing allowed");
        assert!(!crate::state::read_oauth_sidecar(&sidecar)
            .unwrap()
            .unwrap()
            .allowed_redirect_uris
            .contains(&other.to_string()));

        // Removal works on it as on any app.
        let (s, _) = oauth_post(app(), json!({"action": "remove_client", "client_id": cid})).await;
        assert_eq!(s, StatusCode::OK);
        assert!(full.store.established_client(&cid).is_none());

        let log = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
        assert!(log.contains("added by hand"), "the log was captured: {log}");
        assert!(!log.contains(&secret), "the secret reached the log");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `add_app_by_hand` needs "Sign-in required" running and working.
    #[tokio::test]
    async fn add_app_by_hand_needs_sign_in_required_running() {
        let uri = "https://service.example.com/oauth/callback";
        let body = json!({"action": "add_app_by_hand", "name": "App", "redirect_uri": uri});
        let dir = fresh_dir("byhand-auto");
        let (shared, _) = oauth_shared(
            &dir,
            crate::state::OAuthSettings {
                mode: "auto_approve".into(),
                ..Default::default()
            },
            false,
        );
        let app = || {
            control_router(
                shared.clone(),
                TOK.to_string(),
                "127.0.0.1:9787",
                McpAuth::default(),
            )
        };
        let (s, text) = oauth_post(app(), body.clone()).await;
        assert_eq!(s, StatusCode::CONFLICT, "{text}");
        assert!(text.contains("Sign-in required"), "{text}");
        assert!(!shared.oauth.get().unwrap().policy.redirect_allowed(uri));
        assert!(!dir.join("surgicalfs-oauth.json").exists());
        let _ = std::fs::remove_dir_all(&dir);

        // Full mode that is not set up correctly (no provider): refused too.
        let dir = fresh_dir("byhand-broken");
        let (shared, full) = oauth_shared(
            &dir,
            crate::state::OAuthSettings {
                mode: "full".into(),
                issuer: "https://mcp.example.com".into(),
                ..Default::default()
            },
            true,
        );
        assert!(full.as_ref().unwrap().misconfigured().is_some());
        let app = || {
            control_router(
                shared.clone(),
                TOK.to_string(),
                "127.0.0.1:9787",
                McpAuth::default(),
            )
        };
        let (s, text) = oauth_post(app(), body).await;
        assert_eq!(s, StatusCode::CONFLICT, "{text}");
        assert!(text.contains("not set up correctly"), "{text}");
        assert_eq!(full.unwrap().store.manual_client_count(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Settings of a working "Sign-in required" with one provider.
    fn by_hand_settings(idp: &crate::oauth::full::tests::MockIdp) -> crate::state::OAuthSettings {
        use crate::oauth::full::tests as ft;
        crate::state::OAuthSettings {
            mode: "full".into(),
            issuer: ft::ISSUER.into(),
            providers: vec![ft::oidc_provider("idp", idp)],
            ..Default::default()
        }
    }

    /// A server that keeps its sign-in data in memory only (started without
    /// a config file) refuses `add_app_by_hand` before anything is allowed or
    /// made: the app would be unknown after the next restart.
    #[tokio::test]
    async fn add_app_by_hand_is_refused_when_the_server_keeps_its_data_in_memory() {
        use crate::oauth::full::tests as ft;
        let dir = fresh_dir("byhand-memory");
        let idp = ft::mock_idp().await;
        let (shared, full) = oauth_shared(&dir, by_hand_settings(&idp), true);
        let full = full.unwrap();
        assert!(full.misconfigured().is_none(), "a working sign-in");
        assert!(!full.store.is_persistent());
        let app = control_router(
            shared.clone(),
            TOK.to_string(),
            "127.0.0.1:9787",
            McpAuth::default(),
        );
        let uri = "https://service.example.com/oauth/callback";
        let (s, text) = oauth_post(
            app,
            json!({"action": "add_app_by_hand", "name": "App", "redirect_uri": uri}),
        )
        .await;
        assert_eq!(s, StatusCode::CONFLICT, "{text}");
        assert_eq!(
            text,
            "This server keeps its sign-in data in memory only (it was started without a config file), so an app added by hand would be gone after the next restart. Start the server with a config file, then add the app."
        );
        assert_eq!(full.store.manual_client_count(), 0, "no app made");
        assert!(
            !shared.oauth.get().unwrap().policy.redirect_allowed(uri),
            "nothing allowed"
        );
        assert!(!dir.join("surgicalfs-oauth.json").exists(), "nothing saved");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// When saving the store fails, no app is left behind and none is handed
    /// out; the words say that no app was added and that the redirect address
    /// (allowed first) stays on the allowed list.
    #[tokio::test]
    async fn add_app_by_hand_leaves_no_app_behind_when_saving_fails() {
        use crate::oauth::full::tests as ft;
        let dir = fresh_dir("byhand-save-fails");
        let idp = ft::mock_idp().await;
        let settings = by_hand_settings(&idp);
        let (shared, full) = oauth_shared_in(
            &dir,
            settings.clone(),
            settings,
            Some(store_with_file(&dir)),
        );
        let full = full.unwrap();
        assert!(full.store.is_persistent());
        // The store's temp file name is taken by a folder: every save of it fails.
        std::fs::create_dir_all(dir.join("surgicalfs-oauth-store.json.tmp")).unwrap();
        let app = control_router(
            shared.clone(),
            TOK.to_string(),
            "127.0.0.1:9787",
            McpAuth::default(),
        );
        let uri = "https://service.example.com/oauth/callback";
        let (s, text) = oauth_post(
            app.clone(),
            json!({"action": "add_app_by_hand", "name": "App", "redirect_uri": uri}),
        )
        .await;
        assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR, "{text}");
        assert!(text.contains("saving the app failed"), "{text}");
        assert!(text.contains("no app was added"), "{text}");
        assert!(
            text.contains("The redirect address stays on the allowed list"),
            "{text}"
        );
        assert!(!text.contains("sfsapp_"), "no client ID handed out: {text}");
        assert_eq!(full.store.manual_client_count(), 0, "no client left behind");
        assert_eq!(full.store.stats().0, 0);
        // What the words say is true: the address was allowed first and stays.
        assert!(shared.oauth.get().unwrap().policy.redirect_allowed(uri));
        let g = body_json(
            app.oneshot(req("/admin/oauth", Some(TOK), true))
                .await
                .unwrap(),
        )
        .await;
        assert!(g["clients"].as_array().unwrap().is_empty());
        assert_eq!(g["access"]["allowed_redirect_uris"], json!([uri]));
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

    /// The three representative routes: the unauthenticated page, an authed API
    /// route, and the SSE feed.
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
    /// and no style attribute. 0.7.3: no token tag; its two placeholders are the
    /// command that prints the key and the server's own address.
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
        assert!(!lower.contains("sfs-ctl-token"), "the token tag is back");
        assert_eq!(html.matches(LINK_COMMAND_SLOT).count(), 1);
        assert_eq!(html.matches(OWN_ADDRESS_SLOT).count(), 1);
        assert_eq!(html.matches("__SURGICALFS_").count(), 2, "two placeholders");
    }

    /// 0.7.3 (F1.2 before): the page and its two files, as served, hold neither
    /// the control token nor the dashboard key nor a placeholder; the page shows
    /// the command that prints the link, as text.
    #[tokio::test]
    async fn served_dashboard_files_hold_no_secret_and_no_placeholder() {
        for path in ["/dashboard", "/dashboard.css", "/dashboard.js"] {
            let resp = app().oneshot(req(path, None, false)).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{path}");
            let text =
                String::from_utf8(to_bytes(resp.into_body(), 1 << 21).await.unwrap().to_vec())
                    .unwrap();
            assert!(!text.contains(TOK), "{path} carries the control token");
            assert!(!text.contains(DASH_KEY), "{path} carries the dashboard key");
            assert!(!text.contains("__SURGICALFS_"), "{path} has a placeholder");
            if path == "/dashboard" {
                assert!(
                    text.contains(&html_text(LINK_CMD)),
                    "the key command is shown"
                );
                // The server's own address is in the page, as text, once.
                assert_eq!(text.matches(OWN_ADDRESS).count(), 1, "the own address");
            }
        }
    }

    /// The command is put into the page as text: nothing in it can become markup.
    #[test]
    fn the_link_command_is_put_in_as_text() {
        assert_eq!(
            html_text(r#"& 'C:\a<b>"c"&d'"#),
            "&amp; &#39;C:\\a&lt;b&gt;&quot;c&quot;&amp;d&#39;"
        );
        assert_eq!(html_text("plain"), "plain");
    }

    // ── POST /session and the dashboard key (0.7.3) ──

    fn session_req(body: Option<&str>, origin: Option<&str>, host: &str) -> Request<Body> {
        let mut b = Request::builder()
            .uri("/session")
            .method("POST")
            .header("host", host)
            .header("content-type", "application/json");
        if let Some(o) = origin {
            b = b.header("origin", o);
        }
        b.body(body.map_or_else(Body::empty, |s| Body::from(s.to_string())))
            .unwrap()
    }

    async fn status_and_text(app: Router, r: Request<Body>) -> (StatusCode, String, String) {
        let resp = app.oneshot(r).await.unwrap();
        let status = resp.status();
        let ct = content_type(&resp);
        let text = String::from_utf8_lossy(&to_bytes(resp.into_body(), 1 << 16).await.unwrap())
            .to_string();
        (status, ct, text)
    }

    /// The proof as a browser or a script makes it, written out by hand (not by
    /// the function under test): HMAC-SHA256 over the prefix line and the nonce,
    /// keyed with the key's text, in lower-case hex.
    fn proof_by_hand(key: &str, nonce: &str) -> String {
        use hmac::Mac as _;
        let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(key.as_bytes()).unwrap();
        mac.update(format!("surgicalfs dashboard session v1\n{nonce}").as_bytes());
        mac.finalize()
            .into_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// `{"begin": true}`: the nonce the server gives.
    async fn begin(router: &Router) -> String {
        let (status, ct, text) = status_and_text(
            router.clone(),
            session_req(Some(r#"{"begin":true}"#), None, OWN_HOST),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{text}");
        assert!(ct.starts_with("application/json"), "{ct}");
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v.as_object().unwrap().len(), 1, "{text}");
        v["nonce"].as_str().unwrap().to_string()
    }

    /// The answer to a nonce, with the proof of `key` (or any text as the proof).
    async fn answer(router: &Router, nonce: &str, proof: &str) -> (StatusCode, String) {
        let body = json!({ "nonce": nonce, "proof": proof }).to_string();
        let (status, _, text) =
            status_and_text(router.clone(), session_req(Some(&body), None, OWN_HOST)).await;
        (status, text)
    }

    /// The whole exchange a page or a script makes: begin, prove, answer.
    async fn exchange(router: &Router, key: &str) -> (StatusCode, String) {
        let nonce = begin(router).await;
        answer(router, &nonce, &proof_by_hand(key, &nonce)).await
    }

    /// The rule of the proof, pinned by values made outside this program (Python's
    /// `hmac`): HMAC-SHA256, key = the key's text, message = the prefix line, a line
    /// feed and the nonce, lower-case hex.
    #[test]
    fn the_proof_follows_the_rule_exactly() {
        assert_eq!(
            proof_for(DASH_KEY, "abc"),
            "83558cec403e2e81689a6cb06458f0058bf053f6c6ca73ed7305cdde4f28b29d"
        );
        assert_eq!(
            proof_for(DASH_KEY, "AAAAAAAAAAAAAAAAAAAAAAAAAAAA.BBBB"),
            "98a856709f32c4e341712bbc84430c8506b6e2838469a346053df088a8ba215e"
        );
        assert_eq!(proof_for(DASH_KEY, "abc"), proof_by_hand(DASH_KEY, "abc"));
        // Another key, another nonce, another proof.
        assert_ne!(proof_for("another-key", "abc"), proof_for(DASH_KEY, "abc"));
        assert_ne!(proof_for(DASH_KEY, "abd"), proof_for(DASH_KEY, "abc"));
    }

    /// A right proof for this start's nonce gives this start's control token, and
    /// that token works; neither the key nor the proof does.
    #[tokio::test]
    async fn session_gives_this_starts_token_for_a_right_proof() {
        let router = app();
        for origin in [
            None,
            Some("http://127.0.0.1:9787"),
            Some("http://localhost:9787"),
        ] {
            let nonce = begin(&router).await;
            assert!(nonce.len() <= 128, "{nonce}");
            assert!(
                nonce
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.'),
                "{nonce}"
            );
            let body = json!({ "nonce": nonce, "proof": proof_by_hand(DASH_KEY, &nonce) });
            let (status, ct, text) = status_and_text(
                router.clone(),
                session_req(Some(&body.to_string()), origin, OWN_HOST),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{origin:?} {text}");
            assert!(ct.starts_with("application/json"), "{ct}");
            let v: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert_eq!(v, json!({ "token": TOK }));
        }
        // A nonce is not single-use (it keeps no state): the same answer twice.
        let nonce = begin(&router).await;
        let proof = proof_by_hand(DASH_KEY, &nonce);
        assert_eq!(answer(&router, &nonce, &proof).await.0, StatusCode::OK);
        assert_eq!(answer(&router, &nonce, &proof).await.0, StatusCode::OK);
        // The token it gives opens an authenticated route; the key and the proof do not.
        for (bearer, want) in [
            (TOK, StatusCode::OK),
            (DASH_KEY, StatusCode::UNAUTHORIZED),
            (proof.as_str(), StatusCode::UNAUTHORIZED),
        ] {
            let resp = router
                .clone()
                .oneshot(req("/health", Some(bearer), true))
                .await
                .unwrap();
            assert_eq!(resp.status(), want, "{bearer}");
        }
    }

    /// Nothing accepts the key itself: the old form, a body with a `key` field next
    /// to anything, no body, a body over 4 KiB, other JSON: 401 and one fixed text.
    #[tokio::test]
    async fn session_refuses_everything_else_with_one_answer() {
        let router = app();
        let nonce = begin(&router).await;
        let proof = proof_by_hand(DASH_KEY, &nonce);
        let bodies: Vec<Option<String>> = vec![
            // The old form: the key itself.
            Some(json!({ "key": DASH_KEY }).to_string()),
            Some(json!({ "key": "" }).to_string()),
            Some(json!({ "key": TOK }).to_string()),
            Some(json!({ "key": 7 }).to_string()),
            Some(json!({ "key": [DASH_KEY] }).to_string()),
            // A key field next to a right proof, or next to a begin.
            Some(json!({ "nonce": nonce, "proof": proof, "key": DASH_KEY }).to_string()),
            Some(json!({ "begin": true, "key": DASH_KEY }).to_string()),
            // Near misses of the two forms.
            Some(json!({ "begin": false }).to_string()),
            Some(json!({ "begin": "true" }).to_string()),
            Some(json!({ "begin": 1 }).to_string()),
            Some(json!({ "begin": true, "nonce": nonce }).to_string()),
            Some(json!({ "nonce": nonce }).to_string()),
            Some(json!({ "proof": proof }).to_string()),
            Some(json!({ "nonce": 5, "proof": proof }).to_string()),
            Some(json!({ "nonce": nonce, "proof": [proof] }).to_string()),
            Some(json!({ "nonce": nonce, "token": proof }).to_string()),
            Some("{}".to_string()),
            Some("[]".to_string()),
            Some("null".to_string()),
            Some("\"begin\"".to_string()),
            Some(json!([DASH_KEY]).to_string()),
            Some(DASH_KEY.to_string()),
            Some(format!("key={DASH_KEY}")),
            Some(r#"{"begin":true} trailing"#.to_string()),
            // Over 4 KiB, with a begin inside.
            Some(format!(
                "{{\"begin\":true,\"pad\":\"{}\"}}",
                "x".repeat(8192)
            )),
            Some(String::new()),
            None,
        ];
        for body in bodies {
            let (status, ct, text) =
                status_and_text(router.clone(), session_req(body.as_deref(), None, OWN_HOST)).await;
            let shown = body
                .as_deref()
                .map(|b| b.chars().take(60).collect::<String>());
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{shown:?}");
            assert!(ct.starts_with("text/plain"), "{shown:?} {ct}");
            assert_eq!(text, KEY_NOT_ACCEPTED, "{shown:?}");
        }
        // Only POST.
        let resp = app().oneshot(req("/session", None, false)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    /// A wrong proof is 401 with the fixed text; a nonce that is not this start's,
    /// is malformed or over its time is 400 with its own fixed text.
    #[tokio::test]
    async fn a_wrong_proof_is_401_and_a_bad_nonce_is_400() {
        let router = app();
        let nonce = begin(&router).await;
        let right = proof_by_hand(DASH_KEY, &nonce);
        let flipped = {
            let mut c: Vec<char> = right.chars().collect();
            c[10] = if c[10] == '0' { '1' } else { '0' };
            c.into_iter().collect::<String>()
        };
        // Wrong proofs, each of them: 401.
        for proof in [
            flipped,
            right.to_uppercase(), // the proof is lower-case hex
            format!("{right}0"),
            right[..63].to_string(),
            String::new(),
            proof_by_hand("another-key-another-key-another-key-123", &nonce),
            proof_by_hand(DASH_KEY, &format!("{nonce}x")), // a proof over another text
            proof_by_hand(TOK, &nonce),
            DASH_KEY.to_string(),
        ] {
            let (status, text) = answer(&router, &nonce, &proof).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{proof}");
            assert_eq!(text, KEY_NOT_ACCEPTED);
        }
        // The right proof for a nonce of another start (another sealing key):
        // out of date, and no token.
        let other_start = app();
        let foreign = begin(&other_start).await;
        let (status, text) = answer(&router, &foreign, &proof_by_hand(DASH_KEY, &foreign)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(text, OUT_OF_DATE);
        // Malformed nonces, with a proof that is right for the text as sent.
        let long = "A".repeat(200);
        let (raw, tag) = nonce.split_once('.').unwrap();
        for bad in [
            String::new(),
            "x".to_string(),
            "a.b".to_string(),
            ".".to_string(),
            raw.to_string(),                 // no tag
            format!(".{tag}"),               // no body
            format!("{raw}.{raw}"),          // a tag that is no tag
            format!("{raw}.{tag}.{tag}"),    // too many parts
            format!("{nonce} "),             // trailing space
            format!("{raw}.{}", &tag[..42]), // a short tag
            long,
        ] {
            let (status, text) = answer(&router, &bad, &proof_by_hand(DASH_KEY, &bad)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{bad:?}");
            assert_eq!(text, OUT_OF_DATE, "{bad:?}");
        }
    }

    /// The nonce: this start's is good within its time; a changed one, one over its
    /// time and one sealed with another key are not.
    #[test]
    fn a_nonce_is_good_only_when_this_start_made_it_and_within_its_time() {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let key = test_key();
        let t0 = 1_800_000_000u64;
        let nonce = key.nonce_at(t0);
        assert_eq!(nonce.len(), 76, "{nonce}");
        // Within its time: from the moment it was made to one minute later.
        for dt in [0, 1, 30, 59, 60] {
            assert!(key.nonce_is_good_at(&nonce, t0 + dt), "+{dt}");
        }
        // Over its time.
        assert!(!key.nonce_is_good_at(&nonce, t0 + 61));
        assert!(!key.nonce_is_good_at(&nonce, t0 + 3600));
        // Before it was made (a clock put back far enough to keep it alive).
        assert!(!key.nonce_is_good_at(&nonce, t0 - 1));
        // Two nonces are never the same.
        assert_ne!(nonce, key.nonce_at(t0));
        // One sealed with another key: not this start's.
        let other = test_key();
        assert!(!other.nonce_is_good_at(&nonce, t0));
        assert!(other.nonce_is_good_at(&other.nonce_at(t0), t0));
        // A changed one: every position of the text, one character at a time.
        let chars: Vec<char> = nonce.chars().collect();
        for i in 0..chars.len() {
            if chars[i] == '.' {
                continue;
            }
            let mut changed = chars.clone();
            changed[i] = if chars[i] == 'A' { 'B' } else { 'A' };
            let changed: String = changed.into_iter().collect();
            // (A change that only moves bits no byte reads, in the last character of
            // a part, decodes to the same bytes or not at all: both are fine as long
            // as a nonce that is not this one is never accepted for another start.)
            if b64.decode(changed.split_once('.').unwrap().0).ok()
                == b64.decode(nonce.split_once('.').unwrap().0).ok()
                && b64.decode(changed.split_once('.').unwrap().1).ok()
                    == b64.decode(nonce.split_once('.').unwrap().1).ok()
            {
                continue;
            }
            assert!(!key.nonce_is_good_at(&changed, t0), "position {i}");
        }
        // The time it ends, changed to a later time, with the old tag.
        let (raw, tag) = nonce.split_once('.').unwrap();
        let mut bytes = b64.decode(raw).unwrap();
        bytes[16..].copy_from_slice(&(t0 + 10_000).to_be_bytes());
        let stretched = format!("{}.{tag}", b64.encode(&bytes));
        assert!(!key.nonce_is_good_at(&stretched, t0 + 5_000));
        // Not text of the right form at all.
        for bad in ["", ".", "a.b", &"A".repeat(300)] {
            assert!(!key.nonce_is_good_at(bad, t0), "{bad:?}");
        }
    }

    /// The two forms of the body, and nothing else.
    #[test]
    fn a_session_body_is_one_of_two_forms() {
        assert_eq!(read_session_ask(br#"{"begin":true}"#), SessionAsk::Begin);
        assert_eq!(
            read_session_ask(br#"{"proof":"p","nonce":"n"}"#),
            SessionAsk::Answer {
                nonce: "n".into(),
                proof: "p".into()
            }
        );
        for other in [
            &br#"{"begin":true,"x":1}"#[..],
            br#"{"begin":false}"#,
            br#"{"nonce":"n","proof":"p","key":"k"}"#,
            br#"{"key":"k"}"#,
            b"[]",
            b"",
            b"\xff\xfe",
        ] {
            assert_eq!(read_session_ask(other), SessionAsk::Other, "{other:?}");
        }
    }

    /// `/session` answers only a request addressed to the server's own numeric
    /// address; at another name of this computer the guard lets it through and the
    /// route refuses it, with a text that names the address. Nothing is given.
    #[tokio::test]
    async fn session_answers_only_at_the_servers_own_address() {
        let router = app();
        let nonce = begin(&router).await;
        let good = json!({ "nonce": nonce, "proof": proof_by_hand(DASH_KEY, &nonce) }).to_string();
        for host in ["localhost:9787", "[::1]:9787", "LOCALHOST:9787"] {
            for body in [Some(r#"{"begin":true}"#), Some(good.as_str()), None] {
                let (status, _, text) =
                    status_and_text(router.clone(), session_req(body, None, host)).await;
                assert_eq!(status, StatusCode::FORBIDDEN, "{host}");
                assert!(text.contains("http://127.0.0.1:9787"), "{host}: {text}");
                assert!(
                    !text.contains(TOK) && !text.contains("nonce"),
                    "{host}: {text}"
                );
            }
        }
        // At its own address: answered.
        let (status, _, _) =
            status_and_text(router.clone(), session_req(Some(&good), None, OWN_HOST)).await;
        assert_eq!(status, StatusCode::OK);
        // The page itself is served under any of the names (it shows the right
        // address and asks for no key there).
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/dashboard")
                    .header("host", "localhost:9787")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    /// The own address as a `Host` says it: port 80 may be left out.
    #[test]
    fn the_own_address_is_matched_as_a_host_says_it() {
        let own = OwnServer::new("http://127.0.0.1:9787");
        assert!(own.is_addressed_by("127.0.0.1:9787"));
        for no in [
            "127.0.0.1",
            "127.0.0.1:9788",
            "localhost:9787",
            "",
            "[::1]:9787",
        ] {
            assert!(!own.is_addressed_by(no), "{no}");
        }
        let v6 = OwnServer::new("http://[::1]:9787");
        assert!(v6.is_addressed_by("[::1]:9787"));
        assert!(!v6.is_addressed_by("127.0.0.1:9787"));
        let p80 = OwnServer::new("http://127.0.0.1:80");
        assert!(p80.is_addressed_by("127.0.0.1:80") && p80.is_addressed_by("127.0.0.1"));
        // The address as a browser writes it (no port for port 80) is the same.
        let bare = OwnServer::new("http://127.0.0.1");
        assert!(bare.is_addressed_by("127.0.0.1") && bare.is_addressed_by("127.0.0.1:80"));
        assert!(!bare.is_addressed_by("127.0.0.1:81") && !bare.is_addressed_by("localhost"));
        let bare6 = OwnServer::new("http://[::1]");
        assert!(bare6.is_addressed_by("[::1]") && bare6.is_addressed_by("[::1]:80"));
        assert!(!bare6.is_addressed_by("[::1]:9787"));
    }

    /// The own address as a browser writes it: no `:80`, `:<port>` otherwise.
    #[test]
    fn the_own_address_is_written_as_a_browser_writes_it() {
        for (bound, want) in [
            ("127.0.0.1:9787", "http://127.0.0.1:9787"),
            ("127.0.0.1:80", "http://127.0.0.1"),
            ("127.0.0.1:8080", "http://127.0.0.1:8080"),
            ("[::1]:9787", "http://[::1]:9787"),
            ("[::1]:80", "http://[::1]"),
            ("127.0.0.2:443", "http://127.0.0.2:443"),
        ] {
            assert_eq!(own_address_text(bound.parse().unwrap()), want, "{bound}");
        }
    }

    /// Port 80: a browser writes the address without `:80`, in `Host` and in
    /// `Origin`. A POST with `Origin: http://127.0.0.1` and `Host: 127.0.0.1` passes
    /// the guard and `/session` answers it (otherwise the page would show the address
    /// card for good on that port). The spelled-out form works too; another port does
    /// not.
    #[tokio::test]
    async fn port_80_is_met_as_a_browser_writes_it() {
        let router = super::control_router(
            test_shared(),
            test_token(TOK),
            "127.0.0.1:80",
            McpAuth::default(),
            test_key(),
            "http://127.0.0.1",
        );
        // The own origins hold the form a browser sends, and the guard uses them.
        let origins = ctl_origins("127.0.0.1:80");
        for want in ["http://127.0.0.1", "http://127.0.0.1:80"] {
            assert!(origins.contains(&want.to_string()), "{want} in {origins:?}");
            assert!(OwnAddress::new("127.0.0.1:80")
                .origins
                .contains(&want.to_string()));
        }
        // A whole exchange, as the page makes it, with each spelling of the address.
        for (host, origin) in [
            ("127.0.0.1", "http://127.0.0.1"),
            ("127.0.0.1:80", "http://127.0.0.1:80"),
            ("127.0.0.1", "http://127.0.0.1:80"),
        ] {
            let (status, _, text) = status_and_text(
                router.clone(),
                session_req(Some(r#"{"begin":true}"#), Some(origin), host),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{host} {origin}: {text}");
            let nonce = serde_json::from_str::<serde_json::Value>(&text).unwrap()["nonce"]
                .as_str()
                .unwrap()
                .to_string();
            let body = json!({ "nonce": nonce, "proof": proof_by_hand(DASH_KEY, &nonce) });
            let (status, _, text) = status_and_text(
                router.clone(),
                session_req(Some(&body.to_string()), Some(origin), host),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{host} {origin}: {text}");
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&text).unwrap(),
                json!({ "token": TOK })
            );
        }
        // Not another port, not another host.
        for (host, origin) in [
            ("127.0.0.1:81", "http://127.0.0.1"),
            ("127.0.0.1", "http://127.0.0.1:81"),
            ("127.0.0.1", "https://127.0.0.1"),
            ("127.0.0.2", "http://127.0.0.1"),
        ] {
            let (status, _, _) = status_and_text(
                router.clone(),
                session_req(Some(r#"{"begin":true}"#), Some(origin), host),
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{host} {origin}");
        }
        // The page names the address as a browser writes it, once.
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/dashboard")
                    .header("host", "127.0.0.1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let page =
            String::from_utf8(to_bytes(resp.into_body(), 1 << 21).await.unwrap().to_vec()).unwrap();
        assert_eq!(
            page.matches(">http://127.0.0.1</span>").count(),
            1,
            "the own address, as a browser writes it"
        );
    }

    /// `/session` sits behind the own-address guard like every route: a foreign
    /// Host or Origin is refused before anything is looked at.
    #[tokio::test]
    async fn session_sits_behind_the_own_address_guard() {
        let router = app();
        let nonce = begin(&router).await;
        let good = json!({ "nonce": nonce, "proof": proof_by_hand(DASH_KEY, &nonce) }).to_string();
        for origin in [
            "http://attacker.example:9787",
            "null",
            "http://127.0.0.1:9788",
            "https://127.0.0.1:9787",
        ] {
            let (status, _, text) = status_and_text(
                router.clone(),
                session_req(Some(&good), Some(origin), OWN_HOST),
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{origin}");
            assert!(!text.contains(TOK), "{origin}");
        }
        for host in ["attacker.example:9787", "127.0.0.1:9788", ""] {
            let (status, _, text) =
                status_and_text(router.clone(), session_req(Some(&good), None, host)).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{host}");
            assert!(!text.contains(TOK), "{host}");
        }
        // A preflight from another site gets nothing either.
        let preflight = Request::builder()
            .uri("/session")
            .method("OPTIONS")
            .header("host", OWN_HOST)
            .header("origin", "http://evil.example.com")
            .header("access-control-request-method", "POST")
            .body(Body::empty())
            .unwrap();
        let resp = router.clone().oneshot(preflight).await.unwrap();
        assert!(resp.headers().get("access-control-allow-origin").is_none());
        assert_ne!(resp.status(), StatusCode::OK);
    }

    /// Every answer of `/session` carries the seven headers, as every reply does.
    #[tokio::test]
    async fn session_replies_carry_the_security_headers() {
        let router = app();
        let nonce = begin(&router).await;
        let good = json!({ "nonce": nonce, "proof": proof_by_hand(DASH_KEY, &nonce) }).to_string();
        for (body, want, what) in [
            (r#"{"begin":true}"#.to_string(), StatusCode::OK, "begin"),
            (good, StatusCode::OK, "session 200"),
            (
                json!({ "nonce": nonce, "proof": "x" }).to_string(),
                StatusCode::UNAUTHORIZED,
                "session 401",
            ),
            (
                json!({ "nonce": "x", "proof": "x" }).to_string(),
                StatusCode::BAD_REQUEST,
                "session 400",
            ),
        ] {
            let resp = router
                .clone()
                .oneshot(session_req(Some(&body), None, OWN_HOST))
                .await
                .unwrap();
            assert_eq!(resp.status(), want, "{what}");
            assert_seven(&resp, what);
        }
        let resp = router
            .clone()
            .oneshot(session_req(Some("{}"), None, "localhost:9787"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_seven(&resp, "session 403 (not the own address)");
    }

    /// Every route of the control plane, by hand: all but `/session` and the
    /// three dashboard files need the bearer.
    #[tokio::test]
    async fn only_session_and_the_three_files_answer_without_the_bearer() {
        for (method, uri) in AUTHED_ROUTES {
            for (bearer, header) in [(None, true), (None, false), (Some(DASH_KEY), true)] {
                let mut b = Request::builder()
                    .uri(uri)
                    .method(method)
                    .header("host", OWN_HOST)
                    .header("content-type", "application/json");
                if let Some(t) = bearer {
                    b = b.header("authorization", format!("Bearer {t}"));
                }
                if header {
                    b = b.header("x-surgicalfs-ctl", "1");
                }
                let body = if method == "POST" {
                    Body::from(r#"{"action":"new"}"#)
                } else {
                    Body::empty()
                };
                let resp = app().oneshot(b.body(body).unwrap()).await.unwrap();
                assert_eq!(
                    resp.status(),
                    StatusCode::UNAUTHORIZED,
                    "{method} {uri} without the bearer ({bearer:?})"
                );
            }
        }
        for uri in ["/dashboard", "/dashboard.css", "/dashboard.js"] {
            let resp = app().oneshot(req(uri, None, false)).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{uri}");
        }
        assert_eq!(exchange(&app(), DASH_KEY).await.0, StatusCode::OK);
    }

    /// Every route behind the bearer, called WITH the right bearer and a body or a
    /// query it must refuse, answers something other than 401 (the bearer is
    /// checked and good; what is wrong is the request) and does not fail inside.
    #[tokio::test]
    async fn the_right_bearer_with_a_bad_request_is_never_a_401() {
        for (method, uri) in AUTHED_ROUTES {
            let bad_requests: Vec<(String, String)> = if method == "POST" {
                vec![
                    (uri.to_string(), "not json at all".to_string()),
                    (
                        uri.to_string(),
                        r#"{"action":"no-such-action"}"#.to_string(),
                    ),
                    (uri.to_string(), "[]".to_string()),
                ]
            } else {
                // A query the route does not expect, and one that tries a path.
                let sep = if uri.contains('?') { '&' } else { '?' };
                vec![
                    (
                        format!("{uri}{sep}x=%00&file=../../etc&days=-1"),
                        String::new(),
                    ),
                    (format!("{uri}{sep}file=..%5C..%5Cx&token=a"), String::new()),
                ]
            };
            for (target, body) in bad_requests {
                let resp = app()
                    .oneshot(
                        Request::builder()
                            .uri(&target)
                            .method(method)
                            .header("host", OWN_HOST)
                            .header("content-type", "application/json")
                            .header("authorization", format!("Bearer {TOK}"))
                            .header("x-surgicalfs-ctl", "1")
                            .body(Body::from(body.clone()))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let status = resp.status();
                assert_ne!(
                    status,
                    StatusCode::UNAUTHORIZED,
                    "{method} {target} {body:?}: the bearer is right"
                );
                assert!(
                    status.as_u16() < 500,
                    "{method} {target} {body:?}: failed inside ({status})"
                );
            }
        }
    }

    /// Every route behind the bearer (the list the two tests above go through; a new
    /// control route goes in here).
    const AUTHED_ROUTES: [(&str, &str); 23] = [
        ("GET", "/health"),
        ("GET", "/ready"),
        ("GET", "/metrics"),
        ("GET", "/events"),
        ("GET", "/admin/tools"),
        ("POST", "/admin/tools"),
        ("POST", "/admin/server"),
        ("GET", "/admin/auth"),
        ("POST", "/admin/auth"),
        ("GET", "/admin/logging"),
        ("POST", "/admin/logging"),
        ("GET", "/admin/limits"),
        ("POST", "/admin/limits"),
        ("GET", "/admin/oauth"),
        ("POST", "/admin/oauth"),
        ("GET", "/analytics"),
        ("GET", "/analytics/export"),
        ("GET", "/logs"),
        ("GET", "/logs/download?file=surgicalfs.log.2026-12-20"),
        ("POST", "/admin/dashboard-key"),
        ("GET", "/admin/folders"),
        ("POST", "/admin/folders"),
        ("GET", "/admin/folders/list?path=C%3A%5C"),
    ];

    /// A router around a key file and a token file in a folder of the test's own.
    /// The clones of the three share them (as the real server's do).
    struct Linked {
        dir: std::path::PathBuf,
        key_file: std::path::PathBuf,
        token_file: std::path::PathBuf,
        key: DashboardKey,
        token: ControlToken,
        shared: Arc<SharedState>,
    }

    impl Linked {
        fn new(tag: &str) -> Self {
            let dir = unique_dir(tag);
            let key_file = dir.join(crate::state::DASHBOARD_KEY_FILE);
            let token_file = dir.join("surgicalfs-ctl.token");
            std::fs::write(&key_file, DASH_KEY).unwrap();
            std::fs::write(&token_file, TOK).unwrap();
            Self {
                key: DashboardKey::new(DASH_KEY.to_string(), key_file.clone(), LINK_CMD.into()),
                token: ControlToken::new(TOK.to_string(), token_file.clone()),
                dir,
                key_file,
                token_file,
                shared: test_shared(),
            }
        }

        fn router(&self) -> Router {
            super::control_router(
                self.shared.clone(),
                self.token.clone(),
                "127.0.0.1:9787",
                McpAuth::default(),
                self.key.clone(),
                OWN_ADDRESS,
            )
        }
    }

    impl Drop for Linked {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// "Unlink all browsers": a new key AND a new control token, the key saved
    /// first. The answer carries NEITHER (the key leaves the key file only through
    /// `--dashboard-link`, and a token that was held for a moment must not become
    /// the lasting key). The old key and the old token are refused, the new ones
    /// (read from the files, as a script of the server's own account does) work,
    /// both files hold the new values, and an open `/events` stream ends.
    #[tokio::test]
    async fn unlink_all_browsers_changes_the_key_and_the_token() {
        let linked = Linked::new("dashkey-new");
        let router = linked.router();
        let (status, text) = exchange(&router, DASH_KEY).await;
        assert_eq!((status, text.contains(TOK)), (StatusCode::OK, true));

        // An open event stream, let in by the old token.
        let events = router
            .clone()
            .oneshot(req("/events", Some(TOK), true))
            .await
            .unwrap();
        assert_eq!(events.status(), StatusCode::OK);
        let reading = tokio::spawn(to_bytes(events.into_body(), 1 << 20));
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !reading.is_finished(),
            "the stream stays open until the token changes"
        );

        // Without the bearer: nothing changes.
        let resp = router
            .clone()
            .oneshot(post_req(
                "/admin/dashboard-key",
                None,
                true,
                r#"{"action":"new"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(std::fs::read_to_string(&linked.key_file).unwrap(), DASH_KEY);
        assert_eq!(std::fs::read_to_string(&linked.token_file).unwrap(), TOK);
        // An unknown action: nothing changes.
        let resp = router
            .clone()
            .oneshot(post_req(
                "/admin/dashboard-key",
                Some(TOK),
                true,
                r#"{"action":"old"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(std::fs::read_to_string(&linked.key_file).unwrap(), DASH_KEY);
        assert!(!reading.is_finished());

        // `new`: the answer says what was done and nothing else.
        let resp = router
            .clone()
            .oneshot(post_req(
                "/admin/dashboard-key",
                Some(TOK),
                true,
                r#"{"action":"new"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = to_bytes(resp.into_body(), 1 << 16).await.unwrap();
        let answer = String::from_utf8_lossy(&bytes).to_string();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
            json!({ "action": "new" }),
            "{answer}"
        );
        // The new key and the new token, from the files.
        let new_key = crate::state::read_dashboard_key(&linked.key_file)
            .unwrap()
            .unwrap();
        let new_token = std::fs::read_to_string(&linked.token_file).unwrap();
        assert!(crate::state::is_dashboard_key(&new_key), "{new_key}");
        assert!(crate::state::is_dashboard_key(&new_token), "{new_token}");
        assert_ne!(new_key, DASH_KEY);
        assert_ne!(new_token, TOK);
        // Neither of them is in the answer, whatever its form.
        for secret in [new_key.as_str(), new_token.as_str(), TOK, DASH_KEY] {
            assert!(
                !answer.contains(secret),
                "a secret is in the answer: {answer}"
            );
        }
        assert!(
            !answer.contains("\"key\"") && !answer.contains("\"token\""),
            "{answer}"
        );
        // The old token is refused on a route behind the bearer; the new one works.
        for (bearer, want) in [
            (TOK, StatusCode::UNAUTHORIZED),
            (new_token.as_str(), StatusCode::OK),
        ] {
            let resp = router
                .clone()
                .oneshot(req("/health", Some(bearer), true))
                .await
                .unwrap();
            assert_eq!(resp.status(), want, "{bearer}");
        }
        // The old key's proof is refused, the new key's gives the NEW token.
        let (status, text) = exchange(&router, DASH_KEY).await;
        assert_eq!(
            (status, text.as_str()),
            (StatusCode::UNAUTHORIZED, KEY_NOT_ACCEPTED)
        );
        let (status, text) = exchange(&router, &new_key).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&text).unwrap(),
            json!({ "token": new_token })
        );
        // The open stream ends by itself, and a new one asks for the new token.
        let ended = tokio::time::timeout(Duration::from_secs(5), reading).await;
        assert!(
            ended.is_ok(),
            "the stream did not end when the token changed"
        );
        let resp = router
            .clone()
            .oneshot(req("/events", Some(TOK), true))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let resp = router
            .clone()
            .oneshot(req("/events", Some(&new_token), true))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    /// A new key that cannot be saved is not used: nothing changes (the old key,
    /// the old token, the open streams).
    #[tokio::test]
    async fn a_new_key_that_cannot_be_saved_changes_nothing() {
        // No private folder: the key file's path is empty.
        let router = app();
        let resp = router
            .clone()
            .oneshot(post_req(
                "/admin/dashboard-key",
                Some(TOK),
                true,
                r#"{"action":"new"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let text = String::from_utf8_lossy(&to_bytes(resp.into_body(), 1 << 16).await.unwrap())
            .to_string();
        assert!(text.contains("old key still works"), "{text}");
        assert_eq!(exchange(&router, DASH_KEY).await.0, StatusCode::OK);
        let resp = router
            .clone()
            .oneshot(req("/health", Some(TOK), true))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "the token did not change");
    }

    /// The new token file that cannot be written is logged and not fatal, as at
    /// start-up: the new key and the new token are live all the same (the key is
    /// read from its file, and its exchange gives the new token).
    #[tokio::test]
    async fn a_token_file_that_cannot_be_written_does_not_stop_unlinking() {
        let linked = Linked::new("dashkey-tokfile");
        // The token file's folder is a file: nothing can be made under it.
        let blocker = linked.dir.join("not-a-folder");
        std::fs::write(&blocker, b"x").unwrap();
        let token = ControlToken::new(TOK.to_string(), blocker.join("surgicalfs-ctl.token"));
        let router = super::control_router(
            linked.shared.clone(),
            token,
            "127.0.0.1:9787",
            McpAuth::default(),
            linked.key.clone(),
            OWN_ADDRESS,
        );
        let resp = router
            .clone()
            .oneshot(post_req(
                "/admin/dashboard-key",
                Some(TOK),
                true,
                r#"{"action":"new"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_json(resp).await, json!({ "action": "new" }));
        let new_key = crate::state::read_dashboard_key(&linked.key_file)
            .unwrap()
            .unwrap();
        assert_ne!(new_key, DASH_KEY);
        // The old token is refused; the new key gives a token that works.
        let resp = router
            .clone()
            .oneshot(req("/health", Some(TOK), true))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let (status, text) = exchange(&router, &new_key).await;
        assert_eq!(status, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        let new_token = v["token"].as_str().unwrap();
        assert_ne!(new_token, TOK);
        let resp = router
            .clone()
            .oneshot(req("/health", Some(new_token), true))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    /// Two "Unlink all browsers" sent at once with the same (current) token: the
    /// one that takes its turn first changes the key, and the other, which was let
    /// in with a token that no longer is the token when its turn came, is refused
    /// (401) and changes nothing. Whatever the order, the live key is the one in
    /// the file, and the live token is the one in the token file.
    #[tokio::test]
    async fn two_unlinks_at_once_change_the_key_once() {
        let linked = Linked::new("dashkey-two");
        let router = linked.router();
        let post = |r: Router| async move {
            r.oneshot(post_req(
                "/admin/dashboard-key",
                Some(TOK),
                true,
                r#"{"action":"new"}"#,
            ))
            .await
            .unwrap()
            .status()
        };
        let (a, b) = tokio::join!(post(router.clone()), post(router.clone()));
        let mut got = [a, b];
        got.sort();
        assert_eq!(
            got,
            [StatusCode::OK, StatusCode::UNAUTHORIZED],
            "exactly one of two requests sent at once changes the key"
        );
        // Whatever the order, the file and the live key are the same.
        let in_file = crate::state::read_dashboard_key(&linked.key_file)
            .unwrap()
            .unwrap();
        assert_ne!(in_file, DASH_KEY, "one of them did change it");
        let (status, text) = exchange(&router, &in_file).await;
        assert_eq!(status, StatusCode::OK);
        let token_in_file = std::fs::read_to_string(&linked.token_file).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&text).unwrap(),
            json!({ "token": token_in_file })
        );
        let resp = router
            .clone()
            .oneshot(req("/health", Some(&token_in_file), true))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    /// The bearer is looked at AGAIN once a request has taken its turn: a request
    /// that waited behind another one (which changed the token) is refused and
    /// changes nothing, whatever it carried when it came in. Shown directly: the
    /// turn is held, the token is changed while the request waits for it, and the
    /// turn is let go.
    #[test]
    fn a_request_that_waited_for_its_turn_is_checked_again() {
        let linked = Linked::new("dashkey-recheck");
        let mut headers = HeaderMap::new();
        headers.insert("authorization", format!("Bearer {TOK}").parse().unwrap());
        let turn = linked
            .key
            .inner
            .replace_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (k, t, h) = (linked.key.clone(), linked.token.clone(), headers.clone());
        let waiting = std::thread::spawn(move || unlink_all_browsers(&k, &t, &h));
        // Another request has taken its turn and changed the token.
        linked
            .token
            .replace("a-token-made-by-the-other".to_string());
        drop(turn);
        let outcome = waiting.join().unwrap();
        assert!(
            matches!(outcome, Err(Unlink::NotLetIn)),
            "the waiting request is refused"
        );
        assert_eq!(std::fs::read_to_string(&linked.key_file).unwrap(), DASH_KEY);
        assert_eq!(std::fs::read_to_string(&linked.token_file).unwrap(), TOK);
        assert!(linked.key.proof_is_right("n", &proof_for(DASH_KEY, "n")));
        // With the token as it is now, the same request goes through.
        let mut headers = HeaderMap::new();
        headers.insert(
            "authorization",
            "Bearer a-token-made-by-the-other".parse().unwrap(),
        );
        assert!(unlink_all_browsers(&linked.key, &linked.token, &headers).is_ok());
    }

    /// A wrong ask is logged at most once a minute; the line counts the ones in
    /// between.
    #[test]
    fn wrong_keys_are_logged_at_most_once_a_minute() {
        let key = test_key();
        let t0 = std::time::Instant::now();
        let s = Duration::from_secs;
        assert_eq!(key.refusal_line_due(t0), Some(1));
        assert_eq!(key.refusal_line_due(t0 + s(1)), None);
        assert_eq!(key.refusal_line_due(t0 + s(59)), None);
        assert_eq!(key.refusal_line_due(t0 + s(60)), Some(3));
        assert_eq!(key.refusal_line_due(t0 + s(61)), None);
        assert_eq!(key.refusal_line_due(t0 + s(200)), Some(2));
    }

    /// What the log of a test holds, line by line.
    #[derive(Clone, Default)]
    struct LogCapture(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for LogCapture {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl LogCapture {
        fn lines_with(&self, what: &str) -> usize {
            String::from_utf8_lossy(&self.0.lock().unwrap())
                .lines()
                .filter(|l| l.contains(what))
                .count()
        }
        fn text(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
        }
    }

    /// The guard's lines for a refused `Host` or `Origin` (and `/session`'s for a
    /// name that is not the own address) are written at most once a minute, with the
    /// count; and no refused ask logs a key, a proof, a nonce or a token.
    #[tokio::test]
    async fn refusals_are_logged_once_a_minute_and_never_with_a_secret() {
        let log = LogCapture::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let router = app();
        let nonce = begin(&router).await;
        let proof = proof_by_hand(DASH_KEY, &nonce);
        for i in 0..30 {
            // A Host that is not ours; an Origin that is not ours; the own-address
            // refusal of /session; a wrong proof; a malformed ask.
            let host = format!("attacker{i}.example:9787");
            let r = session_req(Some("{}"), None, &host);
            assert_eq!(router.clone().oneshot(r).await.unwrap().status(), 403);
            let r = session_req(Some("{}"), Some("http://evil.example"), OWN_HOST);
            assert_eq!(router.clone().oneshot(r).await.unwrap().status(), 403);
            let r = session_req(Some("{}"), None, "localhost:9787");
            assert_eq!(router.clone().oneshot(r).await.unwrap().status(), 403);
            let body = json!({ "nonce": nonce, "proof": "0".repeat(64) }).to_string();
            let r = session_req(Some(&body), None, OWN_HOST);
            assert_eq!(router.clone().oneshot(r).await.unwrap().status(), 401);
            let body = json!({ "key": DASH_KEY }).to_string();
            let r = session_req(Some(&body), None, OWN_HOST);
            assert_eq!(router.clone().oneshot(r).await.unwrap().status(), 401);
        }
        assert_eq!(log.lines_with("refused a request not addressed to it"), 1);
        assert_eq!(log.lines_with("refused a change from a foreign Origin"), 1);
        assert_eq!(log.lines_with("refused /session at a name other than"), 1);
        assert_eq!(log.lines_with("refused a dashboard-key proof"), 1);
        // The proof that was right, the key, the nonce and the token are nowhere.
        let text = log.text();
        for secret in [DASH_KEY, TOK, nonce.as_str(), proof.as_str()] {
            assert!(!text.contains(secret), "a secret is in the log");
        }
        // The one line counts what it stands for.
        assert!(text.contains("refused=1"), "{text}");
    }

    // ── A start that could not read its key file ──

    /// The key file as a start that could not read it sees it: a reader the test
    /// controls and counts, and the key the file holds once it can be read.
    struct FileReads {
        reads: std::sync::atomic::AtomicUsize,
        readable: std::sync::atomic::AtomicBool,
        key: String,
    }

    impl FileReads {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                reads: 0.into(),
                readable: false.into(),
                key: crate::state::generate_ctl_token(),
            })
        }
        fn reads(&self) -> usize {
            self.reads.load(std::sync::atomic::Ordering::SeqCst)
        }
        fn make_readable(&self) {
            self.readable
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        fn reader(self: &Arc<Self>) -> KeyReader {
            let this = self.clone();
            Box::new(move |_| {
                this.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if this.readable.load(std::sync::atomic::Ordering::SeqCst) {
                    Ok(Some(this.key.clone()))
                } else {
                    Err(std::io::Error::other("held by another program"))
                }
            })
        }
    }

    impl DashboardKey {
        /// A key of a start that could not read its key file, with the reader and the
        /// interval given.
        fn unreadable_with(
            key: String,
            file: std::path::PathBuf,
            every: Duration,
            read: KeyReader,
        ) -> Self {
            let reread = Reread {
                every,
                read,
                state: std::sync::Mutex::new(RereadState {
                    done: false,
                    last: None,
                }),
            };
            DashboardKey::build(key, file, LINK_CMD.to_string(), Some(reread))
        }
    }

    fn router_with(key: DashboardKey, token: ControlToken) -> Router {
        super::control_router(
            test_shared(),
            token,
            "127.0.0.1:9787",
            McpAuth::default(),
            key,
            OWN_ADDRESS,
        )
    }

    /// Still unreadable: the file's key is refused, and the file is read once in the
    /// interval, not once per refused ask. A start that could read its file never
    /// reads it again. The interval is a parameter.
    #[tokio::test]
    async fn an_unreadable_start_reads_the_file_again_at_most_once_in_the_interval() {
        let file = FileReads::new();
        let memory = crate::state::generate_ctl_token();
        let key = DashboardKey::unreadable_with(
            memory.clone(),
            std::path::PathBuf::new(),
            Duration::from_secs(3600),
            file.reader(),
        );
        let router = router_with(key, test_token(TOK));
        // The key in memory is the live key (nobody knows it): a right proof needs no read.
        assert_eq!(exchange(&router, &memory).await.0, StatusCode::OK);
        assert_eq!(file.reads(), 0);
        // The file's key is refused while the file cannot be read: one read, not five.
        for _ in 0..5 {
            let (status, text) = exchange(&router, &file.key).await;
            assert_eq!(
                (status, text.as_str()),
                (StatusCode::UNAUTHORIZED, KEY_NOT_ACCEPTED)
            );
        }
        assert_eq!(file.reads(), 1, "at most one read in the interval");
        assert_eq!(exchange(&router, &memory).await.0, StatusCode::OK);
        // The interval, with the times given: due at once, then every five seconds.
        let (t0, s) = (std::time::Instant::now(), Duration::from_secs);
        let key = DashboardKey::unreadable_with(
            memory,
            std::path::PathBuf::new(),
            KEY_REREAD_EVERY,
            file.reader(),
        );
        assert_eq!(KEY_REREAD_EVERY, s(5));
        let due: Vec<bool> = [0, 1, 4, 5, 9, 10, 11]
            .iter()
            .map(|dt| key.reread_due_at(t0 + s(*dt)))
            .collect();
        assert_eq!(due, [true, false, false, true, false, true, false]);
        // A start that could read its file never reads it again.
        assert!(!test_key().reread_due_at(t0));
    }

    /// Once the file reads and holds a key, that key is the key: the ask at hand is
    /// judged against it, a proof of it is accepted from then on, a proof of the old
    /// key in memory is refused, and the file is not read again. One log line, with
    /// neither key in it.
    #[tokio::test]
    async fn an_unreadable_start_takes_the_files_key_once_it_reads() {
        let log = LogCapture::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let file = FileReads::new();
        let memory = crate::state::generate_ctl_token();
        let key = DashboardKey::unreadable_with(
            memory.clone(),
            std::path::PathBuf::new(),
            Duration::ZERO,
            file.reader(),
        );
        let router = router_with(key, test_token(TOK));
        // Still unreadable: refused.
        assert_eq!(
            exchange(&router, &file.key).await.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(file.reads(), 1);
        // The fault passes. The very ask that finds the file readable is judged
        // against its key, and so is every later one.
        file.make_readable();
        let (status, text) = exchange(&router, &file.key).await;
        assert_eq!(status, StatusCode::OK, "{text}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&text).unwrap(),
            json!({ "token": TOK })
        );
        assert_eq!(file.reads(), 2);
        // The old key in memory is refused now, and nothing reads the file again.
        let (status, text) = exchange(&router, &memory).await;
        assert_eq!(
            (status, text.as_str()),
            (StatusCode::UNAUTHORIZED, KEY_NOT_ACCEPTED)
        );
        assert_eq!(exchange(&router, &file.key).await.0, StatusCode::OK);
        assert_eq!(file.reads(), 2, "the state is left for good");
        let text = log.text();
        assert_eq!(log.lines_with("can be read now"), 1, "{text}");
        for secret in [file.key.as_str(), memory.as_str(), TOK] {
            assert!(!text.contains(secret), "a secret is in the log");
        }
    }

    /// A file that reads but holds no key (no file, or not a key) does not end the
    /// waiting; "Unlink all browsers" does (its key is in the file).
    #[tokio::test]
    async fn an_unreadable_start_waits_for_a_key_and_an_unlink_ends_the_waiting() {
        let memory = crate::state::generate_ctl_token();
        let other_key = crate::state::generate_ctl_token();
        // The reader says "no file", then "not a key", then a key.
        let step = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (s, k) = (step.clone(), other_key.clone());
        let key = DashboardKey::unreadable_with(
            memory.clone(),
            std::path::PathBuf::new(),
            Duration::ZERO,
            Box::new(
                move |_| match s.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
                    0 => Ok(None),
                    1 => Ok(Some("not a dashboard key".to_string())),
                    _ => Ok(Some(k.clone())),
                },
            ),
        );
        let router = router_with(key, test_token(TOK));
        for _ in 0..2 {
            assert_eq!(
                exchange(&router, &other_key).await.0,
                StatusCode::UNAUTHORIZED
            );
        }
        assert_eq!(exchange(&router, &memory).await.0, StatusCode::OK);
        assert_eq!(exchange(&router, &other_key).await.0, StatusCode::OK);
        assert_eq!(exchange(&router, &memory).await.0, StatusCode::UNAUTHORIZED);
        // An unlink: the new key is in the file, so nothing is read again.
        let dir = unique_dir("dashkey-unreadable-unlink");
        let key_file = dir.join(crate::state::DASHBOARD_KEY_FILE);
        let token_file = dir.join("surgicalfs-ctl.token");
        let file = FileReads::new();
        let key = DashboardKey::unreadable_with(
            memory.clone(),
            key_file.clone(),
            Duration::ZERO,
            file.reader(),
        );
        let token = ControlToken::new(TOK.to_string(), token_file);
        let mut headers = HeaderMap::new();
        headers.insert("authorization", format!("Bearer {TOK}").parse().unwrap());
        assert!(unlink_all_browsers(&key, &token, &headers).is_ok());
        let new_key = crate::state::read_dashboard_key(&key_file)
            .unwrap()
            .unwrap();
        let router = router_with(key, token);
        assert_eq!(exchange(&router, &new_key).await.0, StatusCode::OK);
        assert_eq!(
            exchange(&router, &file.key).await.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            file.reads(),
            0,
            "the file is not read again after an unlink"
        );
        let _ = std::fs::remove_dir_all(&dir);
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
            // 0.7.3: the page holds no secret either way (before, the page that
            // was served carried the token); the rule stays.
            assert!(!body.contains(TOK), "token in the page for {sfs:?}");
            assert!(!body.contains(DASH_KEY), "key in the page for {sfs:?}");
            assert!(!body.contains("__SURGICALFS_"), "{sfs:?}");
            if ok {
                assert_eq!(status, StatusCode::OK, "{sfs:?}");
                assert!(body.contains(r#"id="linkView""#), "{sfs:?}");
            } else {
                assert_eq!(status, StatusCode::FORBIDDEN, "{sfs:?}");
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

    // ── /admin/folders (the allowed folders in the dashboard, 0.7.3 part B) ──

    fn folders_router(shared: Arc<SharedState>) -> Router {
        control_router(
            shared,
            TOK.to_string(),
            "127.0.0.1:9787",
            McpAuth::default(),
        )
    }

    /// A folder of the test's own (its real path).
    fn folders_dir(tag: &str) -> std::path::PathBuf {
        dunce::canonicalize(unique_dir(&format!("folders-{tag}"))).unwrap()
    }

    fn txt(p: &std::path::Path) -> String {
        p.to_string_lossy().into_owned()
    }

    /// The dashboard's list for the config file `surgicalfs.toml` of this folder.
    fn list_file_of(dir: &std::path::Path) -> std::path::PathBuf {
        crate::state::folders_file_path(Some(&dir.join("surgicalfs.toml")))
    }

    /// Write the config file `surgicalfs.toml` of this folder, naming these folders.
    fn write_config_naming(dir: &std::path::Path, folders: &[&std::path::Path]) {
        let list: Vec<String> = folders
            .iter()
            .map(|f| format!("'{}'", f.display()))
            .collect();
        std::fs::write(
            dir.join("surgicalfs.toml"),
            format!("[security]\nallowed_directories = [{}]\n", list.join(", ")),
        )
        .unwrap();
    }

    /// A shared state whose config sits in `dir`; `facts` is what its start recorded
    /// (none: a state built without them, which reports the config's list as it was).
    fn shared_with_folders(
        dir: &std::path::Path,
        facts: Option<crate::folders::StartFacts>,
    ) -> Arc<SharedState> {
        let cfg = crate::config::Config::from_directories(vec![txt(dir)]).unwrap();
        let shared = Arc::new(SharedState::new(
            &cfg,
            Some(dir.join("surgicalfs.toml")),
            None,
        ));
        if let Some(facts) = facts {
            assert!(shared.folders.set(facts).is_ok());
        }
        shared
    }

    /// Send a request and read the answer as text.
    async fn send(router: &Router, request: Request<Body>) -> (StatusCode, String) {
        let resp = router.clone().oneshot(request).await.unwrap();
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    async fn folders_get(router: &Router, uri: &str) -> (StatusCode, serde_json::Value) {
        let (status, text) = send(router, req(uri, Some(TOK), true)).await;
        (
            status,
            serde_json::from_str(&text).unwrap_or(serde_json::Value::Null),
        )
    }

    async fn folders_post(
        router: &Router,
        body: serde_json::Value,
    ) -> (StatusCode, String, serde_json::Value) {
        let (status, text) = send(
            router,
            post_req("/admin/folders", Some(TOK), true, &body.to_string()),
        )
        .await;
        let v = serde_json::from_str(&text).unwrap_or(serde_json::Value::Null);
        (status, text, v)
    }

    fn percent_encoded(s: &str) -> String {
        s.bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() {
                    (b as char).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect()
    }

    /// B.5 "Without the bearer: 401 on all three": no bearer, a wrong one, or the
    /// right one without the control header, never reaches the handler.
    #[tokio::test]
    async fn the_three_folder_routes_need_the_bearer_and_the_header() {
        let router = app();
        for (method, uri, body) in [
            ("GET", "/admin/folders", ""),
            (
                "POST",
                "/admin/folders",
                r#"{"action":"check","folders":[]}"#,
            ),
            ("POST", "/admin/folders", r#"{"action":"config"}"#),
            ("GET", "/admin/folders/list", ""),
            ("GET", "/admin/folders/list?path=C%3A%5C", ""),
        ] {
            for (bearer, header, want) in [
                (None, true, StatusCode::UNAUTHORIZED),
                (None, false, StatusCode::UNAUTHORIZED),
                (Some("wrong"), true, StatusCode::UNAUTHORIZED),
                (Some(DASH_KEY), true, StatusCode::UNAUTHORIZED),
                (Some(TOK), false, StatusCode::FORBIDDEN),
            ] {
                let mut b = Request::builder()
                    .uri(uri)
                    .method(method)
                    .header("host", OWN_HOST)
                    .header("content-type", "application/json");
                if let Some(t) = bearer {
                    b = b.header("authorization", format!("Bearer {t}"));
                }
                if header {
                    b = b.header("x-surgicalfs-ctl", "1");
                }
                let (status, text) =
                    send(&router, b.body(Body::from(body.to_string())).unwrap()).await;
                assert_eq!(status, want, "{method} {uri} {bearer:?} {header}");
                assert!(
                    !text.contains("folders\""),
                    "an answer without the bearer: {text}"
                );
            }
        }
        // A right bearer and header does reach them.
        let (status, _) = folders_get(&router, "/admin/folders").await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = folders_get(&router, "/admin/folders/list").await;
        assert_eq!(status, StatusCode::OK);
    }

    /// B.2: `GET` gives what the page reads; `check` saves nothing and answers what
    /// `save` then writes; `save` answers as `GET` does, with the restart required
    /// and the running list unchanged; `config` removes the file again.
    #[tokio::test]
    async fn folders_are_checked_saved_and_taken_back_through_the_routes() {
        let dir = folders_dir("routes");
        let (a, b) = (dir.join("a"), dir.join("b"));
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        let file = list_file_of(&dir);
        write_config_naming(&dir, &[&a]);
        let facts = crate::folders::StartFacts::config_only(&[txt(&dir)]);
        let router = folders_router(shared_with_folders(&dir, Some(facts)));

        let (status, v) = folders_get(&router, "/admin/folders").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(v["source"], "config");
        assert_eq!(v["can_change"], true);
        // The running folder holds the config file, and the answer says so.
        assert_eq!(
            v["running"],
            json!([{"path": txt(&dir), "found": true, "holds": "config"}])
        );
        // The config file as it is now: readable, its one folder found.
        assert_eq!(
            v["config_now"],
            json!({"readable": true, "problem": null, "folders": [{"path": txt(&a), "found": true}]})
        );
        assert_eq!(v["saved"], serde_json::Value::Null);
        assert_eq!(v["restart_required"], false);
        assert_eq!(v["max_entries"], 100);
        assert!(v["protected"].as_array().unwrap().len() == 3, "{v}");

        // check: the real paths in name order; nothing is written.
        let (status, text, checked) = folders_post(
            &router,
            json!({"action": "check", "folders": [txt(&b), txt(&a)]}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{text}");
        assert_eq!(checked["folders"], json!([txt(&a), txt(&b)]));
        assert_eq!(checked["dropped"], json!([]));
        // (A folder in the temp folder may lie inside a profile's `AppData`: that is
        // the one warning the throwaway folders can get.)
        let real_warnings: Vec<&serde_json::Value> = checked["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|w| w["kind"] != "profile")
            .collect();
        assert!(real_warnings.is_empty(), "{checked}");
        assert_eq!(checked["empty"], false);
        assert!(!file.exists(), "check wrote nothing");

        // save: what check answered is written, the running list is not touched.
        let (status, text, saved) = folders_post(
            &router,
            json!({"action": "save", "folders": checked["folders"]}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{text}");
        assert_eq!(saved["saved"], checked["folders"]);
        assert_eq!(saved["restart_required"], true);
        assert_eq!(
            saved["running"],
            json!([{"path": txt(&dir), "found": true, "holds": "config"}])
        );
        assert_eq!(
            saved["config_now"]["readable"], true,
            "the save answers as GET does"
        );
        assert_eq!(
            saved["source"], "config",
            "this start's source does not change"
        );
        let on_disk: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
        assert_eq!(on_disk["version"], 1);
        assert_eq!(on_disk["allowed_directories"], checked["folders"]);
        let (_, again) = folders_get(&router, "/admin/folders").await;
        assert_eq!(again["saved"], checked["folders"]);

        // config: back to the config file.
        let (status, text, back) = folders_post(&router, json!({"action": "config"})).await;
        assert_eq!(status, StatusCode::OK, "{text}");
        assert_eq!(back["saved"], serde_json::Value::Null);
        assert_eq!(back["restart_required"], false);
        assert!(!file.exists());
        // ... and again, with no file.
        let (status, _, _) = folders_post(&router, json!({"action": "config"})).await;
        assert_eq!(status, StatusCode::OK);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// B.1 / B.5: a refusal names its entry and its reason, writes nothing, and
    /// leaves an old file as it was (400).
    #[tokio::test]
    async fn a_refused_list_names_its_entry_and_changes_nothing() {
        let dir = folders_dir("refused");
        let a = dir.join("a");
        std::fs::create_dir_all(&a).unwrap();
        let file = list_file_of(&dir);
        let router = folders_router(shared_with_folders(&dir, None));
        let (status, _, _) =
            folders_post(&router, json!({"action": "save", "folders": [txt(&a)]})).await;
        assert_eq!(status, StatusCode::OK);
        let before = std::fs::read(&file).unwrap();

        let a_file = dir.join("f.txt");
        std::fs::write(&a_file, "x").unwrap();
        let exe = dunce::canonicalize(std::env::current_exe().unwrap()).unwrap();
        let program_folder = exe.parent().unwrap().to_path_buf();
        for (entry, word) in [
            (txt(&dir), "config"),
            (txt(&dir.join("gone")), "not found"),
            (txt(&a_file), "not a folder"),
            ("relative".to_string(), "full path"),
            (txt(&program_folder), "program"),
        ] {
            for action in ["save", "check"] {
                let (status, text, _) = folders_post(
                    &router,
                    json!({"action": action, "folders": [txt(&a), entry]}),
                )
                .await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{action} {entry}: {text}");
                assert!(text.contains(&entry), "names its entry: {text}");
                assert!(text.contains(word), "{entry}: {text}");
            }
            assert_eq!(
                std::fs::read(&file).unwrap(),
                before,
                "{entry}: the file changed"
            );
        }
        // 101 entries.
        let many: Vec<String> = vec![txt(&a); 101];
        let (status, text, _) =
            folders_post(&router, json!({"action": "save", "folders": many})).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(text.contains("100"), "{text}");
        assert_eq!(std::fs::read(&file).unwrap(), before);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// B.5 "A server started with folder arguments: `can_change` is false and a save
    /// is refused"; `check` is no change and still answers.
    #[tokio::test]
    async fn folders_from_the_command_line_are_shown_and_cannot_be_changed() {
        let dir = folders_dir("command-line");
        let a = dir.join("a");
        std::fs::create_dir_all(&a).unwrap();
        let facts = crate::folders::settle(true, &[txt(&a)], None);
        let router = folders_router(shared_with_folders(&dir, Some(facts)));
        let (_, v) = folders_get(&router, "/admin/folders").await;
        assert_eq!(v["source"], "command line");
        assert_eq!(v["can_change"], false);
        assert!(v["why_not"].as_str().unwrap().contains("command line"));
        assert_eq!(
            v["running"],
            json!([{"path": txt(&a), "found": true, "holds": null}])
        );
        assert_eq!(v["config"], json!([]));
        assert_eq!(v["config_now"], serde_json::Value::Null, "no config file");
        for body in [
            json!({"action": "save", "folders": [txt(&a)]}),
            json!({"action": "config"}),
        ] {
            let (status, text, _) = folders_post(&router, body).await;
            assert_eq!(status, StatusCode::CONFLICT, "{text}");
            assert!(text.contains("command line"), "{text}");
        }
        assert!(!list_file_of(&dir).exists());
        let (status, _, checked) =
            folders_post(&router, json!({"action": "check", "folders": [txt(&a)]})).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(checked["folders"], json!([txt(&a)]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 0.7.3 part B, after the review: "Back to the config file" is refused (409), and
    /// removes nothing, while the server would not start from the config file as it is
    /// on disk now: a folder of it is gone, or it cannot be read.
    #[tokio::test]
    async fn back_to_the_config_file_is_refused_while_the_server_would_not_start_from_it() {
        let dir = folders_dir("config-refused");
        let (a, gone) = (dir.join("a"), dir.join("gone"));
        std::fs::create_dir_all(&a).unwrap();
        write_config_naming(&dir, &[&a, &gone]);
        let file = list_file_of(&dir);
        let facts = crate::folders::StartFacts::config_only(&[txt(&a)]);
        let router = folders_router(shared_with_folders(&dir, Some(facts)));
        let (status, _, _) =
            folders_post(&router, json!({"action": "save", "folders": [txt(&a)]})).await;
        assert_eq!(status, StatusCode::OK);
        let before = std::fs::read(&file).unwrap();

        // A folder of the config file is gone: the answer says which, and `GET` shows it.
        let (_, v) = folders_get(&router, "/admin/folders").await;
        assert_eq!(
            v["config_now"],
            json!({"readable": true, "problem": null, "folders": [
                {"path": txt(&a), "found": true}, {"path": txt(&gone), "found": false}]})
        );
        let (status, text, _) = folders_post(&router, json!({"action": "config"})).await;
        assert_eq!(status, StatusCode::CONFLICT, "{text}");
        assert!(
            text.contains(&txt(&gone)) && !text.contains(&txt(&a)),
            "{text}"
        );
        assert!(text.contains("config file"), "{text}");
        assert_eq!(std::fs::read(&file).unwrap(), before, "nothing was removed");

        // The config file cannot be read now (and its text is not repeated).
        std::fs::write(
            dir.join("surgicalfs.toml"),
            "[security\nsecret = \"hunter2-SECRET\" oops",
        )
        .unwrap();
        let (_, v) = folders_get(&router, "/admin/folders").await;
        assert_eq!(v["config_now"]["readable"], false);
        assert!(v["config_now"]["problem"].is_string());
        assert_eq!(v["config_now"]["folders"], json!([]));
        let (status, text, _) = folders_post(&router, json!({"action": "config"})).await;
        assert_eq!(status, StatusCode::CONFLICT, "{text}");
        assert!(!text.contains("hunter2"), "{text}");
        assert_eq!(std::fs::read(&file).unwrap(), before);

        // An empty list is no config to go back to either.
        std::fs::write(
            dir.join("surgicalfs.toml"),
            "[security]\nallowed_directories = []\n",
        )
        .unwrap();
        let (status, _, _) = folders_post(&router, json!({"action": "config"})).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(std::fs::read(&file).unwrap(), before);

        // The config file is good again: the way back is open.
        write_config_naming(&dir, &[&a]);
        let (status, text, back) = folders_post(&router, json!({"action": "config"})).await;
        assert_eq!(status, StatusCode::OK, "{text}");
        assert_eq!(back["saved"], serde_json::Value::Null);
        assert_eq!(back["config_now"]["readable"], true);
        assert!(!file.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 0.7.3 part B, after the review: `save` writes only what `check` answered. A list
    /// whose own check does not give the same folders back (another order, a spelling,
    /// a folder swapped for a link since it was checked) is a 409 and writes nothing.
    #[tokio::test]
    async fn save_refuses_folders_that_are_not_as_they_were_checked() {
        let dir = folders_dir("save-409");
        let (a, b) = (dir.join("a"), dir.join("b"));
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        let file = list_file_of(&dir);
        let router = folders_router(shared_with_folders(&dir, None));
        let said = "The folders are not as they were checked. Check the list again.";
        for bad in [
            json!([txt(&b), txt(&a)]),
            json!([format!("{}{}", txt(&a), std::path::MAIN_SEPARATOR), txt(&b)]),
        ] {
            let (status, text, _) =
                folders_post(&router, json!({"action": "save", "folders": bad})).await;
            assert_eq!(status, StatusCode::CONFLICT, "{bad}: {text}");
            assert_eq!(text, said);
            assert!(!file.exists(), "nothing was written");
        }
        // The same entries, as check answered them, are saved.
        let (_, _, checked) = folders_post(
            &router,
            json!({"action": "check", "folders": [txt(&b), txt(&a)]}),
        )
        .await;
        let (status, text, _) = folders_post(
            &router,
            json!({"action": "save", "folders": checked["folders"]}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{text}");
        // A folder swapped for a link between check and save: not written.
        let data = dir.join("data");
        let other = dir.join("other");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        let (_, _, confirmed) =
            folders_post(&router, json!({"action": "check", "folders": [txt(&data)]})).await;
        let before = std::fs::read(&file).unwrap();
        std::fs::remove_dir(&data).unwrap();
        #[cfg(windows)]
        let linked = std::os::windows::fs::symlink_dir(&other, &data).is_ok()
            || std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(&data)
                .arg(&other)
                .output()
                .is_ok_and(|o| o.status.success());
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&other, &data).is_ok();
        if linked {
            let (status, text, _) = folders_post(
                &router,
                json!({"action": "save", "folders": confirmed["folders"]}),
            )
            .await;
            assert_eq!(status, StatusCode::CONFLICT, "{text}");
            assert_eq!(text, said);
            assert_eq!(
                std::fs::read(&file).unwrap(),
                before,
                "the file is as it was"
            );
        } else {
            // Straight to the error stream, which the test harness does not hold back:
            // a case that was not run is seen in an ordinary run.
            use std::io::Write as _;
            let _ = writeln!(
                std::io::stderr(),
                "NOTE (skipped) the swap: this system will not make a link here"
            );
        }
        let _ = std::fs::remove_dir(&data);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 0.7.3 part B, after the review: at most two listings run at once; a third is a
    /// 429 with a sentence. The two places are taken here by hand, as two listings in
    /// the middle of their work would hold them; they come back when a call ends.
    #[tokio::test]
    async fn a_third_listing_at_once_is_refused_with_429() {
        let dir = folders_dir("list-gate");
        let shared = shared_with_folders(&dir, None);
        let router = folders_router(shared.clone());
        let uri = format!("/admin/folders/list?path={}", percent_encoded(&txt(&dir)));
        assert_eq!(crate::shared::FOLDER_LISTINGS_AT_ONCE, 2);
        // Two listings under way.
        let held = shared
            .folders_list_gate
            .clone()
            .try_acquire_many_owned(2)
            .unwrap();
        let (status, text) = send(&router, req(&uri, Some(TOK), true)).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{text}");
        assert!(
            text.contains("listings") && text.contains("try again"),
            "{text}"
        );
        // One of them ends: there is room for one more.
        drop(held);
        let one = shared
            .folders_list_gate
            .clone()
            .try_acquire_owned()
            .unwrap();
        let (status, _) = send(&router, req(&uri, Some(TOK), true)).await;
        assert_eq!(status, StatusCode::OK, "one free place is enough");
        // The place a call took is given back when it ends, answers and refusals alike.
        let (status, _) = send(
            &router,
            req("/admin/folders/list?path=relative", Some(TOK), true),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        drop(one);
        assert_eq!(shared.folders_list_gate.available_permits(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A server with no config file has nowhere to keep the list: a change says so.
    #[tokio::test]
    async fn without_a_config_file_a_change_says_there_is_nowhere_to_keep_it() {
        let router = app();
        let (status, v) = folders_get(&router, "/admin/folders").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(v["source"], "config");
        let (status, text, _) =
            folders_post(&router, json!({"action": "save", "folders": []})).await;
        assert_eq!(status, StatusCode::CONFLICT, "{text}");
        assert!(text.contains("private folder"), "{text}");
        let (status, _, _) = folders_post(&router, json!({"action": "config"})).await;
        assert_eq!(status, StatusCode::CONFLICT);
    }

    /// A request that is not understood is a 400 (or the extractor's own 4xx), never
    /// a failure inside.
    #[tokio::test]
    async fn folder_requests_that_are_not_understood_are_refused() {
        let router = app();
        for body in [
            json!({"action": "no-such-action"}),
            json!({"action": "check"}),
            json!({"action": "save"}),
            json!({"action": "save", "folders": "C:\\x"}),
            json!({"folders": []}),
        ] {
            let (status, text, _) = folders_post(&router, body.clone()).await;
            assert!(
                status.is_client_error() && status != StatusCode::UNAUTHORIZED,
                "{body}: {status} {text}"
            );
        }
        let (status, _) = send(
            &router,
            post_req("/admin/folders", Some(TOK), true, "not json"),
        )
        .await;
        assert!(status.is_client_error());
    }

    /// B.2 third route: folders only, in name order; no path gives the drives; a path
    /// that is no full path, holds a `..`, or names another computer is a 400.
    #[tokio::test]
    async fn the_list_route_lists_folders_and_refuses_what_it_must() {
        let dir = folders_dir("list");
        for d in ["y", "x"] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
        }
        std::fs::write(dir.join("f.txt"), "x").unwrap();
        let router = app();
        let uri = format!("/admin/folders/list?path={}", percent_encoded(&txt(&dir)));
        let (status, v) = folders_get(&router, &uri).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(v["path"], txt(&dir));
        assert_eq!(
            v["folders"],
            json!([
                {"name": "x", "path": txt(&dir.join("x")), "link": false, "target": null, "leaves": false, "can_add": false},
                {"name": "y", "path": txt(&dir.join("y")), "link": false, "target": null, "leaves": false, "can_add": false},
            ])
        );
        assert_eq!(v["truncated"], false);
        assert_eq!(v["skipped"], 0);
        assert_eq!(v["unreadable"], serde_json::Value::Null);

        let (status, v) = folders_get(&router, "/admin/folders/list").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(v["path"], serde_json::Value::Null);
        assert!(!v["folders"].as_array().unwrap().is_empty());

        // A folder that is not there answers with a sentence, not an error.
        let gone = format!(
            "/admin/folders/list?path={}",
            percent_encoded(&txt(&dir.join("gone")))
        );
        let (status, v) = folders_get(&router, &gone).await;
        assert_eq!(status, StatusCode::OK);
        assert!(v["unreadable"].is_string());
        assert_eq!(v["folders"], json!([]));

        let mut refused = vec![
            "relative".to_string(),
            format!("{}{}..", txt(&dir), std::path::MAIN_SEPARATOR),
            "%00".to_string(),
            String::new(),
        ];
        if cfg!(windows) {
            refused.push(r"\\127.0.0.1\sfs-no-share\x".to_string());
            refused.push(r"\\.\pipe\sfs-no-pipe".to_string());
        }
        for p in refused {
            let uri = format!(
                "/admin/folders/list?path={}",
                if p == "%00" {
                    p.clone()
                } else {
                    percent_encoded(&p)
                }
            );
            let (status, text) = send(&router, req(&uri, Some(TOK), true)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{p:?}: {text}");
            assert!(!text.is_empty());
        }
        if cfg!(windows) {
            let uri = format!(
                "/admin/folders/list?path={}",
                percent_encoded(r"\\127.0.0.1\sfs-no-share\x")
            );
            let (_, text) = send(&router, req(&uri, Some(TOK), true)).await;
            assert!(text.contains("another computer"), "{text}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
