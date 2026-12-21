//! Stateless MCP-over-HTTP handler (Stage 1.5, ACT-DRAFT-B amended).
//!
//! Replaces rmcp's `StreamableHttpService` on the `/mcp` route. Each POST is an
//! independent JSON-RPC request answered with a buffered `application/json`
//! response — no SSE, no sessions, no `Mcp-Session-Id`, no persistent channel.
//! That is what makes it survive cloudflared: DEC-DRAFT-R found the SSE/session
//! transport's server→client stream was torn down ~13ms in by the tunnel, so the
//! tool-call request channel never formed. A stateless request/response has
//! nothing to tear down.
//!
//! The full tool-dispatch chain is reused verbatim through `SurgicalFsServer`'s
//! existing `ServerHandler` methods (`get_info` / `list_tools` / `call_tool`) —
//! so `enabled_tools`, the in-flight guard, `block_in_place`, the tool_router,
//! every `#[tool]` method, the response budget, PathGuard, read-only mode and
//! atomic writes all apply unchanged. See `docs/reports/custom-http-handler-feasibility.md`.

use axum::{
    extract::State,
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use rmcp::{
    model::{CallToolRequestParams, NumberOrString},
    service::{Peer, RequestContext},
    RoleServer, ServerHandler,
};
use serde_json::Value;

use crate::config::Origin;
use crate::server;

/// The protocol versions this server speaks, newest first.
const SUPPORTED_PROTOCOL_VERSIONS: [&str; 4] =
    ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

/// The answer to a request that names a protocol version later than the newest
/// one above, and to `server/discover` (see `version_gate_refuses`). Plain text on
/// purpose (see `mcp_handler`).
const UNSUPPORTED_VERSION_BODY: &str = "Unsupported MCP protocol version. This server speaks 2025-11-25 and earlier and expects an initialize request.";

/// Whether `value` has the form of a date (`YYYY-MM-DD`, ten characters) and is
/// later than the newest version this server speaks. Dates of this form compare
/// as text.
fn is_newer_than_supported(value: &str) -> bool {
    let has_date_form = value.len() == 10
        && value.bytes().enumerate().all(|(i, c)| match i {
            4 | 7 => c == b'-',
            _ => c.is_ascii_digit(),
        });
    has_date_form && value > SUPPORTED_PROTOCOL_VERSIONS[0]
}

/// Whether the version gate answers this request with the plain-text 400.
///
/// - `initialize` never: a client that falls back to it after the gate's answer may
///   still send the newer version in `MCP-Protocol-Version`, and `initialize` names
///   a version this server speaks.
/// - `server/discover` always, with or without the header: it is the first request of
///   the newer revision of the protocol, and a client that speaks both ways must be
///   sent back to `initialize`.
/// - Everything else (also a body that is no JSON, whose method is not known): when
///   the header names a version LATER than the newest one spoken here. That is an
///   exception to the specification, which wants a 400 for any unsupported version:
///   it is made only for a later version, so that no client that works now (a missing
///   header, an older or unknown older version, text that is no date) stops working.
fn version_gate_refuses(headers: &HeaderMap, method: Option<&str>) -> bool {
    match method {
        Some("initialize") => false,
        Some("server/discover") => true,
        _ => headers
            .get("mcp-protocol-version")
            .and_then(|v| v.to_str().ok())
            .is_some_and(is_newer_than_supported),
    }
}

/// The answer to a request from a web page that this server does not know, or that
/// does not say its body is JSON. Plain text, and the same words for both: it says
/// nothing about which origins are allowed or what else was wrong.
const ORIGIN_REFUSED_BODY: &str = "Origin not allowed.";

/// Whether a request that names `origin` in its `Origin` header may reach a server
/// that asks for no credential. A browser puts `Origin` on every POST that a page
/// sends, and says there which site the page is from; a program that is not a
/// browser sends none. The origin must be exactly one of:
///
/// - a loopback origin (`http` or `https`; host `127.0.0.1`, `localhost` or `[::1]`;
///   any port): a page served from this computer;
/// - `public_origin`: the public address the server started with (the origin of the
///   issuer, which can come from the dashboard's settings and not only from
///   `[oauth] issuer`);
/// - an entry of `extra` (`[server] allowed_origins`).
///
/// Compared as text, after the scheme and the host are put in lower case: no
/// resolving, no looking up, no part of a name that only starts like another
/// (`localhost.example.com` is not `localhost`). `null`, an empty value, a value
/// with a path or anything else that is not `scheme://host[:port]` is not allowed.
/// A server that asks for a token or a sign-in does not call this.
fn origin_allowed(origin: &str, public_origin: Option<&str>, extra: &[String]) -> bool {
    let Some(origin) = Origin::parse(origin) else {
        return false;
    };
    if origin.is_loopback() {
        return true;
    }
    // An entry that is no origin allows nothing (`Config::load` refuses one, so
    // this holds only for a config made in code).
    let same = |entry: &str| Origin::parse(entry).is_some_and(|o| o == origin);
    public_origin.is_some_and(same) || extra.iter().any(|e| same(e))
}

/// The origins `origin_allowed` is held to, worked out once at start-up: the origin
/// of the configured issuer (the server's own public address) when there is one,
/// and `[server] allowed_origins`. Both are kept in their one fixed form.
#[derive(Clone, Debug, Default)]
pub struct AllowedOrigins {
    public: Option<String>,
    extra: Vec<String>,
}

impl AllowedOrigins {
    /// `public_origin`: the issuer, or `None` when none is configured (or it is no
    /// origin). `extra`: `[server] allowed_origins`. A value that is no origin is
    /// left out, with a warning (`Config::load` has refused such an entry already).
    pub fn new(public_origin: Option<&str>, extra: &[String]) -> Self {
        let fixed = |text: &str| Origin::parse(text).map(|o| o.to_string());
        let public = public_origin.and_then(fixed);
        let extra = extra
            .iter()
            .filter_map(|e| {
                let kept = fixed(e);
                if kept.is_none() {
                    tracing::warn!(
                        "[server] allowed_origins: an entry is not an origin and is left out"
                    );
                }
                kept
            })
            .collect();
        Self { public, extra }
    }

    /// Whether a request that names `origin` in its `Origin` header comes from a
    /// site this server knows (`origin_allowed`).
    pub fn allows(&self, origin: &str) -> bool {
        origin_allowed(origin, self.public.as_deref(), &self.extra)
    }

    /// Whether a request with these headers may reach a server that asks for no
    /// credential. A request with no `Origin` header is a program, not a web page,
    /// and is not looked at. One that has an `Origin` must have every `Origin`
    /// header allowed (a value that is not text counts as not allowed) AND say that
    /// its body is JSON (`application/json`).
    ///
    /// The second rule is what keeps out a page served from this computer: its
    /// origin is a loopback one, which is allowed, and a browser sends a
    /// `text/plain` or form body from any page without asking anyone, for this
    /// server reads such a body as JSON all the same. A browser sends
    /// `application/json` from another origin only after a preflight, and this
    /// server never grants one (`OPTIONS /mcp` is 405).
    fn allows_request(&self, headers: &HeaderMap) -> bool {
        let mut origins = headers.get_all(header::ORIGIN).iter().peekable();
        if origins.peek().is_none() {
            return true;
        }
        origins.all(|value| value.to_str().is_ok_and(|origin| self.allows(origin)))
            && has_json_content_type(headers)
    }
}

/// Whether the request says its body is JSON: it has a `Content-Type` and every
/// `Content-Type` it has is `application/json` (the media type, in any letter case;
/// parameters such as `; charset=utf-8` may follow). Nothing that only looks like it
/// (`application/jsonx`, `application/problem+json`, `text/json`).
fn has_json_content_type(headers: &HeaderMap) -> bool {
    let mut types = headers.get_all(header::CONTENT_TYPE).iter().peekable();
    types.peek().is_some()
        && types.all(|value| {
            value.to_str().is_ok_and(|text| {
                text.split(';')
                    .next()
                    .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"))
            })
        })
}

/// Shared state for the stateless `/mcp` handler.
#[derive(Clone)]
pub struct AppState {
    pub server: std::sync::Arc<server::SurgicalFsServer>,
    /// Inert `Peer` minted once at startup. No tool method reads it, but rmcp's
    /// `call_tool`/`list_tools` require a `RequestContext` that carries one
    /// (REP-DRAFT-A). `Peer` is `Clone`, so we clone it per request.
    pub peer: Peer<RoleServer>,
    pub auth_token: String,
    /// Full-mode OAuth guard (`oauth_mode = "full"`). When `Some`, `/mcp`
    /// requires a valid OAuth access token — OR the static `auth_token` when one
    /// is configured (so header-capable clients keep working).
    pub oauth_guard: Option<std::sync::Arc<crate::oauth::full::FullState>>,
    /// Which web pages may reach `/mcp` when no token and no sign-in is asked for.
    pub allowed_origins: std::sync::Arc<AllowedOrigins>,
}

/// Data-plane access log (middleware on the `/mcp` + `/health` router). One
/// `target: "access"` line per HTTP request with ONLY request metadata: method,
/// path, status, latency, client IP (`CF-Connecting-IP`, set by the tunnel),
/// user-agent, `Accept`, `MCP-Protocol-Version`, `Origin` (so that an operator sees
/// which web page was turned away), and whether an `Authorization` header was
/// present (never its value). No bodies, query strings, or arguments.
/// Exists so connector failures (e.g. OAuth discovery probes 404ing) are visible
/// by path instead of only as cloudflared status-code counts.
pub async fn access_log(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let start = std::time::Instant::now();
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    // Extract owned copies in a block so no borrow of `req` (whose body is
    // `!Sync`) lives across the `.await` — the future must stay `Send`.
    let (client_ip, user_agent, accept, protocol_version, origin, has_auth) = {
        let headers = req.headers();
        let hdr = |name: &str| {
            headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("-")
                .chars()
                .take(200)
                .collect::<String>()
        };
        (
            hdr("cf-connecting-ip"),
            hdr("user-agent"),
            hdr("accept"),
            hdr("mcp-protocol-version"),
            hdr("origin"),
            headers.contains_key(header::AUTHORIZATION),
        )
    };

    let resp = next.run(req).await;

    tracing::info!(
        target: "access",
        %method,
        path = path.as_str(),
        status = resp.status().as_u16(),
        ms = start.elapsed().as_millis() as u64,
        client_ip = client_ip.as_str(),
        user_agent = user_agent.as_str(),
        accept = accept.as_str(),
        mcp_protocol_version = protocol_version.as_str(),
        origin = origin.as_str(),
        has_auth,
        "http request"
    );
    resp
}

/// Bearer check. Empty configured token = auth disabled (pass-through),
/// matching DEC-DRAFT-F and the Stage 1 middleware semantics.
fn bearer_ok(configured_token: &str, auth_header: Option<&str>) -> bool {
    if configured_token.is_empty() {
        return true;
    }
    match auth_header.and_then(bearer_value) {
        Some(token) => constant_time_eq(token.as_bytes(), configured_token.as_bytes()),
        None => false,
    }
}

/// What follows `Bearer ` in an `Authorization` header, or `None` when the header
/// is not of that form. The name of the scheme is not case-sensitive in HTTP
/// (`bearer` and `BEARER` are the same scheme); exactly one space follows it, and
/// the rest, as it is, is the token.
fn bearer_value(header_value: &str) -> Option<&str> {
    let (scheme, token) = header_value.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then_some(token)
}

/// Best-effort constant-time byte comparison for the bearer token: no early exit
/// on a content mismatch, so request timing doesn't leak the token byte-by-byte.
/// The token is the sole network-auth boundary on the public endpoint (defense in
/// depth with the Cloudflare WAF). Length is compared first and is not secret.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b.iter())
            .fold(0u8, |acc, (x, y)| acc | (*x ^ *y))
            == 0
}

/// An answer that carries no body (HTTP 202), for what needs none: a notification
/// and a reply that the client posts.
fn accepted() -> Response {
    (StatusCode::ACCEPTED, "").into_response()
}

/// Stateless JSON-RPC-over-HTTP entry point for `/mcp`.
pub async fn mcp_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: String,
) -> Response {
    // The order: where the request comes from, then the version gate, then the
    // sign-in check, then the rest of the body.
    //
    // 1. Where it comes from. Where NO credential is asked for (no access token is
    //    set, and sign-in is not required), nothing asks a caller who it is, so any
    //    web page that can reach this address could send tool calls. A browser says
    //    which site a page is from in `Origin` (a program that is not a browser
    //    sends none); a request from a site this server does not know, or one that
    //    does not say its body is JSON, is refused before anything of it is read
    //    (`AllowedOrigins::allows_request` has the reasons). Where a token or a
    //    sign-in IS asked for, `Origin` is not looked at: a web page cannot know the
    //    credential, so the check would add nothing, and it must not get in the way
    //    of a client that sends an `Origin` of its own. An exception to the
    //    specification's wording, made for that reason.
    let no_credential = state.oauth_guard.is_none() && state.auth_token.is_empty();
    if no_credential && !state.allowed_origins.allows_request(&headers) {
        return (
            StatusCode::FORBIDDEN,
            [(header::CONTENT_TYPE, "text/plain")],
            ORIGIN_REFUSED_BODY,
        )
            .into_response();
    }

    // The body is parsed once, here, and the same value is used below: the version
    // gate needs the method, and it comes before the sign-in check. The body is at
    // most 1 MiB (the route's limit) and is in memory already. A body that is no
    // JSON is answered as before, after the sign-in check.
    let parsed = serde_json::from_str::<Value>(&body);
    let named_method = parsed
        .as_ref()
        .ok()
        .and_then(|r| r.get("method"))
        .and_then(Value::as_str);

    // 2. The version gate. A client that speaks the newer revision of the protocol
    //    (2026-07-28 and later has no `initialize`) tries its own way first, naming
    //    that version in `MCP-Protocol-Version` or asking `server/discover`, and
    //    falls back to `initialize` only when the answer is HTTP 400 whose body is
    //    NOT one of the new JSON-RPC errors. So the answer is plain text, which is
    //    what makes such a client move on.
    if version_gate_refuses(&headers, named_method) {
        return (
            StatusCode::BAD_REQUEST,
            [(header::CONTENT_TYPE, "text/plain")],
            UNSUPPORTED_VERSION_BODY,
        )
            .into_response();
    }

    // 3. Sign-in. Checked inline (not via middleware) to avoid the axum state-type
    //    conflict between a `State<String>` middleware and a `State<AppState>` route.
    let auth_header = headers.get("authorization").and_then(|v| v.to_str().ok());
    match &state.oauth_guard {
        Some(guard) => {
            // Full OAuth: an empty static token must NOT mean "open" here.
            let static_ok =
                !state.auth_token.is_empty() && bearer_ok(&state.auth_token, auth_header);
            if !static_ok && !guard.check_bearer(auth_header) {
                return (
                    StatusCode::UNAUTHORIZED,
                    [(header::WWW_AUTHENTICATE, guard.www_authenticate())],
                    "Missing or invalid bearer token",
                )
                    .into_response();
            }
        }
        None => {
            if !bearer_ok(&state.auth_token, auth_header) {
                return (StatusCode::UNAUTHORIZED, "Missing or invalid bearer token")
                    .into_response();
            }
        }
    }

    // 4. The body.
    let request: Value = match parsed {
        Ok(v) => v,
        Err(e) => return json_rpc_error(None, -32700, &format!("Parse error: {e}")),
    };

    let id = request.get("id").cloned();
    let method = request.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let params = request.get("params").cloned().unwrap_or(Value::Null);
    // A reply that the client posts (to a request this server never makes, but a
    // client may answer anyway): no method, and a result or an error.
    let is_client_reply = request.get("method").is_none()
        && (request.get("result").is_some() || request.get("error").is_some());
    // A notification: a method and no id, whatever the method.
    let is_notification = request.get("method").is_some_and(Value::is_string) && id.is_none();

    // JSON-RPC method + (initialize only) the client's protocol version and name.
    // Never logs params beyond these — tool arguments stay out of the log. Values
    // are client-controlled: bounded to 100 chars and logged as `&str` fields
    // (Debug-escaped by tracing, so no CR/LF/ESC injection).
    let clip = |s: &str| s.chars().take(100).collect::<String>();
    let rpc_method = clip(method);
    if method == "initialize" {
        let field = |ptr: &str| clip(params.pointer(ptr).and_then(|v| v.as_str()).unwrap_or("-"));
        tracing::info!(
            target: "access",
            rpc_method = rpc_method.as_str(),
            protocol_version = field("/protocolVersion").as_str(),
            client_name = field("/clientInfo/name").as_str(),
            client_version = field("/clientInfo/version").as_str(),
            "rpc"
        );
    } else {
        tracing::info!(target: "access", rpc_method = rpc_method.as_str(), "rpc");
    }

    if is_client_reply || is_notification {
        return accepted();
    }

    match method {
        "initialize" => handle_initialize(&state, id, &params),
        // As before, also from a client that gives it an id.
        "notifications/initialized" => accepted(),
        "ping" => json_rpc_response(id, serde_json::json!({})),
        "tools/list" => handle_list_tools(&state, id).await,
        "tools/call" => handle_call_tool(&state, id, params).await,
        other => json_rpc_error(id, -32601, &format!("Method not found: {other}")),
    }
}

/// `initialize` — `get_info()` (= `InitializeResult`) needs no context.
///
/// The answer names the protocol version the server will use: the one the client
/// asked for when the server speaks it (`SUPPORTED_PROTOCOL_VERSIONS`), otherwise
/// the newest one it speaks, as the specification says. A client pinned to an
/// older version gets that version back.
fn handle_initialize(state: &AppState, id: Option<Value>, params: &Value) -> Response {
    let mut info = match serde_json::to_value(state.server.get_info()) {
        Ok(v) => v,
        Err(e) => return json_rpc_error(id, -32603, &format!("internal error: {e}")),
    };
    let version = params
        .get("protocolVersion")
        .and_then(|v| v.as_str())
        .filter(|v| SUPPORTED_PROTOCOL_VERSIONS.contains(v))
        .unwrap_or(SUPPORTED_PROTOCOL_VERSIONS[0]);
    if let Some(obj) = info.as_object_mut() {
        obj.insert(
            "protocolVersion".to_string(),
            Value::String(version.to_string()),
        );
    }
    json_rpc_response(id, info)
}

/// `tools/list` — reuse the server's `list_tools` (applies the `enabled_tools` filter).
async fn handle_list_tools(state: &AppState, id: Option<Value>) -> Response {
    let ctx = RequestContext::new(NumberOrString::Number(0), state.peer.clone());
    match state.server.list_tools(None, ctx).await {
        Ok(result) => match serde_json::to_value(result) {
            Ok(v) => {
                // Analytics (Phase 2): measure the result payload — what the LLM
                // pays to register the tools — not the JSON-RPC envelope.
                let result_bytes = v.to_string().len();
                state
                    .server
                    .shared()
                    .analytics
                    .record_presentation(result_bytes);
                json_rpc_response(id, v)
            }
            Err(e) => json_rpc_error(id, -32603, &format!("internal error: {e}")),
        },
        Err(e) => json_rpc_error(id, e.code.0 as i64, e.message.as_ref()),
    }
}

/// `tools/call` — reuse the server's `call_tool` (full dispatch chain).
async fn handle_call_tool(state: &AppState, id: Option<Value>, params: Value) -> Response {
    let call_params: CallToolRequestParams = match serde_json::from_value(params) {
        Ok(p) => p,
        Err(e) => return json_rpc_error(id, -32602, &format!("Invalid params: {e}")),
    };

    // Capture analytics metadata BEFORE `call_params` is consumed by `call_tool`
    // (Phase 2). The full path is used for repo aggregation — this is the
    // operator-only analytics pipeline, distinct from the redacted `/events`.
    let tool_name = call_params.name.to_string();
    // Repo attribution looks at the first present path-like arg: `path`, then
    // `source`/`destination` (copy/move/stream), then the first of `paths`
    // (read_multiple_files) — otherwise these land in the "(no repo / system)"
    // bucket.
    let tool_path = call_params.arguments.as_ref().and_then(|a| {
        ["path", "source", "destination"]
            .iter()
            .find_map(|k| a.get(*k).and_then(|v| v.as_str()))
            .or_else(|| {
                a.get("paths")
                    .and_then(|v| v.as_array())
                    .and_then(|arr| arr.first())
                    .and_then(|v| v.as_str())
            })
            .map(|s| s.to_string())
    });
    let start = std::time::Instant::now();

    let ctx = RequestContext::new(NumberOrString::Number(0), state.peer.clone());
    let outcome = state.server.call_tool(call_params, ctx).await;
    let duration_ms = start.elapsed().as_millis() as u64;

    match outcome {
        Ok(result) => match serde_json::to_value(result) {
            Ok(v) => {
                // Measure the serialized response, then record analytics. The JSONL
                // append is blocking I/O, so it runs in `block_in_place` (HTTP mode
                // is multi-threaded). Counter updates are cheap; no stdio concern —
                // the stdio path never reaches this handler.
                let response_bytes = v.to_string().len();
                let shared = state.server.shared().clone();
                let repo = tool_path
                    .as_deref()
                    .and_then(|p| shared.analytics.repo_for(p));
                let entry = crate::analytics::ToolCallEntry::new(
                    &tool_name,
                    duration_ms,
                    response_bytes,
                    "ok",
                    tool_path,
                    repo,
                );
                tokio::task::block_in_place(move || shared.analytics.record_tool_call(entry));
                json_rpc_response(id, v)
            }
            Err(e) => json_rpc_error(id, -32603, &format!("internal error: {e}")),
        },
        Err(e) => {
            // Record protocol-level failures too (e.g. not-enabled / at-capacity),
            // with the JSON-RPC error message length as the response size.
            let response_bytes = e.message.len();
            let shared = state.server.shared().clone();
            let repo = tool_path
                .as_deref()
                .and_then(|p| shared.analytics.repo_for(p));
            let entry = crate::analytics::ToolCallEntry::new(
                &tool_name,
                duration_ms,
                response_bytes,
                "error",
                tool_path,
                repo,
            );
            tokio::task::block_in_place(move || shared.analytics.record_tool_call(entry));
            json_rpc_error(id, e.code.0 as i64, e.message.as_ref())
        }
    }
}

// ─── JSON-RPC envelope helpers ───────────────────────────────────────────────

fn rpc_ok_body(id: &Option<Value>, result: Value) -> Value {
    serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn rpc_err_body(id: &Option<Value>, code: i64, message: &str) -> Value {
    serde_json::json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

fn json_body(value: Value) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        value.to_string(),
    )
        .into_response()
}

fn json_rpc_response(id: Option<Value>, result: Value) -> Response {
    json_body(rpc_ok_body(&id, result))
}

/// JSON-RPC errors are delivered as HTTP 200 — the error lives in the body.
fn json_rpc_error(id: Option<Value>, code: i64, message: &str) -> Response {
    json_body(rpc_err_body(&id, code, message))
}

/// §2.5 fallback: single-event SSE framing of one JSON-RPC response. Still
/// stateless (one event, then the response ends — no persistent channel). Unused
/// by default; if the connector rejects plain `application/json`, swap a call of
/// `json_rpc_response` for this. Retained per the prompt's §2.5.
#[allow(dead_code)]
fn sse_json_rpc_response(id: Option<Value>, result: Value) -> Response {
    let frame = format!("event: message\ndata: {}\n\n", rpc_ok_body(&id, result));
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/event-stream")],
        frame,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use serde_json::json;

    fn header_map(auth: Option<&str>) -> HeaderMap {
        let mut h = HeaderMap::new();
        if let Some(a) = auth {
            h.insert("authorization", a.parse().unwrap());
        }
        h
    }

    /// Mint an `AppState` with a real (inert) Peer, plus a real `SurgicalFsServer`
    /// allowlisting the temp dir. Returns the throwaway `RunningService` so the
    /// caller keeps it alive for the test's duration.
    async fn build_state(
        auth_token: &str,
    ) -> (
        AppState,
        rmcp::service::RunningService<RoleServer, server::SurgicalFsServer>,
    ) {
        let tmp = std::env::temp_dir().to_string_lossy().to_string();
        let cfg = crate::config::Config::from_directories(vec![tmp.clone()]).unwrap();
        let pg = crate::pathguard::PathGuard::new(&[tmp], false, 5_242_880).unwrap();
        let (dr, dw) = tokio::io::duplex(64);
        let rs = rmcp::service::serve_directly(
            server::SurgicalFsServer::new(cfg.clone(), pg.clone()),
            (dr, dw),
            None,
        );
        let peer = rs.peer().clone();
        let state = AppState {
            server: std::sync::Arc::new(server::SurgicalFsServer::new(cfg, pg)),
            peer,
            auth_token: auth_token.to_string(),
            oauth_guard: None,
            allowed_origins: std::sync::Arc::new(AllowedOrigins::default()),
        };
        (state, rs)
    }

    /// Full-mode OAuth guard: no/garbage token → 401 + WWW-Authenticate
    /// pointing at the PRM; a valid issued token passes; an empty static token
    /// does NOT open /mcp; a configured static token still works; a token whose
    /// identity is not on the live list (or whose client is unknown) is rejected.
    #[tokio::test(flavor = "multi_thread")]
    async fn full_oauth_guard_on_mcp() {
        let settings = crate::state::OAuthSettings {
            mode: "full".into(),
            issuer: "https://mcp.example.com".into(),
            providers: vec![crate::state::ProviderSettings {
                id: "idp".into(),
                kind: "oidc".into(),
                issuer: "https://idp.example.com".into(),
                client_id: "cid-at-idp".into(),
                client_secret: "fake-secret".into(),
                enabled: true,
                ..Default::default()
            }],
            identities: vec![crate::state::IdentityEntry {
                provider: "idp".into(),
                email: Some("me@example.com".into()),
                ..Default::default()
            }],
            ..Default::default()
        };
        let guard = std::sync::Arc::new(crate::oauth::full::FullState::new(
            &settings,
            crate::oauth::store::Store::in_memory(),
            std::sync::Arc::new(crate::oauth::policy::Policy::from_settings(&settings)),
        ));
        assert!(guard.misconfigured().is_none());
        let (cid, _) = guard
            .store
            .register_client(
                vec!["http://127.0.0.1/cb".into()],
                "App".into(),
                "none".into(),
            )
            .unwrap();
        let who = |email: &str| crate::oauth::store::TokenIdentity {
            pid: "idp".into(),
            uiss: "https://idp.example.com".into(),
            sub: format!("sub-{email}"),
            email: email.into(),
        };
        let aud = "https://mcp.example.com/mcp";
        let ruri = "http://127.0.0.1/cb";
        // A real issuance (establishes the client, binds the redirect URI).
        let good = guard
            .store
            .issue_tokens(
                &who("me@example.com"),
                &cid,
                ruri,
                aud,
                None,
                guard.store.epoch(),
            )
            .unwrap()
            .access_token;
        let (stranger, _) = guard
            .store
            .mint_access_token(&who("x@example.com"), &cid, ruri, aud);
        let (unknown_client, _) =
            guard
                .store
                .mint_access_token(&who("me@example.com"), "not-registered", ruri, aud);
        let body0 = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
        let (mut st0, _rs0) = build_state("").await;
        st0.oauth_guard = Some(guard.clone());
        assert_eq!(
            call(&st0, Some(&format!("Bearer {unknown_client}")), body0)
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;

        let (mut state, _rs) = build_state("").await;
        state.oauth_guard = Some(guard.clone());
        let resp = mcp_handler(State(state.clone()), header_map(None), body.to_string()).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let www = resp.headers()[header::WWW_AUTHENTICATE]
            .to_str()
            .unwrap()
            .to_string();
        assert!(www.contains(
            "resource_metadata=\"https://mcp.example.com/.well-known/oauth-protected-resource/mcp\""
        ));
        assert_eq!(
            call(&state, Some("Bearer garbage"), body).await.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            call(&state, Some(&format!("Bearer {stranger}")), body)
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            call(&state, Some(&format!("Bearer {good}")), body).await.0,
            StatusCode::OK
        );

        // Static bearer still accepted alongside OAuth when configured.
        let (mut state, _rs2) = build_state("static-secret").await;
        state.oauth_guard = Some(guard);
        assert_eq!(
            call(&state, Some("Bearer static-secret"), body).await.0,
            StatusCode::OK
        );
        // The static token's check does not go by the letter case of the scheme word.
        assert_eq!(
            call(&state, Some("bearer static-secret"), body).await.0,
            StatusCode::OK
        );
        assert_eq!(
            call(&state, Some(&format!("Bearer {good}")), body).await.0,
            StatusCode::OK
        );
        assert_eq!(
            call(&state, Some("Bearer nope"), body).await.0,
            StatusCode::UNAUTHORIZED
        );
    }

    async fn call(state: &AppState, auth: Option<&str>, body: &str) -> (StatusCode, Value) {
        let resp = mcp_handler(State(state.clone()), header_map(auth), body.to_string()).await;
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, value)
    }

    #[test]
    fn bearer_ok_cases() {
        assert!(bearer_ok("", None)); // empty config disables auth
        assert!(bearer_ok("", Some("Bearer anything")));
        assert!(bearer_ok("secret", Some("Bearer secret")));
        assert!(!bearer_ok("secret", None));
        assert!(!bearer_ok("secret", Some("Bearer wrong")));
        // Missing "Bearer " scheme.
        assert!(!bearer_ok("secret", Some("secret")));
        // The scheme's name is not case-sensitive (HTTP); one space follows it.
        for word in ["Bearer", "bearer", "BEARER", "bEaReR"] {
            assert!(
                bearer_ok("secret", Some(&format!("{word} secret"))),
                "{word}"
            );
            assert!(
                !bearer_ok("secret", Some(&format!("{word} wrong"))),
                "{word}"
            );
            assert!(
                !bearer_ok("secret", Some(&format!("{word}  secret"))),
                "{word}"
            );
            assert!(
                !bearer_ok("secret", Some(&format!("{word}secret"))),
                "{word}"
            );
        }
        assert!(!bearer_ok("secret", Some("Basic secret")));
    }

    #[test]
    fn rpc_bodies_format() {
        let ok = rpc_ok_body(&Some(serde_json::json!(7)), serde_json::json!({"x": 1}));
        assert_eq!(ok["jsonrpc"], "2.0");
        assert_eq!(ok["id"], 7);
        assert_eq!(ok["result"]["x"], 1);

        let err = rpc_err_body(&None, -32601, "nope");
        assert_eq!(err["jsonrpc"], "2.0");
        assert!(err["id"].is_null());
        assert_eq!(err["error"]["code"], -32601);
        assert_eq!(err["error"]["message"], "nope");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn dispatch_paths() {
        let (state, _rs) = build_state("").await;

        // Parse error.
        let (st, v) = call(&state, None, "not json at all").await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(v["error"]["code"], -32700);

        // Unknown method.
        let (_st, v) = call(&state, None, r#"{"jsonrpc":"2.0","id":1,"method":"bogus"}"#).await;
        assert_eq!(v["error"]["code"], -32601);

        // Invalid tools/call params (missing required `name`).
        let (_st, v) = call(
            &state,
            None,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"nope":true}}"#,
        )
        .await;
        assert_eq!(v["error"]["code"], -32602);

        // initialize → InitializeResult, with the client's protocolVersion echoed.
        let (_st, v) = call(
            &state,
            None,
            r#"{"jsonrpc":"2.0","id":3,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#,
        )
        .await;
        assert!(v["result"]["capabilities"].is_object());
        assert_eq!(v["result"]["protocolVersion"], "2025-03-26");

        // tools/list → non-empty tools array.
        let (_st, v) = call(
            &state,
            None,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/list"}"#,
        )
        .await;
        assert!(v["result"]["tools"]
            .as_array()
            .is_some_and(|t| !t.is_empty()));

        // tools/call → real dispatch through the full chain.
        let (_st, v) = call(
            &state,
            None,
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"list_allowed_directories","arguments":{}}}"#,
        )
        .await;
        assert_eq!(v["result"]["isError"], false);

        // notifications/initialized → 202 Accepted, no body (MCP Streamable HTTP spec).
        let (st, _) = call(
            &state,
            None,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        )
        .await;
        assert_eq!(st, StatusCode::ACCEPTED);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn auth_enforced_when_configured() {
        let (state, _rs) = build_state("s3cret").await;
        let list = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;

        let (st, _) = call(&state, None, list).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);

        let (st, _) = call(&state, Some("Bearer nope"), list).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);

        let (st, v) = call(&state, Some("Bearer s3cret"), list).await;
        assert_eq!(st, StatusCode::OK);
        assert!(v["result"]["tools"].is_array());
    }

    // ── 0.7.2: protocol answers ──

    /// Like `call`, but with the headers of the test's choosing, and the raw answer:
    /// status, `Content-Type` and body text.
    async fn call_raw(
        state: &AppState,
        headers: HeaderMap,
        body: &str,
    ) -> (StatusCode, Option<String>, String) {
        let resp = mcp_handler(State(state.clone()), headers, body.to_string()).await;
        let status = resp.status();
        let content_type = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let bytes = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        (
            status,
            content_type,
            String::from_utf8_lossy(&bytes).into_owned(),
        )
    }

    fn with_version(version: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("mcp-protocol-version", version.parse().unwrap());
        h
    }

    /// Point 1: `ping` is answered with an empty result, for any kind of id.
    #[tokio::test(flavor = "multi_thread")]
    async fn ping_is_answered_with_an_empty_result() {
        let (state, _rs) = build_state("").await;
        for (id, body) in [
            (json!(7), r#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#),
            (
                json!("abc"),
                r#"{"jsonrpc":"2.0","id":"abc","method":"ping"}"#,
            ),
            (
                json!(0),
                r#"{"jsonrpc":"2.0","id":0,"method":"ping","params":{}}"#,
            ),
        ] {
            let (st, v) = call(&state, None, body).await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(v["result"], json!({}), "{body}");
            assert_eq!(v["id"], id);
            assert!(v.get("error").is_none(), "{v}");
        }
        // It is not a way round the sign-in check.
        let (state, _rs) = build_state("s3cret").await;
        let (st, _) = call(&state, None, r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
    }

    /// Point 2: a notification, whatever its method, and a reply that the client
    /// posts, get 202 and no body. A request with an id is still answered.
    #[tokio::test(flavor = "multi_thread")]
    async fn notifications_and_client_replies_get_202_and_no_body() {
        let (state, _rs) = build_state("").await;
        for body in [
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":3,"reason":"x"}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/roots/list_changed"}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"t","progress":1}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/made_up"}"#,
            // Any method without an id is a notification, also one that would be a request.
            r#"{"jsonrpc":"2.0","method":"tools/list"}"#,
            // A reply posted by the client (to a request the server made).
            r#"{"jsonrpc":"2.0","id":3,"result":{}}"#,
            r#"{"jsonrpc":"2.0","id":"s-1","result":{"roots":[]}}"#,
            r#"{"jsonrpc":"2.0","id":3,"error":{"code":-32601,"message":"no"}}"#,
        ] {
            let (st, _ct, text) = call_raw(&state, HeaderMap::new(), body).await;
            assert_eq!(st, StatusCode::ACCEPTED, "{body}");
            assert!(text.is_empty(), "{body}: {text}");
        }
        // A request is a request when it has an id (also the id `null`, as before).
        for body in [
            r#"{"jsonrpc":"2.0","id":1,"method":"made_up"}"#,
            r#"{"jsonrpc":"2.0","id":null,"method":"made_up"}"#,
        ] {
            let (st, v) = call(&state, None, body).await;
            assert_eq!(st, StatusCode::OK, "{body}");
            assert_eq!(v["error"]["code"], -32601, "{body}");
        }
        // No method and no result or error: as before, an error answer.
        let (st, v) = call(&state, None, r#"{"jsonrpc":"2.0","id":4}"#).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(v["error"]["code"], -32601);
        // The sign-in check still comes first.
        let (state, _rs) = build_state("s3cret").await;
        let (st, _, _) = call_raw(
            &state,
            HeaderMap::new(),
            r#"{"jsonrpc":"2.0","method":"notifications/cancelled"}"#,
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
    }

    /// Point 3: `initialize` names the version it will use: the one asked for when
    /// the server speaks it, otherwise the newest it speaks.
    #[tokio::test(flavor = "multi_thread")]
    async fn initialize_names_a_version_the_server_speaks() {
        let (state, _rs) = build_state("").await;
        let init = |params: &str| {
            format!(r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{params}}}"#)
        };
        for asked in ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"] {
            let (_st, v) = call(
                &state,
                None,
                &init(&format!(r#"{{"protocolVersion":"{asked}"}}"#)),
            )
            .await;
            assert_eq!(v["result"]["protocolVersion"], asked);
        }
        for params in [
            r#"{"protocolVersion":"2099-01-01"}"#,
            r#"{"protocolVersion":"2026-07-28"}"#,
            r#"{"protocolVersion":"2024-01-01"}"#,
            r#"{"protocolVersion":"banana"}"#,
            r#"{"protocolVersion":""}"#,
            r#"{"protocolVersion":20251125}"#,
            r#"{"protocolVersion":null}"#,
            r#"{}"#,
            r#"null"#,
        ] {
            let (_st, v) = call(&state, None, &init(params)).await;
            assert_eq!(v["result"]["protocolVersion"], "2025-11-25", "{params}");
            assert!(v["result"]["capabilities"]["tools"].is_object(), "{params}");
        }
        let (_st, v) = call(
            &state,
            None,
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#,
        )
        .await;
        assert_eq!(v["result"]["protocolVersion"], "2025-11-25");
    }

    /// Point 4: a request that names a protocol version later than the newest the
    /// server speaks gets HTTP 400 with a plain-text body (a client that speaks both
    /// ways takes that as "no such server, use initialize"). Anything else changes
    /// nothing. The check comes before the sign-in check.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_newer_protocol_version_gets_a_plain_text_400() {
        let (state, _rs) = build_state("").await;
        let list = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
        let body = "Unsupported MCP protocol version. This server speaks 2025-11-25 and earlier and expects an initialize request.";
        for newer in [
            "2026-07-28",
            "2025-11-26",
            "2025-12-01",
            "2026-01-01",
            "2099-12-31",
        ] {
            let (st, ct, text) = call_raw(&state, with_version(newer), list).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{newer}");
            assert_eq!(ct.as_deref(), Some("text/plain"), "{newer}");
            assert_eq!(text, body, "{newer}");
            assert!(serde_json::from_str::<Value>(&text).is_err());
        }
        // Whatever the body (but `initialize`, which the gate never refuses, see
        // `initialize_is_never_sent_away_by_the_version_gate`): the header decides.
        let (st, _, text) = call_raw(&state, with_version("2026-07-28"), "not json").await;
        assert_eq!((st, text.as_str()), (StatusCode::BAD_REQUEST, body));
        let (st, _, text) = call_raw(&state, with_version("2026-07-28"), "").await;
        assert_eq!((st, text.as_str()), (StatusCode::BAD_REQUEST, body));
        let (st, _, text) = call_raw(
            &state,
            with_version("2026-07-28"),
            r#"{"jsonrpc":"2.0","id":1,"method":"made_up"}"#,
        )
        .await;
        assert_eq!((st, text.as_str()), (StatusCode::BAD_REQUEST, body));

        // Not a newer version, or not a date: as today.
        for same_as_today in [
            "2025-11-25",
            "2025-06-18",
            "2025-03-26",
            "2024-11-05",
            "2020-01-01",
            "2025-11-24",
            "",
            "abc",
            "latest",
            "2026-07-2",
            "2026-07-288",
            "2026-07-28 ",
            "2026/07/28",
            "2026-7-28",
            "202X-07-28",
            "20260728",
            "2026-07-28T00:00",
        ] {
            let (st, _, text) = call_raw(&state, with_version(same_as_today), list).await;
            assert_eq!(st, StatusCode::OK, "{same_as_today:?}");
            let v: Value = serde_json::from_str(&text).unwrap();
            assert!(v["result"]["tools"].is_array(), "{same_as_today:?}");
        }
        // A header that is not text at all counts as no header.
        let mut odd = HeaderMap::new();
        odd.insert(
            "mcp-protocol-version",
            axum::http::HeaderValue::from_bytes(&[0xe2, 0x80, 0x93]).unwrap(),
        );
        let (st, _, _) = call_raw(&state, odd, list).await;
        assert_eq!(st, StatusCode::OK);

        // The check comes first: no bearer is asked for.
        let (guarded, _rs2) = build_state("s3cret").await;
        let (st, ct, text) = call_raw(&guarded, with_version("2026-07-28"), list).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert_eq!(ct.as_deref(), Some("text/plain"));
        assert_eq!(text, body);
        let (st, _, _) = call_raw(&guarded, with_version("2025-11-25"), list).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
    }

    /// The newest version the gate lets through is the newest the server names.
    #[test]
    fn the_gate_and_initialize_agree_on_the_newest_version() {
        assert_eq!(SUPPORTED_PROTOCOL_VERSIONS[0], "2025-11-25");
        assert!(UNSUPPORTED_VERSION_BODY.contains(SUPPORTED_PROTOCOL_VERSIONS[0]));
        let mut newest_first = SUPPORTED_PROTOCOL_VERSIONS.to_vec();
        newest_first.sort_unstable_by(|a, b| b.cmp(a));
        assert_eq!(newest_first, SUPPORTED_PROTOCOL_VERSIONS);
        for v in SUPPORTED_PROTOCOL_VERSIONS {
            assert!(!is_newer_than_supported(v));
        }
        assert!(is_newer_than_supported("2025-11-26"));
        assert!(!is_newer_than_supported("2025-11-2"));
        assert!(!is_newer_than_supported("9999-99-9x"));
    }

    /// Point 5: the server says who it is, and its own version, in `initialize`.
    #[tokio::test(flavor = "multi_thread")]
    async fn initialize_gives_the_servers_own_name_and_version() {
        let (state, _rs) = build_state("").await;
        let (_st, v) = call(
            &state,
            None,
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
        )
        .await;
        assert_eq!(v["result"]["serverInfo"]["name"], "surgicalfs-mcp");
        assert_eq!(v["result"]["serverInfo"]["title"], "SurgicalFS");
        assert_eq!(
            v["result"]["serverInfo"]["version"],
            env!("CARGO_PKG_VERSION")
        );
        assert!(!v["result"]["serverInfo"].to_string().contains("rmcp"));
    }

    // ── 0.7.2: tools over HTTP ──

    /// What a client sees: every tool has annotations and a schema of single types.
    #[tokio::test(flavor = "multi_thread")]
    async fn tools_list_over_http_carries_annotations_and_plain_schemas() {
        let (state, _rs) = build_state("").await;
        let (_st, v) = call(
            &state,
            None,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        )
        .await;
        let tools = v["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 50);
        for t in tools {
            assert!(t["annotations"]["readOnlyHint"].is_boolean(), "{t}");
            assert!(t["inputSchema"].get("$schema").is_none(), "{t}");
            assert!(t["inputSchema"].get("title").is_none(), "{t}");
        }
        let head = tools.iter().find(|t| t["name"] == "file_head").unwrap();
        assert_eq!(
            head["inputSchema"]["properties"]["lines"]["type"],
            "integer"
        );
        assert_eq!(head["annotations"]["readOnlyHint"], true);
        let write = tools.iter().find(|t| t["name"] == "file_write").unwrap();
        assert_eq!(write["annotations"]["readOnlyHint"], false);
        assert_eq!(write["annotations"]["destructiveHint"], true);
    }

    fn head_text(v: &Value) -> String {
        v["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_string()
    }

    /// Point 8: a whole number sent as `3.0` or as text is the same call as `3`;
    /// `3.7` is refused as before; a flag and a list sent as text work; a text
    /// parameter is never changed, also when it reads like a number.
    #[tokio::test(flavor = "multi_thread")]
    async fn arguments_of_the_wrong_but_clear_type_are_accepted() {
        let (state, _rs) = build_state("").await;
        let path = tmp_file("coerce", "txt");
        std::fs::write(&path, "one\ntwo\nthree\nfour\nfive\n").unwrap();
        let p = path.to_string_lossy().to_string();

        let head = |lines: Value| {
            let state = state.clone();
            let p = p.clone();
            async move {
                call(
                    &state,
                    None,
                    &tools_call("file_head", json!({"path": p, "lines": lines})),
                )
                .await
                .1
            }
        };
        let plain = head(json!(3)).await;
        let plain_text = head_text(&plain);
        assert!(plain_text.contains("three") && !plain_text.contains("four"));
        for sent in [json!(3.0), json!("3"), json!(3e0)] {
            let v = head(sent.clone()).await;
            assert_eq!(head_text(&v), plain_text, "lines: {sent}");
        }
        // Over the wire as text too: the number is written as `3.0` in the body.
        let (_st, v) = call(
            &state,
            None,
            &format!(
                r#"{{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{{"name":"file_head","arguments":{{"path":{},"lines":3.0}}}}}}"#,
                serde_json::to_string(&p).unwrap()
            ),
        )
        .await;
        assert_eq!(head_text(&v), plain_text);
        // 3.7 is refused as before: an error answer, not a changed number.
        let v = head(json!(3.7)).await;
        assert_eq!(v["error"]["code"], -32602, "{v}");
        let v = head(json!("3.7")).await;
        assert_eq!(v["error"]["code"], -32602, "{v}");
        let v = head(json!("three")).await;
        assert_eq!(v["error"]["code"], -32602, "{v}");

        // A flag as text.
        let target = tmp_file("coerce-write", "txt");
        std::fs::write(&target, "old").unwrap();
        let t = target.to_string_lossy().to_string();
        let (_st, v) = call(
            &state,
            None,
            &tools_call(
                "file_write",
                json!({"path": t, "content": "new", "overwrite": "TRUE"}),
            ),
        )
        .await;
        assert!(v.get("error").is_none(), "{v}");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "new");

        // A list as text.
        let (_st, v) = call(
            &state,
            None,
            &tools_call(
                "read_multiple_files",
                json!({"paths": serde_json::to_string(&json!([p, t])).unwrap()}),
            ),
        )
        .await;
        let files: Value = serde_json::from_str(&head_text(&v)).unwrap();
        assert_eq!(files["files"].as_array().unwrap().len(), 2, "{files}");
        assert_eq!(files["files"][1]["content"], "new");

        // A text parameter is never changed: content that reads like a number, a
        // flag or a list is written as it is.
        for content in ["123", "true", "[1,2]", "{\"a\":1}", "3.0", " 7 "] {
            let (_st, v) = call(
                &state,
                None,
                &tools_call(
                    "file_write",
                    json!({"path": t, "content": content, "overwrite": true}),
                ),
            )
            .await;
            assert!(v.get("error").is_none(), "{v}");
            assert_eq!(std::fs::read_to_string(&target).unwrap(), content);
        }
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&target);
    }

    // ── Image / PowerPoint results over the real /mcp handler ──

    /// A unique file under the temp dir (the test server allowlists the temp dir).
    fn tmp_file(tag: &str, ext: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("sfs-handler-{tag}-{}.{ext}", std::process::id()))
    }

    fn tools_call(name: &str, args: Value) -> String {
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": { "name": name, "arguments": args }
        })
        .to_string()
    }

    /// Acceptance: `tools/call read_media_file` over HTTP returns the JSON-RPC result
    /// with a REAL image content block alongside the metadata text, the image is a
    /// valid picture of the reported size, and analytics counts the image payload.
    #[tokio::test(flavor = "multi_thread")]
    async fn read_media_file_over_http_returns_an_image_content_block() {
        let (state, _rs) = build_state("").await;
        // A dashboard-style subscriber, to prove the activity event never carries
        // the image data.
        let mut events = state.server.shared().event_bus.subscribe();
        let path = tmp_file("img", "png");
        // 3000x2000 noisy PNG would be heavy; a 1200x800 gradient needs downscaling
        // with max_dimension 300 and stays small enough for the 1 MiB test reader.
        let big = crate::tools::media::testutil::gradient(1200, 800);
        std::fs::write(&path, crate::tools::media::testutil::png(&big)).unwrap();

        let (st, v) = call(
            &state,
            None,
            &tools_call(
                "read_media_file",
                serde_json::json!({"path": path.to_string_lossy(), "max_dimension": 300}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let content = v["result"]["content"].as_array().expect("content array");
        assert_eq!(content.len(), 2, "metadata text + image: {v}");
        assert_eq!(content[0]["type"], "text");
        assert_eq!(content[1]["type"], "image");
        assert_eq!(content[1]["mimeType"], "image/png");
        let data = content[1]["data"].as_str().unwrap();
        // The documented acceptance output (truncated):
        eprintln!(
            "HTTP result (truncated): {{\"type\":\"image\",\"data\":\"{}...\",\"mimeType\":{}}}",
            &data[..40],
            content[1]["mimeType"]
        );
        use base64::Engine;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(data)
            .unwrap();
        let decoded = image::load_from_memory(&bytes).expect("a valid image");
        assert_eq!((decoded.width(), decoded.height()), (300, 200));
        let meta: Value = serde_json::from_str(content[0]["text"].as_str().unwrap()).unwrap();
        // Minimal metadata: format + original size + returned size, nothing echoed.
        assert_eq!(meta["format"], "png");
        assert_eq!(
            (meta["width"].as_u64(), meta["height"].as_u64()),
            (Some(1200), Some(800))
        );
        assert_eq!(meta["returned"], serde_json::json!([300, 200]));
        let mut keys: Vec<&str> = meta
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            ["format", "height", "returned", "size_bytes", "width"]
        );
        assert_eq!(v["result"]["isError"], false);

        // The /events activity event carries only the size, never the picture.
        let ev = events.try_recv().expect("a tool_call event was emitted");
        let ev_json = serde_json::to_string(&ev).unwrap();
        assert!(
            ev_json.contains("\"tool\":\"read_media_file\""),
            "{ev_json}"
        );
        assert!(
            !ev_json.contains(&data[..64]),
            "image data leaked into the event"
        );
        assert!(
            ev_json.len() < 1_000,
            "event should be tiny: {} bytes",
            ev_json.len()
        );
        match ev {
            crate::shared::ActivityEvent::ToolCall { result_size, .. } => assert!(
                result_size >= data.len(),
                "result_size {result_size} must count the image payload ({})",
                data.len()
            ),
            other => panic!("unexpected event {other:?}"),
        }

        // Analytics measured the whole serialized response, image included.
        let totals = state.server.shared().analytics.session_totals();
        assert!(
            totals.content_bytes >= data.len() as u64,
            "analytics counted {} bytes, image alone is {}",
            totals.content_bytes,
            data.len()
        );

        // crop_* over HTTP: a 200x100 region of the original at full detail.
        let (_st, v) = call(
            &state,
            None,
            &tools_call(
                "read_media_file",
                serde_json::json!({
                    "path": path.to_string_lossy(),
                    "crop_x": 100, "crop_y": 50, "crop_width": 200, "crop_height": 100
                }),
            ),
        )
        .await;
        let content = v["result"]["content"].as_array().unwrap();
        assert_eq!(content.len(), 2);
        let meta: Value = serde_json::from_str(content[0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(meta["crop"], serde_json::json!([100, 50, 200, 100]));
        assert_eq!(meta["returned"], serde_json::json!([200, 100]));
        // A partial crop is a structured INVALID_PARAM error.
        let (_st, v) = call(
            &state,
            None,
            &tools_call(
                "read_media_file",
                serde_json::json!({"path": path.to_string_lossy(), "crop_x": 1}),
            ),
        )
        .await;
        let err: Value =
            serde_json::from_str(v["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(err["code"], "INVALID_PARAM");

        // info_only over HTTP: no image block.
        let (_st, v) = call(
            &state,
            None,
            &tools_call(
                "read_media_file",
                serde_json::json!({"path": path.to_string_lossy(), "info_only": true}),
            ),
        )
        .await;
        assert_eq!(v["result"]["content"].as_array().unwrap().len(), 1);

        // A corrupt file: structured error as text, still HTTP 200, no image.
        std::fs::write(&path, &crate::tools::media::testutil::png(&big)[..500]).unwrap();
        let (_st, v) = call(
            &state,
            None,
            &tools_call(
                "read_media_file",
                serde_json::json!({"path": path.to_string_lossy()}),
            ),
        )
        .await;
        let content = v["result"]["content"].as_array().unwrap();
        assert_eq!(content.len(), 1);
        let err: Value = serde_json::from_str(content[0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(err["code"], "IMAGE_PARSE_ERROR");
        let _ = std::fs::remove_file(&path);
    }

    /// The three PowerPoint tools are listed and callable over HTTP; `pptx_image`
    /// returns an image block for a picture embedded in a deck built in the test.
    #[tokio::test(flavor = "multi_thread")]
    async fn pptx_tools_work_over_http() {
        use crate::tools::pptx::testutil as deck;
        let (state, _rs) = build_state("").await;

        let (_st, v) = call(
            &state,
            None,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        )
        .await;
        let names: Vec<&str> = v["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(names.len(), 50, "{names:?}");
        for t in ["pptx_info", "pptx_extract", "pptx_image"] {
            assert!(names.contains(&t), "{t} not listed");
        }

        let png =
            crate::tools::media::testutil::png(&crate::tools::media::testutil::gradient(40, 30));
        let path = tmp_file("deck", "pptx");
        std::fs::write(&path, deck::sample_deck(&png)).unwrap();
        let p = path.to_string_lossy().to_string();

        let (_st, v) = call(
            &state,
            None,
            &tools_call("pptx_info", serde_json::json!({"path": p})),
        )
        .await;
        let text = v["result"]["content"][0]["text"].as_str().unwrap();
        let info: Value = serde_json::from_str(text).unwrap();
        assert_eq!(info["slide_count"], 2);
        assert_eq!(
            info["columns"],
            serde_json::json!(["slide", "title", "text_chars", "notes_chars", "pictures"])
        );
        assert_eq!(info["rows"][0][1], "Welcome to the deck");
        assert!(!text.contains("  "), "compact, no indentation: {text}");

        let (_st, v) = call(
            &state,
            None,
            &tools_call(
                "pptx_extract",
                serde_json::json!({"path": p, "start_slide": 1, "end_slide": 1}),
            ),
        )
        .await;
        let ex_text = v["result"]["content"][0]["text"].as_str().unwrap();
        let ex: Value = serde_json::from_str(ex_text).unwrap();
        assert_eq!(ex["slides"][0]["pictures"][0]["name"], "image1.png");
        assert!(ex["slides"][0]["pictures"][0]["bytes"].as_u64().unwrap() > 0);
        assert_eq!(
            ex_text.lines().count(),
            3,
            "header, one slide, closing: {ex_text}"
        );

        let (_st, v) = call(
            &state,
            None,
            &tools_call(
                "pptx_image",
                serde_json::json!({"path": p, "name": "image1.png"}),
            ),
        )
        .await;
        let content = v["result"]["content"].as_array().unwrap();
        assert_eq!(content.len(), 2);
        assert_eq!(content[1]["type"], "image");
        assert_eq!(content[1]["mimeType"], "image/png");
        // The meta text is minimal: no path, no name.
        let meta: Value = serde_json::from_str(content[0]["text"].as_str().unwrap()).unwrap();
        assert!(meta.get("path").is_none() && meta.get("name").is_none());
        assert_eq!(meta["format"], "png");

        // The full ppt/media/ form is still accepted.
        let (_st, v) = call(
            &state,
            None,
            &tools_call(
                "pptx_image",
                serde_json::json!({"path": p, "name": "ppt/media/image1.png"}),
            ),
        )
        .await;
        assert_eq!(v["result"]["content"].as_array().unwrap().len(), 2);
        let _ = std::fs::remove_file(&path);
    }

    // ── 0.7.2: where a request comes from ──

    /// What a program that sends an `Origin` of its own sends with it: JSON, as JSON.
    fn with_origin(origin: &str) -> HeaderMap {
        with_origin_and_type(origin, Some("application/json"))
    }

    /// An `Origin` and, when given, a `Content-Type` of the test's choosing.
    fn with_origin_and_type(origin: &str, content_type: Option<&str>) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("origin", origin.parse().unwrap());
        if let Some(t) = content_type {
            h.insert("content-type", t.parse().unwrap());
        }
        h
    }

    const PING: &str = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    const NOT_ALLOWED: &str = "Origin not allowed.";

    /// The decision, by exact text: this computer, the public address, the listed
    /// origins; nothing else, and nothing that only starts like one of them.
    #[test]
    fn origin_allowed_decides_by_exact_text() {
        let public = Some("https://mcp.example.com");
        let extra = vec![
            "https://app.example.com".to_string(),
            "http://localhost:3000".to_string(),
            "https://Other.Example.com:8443".to_string(),
        ];
        for yes in [
            "http://127.0.0.1",
            "https://127.0.0.1",
            "http://127.0.0.1:8787",
            "https://127.0.0.1:1",
            "http://localhost",
            "https://localhost",
            "http://localhost:3000",
            "https://localhost:8443",
            "http://[::1]",
            "https://[::1]",
            "http://[::1]:65535",
            // Scheme and host in any letter case.
            "HTTP://LOCALHOST",
            "Http://LocalHost:80",
            // The public address, and the entries of the list.
            "https://mcp.example.com",
            "HTTPS://MCP.EXAMPLE.COM",
            "https://app.example.com",
            "https://APP.example.com",
            "https://other.example.com:8443",
        ] {
            assert!(origin_allowed(yes, public, &extra), "{yes}");
        }
        // This computer is allowed with nothing configured at all.
        for yes in [
            "http://localhost:3000",
            "http://127.0.0.1",
            "http://[::1]:8787",
        ] {
            assert!(origin_allowed(yes, None, &[]), "{yes}");
        }
        for no in [
            // Not allowed, or a site that only looks like one.
            "https://evil.example",
            "http://evil.example:8787",
            "http://localhost.evil.example",
            "http://127.0.0.1.evil.example",
            "http://localhost@evil.example",
            "http://evil.example#@localhost",
            "http://xlocalhost",
            "http://127.0.0.2",
            "http://0.0.0.0",
            "http://[::2]",
            "http://[0:0:0:0:0:0:0:1]",
            // The public address with another scheme, port or name.
            "http://mcp.example.com",
            "https://mcp.example.com:8443",
            "https://mcp.example.com.evil.example",
            "https://sub.mcp.example.com",
            "https://app.example.com:8443",
            "http://other.example.com:8443",
            // Not an origin at all.
            "null",
            "NULL",
            "",
            " ",
            "*",
            "https://",
            "localhost",
            "https://mcp.example.com/",
            "https://mcp.example.com/path",
            "http://localhost/",
            "http://localhost:3000/x",
            "http://127.0.0.1:8787/mcp",
            "https://mcp.example.com?x=1",
            "http://localhost:abc",
            "http://localhost:0",
            "file://",
            "chrome-extension://abcdefghijklmnop",
            "ftp://localhost",
            "http://local host",
            "http://localhost\\evil",
            "https://*.example.com",
        ] {
            assert!(!origin_allowed(no, public, &extra), "{no:?}");
        }
        // Nothing configured: the public address and the list allow nothing.
        assert!(!origin_allowed("https://mcp.example.com", None, &[]));
        assert!(!origin_allowed("https://app.example.com", public, &[]));
        // A configured value that is no origin allows nothing, not even itself.
        let broken = vec!["".to_string(), "null".to_string(), "*".to_string()];
        for text in ["", "null", "*"] {
            assert!(!origin_allowed(text, Some(text), &broken), "{text:?}");
        }
        assert!(!origin_allowed(
            "https://x.example",
            Some("not an origin"),
            &broken
        ));
    }

    #[test]
    fn allowed_origins_are_kept_in_one_form() {
        let a = AllowedOrigins::new(
            Some("HTTPS://MCP.Example.com"),
            &[
                "https://App.Example.com".to_string(),
                "not an origin".to_string(),
                "https://x.example/".to_string(),
            ],
        );
        assert_eq!(a.public.as_deref(), Some("https://mcp.example.com"));
        assert_eq!(a.extra, ["https://app.example.com"]);
        assert!(AllowedOrigins::new(Some("not an origin"), &[])
            .public
            .is_none());
        assert!(AllowedOrigins::new(None, &[]).extra.is_empty());
        assert!(a.allows("https://app.example.com"));
        assert!(!a.allows("https://x.example"));
    }

    /// An open server (no access token, no sign-in) serves a request that has no
    /// `Origin` and each form of this computer's address, whatever the body.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_open_server_serves_no_origin_and_loopback_origins() {
        let (state, _rs) = build_state("").await;
        let (st, _, text) = call_raw(&state, HeaderMap::new(), PING).await;
        assert_eq!(st, StatusCode::OK);
        assert!(text.contains("\"result\""), "{text}");
        for origin in [
            "http://127.0.0.1",
            "http://127.0.0.1:8787",
            "https://127.0.0.1:8787",
            "http://localhost",
            "http://localhost:3000",
            "https://localhost:8443",
            "http://[::1]",
            "http://[::1]:8787",
            "HTTP://LOCALHOST:3000",
        ] {
            let (st, _, text) = call_raw(&state, with_origin(origin), PING).await;
            assert_eq!(st, StatusCode::OK, "{origin}");
            assert!(text.contains("\"result\""), "{origin}: {text}");
        }
    }

    /// A foreign origin gets 403 and the same plain words, whatever the body is:
    /// the body is not read and nothing is called.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_open_server_refuses_a_foreign_origin_before_reading_the_request() {
        let (state, _rs) = build_state("").await;
        let mut not_text = HeaderMap::new();
        not_text.insert(
            "origin",
            axum::http::HeaderValue::from_bytes(&[0xe2, 0x80, 0x93]).unwrap(),
        );
        let mut empty = HeaderMap::new();
        empty.insert("origin", axum::http::HeaderValue::from_static(""));
        // One good `Origin` and one foreign: refused, in either order.
        let mut mixed = with_origin("http://localhost:3000");
        mixed.append("origin", "https://evil.example".parse().unwrap());
        let mut mixed_back = with_origin("https://evil.example");
        mixed_back.append("origin", "http://localhost:3000".parse().unwrap());
        let mut refused: Vec<(String, HeaderMap)> = [
            "https://evil.example",
            "http://evil.example:8787",
            "null",
            "http://localhost.evil.example",
            "http://127.0.0.1.evil.example",
            "https://evil.example/",
            "http://localhost/",
            "http://localhost:3000/path",
            "https://mcp.example.com",
            "*",
            "file://",
            "evil",
        ]
        .iter()
        .map(|o| (o.to_string(), with_origin(o)))
        .collect();
        refused.push(("empty".into(), empty));
        refused.push(("not text".into(), not_text));
        refused.push(("a good one, then a foreign one".into(), mixed));
        refused.push(("a foreign one, then a good one".into(), mixed_back));
        for (what, headers) in refused {
            for body in [PING, "not json at all", ""] {
                let (st, ct, text) = call_raw(&state, headers.clone(), body).await;
                assert_eq!(st, StatusCode::FORBIDDEN, "{what} / {body}");
                assert_eq!(ct.as_deref(), Some("text/plain"), "{what}");
                assert_eq!(text, NOT_ALLOWED, "{what}");
            }
        }
        // A notification or a tool list from a foreign page is no way round it.
        for body in [
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        ] {
            let (st, _, text) = call_raw(&state, with_origin("https://evil.example"), body).await;
            assert_eq!(
                (st, text.as_str()),
                (StatusCode::FORBIDDEN, NOT_ALLOWED),
                "{body}"
            );
        }
    }

    /// The public address (the issuer's origin) and the listed origins are served;
    /// the same names with another scheme or port are not.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_public_address_and_the_listed_origins_are_served() {
        let (mut state, _rs) = build_state("").await;
        state.allowed_origins = std::sync::Arc::new(AllowedOrigins::new(
            Some("https://mcp.example.com"),
            &[
                "https://app.example.com".to_string(),
                "http://localhost:3000".to_string(),
            ],
        ));
        for origin in [
            "https://mcp.example.com",
            "https://app.example.com",
            "HTTPS://App.Example.com",
            "http://localhost:3000",
            "http://localhost:4000",
        ] {
            let (st, _, _) = call_raw(&state, with_origin(origin), PING).await;
            assert_eq!(st, StatusCode::OK, "{origin}");
        }
        for origin in [
            "http://mcp.example.com",
            "https://mcp.example.com:8443",
            "https://app.example.com:8443",
            "http://app.example.com",
            "https://other.example.com",
            "null",
        ] {
            let (st, _, text) = call_raw(&state, with_origin(origin), PING).await;
            assert_eq!(
                (st, text.as_str()),
                (StatusCode::FORBIDDEN, NOT_ALLOWED),
                "{origin}"
            );
        }
        // With none configured, the public address is a stranger like any other.
        let (open, _rs2) = build_state("").await;
        let (st, _, _) = call_raw(&open, with_origin("https://mcp.example.com"), PING).await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }

    /// A tool call from a foreign page changes nothing on disk; the same call with
    /// no `Origin`, or from this computer, does its work.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_foreign_tool_call_leaves_no_file_behind() {
        let (state, _rs) = build_state("").await;
        let write = |path: &std::path::Path| {
            tools_call(
                "file_write",
                json!({"path": path.to_string_lossy(), "content": "from a page"}),
            )
        };

        let foreign = tmp_file("origin-foreign", "txt");
        let _ = std::fs::remove_file(&foreign);
        for origin in [
            "https://evil.example",
            "null",
            "http://localhost.evil.example",
        ] {
            let (st, _, text) = call_raw(&state, with_origin(origin), &write(&foreign)).await;
            assert_eq!(
                (st, text.as_str()),
                (StatusCode::FORBIDDEN, NOT_ALLOWED),
                "{origin}"
            );
            assert!(!foreign.exists(), "{origin}: the file was written");
        }
        // Not a write that was refused later, but one that was never read: a delete
        // and an overwrite of a file that exists stay undone too.
        std::fs::write(&foreign, "kept").unwrap();
        let (st, _, _) = call_raw(
            &state,
            with_origin("https://evil.example"),
            &tools_call("file_delete", json!({"path": foreign.to_string_lossy()})),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        let (st, _, _) = call_raw(
            &state,
            with_origin("https://evil.example"),
            &tools_call(
                "file_write",
                json!({"path": foreign.to_string_lossy(), "content": "x", "overwrite": true}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(std::fs::read_to_string(&foreign).unwrap(), "kept");
        let _ = std::fs::remove_file(&foreign);

        // No `Origin`, and an origin from this computer: the call is made.
        let served = tmp_file("origin-served", "txt");
        for headers in [HeaderMap::new(), with_origin("http://localhost:3000")] {
            let _ = std::fs::remove_file(&served);
            let (st, _, text) = call_raw(&state, headers, &write(&served)).await;
            assert_eq!(st, StatusCode::OK, "{text}");
            assert_eq!(std::fs::read_to_string(&served).unwrap(), "from a page");
        }
        let _ = std::fs::remove_file(&served);
    }

    /// A page served from this computer (a downloaded page behind a small local web
    /// server, a development server) is a loopback origin, and a browser sends a
    /// `text/plain` or form body from it without asking anyone: only
    /// `application/json` needs a preflight, which this server never grants
    /// (`OPTIONS /mcp` is 405). So a request that has an `Origin` must also say that
    /// its body is JSON, as JSON; one that has no `Origin` is not looked at.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_request_with_an_origin_must_say_its_body_is_json() {
        let (mut state, _rs) = build_state("").await;
        state.allowed_origins = std::sync::Arc::new(AllowedOrigins::new(
            Some("https://mcp.example.com"),
            &["https://app.example.com".to_string()],
        ));
        let target = tmp_file("origin-type", "txt");
        let write = tools_call(
            "file_write",
            json!({"path": target.to_string_lossy(), "content": "from a page", "overwrite": true}),
        );
        let wrong: [Option<&str>; 13] = [
            Some("text/plain"),
            Some("text/plain;charset=UTF-8"),
            Some("TEXT/PLAIN"),
            None,
            Some(""),
            Some("application/x-www-form-urlencoded"),
            Some("multipart/form-data; boundary=x"),
            // Look-alikes of the one media type that is allowed.
            Some("application/jsonx"),
            Some("application/json5"),
            Some("application/problem+json"),
            Some("text/json"),
            Some("application/json, text/plain"),
            Some("xapplication/json"),
        ];
        let right = [
            "application/json",
            "application/json; charset=utf-8",
            "application/json;charset=utf-8",
            "application/json ; charset=utf-8",
            "Application/JSON",
            "APPLICATION/JSON; CHARSET=UTF-8",
        ];
        for origin in [
            "http://localhost:3000",
            "http://127.0.0.1:8787",
            "https://localhost",
            "http://[::1]:8787",
            // The public address and a listed origin are held to it too.
            "https://mcp.example.com",
            "https://app.example.com",
        ] {
            for content_type in wrong {
                let _ = std::fs::remove_file(&target);
                let headers = with_origin_and_type(origin, content_type);
                let (st, ct, text) = call_raw(&state, headers, &write).await;
                assert_eq!(
                    (st, ct.as_deref(), text.as_str()),
                    (StatusCode::FORBIDDEN, Some("text/plain"), NOT_ALLOWED),
                    "{origin} / {content_type:?}"
                );
                assert!(!target.exists(), "{origin} / {content_type:?}: written");
            }
            for content_type in right {
                let _ = std::fs::remove_file(&target);
                let headers = with_origin_and_type(origin, Some(content_type));
                let (st, _, text) = call_raw(&state, headers, &write).await;
                assert_eq!(st, StatusCode::OK, "{origin} / {content_type}: {text}");
                assert_eq!(
                    std::fs::read_to_string(&target).unwrap(),
                    "from a page",
                    "{origin} / {content_type}"
                );
            }
            // Two `Content-Type` headers: every one of them must be JSON.
            let mut two = with_origin(origin);
            two.append("content-type", "text/plain".parse().unwrap());
            let _ = std::fs::remove_file(&target);
            let (st, _, text) = call_raw(&state, two, &write).await;
            assert_eq!((st, text.as_str()), (StatusCode::FORBIDDEN, NOT_ALLOWED));
            assert!(!target.exists());
            let mut two_json = with_origin(origin);
            two_json.append("content-type", "application/json".parse().unwrap());
            let (st, _, _) = call_raw(&state, two_json, PING).await;
            assert_eq!(st, StatusCode::OK, "{origin}");
        }
        // A foreign origin is refused whatever it says its body is.
        for content_type in [Some("application/json"), Some("text/plain"), None] {
            let (st, _, text) = call_raw(
                &state,
                with_origin_and_type("https://evil.example", content_type),
                PING,
            )
            .await;
            assert_eq!((st, text.as_str()), (StatusCode::FORBIDDEN, NOT_ALLOWED));
        }
        // No `Origin`: a program, not a web page. The body's type is not looked at.
        for content_type in [
            None,
            Some("text/plain"),
            Some("application/x-www-form-urlencoded"),
            Some("application/json"),
        ] {
            let _ = std::fs::remove_file(&target);
            let mut headers = HeaderMap::new();
            if let Some(t) = content_type {
                headers.insert("content-type", t.parse().unwrap());
            }
            let (st, _, text) = call_raw(&state, headers, &write).await;
            assert_eq!(st, StatusCode::OK, "{content_type:?}: {text}");
            assert!(target.exists(), "{content_type:?}");
        }
        let _ = std::fs::remove_file(&target);

        // Where a credential is asked for, neither is looked at: the token and a
        // foreign `Origin` with a form body are served.
        let (guarded, _rs2) = build_state("s3cret").await;
        let mut headers = with_origin_and_type("https://evil.example", Some("text/plain"));
        headers.insert("authorization", "Bearer s3cret".parse().unwrap());
        let (st, _, text) = call_raw(&guarded, headers, &write).await;
        assert_eq!(st, StatusCode::OK, "{text}");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "from a page");
        let _ = std::fs::remove_file(&target);
    }

    /// Where a request comes from is looked at first: before the version gate and
    /// before anything of the body is read.
    #[tokio::test(flavor = "multi_thread")]
    async fn where_a_request_comes_from_is_looked_at_before_the_version_gate() {
        let (state, _rs) = build_state("").await;
        let newer = |mut h: HeaderMap| {
            h.insert("mcp-protocol-version", "2026-07-28".parse().unwrap());
            h
        };
        for body in [
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"server/discover"}"#,
            "not json",
            "",
        ] {
            for headers in [
                with_origin("https://evil.example"),
                with_origin("null"),
                // From this computer, but not as JSON.
                with_origin_and_type("http://localhost:3000", Some("text/plain")),
                with_origin_and_type("http://localhost:3000", None),
            ] {
                let (st, ct, text) = call_raw(&state, newer(headers), body).await;
                assert_eq!(
                    (st, ct.as_deref(), text.as_str()),
                    (StatusCode::FORBIDDEN, Some("text/plain"), NOT_ALLOWED),
                    "{body}"
                );
            }
        }
        // A request that passes the origin check reaches the gate.
        let (st, _, text) = call_raw(
            &state,
            newer(with_origin("http://localhost:3000")),
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        )
        .await;
        assert_eq!((st, text.as_str()), (StatusCode::BAD_REQUEST, GATE_BODY));
        // Where a credential is asked for, `Origin` is not looked at, and the gate
        // still comes before the sign-in check.
        let (guarded, _rs2) = build_state("s3cret").await;
        let (st, _, text) = call_raw(
            &guarded,
            newer(with_origin("https://evil.example")),
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        )
        .await;
        assert_eq!((st, text.as_str()), (StatusCode::BAD_REQUEST, GATE_BODY));
    }

    /// The text of the version gate's answer, written out for the tests below.
    const GATE_BODY: &str = "Unsupported MCP protocol version. This server speaks 2025-11-25 and earlier and expects an initialize request.";

    /// A server that asks for sign-in: a full-mode guard with one provider and one
    /// person on the list.
    fn sign_in_guard() -> std::sync::Arc<crate::oauth::full::FullState> {
        let settings = crate::state::OAuthSettings {
            mode: "full".into(),
            issuer: "https://mcp.example.com".into(),
            providers: vec![crate::state::ProviderSettings {
                id: "idp".into(),
                kind: "oidc".into(),
                issuer: "https://idp.example.com".into(),
                client_id: "cid-at-idp".into(),
                client_secret: "fake-secret".into(),
                enabled: true,
                ..Default::default()
            }],
            identities: vec![crate::state::IdentityEntry {
                provider: "idp".into(),
                email: Some("me@example.com".into()),
                ..Default::default()
            }],
            ..Default::default()
        };
        let guard = std::sync::Arc::new(crate::oauth::full::FullState::new(
            &settings,
            crate::oauth::store::Store::in_memory(),
            std::sync::Arc::new(crate::oauth::policy::Policy::from_settings(&settings)),
        ));
        assert!(guard.misconfigured().is_none());
        guard
    }

    const INITIALIZE: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28"}}"#;
    const DISCOVER: &str = r#"{"jsonrpc":"2.0","id":1,"method":"server/discover"}"#;

    /// A client that speaks the newer revision and falls back to `initialize` may
    /// still send the newer header with it: the gate never refuses `initialize`,
    /// and `initialize` names a version the server speaks.
    #[tokio::test(flavor = "multi_thread")]
    async fn initialize_is_never_sent_away_by_the_version_gate() {
        let (state, _rs) = build_state("").await;
        for header in ["2026-07-28", "2099-12-31", "2025-11-26"] {
            // It asks for a version the server does not speak: the newest spoken.
            let (st, ct, text) = call_raw(&state, with_version(header), INITIALIZE).await;
            assert_eq!(st, StatusCode::OK, "{header}: {text}");
            assert_eq!(ct.as_deref(), Some("application/json"), "{header}");
            let v: Value = serde_json::from_str(&text).unwrap();
            assert_eq!(v["result"]["protocolVersion"], "2025-11-25", "{header}");
            assert!(v["result"]["capabilities"]["tools"].is_object());
            // No version asked for at all.
            let (st, _, text) = call_raw(
                &state,
                with_version(header),
                r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "{header}");
            let v: Value = serde_json::from_str(&text).unwrap();
            assert_eq!(v["result"]["protocolVersion"], "2025-11-25", "{header}");
            // One it speaks: that one.
            let (_, _, text) = call_raw(
                &state,
                with_version(header),
                r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
            )
            .await;
            let v: Value = serde_json::from_str(&text).unwrap();
            assert_eq!(v["result"]["protocolVersion"], "2025-06-18", "{header}");
        }
        // Every other method still gets the gate's answer.
        for body in [
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_allowed_directories","arguments":{}}}"#,
        ] {
            let (st, _, text) = call_raw(&state, with_version("2026-07-28"), body).await;
            assert_eq!((st, text.as_str()), (StatusCode::BAD_REQUEST, GATE_BODY));
        }
    }

    /// `server/discover` is the first request of the newer revision of the
    /// protocol. A client that speaks both ways must be sent back to `initialize`,
    /// so it gets the gate's answer, with the header or without it.
    #[tokio::test(flavor = "multi_thread")]
    async fn server_discover_always_gets_the_version_gates_answer() {
        let (state, _rs) = build_state("").await;
        let notification = r#"{"jsonrpc":"2.0","method":"server/discover","params":{}}"#;
        for headers in [
            HeaderMap::new(),
            with_version("2026-07-28"),
            with_version("2025-11-25"),
            with_version("2024-11-05"),
            with_version("latest"),
            with_version(""),
        ] {
            for body in [DISCOVER, notification] {
                let (st, ct, text) = call_raw(&state, headers.clone(), body).await;
                assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
                assert_eq!(ct.as_deref(), Some("text/plain"));
                assert_eq!(text, GATE_BODY);
                assert!(serde_json::from_str::<Value>(&text).is_err());
            }
        }
        // `tools/list` with the newer header still gets it; with no header it is served.
        let list = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
        let (st, _, text) = call_raw(&state, with_version("2026-07-28"), list).await;
        assert_eq!((st, text.as_str()), (StatusCode::BAD_REQUEST, GATE_BODY));
        let (st, _, _) = call_raw(&state, HeaderMap::new(), list).await;
        assert_eq!(st, StatusCode::OK);

        // Sign-in required and no token: `server/discover` gets the 400, and
        // `initialize` is told to sign in.
        let (mut signed, _rs2) = build_state("").await;
        signed.oauth_guard = Some(sign_in_guard());
        for headers in [HeaderMap::new(), with_version("2026-07-28")] {
            let (st, _, text) = call_raw(&signed, headers.clone(), DISCOVER).await;
            assert_eq!((st, text.as_str()), (StatusCode::BAD_REQUEST, GATE_BODY));
            let resp = mcp_handler(State(signed.clone()), headers.clone(), INITIALIZE.into()).await;
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
            assert!(resp.headers().contains_key(header::WWW_AUTHENTICATE));
        }
        let (st, _, text) = call_raw(&signed, with_version("2026-07-28"), list).await;
        assert_eq!((st, text.as_str()), (StatusCode::BAD_REQUEST, GATE_BODY));
        // A body that is no JSON is handled as before: the sign-in check first.
        let (st, _, _) = call_raw(&signed, HeaderMap::new(), "not json").await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);

        // The same with an access token.
        let (guarded, _rs3) = build_state("s3cret").await;
        let (st, _, text) = call_raw(&guarded, HeaderMap::new(), DISCOVER).await;
        assert_eq!((st, text.as_str()), (StatusCode::BAD_REQUEST, GATE_BODY));
        let (st, _, _) = call_raw(&guarded, with_version("2026-07-28"), INITIALIZE).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
        // With the token, `initialize` and the newer header are served.
        let mut with_token = with_version("2026-07-28");
        with_token.insert("authorization", "Bearer s3cret".parse().unwrap());
        let (st, _, text) = call_raw(&guarded, with_token, INITIALIZE).await;
        assert_eq!(st, StatusCode::OK, "{text}");
        let (st, v) = call(&guarded, Some("Bearer s3cret"), "not json").await;
        assert_eq!(
            (st, v["error"]["code"].clone()),
            (StatusCode::OK, json!(-32700))
        );
    }

    /// A request is a notification when it has no id, and `notifications/initialized`
    /// with an id is answered the same way, as before.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_notification_with_an_id_and_a_call_without_one() {
        let (state, _rs) = build_state("").await;
        let (st, _, text) = call_raw(
            &state,
            HeaderMap::new(),
            r#"{"jsonrpc":"2.0","id":5,"method":"notifications/initialized"}"#,
        )
        .await;
        assert_eq!(st, StatusCode::ACCEPTED);
        assert!(text.is_empty(), "{text}");

        // A `tools/call` with no id is a notification: 202, no body, and nothing is
        // called.
        let target = tmp_file("no-id", "txt");
        let _ = std::fs::remove_file(&target);
        let (st, _, text) = call_raw(
            &state,
            HeaderMap::new(),
            &json!({
                "jsonrpc": "2.0",
                "method": "tools/call",
                "params": {"name": "file_write",
                           "arguments": {"path": target.to_string_lossy(), "content": "x"}}
            })
            .to_string(),
        )
        .await;
        assert_eq!(st, StatusCode::ACCEPTED);
        assert!(text.is_empty(), "{text}");
        assert!(!target.exists(), "a call without an id was made");
        // The same call with an id is made.
        let (st, _, _) = call_raw(
            &state,
            HeaderMap::new(),
            &tools_call(
                "file_write",
                json!({"path": target.to_string_lossy(), "content": "x"}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(target.exists());
        let _ = std::fs::remove_file(&target);
    }

    /// A browser leaves the default port out of `Origin`, so an entry written with
    /// it must be the same origin as the one without it, in both directions; a port
    /// that is not the scheme's default stays a port of its own.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_default_port_is_the_same_origin() {
        let (mut state, _rs) = build_state("").await;
        state.allowed_origins = std::sync::Arc::new(AllowedOrigins::new(
            Some("https://mcp.example.com:443"),
            &[
                "https://app.example.com:443".to_string(),
                "http://plain.example.com:80".to_string(),
                "https://other.example.com".to_string(),
                "http://third.example.com".to_string(),
                "https://odd.example.com:80".to_string(),
                "http://odd2.example.com:443".to_string(),
            ],
        ));
        for yes in [
            // An entry or an issuer with the default port, a browser's `Origin` without.
            "https://mcp.example.com",
            "https://app.example.com",
            "http://plain.example.com",
            // And a header that has the default port, for an entry without it.
            "https://mcp.example.com:443",
            "https://app.example.com:443",
            "http://plain.example.com:80",
            "https://other.example.com:443",
            "https://other.example.com",
            "http://third.example.com:80",
            "http://third.example.com",
            // A port that is not the scheme's default is a port of its own.
            "https://odd.example.com:80",
            "http://odd2.example.com:443",
        ] {
            let (st, _, text) = call_raw(&state, with_origin(yes), PING).await;
            assert_eq!(st, StatusCode::OK, "{yes}: {text}");
        }
        for no in [
            "https://odd.example.com",
            "https://odd.example.com:443",
            "http://odd2.example.com",
            "http://odd2.example.com:80",
            // The default port of the other scheme is not the default here.
            "http://app.example.com:443",
            "https://plain.example.com:80",
            "http://mcp.example.com:80",
            "https://other.example.com:80",
            "https://other.example.com:8443",
        ] {
            let (st, _, text) = call_raw(&state, with_origin(no), PING).await;
            assert_eq!(
                (st, text.as_str()),
                (StatusCode::FORBIDDEN, NOT_ALLOWED),
                "{no}"
            );
        }
        let extra = ["https://app.example.com:443".to_string()];
        assert!(origin_allowed("https://app.example.com", None, &extra));
        assert!(origin_allowed(
            "https://mcp.example.com",
            Some("https://mcp.example.com:443"),
            &[]
        ));
        assert!(!origin_allowed("https://app.example.com:80", None, &extra));
    }

    /// The word before the token in `Authorization` is not case-sensitive in HTTP.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_scheme_word_of_the_authorization_header_is_not_case_sensitive() {
        let (state, _rs) = build_state("s3cret").await;
        let list = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
        for word in ["Bearer", "bearer", "BEARER", "bEaReR"] {
            let (st, v) = call(&state, Some(&format!("{word} s3cret")), list).await;
            assert_eq!(st, StatusCode::OK, "{word}");
            assert!(v["result"]["tools"].is_array(), "{word}");
            let (st, _) = call(&state, Some(&format!("{word} nope")), list).await;
            assert_eq!(st, StatusCode::UNAUTHORIZED, "{word}");
        }
        // The rest is as before: exactly one space, and the token as it is.
        for odd in [
            "Bearer  s3cret",
            "Bearer s3cret ",
            "Bearer S3CRET",
            "Bearers3cret",
            "Basic s3cret",
            "Token s3cret",
            "s3cret",
            "bearer",
            "",
        ] {
            let (st, _) = call(&state, Some(odd), list).await;
            assert_eq!(st, StatusCode::UNAUTHORIZED, "{odd:?}");
        }
        // Next to sign-in, the access token is still accepted in any letter case.
        let (mut signed, _rs2) = build_state("static-secret").await;
        signed.oauth_guard = Some(sign_in_guard());
        for word in ["Bearer", "bearer", "BEARER"] {
            let (st, _) = call(&signed, Some(&format!("{word} static-secret")), list).await;
            assert_eq!(st, StatusCode::OK, "{word}");
            let (st, _) = call(&signed, Some(&format!("{word} nope")), list).await;
            assert_eq!(st, StatusCode::UNAUTHORIZED, "{word}");
        }
    }

    /// With an access token the server asks for a credential, and `Origin` is not
    /// looked at: the token and a foreign `Origin` are served; no token is 401, as
    /// before, never 403.
    #[tokio::test(flavor = "multi_thread")]
    async fn with_an_access_token_origin_is_not_looked_at() {
        let (state, _rs) = build_state("s3cret").await;
        let path = tmp_file("origin-token", "txt");
        let _ = std::fs::remove_file(&path);
        let write = tools_call(
            "file_write",
            json!({"path": path.to_string_lossy(), "content": "with the token"}),
        );
        let mut headers = with_origin("https://evil.example");
        headers.insert("authorization", "Bearer s3cret".parse().unwrap());
        let (st, _, text) = call_raw(&state, headers, &write).await;
        assert_eq!(st, StatusCode::OK, "{text}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "with the token");
        let _ = std::fs::remove_file(&path);

        for origin in ["https://evil.example", "null", "http://localhost:3000"] {
            let (st, _, text) = call_raw(&state, with_origin(origin), &write).await;
            assert_eq!(st, StatusCode::UNAUTHORIZED, "{origin}");
            assert_eq!(text, "Missing or invalid bearer token");
            let mut wrong = with_origin(origin);
            wrong.insert("authorization", "Bearer nope".parse().unwrap());
            let (st, _, _) = call_raw(&state, wrong, &write).await;
            assert_eq!(st, StatusCode::UNAUTHORIZED, "{origin}");
        }
        assert!(!path.exists());
        // An origin that is not even text makes no difference either.
        let mut odd = HeaderMap::new();
        odd.insert(
            "origin",
            axum::http::HeaderValue::from_bytes(&[0xe2, 0x80, 0x93]).unwrap(),
        );
        odd.insert("authorization", "Bearer s3cret".parse().unwrap());
        let (st, _, _) = call_raw(&state, odd, PING).await;
        assert_eq!(st, StatusCode::OK);
    }

    /// With sign-in required the server asks for a credential too: a signed-in token
    /// and a foreign `Origin` are served; without the token it is 401 as before. An
    /// empty static token does not open `/mcp`, with or without an `Origin`.
    #[tokio::test(flavor = "multi_thread")]
    async fn with_sign_in_required_origin_is_not_looked_at() {
        let settings = crate::state::OAuthSettings {
            mode: "full".into(),
            issuer: "https://mcp.example.com".into(),
            providers: vec![crate::state::ProviderSettings {
                id: "idp".into(),
                kind: "oidc".into(),
                issuer: "https://idp.example.com".into(),
                client_id: "cid-at-idp".into(),
                client_secret: "fake-secret".into(),
                enabled: true,
                ..Default::default()
            }],
            identities: vec![crate::state::IdentityEntry {
                provider: "idp".into(),
                email: Some("me@example.com".into()),
                ..Default::default()
            }],
            ..Default::default()
        };
        let guard = std::sync::Arc::new(crate::oauth::full::FullState::new(
            &settings,
            crate::oauth::store::Store::in_memory(),
            std::sync::Arc::new(crate::oauth::policy::Policy::from_settings(&settings)),
        ));
        assert!(guard.misconfigured().is_none());
        let (cid, _) = guard
            .store
            .register_client(
                vec!["http://127.0.0.1/cb".into()],
                "App".into(),
                "none".into(),
            )
            .unwrap();
        let who = crate::oauth::store::TokenIdentity {
            pid: "idp".into(),
            uiss: "https://idp.example.com".into(),
            sub: "sub-me".into(),
            email: "me@example.com".into(),
        };
        let token = guard
            .store
            .issue_tokens(
                &who,
                &cid,
                "http://127.0.0.1/cb",
                "https://mcp.example.com/mcp",
                None,
                guard.store.epoch(),
            )
            .unwrap()
            .access_token;

        let (mut state, _rs) = build_state("").await;
        state.oauth_guard = Some(guard);
        let path = tmp_file("origin-signin", "txt");
        let _ = std::fs::remove_file(&path);
        let write = tools_call(
            "file_write",
            json!({"path": path.to_string_lossy(), "content": "signed in"}),
        );
        for origin in ["https://evil.example", "null", "http://localhost:3000"] {
            let _ = std::fs::remove_file(&path);
            let mut headers = with_origin(origin);
            headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
            let (st, _, text) = call_raw(&state, headers, &write).await;
            assert_eq!(st, StatusCode::OK, "{origin}: {text}");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), "signed in");

            let _ = std::fs::remove_file(&path);
            let resp = mcp_handler(State(state.clone()), with_origin(origin), write.clone()).await;
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{origin}");
            assert!(resp.headers().contains_key(header::WWW_AUTHENTICATE));
            assert!(!path.exists());
        }
        let _ = std::fs::remove_file(&path);
    }

    /// The access log line names the `Origin` of a request (`-` when it has none),
    /// cut like the other headers, and so shows an operator what was turned away.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_access_log_line_has_the_origin() {
        use std::io::Write;
        use tower::ServiceExt;

        #[derive(Clone, Default)]
        struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl Write for Captured {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let (state, _rs) = build_state("").await;
        let app = axum::Router::new()
            .route("/mcp", axum::routing::post(mcp_handler))
            .with_state(state)
            .layer(axum::middleware::from_fn(access_log));
        let captured = Captured::default();
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let send = |origin: Option<String>| {
            let app = app.clone();
            async move {
                let mut req = axum::http::Request::builder().method("POST").uri("/mcp");
                if let Some(o) = origin {
                    req = req.header("origin", o);
                }
                app.oneshot(req.body(axum::body::Body::from(PING)).unwrap())
                    .await
                    .unwrap()
                    .status()
            }
        };
        assert_eq!(send(None).await, StatusCode::OK);
        assert_eq!(
            send(Some("https://evil.example".into())).await,
            StatusCode::FORBIDDEN
        );
        let long = format!("https://{}.example", "a".repeat(300));
        assert_eq!(send(Some(long)).await, StatusCode::FORBIDDEN);

        let log = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
        let lines: Vec<&str> = log.lines().filter(|l| l.contains("http request")).collect();
        assert_eq!(lines.len(), 3, "{log}");
        assert!(
            lines[0].contains("origin=\"-\"") && lines[0].contains("status=200"),
            "{}",
            lines[0]
        );
        assert!(
            lines[1].contains("origin=\"https://evil.example\"") && lines[1].contains("status=403"),
            "{}",
            lines[1]
        );
        // Cut to 200 characters, like the other headers.
        let cut = format!("origin=\"https://{}\"", "a".repeat(192));
        assert!(lines[2].contains(&cut), "{}", lines[2]);
        assert!(!lines[2].contains(&"a".repeat(193)), "{}", lines[2]);
    }

    /// The fields that the four free-form parameters announce are the fields their
    /// tools read: a call that uses each announced field, with a value of the
    /// announced type, does what the field is for. (The `value` of a JSON operation
    /// is any JSON value; it has no entry among the announced fields.)
    #[tokio::test(flavor = "multi_thread")]
    async fn the_announced_fields_are_the_ones_the_tools_read() {
        use std::collections::BTreeSet;

        let (state, _rs) = build_state("").await;
        let (_st, listed) = call(
            &state,
            None,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        )
        .await;
        let tools = listed["result"]["tools"].as_array().unwrap();
        let announced = |tool: &str, param: &str, item: bool| -> BTreeSet<String> {
            let t = tools.iter().find(|t| t["name"] == tool).unwrap();
            let schema = &t["inputSchema"]["properties"][param];
            let schema = if item { &schema["items"] } else { schema };
            schema["properties"]
                .as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect()
        };
        let keys = |objects: &[&Value]| -> BTreeSet<String> {
            objects
                .iter()
                .flat_map(|o| o.as_object().unwrap().keys().cloned())
                .collect()
        };

        let file = tmp_file("announced", "txt");
        let path = file.to_string_lossy().to_string();
        let run = |tool: &'static str, args: Value| {
            let state = state.clone();
            async move { call(&state, None, &tools_call(tool, args)).await.1 }
        };

        // file_insert.anchor: the four ways to name a place.
        let anchors = [
            (json!({"line": 1}), "a\nX\nb\nc\n"),
            (json!({"before": "b"}), "a\nX\nb\nc\n"),
            (json!({"after": "b"}), "a\nb\nX\nc\n"),
            (json!({"position": "start"}), "X\na\nb\nc\n"),
            (json!({"position": "end"}), "a\nb\nc\nX\n"),
        ];
        for (anchor, expected) in &anchors {
            std::fs::write(&file, "a\nb\nc\n").unwrap();
            let v = run(
                "file_insert",
                json!({"path": path, "content": "X", "anchor": anchor}),
            )
            .await;
            assert!(v.get("error").is_none(), "{anchor}: {v}");
            assert_eq!(
                std::fs::read_to_string(&file).unwrap(),
                *expected,
                "{anchor}"
            );
        }
        let used = keys(&anchors.iter().map(|(a, _)| a).collect::<Vec<_>>());
        assert_eq!(announced("file_insert", "anchor", false), used);
        assert!(used.contains("line") && used.contains("position"));

        // file_batch_edit.edits: every op, and the nested anchor of an insert.
        let base = "one\ntwo\nthree\nfour\n";
        let edits = [
            (
                json!({"op": "replace", "find": "t.o", "replace": "2", "is_regex": true}),
                "one\n2\nthree\nfour\n",
            ),
            (
                json!({"op": "replace", "find": "o", "replace": "0", "is_regex": false,
                       "occurrence": "last"}),
                "one\ntwo\nthree\nf0ur\n",
            ),
            (
                json!({"op": "insert", "anchor": {"line": 2}, "content": "X"}),
                "one\nX\ntwo\nthree\nfour\n",
            ),
            (
                json!({"op": "insert", "anchor": {"before": "three"}, "content": "X"}),
                "one\ntwo\nX\nthree\nfour\n",
            ),
            (
                json!({"op": "insert", "anchor": {"after": "three"}, "content": "X"}),
                "one\ntwo\nthree\nX\nfour\n",
            ),
            (
                json!({"op": "insert", "anchor": {"position": "end"}, "content": "X"}),
                "one\ntwo\nthree\nfour\nX\n",
            ),
            (
                json!({"op": "patch_lines", "start_line": 2, "end_line": 3, "content": "mid"}),
                "one\nmid\nfour\n",
            ),
            (
                json!({"op": "delete_lines", "start_line": 2, "end_line": 3}),
                "one\nfour\n",
            ),
        ];
        for (edit, expected) in &edits {
            std::fs::write(&file, base).unwrap();
            let v = run("file_batch_edit", json!({"path": path, "edits": [edit]})).await;
            assert!(v.get("error").is_none(), "{edit}: {v}");
            assert_eq!(std::fs::read_to_string(&file).unwrap(), *expected, "{edit}");
        }
        let used = keys(&edits.iter().map(|(e, _)| e).collect::<Vec<_>>());
        assert_eq!(announced("file_batch_edit", "edits", true), used);
        // The anchor inside an `insert` edit announces the same four places.
        let inner = keys(
            &edits
                .iter()
                .filter_map(|(e, _)| e.get("anchor"))
                .collect::<Vec<_>>(),
        );
        let nested: BTreeSet<String> = tools
            .iter()
            .find(|t| t["name"] == "file_batch_edit")
            .unwrap()["inputSchema"]["properties"]["edits"]["items"]["properties"]["anchor"]
            ["properties"]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        assert_eq!(nested, inner);
        assert_eq!(nested, announced("file_insert", "anchor", false));

        // edit_file.edits: the pairs.
        let pair = json!({"oldText": "two", "newText": "2"});
        std::fs::write(&file, "one\ntwo\n").unwrap();
        let v = run("edit_file", json!({"path": path, "edits": [pair]})).await;
        assert!(v.get("error").is_none(), "{v}");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "one\n2\n");
        assert_eq!(announced("edit_file", "edits", true), keys(&[&pair]));

        // json_mutate.operations: `value` may be any JSON value.
        let json_file = tmp_file("announced", "json");
        let json_path = json_file.to_string_lossy().to_string();
        let operations = [
            (
                json!({"op": "set", "query": "$.a", "value": {"x": [true, null, 1.5]}}),
                json!({"a": {"x": [true, null, 1.5]}, "list": [1, 2]}),
            ),
            (
                json!({"op": "set", "query": "$.a", "value": "text"}),
                json!({"a": "text", "list": [1, 2]}),
            ),
            (
                json!({"op": "append", "query": "$.list", "value": [3]}),
                json!({"a": 1, "list": [1, 2, [3]]}),
            ),
            (
                json!({"op": "insert", "query": "$.list", "value": 9, "index": 1}),
                json!({"a": 1, "list": [1, 9, 2]}),
            ),
            (
                json!({"op": "delete", "query": "$.a"}),
                json!({"list": [1, 2]}),
            ),
        ];
        for (operation, expected) in &operations {
            std::fs::write(&json_file, r#"{"a":1,"list":[1,2]}"#).unwrap();
            let v = run(
                "json_mutate",
                json!({"path": json_path, "operations": [operation]}),
            )
            .await;
            assert!(v.get("error").is_none(), "{operation}: {v}");
            let after: Value =
                serde_json::from_str(&std::fs::read_to_string(&json_file).unwrap()).unwrap();
            assert_eq!(&after, expected, "{operation}");
        }
        // Everything the operations use is announced, but `value`.
        let mut used = keys(&operations.iter().map(|(o, _)| o).collect::<Vec<_>>());
        assert!(used.remove("value"));
        assert_eq!(announced("json_mutate", "operations", true), used);

        let _ = std::fs::remove_file(&file);
        let _ = std::fs::remove_file(&json_file);
    }

    /// Point 8, inside objects and lists: a whole number, a flag or a list that a
    /// client sends in another form INSIDE `anchor`, `edits` or `operations` is read
    /// as the tool list announced it. Before this, such a number was read by the
    /// tool as missing: `json_mutate` inserted at place 0 and reported success.
    #[tokio::test(flavor = "multi_thread")]
    async fn numbers_flags_and_lists_inside_objects_and_lists_are_accepted() {
        let (state, _rs) = build_state("").await;
        let file = tmp_file("nested", "txt");
        let path = file.to_string_lossy().to_string();
        let run = |tool: &'static str, args: Value| {
            let state = state.clone();
            async move { call(&state, None, &tools_call(tool, args)).await.1 }
        };

        // json_mutate: `index` of an insert as `1.0` and as `"1"` is place 1.
        let json_file = tmp_file("nested", "json");
        let json_path = json_file.to_string_lossy().to_string();
        let json_after = || -> Value {
            serde_json::from_str(&std::fs::read_to_string(&json_file).unwrap()).unwrap()
        };
        for index in [json!(1), json!(1.0), json!("1"), json!(1e0)] {
            std::fs::write(&json_file, r#"{"list":[1,2]}"#).unwrap();
            let v = run(
                "json_mutate",
                json!({"path": json_path, "operations": [
                    {"op": "insert", "query": "$.list", "value": 9, "index": index}]}),
            )
            .await;
            assert!(v.get("error").is_none(), "{index}: {v}");
            assert_eq!(json_after(), json!({"list": [1, 9, 2]}), "index {index}");
        }
        // The whole list as text, with a float inside it, is read the same way.
        std::fs::write(&json_file, r#"{"list":[1,2]}"#).unwrap();
        let ops = serde_json::to_string(
            &json!([{"op": "insert", "query": "$.list", "value": 9, "index": 1.0}]),
        )
        .unwrap();
        run("json_mutate", json!({"path": json_path, "operations": ops})).await;
        assert_eq!(json_after(), json!({"list": [1, 9, 2]}));

        // A JSON operation's `value` is any JSON value and stays exactly as sent:
        // the text "5" stays text, `5.0` stays a float, a flag or a list as text
        // stays text, and nothing inside a value is changed.
        let kept = [
            json!("5"),
            json!(5.0),
            json!("true"),
            json!("[1,2]"),
            json!("{\"a\":1}"),
            json!(7),
            json!({"x": "7", "y": 3.0, "z": "true", "w": [1.0, "2"]}),
            json!([3.0, "4", false]),
            json!(null),
        ];
        for value in kept {
            std::fs::write(&json_file, r#"{"a":1,"list":[1,2]}"#).unwrap();
            let v = run(
                "json_mutate",
                json!({"path": json_path, "operations": [
                    {"op": "set", "query": "$.a", "value": value}]}),
            )
            .await;
            assert!(v.get("error").is_none(), "{value}: {v}");
            let after = json_after();
            assert_eq!(after["a"], value, "{value}");
            assert_eq!(after["a"].to_string(), value.to_string(), "{value}");
            // Appended and inserted values are kept the same way.
            std::fs::write(&json_file, r#"{"a":1,"list":[1,2]}"#).unwrap();
            run(
                "json_mutate",
                json!({"path": json_path, "operations": [
                    {"op": "append", "query": "$.list", "value": value}]}),
            )
            .await;
            assert_eq!(json_after()["list"][2].to_string(), value.to_string());
        }
        let _ = std::fs::remove_file(&json_file);

        // file_batch_edit: numbers in `anchor` and `start_line` / `end_line`.
        let base = "one\ntwo\nthree\nfour\n";
        let batch = |edit: Value| {
            let path = path.clone();
            async move { run("file_batch_edit", json!({"path": path, "edits": [edit]})).await }
        };
        let cases: Vec<(Value, &str)> = vec![
            (
                json!({"op": "insert", "anchor": {"line": 2.0}, "content": "X"}),
                "one\nX\ntwo\nthree\nfour\n",
            ),
            (
                json!({"op": "insert", "anchor": {"line": "2"}, "content": "X"}),
                "one\nX\ntwo\nthree\nfour\n",
            ),
            // The anchor as JSON text, with a number as text inside it.
            (
                json!({"op": "insert", "anchor": "{\"line\": 2}", "content": "X"}),
                "one\nX\ntwo\nthree\nfour\n",
            ),
            (
                json!({"op": "insert", "anchor": "{\"line\": 2.0}", "content": "X"}),
                "one\nX\ntwo\nthree\nfour\n",
            ),
            (
                json!({"op": "insert", "anchor": "{\"after\": \"three\"}", "content": "X"}),
                "one\ntwo\nthree\nX\nfour\n",
            ),
            (
                json!({"op": "patch_lines", "start_line": "2", "end_line": 3.0, "content": "mid"}),
                "one\nmid\nfour\n",
            ),
            (
                json!({"op": "patch_lines", "start_line": 2.0, "end_line": "3", "content": "mid"}),
                "one\nmid\nfour\n",
            ),
            (
                json!({"op": "delete_lines", "start_line": "2", "end_line": 3.0}),
                "one\nfour\n",
            ),
            // A flag as text inside an edit.
            (
                json!({"op": "replace", "find": "t.o", "replace": "2", "is_regex": "true"}),
                "one\n2\nthree\nfour\n",
            ),
            (
                json!({"op": "replace", "find": "t.o", "replace": "2", "is_regex": "FALSE"}),
                base,
            ),
            // Text fields that read like a number or a flag stay text.
            (
                json!({"op": "replace", "find": "two", "replace": "123"}),
                "one\n123\nthree\nfour\n",
            ),
            (
                json!({"op": "replace", "find": "two", "replace": "true"}),
                "one\ntrue\nthree\nfour\n",
            ),
            (
                json!({"op": "replace", "find": "two", "replace": "3.0"}),
                "one\n3.0\nthree\nfour\n",
            ),
            (
                json!({"op": "insert", "anchor": {"line": 1}, "content": "7"}),
                "7\none\ntwo\nthree\nfour\n",
            ),
            (
                json!({"op": "insert", "anchor": {"before": "two"}, "content": "[1]"}),
                "one\n[1]\ntwo\nthree\nfour\n",
            ),
        ];
        for (edit, expected) in &cases {
            std::fs::write(&file, base).unwrap();
            let v = batch(edit.clone()).await;
            assert!(v.get("error").is_none(), "{edit}: {v}");
            assert_eq!(std::fs::read_to_string(&file).unwrap(), *expected, "{edit}");
        }
        // The whole list of edits as text, with numbers as text inside.
        std::fs::write(&file, base).unwrap();
        let edits = serde_json::to_string(&json!([
            {"op": "patch_lines", "start_line": 1, "end_line": 1, "content": "ONE"},
            {"op": "delete_lines", "start_line": 4.0, "end_line": 4.0}
        ]))
        .unwrap();
        run("file_batch_edit", json!({"path": path, "edits": edits})).await;
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "ONE\ntwo\nthree\n");

        // file_insert: the anchor's number as `3.0` and as text is the same as `3`
        // (a line anchor of `file_insert` puts the text after that line).
        for anchor in [
            json!({"line": 3}),
            json!({"line": 3.0}),
            json!({"line": "3"}),
            json!("{\"line\": 3.0}"),
        ] {
            std::fs::write(&file, base).unwrap();
            let v = run(
                "file_insert",
                json!({"path": path, "content": "X", "anchor": anchor}),
            )
            .await;
            assert!(v.get("error").is_none(), "{anchor}: {v}");
            assert_eq!(
                std::fs::read_to_string(&file).unwrap(),
                "one\ntwo\nthree\nX\nfour\n",
                "{anchor}"
            );
        }
        // A text anchor that names text stays text.
        std::fs::write(&file, "one\n2\nthree\n").unwrap();
        run(
            "file_insert",
            json!({"path": path, "content": "X", "anchor": {"before": "2"}}),
        )
        .await;
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            "one\nX\n2\nthree\n"
        );

        // edit_file: the pairs are text, whatever they read like.
        std::fs::write(&file, "one\ntwo\nthree\n").unwrap();
        let v = run(
            "edit_file",
            json!({"path": path, "edits": [
                {"oldText": "two", "newText": "123"},
                {"oldText": "three", "newText": "true"}]}),
        )
        .await;
        assert!(v.get("error").is_none(), "{v}");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "one\n123\ntrue\n");
        let _ = std::fs::remove_file(&file);
    }
}
