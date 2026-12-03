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

use crate::server;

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
}

/// Data-plane access log (middleware on the `/mcp` + `/health` router). One
/// `target: "access"` line per HTTP request with ONLY request metadata: method,
/// path, status, latency, client IP (`CF-Connecting-IP`, set by the tunnel),
/// user-agent, `Accept`, `MCP-Protocol-Version`, and whether an `Authorization`
/// header was present (never its value). No bodies, query strings, or arguments.
/// Exists so connector failures (e.g. OAuth discovery probes 404ing) are visible
/// by path instead of only as cloudflared status-code counts.
pub async fn access_log(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let start = std::time::Instant::now();
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    // Extract owned copies in a block so no borrow of `req` (whose body is
    // `!Sync`) lives across the `.await` — the future must stay `Send`.
    let (client_ip, user_agent, accept, protocol_version, has_auth) = {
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
    match auth_header.and_then(|v| v.strip_prefix("Bearer ")) {
        Some(token) => constant_time_eq(token.as_bytes(), configured_token.as_bytes()),
        None => false,
    }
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

/// Stateless JSON-RPC-over-HTTP entry point for `/mcp`.
pub async fn mcp_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: String,
) -> Response {
    // Auth is checked inline (not via middleware) to avoid the axum state-type
    // conflict between a `State<String>` middleware and a `State<AppState>` route.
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

    let request: Value = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => return json_rpc_error(None, -32700, &format!("Parse error: {e}")),
    };

    let id = request.get("id").cloned();
    let method = request.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let params = request.get("params").cloned().unwrap_or(Value::Null);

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

    match method {
        "initialize" => handle_initialize(&state, id, &params),
        "notifications/initialized" => (StatusCode::ACCEPTED, "").into_response(),
        "tools/list" => handle_list_tools(&state, id).await,
        "tools/call" => handle_call_tool(&state, id, params).await,
        other => json_rpc_error(id, -32601, &format!("Method not found: {other}")),
    }
}

/// `initialize` — `get_info()` (= `InitializeResult`) needs no context.
///
/// We echo the client's requested `protocolVersion` when present. The MCP spec
/// says the server responds with the same version it will use, and the rmcp
/// `serve()` path (used by the old transport) negotiated this — a client pinned
/// to an older version may reject the server's newer default from `get_info()`.
fn handle_initialize(state: &AppState, id: Option<Value>, params: &Value) -> Response {
    let mut info = match serde_json::to_value(state.server.get_info()) {
        Ok(v) => v,
        Err(e) => return json_rpc_error(id, -32603, &format!("internal error: {e}")),
    };
    if let (Some(pv), Some(obj)) = (
        params.get("protocolVersion").and_then(|v| v.as_str()),
        info.as_object_mut(),
    ) {
        obj.insert("protocolVersion".to_string(), Value::String(pv.to_string()));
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
        assert!(!bearer_ok("secret", Some("secret"))); // missing "Bearer " scheme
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
}
