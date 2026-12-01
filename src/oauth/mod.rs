//! OAuth 2.1 authorization-server surface for the HTTP data plane.
//!
//! Three modes (`[server] oauth_mode`, overridable by the `surgicalfs-oauth.json`
//! sidecar the dashboard writes; restart required):
//! - `off` (default): no OAuth routes, discovery probes 404.
//! - `auto_approve` (this file): the Claude.ai connector validator insists on
//!   OAuth discovery + dynamic client registration even for open servers
//!   (anthropics/claude-ai-mcp #1202), so this serves that surface and approves
//!   every authorization WITHOUT a login. `/mcp` does not check the tokens — NOT
//!   an auth boundary; the edge IP allowlist stays the boundary.
//! - `full` (`full.rs` + `store.rs`): real OAuth — `/authorize` requires Google
//!   sign-in by an allowlisted account, and `/mcp` requires a valid access token.
//!
//! Shared hardening (both modes): PKCE S256 required, single-use 5-minute codes,
//! exact `redirect_uri` match between `/authorize` and `/token`, and redirect URIs
//! limited to Claude's exact callbacks (`CLAUDE_CALLBACKS`) or a strictly parsed
//! loopback authority — `/authorize` can never act as an open redirector.
//!
//! Auto-approve endpoints (all on the public data plane, beside `/mcp`):
//! - `GET /.well-known/oauth-protected-resource[/mcp]` — RFC 9728 metadata
//! - `GET /.well-known/oauth-authorization-server` — RFC 8414 metadata
//! - `POST /register` — RFC 7591 dynamic client registration (stateless)
//! - `GET /authorize` — auto-approves; 302 back to `redirect_uri` with a code
//! - `POST /token` — `authorization_code` (PKCE-verified) and `refresh_token`

pub mod full;
pub mod store;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::{
    extract::{Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Form, Json, Router,
};
use serde_json::{json, Value};

/// Authorization codes expire after this long (RFC 6749 recommends ≤10 min).
const CODE_TTL: Duration = Duration::from_secs(300);
/// Advertised access-token lifetime. The stub does not enforce it.
const ACCESS_TOKEN_TTL_SECS: u64 = 3600;
/// Upper bound on outstanding (unredeemed, unexpired) codes — memory guard.
const MAX_PENDING_CODES: usize = 1000;
/// Scope advertised and granted.
const SCOPE: &str = "mcp";
/// Max request body for `/register` and `/token` (client metadata / token form).
const MAX_BODY_BYTES: usize = 16 * 1024;
/// Max accepted `redirect_uri` length (bounds per-code memory).
const MAX_REDIRECT_URI_LEN: usize = 512;
/// The ONLY non-loopback redirect URIs accepted: Claude's connector callbacks.
const CLAUDE_CALLBACKS: &[&str] = &[
    "https://claude.ai/api/mcp/auth_callback",
    "https://claude.com/api/mcp/auth_callback",
];

/// Resolve the boot-time OAuth settings: the sidecar (if present and valid)
/// overrides `[server] oauth_mode` + `[oauth]`. Returns the settings and their
/// source (`"sidecar"` | `"config"`). A corrupt sidecar is logged by the caller
/// and ignored (TOML wins).
pub fn resolve_settings(
    toml_mode: &str,
    toml: &crate::config::OAuthConfig,
    sidecar: Option<crate::state::OAuthSettings>,
) -> (crate::state::OAuthSettings, &'static str) {
    match sidecar {
        Some(s) => (s, "sidecar"),
        None => (
            crate::state::OAuthSettings {
                mode: toml_mode.to_string(),
                issuer: toml.issuer.clone(),
                google_client_id: toml.google_client_id.clone(),
                google_client_secret: toml.google_client_secret.clone(),
                allowed_emails: toml.allowed_emails.clone(),
            },
            "config",
        ),
    }
}

/// What the running server booted with — read by the dashboard (`/admin/oauth`).
pub struct Runtime {
    pub settings: crate::state::OAuthSettings,
    pub source: &'static str,
    /// `Some` only in full mode (stats + "sign out all clients").
    pub full: Option<Arc<full::FullState>>,
}

struct PendingCode {
    redirect_uri: String,
    code_challenge: String,
    issued: Instant,
}

/// Router state: outstanding authorization codes (in-memory; a restart simply
/// invalidates in-flight authorizations, and the client retries).
#[derive(Clone, Default)]
pub struct OAuthState {
    codes: Arc<Mutex<HashMap<String, PendingCode>>>,
}

/// Build the OAuth router (state applied; merge into the data-plane router).
pub fn router() -> Router {
    Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(authorization_server_metadata),
        )
        .route("/register", post(register))
        .route("/authorize", get(authorize))
        .route("/token", post(token))
        .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(OAuthState::default())
}

/// CSPRNG token, URL-safe base64 without padding (same scheme as the ctl token).
fn random_token() -> String {
    crate::state::generate_ctl_token()
}

/// External base URL (`https://host`) as the client sees it. cloudflared keeps
/// the public `Host` (Cloudflare only routes Hosts in the zone). Client-settable
/// `X-Forwarded-*` headers are deliberately IGNORED: non-loopback is always
/// `https`, loopback is `http`. Metadata responses are `no-store`, so even a
/// spoofed `Host` can only shape the spoofer's own, uncached reply.
fn base_url(headers: &HeaderMap) -> String {
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("localhost");
    // Strip a trailing numeric `:port` to compare the bare hostname.
    let hostname = match host.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => host,
    };
    let is_loopback =
        hostname == "localhost" || hostname == "[::1]" || hostname.starts_with("127.");
    let proto = if is_loopback { "http" } else { "https" };
    format!("{proto}://{host}")
}

/// Bound attacker-controlled strings before logging them.
/// Control characters (CR/LF/ESC…) are replaced so a value can't forge log
/// lines or inject terminal escapes into the stderr text log.
fn truncate(s: &str) -> String {
    s.chars()
        .take(200)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

fn no_store_json(v: Value) -> Response {
    ([(header::CACHE_CONTROL, "no-store")], Json(v)).into_response()
}

fn oauth_error(status: StatusCode, error: &str, description: &str) -> Response {
    (
        status,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({ "error": error, "error_description": description })),
    )
        .into_response()
}

/// RFC 9728 protected-resource metadata.
async fn protected_resource_metadata(headers: HeaderMap) -> Response {
    let base = base_url(&headers);
    no_store_json(json!({
        "resource": format!("{base}/mcp"),
        "authorization_servers": [base],
        "bearer_methods_supported": ["header"],
        "scopes_supported": [SCOPE],
    }))
}

/// RFC 8414 authorization-server metadata.
async fn authorization_server_metadata(headers: HeaderMap) -> Response {
    let base = base_url(&headers);
    no_store_json(json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/authorize"),
        "token_endpoint": format!("{base}/token"),
        "registration_endpoint": format!("{base}/register"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
        "scopes_supported": [SCOPE],
    }))
}

/// Exact Claude callback, or a loopback `http://` URI (RFC 8252 §7.3 native
/// clients: any port/path). The loopback host must be followed by `:`, `/` or
/// the end of the string, so `http://localhost.evil.com`,
/// `http://127.0.0.1.evil.com` and `http://localhost@evil.com` are rejected.
/// No fragments, no other schemes, no other https hosts.
fn redirect_uri_allowed(uri: &str) -> bool {
    // Global character policy first: bounded, visible ASCII only (no whitespace,
    // control chars, or non-ASCII lookalikes), and none of the characters that
    // change how a URL's authority is parsed — `@` (userinfo: the real host is
    // whatever follows it, e.g. `http://localhost:@evil.com`), `\` (browsers
    // treat it as `/`), `%` (encoded variants of the above), `#` (fragment).
    if uri.is_empty()
        || uri.len() > MAX_REDIRECT_URI_LEN
        || !uri.bytes().all(|b| b.is_ascii_graphic())
        || uri.contains(['@', '\\', '%', '#'])
    {
        return false;
    }
    if CLAUDE_CALLBACKS.contains(&uri) {
        return true;
    }
    // Loopback (RFC 8252 §7.3): `http://<host>[:<port>][/<path>]` where the
    // authority is EXACTLY a loopback host plus an optional numeric port.
    let Some(rest) = uri.strip_prefix("http://") else {
        return false;
    };
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let host = match authority.rsplit_once(':') {
        // `[::1]` contains colons; only split on a colon that follows `]` or a
        // non-bracketed host.
        Some((h, port)) if !h.is_empty() && (h.ends_with(']') || !h.contains(':')) => {
            if port.is_empty() || port.len() > 5 || !port.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            h
        }
        _ => authority,
    };
    debug_assert!(path.is_empty() || path.starts_with('/'));
    matches!(host, "127.0.0.1" | "localhost" | "[::1]")
}

/// RFC 7591 dynamic client registration. Stateless: the client is not stored
/// (auto-approve accepts any `client_id`), we only validate and echo metadata.
async fn register(body: Option<Json<Value>>) -> Response {
    let Some(Json(req)) = body else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "expected a JSON client metadata document",
        );
    };
    let redirect_uris: Vec<String> = req
        .get("redirect_uris")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|u| u.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    if redirect_uris.is_empty() {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "redirect_uris is required",
        );
    }
    if let Some(bad) = redirect_uris.iter().find(|u| !redirect_uri_allowed(u)) {
        tracing::warn!(
            target: "oauth",
            redirect_uri = truncate(bad).as_str(),
            "registration rejected: redirect_uri not allowed"
        );
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "redirect_uri not allowed",
        );
    }
    let auth_method = req
        .get("token_endpoint_auth_method")
        .and_then(|v| v.as_str())
        .unwrap_or("none")
        .to_string();
    if !["none", "client_secret_post", "client_secret_basic"].contains(&auth_method.as_str()) {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            &format!("unsupported token_endpoint_auth_method: {auth_method}"),
        );
    }

    let client_id = random_token();
    let mut resp = json!({
        "client_id": client_id,
        "client_id_issued_at": chrono::Utc::now().timestamp(),
        "redirect_uris": redirect_uris,
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": auth_method,
    });
    if let Some(name) = req.get("client_name").and_then(|v| v.as_str()) {
        resp["client_name"] = json!(name);
    }
    if let Some(scope) = req.get("scope").and_then(|v| v.as_str()) {
        resp["scope"] = json!(scope);
    }
    if auth_method != "none" {
        resp["client_secret"] = json!(random_token());
        resp["client_secret_expires_at"] = json!(0);
    }
    tracing::info!(
        target: "oauth",
        client_name = truncate(req.get("client_name").and_then(|v| v.as_str()).unwrap_or("-")).as_str(),
        auth_method = auth_method.as_str(),
        "client registered"
    );
    (
        StatusCode::CREATED,
        [(header::CACHE_CONTROL, "no-store")],
        Json(resp),
    )
        .into_response()
}

/// Minimal RFC 3986 percent-encoding for a query-parameter value.
fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Append query parameters to a redirect URI (which may already carry a query).
fn redirect_with(redirect_uri: &str, params: &[(&str, &str)]) -> String {
    let mut url = redirect_uri.to_string();
    let mut sep = if url.contains('?') { '&' } else { '?' };
    for (k, v) in params {
        url.push(sep);
        url.push_str(k);
        url.push('=');
        url.push_str(&percent_encode(v));
        sep = '&';
    }
    url
}

/// Authorization endpoint — AUTO-APPROVE: no login, no consent screen.
async fn authorize(
    State(st): State<OAuthState>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let param = |k: &str| q.get(k).map(String::as_str).filter(|s| !s.is_empty());

    // Until redirect_uri is validated, errors go to the user agent (never redirect
    // to an unvalidated URI).
    let Some(redirect_uri) = param("redirect_uri") else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "redirect_uri is required",
        );
    };
    if !redirect_uri_allowed(redirect_uri) {
        tracing::warn!(
            target: "oauth",
            redirect_uri = truncate(redirect_uri).as_str(),
            "authorize rejected: redirect_uri not allowed"
        );
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "redirect_uri not allowed",
        );
    }
    if param("client_id").is_none() {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "client_id is required",
        );
    }
    let state_param = param("state");
    let redirect_error = |error: &str, desc: &str| -> Response {
        let mut p = vec![("error", error), ("error_description", desc)];
        if let Some(s) = state_param {
            p.push(("state", s));
        }
        (
            StatusCode::FOUND,
            [(header::LOCATION, redirect_with(redirect_uri, &p))],
        )
            .into_response()
    };
    if param("response_type") != Some("code") {
        return redirect_error(
            "unsupported_response_type",
            "only response_type=code is supported",
        );
    }
    let Some(code_challenge) = param("code_challenge") else {
        return redirect_error("invalid_request", "PKCE code_challenge is required");
    };
    // An S256 challenge is always BASE64URL-NOPAD(SHA-256) = exactly 43 chars of
    // the base64url alphabet; anything else can never verify, so don't store it.
    if code_challenge.len() != 43
        || !code_challenge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return redirect_error("invalid_request", "malformed code_challenge");
    }
    if param("code_challenge_method") != Some("S256") {
        return redirect_error("invalid_request", "code_challenge_method must be S256");
    }

    let code = random_token();
    {
        let mut codes = st.codes.lock().unwrap_or_else(|e| e.into_inner());
        codes.retain(|_, c| c.issued.elapsed() < CODE_TTL);
        if codes.len() >= MAX_PENDING_CODES {
            return redirect_error("temporarily_unavailable", "too many pending authorizations");
        }
        codes.insert(
            code.clone(),
            PendingCode {
                redirect_uri: redirect_uri.to_string(),
                code_challenge: code_challenge.to_string(),
                issued: Instant::now(),
            },
        );
    }
    tracing::info!(target: "oauth", redirect_uri = truncate(redirect_uri).as_str(), "authorization auto-approved");

    let mut p = vec![("code", code.as_str())];
    if let Some(s) = state_param {
        p.push(("state", s));
    }
    (
        StatusCode::FOUND,
        [(header::LOCATION, redirect_with(redirect_uri, &p))],
    )
        .into_response()
}

/// PKCE S256: BASE64URL-NOPAD(SHA256(verifier)) == challenge.
fn pkce_s256_matches(verifier: &str, challenge: &str) -> bool {
    use base64::Engine as _;
    use sha2::{Digest, Sha256};
    // RFC 7636 §4.1: 43–128 unreserved characters.
    if !(43..=128).contains(&verifier.len())
        || !verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
    {
        return false;
    }
    let digest = Sha256::digest(verifier.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest) == challenge
}

fn token_response() -> Response {
    (
        StatusCode::OK,
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::PRAGMA, "no-cache"),
        ],
        Json(json!({
            "access_token": random_token(),
            "token_type": "Bearer",
            "expires_in": ACCESS_TOKEN_TTL_SECS,
            "refresh_token": random_token(),
            "scope": SCOPE,
        })),
    )
        .into_response()
}

/// Token endpoint (`application/x-www-form-urlencoded`).
async fn token(State(st): State<OAuthState>, Form(f): Form<HashMap<String, String>>) -> Response {
    let param = |k: &str| f.get(k).map(String::as_str).filter(|s| !s.is_empty());
    match param("grant_type") {
        Some("authorization_code") => {
            let (Some(code), Some(verifier)) = (param("code"), param("code_verifier")) else {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "code and code_verifier are required",
                );
            };
            // Single use: removed whether or not the checks below pass.
            let pending = st
                .codes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(code);
            let Some(pending) = pending.filter(|p| p.issued.elapsed() < CODE_TTL) else {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "unknown or expired code",
                );
            };
            if param("redirect_uri").is_some_and(|r| r != pending.redirect_uri) {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "redirect_uri mismatch",
                );
            }
            if !pkce_s256_matches(verifier, &pending.code_challenge) {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "PKCE verification failed",
                );
            }
            tracing::info!(target: "oauth", "authorization code redeemed");
            token_response()
        }
        Some("refresh_token") => {
            if param("refresh_token").is_none() {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "refresh_token is required",
                );
            }
            // Auto-approve: tokens are not stored, so any refresh token is honoured.
            tracing::info!(target: "oauth", "token refreshed");
            token_response()
        }
        _ => oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "supported: authorization_code, refresh_token",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use tower::ServiceExt; // for `oneshot`

    const REDIRECT: &str = "https://claude.ai/api/mcp/auth_callback";
    // Challenge computed independently of this code:
    // printf %s "$VERIFIER" | openssl dgst -sha256 -binary | base64 | tr '+/' '-_' | tr -d '='
    const VERIFIER: &str = "dBjftJeZ4CVP-mJ92ZhLGrfaKXy0UcYdcBGxUmS2w2PU";
    const CHALLENGE: &str = "vEm9Vss64Tjanm6hNRiUCnD_1GMd27qFDM5uSarildo";

    async fn send(app: Router, req: Request<Body>) -> (StatusCode, HeaderMap, String) {
        let resp = app.oneshot(req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        (status, headers, String::from_utf8(body.to_vec()).unwrap())
    }

    fn get_req(uri: &str) -> Request<Body> {
        Request::get(uri)
            .header("host", "sfs.example.com")
            .body(Body::empty())
            .unwrap()
    }

    fn token_req(form: &str) -> Request<Body> {
        Request::post("/token")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(form.to_string()))
            .unwrap()
    }

    fn query_param(location: &str, key: &str) -> Option<String> {
        location
            .split_once('?')?
            .1
            .split('&')
            .find_map(|kv| kv.strip_prefix(&format!("{key}=")).map(String::from))
    }

    fn authorize_uri(extra: &str) -> String {
        format!(
            "/authorize?response_type=code&client_id=c1&redirect_uri={}&code_challenge={CHALLENGE}&code_challenge_method=S256{extra}",
            percent_encode(REDIRECT)
        )
    }

    #[test]
    fn pkce_rfc7636_vector() {
        assert!(pkce_s256_matches(VERIFIER, CHALLENGE));
        assert!(!pkce_s256_matches(VERIFIER, "wrong"));
        assert!(!pkce_s256_matches("short", CHALLENGE));
    }

    #[test]
    fn redirect_uri_policy() {
        assert!(redirect_uri_allowed(REDIRECT));
        assert!(redirect_uri_allowed(
            "https://claude.com/api/mcp/auth_callback"
        ));
        assert!(redirect_uri_allowed("http://127.0.0.1:33418/callback"));
        assert!(redirect_uri_allowed("http://localhost/cb"));
        assert!(redirect_uri_allowed("http://localhost:8080"));
        assert!(redirect_uri_allowed("http://[::1]:9/cb"));
        // Open-redirect / lookalike attempts.
        assert!(!redirect_uri_allowed("https://evil.example.com/cb"));
        assert!(!redirect_uri_allowed(
            "https://claude.ai/api/mcp/auth_callback/../../evil"
        ));
        assert!(!redirect_uri_allowed(
            "https://claude.ai/api/mcp/auth_callback?x=1"
        ));
        assert!(!redirect_uri_allowed(
            "https://claude.ai.evil.com/api/mcp/auth_callback"
        ));
        assert!(!redirect_uri_allowed(
            "http://claude.ai/api/mcp/auth_callback"
        ));
        assert!(!redirect_uri_allowed("http://localhost.evil.com/cb"));
        assert!(!redirect_uri_allowed("http://127.0.0.1.evil.com/cb"));
        assert!(!redirect_uri_allowed("http://localhost@evil.com/cb"));
        assert!(!redirect_uri_allowed("http://evil.example.com/cb"));
        assert!(!redirect_uri_allowed("myapp://cb"));
        assert!(!redirect_uri_allowed(&format!("{REDIRECT}#frag")));
        // Userinfo bypasses found in security review (real host = after `@`).
        assert!(!redirect_uri_allowed("http://localhost:@evil.com/cb"));
        assert!(!redirect_uri_allowed("http://127.0.0.1:8080@evil.com/"));
        assert!(!redirect_uri_allowed("http://[::1]:@evil.com/"));
        assert!(!redirect_uri_allowed("http://localhost:x@evil.com"));
        assert!(!redirect_uri_allowed("http://localhost/%40evil.com"));
        // Backslash, whitespace, control chars, non-ASCII, bad ports, empty, long.
        assert!(!redirect_uri_allowed("http://localhost\\@evil.com"));
        assert!(!redirect_uri_allowed("http://localhost\\evil.com"));
        assert!(!redirect_uri_allowed("http://localhost/ cb"));
        assert!(!redirect_uri_allowed("http://localhost/\ncb"));
        assert!(!redirect_uri_allowed("http://localhost/\u{1b}cb"));
        assert!(!redirect_uri_allowed("http://lоcalhost/cb")); // Cyrillic 'о'
        assert!(!redirect_uri_allowed("http://localhost:/cb"));
        assert!(!redirect_uri_allowed("http://localhost:123456/cb"));
        assert!(!redirect_uri_allowed("http://localhost:80:80/cb"));
        assert!(!redirect_uri_allowed("http://127.0.0.10/cb"));
        assert!(!redirect_uri_allowed("http://[::2]/cb"));
        assert!(!redirect_uri_allowed("http:///cb"));
        assert!(!redirect_uri_allowed(""));
        assert!(!redirect_uri_allowed(&format!(
            "http://localhost/{}",
            "a".repeat(MAX_REDIRECT_URI_LEN)
        )));
        // Still allowed: plain loopback forms used by native clients.
        assert!(redirect_uri_allowed("http://127.0.0.1"));
        assert!(redirect_uri_allowed(
            "http://localhost:65535/oauth/callback"
        ));
    }

    #[test]
    fn redirect_with_encodes_and_joins() {
        assert_eq!(
            redirect_with("https://a/cb", &[("code", "x"), ("state", "a b&c")]),
            "https://a/cb?code=x&state=a%20b%26c"
        );
        assert_eq!(
            redirect_with("https://a/cb?k=1", &[("code", "x")]),
            "https://a/cb?k=1&code=x"
        );
    }

    #[test]
    fn base_url_from_headers() {
        let mut h = HeaderMap::new();
        h.insert("host", "sfs.example.com".parse().unwrap());
        assert_eq!(base_url(&h), "https://sfs.example.com");
        // Client-settable forwarding headers are ignored (no downgrade / redirection).
        h.insert("x-forwarded-proto", "http".parse().unwrap());
        h.insert("x-forwarded-host", "evil.example.com".parse().unwrap());
        assert_eq!(base_url(&h), "https://sfs.example.com");
        // A lookalike host is NOT treated as loopback (stays https).
        let mut lookalike = HeaderMap::new();
        lookalike.insert("host", "localhost.evil.com".parse().unwrap());
        assert_eq!(base_url(&lookalike), "https://localhost.evil.com");
        let mut l = HeaderMap::new();
        l.insert("host", "127.0.0.1:8787".parse().unwrap());
        assert_eq!(base_url(&l), "http://127.0.0.1:8787");
    }

    #[tokio::test]
    async fn metadata_documents() {
        for path in [
            "/.well-known/oauth-protected-resource",
            "/.well-known/oauth-protected-resource/mcp",
        ] {
            let (st, h, body) = send(router(), get_req(path)).await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(h[header::CACHE_CONTROL], "no-store");
            let v: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(v["resource"], "https://sfs.example.com/mcp");
            assert_eq!(v["authorization_servers"][0], "https://sfs.example.com");
        }
        let (st, _, body) =
            send(router(), get_req("/.well-known/oauth-authorization-server")).await;
        assert_eq!(st, StatusCode::OK);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["issuer"], "https://sfs.example.com");
        assert_eq!(
            v["registration_endpoint"],
            "https://sfs.example.com/register"
        );
        assert_eq!(v["code_challenge_methods_supported"][0], "S256");
    }

    #[tokio::test]
    async fn register_validates_and_echoes() {
        let reg = |body: &str| {
            Request::post("/register")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap()
        };
        let (st, _, body) = send(
            router(),
            reg(&format!(
                r#"{{"client_name":"Claude","redirect_uris":["{REDIRECT}"]}}"#
            )),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert!(v["client_id"].as_str().is_some_and(|s| s.len() == 43));
        assert_eq!(v["token_endpoint_auth_method"], "none");
        assert!(v.get("client_secret").is_none());
        assert_eq!(v["client_name"], "Claude");

        let (st, _, body) = send(
            router(),
            reg(&format!(
                r#"{{"redirect_uris":["{REDIRECT}"],"token_endpoint_auth_method":"client_secret_post"}}"#
            )),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert!(v["client_secret"].as_str().is_some());

        let (st, _, _) = send(router(), reg(r#"{"redirect_uris":[]}"#)).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let (st, _, _) = send(router(), reg(r#"{"redirect_uris":["myapp://cb"]}"#)).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        // One bad URI among good ones rejects the whole registration.
        let (st, _, _) = send(
            router(),
            reg(&format!(
                r#"{{"redirect_uris":["{REDIRECT}","https://evil.example.com/cb"]}}"#
            )),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        // Oversized body is refused before parsing.
        let big = format!(
            r#"{{"redirect_uris":["{REDIRECT}"],"client_name":"{}"}}"#,
            "x".repeat(MAX_BODY_BYTES)
        );
        let (st, _, _) = send(router(), reg(&big)).await;
        assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn full_flow_with_pkce_and_single_use_code() {
        let app = router(); // one router → shared code store across requests
        let (st, h, _) = send(app.clone(), get_req(&authorize_uri("&state=xyz%201"))).await;
        assert_eq!(st, StatusCode::FOUND);
        let loc = h[header::LOCATION].to_str().unwrap().to_string();
        assert!(loc.starts_with(REDIRECT));
        assert_eq!(query_param(&loc, "state").as_deref(), Some("xyz%201"));
        let code = query_param(&loc, "code").unwrap();

        // Wrong verifier fails AND burns the code.
        let bad = format!(
            "grant_type=authorization_code&code={code}&code_verifier={}&redirect_uri={}",
            "a".repeat(43),
            percent_encode(REDIRECT)
        );
        let (st, _, body) = send(app.clone(), token_req(&bad)).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert!(body.contains("invalid_grant"));

        // Fresh code, correct verifier → tokens.
        let (_, h, _) = send(app.clone(), get_req(&authorize_uri(""))).await;
        let code = query_param(h[header::LOCATION].to_str().unwrap(), "code").unwrap();
        let good = format!(
            "grant_type=authorization_code&code={code}&code_verifier={VERIFIER}&redirect_uri={}&client_id=c1",
            percent_encode(REDIRECT)
        );
        let (st, h, body) = send(app.clone(), token_req(&good)).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(h[header::CACHE_CONTROL], "no-store");
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["token_type"], "Bearer");
        assert!(v["access_token"].as_str().is_some());
        assert!(v["refresh_token"].as_str().is_some());

        // Replay of the same code is rejected.
        let (st, _, _) = send(app.clone(), token_req(&good)).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        // Refresh works.
        let (st, _, _) = send(app, token_req("grant_type=refresh_token&refresh_token=r")).await;
        assert_eq!(st, StatusCode::OK);
    }

    #[tokio::test]
    async fn authorize_rejects_bad_requests() {
        // Disallowed redirect_uri → 400 to the user agent, never a redirect.
        let (st, h, _) = send(
            router(),
            get_req("/authorize?response_type=code&client_id=c&redirect_uri=http%3A%2F%2Fevil.com%2Fcb&code_challenge=x&code_challenge_method=S256"),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert!(h.get(header::LOCATION).is_none());
        // A non-Claude https host is equally refused (no open redirect).
        let (st, h, _) = send(
            router(),
            get_req("/authorize?response_type=code&client_id=c&redirect_uri=https%3A%2F%2Fevil.com%2Fcb&code_challenge=x&code_challenge_method=S256"),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert!(h.get(header::LOCATION).is_none());

        // Missing PKCE → error redirected back to the (valid) client.
        let (st, h, _) = send(
            router(),
            get_req(&format!(
                "/authorize?response_type=code&client_id=c&redirect_uri={}",
                percent_encode(REDIRECT)
            )),
        )
        .await;
        assert_eq!(st, StatusCode::FOUND);
        let loc = h[header::LOCATION].to_str().unwrap();
        assert_eq!(
            query_param(loc, "error").as_deref(),
            Some("invalid_request")
        );

        // plain PKCE method is refused.
        let (st, h, _) = send(
            router(),
            get_req(&authorize_uri("").replace("S256", "plain")),
        )
        .await;
        assert_eq!(st, StatusCode::FOUND);
        assert!(query_param(h[header::LOCATION].to_str().unwrap(), "error").is_some());
    }

    #[tokio::test]
    async fn authorize_rejects_malformed_challenge_without_storing() {
        let st = OAuthState::default();
        let app = Router::new()
            .route("/authorize", get(authorize))
            .with_state(st.clone());
        for bad in ["short", &"A".repeat(44), &format!("{}!", &CHALLENGE[..42])] {
            let uri = authorize_uri("").replace(CHALLENGE, bad);
            let (status, h, _) = send(app.clone(), get_req(&uri)).await;
            assert_eq!(status, StatusCode::FOUND);
            let loc = h[header::LOCATION].to_str().unwrap();
            assert_eq!(
                query_param(loc, "error").as_deref(),
                Some("invalid_request")
            );
        }
        assert!(
            st.codes.lock().unwrap().is_empty(),
            "no code stored for bad input"
        );
    }

    #[test]
    fn truncate_neutralises_control_chars() {
        assert_eq!(truncate("a\r\nb\u{1b}[31m"), "a??b?[31m");
        assert_eq!(truncate(&"x".repeat(500)).len(), 200);
    }

    #[tokio::test]
    async fn token_rejects_unknown_grant_and_code() {
        let (st, _, body) = send(router(), token_req("grant_type=password")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert!(body.contains("unsupported_grant_type"));
        let (st, _, body) = send(
            router(),
            token_req(&format!(
                "grant_type=authorization_code&code=nope&code_verifier={VERIFIER}"
            )),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert!(body.contains("invalid_grant"));
    }
}
