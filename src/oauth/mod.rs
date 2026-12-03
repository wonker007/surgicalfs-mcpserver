//! OAuth 2.1 authorization-server surface for the HTTP data plane.
//!
//! Three modes (`[server] oauth_mode`, overridable by the `surgicalfs-oauth.json`
//! sidecar the dashboard writes; restart required):
//! - `off` (default): no OAuth routes, discovery probes 404.
//! - `auto_approve` (this file): some MCP clients insist on OAuth discovery +
//!   dynamic client registration even for open servers, so this serves that
//!   surface and approves every authorization WITHOUT a login. `/mcp` does not
//!   check the tokens — NOT an auth boundary; the edge IP allowlist stays the
//!   boundary.
//! - `full` (`full.rs` + `store.rs` + `providers/`): real OAuth — `/authorize`
//!   requires sign-in at a configured provider by an allowed identity, and
//!   `/mcp` requires a valid access token.
//!
//! Shared hardening (both modes): PKCE S256 required, single-use 5-minute codes,
//! exact `redirect_uri` match between `/authorize` and `/token`, and redirect
//! URIs limited by the LIVE `policy::Policy` — exact operator-approved URIs or a
//! strictly parsed loopback authority — so `/authorize` can never act as an open
//! redirector. No AI-client vendor is named anywhere: apps are approved by the
//! operator (dashboard → Requests), not by a built-in list.
//!
//! Auto-approve endpoints (all on the public data plane, beside `/mcp`):
//! - `GET /.well-known/oauth-protected-resource[/mcp]` — RFC 9728 metadata
//! - `GET /.well-known/oauth-authorization-server` — RFC 8414 metadata
//! - `POST /register` — RFC 7591 dynamic client registration (stateless)
//! - `GET /authorize` — auto-approves; 302 back to `redirect_uri` with a code
//! - `POST /token` — `authorization_code` (PKCE-verified) and `refresh_token`

pub mod full;
pub mod pages;
pub mod policy;
pub mod providers;
pub mod store;
pub mod writer;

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

use crate::state::{IdentityEntry, OAuthSettings, ProviderSettings};
use policy::Policy;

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

/// Resolve the boot-time OAuth settings: the sidecar (if present and valid)
/// overrides `[server] oauth_mode` + `[oauth]`. Returns the settings and their
/// source (`"sidecar"` | `"config"`). An UNREADABLE sidecar is handled by the
/// caller (fail closed), never here.
pub fn resolve_settings(
    toml_mode: &str,
    toml: &crate::config::OAuthConfig,
    sidecar: Option<OAuthSettings>,
) -> (OAuthSettings, &'static str) {
    match sidecar {
        Some(s) => (s, "sidecar"),
        None => (settings_from_toml(toml_mode, toml), "config"),
    }
}

/// The TOML `[server] oauth_mode` + `[oauth]` as settings (legacy keys
/// migrated by `migrate_legacy_toml`).
pub fn settings_from_toml(toml_mode: &str, t: &crate::config::OAuthConfig) -> OAuthSettings {
    let uses_new_keys = !t.providers.is_empty() || !t.identities.is_empty();
    let has_legacy = !t.google_client_id.is_empty()
        || !t.google_client_secret.is_empty()
        || !t.allowed_emails.is_empty();
    if !uses_new_keys && has_legacy {
        let mut s = migrate_legacy_toml(toml_mode, t);
        // Keys that exist only in the new format still apply.
        s.allowed_redirect_uris = t.allowed_redirect_uris.clone();
        if let Some(l) = t.allow_loopback_redirects {
            s.allow_loopback_redirects = l;
        }
        return s;
    }
    if uses_new_keys && has_legacy {
        tracing::warn!(target: "oauth", "[oauth] has both [[oauth.providers]]/[[oauth.identities]] and the legacy google_*/allowed_emails keys; the legacy keys are IGNORED");
    }
    OAuthSettings {
        mode: toml_mode.to_string(),
        issuer: t.issuer.trim().to_string(),
        providers: t
            .providers
            .iter()
            .map(|p| {
                providers::normalize_provider(&ProviderSettings {
                    id: p.id.clone(),
                    kind: p.kind.clone(),
                    name: p.name.clone(),
                    issuer: p.issuer.clone(),
                    base_url: p.base_url.clone(),
                    api_url: p.api_url.clone(),
                    client_id: p.client_id.clone(),
                    client_secret: p.client_secret.clone(),
                    enabled: p.enabled.unwrap_or(true),
                })
            })
            .collect(),
        allow_loopback_redirects: t.allow_loopback_redirects.unwrap_or(true),
        allowed_redirect_uris: t.allowed_redirect_uris.clone(),
        identities: t
            .identities
            .iter()
            .map(|i| IdentityEntry {
                provider: i.provider.clone(),
                issuer: i.issuer.clone(),
                subject: i.subject.clone(),
                email: i.email.clone(),
                label: i.label.clone(),
                added_at: None,
                via: Some("config".into()),
            })
            .collect(),
        ..Default::default()
    }
}

/// LEGACY MIGRATION (TOML v0.6 keys → v2, in memory at boot): the
/// `google_client_id` / `google_client_secret` / `allowed_emails` keys become
/// provider `google` + email identities (see `legacy_google_settings`).
fn migrate_legacy_toml(toml_mode: &str, t: &crate::config::OAuthConfig) -> OAuthSettings {
    legacy_google_settings(
        toml_mode,
        &t.issuer,
        &t.google_client_id,
        &t.google_client_secret,
        &t.allowed_emails,
    )
}

/// The v1 → v2 mapping shared by the sidecar and TOML legacy migrations: one
/// provider `{id:"google", kind:"oidc", name:"Google", issuer:<the preset>}`
/// (when any legacy Google value is set), one email identity per allowed
/// email, NO allowed redirect URIs (apps must be re-approved), loopback
/// allowed. Provider id `google` keeps the callback `/oauth/google/callback`,
/// so existing provider-side registrations keep working.
pub fn legacy_google_settings(
    mode: &str,
    issuer: &str,
    client_id: &str,
    client_secret: &str,
    allowed_emails: &[String],
) -> OAuthSettings {
    const LEGACY_ID: &str = "google";
    let preset = providers::preset(LEGACY_ID);
    let any =
        !client_id.trim().is_empty() || !client_secret.is_empty() || !allowed_emails.is_empty();
    let providers = if any {
        vec![ProviderSettings {
            id: LEGACY_ID.into(),
            kind: "oidc".into(),
            name: preset.map(|p| p.name).unwrap_or(LEGACY_ID).into(),
            issuer: preset.map(|p| p.issuer).unwrap_or_default().into(),
            client_id: client_id.trim().into(),
            client_secret: client_secret.into(),
            enabled: true,
            ..Default::default()
        }]
    } else {
        Vec::new()
    };
    let mut identities: Vec<IdentityEntry> = Vec::new();
    for e in allowed_emails {
        let e = e.trim().to_ascii_lowercase();
        if e.is_empty() || identities.iter().any(|i| i.email.as_deref() == Some(&e)) {
            continue;
        }
        identities.push(IdentityEntry {
            provider: LEGACY_ID.into(),
            email: Some(e.clone()),
            label: e,
            via: Some("config".into()),
            ..Default::default()
        });
    }
    OAuthSettings {
        mode: mode.to_string(),
        issuer: issuer.trim().to_string(),
        providers,
        allow_loopback_redirects: true,
        allowed_redirect_uris: Vec::new(),
        identities,
        ..Default::default()
    }
}

/// Validate THIS server's public origin; `Ok` returns it normalised (no
/// trailing slash). `https://host[:port]`, or plain `http://` only for an
/// EXACT loopback host (local testing) — never `127.0.0.1.evil.com`.
pub fn validate_issuer(issuer: &str) -> Result<String, String> {
    let issuer = issuer.trim().trim_end_matches('/').to_string();
    let origin_ok = |rest: &str| {
        !rest.is_empty()
            && !rest.contains(['/', '?', '#', '@', '\\', ' '])
            && rest.bytes().all(|b| b.is_ascii_graphic())
    };
    let ok = if let Some(rest) = issuer.strip_prefix("https://") {
        origin_ok(rest)
    } else if let Some(rest) = issuer.strip_prefix("http://") {
        let host = match rest.rsplit_once(':') {
            Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => h,
            _ => rest,
        };
        origin_ok(rest) && matches!(host, "127.0.0.1" | "localhost" | "[::1]")
    } else {
        false
    };
    if ok {
        Ok(issuer)
    } else {
        Err("issuer must be the public origin, e.g. https://mcp.example.com (no path)".into())
    }
}

/// What the running server booted with — read by the dashboard (`/admin/oauth`).
pub struct Runtime {
    /// The settings the server booted with (restart-applied fields are
    /// authoritative here; the live lists are in `policy`).
    pub settings: OAuthSettings,
    pub source: &'static str,
    /// `Some` only in full mode (stats, clients, "sign out all clients").
    pub full: Option<Arc<full::FullState>>,
    /// The LIVE access policy + queues + invites (shared with the routers).
    pub policy: Arc<Policy>,
    /// The ONE persist-then-apply path (and its lock) for every OAuth
    /// settings write — shared with `FullState` for invite enrolment. Holds
    /// the TOML settings (what the next boot applies without a sidecar).
    pub writer: Arc<writer::SettingsWriter>,
}

struct PendingCode {
    redirect_uri: String,
    code_challenge: String,
    issued: Instant,
}

/// Auto-approve router state: outstanding authorization codes (in-memory; a
/// restart simply invalidates in-flight authorizations, and the client
/// retries), the live policy, and the configured issuer (if valid).
#[derive(Clone)]
pub struct OAuthState {
    codes: Arc<Mutex<HashMap<String, PendingCode>>>,
    policy: Arc<Policy>,
    issuer: Option<String>,
}

impl OAuthState {
    fn new(policy: Arc<Policy>, issuer: Option<String>) -> Self {
        Self {
            codes: Arc::new(Mutex::new(HashMap::new())),
            policy,
            issuer,
        }
    }

    /// Metadata issuer: the configured one when set and valid, else from `Host`.
    fn base(&self, headers: &HeaderMap) -> String {
        self.issuer.clone().unwrap_or_else(|| base_url(headers))
    }
}

/// Build the auto-approve router (state applied; merge into the data-plane
/// router). `issuer` = the configured `[oauth] issuer` (ignored if invalid).
pub fn router(policy: Arc<Policy>, issuer: &str) -> Router {
    let issuer = (!issuer.trim().is_empty())
        .then(|| validate_issuer(issuer).ok())
        .flatten();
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
        .with_state(OAuthState::new(policy, issuer))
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
/// lines or inject terminal escapes into the stderr text log; Unicode format
/// characters (bidi overrides, zero-width) are stripped.
fn truncate(s: &str) -> String {
    providers::sanitize(s, 200)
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
async fn protected_resource_metadata(State(st): State<OAuthState>, headers: HeaderMap) -> Response {
    let base = st.base(&headers);
    no_store_json(json!({
        "resource": format!("{base}/mcp"),
        "authorization_servers": [base],
        "bearer_methods_supported": ["header"],
        "scopes_supported": [SCOPE],
    }))
}

/// RFC 8414 authorization-server metadata.
async fn authorization_server_metadata(
    State(st): State<OAuthState>,
    headers: HeaderMap,
) -> Response {
    let base = st.base(&headers);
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

/// Parse the `redirect_uris` of a registration request.
fn requested_redirect_uris(req: &Value) -> Vec<String> {
    req.get("redirect_uris")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|u| u.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

/// Shared `/register` redirect check: every URI must pass the live policy;
/// refused-but-eligible URIs are recorded as app requests for the dashboard.
fn check_registration_uris(
    policy: &Policy,
    uris: &[String],
    req: &Value,
) -> Result<(), Box<Response>> {
    let refused: Vec<&String> = uris
        .iter()
        .filter(|u| !policy.redirect_allowed(u))
        .collect();
    if refused.is_empty() {
        return Ok(());
    }
    let name = req
        .get("client_name")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    for u in &refused {
        let recorded = policy.record_app_request(u, name);
        tracing::warn!(
            target: "oauth",
            redirect_uri = truncate(u).as_str(),
            recorded_as_request = recorded,
            "registration rejected: redirect_uri not allowed"
        );
    }
    Err(Box::new(oauth_error(
        StatusCode::BAD_REQUEST,
        "invalid_redirect_uri",
        "redirect_uri not allowed — the server operator must approve this app (dashboard → Requests)",
    )))
}

/// RFC 7591 dynamic client registration. Stateless: the client is not stored
/// (auto-approve accepts any `client_id`), we only validate and echo metadata.
async fn register(State(st): State<OAuthState>, body: Option<Json<Value>>) -> Response {
    let Some(Json(req)) = body else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "expected a JSON client metadata document",
        );
    };
    let redirect_uris = requested_redirect_uris(&req);
    if redirect_uris.is_empty() || redirect_uris.len() > 10 {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "redirect_uris must list 1-10 URIs",
        );
    }
    if let Err(resp) = check_registration_uris(&st.policy, &redirect_uris, &req) {
        return *resp;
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
            "unsupported token_endpoint_auth_method",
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
pub(crate) fn percent_encode(s: &str) -> String {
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
pub(crate) fn redirect_with(redirect_uri: &str, params: &[(&str, &str)]) -> String {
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

/// An S256 challenge is always BASE64URL-NOPAD(SHA-256) = exactly 43 chars of
/// the base64url alphabet; anything else can never verify, so don't store it.
fn challenge_shape_ok(c: &str) -> bool {
    c.len() == 43
        && c.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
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
    if !st.policy.redirect_allowed(redirect_uri) {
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
    if !challenge_shape_ok(code_challenge) {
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

    const REDIRECT: &str = "https://app.example.com/oauth/callback";
    // Challenge computed independently of this code:
    // printf %s "$VERIFIER" | openssl dgst -sha256 -binary | base64 | tr '+/' '-_' | tr -d '='
    const VERIFIER: &str = "dBjftJeZ4CVP-mJ92ZhLGrfaKXy0UcYdcBGxUmS2w2PU";
    const CHALLENGE: &str = "vEm9Vss64Tjanm6hNRiUCnD_1GMd27qFDM5uSarildo";

    fn test_policy() -> Arc<Policy> {
        Arc::new(Policy::new(policy::PolicyData {
            allow_loopback_redirects: true,
            allowed_redirect_uris: vec![REDIRECT.into()],
            identities: vec![],
        }))
    }

    fn test_router() -> Router {
        router(test_policy(), "")
    }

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

    fn reg(body: &str) -> Request<Body> {
        Request::post("/register")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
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

    #[test]
    fn issuer_validation() {
        assert_eq!(
            validate_issuer("https://mcp.example.com/").unwrap(),
            "https://mcp.example.com"
        );
        for bad in [
            "mcp.example.com",
            "https://mcp.example.com/path",
            "http://mcp.example.com",
            "https://user@mcp.example.com",
            "http://127.0.0.1.evil.com",
            "http://localhost.evil.com",
            "",
        ] {
            assert!(validate_issuer(bad).is_err(), "{bad}");
        }
        for ok in [
            "http://127.0.0.1:8787",
            "http://localhost:9",
            "http://[::1]:8787",
        ] {
            assert!(validate_issuer(ok).is_ok(), "{ok}");
        }
    }

    #[tokio::test]
    async fn metadata_documents() {
        for path in [
            "/.well-known/oauth-protected-resource",
            "/.well-known/oauth-protected-resource/mcp",
        ] {
            let (st, h, body) = send(test_router(), get_req(path)).await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(h[header::CACHE_CONTROL], "no-store");
            let v: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(v["resource"], "https://sfs.example.com/mcp");
            assert_eq!(v["authorization_servers"][0], "https://sfs.example.com");
        }
        let (st, _, body) = send(
            test_router(),
            get_req("/.well-known/oauth-authorization-server"),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["issuer"], "https://sfs.example.com");
        assert_eq!(
            v["registration_endpoint"],
            "https://sfs.example.com/register"
        );
        assert_eq!(v["code_challenge_methods_supported"][0], "S256");
        // A configured (valid) issuer wins over Host; an invalid one is ignored.
        let app = router(test_policy(), "https://mcp.example.com/");
        let (_, _, body) = send(app, get_req("/.well-known/oauth-authorization-server")).await;
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["issuer"], "https://mcp.example.com");
        let app = router(test_policy(), "not a url");
        let (_, _, body) = send(app, get_req("/.well-known/oauth-protected-resource")).await;
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["resource"], "https://sfs.example.com/mcp");
    }

    #[tokio::test]
    async fn register_validates_and_echoes() {
        let (st, _, body) = send(
            test_router(),
            reg(&format!(
                r#"{{"client_name":"Some App","redirect_uris":["{REDIRECT}"]}}"#
            )),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert!(v["client_id"].as_str().is_some_and(|s| s.len() == 43));
        assert_eq!(v["token_endpoint_auth_method"], "none");
        assert!(v.get("client_secret").is_none());
        assert_eq!(v["client_name"], "Some App");

        let (st, _, body) = send(
            test_router(),
            reg(&format!(
                r#"{{"redirect_uris":["{REDIRECT}"],"token_endpoint_auth_method":"client_secret_post"}}"#
            )),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert!(v["client_secret"].as_str().is_some());

        let (st, _, _) = send(test_router(), reg(r#"{"redirect_uris":[]}"#)).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let (st, _, _) = send(test_router(), reg(r#"{"redirect_uris":["myapp://cb"]}"#)).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        // One bad URI among good ones rejects the whole registration.
        let (st, _, _) = send(
            test_router(),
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
        let (st, _, _) = send(test_router(), reg(&big)).await;
        assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);
    }

    /// Auto mode uses the same live policy: a refused (eligible) URI becomes
    /// an app request; allowing it makes the next /register pass — no restart.
    #[tokio::test]
    async fn register_records_requests_and_applies_live_policy() {
        let pol = test_policy();
        let app = router(pol.clone(), "");
        let body = r#"{"client_name":"New App","redirect_uris":["https://new.example.com/cb"]}"#;
        let (st, _, _) = send(app.clone(), reg(body)).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let reqs = pol.app_requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].client_name, "New App");
        assert_eq!(reqs[0].target, "new.example.com");
        // Garbage is not recorded.
        let (st, _, _) = send(
            app.clone(),
            reg(r#"{"redirect_uris":["javascript:alert(1)"]}"#),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert_eq!(pol.app_requests().len(), 1);
        let mut d = pol.snapshot();
        d.allowed_redirect_uris
            .push("https://new.example.com/cb".into());
        pol.replace(d);
        let (st, _, _) = send(app.clone(), reg(body)).await;
        assert_eq!(st, StatusCode::CREATED);
        assert!(
            pol.app_requests().is_empty(),
            "approved request leaves the queue"
        );
        // Loopback flag off → loopback refused at /register and /authorize.
        let mut d = pol.snapshot();
        d.allow_loopback_redirects = false;
        pol.replace(d);
        let (st, _, _) = send(
            app.clone(),
            reg(r#"{"redirect_uris":["http://127.0.0.1:9/cb"]}"#),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let (st, h, _) = send(
            app,
            get_req("/authorize?response_type=code&client_id=c&redirect_uri=http%3A%2F%2F127.0.0.1%3A9%2Fcb&code_challenge=x&code_challenge_method=S256"),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert!(h.get(header::LOCATION).is_none());
    }

    #[tokio::test]
    async fn full_flow_with_pkce_and_single_use_code() {
        let app = test_router(); // one router → shared code store across requests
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
        // Wrong redirect_uri at /token → refused (exact match).
        let (_, h2, _) = send(app.clone(), get_req(&authorize_uri(""))).await;
        let code2 = query_param(h2[header::LOCATION].to_str().unwrap(), "code").unwrap();
        let (st, _, _) = send(
            app.clone(),
            token_req(&format!(
                "grant_type=authorization_code&code={code2}&code_verifier={VERIFIER}&redirect_uri={}",
                percent_encode("https://app.example.com/other")
            )),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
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
            test_router(),
            get_req("/authorize?response_type=code&client_id=c&redirect_uri=http%3A%2F%2Fevil.com%2Fcb&code_challenge=x&code_challenge_method=S256"),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert!(h.get(header::LOCATION).is_none());
        // A non-allowed https host is equally refused (no open redirect).
        let (st, h, _) = send(
            test_router(),
            get_req("/authorize?response_type=code&client_id=c&redirect_uri=https%3A%2F%2Fevil.com%2Fcb&code_challenge=x&code_challenge_method=S256"),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert!(h.get(header::LOCATION).is_none());

        // Missing PKCE → error redirected back to the (valid) client.
        let (st, h, _) = send(
            test_router(),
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
            test_router(),
            get_req(&authorize_uri("").replace("S256", "plain")),
        )
        .await;
        assert_eq!(st, StatusCode::FOUND);
        assert!(query_param(h[header::LOCATION].to_str().unwrap(), "error").is_some());
    }

    #[tokio::test]
    async fn authorize_rejects_malformed_challenge_without_storing() {
        let st = OAuthState::new(test_policy(), None);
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
        assert_eq!(truncate("App\u{202E}gnp.exe"), "Appgnp.exe");
    }

    #[tokio::test]
    async fn token_rejects_unknown_grant_and_code() {
        let (st, _, body) = send(test_router(), token_req("grant_type=password")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert!(body.contains("unsupported_grant_type"));
        let (st, _, body) = send(
            test_router(),
            token_req(&format!(
                "grant_type=authorization_code&code=nope&code_verifier={VERIFIER}"
            )),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert!(body.contains("invalid_grant"));
    }

    /// Legacy TOML keys migrate to provider `google` + email identities, with
    /// no pre-approved app; new-format TOML maps 1:1 (with defaults applied).
    #[test]
    fn toml_settings_legacy_and_new() {
        let legacy = crate::config::OAuthConfig {
            issuer: "https://mcp.example.com".into(),
            google_client_id: "gid".into(),
            google_client_secret: "fake-secret".into(),
            allowed_emails: vec!["Me@Example.com".into(), "me@example.com".into()],
            ..Default::default()
        };
        let s = settings_from_toml("full", &legacy);
        assert_eq!(s.mode, "full");
        assert_eq!(s.providers.len(), 1);
        assert_eq!(s.providers[0].id, "google");
        assert_eq!(s.providers[0].kind, "oidc");
        assert_eq!(
            s.providers[0].issuer,
            providers::preset("google").unwrap().issuer
        );
        assert_eq!(s.identities.len(), 1, "deduped");
        assert_eq!(s.identities[0].email.as_deref(), Some("me@example.com"));
        assert!(s.allowed_redirect_uris.is_empty());
        assert!(s.allow_loopback_redirects);
        assert!(
            full::validate(&s).is_ok(),
            "legacy TOML boots into full mode"
        );

        let new = crate::config::OAuthConfig {
            issuer: "https://mcp.example.com".into(),
            allow_loopback_redirects: Some(false),
            allowed_redirect_uris: vec!["https://app.example.com/cb".into()],
            providers: vec![crate::config::OAuthProviderConfig {
                id: "gh".into(),
                kind: "github".into(),
                client_id: "c".into(),
                client_secret: "fake".into(),
                ..Default::default()
            }],
            identities: vec![crate::config::OAuthIdentityConfig {
                provider: "gh".into(),
                issuer: Some("https://github.com".into()),
                subject: Some("42".into()),
                ..Default::default()
            }],
            // Legacy keys alongside new ones are ignored.
            allowed_emails: vec!["x@example.com".into()],
            ..Default::default()
        };
        let s = settings_from_toml("full", &new);
        assert!(!s.allow_loopback_redirects);
        assert_eq!(s.providers.len(), 1);
        assert_eq!(s.providers[0].name, "gh");
        assert!(s.providers[0].enabled);
        assert_eq!(s.providers[0].base_url, providers::github::DEFAULT_BASE_URL);
        assert_eq!(s.identities.len(), 1);
        assert!(full::validate(&s).is_ok());
        let (_, src) = resolve_settings("off", &new, None);
        assert_eq!(src, "config");
    }
}
