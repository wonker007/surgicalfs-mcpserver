//! Full-mode OAuth 2.1 (`oauth_mode = "full"`): a real authorization server
//! whose login step is delegated to Google, plus the bearer guard for `/mcp`.
//!
//! Flow (Claude.ai connector):
//! 1. Discovery: PRM + AS metadata, issuer = the configured public origin.
//! 2. `POST /register` → client stored (secret hashed for confidential clients).
//! 3. `GET /authorize` (user's browser): client, exact registered redirect_uri
//!    and PKCE S256 checked → a pending transaction is bound to the browser with an
//!    HttpOnly cookie → 302 to Google (`openid email`, its own PKCE + nonce).
//! 4. `GET /oauth/google/callback` (browser): transaction looked up by `state`
//!    AND matched to the cookie (login-CSRF / code-injection defence) → Google
//!    code exchanged server-side (TLS to Google's token endpoint, so per OIDC
//!    Core §3.1.3.7 the ID token's TLS-authenticated origin stands in for a
//!    signature check) → claims checked: iss, aud, exp, nonce, email_verified,
//!    email ∈ allowlist → only then is OUR code issued and the browser
//!    redirected to the client with `code`, `state` and `iss` (RFC 9207).
//!    A disallowed account gets a 403 page — never a redirect.
//! 5. `POST /token`: client authenticated (secret if confidential), code
//!    single-use + bound to client and redirect_uri, PKCE verified → HMAC-signed
//!    access token (1h) + hashed, rotating refresh token (30d).
//! 6. `/mcp`: `Authorization: Bearer` must verify (signature, expiry, audience,
//!    subject still allowlisted); otherwise 401 + `WWW-Authenticate` pointing at
//!    the protected-resource metadata so the client re-authorizes.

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
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine as _;
use serde_json::{json, Value};

use super::store::{ct_eq, sha256_hex, Store};
use super::{
    no_store_json, oauth_error, pkce_s256_matches, random_token, redirect_uri_allowed,
    redirect_with, truncate, CODE_TTL, MAX_BODY_BYTES, MAX_PENDING_CODES, SCOPE,
};
use crate::state::OAuthSettings;

pub const GOOGLE_AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
pub const GOOGLE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const GOOGLE_ISSUERS: &[&str] = &["https://accounts.google.com", "accounts.google.com"];
/// Path of the Google redirect URI (relative to the issuer).
pub const GOOGLE_CALLBACK_PATH: &str = "/oauth/google/callback";
/// How long the user has to finish the Google sign-in.
const TXN_TTL: Duration = Duration::from_secs(600);
const TXN_COOKIE: &str = "sfs_oauth_txn";
/// Allowed clock skew for ID-token `iat`.
const CLOCK_SKEW_SECS: i64 = 300;

/// Validate Full-mode settings; `Ok` returns the normalized issuer.
pub fn validate(s: &OAuthSettings) -> Result<String, String> {
    let issuer = s.issuer.trim().trim_end_matches('/').to_string();
    let origin_ok = |rest: &str| {
        !rest.is_empty()
            && !rest.contains(['/', '?', '#', '@', '\\', ' '])
            && rest.bytes().all(|b| b.is_ascii_graphic())
    };
    let ok = if let Some(rest) = issuer.strip_prefix("https://") {
        origin_ok(rest)
    } else if let Some(rest) = issuer.strip_prefix("http://") {
        // Plain http only for local testing: the host must be EXACTLY loopback
        // (optionally with a numeric port) — not `127.0.0.1.evil.com`.
        let host = match rest.rsplit_once(':') {
            Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => h,
            _ => rest,
        };
        origin_ok(rest) && matches!(host, "127.0.0.1" | "localhost" | "[::1]")
    } else {
        false
    };
    if !ok {
        return Err(
            "issuer must be the public origin, e.g. https://mcp.example.com (no path)".into(),
        );
    }
    if s.google_client_id.trim().is_empty() {
        return Err("google_client_id is required".into());
    }
    if s.google_client_secret.is_empty() {
        return Err("google_client_secret is required".into());
    }
    let emails = normalized_emails(&s.allowed_emails);
    if emails.is_empty() {
        return Err("allowed_emails must list at least one Google account".into());
    }
    if let Some(bad) = emails.iter().find(|e| !email_shape_ok(e)) {
        return Err(format!(
            "invalid email in allowed_emails (ASCII addresses only): {bad}"
        ));
    }
    Ok(issuer)
}

/// `local@domain`, printable ASCII only. Non-ASCII addresses are refused
/// outright so Unicode case folding (e.g. U+212A KELVIN SIGN → `k`) can never
/// make a lookalike address match an allowlist entry.
fn email_shape_ok(e: &str) -> bool {
    e.bytes().all(|b| b.is_ascii_graphic())
        && e.split_once('@')
            .is_some_and(|(l, d)| !l.is_empty() && !d.is_empty() && !d.contains('@'))
}

/// ASCII-lowercase, trimmed, de-duplicated (non-ASCII entries are kept as-is so
/// `validate` can report them; they can never match `email_allowed`).
pub fn normalized_emails(list: &[String]) -> Vec<String> {
    let mut v: Vec<String> = list
        .iter()
        .map(|e| e.trim().to_ascii_lowercase())
        .filter(|e| !e.is_empty())
        .collect();
    v.sort();
    v.dedup();
    v
}

struct Txn {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    state: Option<String>,
    google_verifier: String,
    nonce: String,
    created: Instant,
}

struct IssuedCode {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    sub: String,
    /// Revocation epoch when the code was issued (see `Store::issue_tokens`).
    epoch: u64,
    created: Instant,
}

/// A Google-verified, allowlisted sign-in awaiting the operator's explicit
/// "Allow" on the consent page.
struct Consent {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    state: Option<String>,
    sub: String,
    epoch: u64,
    created: Instant,
}

/// Max concurrent sign-ins per client (anyone can start one at `/authorize`;
/// the oldest is evicted rather than refusing new ones, so a flood can't lock
/// the operator out).
const MAX_TXNS_PER_CLIENT: usize = 10;
/// Pending consent pages (only created after an allowlisted Google sign-in).
const MAX_CONSENTS: usize = 100;

pub struct FullState {
    /// Normalized issuer (public origin); empty when misconfigured.
    issuer: String,
    google_client_id: String,
    google_client_secret: String,
    allowed_emails: Vec<String>,
    google_auth_url: String,
    google_token_url: String,
    /// `Some(reason)` when the settings are invalid: every authorization is
    /// refused and `/mcp` accepts no OAuth token (fail closed, no crash loop).
    misconfigured: Option<String>,
    pub store: Store,
    txns: Mutex<HashMap<String, Txn>>,
    codes: Mutex<HashMap<String, IssuedCode>>,
    consents: Mutex<HashMap<String, Consent>>,
    /// `None` only when misconfigured (client construction failed).
    http: Option<reqwest::Client>,
}

impl FullState {
    pub fn new(settings: &OAuthSettings, store: Store) -> Self {
        Self::with_google_urls(settings, store, GOOGLE_AUTH_URL, GOOGLE_TOKEN_URL)
    }

    /// A fail-closed instance (every authorization refused, `/mcp` rejects
    /// all OAuth tokens) — used when the OAuth sidecar exists but can't be read,
    /// so a corrupt file can never silently downgrade full mode to an open one.
    pub fn failed(reason: String) -> Self {
        let mut s = Self::with_google_urls(
            &OAuthSettings::default(),
            Store::in_memory(),
            GOOGLE_AUTH_URL,
            GOOGLE_TOKEN_URL,
        );
        s.misconfigured = Some(reason);
        s
    }

    pub fn with_google_urls(
        settings: &OAuthSettings,
        store: Store,
        google_auth_url: &str,
        google_token_url: &str,
    ) -> Self {
        let (issuer, mut misconfigured) = match validate(settings) {
            Ok(i) => (i, None),
            Err(e) => (String::new(), Some(e)),
        };
        // Never `unwrap_or_default()`: reqwest's default client panics if TLS
        // init fails, and it follows redirects. Fail closed instead.
        let http = match reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
        {
            Ok(c) => Some(c),
            Err(e) => {
                misconfigured.get_or_insert(format!("HTTPS client unavailable: {e}"));
                None
            }
        };
        Self {
            issuer,
            google_client_id: settings.google_client_id.trim().to_string(),
            google_client_secret: settings.google_client_secret.clone(),
            allowed_emails: normalized_emails(&settings.allowed_emails),
            google_auth_url: google_auth_url.to_string(),
            google_token_url: google_token_url.to_string(),
            misconfigured,
            store,
            txns: Mutex::new(HashMap::new()),
            codes: Mutex::new(HashMap::new()),
            consents: Mutex::new(HashMap::new()),
            http,
        }
    }

    /// "Sign out all clients": rotate the signing key, drop refresh tokens,
    /// bump the epoch AND discard every in-flight sign-in, consent and unredeemed
    /// code. Returns the number of refresh tokens revoked.
    pub fn revoke_all(&self) -> usize {
        let n = self.store.revoke_all();
        self.txns.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.consents
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.codes.lock().unwrap_or_else(|e| e.into_inner()).clear();
        n
    }

    pub fn misconfigured(&self) -> Option<&str> {
        self.misconfigured.as_deref()
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    fn resource(&self) -> String {
        format!("{}/mcp", self.issuer)
    }

    fn callback_url(&self) -> String {
        format!("{}{GOOGLE_CALLBACK_PATH}", self.issuer)
    }

    fn email_allowed(&self, email: &str) -> bool {
        let e = email.trim();
        email_shape_ok(e) && self.allowed_emails.contains(&e.to_ascii_lowercase())
    }

    /// `/mcp` guard: a valid, unexpired, correctly-scoped access token whose
    /// subject is still allowlisted.
    pub fn check_bearer(&self, auth_header: Option<&str>) -> bool {
        if self.misconfigured.is_some() {
            return false;
        }
        let Some(tok) = auth_header.and_then(|v| v.strip_prefix("Bearer ")) else {
            return false;
        };
        self.store
            .verify_access_token(tok.trim(), &self.resource())
            .is_some_and(|c| self.email_allowed(&c.sub))
    }

    /// `WWW-Authenticate` for a 401 on `/mcp` (RFC 9728 §5.1).
    pub fn www_authenticate(&self) -> String {
        format!(
            "Bearer error=\"invalid_token\", resource_metadata=\"{}/.well-known/oauth-protected-resource/mcp\"",
            self.issuer
        )
    }
}

pub fn router(st: Arc<FullState>) -> Router {
    Router::new()
        .route("/.well-known/oauth-protected-resource", get(prm))
        .route("/.well-known/oauth-protected-resource/mcp", get(prm))
        .route("/.well-known/oauth-authorization-server", get(as_metadata))
        .route("/register", post(register))
        .route("/authorize", get(authorize))
        // GET: Google returns here → consent page. POST: the operator's
        // Allow/Deny (same path, so no extra WAF exemption).
        .route(
            GOOGLE_CALLBACK_PATH,
            get(google_callback).post(consent_decision),
        )
        .route("/token", post(token))
        .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(st)
}

fn plain(status: StatusCode, msg: &str) -> Response {
    (
        status,
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        msg.to_string(),
    )
        .into_response()
}

fn misconfigured_response() -> Response {
    plain(
        StatusCode::SERVICE_UNAVAILABLE,
        "OAuth is enabled but not configured correctly. Check the OAuth panel on the SurgicalFS dashboard.",
    )
}

async fn prm(State(st): State<Arc<FullState>>) -> Response {
    if st.misconfigured.is_some() {
        return misconfigured_response();
    }
    no_store_json(json!({
        "resource": st.resource(),
        "authorization_servers": [st.issuer],
        "bearer_methods_supported": ["header"],
        "scopes_supported": [SCOPE],
    }))
}

async fn as_metadata(State(st): State<Arc<FullState>>) -> Response {
    if st.misconfigured.is_some() {
        return misconfigured_response();
    }
    let i = &st.issuer;
    no_store_json(json!({
        "issuer": i,
        "authorization_endpoint": format!("{i}/authorize"),
        "token_endpoint": format!("{i}/token"),
        "registration_endpoint": format!("{i}/register"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
        "scopes_supported": [SCOPE],
        "authorization_response_iss_parameter_supported": true,
    }))
}

async fn register(State(st): State<Arc<FullState>>, body: Option<Json<Value>>) -> Response {
    if st.misconfigured.is_some() {
        return misconfigured_response();
    }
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
    if redirect_uris.is_empty() || redirect_uris.len() > 10 {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "redirect_uris must list 1-10 URIs",
        );
    }
    if let Some(bad) = redirect_uris.iter().find(|u| !redirect_uri_allowed(u)) {
        tracing::warn!(target: "oauth", redirect_uri = truncate(bad).as_str(), "registration rejected: redirect_uri not allowed");
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "redirect_uri not allowed",
        );
    }
    let auth_method = req
        .get("token_endpoint_auth_method")
        .and_then(|v| v.as_str())
        .unwrap_or("client_secret_basic")
        .to_string();
    if !["none", "client_secret_post", "client_secret_basic"].contains(&auth_method.as_str()) {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "unsupported token_endpoint_auth_method",
        );
    }
    let client_name = truncate(
        req.get("client_name")
            .and_then(|v| v.as_str())
            .unwrap_or(""),
    );
    let (client_id, secret) = st.store.register_client(
        redirect_uris.clone(),
        client_name.clone(),
        auth_method.clone(),
    );
    // Not persisted here (a registration flood must not become a disk-write +
    // icacls flood): the client is saved with the first token issuance, which
    // immediately follows a real connect.
    tracing::info!(target: "oauth", client_name = client_name.as_str(), auth_method = auth_method.as_str(), "client registered (full)");

    let mut resp = json!({
        "client_id": client_id,
        "client_id_issued_at": chrono::Utc::now().timestamp(),
        "redirect_uris": redirect_uris,
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": auth_method,
        "client_name": client_name,
    });
    if let Some(s) = secret {
        resp["client_secret"] = json!(s);
        resp["client_secret_expires_at"] = json!(0);
    }
    (
        StatusCode::CREATED,
        [(header::CACHE_CONTROL, "no-store")],
        Json(resp),
    )
        .into_response()
}

fn redirect(location: String, extra_headers: Vec<(header::HeaderName, String)>) -> Response {
    let mut resp = (StatusCode::FOUND, [(header::LOCATION, location)]).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    for (k, v) in extra_headers {
        if let Ok(v) = v.parse() {
            resp.headers_mut().append(k, v);
        }
    }
    resp
}

fn txn_cookie(st: &FullState, value: &str, max_age: u64) -> String {
    let secure = if st.issuer.starts_with("https://") {
        "; Secure"
    } else {
        ""
    };
    format!("{TXN_COOKIE}={value}; Path={GOOGLE_CALLBACK_PATH}; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}")
}

fn read_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

fn s256(verifier: &str) -> String {
    use sha2::{Digest, Sha256};
    B64.encode(Sha256::digest(verifier.as_bytes()))
}

async fn authorize(
    State(st): State<Arc<FullState>>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if st.misconfigured.is_some() {
        return misconfigured_response();
    }
    let param = |k: &str| q.get(k).map(String::as_str).filter(|s| !s.is_empty());

    // Client + redirect_uri first: until both check out, errors go to the user
    // agent, never to a redirect.
    let Some(client_id) = param("client_id") else {
        return plain(StatusCode::BAD_REQUEST, "client_id is required");
    };
    let Some(client) = st.store.client(client_id) else {
        return plain(
            StatusCode::BAD_REQUEST,
            "unknown client_id (register first)",
        );
    };
    let Some(redirect_uri) = param("redirect_uri") else {
        return plain(StatusCode::BAD_REQUEST, "redirect_uri is required");
    };
    if !redirect_uri_allowed(redirect_uri)
        || !client.redirect_uris.iter().any(|u| u == redirect_uri)
    {
        tracing::warn!(target: "oauth", redirect_uri = truncate(redirect_uri).as_str(), "authorize rejected: redirect_uri not registered/allowed");
        return plain(
            StatusCode::BAD_REQUEST,
            "redirect_uri is not registered for this client",
        );
    }
    let state_param = param("state");
    let redirect_error = |error: &str, desc: &str| -> Response {
        let mut p = vec![
            ("error", error),
            ("error_description", desc),
            ("iss", st.issuer.as_str()),
        ];
        if let Some(s) = state_param {
            p.push(("state", s));
        }
        redirect(redirect_with(redirect_uri, &p), vec![])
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
    if let Some(resource) = param("resource") {
        // RFC 8707: tokens are only ever minted for this server's /mcp.
        if resource.trim_end_matches('/') != st.resource()
            && resource.trim_end_matches('/') != st.issuer
        {
            return redirect_error("invalid_target", "unknown resource");
        }
    }
    if state_param.is_some_and(|s| s.len() > 512) {
        return redirect_error("invalid_request", "state too long");
    }

    let txn_id = random_token();
    let google_verifier = format!("{}{}", random_token(), random_token()); // 86 chars
    let nonce = random_token();
    {
        let mut txns = st.txns.lock().unwrap_or_else(|e| e.into_inner());
        txns.retain(|_, t| t.created.elapsed() < TXN_TTL);
        // Evict instead of refusing: a flood of /authorize requests (anyone can
        // send them) must not lock the operator out. Per client first, then
        // globally — oldest first in both cases.
        let oldest = |txns: &HashMap<String, Txn>, only: Option<&str>| {
            txns.iter()
                .filter(|(_, t)| only.is_none_or(|c| t.client_id == c))
                .min_by_key(|(_, t)| t.created)
                .map(|(k, _)| k.clone())
        };
        while txns.values().filter(|t| t.client_id == client_id).count() >= MAX_TXNS_PER_CLIENT {
            match oldest(&txns, Some(client_id)) {
                Some(k) => txns.remove(&k),
                None => break,
            };
        }
        // Globally full: evict from the client holding the MOST pending
        // sign-ins (a flooder spreading across many client_ids still can't push
        // out a client with only one or two in flight).
        while txns.len() >= MAX_PENDING_CODES {
            let mut per_client: HashMap<&str, usize> = HashMap::new();
            for t in txns.values() {
                *per_client.entry(t.client_id.as_str()).or_default() += 1;
            }
            let busiest = per_client
                .into_iter()
                .max_by_key(|(_, n)| *n)
                .map(|(c, _)| c.to_string());
            match busiest.and_then(|c| oldest(&txns, Some(&c))) {
                Some(k) => txns.remove(&k),
                None => break,
            };
        }
        txns.insert(
            txn_id.clone(),
            Txn {
                client_id: client_id.to_string(),
                redirect_uri: redirect_uri.to_string(),
                code_challenge: code_challenge.to_string(),
                state: state_param.map(String::from),
                google_verifier: google_verifier.clone(),
                nonce: nonce.clone(),
                created: Instant::now(),
            },
        );
    }
    let google = redirect_with(
        &st.google_auth_url,
        &[
            ("client_id", &st.google_client_id),
            ("redirect_uri", &st.callback_url()),
            ("response_type", "code"),
            ("scope", "openid email"),
            ("state", &txn_id),
            ("nonce", &nonce),
            ("code_challenge", &s256(&google_verifier)),
            ("code_challenge_method", "S256"),
            ("prompt", "select_account"),
        ],
    );
    tracing::info!(target: "oauth", client_name = client.client_name.as_str(), "authorize: redirecting to Google sign-in");
    redirect(
        google,
        vec![(
            header::SET_COOKIE,
            txn_cookie(&st, &txn_id, TXN_TTL.as_secs()),
        )],
    )
}

/// Decode a JWT's claims segment WITHOUT signature verification. Only used on
/// an ID token received directly from Google's token endpoint over TLS.
fn jwt_claims(jwt: &str) -> Option<Value> {
    let payload = jwt.split('.').nth(1)?;
    let bytes = B64.decode(payload.trim_end_matches('=').as_bytes()).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Validate Google ID-token claims; `Ok(email)` (lowercased) on success.
fn check_id_token(claims: &Value, client_id: &str, nonce: &str) -> Result<String, &'static str> {
    let now = chrono::Utc::now().timestamp();
    let iss = claims.get("iss").and_then(Value::as_str).unwrap_or("");
    if !GOOGLE_ISSUERS.contains(&iss) {
        return Err("unexpected issuer");
    }
    let aud_ok = match claims.get("aud") {
        Some(Value::String(a)) => a == client_id,
        Some(Value::Array(a)) => a.iter().any(|v| v.as_str() == Some(client_id)),
        _ => false,
    };
    if !aud_ok {
        return Err("audience mismatch");
    }
    if claims
        .get("exp")
        .and_then(Value::as_i64)
        .is_none_or(|e| e <= now)
    {
        return Err("token expired");
    }
    if claims
        .get("iat")
        .and_then(Value::as_i64)
        .is_none_or(|i| i > now + CLOCK_SKEW_SECS)
    {
        return Err("issued in the future");
    }
    if !claims
        .get("nonce")
        .and_then(Value::as_str)
        .is_some_and(|n| ct_eq(n.as_bytes(), nonce.as_bytes()))
    {
        return Err("nonce mismatch");
    }
    let verified = match claims.get("email_verified") {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s == "true",
        _ => false,
    };
    if !verified {
        return Err("email not verified");
    }
    let email = claims
        .get("email")
        .and_then(Value::as_str)
        .map(str::trim)
        .ok_or("no email in ID token")?;
    if !email_shape_ok(email) {
        return Err("non-ASCII or malformed email");
    }
    Ok(email.to_ascii_lowercase())
}

/// Minimal HTML escaping for the consent page.
fn html_escape(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '&' => "&amp;".to_string(),
            '<' => "&lt;".to_string(),
            '>' => "&gt;".to_string(),
            '"' => "&quot;".to_string(),
            '\'' => "&#39;".to_string(),
            c if c.is_control() => "?".to_string(),
            c => c.to_string(),
        })
        .collect()
}

/// The consent interstitial: shown only after an allowlisted Google sign-in.
/// It names the requesting connector and asks for an explicit Allow, so the
/// operator can't be walked through someone else's authorization by a link.
/// Frame-blocked; the POST carries the consent id, which must match the
/// SameSite=Lax cookie (a cross-site form POST doesn't send that cookie).
fn consent_page(
    st: &FullState,
    consent_id: &str,
    c: &Consent,
    client: Option<&super::store::Client>,
) -> Response {
    let name = client
        .map(|cl| cl.client_name.as_str())
        .filter(|n| !n.is_empty())
        .unwrap_or("(unnamed client)");
    // The name is chosen by whoever registered the client: show it short and
    // labelled as self-reported, never as an endorsement.
    let name: String = name.chars().take(40).collect();
    let registered = client
        .and_then(|cl| {
            let t = chrono::DateTime::from_timestamp(cl.created_at, 0)?;
            let mins = (chrono::Utc::now().timestamp() - cl.created_at).max(0) / 60;
            let ago = match mins {
                0 => "just now".to_string(),
                m if m < 120 => format!("{m} min ago"),
                m if m < 2880 => format!("{} hours ago", m / 60),
                m => format!("{} days ago", m / 1440),
            };
            Some(format!("{ago} ({})", t.format("%Y-%m-%d %H:%M UTC")))
        })
        .unwrap_or_else(|| "unknown".into());
    let client_short: String = c.client_id.chars().take(10).collect();
    let dest = c
        .redirect_uri
        .split_once("://")
        .map(|(_, r)| r.split(['/', '?']).next().unwrap_or(r))
        .unwrap_or(&c.redirect_uri);
    let body = format!(
        r#"<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Authorize SurgicalFS access</title>
<style>body{{font-family:system-ui,sans-serif;max-width:520px;margin:48px auto;padding:0 20px;color:#222}}h1{{font-size:20px}}dl{{display:grid;grid-template-columns:max-content 1fr;gap:6px 14px;font-size:14px}}dt{{color:#666}}dd{{margin:0;word-break:break-all}}.warn{{background:#fff4e5;border:1px solid #f0b46c;border-radius:6px;padding:10px 12px;font-size:14px;margin:18px 0}}button{{font-size:15px;padding:9px 18px;border-radius:6px;border:1px solid #999;cursor:pointer;margin-right:8px}}.allow{{background:#1a7f37;color:#fff;border-color:#1a7f37;pointer-events:none;opacity:.5;animation:en 0s 1s forwards}}@keyframes en{{to{{pointer-events:auto;opacity:1}}}}.sr{{color:#888;font-size:12px}}</style></head>
<body><h1>Allow this connector to use your SurgicalFS server?</h1>
<dl><dt>Connector</dt><dd>{name} <span class="sr">(name supplied by the connector)</span></dd><dt>Client ID</dt><dd>{client_short}…</dd><dt>Registered</dt><dd>{registered}</dd><dt>Returns to</dt><dd>{dest}</dd><dt>Server</dt><dd>{issuer}</dd><dt>Signed in as</dt><dd>{email}</dd></dl>
<div class="warn"><b>Only click Allow if you just clicked Connect (or Reconnect) in Claude yourself.</b> If you opened a link someone sent you, click Deny — Allow would give that connector read/write access to your files.</div>
<form method="post" action="{path}"><input type="hidden" name="consent" value="{cid}">
<button class="allow" type="submit" name="decision" value="allow">Allow</button><button type="submit" name="decision" value="deny">Deny</button></form>
</body></html>"#,
        name = html_escape(&name),
        client_short = html_escape(&client_short),
        registered = html_escape(&registered),
        dest = html_escape(dest),
        issuer = html_escape(&st.issuer),
        email = html_escape(&c.sub),
        path = GOOGLE_CALLBACK_PATH,
        cid = html_escape(consent_id),
    );
    let mut resp = (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response();
    let h = resp.headers_mut();
    h.insert(header::X_FRAME_OPTIONS, "DENY".parse().unwrap());
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'"
            .parse()
            .unwrap(),
    );
    h.insert(header::REFERRER_POLICY, "no-referrer".parse().unwrap());
    if let Ok(v) = txn_cookie(st, consent_id, TXN_TTL.as_secs()).parse() {
        h.append(header::SET_COOKIE, v);
    }
    resp
}

async fn google_callback(
    State(st): State<Arc<FullState>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if st.misconfigured.is_some() {
        return misconfigured_response();
    }
    let clear_cookie = (header::SET_COOKIE, txn_cookie(&st, "", 0));
    let Some(state) = q.get("state").filter(|s| !s.is_empty()) else {
        return plain(StatusCode::BAD_REQUEST, "missing state");
    };
    // Single use: removed before any further check.
    let txn = st
        .txns
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(state.as_str());
    let Some(txn) = txn.filter(|t| t.created.elapsed() < TXN_TTL) else {
        return plain(
            StatusCode::BAD_REQUEST,
            "sign-in session expired or unknown — start again from Claude",
        );
    };
    // The browser that finishes the sign-in must be the one that started it.
    if !read_cookie(&headers, TXN_COOKIE).is_some_and(|c| ct_eq(c.as_bytes(), state.as_bytes())) {
        tracing::warn!(target: "oauth", "google callback rejected: state cookie missing or mismatched");
        return plain(
            StatusCode::BAD_REQUEST,
            "sign-in session mismatch — start again from Claude in the same browser",
        );
    }
    let to_client = |params: &[(&str, &str)]| -> Response {
        let mut p: Vec<(&str, &str)> = params.to_vec();
        p.push(("iss", st.issuer.as_str()));
        if let Some(s) = txn.state.as_deref() {
            p.push(("state", s));
        }
        redirect(
            redirect_with(&txn.redirect_uri, &p),
            vec![clear_cookie.clone()],
        )
    };
    if q.contains_key("error") {
        // The user cancelled at Google (or Google refused): tell the client.
        return to_client(&[
            ("error", "access_denied"),
            ("error_description", "Google sign-in was not completed"),
        ]);
    }
    let Some(code) = q.get("code").filter(|c| !c.is_empty()) else {
        return plain(StatusCode::BAD_REQUEST, "missing code");
    };

    let Some(http) = st.http.as_ref() else {
        return misconfigured_response();
    };
    let exchange = http
        .post(&st.google_token_url)
        .form(&[
            ("code", code.as_str()),
            ("client_id", st.google_client_id.as_str()),
            ("client_secret", st.google_client_secret.as_str()),
            ("redirect_uri", st.callback_url().as_str()),
            ("grant_type", "authorization_code"),
            ("code_verifier", txn.google_verifier.as_str()),
        ])
        .send()
        .await;
    let body: Value = match exchange {
        Ok(r) if r.status().is_success() => match r.json().await {
            Ok(v) => v,
            Err(e) => {
                tracing::error!(target: "oauth", "google token response unreadable: {e}");
                return plain(
                    StatusCode::BAD_GATEWAY,
                    "Google sign-in failed (bad token response)",
                );
            }
        },
        Ok(r) => {
            tracing::error!(target: "oauth", status = r.status().as_u16(), "google token exchange refused");
            return plain(StatusCode::BAD_GATEWAY, "Google sign-in failed (token exchange refused — check the client ID/secret and redirect URI)");
        }
        Err(e) => {
            tracing::error!(target: "oauth", "google token exchange failed: {e}");
            return plain(
                StatusCode::BAD_GATEWAY,
                "Google sign-in failed (could not reach Google)",
            );
        }
    };
    let Some(claims) = body
        .get("id_token")
        .and_then(Value::as_str)
        .and_then(jwt_claims)
    else {
        return plain(
            StatusCode::BAD_GATEWAY,
            "Google sign-in failed (no ID token)",
        );
    };
    let email = match check_id_token(&claims, &st.google_client_id, &txn.nonce) {
        Ok(e) => e,
        Err(why) => {
            tracing::warn!(target: "oauth", reason = why, "google ID token rejected");
            return plain(
                StatusCode::FORBIDDEN,
                "Google sign-in could not be verified.",
            );
        }
    };
    if !st.email_allowed(&email) {
        tracing::warn!(target: "oauth", email = truncate(&email).as_str(), "authorization DENIED: Google account not in allowed_emails");
        let mut resp = plain(
            StatusCode::FORBIDDEN,
            "This Google account is not allowed to use this SurgicalFS server.",
        );
        if let Ok(v) = clear_cookie.1.parse() {
            resp.headers_mut().append(header::SET_COOKIE, v);
        }
        return resp;
    }

    // Allowlisted and verified — now ask the operator to confirm explicitly.
    let consent_id = random_token();
    let consent = Consent {
        client_id: txn.client_id.clone(),
        redirect_uri: txn.redirect_uri.clone(),
        code_challenge: txn.code_challenge.clone(),
        state: txn.state.clone(),
        sub: email.clone(),
        epoch: st.store.epoch(),
        created: Instant::now(),
    };
    let page = consent_page(
        &st,
        &consent_id,
        &consent,
        st.store.client(&txn.client_id).as_ref(),
    );
    {
        let mut consents = st.consents.lock().unwrap_or_else(|e| e.into_inner());
        consents.retain(|_, c| c.created.elapsed() < TXN_TTL);
        while consents.len() >= MAX_CONSENTS {
            let oldest = consents
                .iter()
                .min_by_key(|(_, c)| c.created)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => consents.remove(&k),
                None => break,
            };
        }
        consents.insert(consent_id, consent);
    }
    tracing::info!(target: "oauth", email = truncate(&email).as_str(), "Google sign-in verified; awaiting consent");
    page
}

/// `POST /oauth/google/callback` — the operator's Allow/Deny on the consent
/// page. Only now is our authorization code issued.
async fn consent_decision(
    State(st): State<Arc<FullState>>,
    headers: HeaderMap,
    Form(f): Form<HashMap<String, String>>,
) -> Response {
    if st.misconfigured.is_some() {
        return misconfigured_response();
    }
    let Some(consent_id) = f.get("consent").filter(|s| !s.is_empty()) else {
        return plain(StatusCode::BAD_REQUEST, "missing consent id");
    };
    // Same browser that saw the page (SameSite=Lax: no cookie on a cross-site
    // POST, so a forged auto-submitting form fails here).
    if !read_cookie(&headers, TXN_COOKIE)
        .is_some_and(|c| ct_eq(c.as_bytes(), consent_id.as_bytes()))
    {
        tracing::warn!(target: "oauth", "consent rejected: cookie missing or mismatched");
        return plain(
            StatusCode::BAD_REQUEST,
            "consent session mismatch — start again from Claude",
        );
    }
    let consent = st
        .consents
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(consent_id.as_str());
    let Some(c) = consent.filter(|c| c.created.elapsed() < TXN_TTL) else {
        return plain(
            StatusCode::BAD_REQUEST,
            "consent expired — start again from Claude",
        );
    };
    let clear_cookie = (header::SET_COOKIE, txn_cookie(&st, "", 0));
    let to_client = |params: &[(&str, &str)]| -> Response {
        let mut p: Vec<(&str, &str)> = params.to_vec();
        p.push(("iss", st.issuer.as_str()));
        if let Some(s) = c.state.as_deref() {
            p.push(("state", s));
        }
        redirect(
            redirect_with(&c.redirect_uri, &p),
            vec![clear_cookie.clone()],
        )
    };
    if f.get("decision").map(String::as_str) != Some("allow") {
        tracing::info!(target: "oauth", "authorization DENIED by the operator on the consent page");
        return to_client(&[
            ("error", "access_denied"),
            ("error_description", "the request was denied"),
        ]);
    }
    if c.epoch != st.store.epoch() || !st.email_allowed(&c.sub) {
        return to_client(&[
            ("error", "access_denied"),
            ("error_description", "authorization revoked"),
        ]);
    }
    let our_code = random_token();
    {
        let mut codes = st.codes.lock().unwrap_or_else(|e| e.into_inner());
        codes.retain(|_, x| x.created.elapsed() < CODE_TTL);
        if codes.len() >= MAX_PENDING_CODES {
            return to_client(&[("error", "temporarily_unavailable")]);
        }
        codes.insert(
            our_code.clone(),
            IssuedCode {
                client_id: c.client_id.clone(),
                redirect_uri: c.redirect_uri.clone(),
                code_challenge: c.code_challenge.clone(),
                sub: c.sub.clone(),
                epoch: c.epoch,
                created: Instant::now(),
            },
        );
    }
    tracing::info!(target: "oauth", email = truncate(&c.sub).as_str(), "authorization granted (Google sign-in + consent)");
    to_client(&[("code", our_code.as_str())])
}

/// Client authentication at `/token`: `client_id` from the form or HTTP Basic;
/// confidential clients must present the matching secret.
fn authenticate_client(
    st: &FullState,
    headers: &HeaderMap,
    f: &HashMap<String, String>,
) -> Result<String, Box<Response>> {
    let basic = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Basic "))
        .and_then(|b| {
            base64::engine::general_purpose::STANDARD
                .decode(b.trim())
                .ok()
        })
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|s| {
            s.split_once(':').map(|(i, p)| {
                // RFC 6749 §2.3.1: form-urlencoded before Basic encoding.
                let dec = |x: &str| percent_decode(x);
                (dec(i), dec(p))
            })
        });
    let (client_id, secret) = match (&basic, f.get("client_id")) {
        (Some((i, p)), _) => (i.clone(), Some(p.clone())),
        (None, Some(i)) => (i.clone(), f.get("client_secret").cloned()),
        (None, None) => {
            return Err(Box::new(oauth_error(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                "client authentication required",
            )))
        }
    };
    let Some(client) = st.store.client(&client_id) else {
        return Err(Box::new(oauth_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "unknown client",
        )));
    };
    if let Some(expected) = &client.secret_sha256 {
        let ok = secret
            .as_deref()
            .is_some_and(|s| ct_eq(sha256_hex(s).as_bytes(), expected.as_bytes()));
        if !ok {
            return Err(Box::new(oauth_error(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                "client authentication failed",
            )));
        }
    }
    Ok(client_id)
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        // `i + 2 < len` ⇒ both hex digits are in bounds.
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (
                (b[i + 1] as char).to_digit(16),
                (b[i + 2] as char).to_digit(16),
            ) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Issue tokens unless a revocation happened since `epoch` was captured.
fn tokens_response(
    st: &FullState,
    client_id: &str,
    sub: &str,
    family: Option<&str>,
    epoch: u64,
) -> Response {
    let Some(set) = st
        .store
        .issue_tokens(sub, client_id, &st.resource(), family, epoch)
    else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "authorization revoked",
        );
    };
    (
        StatusCode::OK,
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::PRAGMA, "no-cache"),
        ],
        Json(json!({
            "access_token": set.access_token,
            "token_type": "Bearer",
            "expires_in": set.expires_in,
            "refresh_token": set.refresh_token,
            "scope": SCOPE,
        })),
    )
        .into_response()
}

async fn token(
    State(st): State<Arc<FullState>>,
    headers: HeaderMap,
    Form(f): Form<HashMap<String, String>>,
) -> Response {
    if st.misconfigured.is_some() {
        return misconfigured_response();
    }
    let client_id = match authenticate_client(&st, &headers, &f) {
        Ok(c) => c,
        Err(resp) => return *resp,
    };
    let param = |k: &str| f.get(k).map(String::as_str).filter(|s| !s.is_empty());
    let resp = match param("grant_type") {
        Some("authorization_code") => {
            let (Some(code), Some(verifier)) = (param("code"), param("code_verifier")) else {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "code and code_verifier are required",
                );
            };
            let issued = st
                .codes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(code);
            let Some(issued) = issued.filter(|c| c.created.elapsed() < CODE_TTL) else {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "unknown or expired code",
                );
            };
            if issued.client_id != client_id {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "code was issued to another client",
                );
            }
            if param("redirect_uri").is_some_and(|r| r != issued.redirect_uri) {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "redirect_uri mismatch",
                );
            }
            if !pkce_s256_matches(verifier, &issued.code_challenge) {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "PKCE verification failed",
                );
            }
            if !st.email_allowed(&issued.sub) {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "account no longer allowed",
                );
            }
            tracing::info!(target: "oauth", "authorization code redeemed (full)");
            tokens_response(&st, &client_id, &issued.sub, None, issued.epoch)
        }
        Some("refresh_token") => {
            let Some(rt) = param("refresh_token") else {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "refresh_token is required",
                );
            };
            let (rec, epoch) = match st.store.redeem_refresh_token(rt, &client_id) {
                Ok(x) => x,
                Err(_) => {
                    st.store.persist_best_effort().await;
                    return oauth_error(
                        StatusCode::BAD_REQUEST,
                        "invalid_grant",
                        "invalid or expired refresh token",
                    );
                }
            };
            if !st.email_allowed(&rec.sub) {
                st.store.persist_best_effort().await;
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "account no longer allowed",
                );
            }
            tracing::info!(target: "oauth", "token refreshed (full)");
            tokens_response(&st, &client_id, &rec.sub, Some(&rec.family), epoch)
        }
        _ => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "unsupported_grant_type",
                "supported: authorization_code, refresh_token",
            )
        }
    };
    st.store.persist_best_effort().await;
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use tower::ServiceExt; // for `oneshot`

    const ISSUER: &str = "https://mcp.example.com";
    const CB: &str = "https://claude.ai/api/mcp/auth_callback";
    const GID: &str = "gid.apps.googleusercontent.com";
    // Challenge computed independently: openssl dgst -sha256 -binary | base64url.
    const VERIFIER: &str = "dBjftJeZ4CVP-mJ92ZhLGrfaKXy0UcYdcBGxUmS2w2PU";
    const CHALLENGE: &str = "vEm9Vss64Tjanm6hNRiUCnD_1GMd27qFDM5uSarildo";

    fn pe(s: &str) -> String {
        super::super::percent_encode(s)
    }

    fn settings() -> OAuthSettings {
        OAuthSettings {
            mode: "full".into(),
            issuer: format!("{ISSUER}/"),
            google_client_id: GID.into(),
            google_client_secret: "gsecret".into(),
            allowed_emails: vec!["Me@Example.com".into()],
        }
    }

    /// Mock Google token endpoint: returns an unsigned ID token built from the
    /// shared claims, and records the last form it received.
    struct MockGoogle {
        url: String,
        claims: Arc<Mutex<Value>>,
        last_form: Arc<Mutex<HashMap<String, String>>>,
    }

    async fn mock_google() -> MockGoogle {
        let claims = Arc::new(Mutex::new(json!({})));
        let last_form = Arc::new(Mutex::new(HashMap::new()));
        let (c, lf) = (claims.clone(), last_form.clone());
        let app = Router::new().route(
            "/token",
            post(move |Form(f): Form<HashMap<String, String>>| {
                let (c, lf) = (c.clone(), lf.clone());
                async move {
                    *lf.lock().unwrap() = f;
                    let payload = B64.encode(serde_json::to_vec(&*c.lock().unwrap()).unwrap());
                    Json(json!({ "id_token": format!("eyJhbGciOiJSUzI1NiJ9.{payload}.sig") }))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        MockGoogle {
            url: format!("http://{addr}/token"),
            claims,
            last_form,
        }
    }

    fn state_with(google: &MockGoogle) -> Arc<FullState> {
        Arc::new(FullState::with_google_urls(
            &settings(),
            Store::in_memory(),
            "https://accounts.example/auth",
            &google.url,
        ))
    }

    async fn send(app: Router, req: Request<Body>) -> (StatusCode, HeaderMap, String) {
        let resp = app.oneshot(req).await.unwrap();
        let (status, headers) = (resp.status(), resp.headers().clone());
        let body = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        (status, headers, String::from_utf8_lossy(&body).into_owned())
    }

    fn get_req(uri: &str, cookie: Option<&str>) -> Request<Body> {
        let mut b = Request::get(uri);
        if let Some(c) = cookie {
            b = b.header(header::COOKIE, c);
        }
        b.body(Body::empty()).unwrap()
    }

    fn post_form(uri: &str, form: &str, basic: Option<&str>) -> Request<Body> {
        let mut b = Request::post(uri).header("content-type", "application/x-www-form-urlencoded");
        if let Some(bs) = basic {
            b = b.header(header::AUTHORIZATION, format!("Basic {bs}"));
        }
        b.body(Body::from(form.to_string())).unwrap()
    }

    fn qp(url: &str, key: &str) -> Option<String> {
        url.split_once('?')?
            .1
            .split('&')
            .find_map(|kv| kv.strip_prefix(&format!("{key}=")).map(String::from))
    }

    async fn register_client(app: Router, auth_method: &str) -> (String, Option<String>) {
        let body = json!({ "client_name": "Claude", "redirect_uris": [CB], "token_endpoint_auth_method": auth_method });
        let req = Request::post("/register")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let (st, _, body) = send(app, req).await;
        assert_eq!(st, StatusCode::CREATED, "{body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        (
            v["client_id"].as_str().unwrap().to_string(),
            v["client_secret"].as_str().map(String::from),
        )
    }

    fn authorize_uri(client_id: &str) -> String {
        format!(
            "/authorize?response_type=code&client_id={client_id}&redirect_uri={}&code_challenge={CHALLENGE}&code_challenge_method=S256&state=claude-state&resource={}",
            pe(CB),
            pe(&format!("{ISSUER}/mcp"))
        )
    }

    /// Run /authorize → (txn state, google nonce, google code_challenge, cookie pair).
    async fn start(app: Router, client_id: &str) -> (String, String, String, String) {
        let (st, h, body) = send(app, get_req(&authorize_uri(client_id), None)).await;
        assert_eq!(st, StatusCode::FOUND, "{body}");
        let loc = h[header::LOCATION].to_str().unwrap().to_string();
        assert!(loc.starts_with("https://accounts.example/auth?"));
        assert_eq!(qp(&loc, "client_id").as_deref(), Some(GID));
        assert_eq!(
            qp(&loc, "redirect_uri").as_deref(),
            Some("https%3A%2F%2Fmcp.example.com%2Foauth%2Fgoogle%2Fcallback")
        );
        assert_eq!(qp(&loc, "scope").as_deref(), Some("openid%20email"));
        let cookie = h[header::SET_COOKIE].to_str().unwrap().to_string();
        assert!(
            cookie.contains("HttpOnly")
                && cookie.contains("Secure")
                && cookie.contains("SameSite=Lax")
        );
        (
            qp(&loc, "state").unwrap(),
            qp(&loc, "nonce").unwrap(),
            qp(&loc, "code_challenge").unwrap(),
            cookie.split(';').next().unwrap().to_string(),
        )
    }

    fn good_claims(nonce: &str) -> Value {
        let now = chrono::Utc::now().timestamp();
        json!({
            "iss": "https://accounts.google.com", "aud": GID, "exp": now + 300, "iat": now,
            "nonce": nonce, "email": "me@example.com", "email_verified": true,
        })
    }

    /// Full browser leg: authorize → (mock) Google → callback → our code.
    async fn obtain_code(app: Router, google: &MockGoogle, client_id: &str) -> String {
        let (consent_id, cookie) = reach_consent(app.clone(), google, client_id).await;
        let (s, h, body) = send(app, consent_post(&consent_id, "allow", Some(&cookie))).await;
        assert_eq!(s, StatusCode::FOUND, "{body}");
        qp(h[header::LOCATION].to_str().unwrap(), "code").unwrap()
    }

    /// authorize → (mock) Google → callback → consent page. Returns the consent
    /// id embedded in the page and the cookie pair it set.
    async fn reach_consent(app: Router, google: &MockGoogle, client_id: &str) -> (String, String) {
        let (txn, nonce, _, cookie) = start(app.clone(), client_id).await;
        *google.claims.lock().unwrap() = good_claims(&nonce);
        let (s, h, body) = send(
            app,
            get_req(
                &format!("{GOOGLE_CALLBACK_PATH}?state={txn}&code=g"),
                Some(&cookie),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{body}");
        consent_from_page(&h, &body)
    }

    fn consent_from_page(h: &HeaderMap, body: &str) -> (String, String) {
        let id = body
            .split("name=\"consent\" value=\"")
            .nth(1)
            .and_then(|r| r.split('"').next())
            .expect("consent id in page")
            .to_string();
        let cookie = h[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        assert_eq!(
            cookie,
            format!("sfs_oauth_txn={id}"),
            "cookie bound to consent"
        );
        (id, cookie)
    }

    fn consent_post(consent_id: &str, decision: &str, cookie: Option<&str>) -> Request<Body> {
        let mut b = Request::post(GOOGLE_CALLBACK_PATH)
            .header("content-type", "application/x-www-form-urlencoded");
        if let Some(c) = cookie {
            b = b.header(header::COOKIE, c);
        }
        b.body(Body::from(format!(
            "consent={consent_id}&decision={decision}"
        )))
        .unwrap()
    }

    #[test]
    fn validate_settings() {
        assert_eq!(validate(&settings()).unwrap(), ISSUER);
        let with = |f: &dyn Fn(&mut OAuthSettings)| {
            let mut s = settings();
            f(&mut s);
            validate(&s)
        };
        assert!(with(&|s| s.issuer = "mcp.example.com".into()).is_err());
        assert!(with(&|s| s.issuer = "https://mcp.example.com/path".into()).is_err());
        assert!(with(&|s| s.issuer = "http://mcp.example.com".into()).is_err());
        assert!(with(&|s| s.issuer = "https://user@mcp.example.com".into()).is_err());
        assert!(with(&|s| s.issuer = "http://127.0.0.1:8787".into()).is_ok());
        assert!(with(&|s| s.google_client_id = " ".into()).is_err());
        assert!(with(&|s| s.google_client_secret = String::new()).is_err());
        assert!(with(&|s| s.allowed_emails = vec![]).is_err());
        assert!(with(&|s| s.allowed_emails = vec!["nope".into()]).is_err());
        assert!(with(&|s| s.allowed_emails = vec!["@x.com".into()]).is_err());
    }

    #[tokio::test]
    async fn full_flow_google_signin_to_tokens_and_refresh() {
        let google = mock_google().await;
        let st = state_with(&google);
        let app = router(st.clone());

        // Discovery uses the configured issuer, not the Host header.
        let (s, _, body) = send(
            app.clone(),
            get_req("/.well-known/oauth-authorization-server", None),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["issuer"], ISSUER);
        assert_eq!(v["authorization_response_iss_parameter_supported"], true);

        let (client_id, secret) = register_client(app.clone(), "none").await;
        assert!(secret.is_none());
        let (txn, nonce, google_challenge, cookie) = start(app.clone(), &client_id).await;
        *google.claims.lock().unwrap() = good_claims(&nonce);

        let (s, h, body) = send(
            app.clone(),
            get_req(
                &format!("{GOOGLE_CALLBACK_PATH}?state={txn}&code=gcode"),
                Some(&cookie),
            ),
        )
        .await;
        // Consent page: names the connector + account, frame-blocked, no code yet.
        assert_eq!(s, StatusCode::OK, "{body}");
        assert!(h.get(header::LOCATION).is_none());
        assert_eq!(h[header::X_FRAME_OPTIONS], "DENY");
        assert!(h[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .contains("frame-ancestors 'none'"));
        assert!(
            body.contains("Claude")
                && body.contains("me@example.com")
                && body.contains("claude.ai")
        );
        let (consent_id, consent_cookie) = consent_from_page(&h, &body);
        let (s, h, body) = send(
            app.clone(),
            consent_post(&consent_id, "allow", Some(&consent_cookie)),
        )
        .await;
        assert_eq!(s, StatusCode::FOUND, "{body}");
        let loc = h[header::LOCATION].to_str().unwrap().to_string();
        assert!(loc.starts_with(CB));
        assert_eq!(qp(&loc, "state").as_deref(), Some("claude-state"));
        assert_eq!(
            qp(&loc, "iss").as_deref(),
            Some("https%3A%2F%2Fmcp.example.com")
        );
        let code = qp(&loc, "code").unwrap();
        // The server→Google leg used PKCE + the secret + the exact callback URI.
        {
            let f = google.last_form.lock().unwrap();
            assert_eq!(f["code"], "gcode");
            assert_eq!(f["client_secret"], "gsecret");
            assert_eq!(f["redirect_uri"], format!("{ISSUER}{GOOGLE_CALLBACK_PATH}"));
            assert_eq!(s256(&f["code_verifier"]), google_challenge);
        }

        let form = format!(
            "grant_type=authorization_code&code={code}&code_verifier={VERIFIER}&client_id={client_id}&redirect_uri={}",
            pe(CB)
        );
        let (s, _, body) = send(app.clone(), post_form("/token", &form, None)).await;
        assert_eq!(s, StatusCode::OK, "{body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        let access = v["access_token"].as_str().unwrap().to_string();
        let refresh = v["refresh_token"].as_str().unwrap().to_string();
        assert!(st.check_bearer(Some(&format!("Bearer {access}"))));
        assert!(!st.check_bearer(Some("Bearer nope")));
        assert!(!st.check_bearer(None));

        // Code replay rejected.
        let (s, _, _) = send(app.clone(), post_form("/token", &form, None)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);

        // Refresh rotates; the old refresh token is dead.
        let rf = format!("grant_type=refresh_token&refresh_token={refresh}&client_id={client_id}");
        let (s, _, body) = send(app.clone(), post_form("/token", &rf, None)).await;
        assert_eq!(s, StatusCode::OK, "{body}");
        let (s, _, _) = send(app.clone(), post_form("/token", &rf, None)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);

        // Sign out all: the access token stops working immediately.
        st.store.revoke_all();
        assert!(!st.check_bearer(Some(&format!("Bearer {access}"))));
    }

    #[tokio::test]
    async fn callback_rejections_never_issue_a_code() {
        let google = mock_google().await;
        let st = state_with(&google);
        let app = router(st.clone());
        let (client_id, _) = register_client(app.clone(), "none").await;

        type Mutate = Box<dyn Fn(&mut Value)>;
        let bad_claims: Vec<(&str, Mutate)> = vec![
            (
                "disallowed email",
                Box::new(|c| c["email"] = json!("stranger@example.com")),
            ),
            (
                "unverified email",
                Box::new(|c| c["email_verified"] = json!(false)),
            ),
            ("nonce mismatch", Box::new(|c| c["nonce"] = json!("other"))),
            (
                "wrong audience",
                Box::new(|c| c["aud"] = json!("someone-else")),
            ),
            (
                "wrong issuer",
                Box::new(|c| c["iss"] = json!("https://evil.example")),
            ),
            ("expired", Box::new(|c| c["exp"] = json!(1))),
        ];
        for (what, mutate) in bad_claims {
            let (txn, nonce, _, cookie) = start(app.clone(), &client_id).await;
            let mut c = good_claims(&nonce);
            mutate(&mut c);
            *google.claims.lock().unwrap() = c;
            let (s, h, _) = send(
                app.clone(),
                get_req(
                    &format!("{GOOGLE_CALLBACK_PATH}?state={txn}&code=g"),
                    Some(&cookie),
                ),
            )
            .await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{what}");
            assert!(
                h.get(header::LOCATION).is_none(),
                "{what}: must not redirect"
            );
        }

        // Missing / mismatched browser cookie (login CSRF).
        let (txn, nonce, _, _) = start(app.clone(), &client_id).await;
        *google.claims.lock().unwrap() = good_claims(&nonce);
        let (s, h, _) = send(
            app.clone(),
            get_req(
                &format!("{GOOGLE_CALLBACK_PATH}?state={txn}&code=g"),
                Some("sfs_oauth_txn=someone-elses"),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert!(h.get(header::LOCATION).is_none());
        // ...and that failed attempt burned the transaction (single use).
        let (s, _, _) = send(
            app.clone(),
            get_req(
                &format!("{GOOGLE_CALLBACK_PATH}?state={txn}&code=g"),
                Some(&format!("sfs_oauth_txn={txn}")),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (txn, _, _, _) = start(app.clone(), &client_id).await;
        let (s, _, _) = send(
            app.clone(),
            get_req(&format!("{GOOGLE_CALLBACK_PATH}?state={txn}&code=g"), None),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "no cookie at all");

        // User cancelled at Google → error back to the client, no code.
        let (txn, _, _, cookie) = start(app.clone(), &client_id).await;
        let (s, h, _) = send(
            app.clone(),
            get_req(
                &format!("{GOOGLE_CALLBACK_PATH}?state={txn}&error=access_denied"),
                Some(&cookie),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::FOUND);
        let loc = h[header::LOCATION].to_str().unwrap();
        assert_eq!(qp(loc, "error").as_deref(), Some("access_denied"));
        assert!(qp(loc, "code").is_none());
    }

    #[tokio::test]
    async fn authorize_and_token_client_checks() {
        let google = mock_google().await;
        let st = state_with(&google);
        let app = router(st.clone());

        // Unknown client → 400 page, no redirect.
        let (s, h, _) = send(app.clone(), get_req(&authorize_uri("unknown"), None)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert!(h.get(header::LOCATION).is_none());
        let (client_id, secret) = register_client(app.clone(), "client_secret_post").await;
        let secret = secret.unwrap();
        // Allowed by policy but NOT registered for this client → 400, no redirect.
        let other_cb = authorize_uri(&client_id)
            .replace(&pe(CB), &pe("https://claude.com/api/mcp/auth_callback"));
        let (s, h, _) = send(app.clone(), get_req(&other_cb, None)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert!(h.get(header::LOCATION).is_none());
        // Foreign resource indicator → error redirect.
        let foreign = authorize_uri(&client_id)
            .replace("resource=", "resource=https%3A%2F%2Fother.example&x=");
        let (s, h, _) = send(app.clone(), get_req(&foreign, None)).await;
        assert_eq!(s, StatusCode::FOUND);
        assert_eq!(
            qp(h[header::LOCATION].to_str().unwrap(), "error").as_deref(),
            Some("invalid_target")
        );

        let code = obtain_code(app.clone(), &google, &client_id).await;
        let base = format!("grant_type=authorization_code&code={code}&code_verifier={VERIFIER}");
        // Missing / wrong secret → invalid_client, before the code is touched.
        let (s, _, body) = send(
            app.clone(),
            post_form("/token", &format!("{base}&client_id={client_id}"), None),
        )
        .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        assert!(body.contains("invalid_client"));
        let (s, _, _) = send(
            app.clone(),
            post_form(
                "/token",
                &format!("{base}&client_id={client_id}&client_secret=wrong"),
                None,
            ),
        )
        .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        // Another (public) client can't redeem it (and that burns the code).
        let (other_id, _) = register_client(app.clone(), "none").await;
        let (s, _, body) = send(
            app.clone(),
            post_form("/token", &format!("{base}&client_id={other_id}"), None),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert!(body.contains("invalid_grant"));

        // Fresh code, HTTP Basic client auth → tokens.
        let code = obtain_code(app.clone(), &google, &client_id).await;
        let basic =
            base64::engine::general_purpose::STANDARD.encode(format!("{client_id}:{secret}"));
        let (s, _, body) = send(
            app.clone(),
            post_form(
                "/token",
                &format!("grant_type=authorization_code&code={code}&code_verifier={VERIFIER}"),
                Some(&basic),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{body}");
    }

    /// F2: the code is only issued after an explicit Allow from the same
    /// browser; Deny, a forged/missing cookie, a replay, or a revocation in
    /// between never yield a code.
    #[tokio::test]
    async fn consent_step_guards() {
        let google = mock_google().await;
        let st = state_with(&google);
        let app = router(st.clone());
        let (client_id, _) = register_client(app.clone(), "none").await;

        // Deny → access_denied back to the client, no code.
        let (id, cookie) = reach_consent(app.clone(), &google, &client_id).await;
        let (s, h, _) = send(app.clone(), consent_post(&id, "deny", Some(&cookie))).await;
        assert_eq!(s, StatusCode::FOUND);
        let loc = h[header::LOCATION].to_str().unwrap();
        assert_eq!(qp(loc, "error").as_deref(), Some("access_denied"));
        assert!(qp(loc, "code").is_none());

        // Cross-site forged POST (no cookie) or someone else's cookie → 400.
        let (id, cookie) = reach_consent(app.clone(), &google, &client_id).await;
        for bad in [None, Some("sfs_oauth_txn=other")] {
            let (s, h, _) = send(app.clone(), consent_post(&id, "allow", bad)).await;
            assert_eq!(s, StatusCode::BAD_REQUEST);
            assert!(h.get(header::LOCATION).is_none());
        }
        // The legit browser can still decide (the forgeries didn't consume it)…
        let (s, h, _) = send(app.clone(), consent_post(&id, "allow", Some(&cookie))).await;
        assert_eq!(s, StatusCode::FOUND);
        assert!(qp(h[header::LOCATION].to_str().unwrap(), "code").is_some());
        // …exactly once.
        let (s, _, _) = send(app.clone(), consent_post(&id, "allow", Some(&cookie))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);

        // "Sign out all" between sign-in and Allow → no code.
        let (id, cookie) = reach_consent(app.clone(), &google, &client_id).await;
        st.revoke_all();
        let (s, _, _) = send(app.clone(), consent_post(&id, "allow", Some(&cookie))).await;
        assert_eq!(
            s,
            StatusCode::BAD_REQUEST,
            "revoke_all discards pending consents"
        );

        // A code issued before "sign out all" can't be redeemed after it.
        let code = obtain_code(app.clone(), &google, &client_id).await;
        st.revoke_all();
        let form = format!(
            "grant_type=authorization_code&code={code}&code_verifier={VERIFIER}&client_id={client_id}"
        );
        let (s, _, _) = send(app.clone(), post_form("/token", &form, None)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }

    /// F3: flooding /authorize can't lock the operator out — the oldest
    /// pending sign-ins are evicted, the newest always works.
    #[tokio::test]
    async fn authorize_flood_evicts_instead_of_refusing() {
        let google = mock_google().await;
        let st = state_with(&google);
        let app = router(st.clone());
        let (client_id, _) = register_client(app.clone(), "none").await;
        for _ in 0..(MAX_TXNS_PER_CLIENT * 3) {
            let (s, _, _) = send(app.clone(), get_req(&authorize_uri(&client_id), None)).await;
            assert_eq!(s, StatusCode::FOUND);
        }
        assert!(st.txns.lock().unwrap().len() <= MAX_TXNS_PER_CLIENT);
        // The operator's sign-in, started after the flood, completes.
        let code = obtain_code(app.clone(), &google, &client_id).await;
        assert!(!code.is_empty());
    }

    /// R2: a flood spread across many client_ids hits the GLOBAL cap; eviction
    /// takes from the busiest clients, so a victim with one sign-in in flight
    /// (started BEFORE the flood) still completes.
    #[tokio::test]
    async fn global_flood_evicts_busiest_not_victim() {
        let google = mock_google().await;
        let st = state_with(&google);
        let app = router(st.clone());
        let (victim, _) = register_client(app.clone(), "none").await;
        let (txn, nonce, _, cookie) = start(app.clone(), &victim).await;
        let mut flooders = Vec::new();
        for _ in 0..(MAX_PENDING_CODES / MAX_TXNS_PER_CLIENT + 5) {
            flooders.push(register_client(app.clone(), "none").await.0);
        }
        for f in &flooders {
            for _ in 0..MAX_TXNS_PER_CLIENT {
                let (s, _, _) = send(app.clone(), get_req(&authorize_uri(f), None)).await;
                assert_eq!(s, StatusCode::FOUND);
            }
        }
        assert!(st.txns.lock().unwrap().len() <= MAX_PENDING_CODES);
        *google.claims.lock().unwrap() = good_claims(&nonce);
        let (s, _, body) = send(
            app.clone(),
            get_req(
                &format!("{GOOGLE_CALLBACK_PATH}?state={txn}&code=g"),
                Some(&cookie),
            ),
        )
        .await;
        assert_eq!(
            s,
            StatusCode::OK,
            "victim's sign-in survived the flood: {body}"
        );
    }

    /// F7: non-ASCII (Unicode-folding lookalike) emails never match.
    #[tokio::test]
    async fn non_ascii_email_rejected() {
        // KELVIN SIGN (U+212A) lowercases to ASCII 'k' under Unicode rules.
        let lookalike = "\u{212A}ate@example.com";
        let mut s = settings();
        s.allowed_emails = vec!["kate@example.com".into()];
        let st = FullState::new(&s, Store::in_memory());
        assert!(st.email_allowed("Kate@Example.com"));
        assert!(!st.email_allowed(lookalike));
        let mut c = good_claims("n");
        c["email"] = json!(lookalike);
        assert!(check_id_token(&c, GID, "n").is_err());
        let mut bad = settings();
        bad.allowed_emails = vec![lookalike.into()];
        assert!(validate(&bad).is_err());
    }

    /// F8 + F1: loopback issuer must be exact; an unreadable sidecar yields a
    /// fail-closed instance.
    #[tokio::test]
    async fn issuer_lookalikes_and_failed_instance() {
        let with_issuer = |i: &str| {
            let mut s = settings();
            s.issuer = i.into();
            validate(&s)
        };
        assert!(with_issuer("http://127.0.0.1.evil.com").is_err());
        assert!(with_issuer("http://localhost.evil.com").is_err());
        assert!(with_issuer("http://localhost:9").is_ok());
        assert!(with_issuer("http://[::1]:8787").is_ok());

        let st = Arc::new(FullState::failed("sidecar unreadable".into()));
        assert_eq!(st.misconfigured(), Some("sidecar unreadable"));
        assert!(!st.check_bearer(Some("Bearer anything")));
        let (s, _, _) = send(router(st), get_req("/authorize?client_id=x", None)).await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn misconfigured_fails_closed() {
        let mut s = settings();
        s.allowed_emails.clear();
        let st = Arc::new(FullState::new(&s, Store::in_memory()));
        assert!(st.misconfigured().is_some());
        let (tok, _) = st
            .store
            .mint_access_token("me@example.com", "c", &format!("{ISSUER}/mcp"));
        assert!(!st.check_bearer(Some(&format!("Bearer {tok}"))));
        let app = router(st);
        for path in [
            "/.well-known/oauth-authorization-server",
            "/authorize?client_id=x",
        ] {
            let (s, h, _) = send(app.clone(), get_req(path, None)).await;
            assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{path}");
            assert!(h.get(header::LOCATION).is_none());
        }
    }

    #[test]
    fn percent_decode_cases() {
        assert_eq!(percent_decode("a%20b+c%2Fd"), "a b c/d");
        assert_eq!(percent_decode("bad%zz%"), "bad%zz%");
        assert_eq!(percent_decode("%4"), "%4");
    }
}
