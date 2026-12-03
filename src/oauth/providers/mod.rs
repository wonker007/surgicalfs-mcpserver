//! Upstream sign-in providers for full-mode OAuth.
//!
//! A **provider** is a sign-in service the operator configured (kind `oidc` or
//! `github`), identified by an operator-chosen slug (`id`, which also appears in
//! the callback path `/oauth/{id}/callback`). Everything provider-specific lives
//! in this module: `full.rs` only calls the `Provider` methods below and never
//! branches on a kind or an id.
//!
//! Adding a provider kind = one new file + one `Provider` variant + one entry in
//! `KINDS` (and the match arms in `Provider`'s methods).
//!
//! `PROVIDER_PRESETS` is the ONLY place well-known sign-in services are named;
//! the presets are suggestions served to the dashboard, never consulted by the
//! sign-in code itself.

pub mod github;
pub mod oidc;

use std::sync::Mutex;
use std::time::Duration;

use serde_json::{json, Value};

use crate::state::ProviderSettings;

/// Known provider kinds.
pub const KINDS: &[&str] = &["oidc", "github"];

/// Network timeout for every upstream call.
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
/// Cap on any upstream response body (discovery documents, token responses,
/// API responses) — a hostile or broken upstream can't exhaust memory.
pub(crate) const MAX_UPSTREAM_BODY: usize = 256 * 1024;
/// Generic, non-identifying User-Agent for upstream API calls.
pub(crate) const USER_AGENT: &str = "surgicalfs-oauth";

/// A suggested provider configuration for the dashboard's "Add provider" form.
pub struct Preset {
    /// Label shown in the dashboard's picker.
    pub label: &'static str,
    pub kind: &'static str,
    /// Suggested provider id (slug); empty = the operator picks one.
    pub id: &'static str,
    /// Suggested display name on the sign-in page.
    pub name: &'static str,
    /// `oidc`: the issuer URL (empty = the operator enters one).
    pub issuer: &'static str,
    /// `github`: web / API base URLs.
    pub base_url: &'static str,
    pub api_url: &'static str,
}

/// Suggestions only — served to the dashboard so its form is data-driven.
pub const PROVIDER_PRESETS: &[Preset] = &[
    Preset {
        label: "Google",
        kind: "oidc",
        id: "google",
        name: "Google",
        issuer: "https://accounts.google.com",
        base_url: "",
        api_url: "",
    },
    Preset {
        label: "Microsoft",
        kind: "oidc",
        id: "microsoft",
        name: "Microsoft",
        issuer: "https://login.microsoftonline.com/common/v2.0",
        base_url: "",
        api_url: "",
    },
    Preset {
        label: "GitHub",
        kind: "github",
        id: "github",
        name: "GitHub",
        issuer: "",
        base_url: github::DEFAULT_BASE_URL,
        api_url: github::DEFAULT_API_URL,
    },
    Preset {
        label: "Other (OpenID Connect)",
        kind: "oidc",
        id: "",
        name: "",
        issuer: "",
        base_url: "",
        api_url: "",
    },
];

/// The presets as JSON for `GET /admin/oauth`.
pub fn presets_json() -> Value {
    Value::Array(
        PROVIDER_PRESETS
            .iter()
            .map(|p| {
                json!({
                    "label": p.label, "kind": p.kind, "id": p.id, "name": p.name,
                    "issuer": p.issuer, "base_url": p.base_url, "api_url": p.api_url,
                })
            })
            .collect(),
    )
}

/// Look up a preset by its suggested id.
pub fn preset(id: &str) -> Option<&'static Preset> {
    PROVIDER_PRESETS
        .iter()
        .find(|p| !p.id.is_empty() && p.id == id)
}

/// Who signed in, as verified by a provider.
#[derive(Clone, Debug, PartialEq)]
pub struct VerifiedIdentity {
    /// Validated upstream issuer (oidc: the token's `iss`, canonical form;
    /// github: the configured `base_url`).
    pub issuer: String,
    /// Immutable id at that issuer (oidc: `sub`; github: the numeric user id).
    pub subject: String,
    /// ASCII, lowercased — only if well-formed.
    pub email: Option<String>,
    /// True only when the provider explicitly asserted the email as verified.
    pub email_verified: bool,
    /// For humans, HONEST: the verified email, else a neutral
    /// `account <first 8 chars of subject>… at <issuer host>` (see
    /// `neutral_display`). Never an unverified email or a self-chosen name.
    pub display: String,
    /// What the account CALLS ITSELF (unverified `name` / `preferred_username`
    /// / login, or an unverified email) — sanitised, ≤100 chars. Only ever
    /// rendered labelled as unverified ("calls itself …").
    pub claimed_name: Option<String>,
}

/// Host of an issuer URL (for display), else the sanitised issuer.
pub fn issuer_host(issuer: &str) -> String {
    reqwest::Url::parse(issuer)
        .ok()
        .and_then(|u| u.host_str().map(String::from))
        .unwrap_or_else(|| sanitize(issuer, 80))
}

/// An issuer for humans: host plus path (the tenant, where the issuer has
/// one), e.g. `login.example.net/<tenant>/v2.0`; sanitised and bounded.
pub fn issuer_display(issuer: &str) -> String {
    match reqwest::Url::parse(issuer) {
        Ok(u) => sanitize(
            &format!(
                "{}{}",
                u.host_str().unwrap_or(""),
                u.path().trim_end_matches('/')
            ),
            160,
        ),
        Err(_) => sanitize(issuer, 160),
    }
}

/// The neutral display used when no verified email exists.
pub fn neutral_display(subject: &str, issuer: &str) -> String {
    let head: String = subject.chars().take(8).collect();
    let ell = if subject.chars().count() > 8 {
        "…"
    } else {
        ""
    };
    sanitize(
        &format!("account {head}{ell} at {}", issuer_host(issuer)),
        100,
    )
}

/// An optional self-reported name, sanitised; `None` if empty after cleaning.
pub(crate) fn claimed(s: Option<&str>) -> Option<String> {
    s.map(|v| sanitize(v.trim(), 100))
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Why a provider call failed. Messages never contain secrets, codes or tokens.
#[derive(Debug, Clone, PartialEq)]
pub enum ProviderError {
    /// The provider couldn't be reached or answered unusably (network, HTTP
    /// status, bad discovery document, misconfiguration).
    Unavailable(String),
    /// The provider answered with a client-side refusal (HTTP 4xx, an OAuth
    /// error such as a bad or replayed code). Does NOT mark the provider as
    /// broken on the dashboard (anyone can provoke it with a bogus code).
    Refused(String),
    /// The provider answered, but the sign-in failed validation (claims).
    Rejected(String),
}

impl std::fmt::Display for ProviderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable(m) => write!(f, "unavailable: {m}"),
            Self::Refused(m) => write!(f, "refused: {m}"),
            Self::Rejected(m) => write!(f, "rejected: {m}"),
        }
    }
}

/// Last observed health of a provider, for the dashboard.
pub(crate) struct StatusCell(Mutex<String>);

impl StatusCell {
    fn new() -> Self {
        Self(Mutex::new("unchecked".into()))
    }
    fn get(&self) -> String {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
    pub(crate) fn ready(&self) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = "ready".into();
    }
    /// Only network / 5xx / discovery problems mark the provider as broken.
    pub(crate) fn error(&self, e: &ProviderError) {
        if let ProviderError::Unavailable(m) = e {
            *self.0.lock().unwrap_or_else(|e| e.into_inner()) =
                format!("error: {}", sanitize(m, 160));
        }
    }
}

/// A configured, enabled provider (enum dispatch — no `dyn`).
pub enum Provider {
    Oidc(oidc::OidcProvider),
    GitHub(github::GitHubProvider),
}

impl Provider {
    /// Build from (already validated) settings, sharing one HTTP client.
    pub fn from_settings(s: &ProviderSettings, http: reqwest::Client) -> Result<Self, String> {
        validate_provider_settings(s, true)?;
        match s.kind.as_str() {
            "oidc" => Ok(Self::Oidc(oidc::OidcProvider::new(s, http))),
            "github" => Ok(Self::GitHub(github::GitHubProvider::new(s, http))),
            other => Err(format!("unknown provider kind '{other}'")),
        }
    }

    pub fn id(&self) -> &str {
        match self {
            Self::Oidc(p) => &p.id,
            Self::GitHub(p) => &p.id,
        }
    }

    pub fn name(&self) -> &str {
        match self {
            Self::Oidc(p) => &p.name,
            Self::GitHub(p) => &p.name,
        }
    }

    pub fn kind(&self) -> &str {
        match self {
            Self::Oidc(_) => "oidc",
            Self::GitHub(_) => "github",
        }
    }

    /// The fixed upstream issuer an EMAIL identity may match against (oidc:
    /// the configured issuer; github: `base_url`). A tenant-templated OIDC
    /// provider's sign-ins carry per-tenant issuers that never equal it, so
    /// they can never match by email (F7).
    pub fn fixed_issuer(&self) -> &str {
        match self {
            Self::Oidc(p) => p.issuer(),
            Self::GitHub(p) => p.base_url(),
        }
    }

    /// `Some(true)` when the provider is known (from discovery) to be
    /// tenant-templated; `None` when not yet known.
    pub fn templated(&self) -> Option<bool> {
        match self {
            Self::Oidc(p) => p.templated(),
            Self::GitHub(_) => Some(false),
        }
    }

    /// `"unchecked" | "ready" | "error: …"`.
    pub fn status(&self) -> String {
        match self {
            Self::Oidc(p) => p.status.get(),
            Self::GitHub(p) => p.status.get(),
        }
    }

    /// Where to send the browser to sign in.
    pub async fn authorize_url(
        &self,
        redirect_uri: &str,
        state: &str,
        nonce: &str,
        pkce_challenge: &str,
    ) -> Result<String, ProviderError> {
        match self {
            Self::Oidc(p) => {
                p.authorize_url(redirect_uri, state, nonce, pkce_challenge)
                    .await
            }
            Self::GitHub(p) => Ok(p.authorize_url(redirect_uri, state, pkce_challenge)),
        }
    }

    /// Exchange the provider's code (server-side) for a verified identity.
    pub async fn exchange(
        &self,
        code: &str,
        redirect_uri: &str,
        pkce_verifier: &str,
        nonce: &str,
    ) -> Result<VerifiedIdentity, ProviderError> {
        match self {
            Self::Oidc(p) => p.exchange(code, redirect_uri, pkce_verifier, nonce).await,
            Self::GitHub(p) => p.exchange(code, redirect_uri, pkce_verifier).await,
        }
    }

    /// Reachability / configuration check for the dashboard's "Test" button.
    pub async fn check(&self) -> Result<String, ProviderError> {
        match self {
            Self::Oidc(p) => p.check().await,
            Self::GitHub(p) => p.check().await,
        }
    }
}

/// The HTTP client every provider uses: 10 s timeout, NEVER follows redirects
/// (a redirect could carry a code/secret elsewhere). `Err` = fail closed —
/// never `reqwest::Client::new()`, which panics if TLS init fails.
pub fn http_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(HTTP_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("HTTPS client unavailable: {e}"))
}

/// An upstream URL is acceptable iff it is `https://host…`, or plain
/// `http://` with an EXACT loopback host (tests / local identity providers).
/// No userinfo, no fragment, printable ASCII only.
pub fn endpoint_url_ok(s: &str) -> bool {
    if s.is_empty()
        || s.len() > 512
        || !s.bytes().all(|b| b.is_ascii_graphic())
        || s.contains(['#', '@', '\\'])
    {
        return false;
    }
    let Ok(u) = reqwest::Url::parse(s) else {
        return false;
    };
    if !u.username().is_empty() || u.password().is_some() || u.fragment().is_some() {
        return false;
    }
    match u.scheme() {
        "https" => u.host_str().is_some_and(|h| !h.is_empty()),
        "http" => {
            // The raw text must name the loopback host literally (no numeric
            // forms that a parser normalises).
            let rest = &s["http://".len().min(s.len())..];
            let host_ok = ["127.0.0.1", "localhost", "[::1]"].iter().any(|h| {
                rest.strip_prefix(h)
                    .is_some_and(|r| r.is_empty() || r.starts_with([':', '/', '?']))
            });
            s.starts_with("http://")
                && host_ok
                && matches!(u.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"))
        }
        _ => false,
    }
}

/// Issuer URLs additionally carry no query (OIDC Discovery §2).
pub fn issuer_url_ok(s: &str) -> bool {
    endpoint_url_ok(s) && !s.contains('?')
}

/// Provider id: `[a-z0-9-]{1,32}`.
pub fn provider_id_ok(id: &str) -> bool {
    (1..=32).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Trim and apply defaults (name = id; GitHub base/API URLs).
pub fn normalize_provider(s: &ProviderSettings) -> ProviderSettings {
    let mut p = s.clone();
    p.id = p.id.trim().to_string();
    p.kind = p.kind.trim().to_ascii_lowercase();
    p.name = p.name.trim().to_string();
    if p.name.is_empty() {
        p.name = p.id.clone();
    }
    p.issuer = p.issuer.trim().to_string();
    p.client_id = p.client_id.trim().to_string();
    p.base_url = p.base_url.trim().trim_end_matches('/').to_string();
    p.api_url = p.api_url.trim().trim_end_matches('/').to_string();
    if p.kind == "github" {
        if p.base_url.is_empty() {
            p.base_url = github::DEFAULT_BASE_URL.to_string();
        }
        if p.api_url.is_empty() {
            p.api_url = github::DEFAULT_API_URL.to_string();
        }
    }
    p
}

/// Validate one provider entry. `require_complete` additionally demands the
/// client credentials (always required for an ENABLED provider).
pub fn validate_provider_settings(
    s: &ProviderSettings,
    require_complete: bool,
) -> Result<(), String> {
    if !provider_id_ok(&s.id) {
        return Err(format!(
            "provider id '{}' must be 1-32 characters of a-z, 0-9 and '-'",
            sanitize(&s.id, 40)
        ));
    }
    if !KINDS.contains(&s.kind.as_str()) {
        return Err(format!(
            "provider '{}': kind must be one of {KINDS:?}",
            s.id
        ));
    }
    if s.name.chars().count() > 64 || s.name.chars().any(char::is_control) {
        return Err(format!(
            "provider '{}': name must be at most 64 characters",
            s.id
        ));
    }
    match s.kind.as_str() {
        "oidc" => {
            if !s.issuer.is_empty() && !issuer_url_ok(&s.issuer) {
                return Err(format!(
                    "provider '{}': issuer must be an https:// URL (http:// only for loopback)",
                    s.id
                ));
            }
        }
        _ => {
            for (what, u) in [("base_url", &s.base_url), ("api_url", &s.api_url)] {
                if !u.is_empty() && !endpoint_url_ok(u) {
                    return Err(format!(
                        "provider '{}': {what} must be an https:// URL (http:// only for loopback)",
                        s.id
                    ));
                }
            }
        }
    }
    if s.client_id.len() > 512 || !s.client_id.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(format!("provider '{}': invalid client_id", s.id));
    }
    if s.client_secret.len() > 1024 || s.client_secret.chars().any(char::is_control) {
        return Err(format!("provider '{}': invalid client_secret", s.id));
    }
    if require_complete || s.enabled {
        if s.kind == "oidc" && s.issuer.is_empty() {
            return Err(format!("provider '{}': issuer is required", s.id));
        }
        if s.kind == "github" && (s.base_url.is_empty() || s.api_url.is_empty()) {
            return Err(format!(
                "provider '{}': base_url and api_url are required",
                s.id
            ));
        }
        if s.client_id.is_empty() {
            return Err(format!("provider '{}': client_id is required", s.id));
        }
        if s.client_secret.is_empty() {
            return Err(format!("provider '{}': client_secret is required", s.id));
        }
    }
    Ok(())
}

/// Control chars → `?`, bounded to `max` characters.
pub(crate) fn sanitize(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !is_format_char(*c))
        .take(max)
        // L2: line/paragraph separators break a line like a control char.
        .map(|c| {
            if c.is_control() || c == '\u{2028}' || c == '\u{2029}' {
                '?'
            } else {
                c
            }
        })
        .collect()
}

/// Unicode general category Cf (format characters: bidi overrides and
/// isolates, zero-width joiners/spaces, BOM, tag characters, …). These can
/// make an attacker-chosen name render differently from its bytes, so they
/// are STRIPPED wherever untrusted names are sanitised. (Hand-maintained
/// list of the Cf ranges in Unicode 15; no extra crate.)
pub fn is_format_char(c: char) -> bool {
    matches!(c as u32,
        0x00AD | 0x0600..=0x0605 | 0x061C | 0x06DD | 0x070F | 0x0890..=0x0891 | 0x08E2
        | 0x180E | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2064 | 0x2066..=0x206F
        | 0xFEFF | 0xFFF9..=0xFFFB | 0x110BD | 0x110CD | 0x13430..=0x1343F
        | 0x1BCA0..=0x1BCA3 | 0x1D173..=0x1D17A | 0xE0001 | 0xE0020..=0xE007F)
}

/// Read a response body as JSON, refusing anything larger than
/// `MAX_UPSTREAM_BODY`.
pub(crate) async fn read_json_capped(mut resp: reqwest::Response) -> Result<Value, ProviderError> {
    if resp
        .content_length()
        .is_some_and(|n| n > MAX_UPSTREAM_BODY as u64)
    {
        return Err(ProviderError::Unavailable("response too large".into()));
    }
    let mut buf: Vec<u8> = Vec::new();
    loop {
        match resp.chunk().await {
            Ok(Some(c)) => {
                if buf.len() + c.len() > MAX_UPSTREAM_BODY {
                    return Err(ProviderError::Unavailable("response too large".into()));
                }
                buf.extend_from_slice(&c);
            }
            Ok(None) => break,
            Err(e) => return Err(net_err(e)),
        }
    }
    serde_json::from_slice(&buf)
        .map_err(|_| ProviderError::Unavailable("response is not valid JSON".into()))
}

/// A reqwest error as a log-safe message (URL stripped — never a query).
pub(crate) fn net_err(e: reqwest::Error) -> ProviderError {
    let e = e.without_url();
    let kind = if e.is_timeout() {
        "timed out"
    } else if e.is_connect() {
        "could not connect"
    } else {
        "request failed"
    };
    ProviderError::Unavailable(kind.into())
}

/// `local@domain`, printable ASCII only. Non-ASCII addresses are refused
/// outright so Unicode case folding (e.g. U+212A KELVIN SIGN → `k`) can never
/// make a lookalike address match an allowed entry.
pub fn email_shape_ok(e: &str) -> bool {
    e.len() <= 254
        && e.bytes().all(|b| b.is_ascii_graphic())
        && e.split_once('@')
            .is_some_and(|(l, d)| !l.is_empty() && !d.is_empty() && !d.contains('@'))
}

/// Trim + ASCII-lowercase an email if it is well-formed.
pub fn normalize_email(e: &str) -> Option<String> {
    let e = e.trim();
    email_shape_ok(e).then(|| e.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_url_rule() {
        for ok in [
            "https://idp.example.com",
            "https://idp.example.com/realms/x",
            "http://127.0.0.1:9000/x",
            "http://localhost:1",
            "http://[::1]:80/a",
        ] {
            assert!(endpoint_url_ok(ok), "{ok}");
        }
        for bad in [
            "",
            "http://idp.example.com",
            "http://127.0.0.1.evil.com/",
            "http://localhost.evil.com",
            "http://2130706433/",
            "https://user@idp.example.com",
            "https://idp.example.com/#x",
            "ftp://idp.example.com",
            "https://idp.example.com/ x",
            "javascript:alert(1)",
        ] {
            assert!(!endpoint_url_ok(bad), "{bad}");
        }
        assert!(!issuer_url_ok("https://idp.example.com/?a=b"));
    }

    #[test]
    fn provider_validation_and_normalization() {
        let gh = normalize_provider(&ProviderSettings {
            id: " github ".into(),
            kind: "GitHub".into(),
            client_id: "cid".into(),
            client_secret: "fake".into(),
            enabled: true,
            ..Default::default()
        });
        assert_eq!(gh.id, "github");
        assert_eq!(gh.kind, "github");
        assert_eq!(gh.name, "github");
        assert_eq!(gh.base_url, github::DEFAULT_BASE_URL);
        assert!(validate_provider_settings(&gh, true).is_ok());
        let mut bad = gh.clone();
        bad.id = "Bad_Id".into();
        assert!(validate_provider_settings(&bad, false).is_err());
        let mut bad = gh.clone();
        bad.kind = "saml".into();
        assert!(validate_provider_settings(&bad, false).is_err());
        let mut incomplete = gh.clone();
        incomplete.client_secret.clear();
        assert!(validate_provider_settings(&incomplete, true).is_err());
        incomplete.enabled = false;
        assert!(validate_provider_settings(&incomplete, false).is_ok());
        let oidc = ProviderSettings {
            id: "idp".into(),
            kind: "oidc".into(),
            issuer: "http://idp.example.com".into(),
            client_id: "c".into(),
            client_secret: "s".into(),
            enabled: true,
            ..Default::default()
        };
        assert!(validate_provider_settings(&oidc, true).is_err());
        assert!(preset("google").is_some() && preset("").is_none());
        assert_eq!(presets_json().as_array().unwrap().len(), 4);
    }

    #[test]
    fn sanitize_strips_format_chars_and_controls() {
        // RLO override, zero-width space, BOM, tag char; control → '?'.
        assert_eq!(
            sanitize("ad\u{202E}nim\u{200B}\u{FEFF}\u{E0041}x\ny", 100),
            "adnimx?y"
        );
        assert_eq!(sanitize("\u{2066}ab\u{2069}", 1), "a");
        // Line and paragraph separators are shown as '?', like controls.
        assert_eq!(sanitize("a\u{2028}b\u{2029}c", 100), "a?b?c");
        assert!(is_format_char('\u{200D}') && !is_format_char('a') && !is_format_char('é'));
        assert_eq!(
            neutral_display("1234567890", "https://idp.example.com/x"),
            "account 12345678… at idp.example.com"
        );
        assert_eq!(
            neutral_display("42", "https://gh.example"),
            "account 42 at gh.example"
        );
        assert_eq!(claimed(Some(" \u{202E} ")), None);
        assert_eq!(
            issuer_display("https://login.example.net/72f9-tenant/v2.0/"),
            "login.example.net/72f9-tenant/v2.0"
        );
        assert_eq!(
            issuer_display("https://accounts.example.com"),
            "accounts.example.com"
        );
    }

    #[test]
    fn email_rules() {
        assert_eq!(
            normalize_email(" Me@Example.COM ").as_deref(),
            Some("me@example.com")
        );
        assert!(normalize_email("\u{212A}ate@example.com").is_none());
        assert!(normalize_email("nope").is_none());
        assert!(normalize_email("@x.com").is_none());
        assert!(normalize_email("a@b@c").is_none());
    }
}
