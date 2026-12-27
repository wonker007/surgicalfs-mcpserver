//! Full-mode OAuth 2.1 (`oauth_mode = "full"`): a real authorization server
//! whose login step is delegated to operator-configured sign-in providers
//! (`providers/`), plus the bearer guard for `/mcp`.
//!
//! Browser-facing paths are exactly `/authorize` and `/oauth/{provider}/callback`
//! (operators exempt these in their firewall).
//!
//! Flow (any MCP client):
//! 1. Discovery: PRM + AS metadata, issuer = the configured public origin.
//! 2. `POST /register` → a STATELESS sealed `client_id` (nothing stored; see
//!    `store.rs`); it becomes established — stored, persisted — at its first
//!    code redemption. Its redirect URIs must pass the LIVE policy;
//!    refused-but-unambiguous URIs become "app requests" on the dashboard.
//!    `GET /authorize?invite[=CODE]` shows an invite (changes nothing); its
//!    button `POST /authorize` (`invite` only) claims it for this browser
//!    (invite cookie) — the only pages where a code can ever be typed.
//! 3. `GET /authorize` (user's browser): client, exact registered redirect_uri,
//!    policy and PKCE S256 checked → a pending transaction bound to the
//!    browser by a random BINDER cookie (`__Host-sfs_oauth_txn` on https; the
//!    transaction stores only its SHA-256) → one active provider: 302 to it;
//!    several: a chooser page linking `/authorize?txn=…&provider=…`.
//! 4. `GET /authorize?txn&provider`: the binder cookie must match; the provider
//!    is bound to the transaction with a fresh nonce + PKCE verifier → 302 to
//!    it (`state` = txn id). An unavailable provider shows an error page and
//!    keeps the transaction so another provider can be chosen.
//! 5. `GET /oauth/{provider}/callback`: transaction looked up by `state`
//!    (single use) AND matched to the binder cookie (login-CSRF / code
//!    injection) AND the path's provider must be the bound one (mix-up) → the
//!    provider exchanges its code server-side → `VerifiedIdentity`.
//!    - Not on the live list: NEVER admitted here (R1). The attempt is
//!      recorded (informational) and a 403 page names the account (honest
//!      display + issuer incl. tenant) with a sealed, browser-bound ticket:
//!      "Add this account and continue" when this browser holds a claimed
//!      invite, else "open the invite link in this browser, then Continue".
//!    - Allowed: a consent page; an invite this browser holds is dropped.
//! 6. `POST /oauth/{provider}/callback` with `ticket` (Add / Continue) — the
//!    ONLY admission path: MAC, expiry, epoch, provider, browser binding,
//!    client + redirect URI re-checked; an invite claimed by THIS browser
//!    (checked before the lock, decided under it) admits the pinned
//!    identity, then the consent page.
//! 7. `POST /oauth/{provider}/callback` with `consent` (decision): binder
//!    cookie, checkbox + 1.5 s dwell, epoch + identity + client + redirect URI
//!    re-checked → only now is OUR code issued and the browser redirected to
//!    the client with `code`, `state` and `iss` (RFC 9207).
//! 8. `POST /token`: client authenticated (secret if confidential), code
//!    single-use + bound to client and redirect_uri, PKCE verified, identity +
//!    redirect URI re-checked → HMAC-signed access token (1h) + hashed
//!    refresh token (30d; rotated on every use, except for an app added by
//!    hand, below), both bound to the redirect URI.
//! 9. `/mcp`: `Authorization: Bearer` must verify (signature, expiry, audience;
//!    provider running and not blocked; client established and still listing
//!    the grant's redirect URI, which the live policy still allows; identity
//!    still on the live list); otherwise 401 + `WWW-Authenticate`.
//!
//! **An app added by hand** (dashboard; `store::Client::manual`, a fixed
//! client ID and secret for an AI service that does not register itself)
//! differs in two places, each decided from the STORED client, never from the
//! request: at step 3 it may send no `code_challenge` (the code is then marked
//! as having none, and only that app, authenticated with its secret and
//! sending no `code_verifier`, can redeem it at step 8; a code issued WITH a
//! challenge needs its verifier whoever asks); and its refresh token is not
//! rotated (the same token comes back; every other check stays, and a
//! refresh refused because the person or the redirect URI is no longer
//! allowed ends the token, as it uses up one that rotates). "Added by hand"
//! is `Client::is_by_hand`: the mark AND a stored secret. PKCE protects an
//! app that has a secret too (against a code put into another person's
//! session), so an app added by hand that sends a challenge is held to it
//! like any app; for a flow without one the AI service's own `state` check
//! is what protects it. The consent page says "added by the operator in this
//! server's dashboard" for such an app. Everything else — provider sign-in,
//! the list of people, consent, the redirect URI re-checked at every use — is
//! the same for every app. The words `Basic` (at `/token`) and `Bearer` (for
//! `/mcp`) are read in any letter case.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Form, Json, Router,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use serde_json::{json, Value};

use super::pages;
use super::policy::{self, Policy, SignIn};
use super::providers::{self, Provider, ProviderError};
use super::store::{ct_eq, sha256_hex, Client, Store, TokenIdentity};
use super::writer::SettingsWriter;
use super::{
    challenge_shape_ok, no_store_json, oauth_error, pkce_s256_matches, random_token, redirect_with,
    requested_redirect_uris, truncate, CODE_TTL, MAX_BODY_BYTES, MAX_PENDING_CODES, SCOPE,
};
use crate::state::{IdentityEntry, OAuthSettings};

/// How long the user has to finish the sign-in.
const TXN_TTL: Duration = Duration::from_secs(600);
/// Listed in the authorization-server metadata beside `mcp` (refresh tokens).
const OFFLINE_ACCESS: &str = "offline_access";
/// Binder cookie on plain-http loopback issuers.
const COOKIE_PLAIN: &str = "sfs_oauth_txn";
/// Binder cookie on https issuers (`__Host-`: Secure, Path=/, no Domain).
const COOKIE_HOST: &str = "__Host-sfs_oauth_txn";
/// Max concurrent sign-ins per client (anyone can start one at `/authorize`;
/// the oldest is evicted rather than refusing new ones, so a flood can't lock
/// the operator out).
const MAX_TXNS_PER_CLIENT: usize = 10;
/// Pending consent pages (only created after an allowed sign-in).
const MAX_CONSENTS: usize = 100;
/// Max configured providers.
pub const MAX_PROVIDERS: usize = 16;
/// The server refuses an Allow sooner than this after the consent page was
/// rendered (F5; the page also CSS-disables Allow for 1 s).
const CONSENT_DWELL: Duration = Duration::from_millis(1500);
/// Enrolment tickets (denied page → Continue) are valid this long.
const TICKET_TTL_SECS: i64 = 600;
/// Remembered nonces of tickets that already enrolled (only created by a
/// successful, invite-gated enrolment — not attacker-floodable).
const MAX_USED_TICKETS: usize = 1000;
const TICKET_MAC_PREFIX: &str = "sfs-enrol.";
/// Largest sealed ticket `open` accepts. Every ticket field is bounded
/// (client id ≤ 1024, redirect URI ≤ 512, state ≤ `MAX_STATE_LEN` VSCHAR,
/// issuer ≤ 512, subject ≤ 255, email ≤ 254, names ≤ 100 chars), so a real
/// ticket always fits (asserted by `max_size_ticket_fits_the_open_limit`).
/// The size follows `state`: in the ticket's JSON a `"` or a `\` of it takes
/// two bytes, and base64 adds a third to that. With the longest of everything
/// a ticket is a little under 27,000 characters.
const MAX_TICKET_LEN: usize = 32 * 1024;
/// Largest form `POST /oauth/{provider}/callback` accepts. The denied page's
/// Continue posts the sealed ticket back, so this follows `MAX_TICKET_LEN`.
/// The other sign-in routes keep `MAX_BODY_BYTES`.
const MAX_CALLBACK_FORM_BYTES: usize = 64 * 1024;
const _: () = assert!(MAX_CALLBACK_FORM_BYTES >= MAX_TICKET_LEN + 1024);
/// Invite cookie on https issuers / on loopback http issuers.
const INVITE_COOKIE_HOST: &str = "__Host-sfs_invite";
const INVITE_COOKIE_PLAIN: &str = "sfs_invite";
/// RFC 6749 `state`: VSCHAR (%x20-7E), at most this many bytes. The
/// specification sets no length: this is the server's own limit. It was 512
/// up to 0.7.4; AI services send several thousand characters.
const MAX_STATE_LEN: usize = 8192;

/// `state` from the client: printable ASCII (VSCHAR), ≤ `MAX_STATE_LEN` bytes (N5).
fn state_ok(s: &str) -> bool {
    s.len() <= MAX_STATE_LEN && s.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

type HmacSha256 = Hmac<sha2::Sha256>;

/// The browser-facing callback path of a provider.
pub fn callback_path(provider_id: &str) -> String {
    format!("/oauth/{provider_id}/callback")
}

/// Validate full-mode settings; `Ok` returns the normalized issuer. Requires a
/// valid issuer and at least one enabled, complete provider. Zero identities
/// and zero allowed apps are VALID (first-run state: the dashboard's Requests
/// queues fill them).
pub fn validate(s: &OAuthSettings) -> Result<String, String> {
    let issuer = super::validate_issuer(&s.issuer)?;
    validate_providers(&s.providers)?;
    if !s
        .providers
        .iter()
        .map(providers::normalize_provider)
        .any(|p| p.enabled)
    {
        return Err("full mode needs at least one enabled sign-in provider".into());
    }
    for u in &s.allowed_redirect_uris {
        policy::allowlist_eligible(u).map_err(|e| format!("allowed_redirect_uris: {e}"))?;
    }
    for i in &s.identities {
        policy::validate_identity(i)?;
    }
    Ok(issuer)
}

/// Shape of the provider list: valid entries, unique ids, enabled ones complete.
pub fn validate_providers(list: &[crate::state::ProviderSettings]) -> Result<(), String> {
    if list.len() > MAX_PROVIDERS {
        return Err(format!("at most {MAX_PROVIDERS} providers"));
    }
    let mut seen = std::collections::HashSet::new();
    for p in list.iter().map(providers::normalize_provider) {
        providers::validate_provider_settings(&p, p.enabled)?;
        if !seen.insert(p.id.clone()) {
            return Err(format!("duplicate provider id '{}'", p.id));
        }
    }
    Ok(())
}

/// A provider chosen for a transaction, with that leg's secrets.
struct Binding {
    provider: String,
    verifier: String,
    nonce: String,
}

struct Txn {
    client_id: String,
    redirect_uri: String,
    /// `None` only for an app added by hand that sent no challenge (decided
    /// at `/authorize` from the STORED client).
    code_challenge: Option<String>,
    state: Option<String>,
    /// SHA-256 hex of the browser's binder cookie.
    binder_hash: String,
    binding: Option<Binding>,
    created: Instant,
}

struct IssuedCode {
    client_id: String,
    redirect_uri: String,
    /// `None`: issued without a PKCE challenge — redeemable only by an app
    /// added by hand, with its secret and without a `code_verifier`. A code
    /// with a challenge always needs its verifier, whoever asks.
    code_challenge: Option<String>,
    identity: TokenIdentity,
    /// Revocation epoch when the code was issued (see `Store::issue_tokens`).
    epoch: u64,
    created: Instant,
}

/// A verified, allowed sign-in awaiting the operator's explicit "Allow" on
/// the consent page.
#[derive(Clone)]
struct Consent {
    client_id: String,
    redirect_uri: String,
    code_challenge: Option<String>,
    state: Option<String>,
    identity: TokenIdentity,
    display: String,
    claimed_name: Option<String>,
    binder_hash: String,
    epoch: u64,
    created: Instant,
    /// When the page was (last) rendered — the dwell is measured from here.
    rendered: Instant,
}

/// The sealed enrolment ticket carried by the denied page (stateless:
/// `base64url(JSON) "." base64url(HMAC-SHA256(per-boot key, "sfs-enrol." +
/// payload))`). The MAC covers EVERY field, including the transaction.
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq)]
struct Ticket {
    pid: String,
    uiss: String,
    sub: String,
    /// Verified email or "".
    email: String,
    display: String,
    claimed: Option<String>,
    cid: String,
    ruri: String,
    /// The PKCE challenge; "" = none (an app added by hand — a real S256
    /// challenge is always 43 characters). Converted at `deny_with_ticket`
    /// and `enrol` only.
    chal: String,
    state: Option<String>,
    /// SHA-256 of the browser's binder cookie.
    binder: String,
    epoch: u64,
    exp: i64,
    nonce: String,
}

impl Ticket {
    fn identity(&self) -> TokenIdentity {
        TokenIdentity {
            pid: self.pid.clone(),
            uiss: self.uiss.clone(),
            sub: self.sub.clone(),
            email: self.email.clone(),
        }
    }
}

pub struct FullState {
    /// Normalized issuer (public origin); empty when misconfigured.
    issuer: String,
    /// Enabled providers at boot (restart-applied). Those the live
    /// `Policy::is_blocked` reports are refused everywhere.
    providers: Vec<Provider>,
    /// `Some(reason)` when the settings are invalid: every authorization is
    /// refused and `/mcp` accepts no OAuth token (fail closed, no crash loop).
    misconfigured: Option<String>,
    pub store: Store,
    policy: Arc<Policy>,
    txns: Mutex<HashMap<String, Txn>>,
    codes: Mutex<HashMap<String, IssuedCode>>,
    consents: Mutex<HashMap<String, Consent>>,
    /// Per-boot key sealing enrolment tickets.
    ticket_key: [u8; 32],
    /// Nonces of tickets that already enrolled → their expiry.
    used_tickets: Mutex<HashMap<String, i64>>,
    /// The shared persist-then-apply path (invite enrolment). `None` → an
    /// enrolment fails closed.
    writer: Option<Arc<SettingsWriter>>,
    consent_dwell: Duration,
}

fn now_secs() -> i64 {
    chrono::Utc::now().timestamp()
}

impl FullState {
    pub fn new(settings: &OAuthSettings, store: Store, policy: Arc<Policy>) -> Self {
        let mut misconfigured = None;
        let issuer = match validate(settings) {
            Ok(i) => i,
            Err(e) => {
                misconfigured = Some(e);
                String::new()
            }
        };
        let mut list = Vec::new();
        if misconfigured.is_none() {
            // Never `reqwest::Client::new()`: it panics if TLS init fails, and
            // it follows redirects. A failure here fails closed.
            match providers::http_client() {
                Ok(http) => {
                    for p in settings
                        .providers
                        .iter()
                        .map(providers::normalize_provider)
                        .filter(|p| p.enabled)
                    {
                        match Provider::from_settings(&p, http.clone()) {
                            Ok(pr) => list.push(pr),
                            Err(e) => {
                                misconfigured.get_or_insert(e);
                            }
                        }
                    }
                }
                Err(e) => misconfigured = Some(e),
            }
        }
        if misconfigured.is_some() {
            list.clear();
        }
        let mut s = Self::failed(String::new(), policy);
        s.issuer = if misconfigured.is_some() {
            String::new()
        } else {
            issuer
        };
        s.providers = list;
        s.misconfigured = misconfigured;
        s.store = store;
        s
    }

    /// A fail-closed instance (every authorization refused, `/mcp` rejects
    /// all OAuth tokens) — used when the OAuth sidecar exists but can't be read,
    /// so a corrupt file can never silently downgrade full mode to an open one.
    pub fn failed(reason: String, policy: Arc<Policy>) -> Self {
        use rand::Rng as _;
        Self {
            issuer: String::new(),
            providers: Vec::new(),
            misconfigured: Some(reason),
            store: Store::in_memory(),
            policy,
            txns: Mutex::new(HashMap::new()),
            codes: Mutex::new(HashMap::new()),
            consents: Mutex::new(HashMap::new()),
            ticket_key: rand::rng().random(),
            used_tickets: Mutex::new(HashMap::new()),
            writer: None,
            consent_dwell: CONSENT_DWELL,
        }
    }

    /// Attach the shared persist-then-apply path (needed for enrolment).
    pub fn with_writer(mut self, writer: Arc<SettingsWriter>) -> Self {
        self.writer = Some(writer);
        self
    }

    /// Tests only: shorten the consent dwell.
    #[cfg(test)]
    fn with_dwell(mut self, d: Duration) -> Self {
        self.consent_dwell = d;
        self
    }

    /// "Sign out all clients": rotate the signing key, drop refresh tokens,
    /// bump the epoch AND discard every in-flight sign-in, consent and unredeemed
    /// code (outstanding enrolment tickets die by the epoch check). Returns
    /// the number of refresh tokens revoked.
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

    /// Dashboard status of a RUNNING provider (`None` = not running).
    pub fn provider_status(&self, id: &str) -> Option<String> {
        self.providers
            .iter()
            .find(|p| p.id() == id)
            .map(Provider::status)
    }

    /// Whether a running provider is known to be tenant-templated.
    pub fn provider_templated(&self, id: &str) -> Option<bool> {
        self.providers
            .iter()
            .find(|p| p.id() == id)
            .and_then(Provider::templated)
    }

    /// Tests only: run a running provider's check (warms its discovery cache).
    #[cfg(test)]
    pub(crate) async fn check_provider(&self, id: &str) -> Option<Result<String, ProviderError>> {
        match self.providers.iter().find(|p| p.id() == id) {
            Some(p) => Some(p.check().await),
            None => None,
        }
    }

    /// A running provider that is NOT blocked by the live policy.
    fn provider(&self, id: &str) -> Option<&Provider> {
        self.providers
            .iter()
            .find(|p| p.id() == id)
            .filter(|p| !self.policy.is_blocked(p.id()))
    }

    fn active(&self) -> Vec<&Provider> {
        self.providers
            .iter()
            .filter(|p| !self.policy.is_blocked(p.id()))
            .collect()
    }

    fn choices(&self) -> Vec<(String, String)> {
        self.active()
            .into_iter()
            .map(|p| (p.id().to_string(), p.name().to_string()))
            .collect()
    }

    fn resource(&self) -> String {
        format!("{}/mcp", self.issuer)
    }

    fn callback_url(&self, provider_id: &str) -> String {
        format!("{}{}", self.issuer, callback_path(provider_id))
    }

    /// Identity still acceptable: provider running + not blocked + on the
    /// live list (email entries only for the provider's fixed issuer).
    fn identity_allowed(&self, id: &TokenIdentity) -> bool {
        self.provider(&id.pid).is_some_and(|p| {
            self.policy.identity_allowed(&SignIn::from_stored(
                &id.pid,
                p.fixed_issuer(),
                &id.uiss,
                &id.sub,
                &id.email,
            ))
        })
    }

    /// A grant's redirect URI is still good: the client still lists it AND
    /// the live policy still allows it (F2).
    fn grant_target_ok(&self, client: Option<Client>, redirect_uri: &str) -> bool {
        client.is_some_and(|c| c.redirect_uris.iter().any(|u| u == redirect_uri))
            && self.policy.redirect_allowed(redirect_uri)
    }

    /// `/mcp` guard, in order: signature/expiry/audience; provider running and
    /// not blocked; identity on the live list; client ESTABLISHED and still
    /// listing the grant's redirect URI, which the live policy still allows.
    pub fn check_bearer(&self, auth_header: Option<&str>) -> bool {
        if self.misconfigured.is_some() {
            return false;
        }
        // The word `Bearer` in any letter case, as `handler::bearer_value`
        // reads it for the static access token.
        let Some(tok) = auth_header.and_then(|v| after_scheme(v, "bearer")) else {
            return false;
        };
        let Some(c) = self.store.verify_access_token(tok.trim(), &self.resource()) else {
            return false;
        };
        let id = TokenIdentity {
            pid: c.pid,
            uiss: c.uiss,
            sub: c.sub,
            email: c.email,
        };
        self.identity_allowed(&id)
            && self.grant_target_ok(self.store.established_client(&c.cid), &c.ruri)
    }

    /// `WWW-Authenticate` for a 401 on `/mcp` (RFC 9728 §5.1).
    pub fn www_authenticate(&self) -> String {
        format!(
            "Bearer error=\"invalid_token\", resource_metadata=\"{}/.well-known/oauth-protected-resource/mcp\"",
            self.issuer
        )
    }

    // ── Browser binding (F11) ──

    fn cookie_name(&self) -> &'static str {
        if self.issuer.starts_with("https://") {
            COOKIE_HOST
        } else {
            COOKIE_PLAIN
        }
    }

    /// The invite cookie (N3): marks a browser that opened an invite link.
    fn invite_cookie_name(&self) -> &'static str {
        if self.issuer.starts_with("https://") {
            INVITE_COOKIE_HOST
        } else {
            INVITE_COOKIE_PLAIN
        }
    }

    /// `Set-Cookie` value: HttpOnly, SameSite=Lax, Path=/, Secure on https
    /// (where the `__Host-` names are used), no Domain.
    fn named_cookie(&self, name: &str, value: &str, max_age: u64) -> String {
        let secure = if self.issuer.starts_with("https://") {
            "; Secure"
        } else {
            ""
        };
        format!("{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}")
    }

    fn cookie(&self, value: &str, max_age: u64) -> String {
        self.named_cookie(self.cookie_name(), value, max_age)
    }

    fn clear_cookie(&self) -> String {
        self.cookie("", 0)
    }

    fn clear_invite_cookie(&self) -> String {
        self.named_cookie(self.invite_cookie_name(), "", 0)
    }

    /// SHA-256 hex of every non-empty value of cookie `name` (bounded).
    fn cookie_hashes(&self, headers: &HeaderMap, name: &str) -> Vec<String> {
        headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(';'))
            .filter_map(|kv| kv.trim().split_once('='))
            .filter(|(k, v)| *k == name && !v.is_empty())
            .take(8)
            .map(|(_, v)| sha256_hex(v))
            .collect()
    }

    /// Does ANY sign-in cookie hash to `expected_hash`? Compared in constant
    /// time; several same-named cookies are accepted only if one of them
    /// matches (never "the first one").
    fn binder_matches(&self, headers: &HeaderMap, expected_hash: &str) -> bool {
        self.cookie_hashes(headers, self.cookie_name())
            .iter()
            .fold(false, |acc, h| {
                ct_eq(h.as_bytes(), expected_hash.as_bytes()) | acc
            })
    }

    // ── Enrolment tickets (F1) ──

    fn seal(&self, t: &Ticket) -> String {
        let payload = B64.encode(serde_json::to_vec(t).unwrap_or_default());
        let mut mac =
            HmacSha256::new_from_slice(&self.ticket_key).expect("HMAC accepts any key length");
        mac.update(format!("{TICKET_MAC_PREFIX}{payload}").as_bytes());
        format!("{payload}.{}", B64.encode(mac.finalize().into_bytes()))
    }

    /// Verify the MAC (constant time) and expiry; `None` on any problem.
    fn open(&self, sealed: &str) -> Option<Ticket> {
        if sealed.len() > MAX_TICKET_LEN {
            return None;
        }
        let (payload, sig) = sealed.split_once('.')?;
        if sig.contains('.') {
            return None;
        }
        let sig = B64.decode(sig.as_bytes()).ok()?;
        let mut mac = HmacSha256::new_from_slice(&self.ticket_key).ok()?;
        mac.update(format!("{TICKET_MAC_PREFIX}{payload}").as_bytes());
        mac.verify_slice(&sig).ok()?;
        let t: Ticket = serde_json::from_slice(&B64.decode(payload.as_bytes()).ok()?).ok()?;
        (t.exp > now_secs()).then_some(t)
    }

    fn ticket_used(&self, nonce: &str) -> bool {
        let mut used = self.used_tickets.lock().unwrap_or_else(|e| e.into_inner());
        let t = now_secs();
        used.retain(|_, exp| *exp > t);
        used.contains_key(nonce)
    }

    fn mark_ticket_used(&self, t: &Ticket) {
        let mut used = self.used_tickets.lock().unwrap_or_else(|e| e.into_inner());
        while used.len() >= MAX_USED_TICKETS {
            let oldest = used
                .iter()
                .min_by_key(|(_, exp)| **exp)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => used.remove(&k),
                None => break,
            };
        }
        used.insert(t.nonce.clone(), t.exp);
    }

    // ── Consent ──

    /// Store a consent and return its id.
    fn add_consent(&self, c: Consent) -> String {
        let id = random_token();
        let mut consents = self.consents.lock().unwrap_or_else(|e| e.into_inner());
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
        consents.insert(id.clone(), c);
        id
    }

    fn render_consent(&self, id: &str, c: &Consent, notice: Option<&str>) -> Response {
        let client = self.store.client(&c.client_id);
        let registered = client
            .as_ref()
            .and_then(|cl| {
                let t = chrono::DateTime::from_timestamp(cl.created_at, 0)?;
                let mins = (now_secs() - cl.created_at).max(0) / 60;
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
        let provider_name = self
            .providers
            .iter()
            .find(|p| p.id() == c.identity.pid)
            .map(|p| p.name().to_string())
            .unwrap_or_else(|| c.identity.pid.clone());
        pages::consent(&pages::ConsentView {
            consent_id: id,
            provider_id: &c.identity.pid,
            provider_name: &provider_name,
            display: &c.display,
            claimed_name: c.claimed_name.as_deref(),
            client_name: client
                .as_ref()
                .map(|c| c.client_name.as_str())
                .unwrap_or(""),
            // Decided from the stored record, like every rule for such an app.
            by_hand: client.as_ref().is_some_and(Client::is_by_hand),
            client_short: &client_short,
            registered: &registered,
            return_to: &policy::redirect_target(&c.redirect_uri),
            server: &self.issuer,
            notice,
        })
    }
}

pub fn router(st: Arc<FullState>) -> Router {
    // Two groups of routes, each with its own body limit: a limit belongs to
    // the routes that are in a router when `layer` is called, and `merge`
    // keeps it.
    let callback_routes: Router<Arc<FullState>> = Router::new()
        // GET: the provider returns here → consent or denied page. POST: the
        // consent decision, or an invite-code enrolment (same path, so no
        // extra firewall exemption). The enrolment posts the sealed ticket,
        // which is larger than the other routes' limit.
        .route(
            "/oauth/{provider}/callback",
            get(callback).post(callback_post),
        )
        .layer(axum::extract::DefaultBodyLimit::max(
            MAX_CALLBACK_FORM_BYTES,
        ));
    Router::new()
        .route("/.well-known/oauth-protected-resource", get(prm))
        .route("/.well-known/oauth-protected-resource/mcp", get(prm))
        .route("/.well-known/oauth-authorization-server", get(as_metadata))
        .route("/register", post(register))
        // GET: the three request shapes; POST: the invite claim ONLY (R2).
        .route("/authorize", get(authorize).post(authorize_post))
        .route("/token", post(token))
        .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY_BYTES))
        .merge(callback_routes)
        .with_state(st)
}

fn misconfigured_response() -> Response {
    pages::error(
        StatusCode::SERVICE_UNAVAILABLE,
        "Sign-in is switched on for this server but not set up correctly. Its owner can fix this on the dashboard's Access tab.",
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
        // `offline_access`: some clients ask for a refresh token only when it
        // is listed. Nothing else about scopes changes (the token says `mcp`,
        // a refresh token is issued as always).
        "scopes_supported": [SCOPE, OFFLINE_ACCESS],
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
    let redirect_uris = requested_redirect_uris(&req);
    if redirect_uris.is_empty() || redirect_uris.len() > 10 {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "redirect_uris must list 1-10 URIs",
        );
    }
    if let Err(resp) = super::check_registration_uris(&st.policy, &redirect_uris, &req) {
        return *resp;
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
    let client_name = providers::sanitize(
        req.get("client_name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim(),
        super::store::MAX_CLIENT_NAME_CHARS,
    );
    // STATELESS (N2): the client_id IS the sealed registration — nothing is
    // stored, so a registration flood allocates nothing that outlives the
    // request and writes nothing. It becomes established (stored, persisted)
    // at its first code redemption.
    let (client_id, secret) = match st.store.register_client(
        redirect_uris.clone(),
        client_name.clone(),
        auth_method.clone(),
    ) {
        Ok(x) => x,
        Err(e) => {
            return oauth_error(StatusCode::BAD_REQUEST, "invalid_client_metadata", &e);
        }
    };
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
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    for (k, v) in extra_headers {
        if let Ok(v) = v.parse() {
            resp.headers_mut().append(k, v);
        }
    }
    resp
}

fn with_cookie(mut resp: Response, cookie: &str) -> Response {
    if let Ok(v) = cookie.parse() {
        resp.headers_mut().append(header::SET_COOKIE, v);
    }
    resp
}

fn s256(verifier: &str) -> String {
    use sha2::{Digest, Sha256};
    B64.encode(Sha256::digest(verifier.as_bytes()))
}

/// Page markers (tests distinguish outcomes by body, not only by status).
const MSG_SESSION_MISMATCH: &str =
    "Sign-in session mismatch — start again from your AI app, in the same browser.";
const MSG_SESSION_EXPIRED: &str = "Sign-in session expired — start again from your AI app.";
const MSG_OPTION_OFF: &str = "This sign-in option is not available.";
const MSG_APP_GONE: &str =
    "This app is no longer allowed on this server — start again from your AI app.";

/// `/authorize` has exactly three shapes, dispatched unambiguously:
/// - `?invite[=CODE]` (nothing else) — open an invite in this browser;
/// - `?txn=…&provider=…` (nothing else) — the chooser's links;
/// - the normal OAuth authorization request (neither `invite`, `txn` nor
///   `provider` present).
///
/// A parameter given more than once, or a mix of shapes, is refused with an
/// error page (RFC 6749 §3.1: parameters MUST NOT be repeated) — never a
/// redirect.
async fn authorize(
    State(st): State<Arc<FullState>>,
    headers: HeaderMap,
    Query(pairs): Query<Vec<(String, String)>>,
) -> Response {
    if st.misconfigured.is_some() {
        return misconfigured_response();
    }
    const MALFORMED: &str =
        "Malformed sign-in request — start again from your AI app (or open the invite link exactly as you were given it).";
    let mut q: HashMap<String, String> = HashMap::new();
    for (k, v) in pairs {
        if q.insert(k, v).is_some() {
            return pages::error(StatusCode::BAD_REQUEST, MALFORMED);
        }
    }
    let has = |k: &str| q.contains_key(k);
    if has("invite") {
        if q.len() != 1 {
            return pages::error(StatusCode::BAD_REQUEST, MALFORMED);
        }
        return invite_page(&st, &headers, &q["invite"]);
    }
    if has("txn") || has("provider") {
        if q.len() != 2 || !has("txn") || !has("provider") {
            return pages::error(StatusCode::BAD_REQUEST, MALFORMED);
        }
        return authorize_with_provider(&st, &headers, &q["txn"], &q["provider"]).await;
    }
    let param = |k: &str| q.get(k).map(String::as_str).filter(|s| !s.is_empty());

    // Client + redirect_uri first: until both check out, errors go to the user
    // agent, never to a redirect.
    let Some(client_id) = param("client_id") else {
        return pages::error(StatusCode::BAD_REQUEST, "client_id is required");
    };
    let Some(client) = st.store.client(client_id) else {
        return pages::error(
            StatusCode::BAD_REQUEST,
            "Unknown client_id — the app must register first. Try connecting again from your AI app.",
        );
    };
    let Some(redirect_uri) = param("redirect_uri") else {
        return pages::error(StatusCode::BAD_REQUEST, "redirect_uri is required");
    };
    let registered = client.redirect_uris.iter().any(|u| u == redirect_uri);
    if !registered || !st.policy.redirect_allowed(redirect_uri) {
        // A client registered BEFORE its URI left (or never entered) the live
        // list — e.g. carried over from a v1 store — may skip /register and
        // come straight here; surface it in the Requests queue too (queue
        // only: nothing is granted). Unregistered URIs are never recorded.
        let recorded = registered
            && st
                .policy
                .record_app_request(redirect_uri, &client.client_name);
        tracing::warn!(target: "oauth", redirect_uri = truncate(redirect_uri).as_str(), recorded_as_request = recorded, "authorize rejected: redirect_uri not registered/allowed");
        return pages::error(
            StatusCode::BAD_REQUEST,
            "This app's redirect URI is not registered or not allowed on this server. If this is your server, approve the app on its dashboard (Access → Requests), then try again.",
        );
    }
    let state_param = param("state");
    // N5: `state` must be VSCHAR and ≤ `MAX_STATE_LEN` bytes (it rides in the
    // sealed enrolment ticket). Refused with a page — it is never echoed back.
    if state_param.is_some_and(|s| !state_ok(s)) {
        return pages::error(
            StatusCode::BAD_REQUEST,
            &format!(
                "Invalid state parameter (at most {MAX_STATE_LEN} printable ASCII characters)."
            ),
        );
    }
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
    // PKCE S256 is required — except for an app added by hand that sends no
    // challenge: it proves itself with its secret at /token. Decided from the
    // STORED client (`client`, resolved above), never from the request. A
    // challenge that IS sent is held to the same rules for every app.
    let code_challenge = match param("code_challenge") {
        Some(c) => {
            if !challenge_shape_ok(c) {
                return redirect_error("invalid_request", "malformed code_challenge");
            }
            if param("code_challenge_method") != Some("S256") {
                return redirect_error("invalid_request", "code_challenge_method must be S256");
            }
            Some(c)
        }
        None if client.is_by_hand() => None,
        None => return redirect_error("invalid_request", "PKCE code_challenge is required"),
    };
    if let Some(resource) = param("resource") {
        // RFC 8707: tokens are only ever minted for this server's /mcp.
        if resource.trim_end_matches('/') != st.resource()
            && resource.trim_end_matches('/') != st.issuer
        {
            return redirect_error("invalid_target", "unknown resource");
        }
    }

    let txn_id = random_token();
    // The browser binder: random, sent only in the cookie; the transaction
    // keeps its SHA-256 (the upstream `state` is the txn id, not the binder).
    let binder = random_token();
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
                code_challenge: code_challenge.map(String::from),
                state: state_param.map(String::from),
                binder_hash: sha256_hex(&binder),
                binding: None,
                created: Instant::now(),
            },
        );
    }
    let cookie = st.cookie(&binder, TXN_TTL.as_secs());
    tracing::info!(target: "oauth", client_name = truncate(&client.client_name).as_str(), "authorize: sign-in started");
    match st.active().as_slice() {
        [] => pages::error(StatusCode::SERVICE_UNAVAILABLE, MSG_OPTION_OFF),
        [only] => with_cookie(start_provider(&st, &txn_id, only).await, &cookie),
        _ => with_cookie(pages::chooser(&st.choices(), &txn_id), &cookie),
    }
}

/// `GET /authorize?invite[=CODE]` — CHANGES NOTHING (R2: a link scanner
/// or unfurler fetching the URL can't use the invite up). Valid and
/// unclaimed → "Use this invite in this browser?" with one button that POSTs
/// the claim; claimed by this browser → the "invited" page; claimed by
/// another browser → refused; missing / unknown / expired → the code-entry
/// form (POSTs too; the ONLY place a code is typed) with an error line when
/// a code was given. Never redirects; constant-time matching.
fn invite_page(st: &FullState, headers: &HeaderMap, typed: &str) -> Response {
    if typed.trim().is_empty() {
        return pages::invite_form(StatusCode::OK, None);
    }
    let mine = st.cookie_hashes(headers, st.invite_cookie_name());
    match st.policy.peek_invite(typed, &mine) {
        policy::Peek::Unclaimed => pages::invite_confirm_claim(
            &policy::normalize_invite(typed)
                .map(|c| policy::format_invite(&c))
                .unwrap_or_default(),
        ),
        policy::Peek::ClaimedHere => pages::invite_claimed(),
        policy::Peek::ClaimedElsewhere => pages::invite_claimed_elsewhere(),
        policy::Peek::Invalid => pages::invite_form(
            StatusCode::FORBIDDEN,
            Some("That code was not recognised (or has expired). Ask for a new one."),
        ),
    }
}

/// `POST /authorize` — accepts ONLY the invite claim: exactly one field,
/// `invite` (R2). Anything else (an authorization request by POST, extra or
/// repeated fields) → 400 page. Valid and unclaimed → claimed for this
/// browser (invite cookie with a random binder; the invite keeps only its
/// SHA-256) → "This browser is invited". Claimed by this browser → same page.
/// Claimed by another browser → refused. Unknown → the form with an error.
async fn authorize_post(
    State(st): State<Arc<FullState>>,
    headers: HeaderMap,
    Form(fields): Form<Vec<(String, String)>>,
) -> Response {
    if st.misconfigured.is_some() {
        return misconfigured_response();
    }
    let typed = match fields.as_slice() {
        [(k, v)] if k == "invite" => v.clone(),
        _ => {
            return pages::error(
                StatusCode::BAD_REQUEST,
                "Malformed request — this address only accepts an invite code.",
            )
        }
    };
    if typed.trim().is_empty() {
        return pages::invite_form(StatusCode::OK, None);
    }
    let mine = st.cookie_hashes(&headers, st.invite_cookie_name());
    match st.policy.claim_invite(&typed, &mine) {
        policy::Claim::Claimed {
            new_binder,
            expires_at,
        } => {
            tracing::info!(target: "oauth", newly = new_binder.is_some(), "invite opened in a browser");
            let page = pages::invite_claimed();
            match new_binder {
                Some(b) => {
                    let ttl = u64::try_from((expires_at - now_secs()).max(1)).unwrap_or(1);
                    with_cookie(page, &st.named_cookie(st.invite_cookie_name(), &b, ttl))
                }
                None => page,
            }
        }
        policy::Claim::ClaimedElsewhere => {
            tracing::warn!(target: "oauth", "invite refused: already claimed by another browser");
            pages::invite_claimed_elsewhere()
        }
        policy::Claim::Invalid => pages::invite_form(
            StatusCode::FORBIDDEN,
            Some("That code was not recognised (or has expired). Ask for a new one."),
        ),
    }
}

/// Outcome of trying to admit a verified-but-unlisted identity.
enum Admission {
    /// Already on the list (re-checked under the writer lock).
    AlreadyAllowed,
    /// Admitted with this browser's claimed invite (now consumed).
    Admitted,
    /// This browser has no claimed, live invite.
    NoInvite,
    /// Saving failed — the invite stays claimed and unconsumed.
    Failed,
}

/// Admission (N3): if this browser presents an invite cookie matching a
/// claimed, unexpired, unconsumed invite, add the PINNED identity through
/// the shared persist-then-apply writer, then consume the invite. All under
/// the writer lock, with "already allowed?" re-checked there (N5), so one
/// invite admits exactly one identity and two concurrent admissions can't
/// consume two invites. The invite cookie only identifies the BROWSER; the
/// caller has already proved the sign-in (live transaction + binder cookie,
/// or a sealed browser-bound ticket).
async fn admit(
    st: &FullState,
    headers: &HeaderMap,
    id: &TokenIdentity,
    display: &str,
) -> Admission {
    let mine = st.cookie_hashes(headers, st.invite_cookie_name());
    // R1.4 pre-lock check: unless the invite cookie matches a LIVE claimed
    // invite (constant-time hash lookup), nothing could be consumed — answer
    // without taking the writer lock, so a garbage or stale cookie (or none)
    // never reaches it.
    if st.policy.claimed_invite(&mine).is_none() {
        return if st.identity_allowed(id) {
            Admission::AlreadyAllowed
        } else {
            Admission::NoInvite
        };
    }
    let Some(writer) = st.writer.as_ref() else {
        return if st.identity_allowed(id) {
            Admission::AlreadyAllowed
        } else if st.policy.claimed_invite(&mine).is_some() {
            Admission::Failed
        } else {
            Admission::NoInvite
        };
    };
    let guard = writer.lock().await;
    if st.identity_allowed(id) {
        return Admission::AlreadyAllowed;
    }
    let Some(invite) = st.policy.claimed_invite(&mine) else {
        return Admission::NoInvite;
    };
    let label = if invite.label.is_empty() {
        display.to_string()
    } else {
        invite.label.clone()
    };
    let saved = async {
        let mut new = guard.staged()?;
        let entry = policy::validate_identity(&IdentityEntry {
            provider: id.pid.clone(),
            issuer: Some(id.uiss.clone()),
            subject: Some(id.sub.clone()),
            email: None,
            label: label.clone(),
            added_at: Some(now_secs()),
            via: Some("invite".into()),
        })
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
        policy::add_identity(&mut new, entry).map_err(|e| (StatusCode::CONFLICT, e))?;
        guard.commit(&new, true).await
    }
    .await;
    if let Err((_, why)) = saved {
        tracing::error!(target: "oauth", reason = why.as_str(), "admission failed: settings not saved; nothing granted (invite stays claimed)");
        return Admission::Failed;
    }
    st.policy.consume_invite(&invite.code);
    drop(guard);
    let sub8: String = id.sub.chars().take(8).collect();
    tracing::warn!(
        target: "oauth",
        invite_label = truncate(&invite.label).as_str(),
        provider = id.pid.as_str(),
        issuer = truncate(&id.uiss).as_str(),
        subject_prefix = sub8.as_str(),
        "person ADMITTED with an invite (pinned identity added)"
    );
    Admission::Admitted
}

impl FullState {
    /// R1.3: an ALREADY-ALLOWED account completed a sign-in in a browser that
    /// holds a claimed invite → drop that invite (only the claiming browser's
    /// cookie can match it) and return the cookie-clearing header value.
    fn drop_held_invites(&self, headers: &HeaderMap, provider: &str) -> Option<String> {
        let mine = self.cookie_hashes(headers, self.invite_cookie_name());
        let dropped = self.policy.drop_claimed_invites(&mine);
        if dropped.is_empty() {
            return None;
        }
        tracing::info!(target: "oauth", provider, dropped = dropped.len(), "already-allowed account signed in: the invite held by this browser was dropped (not needed)");
        Some(self.clear_invite_cookie())
    }

    /// Whether THIS browser holds a claimed, live invite (render-time only;
    /// admission is decided at POST time under the writer lock) → its label.
    fn held_invite_label(&self, headers: &HeaderMap) -> Option<String> {
        self.policy
            .claimed_invite(&self.cookie_hashes(headers, self.invite_cookie_name()))
            .map(|i| i.label)
    }
}

/// Shown when saving an admission failed: says nothing about the invite (N4).
fn admission_failed_page() -> Response {
    pages::error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "Something went wrong on the server. Nothing was changed — please try again later.",
    )
}

/// `GET /authorize?txn=…&provider=…` — the chooser's links.
async fn authorize_with_provider(
    st: &FullState,
    headers: &HeaderMap,
    txn_id: &str,
    provider_id: &str,
) -> Response {
    let binder_hash = st
        .txns
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(txn_id)
        .filter(|t| t.created.elapsed() < TXN_TTL)
        .map(|t| t.binder_hash.clone());
    let Some(binder_hash) = binder_hash else {
        return pages::error(StatusCode::BAD_REQUEST, MSG_SESSION_EXPIRED);
    };
    if !st.binder_matches(headers, &binder_hash) {
        tracing::warn!(target: "oauth", "provider choice rejected: sign-in cookie missing or mismatched");
        return pages::error(StatusCode::BAD_REQUEST, MSG_SESSION_MISMATCH);
    }
    let Some(p) = st.provider(provider_id) else {
        return pages::error(StatusCode::BAD_REQUEST, MSG_OPTION_OFF);
    };
    start_provider(st, txn_id, p).await
}

/// Bind `p` to the transaction (fresh nonce + PKCE verifier; a re-choice
/// replaces an earlier binding) and send the browser to it.
async fn start_provider(st: &FullState, txn_id: &str, p: &Provider) -> Response {
    let verifier = format!("{}{}", random_token(), random_token()); // 86 chars
    let nonce = random_token();
    let url = p
        .authorize_url(&st.callback_url(p.id()), txn_id, &nonce, &s256(&verifier))
        .await;
    let url = match url {
        Ok(u) => u,
        Err(e) => {
            tracing::warn!(target: "oauth", provider = p.id(), error = %e, "sign-in provider unavailable");
            // The transaction is kept: another provider can still be chosen.
            let others: Vec<(String, String)> = st
                .choices()
                .into_iter()
                .filter(|(id, _)| id != p.id())
                .collect();
            let msg = format!("{} sign-in is unavailable right now.", p.name());
            return if others.is_empty() {
                pages::error(StatusCode::BAD_GATEWAY, &msg)
            } else {
                pages::error_with_choices(StatusCode::BAD_GATEWAY, &msg, &others, txn_id)
            };
        }
    };
    {
        let mut txns = st.txns.lock().unwrap_or_else(|e| e.into_inner());
        match txns
            .get_mut(txn_id)
            .filter(|t| t.created.elapsed() < TXN_TTL)
        {
            Some(t) => {
                t.binding = Some(Binding {
                    provider: p.id().to_string(),
                    verifier,
                    nonce,
                });
            }
            None => return pages::error(StatusCode::BAD_REQUEST, MSG_SESSION_EXPIRED),
        }
    }
    tracing::info!(target: "oauth", provider = p.id(), kind = p.kind(), "authorize: redirecting to sign-in provider");
    redirect(url, vec![])
}

/// Decode a JWT's claims segment WITHOUT signature verification (see
/// `providers::oidc`).
#[cfg(test)]
fn jwt_claims(jwt: &str) -> Option<Value> {
    providers::oidc::jwt_claims(jwt)
}

async fn callback(
    State(st): State<Arc<FullState>>,
    Path(provider_id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if st.misconfigured.is_some() {
        return misconfigured_response();
    }
    let clear_cookie = (header::SET_COOKIE, st.clear_cookie());
    let Some(state) = q.get("state").filter(|s| !s.is_empty()) else {
        return pages::error(StatusCode::BAD_REQUEST, "Missing state.");
    };
    // Single use: removed before any further check.
    let txn = st
        .txns
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(state.as_str());
    let Some(txn) = txn.filter(|t| t.created.elapsed() < TXN_TTL) else {
        return pages::error(StatusCode::BAD_REQUEST, MSG_SESSION_EXPIRED);
    };
    // The browser that finishes the sign-in must be the one that started it.
    if !st.binder_matches(&headers, &txn.binder_hash) {
        tracing::warn!(target: "oauth", "callback rejected: sign-in cookie missing or mismatched");
        return pages::error(StatusCode::BAD_REQUEST, MSG_SESSION_MISMATCH);
    }
    // Mix-up defence: the response must arrive on the bound provider's path.
    let Some(binding) = txn.binding.as_ref().filter(|b| b.provider == provider_id) else {
        tracing::warn!(target: "oauth", path_provider = truncate(&provider_id).as_str(), "callback rejected: arrived for a provider the sign-in was not started with");
        return pages::error(
            StatusCode::BAD_REQUEST,
            "This sign-in response does not belong to the sign-in that was started. Start again from your AI app.",
        );
    };
    let Some(p) = st.provider(&provider_id) else {
        return pages::error(StatusCode::BAD_REQUEST, MSG_OPTION_OFF);
    };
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
        // The user cancelled at the provider (or it refused): tell the client.
        return to_client(&[
            ("error", "access_denied"),
            ("error_description", "sign-in was not completed"),
        ]);
    }
    let Some(code) = q.get("code").filter(|c| !c.is_empty()) else {
        return pages::error(StatusCode::BAD_REQUEST, "Missing code.");
    };
    let identity = match p
        .exchange(
            code,
            &st.callback_url(p.id()),
            &binding.verifier,
            &binding.nonce,
        )
        .await
    {
        Ok(v) => v,
        Err(ProviderError::Rejected(why)) => {
            tracing::warn!(target: "oauth", provider = p.id(), reason = why.as_str(), "sign-in rejected");
            return with_cookie(
                pages::error(
                    StatusCode::FORBIDDEN,
                    &format!("{} sign-in could not be verified.", p.name()),
                ),
                &clear_cookie.1,
            );
        }
        Err(e) => {
            tracing::error!(target: "oauth", provider = p.id(), error = %e, "sign-in failed");
            return with_cookie(
                pages::error(
                    StatusCode::BAD_GATEWAY,
                    &format!(
                        "{} sign-in failed (the provider could not be reached or refused the request).",
                        p.name()
                    ),
                ),
                &clear_cookie.1,
            );
        }
    };
    let token_identity = TokenIdentity {
        pid: p.id().to_string(),
        uiss: identity.issuer.clone(),
        sub: identity.subject.clone(),
        email: if identity.email_verified {
            identity.email.clone().unwrap_or_default()
        } else {
            String::new()
        },
    };
    if !st
        .policy
        .identity_allowed(&SignIn::from_verified(p.id(), p.fixed_issuer(), &identity))
    {
        // R1: NEVER admit here — an unlisted sign-in always gets the page that
        // names the account; admission is only the explicit POST from it.
        return deny_with_ticket(&st, &headers, p, &txn, &token_identity, &identity);
    }
    // R1.3: an allowed account doesn't need an invite this browser may hold —
    // drop it rather than leave it armed for the next account.
    let extra_cookie = st.drop_held_invites(&headers, p.id());

    // Allowed and verified — now ask the operator to confirm explicitly.
    let consent = Consent {
        client_id: txn.client_id.clone(),
        redirect_uri: txn.redirect_uri.clone(),
        code_challenge: txn.code_challenge.clone(),
        state: txn.state.clone(),
        identity: token_identity,
        display: identity.display.clone(),
        claimed_name: identity.claimed_name.clone(),
        binder_hash: txn.binder_hash.clone(),
        epoch: st.store.epoch(),
        created: Instant::now(),
        rendered: Instant::now(),
    };
    let id = st.add_consent(consent.clone());
    tracing::info!(target: "oauth", provider = p.id(), who = truncate(&identity.display).as_str(), "sign-in verified; awaiting consent");
    let page = st.render_consent(&id, &consent, None);
    match extra_cookie {
        Some(c) => with_cookie(page, &c),
        None => page,
    }
}

/// The denied page for a verified sign-in that is not on the list and has no
/// invite in this browser: records the (informational) attempt and shows the
/// page with a stateless, browser-bound ticket and a Continue button. The
/// sign-in binder cookie is KEPT for the Continue POST.
fn deny_with_ticket(
    st: &FullState,
    headers: &HeaderMap,
    p: &Provider,
    txn: &Txn,
    token_identity: &TokenIdentity,
    identity: &providers::VerifiedIdentity,
) -> Response {
    {
        st.policy.record_person_request(p.id(), identity);
        tracing::warn!(target: "oauth", provider = p.id(), who = truncate(&identity.display).as_str(), "authorization DENIED: identity not on the allowed list (invite needed)");
        // Stateless, browser-bound enrolment ticket (nothing stored for a
        // denied sign-in). The binder cookie is KEPT for the enrolment POST.
        let ticket = Ticket {
            pid: token_identity.pid.clone(),
            uiss: token_identity.uiss.clone(),
            sub: token_identity.sub.clone(),
            email: token_identity.email.clone(),
            display: identity.display.clone(),
            claimed: identity.claimed_name.clone(),
            cid: txn.client_id.clone(),
            ruri: txn.redirect_uri.clone(),
            chal: txn.code_challenge.clone().unwrap_or_default(),
            state: txn.state.clone(),
            binder: txn.binder_hash.clone(),
            epoch: st.store.epoch(),
            exp: now_secs() + TICKET_TTL_SECS,
            nonce: random_token(),
        };
        // Variant decided at render time from THIS browser's invite cookie.
        let invite = st.held_invite_label(headers);
        pages::denied(&pages::DeniedView {
            provider_id: p.id(),
            provider_name: p.name(),
            display: &identity.display,
            claimed_name: identity.claimed_name.as_deref(),
            issuer_display: &providers::issuer_display(&identity.issuer),
            ticket: &st.seal(&ticket),
            invite: invite.as_deref(),
            error: None,
        })
    }
}

/// `POST /oauth/{provider}/callback` — an invite-code enrolment (`ticket`)
/// or the consent decision (`consent`).
async fn callback_post(
    State(st): State<Arc<FullState>>,
    Path(provider_id): Path<String>,
    headers: HeaderMap,
    Form(f): Form<HashMap<String, String>>,
) -> Response {
    if st.misconfigured.is_some() {
        return misconfigured_response();
    }
    if f.contains_key("ticket") {
        enrol(&st, &provider_id, &headers, &f).await
    } else {
        consent_decision(&st, &provider_id, &headers, &f)
    }
}

/// The operator's Allow/Deny on the consent page. Only now is our
/// authorization code issued.
fn consent_decision(
    st: &FullState,
    provider_id: &str,
    headers: &HeaderMap,
    f: &HashMap<String, String>,
) -> Response {
    let Some(consent_id) = f.get("consent").filter(|s| !s.is_empty()) else {
        return pages::error(StatusCode::BAD_REQUEST, "Missing consent id.");
    };
    let allow = f.get("decision").map(String::as_str) == Some("allow");
    let confirmed = f.get("confirm").map(String::as_str) == Some("yes");
    // Checks that do NOT consume the consent (a forged or premature POST can
    // never use up the legitimate browser's consent).
    let c = {
        let mut consents = st.consents.lock().unwrap_or_else(|e| e.into_inner());
        let Some(c) = consents
            .get_mut(consent_id.as_str())
            .filter(|c| c.created.elapsed() < TXN_TTL)
        else {
            return pages::error(
                StatusCode::BAD_REQUEST,
                "Consent expired — start again from your AI app.",
            );
        };
        // Same browser that saw the page (SameSite=Lax: no cookie on a
        // cross-site POST, so a forged auto-submitting form fails here).
        if !st.binder_matches(headers, &c.binder_hash) {
            tracing::warn!(target: "oauth", "consent rejected: cookie missing or mismatched");
            return pages::error(
                StatusCode::BAD_REQUEST,
                "Consent session mismatch — start again from your AI app.",
            );
        }
        if c.identity.pid != provider_id {
            return pages::error(
                StatusCode::BAD_REQUEST,
                "Consent does not belong to this sign-in — start again from your AI app.",
            );
        }
        if allow && (!confirmed || c.rendered.elapsed() < st.consent_dwell) {
            // F5: two deliberate actions + a server-side dwell. Re-render
            // (NOT consumed) and restart the dwell.
            c.rendered = Instant::now();
            let snapshot = c.clone();
            drop(consents);
            tracing::info!(target: "oauth", "consent re-shown: box not ticked or Allow too soon");
            return st.render_consent(
                consent_id,
                &snapshot,
                Some("Tick the box above the details if you started this connection yourself, then click Allow."),
            );
        }
        match consents.remove(consent_id.as_str()) {
            Some(c) => c,
            None => return pages::error(StatusCode::BAD_REQUEST, "Consent expired."),
        }
    };
    let clear_cookie = (header::SET_COOKIE, st.clear_cookie());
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
    if !allow {
        tracing::info!(target: "oauth", "authorization DENIED by the operator on the consent page");
        return to_client(&[
            ("error", "access_denied"),
            ("error_description", "the request was denied"),
        ]);
    }
    if c.epoch != st.store.epoch()
        || !st.identity_allowed(&c.identity)
        || !st.grant_target_ok(st.store.client(&c.client_id), &c.redirect_uri)
    {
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
                identity: c.identity.clone(),
                epoch: c.epoch,
                created: Instant::now(),
            },
        );
    }
    tracing::info!(target: "oauth", provider = c.identity.pid.as_str(), "authorization granted (sign-in + consent)");
    to_client(&[("code", our_code.as_str())])
}

/// The denied page's **Continue** (N3 order "sign in first"): the sealed,
/// browser-bound ticket proves a verified upstream sign-in in THIS browser;
/// an invite claimed by THIS browser (invite cookie) then admits the pinned
/// identity through `admit`, and the flow continues to the consent page.
/// No code is ever typed here.
async fn enrol(
    st: &FullState,
    provider_id: &str,
    headers: &HeaderMap,
    f: &HashMap<String, String>,
) -> Response {
    const MSG_BAD_TICKET: &str =
        "This sign-in has expired or is not valid any more — start again from your AI app.";
    let Some(t) = f.get("ticket").and_then(|s| st.open(s)) else {
        tracing::warn!(target: "oauth", "enrolment rejected: ticket invalid or expired");
        return pages::error(StatusCode::BAD_REQUEST, MSG_BAD_TICKET);
    };
    if !st.binder_matches(headers, &t.binder) {
        tracing::warn!(target: "oauth", "enrolment rejected: sign-in cookie missing or mismatched");
        return pages::error(StatusCode::BAD_REQUEST, MSG_SESSION_MISMATCH);
    }
    if t.epoch != st.store.epoch() || st.ticket_used(&t.nonce) {
        return pages::error(StatusCode::BAD_REQUEST, MSG_BAD_TICKET);
    }
    if t.pid != provider_id {
        return pages::error(StatusCode::BAD_REQUEST, MSG_BAD_TICKET);
    }
    let Some(p) = st.provider(provider_id) else {
        return pages::error(StatusCode::BAD_REQUEST, MSG_OPTION_OFF);
    };
    if !st.grant_target_ok(st.store.client(&t.cid), &t.ruri) {
        return pages::error(StatusCode::BAD_REQUEST, MSG_APP_GONE);
    }
    let identity = t.identity();
    // The ONLY admission path (R1): this explicit POST from the page that
    // named the account; decided now, under the writer lock, from the invite
    // cookie as it is NOW.
    let extra_cookie = match admit(st, headers, &identity, &t.display).await {
        Admission::AlreadyAllowed => st.drop_held_invites(headers, p.id()),
        Admission::Admitted => Some(st.clear_invite_cookie()),
        Admission::Failed => return admission_failed_page(),
        Admission::NoInvite => {
            tracing::info!(target: "oauth", provider = p.id(), "Continue without an invite opened in this browser");
            // Re-rendered with the SAME ticket (no new ticket, no longer life).
            return pages::denied(&pages::DeniedView {
                provider_id: p.id(),
                provider_name: p.name(),
                display: &t.display,
                claimed_name: t.claimed.as_deref(),
                issuer_display: &providers::issuer_display(&t.uiss),
                ticket: f.get("ticket").map(String::as_str).unwrap_or(""),
                invite: None,
                error: Some("No invite has been opened in this browser yet."),
            });
        }
    };
    st.mark_ticket_used(&t);
    if !st.identity_allowed(&identity) {
        return pages::error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "The account could not be admitted.",
        );
    }
    let consent = Consent {
        client_id: t.cid.clone(),
        redirect_uri: t.ruri.clone(),
        code_challenge: (!t.chal.is_empty()).then(|| t.chal.clone()),
        state: t.state.clone(),
        identity,
        display: t.display.clone(),
        claimed_name: t.claimed.clone(),
        binder_hash: t.binder.clone(),
        epoch: t.epoch,
        created: Instant::now(),
        rendered: Instant::now(),
    };
    let id = st.add_consent(consent.clone());
    let page = st.render_consent(&id, &consent, None);
    match extra_cookie {
        Some(c) => with_cookie(page, &c),
        None => page,
    }
}

/// What follows the scheme word in an `Authorization` header value, or `None`
/// when the value is not of that scheme. The word is not case-sensitive in
/// HTTP (`Basic`, `basic` and `BASIC` are one scheme); exactly one space
/// follows it, and the rest, as it is, is the credential.
fn after_scheme<'a>(header_value: &'a str, scheme: &str) -> Option<&'a str> {
    let (word, rest) = header_value.split_once(' ')?;
    word.eq_ignore_ascii_case(scheme).then_some(rest)
}

/// Client authentication at `/token`: `client_id` from the form or HTTP Basic
/// (the word `Basic` in any letter case); confidential clients must present
/// the matching secret.
fn authenticate_client(
    st: &FullState,
    headers: &HeaderMap,
    f: &HashMap<String, String>,
) -> Result<String, Box<Response>> {
    let basic = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| after_scheme(v, "basic"))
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

/// Issue tokens unless a revocation happened since `epoch` was captured (or
/// the client vanished). The grant is bound to `redirect_uri`.
fn tokens_response(
    st: &FullState,
    client_id: &str,
    identity: &TokenIdentity,
    redirect_uri: &str,
    family: Option<&str>,
    epoch: u64,
) -> Response {
    let Some(set) = st.store.issue_tokens(
        identity,
        client_id,
        redirect_uri,
        &st.resource(),
        family,
        epoch,
    ) else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "authorization revoked",
        );
    };
    token_set_response(set)
}

/// A refresh by an app added by hand: a new access token and the SAME
/// refresh token, unless a revocation happened since `epoch` was captured,
/// the app is gone, or the token is gone (`Store::renew_kept_refresh`).
fn kept_tokens_response(
    st: &FullState,
    client_id: &str,
    refresh_token: &str,
    epoch: u64,
) -> Response {
    let Some(set) = st
        .store
        .renew_kept_refresh(refresh_token, client_id, &st.resource(), epoch)
    else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "authorization revoked",
        );
    };
    token_set_response(set)
}

fn token_set_response(set: super::store::TokenSet) -> Response {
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
            // An app added by hand (decided from the STORED client, which has
            // just proved itself with its secret) may redeem a code that was
            // issued without a PKCE challenge, without a verifier. Every other
            // client must send `code_verifier`, as before.
            let by_hand = st
                .store
                .established_client(&client_id)
                .is_some_and(|c| c.is_by_hand());
            let verifier = param("code_verifier");
            let Some(code) = param("code").filter(|_| verifier.is_some() || by_hand) else {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    if by_hand {
                        "code is required"
                    } else {
                        "code and code_verifier are required"
                    },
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
            // A code issued WITH a challenge needs its verifier, whoever asks.
            // A code issued WITHOUT one is redeemed only by an app added by
            // hand, and only without a verifier (a verifier for a code that
            // was never bound to one would be a PKCE downgrade).
            let pkce_refusal = match (issued.code_challenge.as_deref(), verifier) {
                (Some(challenge), Some(v)) => {
                    (!pkce_s256_matches(v, challenge)).then_some("PKCE verification failed")
                }
                (Some(_), None) => {
                    Some("code_verifier is required: this code was issued with a PKCE challenge")
                }
                (None, None) if by_hand => None,
                (None, Some(_)) if by_hand => Some(
                    "this code was issued without a PKCE challenge, so no code_verifier is expected",
                ),
                (None, _) => Some("PKCE verification failed"),
            };
            if let Some(why) = pkce_refusal {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", why);
            }
            if !st.identity_allowed(&issued.identity) {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "account no longer allowed",
                );
            }
            if !st.grant_target_ok(st.store.client(&client_id), &issued.redirect_uri) {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "app no longer allowed",
                );
            }
            tracing::info!(target: "oauth", "authorization code redeemed (full)");
            tokens_response(
                &st,
                &client_id,
                &issued.identity,
                &issued.redirect_uri,
                None,
                issued.epoch,
            )
        }
        Some("refresh_token") => {
            let Some(rt) = param("refresh_token") else {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "refresh_token is required",
                );
            };
            // An app added by hand keeps its token (decided by the store from
            // the STORED client); every other app's token rotates as before.
            let redeemed = match st.store.redeem_refresh(rt, &client_id) {
                Ok(x) => x,
                Err(_) => {
                    // Writes only if persisted state changed (a known token
                    // was burned / a family revoked) — never for garbage.
                    st.store.persist_best_effort().await;
                    return oauth_error(
                        StatusCode::BAD_REQUEST,
                        "invalid_grant",
                        "invalid or expired refresh token",
                    );
                }
            };
            let (rec, epoch) = (&redeemed.record, redeemed.epoch);
            let identity = rec.identity();
            // A refusal for either of the two reasons below uses up a token
            // that rotates (`redeem_refresh` has already rotated it away); a
            // kept token of an app added by hand is ended here instead, so
            // that the two kinds end alike: when the person or the address
            // comes back, the person signs in again.
            if !st.identity_allowed(&identity) {
                if redeemed.kept {
                    st.store.end_kept_refresh(rt, &client_id);
                }
                st.store.persist_best_effort().await;
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "account no longer allowed",
                );
            }
            if !st.grant_target_ok(st.store.established_client(&client_id), &rec.redirect_uri) {
                if redeemed.kept {
                    st.store.end_kept_refresh(rt, &client_id);
                }
                st.store.persist_best_effort().await;
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "app no longer allowed",
                );
            }
            tracing::info!(target: "oauth", kept = redeemed.kept, "token refreshed (full)");
            if redeemed.kept {
                kept_tokens_response(&st, &client_id, rt, epoch)
            } else {
                tokens_response(
                    &st,
                    &client_id,
                    &identity,
                    &rec.redirect_uri,
                    Some(&rec.family),
                    epoch,
                )
            }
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
pub(crate) mod tests {
    use super::*;
    use crate::state::{IdentityEntry, ProviderSettings};
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use tower::ServiceExt; // for `oneshot`

    pub(crate) const ISSUER: &str = "https://mcp.example.com";
    const CB: &str = "https://app.example.com/oauth/callback";
    const CB2: &str = "https://app.example.com/oauth/other";
    pub(crate) const CID: &str = "client-id-at-idp";
    // Challenge computed independently: openssl dgst -sha256 -binary | base64url.
    const VERIFIER: &str = "dBjftJeZ4CVP-mJ92ZhLGrfaKXy0UcYdcBGxUmS2w2PU";
    const CHALLENGE: &str = "vEm9Vss64Tjanm6hNRiUCnD_1GMd27qFDM5uSarildo";

    fn pe(s: &str) -> String {
        super::super::percent_encode(s)
    }

    // ── Mock identity providers (in-process, 127.0.0.1:0) ──

    /// Mock OpenID Connect provider: discovery + token endpoint. The ID token
    /// is built from the shared claims (unsigned — see providers::oidc).
    pub(crate) struct MockIdp {
        pub base: String,
        pub doc: Arc<Mutex<Value>>,
        pub claims: Arc<Mutex<Value>>,
        pub last_form: Arc<Mutex<HashMap<String, String>>>,
        pub last_basic: Arc<Mutex<Option<String>>>,
        /// HTTP status the token endpoint answers with (200 = ID token).
        pub token_status: Arc<Mutex<u16>>,
        /// HTTP status the discovery endpoint answers with.
        pub discovery_status: Arc<Mutex<u16>>,
        /// Number of discovery requests served.
        pub discovery_hits: Arc<std::sync::atomic::AtomicUsize>,
    }

    pub(crate) async fn mock_idp() -> MockIdp {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let doc = Arc::new(Mutex::new(json!({
            "issuer": base,
            "authorization_endpoint": format!("{base}/auth"),
            "token_endpoint": format!("{base}/token"),
            "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
        })));
        let claims = Arc::new(Mutex::new(json!({})));
        let last_form = Arc::new(Mutex::new(HashMap::new()));
        let last_basic = Arc::new(Mutex::new(None));
        let token_status = Arc::new(Mutex::new(200u16));
        let discovery_status = Arc::new(Mutex::new(200u16));
        let discovery_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (d, c, lf, lb, ts) = (
            doc.clone(),
            claims.clone(),
            last_form.clone(),
            last_basic.clone(),
            token_status.clone(),
        );
        let (ds, dh) = (discovery_status.clone(), discovery_hits.clone());
        let discovery = move || {
            let (d, ds, dh) = (d.clone(), ds.clone(), dh.clone());
            async move {
                dh.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let code = *ds.lock().unwrap();
                (
                    StatusCode::from_u16(code).unwrap(),
                    Json(d.lock().unwrap().clone()),
                )
            }
        };
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(discovery.clone()))
            .route("/common/v2.0/.well-known/openid-configuration", get(discovery))
            .route(
                "/token",
                post(move |h: HeaderMap, Form(f): Form<HashMap<String, String>>| {
                    let (c, lf, lb, ts) = (c.clone(), lf.clone(), lb.clone(), ts.clone());
                    async move {
                        *lf.lock().unwrap() = f;
                        *lb.lock().unwrap() = h
                            .get(header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .map(String::from);
                        let code = *ts.lock().unwrap();
                        if code != 200 {
                            return (
                                StatusCode::from_u16(code).unwrap(),
                                Json(json!({"error": "invalid_grant"})),
                            );
                        }
                        let payload =
                            B64.encode(serde_json::to_vec(&*c.lock().unwrap()).unwrap());
                        (
                            StatusCode::OK,
                            Json(json!({ "id_token": format!("eyJhbGciOiJSUzI1NiJ9.{payload}.sig") })),
                        )
                    }
                }),
            );
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        MockIdp {
            base,
            doc,
            claims,
            last_form,
            last_basic,
            token_status,
            discovery_status,
            discovery_hits,
        }
    }

    pub(crate) fn oidc_provider(id: &str, idp: &MockIdp) -> ProviderSettings {
        ProviderSettings {
            id: id.into(),
            kind: "oidc".into(),
            name: format!("IdP {id}"),
            issuer: idp.base.clone(),
            client_id: CID.into(),
            client_secret: "fake-idp-secret".into(),
            enabled: true,
            ..Default::default()
        }
    }

    /// Mock GitHub: token endpoint + `/user` + `/user/emails`.
    struct MockGitHub {
        base: String,
        emails: Arc<Mutex<Value>>,
        user_status: Arc<Mutex<u16>>,
        last_form: Arc<Mutex<HashMap<String, String>>>,
    }

    async fn mock_github() -> MockGitHub {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let emails = Arc::new(Mutex::new(json!([
            {"email": "other@example.com", "primary": false, "verified": true},
            {"email": "Octo@Example.com", "primary": true, "verified": true},
        ])));
        let user_status = Arc::new(Mutex::new(200u16));
        let last_form = Arc::new(Mutex::new(HashMap::new()));
        let (e, us, lf) = (emails.clone(), user_status.clone(), last_form.clone());
        let us2 = us.clone();
        let app = Router::new()
            .route(
                "/login/oauth/access_token",
                post(
                    move |h: HeaderMap, Form(f): Form<HashMap<String, String>>| {
                        let lf = lf.clone();
                        async move {
                            assert_eq!(h[header::ACCEPT], "application/json");
                            let bad = f.get("code").map(String::as_str) == Some("bad");
                            *lf.lock().unwrap() = f;
                            if bad {
                                Json(json!({"error": "bad_verification_code"}))
                            } else {
                                Json(json!({"access_token": "gho_fake", "token_type": "bearer"}))
                            }
                        }
                    },
                ),
            )
            .route(
                "/user",
                get(move |h: HeaderMap| {
                    let us = us.clone();
                    async move {
                        assert_eq!(h[header::AUTHORIZATION], "Bearer gho_fake");
                        assert!(h.get(header::USER_AGENT).is_some());
                        let code = *us.lock().unwrap();
                        (
                            StatusCode::from_u16(code).unwrap(),
                            Json(json!({"id": 4242, "login": "octo"})),
                        )
                    }
                }),
            )
            .route(
                "/user/emails",
                get(move || {
                    let (e, us) = (e.clone(), us2.clone());
                    async move {
                        let _ = us;
                        Json(e.lock().unwrap().clone())
                    }
                }),
            );
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        MockGitHub {
            base,
            emails,
            user_status,
            last_form,
        }
    }

    fn github_provider(gh: &MockGitHub) -> ProviderSettings {
        ProviderSettings {
            id: "gh".into(),
            kind: "github".into(),
            name: "Code Host".into(),
            base_url: gh.base.clone(),
            api_url: gh.base.clone(),
            client_id: "gh-client".into(),
            client_secret: "fake-gh-secret".into(),
            enabled: true,
            ..Default::default()
        }
    }

    pub(crate) fn email_identity(provider: &str, email: &str) -> IdentityEntry {
        IdentityEntry {
            provider: provider.into(),
            email: Some(email.into()),
            label: email.into(),
            ..Default::default()
        }
    }

    pub(crate) fn settings_for(
        providers: Vec<ProviderSettings>,
        identities: Vec<IdentityEntry>,
    ) -> OAuthSettings {
        OAuthSettings {
            mode: "full".into(),
            issuer: format!("{ISSUER}/"),
            providers,
            allow_loopback_redirects: true,
            allowed_redirect_uris: vec![CB.into(), CB2.into()],
            identities,
            ..Default::default()
        }
    }

    /// A fresh, unique temp dir for a test's sidecar.
    pub(crate) fn temp_dir(tag: &str) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "sfs-full-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// FullState with a real writer (temp sidecar) and NO consent dwell
    /// (the dwell has its own test).
    fn state_from(s: &OAuthSettings) -> Arc<FullState> {
        Arc::new(build_state(s, Duration::ZERO).0)
    }

    fn build_state(s: &OAuthSettings, dwell: Duration) -> (FullState, Arc<SettingsWriter>) {
        let policy = Arc::new(Policy::from_settings(s));
        let writer = Arc::new(SettingsWriter::new(
            temp_dir("w").join("surgicalfs-oauth.json"),
            s.clone(),
            s.clone(),
            policy.clone(),
        ));
        let st = FullState::new(s, Store::in_memory(), policy)
            .with_writer(writer.clone())
            .with_dwell(dwell);
        (st, writer)
    }

    /// The txn id from a chooser page link.
    fn txn_from_chooser(body: &str) -> String {
        body.split("/authorize?txn=")
            .nth(1)
            .and_then(|r| r.split('&').next())
            .expect("txn link in chooser")
            .to_string()
    }

    /// The binder cookie pair under the https name.
    const COOKIE_NAME: &str = "__Host-sfs_oauth_txn";

    /// One OIDC provider "idp" + `me@example.com` allowed by verified email.
    fn state_with(idp: &MockIdp) -> Arc<FullState> {
        state_from(&settings_for(
            vec![oidc_provider("idp", idp)],
            vec![email_identity("idp", "Me@Example.com")],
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
        let body = json!({ "client_name": "Some App", "redirect_uris": [CB], "token_endpoint_auth_method": auth_method });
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
            "/authorize?response_type=code&client_id={client_id}&redirect_uri={}&code_challenge={CHALLENGE}&code_challenge_method=S256&state=app-state&resource={}",
            pe(CB),
            pe(&format!("{ISSUER}/mcp"))
        )
    }

    /// `authorize_uri` with the app's `state` set to `state`.
    fn authorize_uri_state(client_id: &str, state: &str) -> String {
        authorize_uri(client_id).replace("state=app-state", &format!("state={}", pe(state)))
    }

    fn cookie_pair(h: &HeaderMap) -> String {
        h[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string()
    }

    /// Run /authorize (single provider) → (txn state, nonce, upstream
    /// code_challenge, cookie pair).
    async fn start(
        app: Router,
        idp: &MockIdp,
        client_id: &str,
    ) -> (String, String, String, String) {
        start_at(app, idp, &authorize_uri(client_id)).await
    }

    /// `start` with the `/authorize` address given.
    async fn start_at(app: Router, idp: &MockIdp, uri: &str) -> (String, String, String, String) {
        let (st, h, body) = send(app, get_req(uri, None)).await;
        assert_eq!(st, StatusCode::FOUND, "{body}");
        let loc = h[header::LOCATION].to_str().unwrap().to_string();
        assert!(loc.starts_with(&format!("{}/auth?", idp.base)), "{loc}");
        assert_eq!(qp(&loc, "client_id").as_deref(), Some(CID));
        assert_eq!(
            qp(&loc, "redirect_uri").as_deref(),
            Some("https%3A%2F%2Fmcp.example.com%2Foauth%2Fidp%2Fcallback")
        );
        assert_eq!(
            qp(&loc, "scope").as_deref(),
            Some("openid%20email%20profile")
        );
        assert_eq!(qp(&loc, "prompt").as_deref(), Some("select_account"));
        assert_eq!(qp(&loc, "code_challenge_method").as_deref(), Some("S256"));
        let cookie = h[header::SET_COOKIE].to_str().unwrap().to_string();
        assert!(
            cookie.starts_with(&format!("{COOKIE_NAME}="))
                && cookie.contains("HttpOnly")
                && cookie.contains("Secure")
                && cookie.contains("SameSite=Lax")
                && cookie.contains("Path=/;")
                && !cookie.contains("Domain"),
            "{cookie}"
        );
        // F11: the cookie carries its own binder, not the upstream state.
        let state = qp(&loc, "state").unwrap();
        assert!(!cookie.contains(&state), "cookie decoupled from state");
        (
            qp(&loc, "state").unwrap(),
            qp(&loc, "nonce").unwrap(),
            qp(&loc, "code_challenge").unwrap(),
            cookie.split(';').next().unwrap().to_string(),
        )
    }

    pub(crate) fn good_claims(base: &str, nonce: &str) -> Value {
        let now = chrono::Utc::now().timestamp();
        json!({
            "iss": base, "aud": CID, "exp": now + 300, "iat": now, "sub": "user-1",
            "nonce": nonce, "email": "me@example.com", "email_verified": true,
        })
    }

    /// Full browser leg: authorize → (mock) IdP → callback → our code.
    async fn obtain_code(app: Router, idp: &MockIdp, client_id: &str) -> String {
        let (consent_id, cookie) = reach_consent(app.clone(), idp, client_id).await;
        let (s, h, body) = send(
            app,
            consent_post("idp", &consent_id, "allow", Some(&cookie)),
        )
        .await;
        assert_eq!(s, StatusCode::FOUND, "{body}");
        qp(h[header::LOCATION].to_str().unwrap(), "code").unwrap()
    }

    /// authorize → (mock) IdP → callback → consent page. Returns the consent
    /// id embedded in the page and the browser's binder cookie pair.
    async fn reach_consent(app: Router, idp: &MockIdp, client_id: &str) -> (String, String) {
        reach_consent_at(app, idp, &authorize_uri(client_id)).await
    }

    /// `reach_consent` with the `/authorize` address given.
    async fn reach_consent_at(app: Router, idp: &MockIdp, uri: &str) -> (String, String) {
        let (txn, nonce, _, cookie) = start_at(app.clone(), idp, uri).await;
        *idp.claims.lock().unwrap() = good_claims(&idp.base, &nonce);
        let (s, h, body) = send(
            app,
            get_req(
                &format!("/oauth/idp/callback?state={txn}&code=g"),
                Some(&cookie),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{body}");
        assert!(h.get(header::SET_COOKIE).is_none(), "binder cookie kept");
        consent_from_page(&body, &cookie)
    }

    fn consent_from_page(body: &str, cookie: &str) -> (String, String) {
        let id = body
            .split("name=\"consent\" value=\"")
            .nth(1)
            .and_then(|r| r.split('"').next())
            .expect("consent id in page")
            .to_string();
        assert!(body.contains("name=\"confirm\" value=\"yes\" required"));
        (id, cookie.to_string())
    }

    fn consent_post(
        pid: &str,
        consent_id: &str,
        decision: &str,
        cookie: Option<&str>,
    ) -> Request<Body> {
        let mut b = Request::post(format!("/oauth/{pid}/callback"))
            .header("content-type", "application/x-www-form-urlencoded");
        if let Some(c) = cookie {
            b = b.header(header::COOKIE, c);
        }
        b.body(Body::from(format!(
            "consent={consent_id}&confirm=yes&decision={decision}"
        )))
        .unwrap()
    }

    async fn redeem(app: Router, code: &str, client_id: &str) -> (StatusCode, Value) {
        let form = format!(
            "grant_type=authorization_code&code={code}&code_verifier={VERIFIER}&client_id={client_id}&redirect_uri={}",
            pe(CB)
        );
        let (s, _, body) = send(app, post_form("/token", &form, None)).await;
        (s, serde_json::from_str(&body).unwrap_or(Value::Null))
    }

    #[test]
    fn validate_settings() {
        let idp_like = ProviderSettings {
            id: "idp".into(),
            kind: "oidc".into(),
            issuer: "https://idp.example.com".into(),
            client_id: "c".into(),
            client_secret: "s".into(),
            enabled: true,
            ..Default::default()
        };
        let base = settings_for(vec![idp_like.clone()], vec![]);
        assert_eq!(validate(&base).unwrap(), ISSUER, "zero identities is valid");
        let with = |f: &dyn Fn(&mut OAuthSettings)| {
            let mut s = base.clone();
            f(&mut s);
            validate(&s)
        };
        assert!(with(&|s| s.issuer = "mcp.example.com".into()).is_err());
        assert!(with(&|s| s.issuer = "https://mcp.example.com/path".into()).is_err());
        assert!(with(&|s| s.issuer = "http://mcp.example.com".into()).is_err());
        assert!(with(&|s| s.issuer = "https://user@mcp.example.com".into()).is_err());
        assert!(with(&|s| s.issuer = "http://127.0.0.1:8787".into()).is_ok());
        assert!(with(&|s| s.providers.clear()).is_err(), "no provider");
        assert!(
            with(&|s| s.providers[0].enabled = false).is_err(),
            "none enabled"
        );
        assert!(with(&|s| s.providers[0].client_id = " ".into()).is_err());
        assert!(with(&|s| s.providers[0].client_secret = String::new()).is_err());
        assert!(with(&|s| s.providers[0].issuer = "http://idp.example.com".into()).is_err());
        assert!(
            with(&|s| s.providers.push(s.providers[0].clone())).is_err(),
            "duplicate id"
        );
        assert!(
            with(&|s| s.allowed_redirect_uris = vec!["http://evil.example.com/cb".into()]).is_err()
        );
        assert!(with(&|s| s.identities = vec![email_identity("idp", "nope")]).is_err());
        assert!(with(&|s| s.identities = vec![email_identity("idp", "@x.com")]).is_err());
        // A disabled, incomplete extra provider is fine (a staged draft).
        assert!(with(&|s| s.providers.push(ProviderSettings {
            id: "draft".into(),
            kind: "github".into(),
            enabled: false,
            ..Default::default()
        }))
        .is_ok());
    }

    #[tokio::test]
    async fn full_flow_oidc_signin_to_tokens_and_refresh() {
        let idp = mock_idp().await;
        let st = state_with(&idp);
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
        let (txn, nonce, upstream_challenge, cookie) = start(app.clone(), &idp, &client_id).await;
        assert_eq!(st.provider_status("idp").as_deref(), Some("ready"));
        *idp.claims.lock().unwrap() = good_claims(&idp.base, &nonce);

        let (s, h, body) = send(
            app.clone(),
            get_req(
                &format!("/oauth/idp/callback?state={txn}&code=upcode"),
                Some(&cookie),
            ),
        )
        .await;
        // Consent page: names the app, provider + account, frame-blocked, no code yet.
        assert_eq!(s, StatusCode::OK, "{body}");
        assert!(h.get(header::LOCATION).is_none());
        assert_eq!(h[header::X_FRAME_OPTIONS], "DENY");
        assert!(h[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .contains("frame-ancestors 'none'"));
        assert!(
            body.contains("Some App")
                && body.contains("me@example.com")
                && body.contains("app.example.com")
                && body.contains("IdP idp")
                && body.contains("in your AI app yourself")
        );
        let (consent_id, consent_cookie) = consent_from_page(&body, &cookie);
        let (s, h, body) = send(
            app.clone(),
            consent_post("idp", &consent_id, "allow", Some(&consent_cookie)),
        )
        .await;
        assert_eq!(s, StatusCode::FOUND, "{body}");
        let loc = h[header::LOCATION].to_str().unwrap().to_string();
        assert!(loc.starts_with(CB));
        assert_eq!(qp(&loc, "state").as_deref(), Some("app-state"));
        assert_eq!(
            qp(&loc, "iss").as_deref(),
            Some("https%3A%2F%2Fmcp.example.com")
        );
        let code = qp(&loc, "code").unwrap();
        // The server→IdP leg used PKCE + client_secret_post + the exact callback URI.
        {
            let f = idp.last_form.lock().unwrap();
            assert_eq!(f["code"], "upcode");
            assert_eq!(f["client_id"], CID);
            assert_eq!(f["client_secret"], "fake-idp-secret");
            assert_eq!(f["redirect_uri"], format!("{ISSUER}/oauth/idp/callback"));
            assert_eq!(s256(&f["code_verifier"]), upstream_challenge);
            assert!(idp.last_basic.lock().unwrap().is_none());
        }

        let (s, v) = redeem(app.clone(), &code, &client_id).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let access = v["access_token"].as_str().unwrap().to_string();
        let refresh = v["refresh_token"].as_str().unwrap().to_string();
        assert!(st.check_bearer(Some(&format!("Bearer {access}"))));
        let claims = st
            .store
            .verify_access_token(&access, &format!("{ISSUER}/mcp"))
            .unwrap();
        assert_eq!(
            (
                claims.pid.as_str(),
                claims.uiss.as_str(),
                claims.sub.as_str(),
                claims.email.as_str()
            ),
            ("idp", idp.base.as_str(), "user-1", "me@example.com")
        );
        assert!(!st.check_bearer(Some("Bearer nope")));
        assert!(!st.check_bearer(None));

        // Code replay rejected.
        let (s, _) = redeem(app.clone(), &code, &client_id).await;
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

    /// Basic client auth at the upstream token endpoint when discovery lists
    /// only Basic.
    #[tokio::test]
    async fn oidc_uses_basic_when_only_basic_listed() {
        let idp = mock_idp().await;
        idp.doc.lock().unwrap()["token_endpoint_auth_methods_supported"] =
            json!(["client_secret_basic"]);
        let st = state_with(&idp);
        let app = router(st.clone());
        let (client_id, _) = register_client(app.clone(), "none").await;
        let _ = obtain_code(app, &idp, &client_id).await;
        let basic = idp.last_basic.lock().unwrap().clone().unwrap();
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(basic.strip_prefix("Basic ").unwrap())
            .unwrap();
        assert_eq!(
            String::from_utf8(decoded).unwrap(),
            format!("{CID}:fake-idp-secret")
        );
        assert!(!idp.last_form.lock().unwrap().contains_key("client_secret"));
    }

    /// Multi-tenant (`{tenantid}`) issuer end to end.
    #[tokio::test]
    async fn templated_issuer_end_to_end() {
        let idp = mock_idp().await;
        let tid = "72f988bf-86f1-41af-91ab-2d7cd011db47";
        idp.doc.lock().unwrap()["issuer"] = json!(format!("{}/{{tenantid}}/v2.0", idp.base));
        let mut p = oidc_provider("multi", &idp);
        p.issuer = format!("{}/common/v2.0", idp.base);
        let pinned = IdentityEntry {
            provider: "multi".into(),
            issuer: Some(format!("{}/{tid}/v2.0", idp.base)),
            subject: Some("user-1".into()),
            ..Default::default()
        };
        let st = state_from(&settings_for(vec![p], vec![pinned]));
        let app = router(st.clone());
        let (client_id, _) = register_client(app.clone(), "none").await;
        for (iss, tid_claim, want) in [
            (format!("{}/{tid}/v2.0", idp.base), tid, StatusCode::OK),
            (
                format!("{}/{tid}/v2.0", idp.base),
                "not-a-guid",
                StatusCode::FORBIDDEN,
            ),
            (
                format!("{}/{{tenantid}}/v2.0", idp.base),
                tid,
                StatusCode::FORBIDDEN,
            ),
        ] {
            let (s, h, _) = send(app.clone(), get_req(&authorize_uri(&client_id), None)).await;
            assert_eq!(s, StatusCode::FOUND);
            let loc = h[header::LOCATION].to_str().unwrap().to_string();
            let cookie = cookie_pair(&h);
            let mut c = good_claims(&iss, &qp(&loc, "nonce").unwrap());
            c["email_verified"] = json!(false); // pinned identity — email irrelevant
            c["tid"] = json!(tid_claim);
            *idp.claims.lock().unwrap() = c;
            let (s, _, body) = send(
                app.clone(),
                get_req(
                    &format!(
                        "/oauth/multi/callback?state={}&code=g",
                        qp(&loc, "state").unwrap()
                    ),
                    Some(&cookie),
                ),
            )
            .await;
            assert_eq!(s, want, "{iss} {tid_claim}: {body}");
        }
    }

    #[tokio::test]
    async fn callback_rejections_never_issue_a_code() {
        let idp = mock_idp().await;
        let st = state_with(&idp);
        let app = router(st.clone());
        let (client_id, _) = register_client(app.clone(), "none").await;

        type Mutate = Box<dyn Fn(&mut Value)>;
        let bad_claims: Vec<(&str, Mutate)> = vec![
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
            ("no subject", Box::new(|c| c["sub"] = json!(""))),
        ];
        for (what, mutate) in bad_claims {
            let (txn, nonce, _, cookie) = start(app.clone(), &idp, &client_id).await;
            let mut c = good_claims(&idp.base, &nonce);
            mutate(&mut c);
            *idp.claims.lock().unwrap() = c;
            let (s, h, body) = send(
                app.clone(),
                get_req(
                    &format!("/oauth/idp/callback?state={txn}&code=g"),
                    Some(&cookie),
                ),
            )
            .await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{what}");
            assert!(
                h.get(header::LOCATION).is_none(),
                "{what}: must not redirect"
            );
            // Distinguish a REJECTED sign-in from a DENIED (unlisted) one.
            if what == "unverified email" {
                assert!(body.contains("not on the allowed list"), "{what}: {body}");
                // Port of sr_unverified_email_shown_as_identity_in_requests:
                // the unverified email is never presented AS the identity,
                // only labelled as a self-claim.
                assert!(!body.contains("<b>me@example.com</b>"), "{body}");
                assert!(
                    body.contains("<b>account user-1 at 127.0.0.1</b>"),
                    "{body}"
                );
                assert!(
                    body.contains("calls itself “me@example.com” — unverified"),
                    "{body}"
                );
            } else {
                assert!(body.contains("could not be verified"), "{what}: {body}");
                assert!(!body.contains("name=\"ticket\""));
            }
        }

        // A verified identity NOT on the list: denied page (never a redirect or
        // a code) and a people request is recorded.
        let (txn, nonce, _, cookie) = start(app.clone(), &idp, &client_id).await;
        let mut c = good_claims(&idp.base, &nonce);
        c["email"] = json!("stranger@example.com");
        c["sub"] = json!("stranger-sub");
        *idp.claims.lock().unwrap() = c;
        let (s, h, body) = send(
            app.clone(),
            get_req(
                &format!("/oauth/idp/callback?state={txn}&code=g"),
                Some(&cookie),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert!(h.get(header::LOCATION).is_none());
        assert!(
            body.contains("not on the allowed list") && body.contains("name=\"ticket\""),
            "DENIED page (not a rejection): {body}"
        );
        assert!(body.contains("People → Invite"));
        // (The "unverified email" sign-in above was a valid identity too, so
        // it is also recorded — informationally.)
        let reqs = st.policy.people_requests();
        assert_eq!(reqs.len(), 2);
        let r = reqs.iter().find(|r| r.subject == "stranger-sub").unwrap();
        assert_eq!(r.display, "stranger@example.com");
        assert!(r.verified);

        // Missing / mismatched browser cookie (login CSRF).
        let (txn, nonce, _, _) = start(app.clone(), &idp, &client_id).await;
        *idp.claims.lock().unwrap() = good_claims(&idp.base, &nonce);
        let (s, h, _) = send(
            app.clone(),
            get_req(
                &format!("/oauth/idp/callback?state={txn}&code=g"),
                Some("__Host-sfs_oauth_txn=someone-elses"),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert!(h.get(header::LOCATION).is_none());
        // ...and that failed attempt burned the transaction (single use).
        let (s, _, _) = send(
            app.clone(),
            get_req(
                &format!("/oauth/idp/callback?state={txn}&code=g"),
                Some(&format!("{COOKIE_NAME}={txn}")),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (txn, _, _, _) = start(app.clone(), &idp, &client_id).await;
        let (s, _, _) = send(
            app.clone(),
            get_req(&format!("/oauth/idp/callback?state={txn}&code=g"), None),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "no cookie at all");

        // User cancelled at the provider → error back to the client, no code.
        let (txn, _, _, cookie) = start(app.clone(), &idp, &client_id).await;
        let (s, h, _) = send(
            app.clone(),
            get_req(
                &format!("/oauth/idp/callback?state={txn}&error=access_denied"),
                Some(&cookie),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::FOUND);
        let loc = h[header::LOCATION].to_str().unwrap();
        assert_eq!(qp(loc, "error").as_deref(), Some("access_denied"));
        assert!(
            qp(loc, "iss").is_some(),
            "iss on every authorization response"
        );
        assert!(qp(loc, "code").is_none());
    }

    /// Mix-up defence: a callback arriving on ANOTHER provider's path is
    /// rejected (and burns the transaction), even with the right cookie.
    #[tokio::test]
    async fn callback_on_wrong_provider_path_rejected() {
        let idp = mock_idp().await;
        let idp2 = mock_idp().await;
        let st = state_from(&settings_for(
            vec![oidc_provider("idp", &idp), oidc_provider("other", &idp2)],
            vec![
                email_identity("idp", "me@example.com"),
                email_identity("other", "me@example.com"),
            ],
        ));
        let app = router(st.clone());
        let (client_id, _) = register_client(app.clone(), "none").await;
        // Two providers → chooser; pick "idp".
        let (s, h, body) = send(app.clone(), get_req(&authorize_uri(&client_id), None)).await;
        assert_eq!(s, StatusCode::OK, "{body}");
        let cookie = cookie_pair(&h);
        let txn = txn_from_chooser(&body);
        let (s, h, _) = send(
            app.clone(),
            get_req(&format!("/authorize?txn={txn}&provider=idp"), Some(&cookie)),
        )
        .await;
        assert_eq!(s, StatusCode::FOUND);
        let nonce = qp(h[header::LOCATION].to_str().unwrap(), "nonce").unwrap();
        *idp2.claims.lock().unwrap() = good_claims(&idp2.base, &nonce);
        let (s, h, _) = send(
            app.clone(),
            get_req(
                &format!("/oauth/other/callback?state={txn}&code=g"),
                Some(&cookie),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert!(h.get(header::LOCATION).is_none());
        assert!(
            idp2.last_form.lock().unwrap().is_empty(),
            "no exchange happened"
        );
        // Burned: even the right path now fails.
        let (s, _, _) = send(
            app.clone(),
            get_req(
                &format!("/oauth/idp/callback?state={txn}&code=g"),
                Some(&cookie),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        // An unbound txn (chooser shown, nothing picked) is rejected on any path.
        let (_, h, body) = send(app.clone(), get_req(&authorize_uri(&client_id), None)).await;
        let cookie = cookie_pair(&h);
        let txn = txn_from_chooser(&body);
        let (s, _, _) = send(
            app.clone(),
            get_req(
                &format!("/oauth/idp/callback?state={txn}&code=g"),
                Some(&cookie),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }

    /// Chooser with two providers (OIDC + GitHub); the GitHub leg end to end
    /// with a verified primary email; provider choice requires the cookie.
    #[tokio::test]
    async fn chooser_flow_with_two_providers_and_github() {
        let idp = mock_idp().await;
        let gh = mock_github().await;
        let st = state_from(&settings_for(
            vec![oidc_provider("idp", &idp), github_provider(&gh)],
            vec![email_identity("gh", "octo@example.com")],
        ));
        let app = router(st.clone());
        let (client_id, _) = register_client(app.clone(), "none").await;
        let (s, h, body) = send(app.clone(), get_req(&authorize_uri(&client_id), None)).await;
        assert_eq!(s, StatusCode::OK);
        assert!(h.get(header::LOCATION).is_none());
        let cookie = cookie_pair(&h);
        let txn = txn_from_chooser(&body);
        assert!(body.contains(&format!("/authorize?txn={txn}&amp;provider=idp")));
        assert!(body.contains(&format!("/authorize?txn={txn}&amp;provider=gh")));
        assert!(body.contains("Continue with Code Host"));
        assert_eq!(h[header::X_FRAME_OPTIONS], "DENY");
        // Choice without / with a foreign cookie, unknown provider → refused.
        for (c, p) in [
            (None, "gh"),
            (Some("__Host-sfs_oauth_txn=x"), "gh"),
            (Some(cookie.as_str()), "nope"),
        ] {
            let (s, h, _) = send(
                app.clone(),
                get_req(&format!("/authorize?txn={txn}&provider={p}"), c),
            )
            .await;
            assert_eq!(s, StatusCode::BAD_REQUEST);
            assert!(h.get(header::LOCATION).is_none());
        }
        // Pick GitHub.
        let (s, h, _) = send(
            app.clone(),
            get_req(&format!("/authorize?txn={txn}&provider=gh"), Some(&cookie)),
        )
        .await;
        assert_eq!(s, StatusCode::FOUND);
        let loc = h[header::LOCATION].to_str().unwrap().to_string();
        assert!(loc.starts_with(&format!("{}/login/oauth/authorize?", gh.base)));
        assert_eq!(
            qp(&loc, "scope").as_deref(),
            Some("read%3Auser%20user%3Aemail")
        );
        assert_eq!(qp(&loc, "state").as_deref(), Some(txn.as_str()));
        assert_eq!(
            qp(&loc, "redirect_uri").as_deref(),
            Some("https%3A%2F%2Fmcp.example.com%2Foauth%2Fgh%2Fcallback")
        );
        let (s, _, body) = send(
            app.clone(),
            get_req(
                &format!("/oauth/gh/callback?state={txn}&code=ghcode"),
                Some(&cookie),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{body}");
        assert!(
            body.contains("Code Host") && body.contains("octo@example.com"),
            "{body}"
        );
        assert!(
            body.contains("(calls itself “octo” — unverified)"),
            "{body}"
        );
        {
            let f = gh.last_form.lock().unwrap();
            assert_eq!(f["code"], "ghcode");
            assert_eq!(f["client_secret"], "fake-gh-secret");
            assert!(f.contains_key("code_verifier"));
        }
        let (consent_id, ccookie) = consent_from_page(&body, &cookie);
        // A consent POST on another provider's path is refused.
        let (s, h, _) = send(
            app.clone(),
            consent_post("idp", &consent_id, "allow", Some(&ccookie)),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert!(h.get(header::LOCATION).is_none());
    }

    /// GitHub: no verified primary email → only a pinned identity can match;
    /// API error → sign-in fails closed (no redirect, no code).
    #[tokio::test]
    async fn github_unverified_email_and_api_error() {
        let gh = mock_github().await;
        *gh.emails.lock().unwrap() = json!([
            {"email": "octo@example.com", "primary": true, "verified": false},
            {"email": "alt@example.com", "primary": false, "verified": true},
        ]);
        let st = state_from(&settings_for(
            vec![github_provider(&gh)],
            vec![
                email_identity("gh", "octo@example.com"),
                email_identity("gh", "alt@example.com"),
            ],
        ));
        let app = router(st.clone());
        let (client_id, _) = register_client(app.clone(), "none").await;
        let run = |code: &'static str| {
            let app = app.clone();
            let client_id = client_id.clone();
            async move {
                let (s, h, _) = send(app.clone(), get_req(&authorize_uri(&client_id), None)).await;
                assert_eq!(s, StatusCode::FOUND);
                let state = qp(h[header::LOCATION].to_str().unwrap(), "state").unwrap();
                let cookie = cookie_pair(&h);
                send(
                    app,
                    get_req(
                        &format!("/oauth/gh/callback?state={state}&code={code}"),
                        Some(&cookie),
                    ),
                )
                .await
            }
        };
        let (s, h, body) = run("c1").await;
        assert_eq!(
            s,
            StatusCode::FORBIDDEN,
            "unverified email never matches: {body}"
        );
        assert!(h.get(header::LOCATION).is_none());
        let req = &st.policy.people_requests()[0];
        assert_eq!(
            (req.subject.as_str(), req.display.as_str()),
            ("4242", "account 4242 at 127.0.0.1")
        );
        assert!(req.email.is_none() && !req.verified);
        assert!(body.contains("calls itself “octo”"), "{body}");
        // Pinned identity (as created by approving the request) works.
        let mut d = st.policy.snapshot();
        d.identities.push(IdentityEntry {
            provider: "gh".into(),
            issuer: Some(gh.base.clone()),
            subject: Some("4242".into()),
            ..Default::default()
        });
        st.policy.replace(d);
        let (s, _, body) = run("c2").await;
        assert_eq!(s, StatusCode::OK, "{body}");
        // Token endpoint error (HTTP 200 + error) and /user API error → 502.
        let (s, h, _) = run("bad").await;
        assert_eq!(s, StatusCode::BAD_GATEWAY);
        assert!(h.get(header::LOCATION).is_none());
        *gh.user_status.lock().unwrap() = 500;
        let (s, h, _) = run("c3").await;
        assert_eq!(s, StatusCode::BAD_GATEWAY);
        assert!(h.get(header::LOCATION).is_none());
        assert!(st.provider_status("gh").unwrap().starts_with("error: "));
    }

    /// Provider discovery failure fails closed for THAT provider only: the
    /// error page offers the other one and the transaction survives.
    #[tokio::test]
    async fn unavailable_provider_keeps_txn_for_another_choice() {
        let idp = mock_idp().await;
        let dead = ProviderSettings {
            id: "dead".into(),
            kind: "oidc".into(),
            name: "Dead".into(),
            issuer: "http://127.0.0.1:1".into(),
            client_id: "c".into(),
            client_secret: "s".into(),
            enabled: true,
            ..Default::default()
        };
        let st = state_from(&settings_for(
            vec![dead, oidc_provider("idp", &idp)],
            vec![email_identity("idp", "me@example.com")],
        ));
        let app = router(st.clone());
        let (client_id, _) = register_client(app.clone(), "none").await;
        let (_, h, body) = send(app.clone(), get_req(&authorize_uri(&client_id), None)).await;
        let cookie = cookie_pair(&h);
        let txn = txn_from_chooser(&body);
        let (s, h, body) = send(
            app.clone(),
            get_req(
                &format!("/authorize?txn={txn}&provider=dead"),
                Some(&cookie),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_GATEWAY);
        assert!(h.get(header::LOCATION).is_none());
        assert!(body.contains("provider=idp") && !body.contains("provider=dead"));
        assert!(st.provider_status("dead").unwrap().starts_with("error: "));
        // Choose the working one with the SAME transaction → full success.
        let (s, h, _) = send(
            app.clone(),
            get_req(&format!("/authorize?txn={txn}&provider=idp"), Some(&cookie)),
        )
        .await;
        assert_eq!(s, StatusCode::FOUND);
        let nonce = qp(h[header::LOCATION].to_str().unwrap(), "nonce").unwrap();
        *idp.claims.lock().unwrap() = good_claims(&idp.base, &nonce);
        let (s, _, body) = send(
            app.clone(),
            get_req(
                &format!("/oauth/idp/callback?state={txn}&code=g"),
                Some(&cookie),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{body}");
    }

    #[tokio::test]
    async fn authorize_and_token_client_checks() {
        let idp = mock_idp().await;
        let st = state_with(&idp);
        let app = router(st.clone());

        // Unknown client → 400 page, no redirect.
        let (s, h, _) = send(app.clone(), get_req(&authorize_uri("unknown"), None)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert!(h.get(header::LOCATION).is_none());
        let (client_id, secret) = register_client(app.clone(), "client_secret_post").await;
        let secret = secret.unwrap();
        // Allowed by policy but NOT registered for this client → 400, no redirect.
        let other_cb = authorize_uri(&client_id).replace(&pe(CB), &pe(CB2));
        let (s, h, _) = send(app.clone(), get_req(&other_cb, None)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert!(h.get(header::LOCATION).is_none());
        assert!(
            st.policy.app_requests().is_empty(),
            "unregistered URI never recorded"
        );
        // Registered, but no longer on the live list → refused AND surfaced as
        // an app request (e.g. a client carried over from a v1 store).
        let saved = st.policy.snapshot();
        let mut d = saved.clone();
        d.allowed_redirect_uris.retain(|u| u != CB);
        st.policy.replace(d);
        let (s, h, _) = send(app.clone(), get_req(&authorize_uri(&client_id), None)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert!(h.get(header::LOCATION).is_none());
        assert_eq!(st.policy.app_requests()[0].redirect_uri, CB);
        assert_eq!(st.policy.app_requests()[0].client_name, "Some App");
        st.policy.replace(saved);
        // Foreign resource indicator → error redirect (with iss).
        let foreign = authorize_uri(&client_id)
            .replace("resource=", "resource=https%3A%2F%2Fother.example&x=");
        let (s, h, _) = send(app.clone(), get_req(&foreign, None)).await;
        assert_eq!(s, StatusCode::FOUND);
        let loc = h[header::LOCATION].to_str().unwrap();
        assert_eq!(qp(loc, "error").as_deref(), Some("invalid_target"));
        assert!(qp(loc, "iss").is_some());

        let code = obtain_code(app.clone(), &idp, &client_id).await;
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

        // Fresh code, exact redirect_uri required at /token.
        let code = obtain_code(app.clone(), &idp, &client_id).await;
        let (s, _, _) = send(
            app.clone(),
            post_form(
                "/token",
                &format!("grant_type=authorization_code&code={code}&code_verifier={VERIFIER}&client_id={client_id}&client_secret={secret}&redirect_uri={}", pe(CB2)),
                None,
            ),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        // Fresh code, wrong PKCE verifier → refused.
        let code = obtain_code(app.clone(), &idp, &client_id).await;
        let (s, _, _) = send(
            app.clone(),
            post_form(
                "/token",
                &format!("grant_type=authorization_code&code={code}&code_verifier={}&client_id={client_id}&client_secret={secret}", "a".repeat(43)),
                None,
            ),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);

        // Fresh code, HTTP Basic client auth → tokens.
        let code = obtain_code(app.clone(), &idp, &client_id).await;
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

    /// The code is only issued after an explicit Allow from the same browser;
    /// Deny, a forged/missing cookie, a replay, or a revocation in between
    /// never yield a code.
    #[tokio::test]
    async fn consent_step_guards() {
        let idp = mock_idp().await;
        let st = state_with(&idp);
        let app = router(st.clone());
        let (client_id, _) = register_client(app.clone(), "none").await;

        // Deny → access_denied back to the client, no code.
        let (id, cookie) = reach_consent(app.clone(), &idp, &client_id).await;
        let (s, h, _) = send(app.clone(), consent_post("idp", &id, "deny", Some(&cookie))).await;
        assert_eq!(s, StatusCode::FOUND);
        let loc = h[header::LOCATION].to_str().unwrap();
        assert_eq!(qp(loc, "error").as_deref(), Some("access_denied"));
        assert!(qp(loc, "code").is_none());

        // Cross-site forged POST (no cookie) or someone else's cookie → 400.
        let (id, cookie) = reach_consent(app.clone(), &idp, &client_id).await;
        for bad in [None, Some("__Host-sfs_oauth_txn=other")] {
            let (s, h, _) = send(app.clone(), consent_post("idp", &id, "allow", bad)).await;
            assert_eq!(s, StatusCode::BAD_REQUEST);
            assert!(h.get(header::LOCATION).is_none());
        }
        // The legit browser can still decide (the forgeries didn't consume it)…
        let (s, h, _) = send(
            app.clone(),
            consent_post("idp", &id, "allow", Some(&cookie)),
        )
        .await;
        assert_eq!(s, StatusCode::FOUND);
        assert!(qp(h[header::LOCATION].to_str().unwrap(), "code").is_some());
        // …exactly once.
        let (s, _, _) = send(
            app.clone(),
            consent_post("idp", &id, "allow", Some(&cookie)),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);

        // "Sign out all" between sign-in and Allow → no code.
        let (id, cookie) = reach_consent(app.clone(), &idp, &client_id).await;
        st.revoke_all();
        let (s, _, _) = send(
            app.clone(),
            consent_post("idp", &id, "allow", Some(&cookie)),
        )
        .await;
        assert_eq!(
            s,
            StatusCode::BAD_REQUEST,
            "revoke_all discards pending consents"
        );

        // Person removed from the list between sign-in and Allow → no code.
        let (id, cookie) = reach_consent(app.clone(), &idp, &client_id).await;
        let saved = st.policy.snapshot();
        let mut d = saved.clone();
        d.identities.clear();
        st.policy.replace(d);
        let (s, h, _) = send(
            app.clone(),
            consent_post("idp", &id, "allow", Some(&cookie)),
        )
        .await;
        assert_eq!(s, StatusCode::FOUND);
        assert!(qp(h[header::LOCATION].to_str().unwrap(), "code").is_none());
        st.policy.replace(saved);

        // A code issued before "sign out all" can't be redeemed after it.
        let code = obtain_code(app.clone(), &idp, &client_id).await;
        st.revoke_all();
        let (s, _) = redeem(app.clone(), &code, &client_id).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }

    /// Live policy: removing a person kills their access token immediately
    /// (and their refresh); removing the client does too; disabling a
    /// provider (restart) leaves its tokens dead; allowing an app makes the
    /// next /register pass.
    #[tokio::test]
    async fn live_policy_and_client_removal_apply_immediately() {
        let idp = mock_idp().await;
        let st = state_with(&idp);
        let app = router(st.clone());
        let (client_id, _) = register_client(app.clone(), "none").await;
        let code = obtain_code(app.clone(), &idp, &client_id).await;
        let (_, v) = redeem(app.clone(), &code, &client_id).await;
        let access = format!("Bearer {}", v["access_token"].as_str().unwrap());
        let refresh = v["refresh_token"].as_str().unwrap().to_string();
        assert!(st.check_bearer(Some(&access)));

        // Remove the person → rejected at once; refresh refused too.
        let saved = st.policy.snapshot();
        let mut d = saved.clone();
        d.identities.clear();
        st.policy.replace(d);
        assert!(!st.check_bearer(Some(&access)));
        let rf = format!("grant_type=refresh_token&refresh_token={refresh}&client_id={client_id}");
        let (s, _, body) = send(app.clone(), post_form("/token", &rf, None)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert!(body.contains("no longer allowed"));
        // Re-add → access works again (no restart).
        st.policy.replace(saved);
        assert!(st.check_bearer(Some(&access)));

        // Remove the client → rejected at once.
        assert!(st.store.remove_client(&client_id));
        assert!(!st.check_bearer(Some(&access)));

        // A token for a provider that isn't running (disabled) is rejected.
        let ghost = TokenIdentity {
            pid: "disabled-one".into(),
            uiss: "x".into(),
            sub: "user-1".into(),
            email: "me@example.com".into(),
        };
        let (other_client, _) = register_client(app.clone(), "none").await;
        let mut d = st.policy.snapshot();
        d.identities
            .push(email_identity("disabled-one", "me@example.com"));
        st.policy.replace(d);
        let (tok, _) =
            st.store
                .mint_access_token(&ghost, &other_client, CB, &format!("{ISSUER}/mcp"));
        assert!(!st.check_bearer(Some(&format!("Bearer {tok}"))));

        // Allow an app → the next /register with that URI passes.
        let reg = |uri: &str| {
            Request::post("/register")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"client_name": "New", "redirect_uris": [uri]}).to_string(),
                ))
                .unwrap()
        };
        let new_uri = "https://new.example.com/cb";
        let (s, _, _) = send(app.clone(), reg(new_uri)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert_eq!(st.policy.app_requests()[0].redirect_uri, new_uri);
        let mut d = st.policy.snapshot();
        d.allowed_redirect_uris.push(new_uri.into());
        st.policy.replace(d);
        let (s, _, _) = send(app.clone(), reg(new_uri)).await;
        assert_eq!(s, StatusCode::CREATED);
    }

    /// Flooding /authorize can't lock the operator out — the oldest pending
    /// sign-ins are evicted, the newest always works.
    #[tokio::test]
    async fn authorize_flood_evicts_instead_of_refusing() {
        let idp = mock_idp().await;
        let st = state_with(&idp);
        let app = router(st.clone());
        let (client_id, _) = register_client(app.clone(), "none").await;
        for _ in 0..(MAX_TXNS_PER_CLIENT * 3) {
            let (s, _, _) = send(app.clone(), get_req(&authorize_uri(&client_id), None)).await;
            assert_eq!(s, StatusCode::FOUND);
        }
        assert!(st.txns.lock().unwrap().len() <= MAX_TXNS_PER_CLIENT);
        // The operator's sign-in, started after the flood, completes.
        let code = obtain_code(app.clone(), &idp, &client_id).await;
        assert!(!code.is_empty());
    }

    /// A flood spread across many client_ids hits the GLOBAL cap; eviction
    /// takes from the busiest clients, so a victim with one sign-in in flight
    /// (started BEFORE the flood) still completes.
    #[tokio::test]
    async fn global_flood_evicts_busiest_not_victim() {
        let idp = mock_idp().await;
        let st = state_with(&idp);
        let app = router(st.clone());
        let (victim, _) = register_client(app.clone(), "none").await;
        let (txn, nonce, _, cookie) = start(app.clone(), &idp, &victim).await;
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
        *idp.claims.lock().unwrap() = good_claims(&idp.base, &nonce);
        let (s, _, body) = send(
            app.clone(),
            get_req(
                &format!("/oauth/idp/callback?state={txn}&code=g"),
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

    /// Non-ASCII (Unicode-folding lookalike) emails never match.
    #[tokio::test]
    async fn non_ascii_email_rejected() {
        // KELVIN SIGN (U+212A) lowercases to ASCII 'k' under Unicode rules.
        let lookalike = "\u{212A}ate@example.com";
        let idp = mock_idp().await;
        let s = settings_for(
            vec![oidc_provider("idp", &idp)],
            vec![email_identity("idp", "kate@example.com")],
        );
        let st = state_from(&s);
        let ok = SignIn {
            provider: "idp",
            provider_issuer: Some("i"),
            issuer: "i",
            subject: "s",
            email: Some("Kate@Example.com"),
            email_verified: true,
        };
        assert!(st.policy.identity_allowed(&ok));
        let bad = SignIn {
            email: Some(lookalike),
            ..ok
        };
        assert!(!st.policy.identity_allowed(&bad));
        let mut c = good_claims(&idp.base, "n");
        c["email"] = json!(lookalike);
        let d = providers::oidc::validate_discovery(&idp.doc.lock().unwrap().clone(), &idp.base)
            .unwrap();
        let v =
            providers::oidc::validate_id_token(&c, &d, CID, "n", chrono::Utc::now().timestamp())
                .unwrap();
        assert!(
            v.email.is_none() && !v.email_verified,
            "lookalike email dropped"
        );
        let mut bad_settings = s.clone();
        bad_settings.identities = vec![email_identity("idp", lookalike)];
        assert!(validate(&bad_settings).is_err());
    }

    /// Loopback issuer must be exact; an unreadable sidecar yields a
    /// fail-closed instance.
    #[tokio::test]
    async fn issuer_lookalikes_and_failed_instance() {
        let idp = mock_idp().await;
        let with_issuer = |i: &str| {
            let mut s = settings_for(vec![oidc_provider("idp", &idp)], vec![]);
            s.issuer = i.into();
            validate(&s)
        };
        assert!(with_issuer("http://127.0.0.1.evil.com").is_err());
        assert!(with_issuer("http://localhost.evil.com").is_err());
        assert!(with_issuer("http://localhost:9").is_ok());
        assert!(with_issuer("http://[::1]:8787").is_ok());

        let st = Arc::new(FullState::failed(
            "sidecar unreadable".into(),
            Arc::new(Policy::default()),
        ));
        assert_eq!(st.misconfigured(), Some("sidecar unreadable"));
        assert!(!st.check_bearer(Some("Bearer anything")));
        let (s, _, _) = send(router(st.clone()), get_req("/authorize?client_id=x", None)).await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
        let (s, _, _) = send(
            router(st),
            get_req("/oauth/idp/callback?state=x&code=y", None),
        )
        .await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn misconfigured_fails_closed() {
        let s = settings_for(vec![], vec![email_identity("idp", "me@example.com")]);
        let st = Arc::new(FullState::new(
            &s,
            Store::in_memory(),
            Arc::new(Policy::from_settings(&s)),
        ));
        assert!(st.misconfigured().is_some());
        let id = TokenIdentity {
            pid: "idp".into(),
            uiss: "i".into(),
            sub: "s".into(),
            email: "me@example.com".into(),
        };
        let (tok, _) = st
            .store
            .mint_access_token(&id, "c", CB, &format!("{ISSUER}/mcp"));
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
        let (s, _, _) = send(
            app,
            Request::post("/register")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"redirect_uris":["http://127.0.0.1/cb"]}"#))
                .unwrap(),
        )
        .await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn percent_decode_cases() {
        assert_eq!(percent_decode("a%20b+c%2Fd"), "a b c/d");
        assert_eq!(percent_decode("bad%zz%"), "bad%zz%");
        assert_eq!(percent_decode("%4"), "%4");
        assert!(jwt_claims("x").is_none());
    }

    // ───────── Security-review round 1 regression tests ─────────

    /// A sign-in that is NOT on the list → denied page. Returns
    /// (sealed ticket, binder cookie, page body).
    async fn deny_to_ticket(
        app: Router,
        idp: &MockIdp,
        client_id: &str,
        sub: &str,
    ) -> (String, String, String) {
        deny_to_ticket_at(app, idp, &authorize_uri(client_id), sub).await
    }

    /// `deny_to_ticket` with the `/authorize` address given.
    async fn deny_to_ticket_at(
        app: Router,
        idp: &MockIdp,
        uri: &str,
        sub: &str,
    ) -> (String, String, String) {
        let (txn, nonce, _, cookie) = start_at(app.clone(), idp, uri).await;
        let mut c = good_claims(&idp.base, &nonce);
        c["sub"] = json!(sub);
        c["email"] = json!("stranger@example.com");
        *idp.claims.lock().unwrap() = c;
        let (s, h, body) = send(
            app,
            get_req(
                &format!("/oauth/idp/callback?state={txn}&code=g"),
                Some(&cookie),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{body}");
        assert!(h.get(header::LOCATION).is_none());
        assert!(
            h.get(header::SET_COOKIE).is_none(),
            "binder kept for enrolment"
        );
        let ticket = body
            .split("name=\"ticket\" value=\"")
            .nth(1)
            .and_then(|r| r.split('"').next())
            .expect("ticket in denied page")
            .to_string();
        (ticket, cookie, body)
    }

    /// The denied page's Continue (no code field any more).
    fn continue_post(pid: &str, ticket: &str, cookie: Option<&str>) -> Request<Body> {
        let mut b = Request::post(format!("/oauth/{pid}/callback"))
            .header("content-type", "application/x-www-form-urlencoded");
        if let Some(c) = cookie {
            b = b.header(header::COOKIE, c);
        }
        b.body(Body::from(format!("ticket={ticket}"))).unwrap()
    }

    const INVITE_COOKIE: &str = "__Host-sfs_invite";
    const NO_INVITE: &str = "No invite has been opened in this browser yet.";

    /// Open an invite link in a "browser" (optional existing cookies) like a
    /// person does: GET the link; if it offers "Use this invite in this
    /// browser?", press the button (POST). Returns the final response.
    async fn open_invite(
        app: Router,
        code: &str,
        cookie: Option<&str>,
    ) -> (StatusCode, HeaderMap, String) {
        let (s, h, body) = get_invite(app.clone(), code, cookie).await;
        if s != StatusCode::OK || !body.contains("type=\"hidden\" name=\"invite\"") {
            return (s, h, body);
        }
        assert!(h.get(header::SET_COOKIE).is_none(), "a GET never claims");
        send(app, claim_post(&format!("invite={}", pe(code)), cookie)).await
    }

    /// Just GET the link (what a link scanner does).
    async fn get_invite(
        app: Router,
        code: &str,
        cookie: Option<&str>,
    ) -> (StatusCode, HeaderMap, String) {
        send(
            app,
            get_req(&format!("/authorize?invite={}", pe(code)), cookie),
        )
        .await
    }

    fn claim_post(form: &str, cookie: Option<&str>) -> Request<Body> {
        let mut b =
            Request::post("/authorize").header("content-type", "application/x-www-form-urlencoded");
        if let Some(c) = cookie {
            b = b.header(header::COOKIE, c);
        }
        b.body(Body::from(form.to_string())).unwrap()
    }

    /// The sealed ticket embedded in a "not on the list" page.
    fn ticket_from(body: &str) -> String {
        body.split("name=\"ticket\" value=\"")
            .nth(1)
            .and_then(|r| r.split('"').next())
            .expect("ticket in page")
            .to_string()
    }

    /// The invite cookie pair set by a successful claim.
    fn invite_cookie(h: &HeaderMap) -> String {
        let c = h[header::SET_COOKIE].to_str().unwrap();
        assert!(
            c.starts_with(&format!("{INVITE_COOKIE}="))
                && c.contains("HttpOnly")
                && c.contains("Secure")
                && c.contains("SameSite=Lax")
                && c.contains("Path=/;"),
            "{c}"
        );
        c.split(';').next().unwrap().to_string()
    }

    /// Pinned entry for `sub`, if any.
    fn pinned_for(st: &FullState, sub: &str) -> Option<IdentityEntry> {
        st.policy
            .snapshot()
            .identities
            .into_iter()
            .find(|e| e.subject.as_deref() == Some(sub))
    }

    /// Acceptance 2(a): open the invite link FIRST → connect → sign in →
    /// admitted at the callback → consent → code → token → /mcp guard.
    #[tokio::test]
    async fn invite_link_first_then_sign_in() {
        let idp = mock_idp().await;
        let st = state_with(&idp);
        let app = router(st.clone());
        let inv = st.policy.create_invite("Kate's laptop");
        let (s, h, body) = open_invite(app.clone(), &inv.display_code(), None).await;
        assert_eq!(s, StatusCode::OK, "{body}");
        assert!(body.contains("This browser is invited"));
        assert!(h.get(header::LOCATION).is_none());
        let inv_cookie = invite_cookie(&h);
        assert!(st.policy.invites()[0].claimed_by.is_some());
        let (client_id, _) = register_client(app.clone(), "none").await;
        let (txn, nonce, _, binder) = start(app.clone(), &idp, &client_id).await;
        let mut c = good_claims(&idp.base, &nonce);
        c["sub"] = json!("kate-sub-123456789");
        c["email"] = json!("kate@example.com");
        *idp.claims.lock().unwrap() = c;
        let browser = format!("{binder}; {inv_cookie}");
        let (s, h, body) = send(
            app.clone(),
            get_req(
                &format!("/oauth/idp/callback?state={txn}&code=g"),
                Some(&browser),
            ),
        )
        .await;
        // R1: never auto-admitted — the confirm page names the account.
        assert_eq!(s, StatusCode::FORBIDDEN, "{body}");
        assert!(h.get(header::LOCATION).is_none());
        assert!(body.contains("Add this account and continue"), "{body}");
        assert!(
            body.contains("<b>kate@example.com</b> (127.0.0.1)"),
            "{body}"
        );
        assert!(
            body.contains("This browser holds an invite: “Kate&#39;s laptop”"),
            "{body}"
        );
        assert!(body.contains("Not the account you meant?"));
        assert!(
            pinned_for(&st, "kate-sub-123456789").is_none(),
            "not yet added"
        );
        assert!(
            st.policy.invites()[0].claimed_by.is_some(),
            "invite still claimed"
        );
        // The explicit admission POST (same browser) → consent.
        let ticket = ticket_from(&body);
        let (s, h, body) = send(app.clone(), continue_post("idp", &ticket, Some(&browser))).await;
        assert_eq!(s, StatusCode::OK, "{body}");
        assert!(body.contains("Allow this app"), "{body}");
        let cleared = h[header::SET_COOKIE].to_str().unwrap();
        assert!(
            cleared.starts_with(&format!("{INVITE_COOKIE}=;")) && cleared.contains("Max-Age=0")
        );
        assert!(st.policy.invites().is_empty(), "invite consumed");
        let e = pinned_for(&st, "kate-sub-123456789").expect("pinned");
        assert_eq!(e.issuer.as_deref(), Some(idp.base.as_str()));
        assert!(e.email.is_none());
        assert_eq!(e.label, "Kate's laptop");
        assert_eq!(e.via.as_deref(), Some("invite"));
        assert!(e.added_at.is_some_and(|t| (now_secs() - t).abs() < 10));
        let (id, ck) = consent_from_page(&body, &binder);
        let (s, h, _) = send(app.clone(), consent_post("idp", &id, "allow", Some(&ck))).await;
        assert_eq!(s, StatusCode::FOUND);
        let code = qp(h[header::LOCATION].to_str().unwrap(), "code").unwrap();
        let (s, v) = redeem(app.clone(), &code, &client_id).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert!(st.check_bearer(Some(&format!(
            "Bearer {}",
            v["access_token"].as_str().unwrap()
        ))));
    }

    /// Acceptance 2(b): connect → denied page (no code field) → Continue
    /// without an invite → 403 "No invite…" → open the invite link in the
    /// SAME browser → Continue → consent → code → token.
    #[tokio::test]
    async fn sign_in_first_then_invite_link_and_continue() {
        let idp = mock_idp().await;
        let st = state_with(&idp);
        let app = router(st.clone());
        let (client_id, _) = register_client(app.clone(), "none").await;
        let (ticket, binder, body) =
            deny_to_ticket(app.clone(), &idp, &client_id, "late-sub").await;
        assert!(body.contains("open the invite link in THIS browser, then press Continue"));
        assert!(!body.contains("name=\"invite\""), "no code field");
        let (s, h, body) = send(app.clone(), continue_post("idp", &ticket, Some(&binder))).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert!(h.get(header::LOCATION).is_none());
        assert!(body.contains(NO_INVITE));
        assert!(
            body.contains(&format!("name=\"ticket\" value=\"{ticket}\"")),
            "same ticket"
        );
        let inv = st.policy.create_invite("");
        let (s, h, _) =
            open_invite(app.clone(), &inv.code.to_ascii_lowercase(), Some(&binder)).await;
        assert_eq!(s, StatusCode::OK);
        let browser = format!("{binder}; {}", invite_cookie(&h));
        let (s, h, body) = send(app.clone(), continue_post("idp", &ticket, Some(&browser))).await;
        assert_eq!(s, StatusCode::OK, "{body}");
        assert!(body.contains("Allow this app"));
        assert!(h[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("Max-Age=0"));
        let e = pinned_for(&st, "late-sub").unwrap();
        assert_eq!(e.label, "stranger@example.com", "no invite label → display");
        let (id, ck) = consent_from_page(&body, &binder);
        let (s, h, _) = send(app.clone(), consent_post("idp", &id, "allow", Some(&ck))).await;
        assert_eq!(s, StatusCode::FOUND);
        let code = qp(h[header::LOCATION].to_str().unwrap(), "code").unwrap();
        let (s, _) = redeem(app.clone(), &code, &client_id).await;
        assert_eq!(s, StatusCode::OK);
        // The ticket is single-use.
        let (s, _, _) = send(app.clone(), continue_post("idp", &ticket, Some(&browser))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }

    // ───────── Security-review round 3 regression tests ─────────

    /// R2 (port of sr3_link_scanner_claims_invite_first): a GET of the link
    /// (a link scanner / unfurler) changes nothing — the invite stays
    /// unclaimed and the real invitee can still use it; the claim is the
    /// POST from the "Use this invite in this browser?" page.
    #[tokio::test]
    async fn link_scanner_get_does_not_use_up_the_invite() {
        let idp = mock_idp().await;
        let st = state_with(&idp);
        let app = router(st.clone());
        let inv = st.policy.create_invite("Kate");
        for _ in 0..3 {
            let (s, h, body) = get_invite(app.clone(), &inv.display_code(), None).await; // scanner
            assert_eq!(s, StatusCode::OK, "{body}");
            assert!(h.get(header::SET_COOKIE).is_none());
            assert!(h.get(header::LOCATION).is_none());
            assert_eq!(h[header::REFERRER_POLICY], "no-referrer");
            assert_eq!(h[header::CACHE_CONTROL], "no-store");
            assert!(body.contains("Use this invite in this browser?"));
            assert!(body.contains("method=\"post\" action=\"/authorize\""));
        }
        assert!(
            st.policy.invites()[0].claimed_by.is_none(),
            "still unclaimed"
        );
        // The invitee presses the button → claimed for THEIR browser.
        let (s, h, body) = open_invite(app.clone(), &inv.display_code(), None).await;
        assert_eq!(s, StatusCode::OK, "{body}");
        assert!(body.contains("you will be asked to confirm the account before it is added"));
        let mine = invite_cookie(&h);
        assert!(st.policy.invites()[0].claimed_by.is_some());
        // Afterwards: this browser's GET shows "invited"; another browser is refused.
        let (s, _, body) = get_invite(app.clone(), &inv.code, Some(&mine)).await;
        assert_eq!(s, StatusCode::OK);
        assert!(body.contains("This browser is invited"));
        let (s, _, body) = get_invite(app.clone(), &inv.code, None).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert!(body.contains("already opened in another browser"));
        let (s, _, _) = send(
            app.clone(),
            claim_post(&format!("invite={}", inv.code), None),
        )
        .await;
        assert_eq!(
            s,
            StatusCode::FORBIDDEN,
            "a second browser's POST is refused too"
        );
    }

    /// R2: `POST /authorize` accepts ONLY the invite claim — never an
    /// authorization request, extra or repeated fields; the GET shapes are
    /// unchanged.
    #[tokio::test]
    async fn authorize_post_accepts_only_the_invite_claim() {
        let idp = mock_idp().await;
        let st = state_with(&idp);
        let app = router(st.clone());
        let (client_id, _) = register_client(app.clone(), "none").await;
        let inv = st.policy.create_invite("");
        let authz = format!(
            "response_type=code&client_id={client_id}&redirect_uri={}&code_challenge={CHALLENGE}&code_challenge_method=S256&state=s",
            pe(CB)
        );
        for (what, form) in [
            ("authorization request", authz.clone()),
            (
                "invite + extra",
                format!("invite={}&client_id={client_id}", inv.code),
            ),
            ("invite twice", format!("invite={0}&invite={0}", inv.code)),
            ("txn/provider", "txn=a&provider=idp".to_string()),
            ("nothing", String::new()),
        ] {
            let (s, h, body) = send(app.clone(), claim_post(&form, None)).await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "{what}: {body}");
            assert!(
                h.get(header::LOCATION).is_none() && h.get(header::SET_COOKIE).is_none(),
                "{what}"
            );
            assert!(body.contains("only accepts an invite code"), "{what}");
        }
        assert!(
            st.policy.invites()[0].claimed_by.is_none(),
            "nothing claimed"
        );
        assert!(
            st.txns.lock().unwrap().is_empty(),
            "no authorization started by POST"
        );
        let (s, _, body) = send(app.clone(), claim_post("invite=", None)).await;
        assert_eq!(s, StatusCode::OK);
        assert!(body.contains("type=\"text\" name=\"invite\""));
        let (s, _, body) = send(app.clone(), claim_post("invite=AAAAA-BBBBB", None)).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert!(body.contains("not recognised"));
        // GET authorization still works as before.
        let (s, _, _) = send(app.clone(), get_req(&authorize_uri(&client_id), None)).await;
        assert_eq!(s, StatusCode::FOUND);
    }

    /// R1 (port of sr3_open_invite_admits_next_unlisted_signin_in_that_browser):
    /// an ALREADY-ALLOWED sign-in in a browser holding a claimed invite drops
    /// that invite (cookie cleared); the next unlisted sign-in in that
    /// browser is NOT admitted — it gets the plain "not on the list" page.
    #[tokio::test]
    async fn allowed_sign_in_drops_the_held_invite() {
        let idp = mock_idp().await;
        let st = state_with(&idp); // me@example.com allowed
        let app = router(st.clone());
        let inv = st.policy.create_invite("for my laptop");
        let (_, h, _) = open_invite(app.clone(), &inv.display_code(), None).await;
        let inv_cookie = invite_cookie(&h);
        let (client_id, _) = register_client(app.clone(), "none").await;
        // Someone ELSE's browser with a forged invite cookie can't drop it.
        let (txn, nonce, _, other_binder) = start(app.clone(), &idp, &client_id).await;
        *idp.claims.lock().unwrap() = good_claims(&idp.base, &nonce);
        let (s, _, _) = send(
            app.clone(),
            get_req(
                &format!("/oauth/idp/callback?state={txn}&code=g"),
                Some(&format!("{other_binder}; {INVITE_COOKIE}=forged")),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(
            st.policy.invites().len(),
            1,
            "only the claiming browser can drop it"
        );
        // The operator (allowed) signs in in THAT browser → invite dropped.
        let (txn, nonce, _, binder) = start(app.clone(), &idp, &client_id).await;
        *idp.claims.lock().unwrap() = good_claims(&idp.base, &nonce);
        let (s, h, body) = send(
            app.clone(),
            get_req(
                &format!("/oauth/idp/callback?state={txn}&code=g"),
                Some(&format!("{binder}; {inv_cookie}")),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{body}");
        assert!(body.contains("Allow this app"));
        assert!(
            h.get_all(header::SET_COOKIE).iter().any(|v| {
                let v = v.to_str().unwrap();
                v.starts_with(&format!("{INVITE_COOKIE}=;")) && v.contains("Max-Age=0")
            }),
            "invite cookie cleared"
        );
        assert!(st.policy.invites().is_empty(), "invite dropped");
        // Someone else's (unlisted) account then signs in in the same browser.
        let (txn, nonce, _, binder) = start(app.clone(), &idp, &client_id).await;
        let mut c = good_claims(&idp.base, &nonce);
        c["sub"] = json!("someone-else");
        c["email"] = json!("other@example.org");
        *idp.claims.lock().unwrap() = c;
        let (s, _, body) = send(
            app.clone(),
            get_req(
                &format!("/oauth/idp/callback?state={txn}&code=g"),
                Some(&format!("{binder}; {inv_cookie}")),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{body}");
        assert!(
            body.contains("open the invite link in THIS browser"),
            "no-invite variant"
        );
        assert!(pinned_for(&st, "someone-else").is_none(), "NOT admitted");
    }

    /// R1: no auto-admission — an unlisted sign-in in a browser holding a
    /// claimed invite returns the 403 confirm page naming the account; the
    /// identity list and the invite are unchanged until the explicit POST.
    #[tokio::test]
    async fn callback_never_admits_automatically() {
        let idp = mock_idp().await;
        let st = state_with(&idp);
        let app = router(st.clone());
        let inv = st.policy.create_invite("x");
        let (_, h, _) = open_invite(app.clone(), &inv.code, None).await;
        let invc = invite_cookie(&h);
        let before = st.policy.snapshot().identities;
        let (client_id, _) = register_client(app.clone(), "none").await;
        let (txn, nonce, _, binder) = start(app.clone(), &idp, &client_id).await;
        let mut c = good_claims(&idp.base, &nonce);
        c["sub"] = json!("wrong-account");
        c["email"] = json!("wrong@example.com");
        *idp.claims.lock().unwrap() = c;
        let (s, h, body) = send(
            app.clone(),
            get_req(
                &format!("/oauth/idp/callback?state={txn}&code=g"),
                Some(&format!("{binder}; {invc}")),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert!(h.get(header::LOCATION).is_none());
        assert!(h.get(header::SET_COOKIE).is_none(), "invite cookie kept");
        assert!(body.contains("Add this account and continue"));
        assert!(body.contains("<b>wrong@example.com</b>"));
        assert_eq!(
            st.policy.snapshot().identities,
            before,
            "identity list unchanged"
        );
        assert!(
            st.policy.invites()[0].claimed_by.is_some(),
            "invite still claimed"
        );
        // Backing out (not pressing the button) leaves everything as is; the
        // invite is still usable for the RIGHT account.
        let (ticket, b2, body) =
            deny_to_ticket(app.clone(), &idp, &client_id, "right-account").await;
        assert!(
            body.contains("open the invite link in THIS browser"),
            "b2 has no invite cookie"
        );
        let (s, _, _) = send(
            app.clone(),
            continue_post("idp", &ticket, Some(&format!("{b2}; {invc}"))),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert!(pinned_for(&st, "right-account").is_some());
        assert!(pinned_for(&st, "wrong-account").is_none());
    }

    /// R1.4: a garbage / stale invite cookie never takes the writer lock —
    /// with the lock held elsewhere, Continue still answers at once (403);
    /// with a LIVE claimed invite it does wait for the lock.
    #[tokio::test]
    async fn garbage_invite_cookie_never_takes_the_writer_lock() {
        let idp = mock_idp().await;
        let st = state_with(&idp);
        let app = router(st.clone());
        let (client_id, _) = register_client(app.clone(), "none").await;
        let (ticket, binder, _) = deny_to_ticket(app.clone(), &idp, &client_id, "s-lock").await;
        let writer = st.writer.clone().unwrap();
        let guard = writer.lock().await; // held for the whole test
        for garbage in [
            format!("{binder}; {INVITE_COOKIE}=garbage"),
            format!("{binder}; {INVITE_COOKIE}="),
            binder.clone(),
        ] {
            let r = tokio::time::timeout(
                Duration::from_secs(5),
                send(app.clone(), continue_post("idp", &ticket, Some(&garbage))),
            )
            .await
            .expect("answered without waiting for the writer lock");
            assert_eq!(r.0, StatusCode::FORBIDDEN);
            assert!(r.2.contains(NO_INVITE));
        }
        // Contrast: a live claimed invite DOES go to the lock.
        let inv = st.policy.create_invite("");
        let (_, h, _) = open_invite(app.clone(), &inv.code, None).await;
        let live = format!("{binder}; {}", invite_cookie(&h));
        let waited = tokio::time::timeout(
            Duration::from_millis(300),
            send(app.clone(), continue_post("idp", &ticket, Some(&live))),
        )
        .await;
        assert!(waited.is_err(), "a real admission waits for the lock");
        drop(guard);
        let (s, _, _) = send(app.clone(), continue_post("idp", &ticket, Some(&live))).await;
        assert_eq!(s, StatusCode::OK);
    }

    /// N3 claim rules: same browser idempotent; a second browser is refused;
    /// unknown → form; revoked / expired-while-claimed invites do nothing; an
    /// invite cookie alone (no live sign-in / no valid ticket) admits nothing.
    #[tokio::test]
    async fn invite_claim_rules() {
        let idp = mock_idp().await;
        let st = state_with(&idp);
        let app = router(st.clone());
        let inv = st.policy.create_invite("x");
        let (_, h, _) = open_invite(app.clone(), &inv.code, None).await;
        let a = invite_cookie(&h);
        let (s, h, body) = open_invite(app.clone(), &inv.code, Some(&a)).await;
        assert_eq!(s, StatusCode::OK, "same browser again: {body}");
        assert!(h.get(header::SET_COOKIE).is_none(), "binder unchanged");
        let (s, h, body) = open_invite(app.clone(), &inv.code, None).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert!(h.get(header::SET_COOKIE).is_none());
        assert!(body.contains("already opened in another browser"));
        let (s, _, body) = open_invite(
            app.clone(),
            &inv.code,
            Some(&format!("{INVITE_COOKIE}=forged")),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{body}");
        let (s, _, body) = open_invite(app.clone(), "AAAAA-BBBBB", None).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert!(body.contains("not recognised") && body.contains("name=\"invite\""));
        let (s, _, body) = send(app.clone(), get_req("/authorize?invite=", None)).await;
        assert_eq!(s, StatusCode::OK);
        assert!(body.contains("name=\"invite\"") && !body.contains("not recognised"));
        let (s, _, _) = send(app.clone(), get_req("/authorize?invite", None)).await;
        assert_eq!(s, StatusCode::OK);

        // An invite cookie alone admits nothing: no txn/binder → callback
        // fails; a ticket needs its own binder cookie.
        let (client_id, _) = register_client(app.clone(), "none").await;
        let (ticket, binder, _) = deny_to_ticket(app.clone(), &idp, &client_id, "s-claim").await;
        let (s, _, body) = send(app.clone(), continue_post("idp", &ticket, Some(&a))).await;
        assert_eq!(
            s,
            StatusCode::BAD_REQUEST,
            "invite cookie without the sign-in binder: {body}"
        );
        assert!(body.contains("mismatch"));
        let (s, _, _) = send(
            app.clone(),
            get_req("/oauth/idp/callback?state=whatever&code=g", Some(&a)),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert!(pinned_for(&st, "s-claim").is_none());
        // Browser B's sign-in + no invite cookie → nothing (A's claim is A's).
        let (s, _, body) = send(app.clone(), continue_post("idp", &ticket, Some(&binder))).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert!(body.contains(NO_INVITE));
        // Revoked while claimed → does nothing.
        assert!(st.policy.revoke_invite(&inv.code));
        let both = format!("{binder}; {a}");
        let (s, _, body) = send(app.clone(), continue_post("idp", &ticket, Some(&both))).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert!(body.contains(NO_INVITE));
        // Expired while claimed → does nothing.
        let inv2 = st.policy.create_invite("y");
        let (_, h, _) = open_invite(app.clone(), &inv2.code, None).await;
        let a2 = invite_cookie(&h);
        st.policy
            .set_invite_expiry_for_test(&inv2.code, now_secs() - 1);
        let both = format!("{binder}; {a2}");
        let (s, _, body) = send(app.clone(), continue_post("idp", &ticket, Some(&both))).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert!(body.contains(NO_INVITE));
        assert!(pinned_for(&st, "s-claim").is_none());
        // With both cookies in the same browser and a live claimed invite → admitted.
        let inv3 = st.policy.create_invite("z");
        let (_, h, _) = open_invite(app.clone(), &inv3.code, None).await;
        let both = format!("{binder}; {}", invite_cookie(&h));
        let (s, _, _) = send(app.clone(), continue_post("idp", &ticket, Some(&both))).await;
        assert_eq!(s, StatusCode::OK);
        assert!(pinned_for(&st, "s-claim").is_some());
    }

    /// A claimed invite is consumed by exactly ONE admission: a second
    /// identity in the same browser finds no invite; and two CONCURRENT
    /// admissions of one identity (two sign-ins, two claimed invites) consume
    /// exactly one invite ("already allowed?" re-checked under the lock).
    #[tokio::test]
    async fn one_invite_admits_exactly_one_identity() {
        let idp = mock_idp().await;
        let st = state_with(&idp);
        let app = router(st.clone());
        let (client_id, _) = register_client(app.clone(), "none").await;
        let inv = st.policy.create_invite("");
        let (_, h, _) = open_invite(app.clone(), &inv.code, None).await;
        let invc = invite_cookie(&h);
        let (t1, b1, _) = deny_to_ticket(app.clone(), &idp, &client_id, "first").await;
        let (t2, b2, _) = deny_to_ticket(app.clone(), &idp, &client_id, "second").await;
        let (s, _, _) = send(
            app.clone(),
            continue_post("idp", &t1, Some(&format!("{b1}; {invc}"))),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let (s, _, body) = send(
            app.clone(),
            continue_post("idp", &t2, Some(&format!("{b2}; {invc}"))),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "invite already consumed: {body}");
        assert!(body.contains(NO_INVITE));
        assert!(pinned_for(&st, "first").is_some() && pinned_for(&st, "second").is_none());

        // Concurrency: one identity, two tickets, two claimed invites.
        let (ta, ba, _) = deny_to_ticket(app.clone(), &idp, &client_id, "racer").await;
        let (tb, bb, _) = deny_to_ticket(app.clone(), &idp, &client_id, "racer").await;
        let i1 = st.policy.create_invite("");
        let i2 = st.policy.create_invite("");
        let (_, h1, _) = open_invite(app.clone(), &i1.code, None).await;
        let c1 = invite_cookie(&h1);
        let (_, h2, _) = open_invite(app.clone(), &i2.code, Some(&c1)).await;
        let c2 = invite_cookie(&h2);
        let browser = format!("{ba}; {bb}; {c1}; {c2}");
        let (ra, rb) = tokio::join!(
            send(app.clone(), continue_post("idp", &ta, Some(&browser))),
            send(app.clone(), continue_post("idp", &tb, Some(&browser))),
        );
        assert_eq!(
            (ra.0, rb.0),
            (StatusCode::OK, StatusCode::OK),
            "both reach consent"
        );
        // One admission consumed one invite; the other request found the
        // account already allowed and (R1.3) dropped the browser's remaining
        // invite instead of leaving it armed. The identity is added ONCE.
        assert!(st.policy.invites().is_empty(), "one consumed, one dropped");
        assert_eq!(
            st.policy
                .snapshot()
                .identities
                .iter()
                .filter(|e| e.subject.as_deref() == Some("racer"))
                .count(),
            1
        );
    }

    /// N4: a failed save shows a GENERIC error (nothing about the invite);
    /// the invite stays claimed and unconsumed, and a later Continue works.
    #[tokio::test]
    async fn admission_failed_save_keeps_invite_claimed() {
        let idp = mock_idp().await;
        let st = state_with(&idp);
        let app = router(st.clone());
        let (client_id, _) = register_client(app.clone(), "none").await;
        let (ticket, binder, _) = deny_to_ticket(app.clone(), &idp, &client_id, "s-fail").await;
        let inv = st.policy.create_invite("");
        let (_, h, _) = open_invite(app.clone(), &inv.code, None).await;
        let browser = format!("{binder}; {}", invite_cookie(&h));
        let tmp = {
            let p = st.writer.as_ref().unwrap().sidecar_path().to_path_buf();
            let mut n = p.file_name().unwrap().to_os_string();
            n.push(".tmp");
            p.with_file_name(n)
        };
        std::fs::create_dir_all(&tmp).unwrap();
        let (s, h, body) = send(app.clone(), continue_post("idp", &ticket, Some(&browser))).await;
        assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(h.get(header::LOCATION).is_none());
        assert!(
            body.contains("Something went wrong") && !body.to_lowercase().contains("invite"),
            "{body}"
        );
        assert!(pinned_for(&st, "s-fail").is_none(), "nothing granted");
        let left = st.policy.invites();
        assert_eq!(left.len(), 1);
        assert!(left[0].claimed_by.is_some(), "stays claimed, unconsumed");
        std::fs::remove_dir_all(&tmp).unwrap();
        let (s, _, body) = send(app.clone(), continue_post("idp", &ticket, Some(&browser))).await;
        assert_eq!(s, StatusCode::OK, "{body}");
        assert!(pinned_for(&st, "s-fail").is_some());
    }

    /// Ticket refusals (tampered / expired / foreign or missing binder /
    /// wrong path / app removed / blocked provider / removed established
    /// client / revocation epoch) never admit and never consume the claimed
    /// invite in that browser.
    #[tokio::test]
    async fn enrolment_refusals_never_grant() {
        let idp = mock_idp().await;
        let st = state_with(&idp);
        let app = router(st.clone());
        let (client_id, _) = register_client(app.clone(), "none").await;
        let inv = st.policy.create_invite("x");
        let (_, h, _) = open_invite(app.clone(), &inv.code, None).await;
        let invc = invite_cookie(&h);
        let not_admitted = |st: &FullState| pinned_for(st, "s-1").is_none();
        let (ticket, binder, _) = deny_to_ticket(app.clone(), &idp, &client_id, "s-1").await;
        let browser = format!("{binder}; {invc}");
        let try_continue = |t: String, c: Option<String>, pid: &'static str| {
            let app = app.clone();
            async move { send(app, continue_post(pid, &t, c.as_deref())).await }
        };
        // Tampered payload / signature, garbage.
        let (payload, sig) = ticket.split_once('.').unwrap();
        let mut forged: Ticket = serde_json::from_slice(&B64.decode(payload).unwrap()).unwrap();
        forged.sub = "someone-else".into();
        let forged = format!("{}.{sig}", B64.encode(serde_json::to_vec(&forged).unwrap()));
        let flipped_sig = format!("{payload}.{}", B64.encode([0u8; 32]));
        for bad in [
            forged,
            flipped_sig,
            "garbage".to_string(),
            format!("{ticket}.x"),
        ] {
            let (s, h, body) = try_continue(bad, Some(browser.clone()), "idp").await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
            assert!(h.get(header::LOCATION).is_none());
            assert!(body.contains("not valid any more"), "{body}");
        }
        // Expired ticket (right key, exp in the past).
        let mut old: Ticket = serde_json::from_slice(&B64.decode(payload).unwrap()).unwrap();
        old.exp = now_secs() - 1;
        let (s, _, _) = try_continue(st.seal(&old), Some(browser.clone()), "idp").await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        // Missing / foreign sign-in binder (another browser), invite cookie present.
        for c in [invc.clone(), format!("{COOKIE_NAME}=foreign; {invc}")] {
            let (s, _, body) = try_continue(ticket.clone(), Some(c), "idp").await;
            assert_eq!(s, StatusCode::BAD_REQUEST);
            assert!(body.contains("mismatch"));
        }
        // Wrong provider path.
        let (s, _, _) = try_continue(ticket.clone(), Some(browser.clone()), "other").await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        // Redirect URI no longer allowed.
        let saved = st.policy.snapshot();
        let mut d = saved.clone();
        d.allowed_redirect_uris.clear();
        st.policy.replace(d);
        let (s, _, body) = try_continue(ticket.clone(), Some(browser.clone()), "idp").await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert!(body.contains("no longer allowed"));
        st.policy.replace(saved);
        // Blocked provider.
        st.policy
            .set_blocked([("idp".to_string(), "turned off")].into_iter().collect());
        let (s, _, body) = try_continue(ticket.clone(), Some(browser.clone()), "idp").await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert!(body.contains("not available"));
        st.policy.set_blocked(Default::default());
        assert!(not_admitted(&st));
        assert!(
            st.policy.invites()[0].claimed_by.is_some(),
            "invite untouched"
        );

        // A removed ESTABLISHED client.
        let (client2, _) = register_client(app.clone(), "none").await;
        let me = TokenIdentity {
            pid: "idp".into(),
            uiss: idp.base.clone(),
            sub: "user-1".into(),
            email: "me@example.com".into(),
        };
        st.store
            .issue_tokens(
                &me,
                &client2,
                CB,
                &format!("{ISSUER}/mcp"),
                None,
                st.store.epoch(),
            )
            .unwrap();
        let (t2, b2, _) = deny_to_ticket(app.clone(), &idp, &client2, "s-1").await;
        assert!(st.store.remove_client(&client2));
        let (s, _, _) = try_continue(t2, Some(format!("{b2}; {invc}")), "idp").await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        // A ticket minted before "sign out everyone" (epoch) is dead.
        let (t3, b3, _) = deny_to_ticket(app.clone(), &idp, &client_id, "s-1").await;
        st.revoke_all();
        let (s, _, body) = try_continue(t3, Some(format!("{b3}; {invc}")), "idp").await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
        assert!(not_admitted(&st));
        assert_eq!(st.policy.invites().len(), 1, "never consumed by a refusal");
    }

    /// `/authorize` dispatch is unambiguous: repeated parameters and mixed
    /// shapes are refused with a page (never a redirect); `state` must be
    /// VSCHAR ≤ `MAX_STATE_LEN` (refused with a page, never echoed).
    #[tokio::test]
    async fn authorize_dispatch_and_state_rules() {
        let idp = mock_idp().await;
        let st = state_with(&idp);
        let app = router(st.clone());
        let (client_id, _) = register_client(app.clone(), "none").await;
        let normal = authorize_uri(&client_id);
        for (what, uri) in [
            (
                "invite + authz",
                format!("/authorize?invite=X&client_id={client_id}"),
            ),
            ("invite twice", "/authorize?invite=A&invite=B".to_string()),
            ("txn without provider", "/authorize?txn=a".to_string()),
            (
                "provider without txn",
                "/authorize?provider=idp".to_string(),
            ),
            (
                "txn + authz",
                format!("/authorize?txn=a&provider=idp&client_id={client_id}"),
            ),
            (
                "invite + txn",
                "/authorize?invite=X&txn=a&provider=idp".to_string(),
            ),
            (
                "duplicate client_id",
                format!("{normal}&client_id={client_id}"),
            ),
            ("duplicate state", format!("{normal}&state=two")),
        ] {
            let (s, h, body) = send(app.clone(), get_req(&uri, None)).await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "{what}: {body}");
            assert!(h.get(header::LOCATION).is_none(), "{what}");
            assert!(body.contains("Malformed"), "{what}");
        }
        for (what, state) in [
            ("non-ASCII", "%C3%A9"),
            ("control char", "a%01b"),
            ("too long", &"a".repeat(MAX_STATE_LEN + 1)),
        ] {
            let uri = normal.replace("state=app-state", &format!("state={state}"));
            let (s, h, body) = send(app.clone(), get_req(&uri, None)).await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "{what}");
            assert!(h.get(header::LOCATION).is_none(), "{what}: never echoed");
            assert!(body.contains("Invalid state"), "{what}");
            if what == "too long" {
                assert!(
                    body.contains(&MAX_STATE_LEN.to_string()),
                    "the page names the limit: {body}"
                );
            }
        }
        let uri = normal.replace(
            "state=app-state",
            &format!("state=a%20b~{}", "x".repeat(400)),
        );
        let (s, _, _) = send(app.clone(), get_req(&uri, None)).await;
        assert_eq!(s, StatusCode::FOUND, "VSCHAR incl. space is fine");
        let uri = normal.replace(
            "state=app-state",
            &format!("state={}", "a".repeat(MAX_STATE_LEN)),
        );
        let (s, _, _) = send(app.clone(), get_req(&uri, None)).await;
        assert_eq!(s, StatusCode::FOUND, "exactly the limit is fine");
    }

    /// N5: the largest possible ticket fits the open limit.
    #[test]
    fn max_size_ticket_fits_the_open_limit() {
        let st = FullState::failed(String::new(), Arc::new(Policy::default()));
        let worst = "\"".repeat(100); // escapes to 2 bytes each in JSON
        let t = Ticket {
            pid: "a".repeat(32),
            uiss: format!("https://{}", "i".repeat(504)),
            sub: "s".repeat(255),
            email: format!("{}@x.example", "e".repeat(240)),
            display: format!("{}@x.example", "d".repeat(240)),
            claimed: Some("\u{1F600}".repeat(100)),
            cid: "c".repeat(crate::oauth::store::MAX_CLIENT_ID_LEN),
            ruri: format!("https://{}", "r".repeat(504)),
            chal: "h".repeat(43),
            state: Some(format!("{worst}{}", "\\".repeat(MAX_STATE_LEN - 100))),
            binder: "b".repeat(64),
            epoch: u64::MAX,
            exp: now_secs() + TICKET_TTL_SECS,
            nonce: "n".repeat(43),
        };
        assert!(state_ok(t.state.as_deref().unwrap()));
        let sealed = st.seal(&t);
        // The longest ticket no longer fits the form limit of the other
        // sign-in routes, which is why the callback route has its own.
        assert!(
            sealed.len() > MAX_BODY_BYTES,
            "{} <= {MAX_BODY_BYTES}",
            sealed.len()
        );
        assert!(
            "ticket=".len() + sealed.len() <= MAX_CALLBACK_FORM_BYTES,
            "{} > {MAX_CALLBACK_FORM_BYTES}",
            sealed.len()
        );
        assert!(
            sealed.len() <= MAX_TICKET_LEN,
            "{} > {MAX_TICKET_LEN}",
            sealed.len()
        );
        assert_eq!(st.open(&sealed), Some(t));
    }

    // ───────── 0.7.5: a long `state` ─────────

    /// Some AI services send a `state` of several thousand characters. It is
    /// carried through the whole sign-in and comes back unchanged, byte for
    /// byte: 768 and 2,400 URL-safe characters, and the longest one allowed,
    /// which runs through every printable ASCII character (so the encoding on
    /// the way in and on the way out is tried).
    #[tokio::test]
    async fn a_long_state_comes_back_unchanged() {
        let idp = mock_idp().await;
        let st = state_with(&idp);
        let app = router(st.clone());
        let (client_id, _) = register_client(app.clone(), "none").await;
        let url_safe: Vec<char> = ('a'..='z')
            .chain('A'..='Z')
            .chain('0'..='9')
            .chain(['-', '_'])
            .collect();
        let of_url_safe =
            |n: usize| -> String { (0..n).map(|i| url_safe[i % url_safe.len()]).collect() };
        let every_printable: String = (0..MAX_STATE_LEN)
            .map(|i| char::from(0x20 + (i % 95) as u8))
            .collect();
        assert!(every_printable.contains(' ') && every_printable.contains('~'));
        for state in [of_url_safe(768), of_url_safe(2400), every_printable] {
            let n = state.len();
            assert!(state_ok(&state), "{n}");
            let uri = authorize_uri_state(&client_id, &state);
            let (consent_id, cookie) = reach_consent_at(app.clone(), &idp, &uri).await;
            let (s, h, body) = send(
                app.clone(),
                consent_post("idp", &consent_id, "allow", Some(&cookie)),
            )
            .await;
            assert_eq!(s, StatusCode::FOUND, "{n}: {body}");
            let loc = h[header::LOCATION].to_str().unwrap();
            assert!(loc.starts_with(&format!("{CB}?")), "{n}");
            let code = qp(loc, "code").expect("a code");
            assert_eq!(
                qp(loc, "iss").map(|i| percent_decode(&i)).as_deref(),
                Some(ISSUER)
            );
            let back = percent_decode(&qp(loc, "state").expect("a state"));
            assert!(back == state, "a state of {n} characters came back changed");
            let (s, _) = redeem(app.clone(), &code, &client_id).await;
            assert_eq!(s, StatusCode::OK, "{n}");
        }
    }

    /// The same through the denied page, with the worst `state` for the
    /// sealed ticket (every character of it takes two bytes in the ticket's
    /// JSON): connect → denied page → Continue without an invite → the invite
    /// link in the same browser → Continue → consent → the `state` back.
    /// The form that Continue posts is larger than the other sign-in routes
    /// accept, which is why the callback route has its own limit.
    #[tokio::test]
    async fn a_long_state_survives_the_denied_page() {
        let idp = mock_idp().await;
        let st = state_with(&idp);
        let app = router(st.clone());
        let (client_id, _) = register_client(app.clone(), "none").await;
        let state = format!("{}{}", "\"".repeat(100), "\\".repeat(MAX_STATE_LEN - 100));
        assert_eq!(state.len(), MAX_STATE_LEN);
        let uri = authorize_uri_state(&client_id, &state);
        let (ticket, binder, _) = deny_to_ticket_at(app.clone(), &idp, &uri, "late-sub").await;
        assert!(
            ticket.len() > MAX_BODY_BYTES,
            "{} <= {MAX_BODY_BYTES}",
            ticket.len()
        );
        assert!(
            ticket.len() <= MAX_TICKET_LEN,
            "{} > {MAX_TICKET_LEN}",
            ticket.len()
        );
        // Continue without an invite: the same page again, with the same ticket.
        let (s, h, body) = send(app.clone(), continue_post("idp", &ticket, Some(&binder))).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "Continue without an invite");
        assert!(h.get(header::LOCATION).is_none());
        assert!(body.contains(NO_INVITE));
        assert!(
            body.contains(&format!("name=\"ticket\" value=\"{ticket}\"")),
            "same ticket"
        );
        // The invite link in the same browser, then Continue: the consent page.
        let inv = st.policy.create_invite("");
        let (s, h, _) = open_invite(app.clone(), &inv.code, Some(&binder)).await;
        assert_eq!(s, StatusCode::OK);
        let browser = format!("{binder}; {}", invite_cookie(&h));
        let (s, _, body) = send(app.clone(), continue_post("idp", &ticket, Some(&browser))).await;
        assert_eq!(s, StatusCode::OK, "Continue with the invite");
        assert!(body.contains("Allow this app"));
        let (id, ck) = consent_from_page(&body, &binder);
        let (s, h, _) = send(app.clone(), consent_post("idp", &id, "allow", Some(&ck))).await;
        assert_eq!(s, StatusCode::FOUND);
        let loc = h[header::LOCATION].to_str().unwrap();
        let back = percent_decode(&qp(loc, "state").expect("a state"));
        assert!(back == state, "the state came back changed");
        let code = qp(loc, "code").expect("a code");
        let (s, _) = redeem(app.clone(), &code, &client_id).await;
        assert_eq!(s, StatusCode::OK);
    }

    /// The callback route takes the larger form that the sealed ticket needs;
    /// every other sign-in route keeps `MAX_BODY_BYTES`. Neither limit reaches
    /// the other group's routes.
    #[tokio::test]
    async fn each_group_of_routes_keeps_its_own_body_limit() {
        let idp = mock_idp().await;
        let app = router(state_with(&idp));
        // A body of exactly `len` bytes that begins with `start`.
        let padded = |start: &str, len: usize| format!("{start}{}", "x".repeat(len - start.len()));
        // 1. A ticket form larger than the other routes' limit reaches the
        //    callback route's handler: it is read and found to be no ticket.
        let body = padded("ticket=", "ticket=".len() + MAX_BODY_BYTES + 1000);
        let (s, _, page) = send(app.clone(), post_form("/oauth/idp/callback", &body, None)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{page}");
        assert!(page.contains("expired or is not valid any more"), "{page}");
        // 2. One byte over the callback route's own limit is refused unread.
        let body = padded("ticket=", MAX_CALLBACK_FORM_BYTES + 1);
        let (s, _, _) = send(app.clone(), post_form("/oauth/idp/callback", &body, None)).await;
        assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE, "callback");
        // 3 to 5. The other routes keep their limit.
        let body = padded("grant_type=authorization_code&code=", MAX_BODY_BYTES + 1);
        let (s, _, _) = send(app.clone(), post_form("/token", &body, None)).await;
        assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE, "/token");
        let body = format!(
            r#"{{"client_name":"{}"}}"#,
            "x".repeat(MAX_BODY_BYTES + 1 - r#"{"client_name":""}"#.len())
        );
        assert_eq!(body.len(), MAX_BODY_BYTES + 1);
        let req = Request::post("/register")
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let (s, _, _) = send(app.clone(), req).await;
        assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE, "/register");
        let body = padded("invite=", MAX_BODY_BYTES + 1);
        let (s, _, _) = send(app.clone(), post_form("/authorize", &body, None)).await;
        assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE, "/authorize");
    }

    /// N2 (port of sr2_unconfirmed_flood_evicts_inflight_client): there is no
    /// table to flood — 2000 registrations through the router plus 100 000
    /// direct ones don't disturb an in-flight authorization started before.
    #[tokio::test]
    async fn registration_flood_cannot_evict_an_inflight_client() {
        let idp = mock_idp().await;
        let st = state_with(&idp);
        let app = router(st.clone());
        let (victim, _) = register_client(app.clone(), "none").await;
        let (txn, nonce, _, cookie) = start(app.clone(), &idp, &victim).await;
        for _ in 0..2000 {
            let (s, _, _) = send(app.clone(), loopback_reg()).await;
            assert_eq!(s, StatusCode::CREATED);
        }
        for _ in 0..100_000 {
            let _ = st.store.register_client(
                vec!["http://127.0.0.1:1/cb".into()],
                "x".into(),
                "none".into(),
            );
        }
        assert_eq!(st.store.stats(), (0, 0), "nothing stored");
        assert!(st.store.client(&victim).is_some(), "victim still resolves");
        *idp.claims.lock().unwrap() = good_claims(&idp.base, &nonce);
        let (s, _, body) = send(
            app.clone(),
            get_req(
                &format!("/oauth/idp/callback?state={txn}&code=g"),
                Some(&cookie),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{body}");
        let (id, ck) = consent_from_page(&body, &cookie);
        let (s, h, _) = send(app.clone(), consent_post("idp", &id, "allow", Some(&ck))).await;
        assert_eq!(s, StatusCode::FOUND);
        let code = qp(h[header::LOCATION].to_str().unwrap(), "code").expect("not locked out");
        let (s, _) = redeem(app.clone(), &code, &victim).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(st.store.stats().0, 1, "only the victim is established");
    }

    /// N2: a registration whose sealed id would exceed 1024 characters is
    /// refused with `invalid_client_metadata`; confidential clients get a
    /// derived secret that authenticates at /token; a sealed id from another
    /// boot is an unknown client.
    #[tokio::test]
    async fn sealed_registration_over_http() {
        let idp = mock_idp().await;
        let st = state_with(&idp);
        let app = router(st.clone());
        let mut d = st.policy.snapshot();
        let long: Vec<String> = (0..4)
            .map(|n| format!("https://app.example.com/{n}/{}", "a".repeat(300)))
            .collect();
        d.allowed_redirect_uris.extend(long.iter().cloned());
        st.policy.replace(d);
        let req = Request::post("/register")
            .header("content-type", "application/json")
            .body(Body::from(json!({"redirect_uris": long}).to_string()))
            .unwrap();
        let (s, _, body) = send(app.clone(), req).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert!(
            body.contains("invalid_client_metadata") && body.contains("1024"),
            "{body}"
        );
        let (client_id, secret) = register_client(app.clone(), "client_secret_basic").await;
        assert!(
            client_id.len() < 255,
            "typical id: {} chars",
            client_id.len()
        );
        let code = obtain_code(app.clone(), &idp, &client_id).await;
        let basic = base64::engine::general_purpose::STANDARD
            .encode(format!("{client_id}:{}", secret.unwrap()));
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
        // Another boot can't resolve this boot's unestablished ids.
        let other = state_with(&idp);
        let (fresh, _) = register_client(app.clone(), "none").await;
        let (s, _, body) = send(router(other), get_req(&authorize_uri(&fresh), None)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert!(body.contains("Unknown client_id"));
    }

    /// N1 (port of sr2_readded_provider_unblocks_old_running_config): delete
    /// a running provider and re-add the SAME id pointing elsewhere → it stays
    /// BLOCKED ("changed — restart to apply"): no sign-in through the old
    /// running config; restoring the original entry unblocks it.
    #[tokio::test]
    async fn readded_provider_stays_blocked() {
        let old_idp = mock_idp().await;
        let new_idp = mock_idp().await;
        let s = settings_for(vec![oidc_provider("idp", &old_idp)], vec![]);
        let (st, writer) = build_state(&s, Duration::ZERO);
        let st = Arc::new(st);
        let app = router(st.clone());
        assert!(!st.policy.is_blocked("idp"), "boot: nothing blocked");
        {
            let g = writer.lock().await;
            let mut n = g.staged().unwrap();
            n.providers.clear();
            g.commit(&n, true).await.unwrap();
        }
        assert_eq!(st.policy.blocked_reason("idp"), Some("removed"));
        {
            let g = writer.lock().await;
            let mut n = g.staged().unwrap();
            n.providers.push(oidc_provider("idp", &new_idp));
            n.identities.push(email_identity("idp", "me@example.com"));
            g.commit(&n, true).await.unwrap();
        }
        assert_eq!(
            st.policy.blocked_reason("idp"),
            Some("changed — restart to apply"),
            "re-added with another issuer stays blocked"
        );
        let (client_id, _) = register_client(app.clone(), "none").await;
        let (s, h, body) = send(app.clone(), get_req(&authorize_uri(&client_id), None)).await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert!(h.get(header::LOCATION).is_none());
        assert!(body.contains("not available"));
        // Restore the running entry → unblocked again (live).
        {
            let g = writer.lock().await;
            let mut n = g.staged().unwrap();
            n.providers = vec![oidc_provider("idp", &old_idp)];
            g.commit(&n, true).await.unwrap();
        }
        assert!(!st.policy.is_blocked("idp"));
        // reset recomputes against the TOML (here: the boot settings).
        {
            let g = writer.lock().await;
            g.reset().unwrap();
        }
        assert!(!st.policy.is_blocked("idp"));
    }

    /// No page reachable in the sign-in flow asks for a code, except
    /// `/authorize?invite`.
    #[tokio::test]
    async fn no_code_field_outside_the_invite_page() {
        let idp = mock_idp().await;
        let idp2 = mock_idp().await;
        let st = state_from(&settings_for(
            vec![oidc_provider("idp", &idp), oidc_provider("other", &idp2)],
            vec![email_identity("idp", "me@example.com")],
        ));
        let app = router(st.clone());
        let (client_id, _) = register_client(app.clone(), "none").await;
        let mut bodies = Vec::new();
        let (_, h, chooser) = send(app.clone(), get_req(&authorize_uri(&client_id), None)).await;
        let cookie = cookie_pair(&h);
        let txn = txn_from_chooser(&chooser);
        bodies.push(chooser);
        let (_, h, _) = send(
            app.clone(),
            get_req(&format!("/authorize?txn={txn}&provider=idp"), Some(&cookie)),
        )
        .await;
        let nonce = qp(h[header::LOCATION].to_str().unwrap(), "nonce").unwrap();
        let mut c = good_claims(&idp.base, &nonce);
        c["sub"] = json!("x");
        c["email"] = json!("x@example.com");
        *idp.claims.lock().unwrap() = c;
        let (_, _, denied) = send(
            app.clone(),
            get_req(
                &format!("/oauth/idp/callback?state={txn}&code=g"),
                Some(&cookie),
            ),
        )
        .await;
        bodies.push(denied);
        for b in &bodies {
            assert!(!b.contains("name=\"invite\""), "{b}");
        }
        let (_, _, form) = send(app.clone(), get_req("/authorize?invite", None)).await;
        assert!(form.contains("name=\"invite\""));
    }

    /// F5: the consent needs the checkbox AND ≥1.5 s since rendering; a
    /// refused Allow re-renders the page (not consumed) and restarts the
    /// dwell. The checkbox sits above the details, Allow below them; Deny
    /// works without the box.
    #[tokio::test]
    async fn consent_needs_checkbox_and_dwell() {
        let idp = mock_idp().await;
        let s = settings_for(
            vec![oidc_provider("idp", &idp)],
            vec![email_identity("idp", "me@example.com")],
        );
        let st = Arc::new(build_state(&s, CONSENT_DWELL).0);
        let app = router(st.clone());
        let (client_id, _) = register_client(app.clone(), "none").await;
        let (txn, nonce, _, cookie) = start(app.clone(), &idp, &client_id).await;
        *idp.claims.lock().unwrap() = good_claims(&idp.base, &nonce);
        let (_, _, page) = send(
            app.clone(),
            get_req(
                &format!("/oauth/idp/callback?state={txn}&code=g"),
                Some(&cookie),
            ),
        )
        .await;
        let cb = page.find("name=\"confirm\"").unwrap();
        let details = page.find("<dl>").unwrap();
        let allow = page.find("value=\"allow\"").unwrap();
        assert!(
            cb < details && details < allow,
            "checkbox above, Allow below"
        );
        assert!(
            page.contains("formnovalidate"),
            "Deny works without the box"
        );
        assert!(!page.contains("<script"));
        let (id, _) = consent_from_page(&page, &cookie);
        let post = |form: String| {
            Request::post("/oauth/idp/callback")
                .header("content-type", "application/x-www-form-urlencoded")
                .header(header::COOKIE, cookie.clone())
                .body(Body::from(form))
                .unwrap()
        };
        // Box ticked but too fast; then box missing → re-rendered, not consumed.
        for form in [
            format!("consent={id}&confirm=yes&decision=allow"),
            format!("consent={id}&decision=allow"),
        ] {
            let (s, h, body) = send(app.clone(), post(form)).await;
            assert_eq!(s, StatusCode::OK, "{body}");
            assert!(h.get(header::LOCATION).is_none());
            assert!(body.contains("Tick the box"), "{body}");
            assert!(body.contains(&format!("value=\"{id}\"")), "same consent");
        }
        tokio::time::sleep(CONSENT_DWELL + Duration::from_millis(100)).await;
        let (s, _, _) = send(app.clone(), post(format!("consent={id}&decision=allow"))).await;
        assert_eq!(s, StatusCode::OK, "still no box → refused");
        tokio::time::sleep(CONSENT_DWELL + Duration::from_millis(100)).await;
        let (s, h, _) = send(
            app.clone(),
            post(format!("consent={id}&confirm=yes&decision=allow")),
        )
        .await;
        assert_eq!(s, StatusCode::FOUND);
        assert!(qp(h[header::LOCATION].to_str().unwrap(), "code").is_some());
        // Deny needs neither the box nor the dwell.
        let (id2, ck) = reach_consent(app.clone(), &idp, &client_id).await;
        let (s, h, _) = send(
            app.clone(),
            Request::post("/oauth/idp/callback")
                .header("content-type", "application/x-www-form-urlencoded")
                .header(header::COOKIE, ck)
                .body(Body::from(format!("consent={id2}&decision=deny")))
                .unwrap(),
        )
        .await;
        assert_eq!(s, StatusCode::FOUND);
        assert_eq!(
            qp(h[header::LOCATION].to_str().unwrap(), "error").as_deref(),
            Some("access_denied")
        );
    }

    /// F3 (port of sr_registration_flood_evicts_fresh_victim_client): a
    /// >200 registration flood no longer evicts a freshly registered
    /// (unconfirmed) client — the victim's sign-in completes and redeems.
    #[tokio::test]
    async fn registration_flood_over_200_does_not_evict_fresh_client() {
        let idp = mock_idp().await;
        let st = state_with(&idp);
        let app = router(st.clone());
        let (victim, _) = register_client(app.clone(), "none").await;
        let (txn, nonce, _, cookie) = start(app.clone(), &idp, &victim).await;
        for _ in 0..250 {
            let (s, _, _) = send(app.clone(), loopback_reg()).await;
            assert_eq!(s, StatusCode::CREATED);
        }
        assert!(st.store.client(&victim).is_some(), "victim survives");
        *idp.claims.lock().unwrap() = good_claims(&idp.base, &nonce);
        let (s, _, body) = send(
            app.clone(),
            get_req(
                &format!("/oauth/idp/callback?state={txn}&code=g"),
                Some(&cookie),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{body}");
        let (id, ck) = consent_from_page(&body, &cookie);
        let (s, h, _) = send(app.clone(), consent_post("idp", &id, "allow", Some(&ck))).await;
        assert_eq!(s, StatusCode::FOUND);
        let code = qp(h[header::LOCATION].to_str().unwrap(), "code").expect("victim gets a code");
        let (s, _) = redeem(app.clone(), &code, &victim).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(st.store.stats().0, 1, "only the victim is established");
    }

    fn loopback_reg() -> Request<Body> {
        Request::post("/register")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"client_name":"x","redirect_uris":["http://127.0.0.1:1/cb"],"token_endpoint_auth_method":"none"}"#,
            ))
            .unwrap()
    }

    /// F8 (port of sr_unauthenticated_requests_force_store_writes):
    /// registration + bogus refresh pairs cause ZERO store writes.
    #[tokio::test]
    async fn unauthenticated_requests_never_write_the_store() {
        let idp = mock_idp().await;
        let dir = temp_dir("f8");
        let path = dir.join("store.json");
        let s = settings_for(vec![oidc_provider("idp", &idp)], vec![]);
        let st = Arc::new(FullState::new(
            &s,
            Store::load(path.clone()),
            Arc::new(Policy::from_settings(&s)),
        ));
        let app = router(st.clone());
        for _ in 0..5 {
            let (_, _, body) = send(app.clone(), loopback_reg()).await;
            let v: Value = serde_json::from_str(&body).unwrap();
            let cid = v["client_id"].as_str().unwrap().to_string();
            let (s, _, _) = send(
                app.clone(),
                post_form(
                    "/token",
                    &format!("grant_type=refresh_token&refresh_token=garbage&client_id={cid}"),
                    None,
                ),
            )
            .await;
            assert_eq!(s, StatusCode::BAD_REQUEST);
        }
        assert!(!path.exists(), "nothing written");
        assert_eq!(st.store.write_count(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// F2 (port of sr_remove_app_does_not_revoke_existing_client): removing
    /// the app's redirect URI (or turning loopback off for a loopback app)
    /// revokes its access token and refresh grant immediately; re-allowing
    /// the URI makes a surviving access token usable again.
    #[tokio::test]
    async fn removing_an_app_revokes_its_grants() {
        let idp = mock_idp().await;
        let st = state_with(&idp);
        let app = router(st.clone());
        let (client_id, _) = register_client(app.clone(), "none").await;
        let code = obtain_code(app.clone(), &idp, &client_id).await;
        let (_, v) = redeem(app.clone(), &code, &client_id).await;
        let access = format!("Bearer {}", v["access_token"].as_str().unwrap());
        let refresh = v["refresh_token"].as_str().unwrap().to_string();
        let claims = st
            .store
            .verify_access_token(
                v["access_token"].as_str().unwrap(),
                &format!("{ISSUER}/mcp"),
            )
            .unwrap();
        assert_eq!(claims.ruri, CB, "grant bound to its redirect URI");
        let saved = st.policy.snapshot();
        let mut d = saved.clone();
        d.allowed_redirect_uris.clear();
        d.allow_loopback_redirects = false;
        st.policy.replace(d);
        assert!(
            !st.check_bearer(Some(&access)),
            "removed app's token rejected"
        );
        let rf = format!("grant_type=refresh_token&refresh_token={refresh}&client_id={client_id}");
        let (s, _, body) = send(app.clone(), post_form("/token", &rf, None)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert!(body.contains("app no longer allowed"), "{body}");
        st.policy.replace(saved);
        assert!(st.check_bearer(Some(&access)), "re-allowed → usable again");

        // A pending code is refused at redemption once the app is removed.
        let code = obtain_code(app.clone(), &idp, &client_id).await;
        let mut d = st.policy.snapshot();
        d.allowed_redirect_uris.retain(|u| u != CB);
        st.policy.replace(d);
        let (s, v) = redeem(app.clone(), &code, &client_id).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert_eq!(v["error_description"], "app no longer allowed");

        // Loopback app: turning loopback off revokes it.
        let mut d = st.policy.snapshot();
        d.allowed_redirect_uris.push(CB.into());
        d.allow_loopback_redirects = true;
        st.policy.replace(d);
        let (loop_client, _) = {
            let (_, _, body) = send(app.clone(), loopback_reg()).await;
            let v: Value = serde_json::from_str(&body).unwrap();
            (v["client_id"].as_str().unwrap().to_string(), ())
        };
        let me = TokenIdentity {
            pid: "idp".into(),
            uiss: idp.base.clone(),
            sub: "user-1".into(),
            email: "me@example.com".into(),
        };
        let tok = st
            .store
            .issue_tokens(
                &me,
                &loop_client,
                "http://127.0.0.1:1/cb",
                &format!("{ISSUER}/mcp"),
                None,
                st.store.epoch(),
            )
            .unwrap()
            .access_token;
        assert!(st.check_bearer(Some(&format!("Bearer {tok}"))));
        let mut d = st.policy.snapshot();
        d.allow_loopback_redirects = false;
        st.policy.replace(d);
        assert!(!st.check_bearer(Some(&format!("Bearer {tok}"))));
    }

    /// F9: a discovery failure is negatively cached (no upstream hammering
    /// by unauthenticated callers); the dashboard "Test" bypasses the cache;
    /// a token-endpoint 4xx (bad code) never flips the provider to "error",
    /// a 5xx does.
    #[tokio::test]
    async fn discovery_negative_cache_and_status_rules() {
        let idp = mock_idp().await;
        *idp.discovery_status.lock().unwrap() = 500;
        let st = state_with(&idp);
        let app = router(st.clone());
        let (client_id, _) = register_client(app.clone(), "none").await;
        for _ in 0..3 {
            let (s, h, body) = send(app.clone(), get_req(&authorize_uri(&client_id), None)).await;
            assert_eq!(s, StatusCode::BAD_GATEWAY, "{body}");
            assert!(h.get(header::LOCATION).is_none());
        }
        let hits = || idp.discovery_hits.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(hits(), 1, "failure cached");
        assert!(st.provider_status("idp").unwrap().starts_with("error: "));
        *idp.discovery_status.lock().unwrap() = 200;
        assert!(
            st.check_provider("idp").await.unwrap().is_ok(),
            "Test bypasses the cache"
        );
        assert_eq!(hits(), 2);
        assert_eq!(st.provider_status("idp").as_deref(), Some("ready"));
        // Token endpoint 4xx (bad / replayed code) → 502 page, status stays ready.
        *idp.token_status.lock().unwrap() = 400;
        let (txn, _, _, cookie) = start(app.clone(), &idp, &client_id).await;
        let (s, _, body) = send(
            app.clone(),
            get_req(
                &format!("/oauth/idp/callback?state={txn}&code=bogus"),
                Some(&cookie),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_GATEWAY);
        assert!(body.contains("sign-in failed"));
        assert_eq!(st.provider_status("idp").as_deref(), Some("ready"));
        *idp.token_status.lock().unwrap() = 503;
        let (txn, _, _, cookie) = start(app.clone(), &idp, &client_id).await;
        let (s, _, _) = send(
            app.clone(),
            get_req(
                &format!("/oauth/idp/callback?state={txn}&code=g"),
                Some(&cookie),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_GATEWAY);
        assert!(st.provider_status("idp").unwrap().starts_with("error: "));
    }

    /// F11: several same-named cookies are accepted only if ONE matches (not
    /// "the first"); on a plain-http loopback issuer the plain cookie name is
    /// used without `Secure`.
    #[tokio::test]
    async fn cookie_binder_rules() {
        let idp = mock_idp().await;
        let st = state_with(&idp);
        let app = router(st.clone());
        let (client_id, _) = register_client(app.clone(), "none").await;
        let (txn, nonce, _, cookie) = start(app.clone(), &idp, &client_id).await;
        *idp.claims.lock().unwrap() = good_claims(&idp.base, &nonce);
        let both = format!("{COOKIE_NAME}=planted-by-attacker; {cookie}");
        let (s, _, body) = send(
            app.clone(),
            get_req(
                &format!("/oauth/idp/callback?state={txn}&code=g"),
                Some(&both),
            ),
        )
        .await;
        assert_eq!(
            s,
            StatusCode::OK,
            "the matching one of several wins: {body}"
        );
        // Plain name on loopback http.
        let mut s2 = settings_for(
            vec![oidc_provider("idp", &idp)],
            vec![email_identity("idp", "me@example.com")],
        );
        s2.issuer = "http://127.0.0.1:8787".into();
        let st2 = state_from(&s2);
        let app2 = router(st2);
        let (cid2, _) = register_client(app2.clone(), "none").await;
        let (_, h, _) = send(
            app2,
            get_req(
                &authorize_uri(&cid2).replace(
                    &pe(&format!("{ISSUER}/mcp")),
                    &pe("http://127.0.0.1:8787/mcp"),
                ),
                None,
            ),
        )
        .await;
        let c = h[header::SET_COOKIE].to_str().unwrap();
        assert!(
            c.starts_with("sfs_oauth_txn=") && !c.contains("Secure"),
            "{c}"
        );
    }

    /// F7: a provider disabled/deleted in the staged settings is denied
    /// IMMEDIATELY: not offered, its callback refused, its tokens rejected.
    #[tokio::test]
    async fn blocked_provider_is_denied_everywhere() {
        let idp = mock_idp().await;
        let idp2 = mock_idp().await;
        let st = state_from(&settings_for(
            vec![oidc_provider("idp", &idp), oidc_provider("other", &idp2)],
            vec![
                email_identity("idp", "me@example.com"),
                email_identity("other", "me@example.com"),
            ],
        ));
        let app = router(st.clone());
        let (client_id, _) = register_client(app.clone(), "none").await;
        // A token for "idp" and a sign-in in flight at "idp".
        let (_, h, body) = send(app.clone(), get_req(&authorize_uri(&client_id), None)).await;
        let cookie = cookie_pair(&h);
        let txn = txn_from_chooser(&body);
        let (_, h, _) = send(
            app.clone(),
            get_req(&format!("/authorize?txn={txn}&provider=idp"), Some(&cookie)),
        )
        .await;
        let nonce = qp(h[header::LOCATION].to_str().unwrap(), "nonce").unwrap();
        let me = TokenIdentity {
            pid: "idp".into(),
            uiss: idp.base.clone(),
            sub: "user-1".into(),
            email: "me@example.com".into(),
        };
        let tok = st
            .store
            .issue_tokens(
                &me,
                &client_id,
                CB,
                &format!("{ISSUER}/mcp"),
                None,
                st.store.epoch(),
            )
            .unwrap()
            .access_token;
        let bearer = format!("Bearer {tok}");
        assert!(st.check_bearer(Some(&bearer)));
        st.policy
            .set_blocked([("idp".to_string(), "turned off")].into_iter().collect());
        assert!(
            !st.check_bearer(Some(&bearer)),
            "token of a blocked provider rejected"
        );
        *idp.claims.lock().unwrap() = good_claims(&idp.base, &nonce);
        let (s, _, body) = send(
            app.clone(),
            get_req(
                &format!("/oauth/idp/callback?state={txn}&code=g"),
                Some(&cookie),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert!(body.contains("not available"));
        // Only the other provider is offered now: straight to it.
        let (s, h, _) = send(app.clone(), get_req(&authorize_uri(&client_id), None)).await;
        assert_eq!(s, StatusCode::FOUND);
        assert!(h[header::LOCATION]
            .to_str()
            .unwrap()
            .starts_with(&idp2.base));
    }

    // ───────── Apps added by hand (0.7.2) ─────────

    /// An authorization request with no PKCE at all.
    fn authorize_uri_no_pkce(client_id: &str) -> String {
        format!(
            "/authorize?response_type=code&client_id={client_id}&redirect_uri={}&state=app-state&resource={}",
            pe(CB),
            pe(&format!("{ISSUER}/mcp"))
        )
    }

    /// The browser leg for any authorization request (an allowed person):
    /// authorize → (mock) IdP → consent → Allow → our code.
    async fn code_via(app: Router, idp: &MockIdp, authorize: &str) -> String {
        let (s, h, body) = send(app.clone(), get_req(authorize, None)).await;
        assert_eq!(s, StatusCode::FOUND, "{body}");
        let loc = h[header::LOCATION].to_str().unwrap().to_string();
        assert!(loc.starts_with(&format!("{}/auth?", idp.base)), "{loc}");
        let (txn, nonce) = (qp(&loc, "state").unwrap(), qp(&loc, "nonce").unwrap());
        let cookie = cookie_pair(&h);
        *idp.claims.lock().unwrap() = good_claims(&idp.base, &nonce);
        let (s, _, body) = send(
            app.clone(),
            get_req(
                &format!("/oauth/idp/callback?state={txn}&code=g"),
                Some(&cookie),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{body}");
        let (consent_id, cookie) = consent_from_page(&body, &cookie);
        let (s, h, body) = send(
            app,
            consent_post("idp", &consent_id, "allow", Some(&cookie)),
        )
        .await;
        assert_eq!(s, StatusCode::FOUND, "{body}");
        let loc = h[header::LOCATION].to_str().unwrap();
        assert!(loc.starts_with(CB), "{loc}");
        qp(loc, "code").expect("code")
    }

    fn basic_auth(client_id: &str, secret: &str) -> String {
        base64::engine::general_purpose::STANDARD.encode(format!("{client_id}:{secret}"))
    }

    async fn token_call(app: Router, form: &str, basic: Option<&str>) -> (StatusCode, Value) {
        let (s, _, body) = send(app, post_form("/token", form, basic)).await;
        (s, serde_json::from_str(&body).unwrap_or(Value::Null))
    }

    /// Sign in an app added by hand without PKCE; returns its refresh token.
    async fn manual_refresh_token(app: Router, idp: &MockIdp, cid: &str, basic: &str) -> String {
        let code = code_via(app.clone(), idp, &authorize_uri_no_pkce(cid)).await;
        let (s, v) = token_call(
            app,
            &format!("grant_type=authorization_code&code={code}"),
            Some(basic),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        v["refresh_token"].as_str().unwrap().to_string()
    }

    /// An app added by hand WITH PKCE, start to finish: the challenge is
    /// checked as for every app; the secret goes in the form; the refresh
    /// token comes back unchanged.
    #[tokio::test]
    async fn manual_app_with_pkce_start_to_finish() {
        let idp = mock_idp().await;
        let st = state_with(&idp);
        let app = router(st.clone());
        let (cid, secret) = st.store.create_manual_client("Hand App", CB).unwrap();
        let code = code_via(app.clone(), &idp, &authorize_uri(&cid)).await;
        let (s, v) = token_call(
            app.clone(),
            &format!(
                "grant_type=authorization_code&code={code}&code_verifier={VERIFIER}&client_id={cid}&client_secret={secret}&redirect_uri={}",
                pe(CB)
            ),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["scope"], "mcp");
        assert_eq!(v["token_type"], "Bearer");
        let access = v["access_token"].as_str().unwrap().to_string();
        let rt = v["refresh_token"].as_str().unwrap().to_string();
        assert!(st.check_bearer(Some(&format!("Bearer {access}"))));
        let (s, v) = token_call(
            app.clone(),
            &format!("grant_type=refresh_token&refresh_token={rt}&client_id={cid}&client_secret={secret}"),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["refresh_token"], rt.as_str(), "kept, not rotated");
        assert!(st.check_bearer(Some(&format!(
            "Bearer {}",
            v["access_token"].as_str().unwrap()
        ))));
        assert!(st.store.established_client(&cid).unwrap().manual);
    }

    /// An app added by hand WITHOUT PKCE, start to finish, with the secret
    /// as Basic and in the form; its refresh token works five times in a row
    /// and twice at the same moment, always the same token; neither the
    /// secret, the code nor any token reaches the log.
    #[tokio::test(flavor = "multi_thread")]
    async fn manual_app_without_pkce_start_to_finish() {
        use std::io::Write;
        #[derive(Clone, Default)]
        struct Captured(Arc<Mutex<Vec<u8>>>);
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

        let idp = mock_idp().await;
        let st = state_with(&idp);
        let app = router(st.clone());
        let (cid, secret) = st.store.create_manual_client("Hand App", CB).unwrap();
        let basic = basic_auth(&cid, &secret);
        // Basic, no verifier.
        let code1 = code_via(app.clone(), &idp, &authorize_uri_no_pkce(&cid)).await;
        let (s, v) = token_call(
            app.clone(),
            &format!(
                "grant_type=authorization_code&code={code1}&redirect_uri={}",
                pe(CB)
            ),
            Some(&basic),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert!(st.check_bearer(Some(&format!(
            "Bearer {}",
            v["access_token"].as_str().unwrap()
        ))));
        // The secret in the form, no verifier.
        let code2 = code_via(app.clone(), &idp, &authorize_uri_no_pkce(&cid)).await;
        let (s, v) = token_call(
            app.clone(),
            &format!(
                "grant_type=authorization_code&code={code2}&client_id={cid}&client_secret={secret}"
            ),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let rt = v["refresh_token"].as_str().unwrap().to_string();
        let refresh = format!("grant_type=refresh_token&refresh_token={rt}");
        let mut tokens = vec![v["access_token"].as_str().unwrap().to_string()];
        for _ in 0..5 {
            let (s, v) = token_call(app.clone(), &refresh, Some(&basic)).await;
            assert_eq!(s, StatusCode::OK, "{v}");
            assert_eq!(v["refresh_token"], rt.as_str());
            tokens.push(v["access_token"].as_str().unwrap().to_string());
        }
        let (a, b) = tokio::join!(
            token_call(app.clone(), &refresh, Some(&basic)),
            token_call(app.clone(), &refresh, Some(&basic))
        );
        for (s, v) in [a, b] {
            assert_eq!(s, StatusCode::OK, "{v}");
            assert_eq!(v["refresh_token"], rt.as_str());
            assert!(st.check_bearer(Some(&format!(
                "Bearer {}",
                v["access_token"].as_str().unwrap()
            ))));
        }
        assert_eq!(st.store.stats().1, 2, "one refresh token per sign-in");
        let log = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
        assert!(
            log.contains("token refreshed"),
            "the log was captured: {log}"
        );
        for secret_value in [&secret, &rt, &code1, &code2]
            .into_iter()
            .chain(tokens.iter())
        {
            assert!(!log.contains(secret_value.as_str()), "leaked into the log");
        }
    }

    /// A self-registered app is refused without PKCE at `/authorize` (no
    /// sign-in starts) and without `code_verifier` at `/token` (before the
    /// code is touched), as before; a code that somehow carries no challenge
    /// is never redeemed by a self-registered app.
    #[tokio::test]
    async fn self_registered_app_still_needs_pkce_at_both_places() {
        let idp = mock_idp().await;
        let st = state_with(&idp);
        let app = router(st.clone());
        for method in ["none", "client_secret_post"] {
            let (cid, secret) = register_client(app.clone(), method).await;
            let (s, h, _) = send(app.clone(), get_req(&authorize_uri_no_pkce(&cid), None)).await;
            assert_eq!(s, StatusCode::FOUND);
            let loc = h[header::LOCATION].to_str().unwrap();
            assert!(loc.starts_with(CB), "{loc}");
            assert_eq!(qp(loc, "error").as_deref(), Some("invalid_request"));
            assert!(loc.contains("code_challenge%20is%20required"), "{loc}");
            assert!(qp(loc, "code").is_none());
            assert!(st.txns.lock().unwrap().is_empty(), "no sign-in started");
            let code = obtain_code(app.clone(), &idp, &cid).await;
            let auth = secret
                .as_ref()
                .map(|s| format!("&client_secret={s}"))
                .unwrap_or_default();
            let (s, v) = token_call(
                app.clone(),
                &format!("grant_type=authorization_code&code={code}&client_id={cid}{auth}"),
                None,
            )
            .await;
            assert_eq!(s, StatusCode::BAD_REQUEST);
            assert_eq!(v["error"], "invalid_request");
            assert_eq!(
                v["error_description"],
                "code and code_verifier are required"
            );
            let (s, v) = token_call(
                app.clone(),
                &format!("grant_type=authorization_code&code={code}&code_verifier={VERIFIER}&client_id={cid}{auth}"),
                None,
            )
            .await;
            assert_eq!(s, StatusCode::OK, "the code was not touched: {v}");
            // A code with no challenge (planted: no flow makes one for this
            // app) is refused — with or without a verifier.
            for verifier in [
                "",
                "&code_verifier=dBjftJeZ4CVP-mJ92ZhLGrfaKXy0UcYdcBGxUmS2w2PU",
            ] {
                st.codes.lock().unwrap().insert(
                    "planted-code".into(),
                    IssuedCode {
                        client_id: cid.clone(),
                        redirect_uri: CB.into(),
                        code_challenge: None,
                        identity: TokenIdentity {
                            pid: "idp".into(),
                            uiss: idp.base.clone(),
                            sub: "user-1".into(),
                            email: "me@example.com".into(),
                        },
                        epoch: st.store.epoch(),
                        created: Instant::now(),
                    },
                );
                let (s, v) = token_call(
                    app.clone(),
                    &format!("grant_type=authorization_code&code=planted-code&client_id={cid}{auth}{verifier}"),
                    None,
                )
                .await;
                assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
                st.codes.lock().unwrap().clear();
            }
        }
    }

    /// A code issued WITH a challenge is never redeemed without its verifier,
    /// also by an app added by hand; a code issued WITHOUT one is refused when
    /// a verifier is sent anyway (no PKCE downgrade).
    #[tokio::test]
    async fn pkce_rules_for_an_app_added_by_hand() {
        let idp = mock_idp().await;
        let st = state_with(&idp);
        let app = router(st.clone());
        let (cid, secret) = st.store.create_manual_client("Hand App", CB).unwrap();
        let auth = format!("client_id={cid}&client_secret={secret}");
        let code = code_via(app.clone(), &idp, &authorize_uri(&cid)).await;
        let (s, v) = token_call(
            app.clone(),
            &format!("grant_type=authorization_code&code={code}&{auth}"),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
        assert_eq!(v["error"], "invalid_grant");
        let (s, _) = token_call(
            app.clone(),
            &format!("grant_type=authorization_code&code={code}&code_verifier={VERIFIER}&{auth}"),
            None,
        )
        .await;
        assert_eq!(
            s,
            StatusCode::BAD_REQUEST,
            "single use: the failed try used it up"
        );
        let code = code_via(app.clone(), &idp, &authorize_uri(&cid)).await;
        let (s, v) = token_call(
            app.clone(),
            &format!(
                "grant_type=authorization_code&code={code}&code_verifier={}&{auth}",
                "a".repeat(43)
            ),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
        assert_eq!(v["error_description"], "PKCE verification failed");
        let code = code_via(app.clone(), &idp, &authorize_uri_no_pkce(&cid)).await;
        let (s, v) = token_call(
            app.clone(),
            &format!("grant_type=authorization_code&code={code}&code_verifier={VERIFIER}&{auth}"),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
        assert_eq!(v["error"], "invalid_grant");
        // A malformed or `plain` challenge is refused for this app too.
        for bad in [
            authorize_uri(&cid).replace(CHALLENGE, "short"),
            authorize_uri(&cid).replace("S256", "plain"),
        ] {
            let (s, h, _) = send(app.clone(), get_req(&bad, None)).await;
            assert_eq!(s, StatusCode::FOUND);
            assert_eq!(
                qp(h[header::LOCATION].to_str().unwrap(), "error").as_deref(),
                Some("invalid_request")
            );
        }
        // An unlisted person, admitted by invite, then a code without PKCE:
        // the sealed ticket carries "no challenge" through.
        let inv = st.policy.create_invite("Hand user");
        let (_, h, _) = open_invite(app.clone(), &inv.display_code(), None).await;
        let inv_cookie = invite_cookie(&h);
        let (s, h, _) = send(app.clone(), get_req(&authorize_uri_no_pkce(&cid), None)).await;
        assert_eq!(s, StatusCode::FOUND);
        let loc = h[header::LOCATION].to_str().unwrap().to_string();
        let binder = cookie_pair(&h);
        let mut c = good_claims(&idp.base, &qp(&loc, "nonce").unwrap());
        c["sub"] = json!("hand-user-123456");
        c["email"] = json!("hand@example.com");
        *idp.claims.lock().unwrap() = c;
        let browser = format!("{binder}; {inv_cookie}");
        let (s, _, body) = send(
            app.clone(),
            get_req(
                &format!(
                    "/oauth/idp/callback?state={}&code=g",
                    qp(&loc, "state").unwrap()
                ),
                Some(&browser),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{body}");
        let (s, _, body) = send(
            app.clone(),
            continue_post("idp", &ticket_from(&body), Some(&browser)),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{body}");
        let (id, ck) = consent_from_page(&body, &binder);
        let (s, h, _) = send(app.clone(), consent_post("idp", &id, "allow", Some(&ck))).await;
        assert_eq!(s, StatusCode::FOUND);
        let code = qp(h[header::LOCATION].to_str().unwrap(), "code").unwrap();
        let (s, v) = token_call(
            app.clone(),
            &format!("grant_type=authorization_code&code={code}"),
            Some(&basic_auth(&cid, &secret)),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }

    /// A wrong secret, or none, is refused before the code is touched.
    #[tokio::test]
    async fn manual_app_wrong_or_missing_secret() {
        let idp = mock_idp().await;
        let st = state_with(&idp);
        let app = router(st.clone());
        let (cid, secret) = st.store.create_manual_client("Hand App", CB).unwrap();
        let code = code_via(app.clone(), &idp, &authorize_uri_no_pkce(&cid)).await;
        let base = format!("grant_type=authorization_code&code={code}");
        for (form, basic) in [
            (format!("{base}&client_id={cid}"), None),
            (format!("{base}&client_id={cid}&client_secret=wrong"), None),
            (base.clone(), Some(basic_auth(&cid, "wrong"))),
            (base.clone(), Some(basic_auth(&cid, ""))),
        ] {
            let (s, v) = token_call(app.clone(), &form, basic.as_deref()).await;
            assert_eq!(s, StatusCode::UNAUTHORIZED, "{form}: {v}");
            assert_eq!(v["error"], "invalid_client");
        }
        let (s, v) = token_call(app.clone(), &base, Some(&basic_auth(&cid, &secret))).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        // The refresh token is just as useless without the secret.
        let rt = v["refresh_token"].as_str().unwrap();
        let (s, _) = token_call(
            app.clone(),
            &format!("grant_type=refresh_token&refresh_token={rt}&client_id={cid}"),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }

    /// The kept refresh token still passes every other check at each use:
    /// the redirect address against the live policy, the person on the
    /// list, "Sign out everyone", removal of the app. A refresh refused for
    /// the address or the person ends the token, as it uses up a token that
    /// rotates: when the address or the person comes back, the person signs
    /// in again.
    #[tokio::test]
    async fn manual_refresh_keeps_every_other_check() {
        let idp = mock_idp().await;
        let st = state_with(&idp);
        let app = router(st.clone());
        let (cid, secret) = st.store.create_manual_client("Hand App", CB).unwrap();
        let basic = basic_auth(&cid, &secret);
        let rt = manual_refresh_token(app.clone(), &idp, &cid, &basic).await;
        let refresh = format!("grant_type=refresh_token&refresh_token={rt}");
        let saved = st.policy.snapshot();
        let mut d = saved.clone();
        d.allowed_redirect_uris.retain(|u| u != CB);
        st.policy.replace(d);
        let (s, v) = token_call(app.clone(), &refresh, Some(&basic)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert_eq!(v["error_description"], "app no longer allowed");
        // Changed after the review: the refusal ended the token. The address
        // is allowed again, and the old token is still refused.
        st.policy.replace(saved.clone());
        let (s, v) = token_call(app.clone(), &refresh, Some(&basic)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert_eq!(v["error_description"], "invalid or expired refresh token");
        assert_eq!(st.store.stats().1, 0, "no refresh token is left");
        // A new sign-in works, and its token is refused while the person is
        // off the list and ended by that refusal.
        let rt = manual_refresh_token(app.clone(), &idp, &cid, &basic).await;
        let refresh = format!("grant_type=refresh_token&refresh_token={rt}");
        let mut d = saved.clone();
        d.identities.clear();
        st.policy.replace(d);
        let (s, v) = token_call(app.clone(), &refresh, Some(&basic)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert_eq!(v["error_description"], "account no longer allowed");
        st.policy.replace(saved);
        let (s, v) = token_call(app.clone(), &refresh, Some(&basic)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "the person is back: {v}");
        assert_eq!(v["error_description"], "invalid or expired refresh token");
        // Changed after the review (was: this refresh worked, "allowed
        // again"): the person signs in again, and from then on it works.
        let rt = manual_refresh_token(app.clone(), &idp, &cid, &basic).await;
        let refresh = format!("grant_type=refresh_token&refresh_token={rt}");
        let (s, v) = token_call(app.clone(), &refresh, Some(&basic)).await;
        assert_eq!(s, StatusCode::OK, "signed in again: {v}");
        assert_eq!(v["refresh_token"], rt.as_str());
        st.revoke_all();
        let (s, _) = token_call(app.clone(), &refresh, Some(&basic)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "signed out everyone");
        let rt = manual_refresh_token(app.clone(), &idp, &cid, &basic).await;
        assert!(st.store.remove_client(&cid));
        let (s, _) = token_call(
            app.clone(),
            &format!("grant_type=refresh_token&refresh_token={rt}"),
            Some(&basic),
        )
        .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "the app is gone");
        let (s, _, _) = send(app.clone(), get_req(&authorize_uri_no_pkce(&cid), None)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "unknown client_id");
    }

    /// The authorization-server metadata lists `offline_access`; the
    /// protected-resource metadata keeps `mcp` only.
    #[tokio::test]
    async fn metadata_lists_offline_access() {
        let idp = mock_idp().await;
        let st = state_with(&idp);
        let app = router(st.clone());
        let (s, _, body) = send(
            app.clone(),
            get_req("/.well-known/oauth-authorization-server", None),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["scopes_supported"], json!(["mcp", "offline_access"]));
        for path in [
            "/.well-known/oauth-protected-resource",
            "/.well-known/oauth-protected-resource/mcp",
        ] {
            let (s, _, body) = send(app.clone(), get_req(path, None)).await;
            assert_eq!(s, StatusCode::OK);
            let v: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(v["scopes_supported"], json!(["mcp"]), "{path}");
        }
    }

    // ── Fix round after the review of part 2 ──

    /// A POST to `/token` with the whole `Authorization` header value given.
    fn post_form_authorization(uri: &str, form: &str, authorization: &str) -> Request<Body> {
        Request::post(uri)
            .header("content-type", "application/x-www-form-urlencoded")
            .header(header::AUTHORIZATION, authorization)
            .body(Body::from(form.to_string()))
            .unwrap()
    }

    /// The browser leg up to the consent page; returns that page's HTML.
    async fn consent_page(app: Router, idp: &MockIdp, authorize: &str) -> String {
        let (s, h, body) = send(app.clone(), get_req(authorize, None)).await;
        assert_eq!(s, StatusCode::FOUND, "{body}");
        let loc = h[header::LOCATION].to_str().unwrap().to_string();
        let (txn, nonce) = (qp(&loc, "state").unwrap(), qp(&loc, "nonce").unwrap());
        let cookie = cookie_pair(&h);
        *idp.claims.lock().unwrap() = good_claims(&idp.base, &nonce);
        let (s, _, body) = send(
            app,
            get_req(
                &format!("/oauth/idp/callback?state={txn}&code=g"),
                Some(&cookie),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{body}");
        body
    }

    /// A client record with the mark and no secret hash: no flow makes one.
    fn marked_without_secret() -> Client {
        Client {
            redirect_uris: vec![CB.into()],
            client_name: "Marked".into(),
            auth_method: "none".into(),
            secret_sha256: None,
            created_at: now_secs(),
            last_used: 0,
            owner: String::new(),
            manual: true,
        }
    }

    /// The consent page says when the operator added the app in the
    /// dashboard, so a person can tell it from another app that gave itself
    /// the same name; a self-registered app's page keeps its old words.
    #[tokio::test]
    async fn consent_page_tells_an_app_added_by_hand_from_a_self_registered_one() {
        const OLD: &str = "name supplied by the app";
        const NEW: &str = "added by the operator in this server's dashboard";
        let idp = mock_idp().await;
        let st = state_with(&idp);
        let app = router(st.clone());
        // Same name ("Some App"), two kinds of app.
        let (hand, _) = st.store.create_manual_client("Some App", CB).unwrap();
        let (own, _) = register_client(app.clone(), "none").await;
        let page = consent_page(app.clone(), &idp, &authorize_uri_no_pkce(&hand)).await;
        assert!(page.contains(NEW), "{page}");
        assert!(!page.contains(OLD), "{page}");
        assert!(page.contains("Some App"));
        let page = consent_page(app.clone(), &idp, &authorize_uri(&own)).await;
        assert!(page.contains(OLD), "{page}");
        assert!(!page.contains(NEW), "{page}");
        // A record with the mark and no secret is an ordinary app here too.
        st.store
            .put_client_for_tests("sfsapp_marked", marked_without_secret());
        let page = consent_page(app.clone(), &idp, &authorize_uri("sfsapp_marked")).await;
        assert!(page.contains(OLD) && !page.contains(NEW), "{page}");
    }

    /// "Added by hand" is the mark AND a stored secret, at every place of the
    /// sign-in: a record with the mark and no secret is an ordinary app at
    /// `/authorize` (PKCE required), at `/token` for a code (verifier
    /// required, a code without a challenge refused) and for a refresh
    /// token (it rotates).
    #[tokio::test]
    async fn a_mark_without_a_secret_is_an_ordinary_app_at_every_place() {
        let idp = mock_idp().await;
        let st = state_with(&idp);
        let app = router(st.clone());
        let cid = "sfsapp_marked";
        st.store.put_client_for_tests(cid, marked_without_secret());
        // /authorize: no challenge → refused, no sign-in starts.
        let (s, h, _) = send(app.clone(), get_req(&authorize_uri_no_pkce(cid), None)).await;
        assert_eq!(s, StatusCode::FOUND);
        let loc = h[header::LOCATION].to_str().unwrap();
        assert!(loc.starts_with(CB), "{loc}");
        assert_eq!(qp(loc, "error").as_deref(), Some("invalid_request"));
        assert!(loc.contains("code_challenge%20is%20required"), "{loc}");
        assert!(st.txns.lock().unwrap().is_empty(), "no sign-in started");
        // /token, a code with a challenge: the verifier is required.
        let code = code_via(app.clone(), &idp, &authorize_uri(cid)).await;
        let (s, v) = token_call(
            app.clone(),
            &format!("grant_type=authorization_code&code={code}&client_id={cid}"),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert_eq!(
            v["error_description"],
            "code and code_verifier are required"
        );
        let (s, v) = token_call(
            app.clone(),
            &format!("grant_type=authorization_code&code={code}&code_verifier={VERIFIER}&client_id={cid}"),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        // /token, a refresh token: it rotates, and the old one is used up.
        let rt = v["refresh_token"].as_str().unwrap().to_string();
        let (s, v) = token_call(
            app.clone(),
            &format!("grant_type=refresh_token&refresh_token={rt}&client_id={cid}"),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_ne!(v["refresh_token"], rt.as_str(), "rotated, not kept");
        let (s, _) = token_call(
            app.clone(),
            &format!("grant_type=refresh_token&refresh_token={rt}&client_id={cid}"),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "single use");
        // /token, a code that carries no challenge: refused, with or without
        // a verifier.
        for verifier in [String::new(), format!("&code_verifier={VERIFIER}")] {
            st.codes.lock().unwrap().insert(
                "planted-code".into(),
                IssuedCode {
                    client_id: cid.into(),
                    redirect_uri: CB.into(),
                    code_challenge: None,
                    identity: TokenIdentity {
                        pid: "idp".into(),
                        uiss: idp.base.clone(),
                        sub: "user-1".into(),
                        email: "me@example.com".into(),
                    },
                    epoch: st.store.epoch(),
                    created: Instant::now(),
                },
            );
            let (s, v) = token_call(
                app.clone(),
                &format!(
                    "grant_type=authorization_code&code=planted-code&client_id={cid}{verifier}"
                ),
                None,
            )
            .await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
            st.codes.lock().unwrap().clear();
        }
    }

    /// Another app added by hand, with its own secret, presents this app's
    /// kept refresh token at `/token`: refused, no access token for it, and
    /// the token is used up (as a token presented by another client is for
    /// every app).
    #[tokio::test]
    async fn another_app_by_hand_cannot_refresh_with_a_kept_token() {
        let idp = mock_idp().await;
        let st = state_with(&idp);
        let app = router(st.clone());
        let (a, secret_a) = st.store.create_manual_client("App A", CB).unwrap();
        let (b, secret_b) = st.store.create_manual_client("App B", CB).unwrap();
        let rt = manual_refresh_token(app.clone(), &idp, &a, &basic_auth(&a, &secret_a)).await;
        let refresh = format!("grant_type=refresh_token&refresh_token={rt}");
        let (s, v) = token_call(app.clone(), &refresh, Some(&basic_auth(&b, &secret_b))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
        assert_eq!(v["error"], "invalid_grant");
        assert!(v.get("access_token").is_none(), "B gets nothing: {v}");
        assert!(v.get("refresh_token").is_none());
        // A's token was used up by that attempt.
        let (s, v) = token_call(app.clone(), &refresh, Some(&basic_auth(&a, &secret_a))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
        assert_eq!(st.store.stats().1, 0);
        // A signs in again.
        let rt = manual_refresh_token(app.clone(), &idp, &a, &basic_auth(&a, &secret_a)).await;
        let (s, _) = token_call(
            app.clone(),
            &format!("grant_type=refresh_token&refresh_token={rt}"),
            Some(&basic_auth(&a, &secret_a)),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
    }

    /// An empty `code_challenge=`, or a `code_challenge_method` with no
    /// challenge, from an app added by hand counts as no PKCE: the code is
    /// issued without one, redeemed without a verifier, and refused when a
    /// verifier is sent anyway. A self-registered app is refused for the same
    /// requests.
    #[tokio::test]
    async fn an_empty_or_half_pkce_request_counts_as_none_for_an_app_by_hand() {
        let idp = mock_idp().await;
        let st = state_with(&idp);
        let app = router(st.clone());
        let (cid, secret) = st.store.create_manual_client("Hand App", CB).unwrap();
        let basic = basic_auth(&cid, &secret);
        let (own, _) = register_client(app.clone(), "none").await;
        for extra in [
            "&code_challenge=",
            "&code_challenge_method=S256",
            "&code_challenge=&code_challenge_method=S256",
        ] {
            let uri = format!("{}{extra}", authorize_uri_no_pkce(&cid));
            // A verifier for a code that was never bound to one: no downgrade.
            let code = code_via(app.clone(), &idp, &uri).await;
            let (s, v) = token_call(
                app.clone(),
                &format!("grant_type=authorization_code&code={code}&code_verifier={VERIFIER}"),
                Some(&basic),
            )
            .await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "{extra}: {v}");
            assert_eq!(v["error"], "invalid_grant");
            assert_eq!(
                v["error_description"],
                "this code was issued without a PKCE challenge, so no code_verifier is expected"
            );
            // Without a verifier it is redeemed.
            let code = code_via(app.clone(), &idp, &uri).await;
            let (s, v) = token_call(
                app.clone(),
                &format!("grant_type=authorization_code&code={code}"),
                Some(&basic),
            )
            .await;
            assert_eq!(s, StatusCode::OK, "{extra}: {v}");
            // A self-registered app is refused at /authorize.
            let uri = format!("{}{extra}", authorize_uri_no_pkce(&own));
            let (s, h, _) = send(app.clone(), get_req(&uri, None)).await;
            assert_eq!(s, StatusCode::FOUND);
            let loc = h[header::LOCATION].to_str().unwrap();
            assert_eq!(
                qp(loc, "error").as_deref(),
                Some("invalid_request"),
                "{loc}"
            );
            assert!(loc.contains("code_challenge%20is%20required"), "{loc}");
        }
    }

    /// The word `Basic` at `/token` is read in any letter case (one space
    /// follows it, as before); a right secret works and a wrong one is
    /// refused in every spelling; the word `Bearer` for a signed-in token is
    /// read the same way.
    #[tokio::test]
    async fn basic_and_bearer_are_read_in_any_letter_case() {
        let idp = mock_idp().await;
        let st = state_with(&idp);
        let app = router(st.clone());
        let (cid, secret) = st.store.create_manual_client("Hand App", CB).unwrap();
        let rt = manual_refresh_token(app.clone(), &idp, &cid, &basic_auth(&cid, &secret)).await;
        let refresh = format!("grant_type=refresh_token&refresh_token={rt}");
        let (good, bad) = (basic_auth(&cid, &secret), basic_auth(&cid, "wrong"));
        let mut access = Vec::new();
        for word in ["Basic", "basic", "BASIC", "bAsIc"] {
            let (s, _, body) = send(
                app.clone(),
                post_form_authorization("/token", &refresh, &format!("{word} {good}")),
            )
            .await;
            assert_eq!(s, StatusCode::OK, "{word}: {body}");
            let v: Value = serde_json::from_str(&body).unwrap();
            access.push(v["access_token"].as_str().unwrap().to_string());
            let (s, _, body) = send(
                app.clone(),
                post_form_authorization("/token", &refresh, &format!("{word} {bad}")),
            )
            .await;
            assert_eq!(s, StatusCode::UNAUTHORIZED, "{word} with a wrong secret");
            assert!(body.contains("client authentication failed"), "{body}");
        }
        // Not the scheme: another word, or no space after it.
        for header_value in [
            format!("Basicx {good}"),
            format!("Basic{good}"),
            good.clone(),
        ] {
            let (s, _, _) = send(
                app.clone(),
                post_form_authorization("/token", &refresh, &header_value),
            )
            .await;
            assert_eq!(s, StatusCode::UNAUTHORIZED, "{header_value}");
        }
        // A signed-in token, with the scheme word in any letter case.
        let token = &access[0];
        for word in ["Bearer", "bearer", "BEARER", "bEaReR"] {
            assert!(st.check_bearer(Some(&format!("{word} {token}"))), "{word}");
            assert!(
                !st.check_bearer(Some(&format!("{word} {token}x"))),
                "{word} with a wrong token"
            );
        }
        for not_the_scheme in [
            format!("Bearer{token}"),
            format!("Bearerx {token}"),
            format!("Basic {token}"),
            token.to_string(),
        ] {
            assert!(!st.check_bearer(Some(&not_the_scheme)), "{not_the_scheme}");
        }
        assert!(!st.check_bearer(None));
    }
}
