//! The LIVE OAuth access policy: which redirect URIs (apps) and which
//! identities (people) are allowed, which running providers are blocked —
//! plus the dashboard queues: app requests (one-click approval of
//! unambiguous redirect URIs), recent turned-away sign-ins (INFORMATIONAL
//! only — a queue row can never grant access), and one-time invite codes
//! (opened as a link in the browser that should be allowed — the only way a
//! person is admitted from a sign-in attempt).
//!
//! Changes apply immediately (no restart): `writer::SettingsWriter` writes the
//! sidecar FIRST, then calls `Policy::replace`. Shared via `Arc` by the
//! auto-approve router, `FullState` and the control plane.
//!
//! Nothing here names any AI client or sign-in vendor: an app is allowed by
//! the exact redirect URI the operator approved (or by the loopback flag), a
//! person by `identity_matches` — the ONLY place identity is decided.

use std::collections::HashMap;
use std::sync::{Mutex, RwLock};

use crate::oauth::providers::{
    email_shape_ok, issuer_host, normalize_email, provider_id_ok, sanitize, VerifiedIdentity,
};
use crate::state::{IdentityEntry, OAuthSettings};

/// Max accepted redirect URI length (bounds per-code memory).
pub const MAX_REDIRECT_URI_LEN: usize = 512;
/// Request-queue capacity (each queue). The people queue evicts its
/// least-recently-seen entry; the APP queue never evicts (F2) — a new request
/// that does not fit is counted in `apps_hidden` instead.
pub const MAX_REQUESTS: usize = 20;
/// An app request disappears this long after it was last seen (F2).
pub const APP_REQUEST_TTL_SECS: i64 = 3600;
/// Caps on the live lists (operator-written, but bounded anyway).
pub const MAX_ALLOWED_REDIRECT_URIS: usize = 100;
pub const MAX_IDENTITIES: usize = 500;
/// Self-reported client name shown in the app-requests queue.
const MAX_CLIENT_NAME: usize = 40;
/// Invite codes: alphabet without look-alikes (no I, L, O, U, 0, 1).
const INVITE_ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTVWXYZ23456789";
pub const INVITE_LEN: usize = 10;
pub const INVITE_TTL_SECS: i64 = 600;
pub const MAX_INVITES: usize = 5;
/// Prefixes of private-use schemes that are OS/browser handlers.
const DENIED_SCHEME_PREFIXES: &[&str] = &["ms-"];

/// Schemes that may never be allowlisted as a "private-use" app scheme.
const DENIED_SCHEMES: &[&str] = &[
    "http",
    "https",
    "javascript",
    "data",
    "file",
    "vbscript",
    "blob",
    "about",
    "ftp",
    "ws",
    "wss",
    "mailto",
    "tel",
    // Browser / OS handlers that open a web URL (F6).
    "microsoft-edge",
    "microsoft-edge-holographic",
    "googlechrome",
    "googlechromes",
    "firefox",
    "firefox-focus",
    "opera",
    "brave",
    "vivaldi",
    "x-safari-http",
    "x-safari-https",
    "intent",
    "android-app",
    "itms",
    "itms-apps",
    "itms-services",
    "shortcuts",
    "x-web-search",
    "search-ms",
];

/// The live lists.
#[derive(Clone, Debug, PartialEq)]
pub struct PolicyData {
    pub allow_loopback_redirects: bool,
    pub allowed_redirect_uris: Vec<String>,
    pub identities: Vec<IdentityEntry>,
}

impl Default for PolicyData {
    fn default() -> Self {
        Self {
            allow_loopback_redirects: true,
            allowed_redirect_uris: Vec::new(),
            identities: Vec::new(),
        }
    }
}

impl PolicyData {
    /// The live lists of `s`, with any invalid entry DROPPED (logged) — defence
    /// in depth: nothing that fails validation can ever grant access.
    pub fn from_settings(s: &OAuthSettings) -> Self {
        let mut uris = Vec::new();
        for u in &s.allowed_redirect_uris {
            match allowlist_eligible(u) {
                Ok(()) if !uris.contains(u) => uris.push(u.clone()),
                Ok(()) => {}
                Err(e) => tracing::error!(target: "oauth", "ignoring allowed redirect URI: {e}"),
            }
        }
        let mut identities: Vec<IdentityEntry> = Vec::new();
        for i in &s.identities {
            match validate_identity(i) {
                Ok(n) if !identities.iter().any(|x| same_identity(x, &n)) => identities.push(n),
                Ok(_) => {}
                Err(e) => tracing::error!(target: "oauth", "ignoring identity entry: {e}"),
            }
        }
        uris.truncate(MAX_ALLOWED_REDIRECT_URIS);
        identities.truncate(MAX_IDENTITIES);
        Self {
            allow_loopback_redirects: s.allow_loopback_redirects,
            allowed_redirect_uris: uris,
            identities,
        }
    }
}

/// A sign-in to decide on: from a fresh `VerifiedIdentity`, or re-derived from
/// a token / refresh record (whose `email` is only ever a VERIFIED email).
#[derive(Clone, Copy, Debug)]
pub struct SignIn<'a> {
    pub provider: &'a str,
    /// The provider's FIXED configured issuer (oidc: the configured issuer;
    /// github: `base_url`). `None` = unknown → email entries never match.
    pub provider_issuer: Option<&'a str>,
    pub issuer: &'a str,
    pub subject: &'a str,
    pub email: Option<&'a str>,
    pub email_verified: bool,
}

impl<'a> SignIn<'a> {
    pub fn from_verified(
        provider: &'a str,
        provider_issuer: &'a str,
        v: &'a VerifiedIdentity,
    ) -> Self {
        Self {
            provider,
            provider_issuer: Some(provider_issuer),
            issuer: &v.issuer,
            subject: &v.subject,
            email: v.email.as_deref(),
            email_verified: v.email_verified,
        }
    }

    /// From stored claims: `email` is the verified email or "".
    pub fn from_stored(
        provider: &'a str,
        provider_issuer: &'a str,
        issuer: &'a str,
        subject: &'a str,
        email: &'a str,
    ) -> Self {
        Self {
            provider,
            provider_issuer: Some(provider_issuer),
            issuer,
            subject,
            email: (!email.is_empty()).then_some(email),
            email_verified: !email.is_empty(),
        }
    }
}

fn same_issuer(a: &str, b: &str) -> bool {
    let n = |s: &str| s.trim().trim_end_matches('/').to_string();
    !a.trim().is_empty() && n(a) == n(b)
}

/// THE identity rule:
/// `entry.provider == provider AND ( pinned (issuer, subject) equal
///  OR (entry.email == sign-in email AND the email is provider-verified AND
///      the sign-in's issuer IS the provider's fixed configured issuer) )`.
/// The last clause (F7) means a tenant-templated provider (per-tenant
/// issuers) never matches by email, and a grant minted under a different
/// issuer stops matching when the provider is re-pointed.
pub fn identity_matches(entry: &IdentityEntry, si: &SignIn) -> bool {
    if entry.provider.is_empty() || entry.provider != si.provider {
        return false;
    }
    let pinned = match (&entry.issuer, &entry.subject) {
        (Some(i), Some(s)) => !i.is_empty() && !s.is_empty() && i == si.issuer && s == si.subject,
        _ => false,
    };
    let by_email = match (&entry.email, si.email) {
        (Some(e), Some(se)) => {
            si.email_verified
                && !e.is_empty()
                && email_shape_ok(se)
                && *e == se.to_ascii_lowercase()
                && si
                    .provider_issuer
                    .is_some_and(|pi| same_issuer(pi, si.issuer))
        }
        _ => false,
    };
    pinned || by_email
}

/// Validate + normalise an identity entry: provider slug, and EITHER
/// (issuer AND subject) OR an ASCII email — never both, never neither.
pub fn validate_identity(e: &IdentityEntry) -> Result<IdentityEntry, String> {
    let provider = e.provider.trim().to_string();
    if !provider_id_ok(&provider) {
        return Err("identity: provider must be a provider id".into());
    }
    let clean = |o: &Option<String>| {
        o.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
    };
    let (issuer, subject, email) = (clean(&e.issuer), clean(&e.subject), clean(&e.email));
    let label = sanitize(e.label.trim(), 100).trim().to_string();
    // Provenance (N3.7): kept only when well-formed.
    let added_at = e.added_at.filter(|t| *t > 0);
    let via = e
        .via
        .as_deref()
        .filter(|v| crate::state::IDENTITY_VIA.contains(v))
        .map(String::from);
    let graphic = |s: &str| s.len() <= 512 && s.bytes().all(|b| b.is_ascii_graphic());
    match (issuer, subject, email) {
        (Some(i), Some(s), None) if graphic(&i) && graphic(&s) => Ok(IdentityEntry {
            provider,
            issuer: Some(i),
            subject: Some(s),
            email: None,
            label,
            added_at,
            via,
        }),
        (None, None, Some(m)) => match normalize_email(&m) {
            Some(m) => Ok(IdentityEntry {
                label: if label.is_empty() { m.clone() } else { label },
                provider,
                issuer: None,
                subject: None,
                email: Some(m),
                added_at,
                via,
            }),
            None => Err("identity: email must be an ASCII address like name@example.com".into()),
        },
        _ => Err(
            "identity: give EITHER issuer + subject (pinned) OR an email, not both or neither"
                .into(),
        ),
    }
}

/// Same identity (ignoring the label).
pub fn same_identity(a: &IdentityEntry, b: &IdentityEntry) -> bool {
    a.provider == b.provider && a.issuer == b.issuer && a.subject == b.subject && a.email == b.email
}

/// Add a (validated) identity to staged settings unless an equal one is
/// already there; bounded by `MAX_IDENTITIES`.
pub fn add_identity(s: &mut OAuthSettings, entry: IdentityEntry) -> Result<(), String> {
    if s.identities
        .iter()
        .any(|e| validate_identity(e).is_ok_and(|n| same_identity(&n, &entry)))
    {
        return Ok(());
    }
    if s.identities.len() >= MAX_IDENTITIES {
        return Err(format!("at most {MAX_IDENTITIES} identities"));
    }
    s.identities.push(entry);
    Ok(())
}

/// Stable, opaque dashboard key for an identity entry (derived from its
/// content, so it survives restarts; reveals nothing usable).
pub fn identity_key(e: &IdentityEntry) -> String {
    let material = serde_json::json!([e.provider, e.issuer, e.subject, e.email]).to_string();
    super::store::sha256_hex(&material)[..20].to_string()
}

// ── Redirect URIs ──

/// Rule 1 (global character policy): non-empty, bounded, printable ASCII only,
/// and none of the characters that change how a URL's authority is parsed —
/// `@` (userinfo: the real host follows it, e.g. `http://localhost:@evil.com`),
/// `\` (browsers treat it as `/`), `%` (encoded variants), `#` (fragment).
pub fn redirect_chars_ok(uri: &str) -> bool {
    !uri.is_empty()
        && uri.len() <= MAX_REDIRECT_URI_LEN
        && uri.bytes().all(|b| b.is_ascii_graphic())
        && !uri.contains(['@', '\\', '%', '#'])
}

/// Rule 2: `http://<loopback>[:<port>][/<path>]` where the authority is EXACTLY
/// a loopback host plus an optional numeric port (RFC 8252 §7.3), so
/// `http://localhost.evil.com`, `http://127.0.0.1.evil.com` and
/// `http://localhost@evil.com` are rejected.
pub fn is_loopback_redirect(uri: &str) -> bool {
    if !redirect_chars_ok(uri) {
        return false;
    }
    let Some(rest) = uri.strip_prefix("http://") else {
        return false;
    };
    let authority = &rest[..rest.find('/').unwrap_or(rest.len())];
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
    matches!(host, "127.0.0.1" | "localhost" | "[::1]")
}

/// Is `uri` an acceptable redirect target under `policy`?
/// 1. character policy; 2. loopback (only if allowed); 3. EXACT allowlist match.
pub fn redirect_uri_allowed(uri: &str, policy: &PolicyData) -> bool {
    if !redirect_chars_ok(uri) {
        return false;
    }
    if is_loopback_redirect(uri) {
        return policy.allow_loopback_redirects;
    }
    policy.allowed_redirect_uris.iter().any(|u| u == uri)
}

/// May `uri` be put ON the allowlist? `https://host[:port][/path][?query]`
/// (host `[a-z0-9.-]`), or a private-use scheme for native apps
/// (`[a-z][a-z0-9+.-]{1,31}:…`, not a denied scheme) — always subject to the
/// character policy. No wildcards, no prefixes.
pub fn allowlist_eligible(uri: &str) -> Result<(), String> {
    if !redirect_chars_ok(uri) {
        return Err(format!(
            "redirect URI must be 1-{MAX_REDIRECT_URI_LEN} printable ASCII characters without @ \\ % #"
        ));
    }
    if let Some(rest) = uri.strip_prefix("https://") {
        let authority = &rest[..rest.find(['/', '?']).unwrap_or(rest.len())];
        let host = match authority.split_once(':') {
            Some((h, port)) => {
                if port.is_empty()
                    || !port.bytes().all(|b| b.is_ascii_digit())
                    || port.parse::<u16>().map_or(true, |n| n == 0)
                {
                    return Err("https redirect URI has an invalid port".into());
                }
                h
            }
            None => authority,
        };
        let host_ok = !host.is_empty()
            && host.len() <= 253
            && !host.starts_with(['.', '-'])
            && !host.ends_with('-')
            && !host.contains("..")
            && host
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-');
        return if host_ok {
            Ok(())
        } else {
            Err("https redirect URI host must be lowercase letters, digits, '.' and '-'".into())
        };
    }
    let Some((scheme, rest)) = uri.split_once(':') else {
        return Err(
            "redirect URI must be https://… or an app scheme like com.example.app:/cb".into(),
        );
    };
    let scheme_ok = (2..=32).contains(&scheme.len())
        && scheme.as_bytes()[0].is_ascii_lowercase()
        && scheme.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'+' | b'.' | b'-')
        });
    if !scheme_ok {
        return Err(
            "redirect URI scheme must be https or a private-use scheme ([a-z][a-z0-9+.-]{1,31})"
                .into(),
        );
    }
    if DENIED_SCHEMES.contains(&scheme)
        || DENIED_SCHEME_PREFIXES.iter().any(|p| scheme.starts_with(p))
    {
        return Err(format!(
            "the '{scheme}:' scheme cannot be allowed (it is a browser/system handler or a web scheme; use https://…)"
        ));
    }
    if rest.is_empty() {
        return Err("redirect URI has nothing after the scheme".into());
    }
    // A private-use URI that smuggles a web address could open it (F6).
    let lower = rest.to_ascii_lowercase();
    if lower.contains("http:") || lower.contains("https:") {
        return Err("an app-scheme redirect URI may not contain a web address".into());
    }
    Ok(())
}

/// A private-use scheme WITHOUT a dot (not reverse-DNS style, RFC 8252 §7.1):
/// ambiguous, so it is never one-click approvable and needs `manual`.
pub fn is_dotless_private_scheme(uri: &str) -> bool {
    !uri.starts_with("https://")
        && !uri.starts_with("http://")
        && uri.split_once(':').is_some_and(|(s, _)| !s.contains('.'))
}

/// Recorded in the app-requests queue / approvable with one click: eligible
/// AND unambiguous (`https://…`, or a dotted private-use scheme).
pub fn one_click_eligible(uri: &str) -> bool {
    allowlist_eligible(uri).is_ok() && !is_dotless_private_scheme(uri)
}

/// "Who receives the code", for humans: the host[:port] of an `https://` URI,
/// the FULL URI for anything else (an app scheme can't hide a destination).
pub fn redirect_target(uri: &str) -> String {
    if let Some(rest) = uri.strip_prefix("https://") {
        return rest[..rest.find(['/', '?']).unwrap_or(rest.len())].to_string();
    }
    uri.to_string()
}

// ── Invites ──

/// A one-time invite (in memory only; a restart clears them). Life cycle:
/// unclaimed → CLAIMED by one browser (opening `/authorize?invite=…` stores
/// the SHA-256 of that browser's invite-cookie binder) → CONSUMED by exactly
/// one admission (removed). Expiry or revocation removes it at any stage.
#[derive(Clone, Debug, PartialEq)]
pub struct Invite {
    /// 10 characters of `INVITE_ALPHABET` (no separator).
    pub code: String,
    pub label: String,
    pub expires_at: i64,
    /// SHA-256 hex of the claiming browser's invite-cookie binder.
    pub claimed_by: Option<String>,
}

/// Outcome of opening an invite link / typing a code.
#[derive(Debug, PartialEq)]
pub enum Claim {
    /// Claimed for this browser. `new_binder` = the cookie value to set (None
    /// when this browser had already claimed it).
    Claimed {
        new_binder: Option<String>,
        expires_at: i64,
    },
    /// A valid invite, but another browser claimed it.
    ClaimedElsewhere,
    /// Unknown, malformed, expired or revoked.
    Invalid,
}

/// What a GET of an invite link shows (nothing is changed).
#[derive(Debug, PartialEq)]
pub enum Peek {
    /// Valid and unclaimed — offer the "Use this invite in this browser?" POST.
    Unclaimed,
    /// Already claimed by this browser.
    ClaimedHere,
    /// Claimed by another browser.
    ClaimedElsewhere,
    /// Unknown, malformed, expired or revoked.
    Invalid,
}

impl Invite {
    /// As shown to people: `XXXXX-XXXXX`.
    pub fn display_code(&self) -> String {
        format_invite(&self.code)
    }
}

pub fn format_invite(code: &str) -> String {
    let (a, b) = code.split_at(code.len().min(INVITE_LEN / 2));
    format!("{a}-{b}")
}

/// Normalise typed input: uppercase, strip spaces and `-`. `None` unless the
/// result is exactly a well-formed code.
pub fn normalize_invite(typed: &str) -> Option<String> {
    let s: String = typed
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    (s.len() == INVITE_LEN && s.bytes().all(|b| INVITE_ALPHABET.contains(&b))).then_some(s)
}

/// Index of the live invite matching `typed` (normalised), compared in
/// CONSTANT TIME against every invite (no early exit; malformed input walks
/// the list against a dummy).
fn find_invite(list: &[Invite], typed: &str) -> Option<usize> {
    let code = normalize_invite(typed);
    let probe = code.clone().unwrap_or_else(|| "-".repeat(INVITE_LEN));
    let mut hit: Option<usize> = None;
    for (n, i) in list.iter().enumerate() {
        if super::store::ct_eq(i.code.as_bytes(), probe.as_bytes()) {
            hit = Some(n);
        }
    }
    code.and(hit)
}

/// Constant-time "is `h` one of `hashes`" (no early exit).
fn hashes_contain(hashes: &[String], h: &str) -> bool {
    hashes.iter().fold(false, |acc, x| {
        super::store::ct_eq(x.as_bytes(), h.as_bytes()) | acc
    })
}

fn new_invite_code() -> String {
    use rand::Rng as _;
    let mut rng = rand::rng();
    (0..INVITE_LEN)
        .map(|_| INVITE_ALPHABET[rng.random_range(0..INVITE_ALPHABET.len())] as char)
        .collect()
}

// ── Requests queues ──

/// An app whose redirect URI was refused (but could be allowed with one click).
#[derive(Clone, Debug, PartialEq)]
pub struct AppRequest {
    pub redirect_uri: String,
    /// `redirect_target` (host for https, else the full URI).
    pub target: String,
    /// Human label for the row (same rule as `target`).
    pub display: String,
    /// Always true for recorded rows (only unambiguous URIs are recorded).
    pub one_click: bool,
    /// Self-reported by the registering client — sanitised, ≤40 chars.
    pub client_name: String,
    pub first_seen: i64,
    pub last_seen: i64,
    pub count: u64,
}

/// A recent sign-in attempt that was TURNED AWAY (verified upstream, not on
/// the list). Informational only: nothing here can grant access.
#[derive(Clone, Debug, PartialEq)]
pub struct PersonRequest {
    /// Opaque random id (the dashboard's handle, for `dismiss_person`).
    pub reference: String,
    pub provider: String,
    /// Internal (dedupe) — never returned by the control plane.
    pub issuer: String,
    /// Internal (dedupe) — never returned by the control plane.
    pub subject: String,
    /// Host of the upstream issuer (shows the tenant for multi-tenant issuers).
    pub issuer_host: String,
    /// Provider-VERIFIED email only.
    pub email: Option<String>,
    pub verified: bool,
    /// Honest display (verified email or neutral account form).
    pub display: String,
    pub first_seen: i64,
    pub last_seen: i64,
    pub count: u64,
}

/// The app-request queue: rows are never pushed out by newer ones; a new,
/// different request arriving while the list is full is only COUNTED
/// (`hidden`, saturating). Rows expire `APP_REQUEST_TTL_SECS` after
/// `last_seen` (pruned on every read and insert).
#[derive(Default)]
struct AppQueue {
    rows: Vec<AppRequest>,
    hidden: u64,
}

impl AppQueue {
    fn prune(&mut self, now: i64) {
        self.rows
            .retain(|a| now.saturating_sub(a.last_seen) < APP_REQUEST_TTL_SECS);
    }
}

/// The live policy + queues + invites + blocked providers.
pub struct Policy {
    data: RwLock<PolicyData>,
    apps: Mutex<AppQueue>,
    people: Mutex<Vec<PersonRequest>>,
    invites: Mutex<Vec<Invite>>,
    /// Running providers whose staged entry is missing, disabled or changed
    /// (id ↦ reason): denied IMMEDIATELY everywhere until the staged entry
    /// matches the running one again or the server restarts.
    blocked: RwLock<HashMap<String, &'static str>>,
}

impl Default for Policy {
    fn default() -> Self {
        Self::new(PolicyData::default())
    }
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// Insert-or-bump with LRU eviction at `MAX_REQUESTS`.
fn upsert<T>(
    list: &mut Vec<T>,
    is_same: impl Fn(&T) -> bool,
    bump: impl FnOnce(&mut T),
    create: impl FnOnce() -> T,
    last_seen: impl Fn(&T) -> i64,
) {
    if let Some(x) = list.iter_mut().find(|x| is_same(x)) {
        bump(x);
        return;
    }
    while list.len() >= MAX_REQUESTS {
        let Some(oldest) = list
            .iter()
            .enumerate()
            .min_by_key(|(_, x)| last_seen(x))
            .map(|(i, _)| i)
        else {
            break;
        };
        list.remove(oldest);
    }
    list.push(create());
}

impl Policy {
    pub fn new(data: PolicyData) -> Self {
        Self {
            data: RwLock::new(data),
            apps: Mutex::new(AppQueue::default()),
            people: Mutex::new(Vec::new()),
            invites: Mutex::new(Vec::new()),
            blocked: RwLock::new(HashMap::new()),
        }
    }

    pub fn from_settings(s: &OAuthSettings) -> Self {
        Self::new(PolicyData::from_settings(s))
    }

    pub fn snapshot(&self) -> PolicyData {
        self.data.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Replace the live lists (after the sidecar write succeeded). Approved
    /// apps leave the app queue; turned-away rows that are now pinned leave
    /// the people list.
    pub fn replace(&self, data: PolicyData) {
        self.apps
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .rows
            .retain(|a| !data.allowed_redirect_uris.contains(&a.redirect_uri));
        self.people
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|p| {
                let si = SignIn {
                    provider: &p.provider,
                    provider_issuer: None,
                    issuer: &p.issuer,
                    subject: &p.subject,
                    email: None,
                    email_verified: false,
                };
                !data.identities.iter().any(|e| identity_matches(e, &si))
            });
        *self.data.write().unwrap_or_else(|e| e.into_inner()) = data;
    }

    // ── Blocked providers (F7) ──

    pub fn set_blocked(&self, ids: HashMap<String, &'static str>) {
        *self.blocked.write().unwrap_or_else(|e| e.into_inner()) = ids;
    }

    pub fn is_blocked(&self, provider: &str) -> bool {
        self.blocked_reason(provider).is_some()
    }

    /// `"turned off"` | `"removed"` | `"changed — restart to apply"`.
    pub fn blocked_reason(&self, provider: &str) -> Option<&'static str> {
        self.blocked
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(provider)
            .copied()
    }

    // ── Invites (F1) ──

    fn live_invites(list: &mut Vec<Invite>) {
        let t = now();
        list.retain(|i| i.expires_at > t);
    }

    /// Mint a one-time code (10 min). At most `MAX_INVITES` active: creating
    /// one more drops the oldest.
    pub fn create_invite(&self, label: &str) -> Invite {
        let mut list = self.invites.lock().unwrap_or_else(|e| e.into_inner());
        Self::live_invites(&mut list);
        while list.len() >= MAX_INVITES {
            let oldest = list
                .iter()
                .enumerate()
                .min_by_key(|(_, i)| i.expires_at)
                .map(|(n, _)| n)
                .unwrap_or(0);
            list.remove(oldest);
        }
        let inv = Invite {
            code: new_invite_code(),
            label: sanitize(label.trim(), 100).trim().to_string(),
            expires_at: now() + INVITE_TTL_SECS,
            claimed_by: None,
        };
        list.push(inv.clone());
        inv
    }

    /// Active invites (expired ones are dropped).
    pub fn invites(&self) -> Vec<Invite> {
        let mut list = self.invites.lock().unwrap_or_else(|e| e.into_inner());
        Self::live_invites(&mut list);
        list.clone()
    }

    /// Revoke by code (any formatting). Returns whether one was active.
    pub fn revoke_invite(&self, typed: &str) -> bool {
        let Some(code) = normalize_invite(typed) else {
            return false;
        };
        let mut list = self.invites.lock().unwrap_or_else(|e| e.into_inner());
        Self::live_invites(&mut list);
        let before = list.len();
        list.retain(|i| i.code != code);
        list.len() != before
    }

    /// Open an invite in a browser (N3): the typed code is normalised and
    /// compared in CONSTANT TIME against EVERY active invite (no early exit;
    /// malformed input walks the list against a dummy). No attempt counter
    /// (it would let anyone burn the operator's invites).
    /// `browser_hashes` = SHA-256 of every invite-cookie binder this browser
    /// sent. Unclaimed → claimed for this browser (a fresh binder is
    /// returned for the cookie); claimed by this browser → idempotent;
    /// claimed by another browser → refused.
    pub fn claim_invite(&self, typed: &str, browser_hashes: &[String]) -> Claim {
        let mut list = self.invites.lock().unwrap_or_else(|e| e.into_inner());
        Self::live_invites(&mut list);
        let Some(n) = find_invite(&list, typed) else {
            return Claim::Invalid;
        };
        let inv = &mut list[n];
        match &inv.claimed_by {
            Some(h) => {
                if hashes_contain(browser_hashes, h) {
                    Claim::Claimed {
                        new_binder: None,
                        expires_at: inv.expires_at,
                    }
                } else {
                    Claim::ClaimedElsewhere
                }
            }
            None => {
                let binder = super::random_token();
                inv.claimed_by = Some(super::store::sha256_hex(&binder));
                Claim::Claimed {
                    new_binder: Some(binder),
                    expires_at: inv.expires_at,
                }
            }
        }
    }

    /// What opening `typed` WOULD do in a browser with `browser_hashes` —
    /// WITHOUT changing anything (R2: a GET of the link, e.g. by a link
    /// scanner, never claims; claiming is the POST `claim_invite`).
    pub fn peek_invite(&self, typed: &str, browser_hashes: &[String]) -> Peek {
        let mut list = self.invites.lock().unwrap_or_else(|e| e.into_inner());
        Self::live_invites(&mut list);
        let Some(n) = find_invite(&list, typed) else {
            return Peek::Invalid;
        };
        match &list[n].claimed_by {
            None => Peek::Unclaimed,
            Some(h) if hashes_contain(browser_hashes, h) => Peek::ClaimedHere,
            Some(_) => Peek::ClaimedElsewhere,
        }
    }

    /// R1.3: drop (remove) every live invite claimed by THIS browser (its
    /// cookie binders' hashes, constant-time) — used when an already-allowed
    /// account signs in there, so the invite is not left armed for the next
    /// account. Only the claiming browser can do this. Returns the dropped
    /// invites.
    pub fn drop_claimed_invites(&self, browser_hashes: &[String]) -> Vec<Invite> {
        if browser_hashes.is_empty() {
            return Vec::new();
        }
        let mut list = self.invites.lock().unwrap_or_else(|e| e.into_inner());
        Self::live_invites(&mut list);
        let (dropped, kept): (Vec<Invite>, Vec<Invite>) = list.drain(..).partition(|i| {
            i.claimed_by
                .as_ref()
                .is_some_and(|h| hashes_contain(browser_hashes, h))
        });
        *list = kept;
        dropped
    }

    /// The live invite this browser has claimed (by its cookie binders'
    /// hashes, constant-time), if any. Does not consume it.
    pub fn claimed_invite(&self, browser_hashes: &[String]) -> Option<Invite> {
        if browser_hashes.is_empty() {
            return None;
        }
        let mut list = self.invites.lock().unwrap_or_else(|e| e.into_inner());
        Self::live_invites(&mut list);
        let mut found = None;
        for i in list.iter() {
            if i.claimed_by
                .as_ref()
                .is_some_and(|h| hashes_contain(browser_hashes, h))
            {
                found = Some(i.clone());
            }
        }
        found
    }

    /// Tests only: move an invite's expiry.
    #[cfg(test)]
    pub(crate) fn set_invite_expiry_for_test(&self, code: &str, at: i64) {
        let mut list = self.invites.lock().unwrap_or_else(|e| e.into_inner());
        for i in list.iter_mut().filter(|i| i.code == code) {
            i.expires_at = at;
        }
    }

    /// Consume (remove) an invite by its exact code — the last step of an
    /// admission, AFTER the identity was saved. `false` if it is gone
    /// (expired / revoked meanwhile).
    pub fn consume_invite(&self, code: &str) -> bool {
        let mut list = self.invites.lock().unwrap_or_else(|e| e.into_inner());
        let before = list.len();
        list.retain(|i| i.code != code);
        list.len() != before
    }

    pub fn redirect_allowed(&self, uri: &str) -> bool {
        redirect_uri_allowed(uri, &self.data.read().unwrap_or_else(|e| e.into_inner()))
    }

    pub fn identity_allowed(&self, si: &SignIn) -> bool {
        self.data
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .identities
            .iter()
            .any(|e| identity_matches(e, si))
    }

    /// Record a refused redirect URI that could be approved with ONE click
    /// (`one_click_eligible`). Ineligible garbage and ambiguous dotless app
    /// schemes are NOT recorded. Returns whether it was recorded.
    pub fn record_app_request(&self, uri: &str, client_name: &str) -> bool {
        if !one_click_eligible(uri) {
            return false;
        }
        self.record_app_request_at(uri, client_name, now())
    }

    fn record_app_request_at(&self, uri: &str, client_name: &str, t: i64) -> bool {
        let name = sanitize(client_name.trim(), MAX_CLIENT_NAME);
        let mut q = self.apps.lock().unwrap_or_else(|e| e.into_inner());
        q.prune(t);
        if let Some(a) = q.rows.iter_mut().find(|a| a.redirect_uri == uri) {
            a.last_seen = t;
            a.count = a.count.saturating_add(1);
            if !name.is_empty() {
                a.client_name = name;
            }
            return true;
        }
        if q.rows.len() >= MAX_REQUESTS {
            // Never push out a row the operator may be about to approve.
            q.hidden = q.hidden.saturating_add(1);
            return false;
        }
        q.rows.push(AppRequest {
            redirect_uri: uri.to_string(),
            target: redirect_target(uri),
            display: redirect_target(uri),
            one_click: true,
            client_name: name,
            first_seen: t,
            last_seen: t,
            count: 1,
        });
        true
    }

    pub fn app_requests(&self) -> Vec<AppRequest> {
        let mut q = self.apps.lock().unwrap_or_else(|e| e.into_inner());
        q.prune(now());
        q.rows.clone()
    }

    /// How many new app requests were NOT listed because the list was full.
    pub fn apps_hidden(&self) -> u64 {
        self.apps.lock().unwrap_or_else(|e| e.into_inner()).hidden
    }

    /// Empty the app-request list and zero the hidden counter.
    pub fn clear_app_requests(&self) {
        let mut q = self.apps.lock().unwrap_or_else(|e| e.into_inner());
        q.rows.clear();
        q.hidden = 0;
    }

    /// Drop an app request. Returns whether one existed.
    pub fn dismiss_app(&self, uri: &str) -> bool {
        let mut q = self.apps.lock().unwrap_or_else(|e| e.into_inner());
        let before = q.rows.len();
        q.rows.retain(|a| a.redirect_uri != uri);
        q.rows.len() != before
    }

    /// Record a turned-away sign-in (deduped by provider + issuer + subject).
    /// Informational: only HONEST fields (verified email, neutral display,
    /// issuer host) are kept for display.
    pub fn record_person_request(&self, provider: &str, v: &VerifiedIdentity) {
        let t = now();
        let verified_email = v.email.clone().filter(|_| v.email_verified);
        let mut people = self.people.lock().unwrap_or_else(|e| e.into_inner());
        upsert(
            &mut people,
            |p| p.provider == provider && p.issuer == v.issuer && p.subject == v.subject,
            |p| {
                p.last_seen = t;
                p.count = p.count.saturating_add(1);
                p.email = verified_email.clone();
                p.verified = verified_email.is_some();
                p.display = v.display.clone();
            },
            || PersonRequest {
                reference: super::random_token(),
                provider: provider.to_string(),
                issuer: v.issuer.clone(),
                subject: v.subject.clone(),
                issuer_host: issuer_host(&v.issuer),
                verified: verified_email.is_some(),
                email: verified_email.clone(),
                display: v.display.clone(),
                first_seen: t,
                last_seen: t,
                count: 1,
            },
            |p| p.last_seen,
        );
    }

    pub fn people_requests(&self) -> Vec<PersonRequest> {
        self.people
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Drop a person request. Returns whether one existed.
    pub fn dismiss_person(&self, reference: &str) -> bool {
        let mut people = self.people.lock().unwrap_or_else(|e| e.into_inner());
        let before = people.len();
        people.retain(|p| p.reference != reference);
        people.len() != before
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pinned(provider: &str, iss: &str, sub: &str) -> IdentityEntry {
        IdentityEntry {
            provider: provider.into(),
            issuer: Some(iss.into()),
            subject: Some(sub.into()),
            ..Default::default()
        }
    }

    fn by_email(provider: &str, email: &str) -> IdentityEntry {
        IdentityEntry {
            provider: provider.into(),
            email: Some(email.into()),
            ..Default::default()
        }
    }

    fn si<'a>(
        provider: &'a str,
        iss: &'a str,
        sub: &'a str,
        email: Option<&'a str>,
        verified: bool,
    ) -> SignIn<'a> {
        SignIn {
            provider,
            provider_issuer: Some(iss),
            issuer: iss,
            subject: sub,
            email,
            email_verified: verified,
        }
    }

    /// The identity matching table: pinned vs email vs unverified email vs
    /// wrong provider.
    #[test]
    fn identity_matching_table() {
        let p = pinned("idp", "https://idp", "u1");
        let e = by_email("idp", "me@example.com");
        let cases: Vec<(&str, &IdentityEntry, SignIn, bool)> = vec![
            (
                "pinned exact",
                &p,
                si("idp", "https://idp", "u1", None, false),
                true,
            ),
            (
                "pinned other sub",
                &p,
                si("idp", "https://idp", "u2", None, false),
                false,
            ),
            (
                "pinned other issuer",
                &p,
                si("idp", "https://other", "u1", None, false),
                false,
            ),
            (
                "pinned wrong provider",
                &p,
                si("gh", "https://idp", "u1", None, false),
                false,
            ),
            (
                "pinned ignores email",
                &p,
                si("idp", "https://idp", "u9", Some("me@example.com"), true),
                false,
            ),
            (
                "email verified",
                &e,
                si("idp", "x", "any", Some("me@example.com"), true),
                true,
            ),
            (
                "email verified, case",
                &e,
                si("idp", "x", "any", Some("Me@Example.COM"), true),
                true,
            ),
            (
                "email UNverified",
                &e,
                si("idp", "x", "any", Some("me@example.com"), false),
                false,
            ),
            (
                "email wrong provider",
                &e,
                si("gh", "x", "any", Some("me@example.com"), true),
                false,
            ),
            (
                "email other",
                &e,
                si("idp", "x", "any", Some("you@example.com"), true),
                false,
            ),
            ("email none", &e, si("idp", "x", "any", None, true), false),
            (
                "email non-ascii lookalike",
                &e,
                si("idp", "x", "any", Some("m\u{212A}@example.com"), true),
                false,
            ),
        ];
        for (what, entry, s, want) in cases {
            assert_eq!(identity_matches(entry, &s), want, "{what}");
        }
        // Stored-claims form: a non-empty stored email counts as verified.
        let s = SignIn::from_stored("idp", "x", "x", "any", "me@example.com");
        assert!(identity_matches(&e, &s));
        let s = SignIn::from_stored("idp", "x", "x", "any", "");
        assert!(!identity_matches(&e, &s));
        // F7: an email entry matches ONLY when the sign-in's issuer is the
        // provider's fixed configured issuer (trailing '/' normalised). A
        // tenant-templated provider (per-tenant issuer) never matches; an
        // unknown provider issuer never matches; pinned entries are unaffected.
        let fixed = "https://login.example.net/common/v2.0";
        let tenant = "https://login.example.net/72f988bf-86f1-41af-91ab-2d7cd011db47/v2.0";
        let mut s = si("idp", tenant, "any", Some("me@example.com"), true);
        s.provider_issuer = Some(fixed);
        assert!(
            !identity_matches(&e, &s),
            "templated issuer never matches by email"
        );
        s.issuer = "https://login.example.net/common/v2.0/";
        assert!(identity_matches(&e, &s), "normalised fixed issuer matches");
        s.provider_issuer = None;
        assert!(!identity_matches(&e, &s), "unknown provider issuer");
        let s = SignIn::from_stored(
            "idp",
            "https://new-issuer",
            "https://idp",
            "u1",
            "me@example.com",
        );
        assert!(
            !identity_matches(&e, &s),
            "grant minted under another issuer stops matching"
        );
        assert!(
            identity_matches(&p, &s),
            "pinned entries don't depend on it"
        );
        // Degenerate entries never match.
        let empty = IdentityEntry {
            provider: "idp".into(),
            ..Default::default()
        };
        assert!(!identity_matches(&empty, &si("idp", "", "", None, false)));
    }

    #[test]
    fn identity_validation() {
        assert!(validate_identity(&pinned("idp", "https://idp", "u1")).is_ok());
        let n = validate_identity(&by_email("idp", " Me@Example.com ")).unwrap();
        assert_eq!(n.email.as_deref(), Some("me@example.com"));
        assert_eq!(n.label, "me@example.com");
        let mut both = pinned("idp", "https://idp", "u1");
        both.email = Some("me@example.com".into());
        assert!(validate_identity(&both).is_err(), "both forms");
        let neither = IdentityEntry {
            provider: "idp".into(),
            ..Default::default()
        };
        assert!(validate_identity(&neither).is_err());
        let half = IdentityEntry {
            provider: "idp".into(),
            issuer: Some("x".into()),
            ..Default::default()
        };
        assert!(validate_identity(&half).is_err(), "issuer without subject");
        assert!(validate_identity(&by_email("Bad Id", "me@example.com")).is_err());
        assert!(validate_identity(&by_email("idp", "\u{212A}ate@example.com")).is_err());
        assert!(validate_identity(&by_email("idp", "nope")).is_err());
        // Keys are stable and content-derived.
        assert_eq!(identity_key(&p_()), identity_key(&p_()));
        assert_ne!(
            identity_key(&p_()),
            identity_key(&by_email("idp", "me@example.com"))
        );
        fn p_() -> IdentityEntry {
            pinned("idp", "https://idp", "u1")
        }
    }

    #[test]
    fn redirect_uri_policy() {
        let mut pol = PolicyData {
            allow_loopback_redirects: true,
            allowed_redirect_uris: vec![
                "https://app.example.com/oauth/callback".into(),
                "com.example.app:/cb".into(),
            ],
            identities: vec![],
        };
        let allowed = |p: &PolicyData, u: &str| redirect_uri_allowed(u, p);
        assert!(allowed(&pol, "https://app.example.com/oauth/callback"));
        assert!(allowed(&pol, "com.example.app:/cb"));
        assert!(allowed(&pol, "http://127.0.0.1:33418/callback"));
        assert!(allowed(&pol, "http://localhost/cb"));
        assert!(allowed(&pol, "http://localhost:8080"));
        assert!(allowed(&pol, "http://[::1]:9/cb"));
        assert!(allowed(&pol, "http://127.0.0.1"));
        assert!(allowed(&pol, "http://localhost:65535/oauth/callback"));
        // Exact match only — no prefix, suffix, query, path tricks.
        for bad in [
            "https://evil.example.com/cb",
            "https://app.example.com/oauth/callback/../../evil",
            "https://app.example.com/oauth/callback?x=1",
            "https://app.example.com/oauth/callbackx",
            "https://app.example.com.evil.com/oauth/callback",
            "http://app.example.com/oauth/callback",
            "https://APP.example.com/oauth/callback",
            "com.example.app:/cb2",
            "myapp://cb",
            "https://app.example.com/oauth/callback#frag",
        ] {
            assert!(!allowed(&pol, bad), "{bad}");
        }
        // Loopback lookalikes / userinfo bypasses (security review).
        for bad in [
            "http://localhost.evil.com/cb",
            "http://127.0.0.1.evil.com/cb",
            "http://localhost@evil.com/cb",
            "http://localhost:@evil.com/cb",
            "http://127.0.0.1:8080@evil.com/",
            "http://[::1]:@evil.com/",
            "http://localhost:x@evil.com",
            "http://localhost/%40evil.com",
            "http://localhost\\@evil.com",
            "http://localhost\\evil.com",
            "http://localhost/ cb",
            "http://localhost/\ncb",
            "http://localhost/\u{1b}cb",
            "http://lоcalhost/cb", // Cyrillic 'о'
            "http://localhost:/cb",
            "http://localhost:123456/cb",
            "http://localhost:80:80/cb",
            "http://127.0.0.10/cb",
            "http://[::2]/cb",
            "http:///cb",
            "http://localhost?x@evil.com",
            "",
        ] {
            assert!(!allowed(&pol, bad), "{bad:?}");
        }
        assert!(!allowed(
            &pol,
            &format!("http://localhost/{}", "a".repeat(MAX_REDIRECT_URI_LEN))
        ));
        // Loopback flag off → loopback refused.
        pol.allow_loopback_redirects = false;
        assert!(!allowed(&pol, "http://127.0.0.1:33418/callback"));
        assert!(allowed(&pol, "https://app.example.com/oauth/callback"));
    }

    /// What may be put ON the allowlist (incl. private-use schemes + denylist).
    #[test]
    fn allowlist_eligibility_table() {
        for ok in [
            "https://app.example.com/cb",
            "https://app.example.com:8443/cb?tenant=1",
            "https://app.example.com",
            "https://10.0.0.1/cb",
            "com.example.app:/oauth2redirect",
            "myapp://callback",
            "vscode-x+y.z:/cb",
        ] {
            assert!(allowlist_eligible(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "https://",
            "https://App.example.com/cb",
            "https://app.example.com:/cb",
            "https://app.example.com:99999/cb",
            "https://app_x.example.com/cb",
            "https://.example.com/cb",
            "https://a..b/cb",
            "https://app.example.com/cb#x",
            "https://user@app.example.com/cb",
            "https://app.example.com/%2e",
            "https://app.example.com/a b",
            "http://app.example.com/cb",
            "http://127.0.0.1/cb",
            "javascript:alert(1)",
            "data:text/html,x",
            "file:/etc/passwd",
            "vbscript:x",
            "blob:x",
            "about:blank",
            "ftp://x",
            "ws://x",
            "wss://x",
            "mailto:a",
            "tel:1",
            "x:/cb",
            "1app:/cb",
            "My-App:/cb",
            "myapp:",
            "noscheme",
            "\u{0430}pp:/cb",
        ] {
            assert!(allowlist_eligible(bad).is_err(), "{bad:?}");
        }
        assert!(allowlist_eligible(&format!("{}:/cb", "a".repeat(33))).is_err());
        assert!(allowlist_eligible(&format!("{}:/cb", "a".repeat(32))).is_ok());
        assert_eq!(
            redirect_target("https://app.example.com:8443/cb?x"),
            "app.example.com:8443"
        );
        // F6: anything but https shows the FULL URI.
        assert_eq!(
            redirect_target("com.example.app:/cb"),
            "com.example.app:/cb"
        );
        assert_eq!(
            redirect_target("http://127.0.0.1:9/cb"),
            "http://127.0.0.1:9/cb"
        );
    }

    /// F6 (port of sr_os_handler_schemes_are_eligible_and_hide_the_web_host):
    /// browser/OS handler schemes and app URIs smuggling a web address are
    /// refused; dotless app schemes are never queued (manual only); the
    /// display never hides a destination.
    #[test]
    fn os_handler_schemes_refused_and_display_is_honest() {
        for u in [
            "microsoft-edge:https://attacker.example/cb",
            "ms-word:ofe|u|https://attacker.example/cb",
            "x-safari-https://attacker.example/cb",
            "googlechromes://attacker.example/cb",
            "microsoft-edge-holographic:x",
            "googlechrome:x",
            "firefox:x",
            "firefox-focus:x",
            "opera:x",
            "brave:x",
            "vivaldi:x",
            "x-safari-http:x",
            "intent:x",
            "android-app:x",
            "itms:x",
            "itms-apps:x",
            "itms-services:x",
            "shortcuts:x",
            "x-web-search:x",
            "search-ms:x",
            "ms-anything:x",
            "com.example.app:/cb?next=https://attacker.example",
            "com.example.app:HTTP://attacker.example",
        ] {
            assert!(allowlist_eligible(u).is_err(), "{u}");
            let p = Policy::default();
            assert!(!p.record_app_request(u, "VS Code"), "{u} not recorded");
        }
        // Dotless private-use scheme: eligible (manually), never one-click.
        assert!(allowlist_eligible("myapp://callback").is_ok());
        assert!(is_dotless_private_scheme("myapp://callback"));
        assert!(!one_click_eligible("myapp://callback"));
        assert!(!Policy::default().record_app_request("myapp://callback", "x"));
        // Dotted (reverse-DNS) scheme and https: one-click.
        assert!(one_click_eligible("com.example.app:/cb"));
        assert!(one_click_eligible("https://app.example.com/cb"));
        assert!(!is_dotless_private_scheme("https://app.example.com/cb"));
        let p = Policy::default();
        assert!(p.record_app_request("com.example.app:/cb", "App"));
        let a = &p.app_requests()[0];
        assert_eq!(a.display, "com.example.app:/cb");
        assert!(a.one_click);
    }

    /// F1: invites — format, alphabet, normalisation, single use, 5-cap
    /// (oldest dropped), expiry, revoke; constant-time match over all.
    #[test]
    fn invites_lifecycle() {
        let p = Policy::default();
        let inv = p.create_invite("For Kate \u{202E}x");
        assert_eq!(inv.code.len(), INVITE_LEN);
        assert!(inv.code.bytes().all(|b| INVITE_ALPHABET.contains(&b)));
        for bad in b"ILOU01" {
            assert!(!INVITE_ALPHABET.contains(bad));
        }
        assert_eq!(inv.label, "For Kate x", "format chars stripped");
        let shown = inv.display_code();
        assert_eq!(shown.len(), 11);
        assert_eq!(&shown[5..6], "-");
        // Typed loosely: lowercase, spaces, dashes.
        let typed = format!(" {} ", shown.to_ascii_lowercase().replace('-', " - "));
        assert_eq!(normalize_invite(&typed).as_deref(), Some(inv.code.as_str()));
        assert!(normalize_invite("ABCDE-FGHI").is_none(), "too short");
        assert!(normalize_invite("ABCDE-FGHI1").is_none(), "bad alphabet");
        // N3 state machine: invalid → refused; unclaimed → claimed (binder
        // returned once); same browser → idempotent; other browser → refused;
        // consumed exactly once.
        let none: Vec<String> = vec![];
        // R2: peeking never claims.
        assert_eq!(p.peek_invite(&typed, &none), Peek::Unclaimed);
        assert_eq!(p.peek_invite(&typed, &none), Peek::Unclaimed);
        assert!(
            p.invites()[0].claimed_by.is_none(),
            "a GET (peek) claims nothing"
        );
        assert_eq!(p.peek_invite("WRONG-CODE2", &none), Peek::Invalid);
        assert_eq!(p.claim_invite("WRONG-CODE2", &none), Claim::Invalid);
        assert_eq!(p.claim_invite("garbage", &none), Claim::Invalid);
        assert_eq!(p.claim_invite("", &none), Claim::Invalid);
        let Claim::Claimed {
            new_binder: Some(binder),
            expires_at,
        } = p.claim_invite(&typed, &none)
        else {
            panic!("claim")
        };
        assert_eq!(expires_at, inv.expires_at);
        let mine = vec![crate::oauth::store::sha256_hex(&binder)];
        assert!(p.invites()[0].claimed_by.is_some());
        assert_eq!(p.peek_invite(&typed, &mine), Peek::ClaimedHere);
        assert_eq!(p.peek_invite(&typed, &none), Peek::ClaimedElsewhere);
        // Dropping needs the claiming browser's binder.
        assert!(p.drop_claimed_invites(&none).is_empty());
        assert!(p
            .drop_claimed_invites(&[crate::oauth::store::sha256_hex("not-it")])
            .is_empty());
        assert_eq!(p.invites().len(), 1);
        assert_eq!(
            p.claim_invite(&shown, &mine),
            Claim::Claimed {
                new_binder: None,
                expires_at
            },
            "same browser re-opens: idempotent"
        );
        let theirs = vec![crate::oauth::store::sha256_hex("another-browser")];
        assert_eq!(p.claim_invite(&shown, &theirs), Claim::ClaimedElsewhere);
        assert_eq!(p.claim_invite(&shown, &none), Claim::ClaimedElsewhere);
        assert!(p.claimed_invite(&none).is_none());
        assert!(p.claimed_invite(&theirs).is_none());
        let got = p
            .claimed_invite(&[theirs[0].clone(), mine[0].clone()])
            .unwrap();
        assert_eq!(got.code, inv.code, "found among several cookies");
        assert!(p.consume_invite(&got.code));
        assert!(!p.consume_invite(&got.code), "consumed exactly once");
        assert!(p.claimed_invite(&mine).is_none());
        assert_eq!(p.claim_invite(&shown, &mine), Claim::Invalid, "gone");
        // At most 5 active; a 6th drops the oldest.
        let first = p.create_invite("1");
        {
            let mut l = p.invites.lock().unwrap();
            l[0].expires_at -= 5; // make it the oldest
        }
        for n in 0..MAX_INVITES {
            p.create_invite(&n.to_string());
        }
        let list = p.invites();
        assert_eq!(list.len(), MAX_INVITES);
        assert!(!list.iter().any(|i| i.code == first.code), "oldest dropped");
        // Revoke and expiry.
        let some = list[0].clone();
        // Revoke while claimed → the claim does nothing any more.
        let Claim::Claimed {
            new_binder: Some(b),
            ..
        } = p.claim_invite(&some.code, &none)
        else {
            panic!("claim")
        };
        let hb = vec![crate::oauth::store::sha256_hex(&b)];
        assert!(p.claimed_invite(&hb).is_some());
        assert!(p.revoke_invite(&some.display_code()));
        assert!(!p.revoke_invite(&some.display_code()));
        assert!(p.claimed_invite(&hb).is_none(), "revoked while claimed");
        // Expiry while claimed.
        let other = p.invites()[0].clone();
        let Claim::Claimed {
            new_binder: Some(b2),
            ..
        } = p.claim_invite(&other.code, &none)
        else {
            panic!("claim")
        };
        p.invites
            .lock()
            .unwrap()
            .iter_mut()
            .for_each(|i| i.expires_at = now() - 1);
        assert!(p.invites().is_empty());
        assert!(
            p.claimed_invite(&[crate::oauth::store::sha256_hex(&b2)])
                .is_none(),
            "expired while claimed"
        );
        assert_eq!(p.claim_invite(&other.code, &none), Claim::Invalid);
    }

    /// R1.3: only the claiming browser can drop its claimed invite.
    #[test]
    fn drop_claimed_invite_needs_the_claiming_browser() {
        let p = Policy::default();
        let a = p.create_invite("a");
        let b = p.create_invite("b");
        let Claim::Claimed {
            new_binder: Some(binder),
            ..
        } = p.claim_invite(&a.code, &[])
        else {
            panic!("claim")
        };
        let mine = vec![crate::oauth::store::sha256_hex(&binder)];
        assert!(p
            .drop_claimed_invites(&[crate::oauth::store::sha256_hex("x")])
            .is_empty());
        let dropped = p.drop_claimed_invites(&mine);
        assert_eq!(dropped.len(), 1);
        assert_eq!(dropped[0].code, a.code);
        let left = p.invites();
        assert_eq!(left.len(), 1, "unclaimed / other invites untouched");
        assert_eq!(left[0].code, b.code);
    }

    /// F7: blocked providers set.
    #[test]
    fn blocked_providers() {
        let p = Policy::default();
        assert!(!p.is_blocked("idp"));
        p.set_blocked([("idp".to_string(), "turned off")].into_iter().collect());
        assert!(p.is_blocked("idp") && !p.is_blocked("gh"));
        assert_eq!(p.blocked_reason("idp"), Some("turned off"));
        p.set_blocked(HashMap::new());
        assert!(!p.is_blocked("idp"));
    }

    #[test]
    fn request_queues_dedupe_cap_and_evict() {
        let p = Policy::default();
        assert!(
            !p.record_app_request("javascript:alert(1)", "x"),
            "garbage not recorded"
        );
        assert!(!p.record_app_request("https://EVIL", "x"));
        assert!(p.record_app_request("https://a.example.com/cb", "App\n\u{1b}[31m"));
        assert!(p.record_app_request("https://a.example.com/cb", ""));
        let apps = p.app_requests();
        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0].count, 2);
        assert_eq!(apps[0].client_name, "App??[31m");
        assert_eq!(apps[0].target, "a.example.com");
        assert!(p.record_app_request("https://b.example.com/cb", &"n".repeat(100)));
        assert_eq!(p.app_requests()[1].client_name.len(), MAX_CLIENT_NAME);
        // Fill to the cap; nothing already listed is ever pushed out (F2).
        for i in 0..MAX_REQUESTS - 2 {
            p.record_app_request(&format!("https://h{i}.example.com/cb"), "");
        }
        assert!(!p.record_app_request("https://late.example.com/cb", ""));
        let apps = p.app_requests();
        assert_eq!(apps.len(), MAX_REQUESTS);
        assert!(apps
            .iter()
            .any(|a| a.redirect_uri == "https://a.example.com/cb"));
        assert_eq!(p.apps_hidden(), 1);
        assert!(p.dismiss_app("https://b.example.com/cb"));
        assert!(!p.dismiss_app("https://b.example.com/cb"));

        let v = |sub: &str| VerifiedIdentity {
            issuer: "https://idp".into(),
            subject: sub.into(),
            email: None,
            email_verified: false,
            display: format!("user {sub}"),
            claimed_name: Some("me@example.com".into()),
        };
        p.record_person_request("idp", &v("1"));
        p.record_person_request("idp", &v("1"));
        p.record_person_request("other", &v("1"));
        let people = p.people_requests();
        assert_eq!(people.len(), 2, "dedupe by provider+issuer+subject");
        assert_eq!(people[0].count, 2);
        assert_ne!(people[0].reference, people[1].reference);
        // Honest fields only: no claimed name kept, no unverified email.
        assert!(people[0].email.is_none() && !people[0].verified);
        assert_eq!(people[0].issuer_host, "idp");
        assert!(!format!("{:?}", people[0]).contains("me@example.com"));
        for i in 0..MAX_REQUESTS + 5 {
            p.record_person_request("idp", &v(&format!("n{i}")));
        }
        assert_eq!(p.people_requests().len(), MAX_REQUESTS);
        let r = p.people_requests()[0].reference.clone();
        let has = |r: &str| p.people_requests().iter().any(|x| x.reference == r);
        assert!(has(&r));
        assert!(p.dismiss_person(&r));
        assert!(!has(&r));

        // Approving (replace) drops matching requests from both queues.
        p.record_app_request("https://c.example.com/cb", "");
        let last = p.people_requests().last().unwrap().clone();
        p.replace(PolicyData {
            allow_loopback_redirects: true,
            allowed_redirect_uris: vec!["https://c.example.com/cb".into()],
            identities: vec![pinned("idp", &last.issuer, &last.subject)],
        });
        assert!(!p
            .app_requests()
            .iter()
            .any(|a| a.redirect_uri == "https://c.example.com/cb"));
        assert!(!p
            .people_requests()
            .iter()
            .any(|x| x.reference == last.reference));
    }

    #[test]
    fn from_settings_drops_invalid_entries() {
        let s = OAuthSettings {
            allowed_redirect_uris: vec![
                "https://ok.example.com/cb".into(),
                "http://evil.example.com/cb".into(),
                "https://ok.example.com/cb".into(),
            ],
            identities: vec![by_email("idp", "me@example.com"), by_email("idp", "bad")],
            ..Default::default()
        };
        let d = PolicyData::from_settings(&s);
        assert_eq!(
            d.allowed_redirect_uris,
            vec!["https://ok.example.com/cb".to_string()]
        );
        assert_eq!(d.identities.len(), 1);
    }

    /// F2: the reviewer's sequence — one real request, then 20 lookalikes that
    /// all call themselves the same — leaves the real request listed and one
    /// request counted as hidden.
    #[test]
    fn app_queue_never_evicts_a_real_request() {
        let p = Policy::default();
        assert!(p.record_app_request("https://real.example.com/cb", "My App"));
        for i in 0..20 {
            p.record_app_request(
                &format!("https://real.example.com.evil{i}.test/cb"),
                "My App",
            );
        }
        let apps = p.app_requests();
        assert_eq!(apps.len(), MAX_REQUESTS);
        assert!(apps
            .iter()
            .any(|a| a.redirect_uri == "https://real.example.com/cb"));
        assert_eq!(p.apps_hidden(), 1);
        // An existing row is still bumped while the list is full.
        assert!(p.record_app_request("https://real.example.com/cb", ""));
        let real = p
            .app_requests()
            .into_iter()
            .find(|a| a.redirect_uri == "https://real.example.com/cb")
            .unwrap();
        assert_eq!(real.count, 2);
        assert_eq!(p.apps_hidden(), 1);
    }

    /// F2: rows expire 60 minutes after last_seen (pruned on read and insert).
    #[test]
    fn app_requests_expire_after_an_hour() {
        let p = Policy::default();
        let t = now();
        assert!(p.record_app_request_at(
            "https://old.example.com/cb",
            "",
            t - APP_REQUEST_TTL_SECS
        ));
        assert!(p.record_app_request_at("https://fresh.example.com/cb", "", t - 60));
        let apps = p.app_requests();
        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0].redirect_uri, "https://fresh.example.com/cb");
        // Expired rows also free their place for new requests.
        for i in 0..MAX_REQUESTS - 1 {
            p.record_app_request_at(
                &format!("https://x{i}.example.com/cb"),
                "",
                t - APP_REQUEST_TTL_SECS - 5,
            );
        }
        assert!(p.record_app_request("https://new.example.com/cb", ""));
        assert_eq!(p.apps_hidden(), 0);
    }

    /// F2: clear empties the list and zeroes the hidden counter.
    #[test]
    fn clear_app_requests_resets_everything() {
        let p = Policy::default();
        for i in 0..MAX_REQUESTS + 3 {
            p.record_app_request(&format!("https://c{i}.example.com/cb"), "");
        }
        assert_eq!(p.apps_hidden(), 3);
        p.clear_app_requests();
        assert!(p.app_requests().is_empty());
        assert_eq!(p.apps_hidden(), 0);
    }
}
