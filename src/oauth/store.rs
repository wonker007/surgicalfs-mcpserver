//! Full-mode OAuth persistence and token cryptography.
//!
//! What is stored (`surgicalfs-oauth-store.json`, rewritten atomically,
//! owner-only ACL set on the temp file BEFORE the rename — it holds the
//! signing key):
//! - the 32-byte HMAC-SHA256 **signing key** for access tokens,
//! - **established** clients (RFC 7591; a code was redeemed at least once;
//!   client secrets only as SHA-256 hashes),
//! - **refresh tokens only as SHA-256 hashes** (client, identity, redirect
//!   URI, family, expiry),
//! - hashes of already-**rotated** refresh tokens, for reuse detection.
//!
//! **Registration is stateless** (N2): `/register` returns a `client_id` that
//! IS the registration — `sc1` + base64url(compact payload ‖ 16-byte
//! HMAC-SHA256 tag) over (an 8-byte random nonce, issued-at, auth method,
//! client name ≤ 40 chars,
//! redirect URIs) under a per-boot key. Nothing is stored for it, so a
//! registration flood allocates nothing that outlives the request and writes
//! nothing. A sealed id is accepted for 24 h and only by the process that
//! issued it (per-boot key). Confidential clients' secrets are DERIVED
//! (HMAC over the client id under a second per-boot key) and verified by
//! recomputation. `Store::client` is the ONE resolver: established table
//! first, else the seal.
//!
//! A client becomes **established** (stored, persisted) at its first
//! successful code redemption. Caps: 200 overall and 25 per identity — at
//! either cap the least recently used is evicted (the identity's own first),
//! so one allowed person can't push out everyone else's apps.
//!
//! Access tokens are stateless and self-verifying:
//! `sfs2.<base64url(JSON claims)>.<base64url(HMAC-SHA256(key, "sfs2.<claims>"))>`
//! with claims `{pid, uiss, sub, email, cid, ruri, aud, iat, exp}` — the
//! identity (sign-in provider id `pid`, upstream issuer `uiss` and subject
//! `sub`, the provider-verified email or ""), the client and the REDIRECT URI
//! the grant was issued for (`ruri`; every use re-checks it against the live
//! policy — F2). Every claim is required: a token of an older shape never
//! parses, so it is rejected. Verifying one costs an HMAC and no I/O.
//!
//! Refresh tokens rotate on every use (an app added by hand is the one
//! exception, below) and belong to a *family* (one per authorization).
//! Presenting an already-rotated token is treated as theft: the whole family
//! is revoked (OAuth 2.1 §4.3.1 / BCP refresh-token reuse detection).
//!
//! "Sign out all clients" rotates the key (every outstanding access token dies
//! immediately), drops every refresh token and bumps a revocation **epoch**:
//! token issuance that started before the revocation (a code issued, or a
//! refresh token redeemed, under the old epoch) is refused, so an in-flight
//! request can't mint a token that outlives the revocation.
//!
//! **Apps added by hand** (`Client::manual`, made by the operator in the
//! dashboard for an AI service that wants a fixed client ID and secret and
//! does not register itself): stored at once (`create_manual_client`; the id
//! is `sfsapp_` + 18 random bytes, the secret 32 random bytes, kept only as
//! its SHA-256), at most `MAX_MANUAL_CLIENTS`, never evicted and never counted
//! toward either cap above. `Client::is_by_hand` (the mark AND a stored
//! secret) is the one test every relaxed rule asks. Their refresh tokens are
//! NOT rotated (`redeem_refresh` → `kept`; `renew_kept_refresh` mints a new
//! access token and gives the same refresh token back, its 30 days started
//! again at most once a day): rotation defends a client WITHOUT a secret,
//! and a stolen refresh token of such an app cannot be used without its
//! secret (whoever holds it can still end that session by presenting it with
//! another client: it is used up, as for every app). Every other check on
//! the token stays, and a refresh refused because the person or the redirect
//! address is no longer allowed ends the kept token (`end_kept_refresh`), as
//! it uses up a token that rotates. At the 500-token limit the token that
//! expires first goes. Self-registered apps are unchanged. An in-memory
//! store (no config file) is never `is_persistent`: the dashboard refuses to
//! add an app by hand there.
//!
//! The store survives restarts, so a deploy doesn't sign apps out. A missing
//! or unreadable store is replaced by a fresh one (new key ⇒ clients must
//! re-authorize) — logged (position only, never file content), never fatal.
//! A **v1** store (pre-provider tokens that carried only an email) keeps its
//! signing key and registered clients — as ESTABLISHED clients, so an app's
//! `client_id` keeps working — but drops every refresh/rotated token: each app
//! signs in once more. A refresh record without the fields this version
//! requires (e.g. no `redirect_uri`) is dropped on load, never accepted.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

/// Access-token lifetime (seconds).
pub const ACCESS_TOKEN_TTL_SECS: i64 = 3600;
/// Refresh-token lifetime (seconds). A self-registered app's token is
/// rotated on every use (the new one lives 30 days from its creation); the
/// token of an app added by hand is kept, and its 30 days start again when
/// it is used (at most once a day).
pub const REFRESH_TOKEN_TTL_SECS: i64 = 30 * 24 * 3600;
/// Established-client cap (least recently used evicted only if reached).
const MAX_ESTABLISHED: usize = 200;
/// Established clients one identity may hold (its own LRU evicted first).
const MAX_ESTABLISHED_PER_IDENTITY: usize = 25;
/// A sealed (stateless) registration is accepted this long after issue.
const SEALED_CLIENT_TTL_SECS: i64 = 24 * 3600;
const SEALED_CLIENT_PREFIX: &str = "sc1";
const SEALED_CLIENT_VERSION: u8 = 1;
const SEALED_MAC_LEN: usize = 16;
/// Random per-registration nonce in the sealed id.
const SEALED_NONCE_LEN: usize = 8;
/// A registration whose sealed id would be longer is refused.
pub const MAX_CLIENT_ID_LEN: usize = 1024;
/// Self-reported client names are kept to this many characters.
pub const MAX_CLIENT_NAME_CHARS: usize = 40;
/// Live refresh-token cap (expired ones are pruned first, then the one that
/// expires first).
const MAX_REFRESH_TOKENS: usize = 500;
/// Remembered rotated-token hashes (reuse detection), oldest dropped first.
const MAX_USED_REFRESH: usize = 2000;
const TOKEN_PREFIX: &str = "sfs2";
/// On-disk store format version.
const STORE_VERSION: u32 = 2;
/// Apps added by hand (dashboard): at most this many.
pub const MAX_MANUAL_CLIENTS: usize = 20;
/// The client ID of an app added by hand: this prefix + 24 base64url
/// characters (18 random bytes). Never `sc1…` (a sealed registration).
pub const MANUAL_CLIENT_PREFIX: &str = "sfsapp_";
/// A kept refresh token's 30 days start again at most this often (each
/// renewal is one store write).
const KEPT_REFRESH_RENEW_SECS: i64 = 24 * 3600;

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// Lowercase hex SHA-256.
pub(crate) fn sha256_hex(s: &str) -> String {
    Sha256::digest(s.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Constant-time equality (length is not secret).
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// A JSON error as "line N column M" — never the offending content.
pub(crate) fn json_position(e: &serde_json::Error) -> String {
    format!("invalid JSON at line {} column {}", e.line(), e.column())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Client {
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub client_name: String,
    /// `none` | `client_secret_post` | `client_secret_basic`.
    pub auth_method: String,
    /// SHA-256 hex of the client secret (confidential clients only).
    #[serde(default)]
    pub secret_sha256: Option<String>,
    pub created_at: i64,
    /// Last token issuance (established clients; LRU eviction).
    #[serde(default)]
    pub last_used: i64,
    /// Opaque key of the identity that established it (per-identity cap).
    #[serde(default)]
    pub owner: String,
    /// Added by hand in the dashboard (see module docs). Absent in a store
    /// written by 0.7.1 (→ false); 0.7.1 ignores it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub manual: bool,
}

impl Client {
    /// An app added by hand (module docs): the mark AND a stored secret. The
    /// ONE place that decides it; every rule that is relaxed for such an app
    /// asks here, and a record with the mark but no secret hash is an
    /// ordinary app.
    pub fn is_by_hand(&self) -> bool {
        self.manual && self.secret_sha256.is_some()
    }
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn auth_method_code(m: &str) -> Option<u8> {
    match m {
        "none" => Some(0),
        "client_secret_post" => Some(1),
        "client_secret_basic" => Some(2),
        _ => None,
    }
}

fn auth_method_name(b: u8) -> Option<&'static str> {
    match b {
        0 => Some("none"),
        1 => Some("client_secret_post"),
        2 => Some("client_secret_basic"),
        _ => None,
    }
}

/// Opaque per-identity key (for the per-identity client cap).
pub fn identity_owner_key(id: &TokenIdentity) -> String {
    sha256_hex(&format!("{}\n{}\n{}", id.pid, id.uiss, id.sub))[..32].to_string()
}

fn mac16(key: &[u8; 32], label: &str, data: &[u8]) -> [u8; SEALED_MAC_LEN] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(label.as_bytes());
    mac.update(data);
    let full = mac.finalize().into_bytes();
    let mut out = [0u8; SEALED_MAC_LEN];
    out.copy_from_slice(&full[..SEALED_MAC_LEN]);
    out
}

/// Who a token was issued to: provider id, upstream issuer + subject, and the
/// provider-VERIFIED email ("" when none).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TokenIdentity {
    pub pid: String,
    pub uiss: String,
    pub sub: String,
    pub email: String,
}

/// A stored refresh token. Every field is required (see module docs).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RefreshRecord {
    pub client_id: String,
    pub pid: String,
    pub uiss: String,
    pub sub: String,
    pub email: String,
    /// The redirect URI this grant was issued for (F2).
    pub redirect_uri: String,
    /// Token family (one per authorization); reuse revokes the whole family.
    pub family: String,
    pub created_at: i64,
    pub expires_at: i64,
}

impl RefreshRecord {
    pub fn identity(&self) -> TokenIdentity {
        TokenIdentity {
            pid: self.pid.clone(),
            uiss: self.uiss.clone(),
            sub: self.sub.clone(),
            email: self.email.clone(),
        }
    }
}

/// A refresh token that was already rotated away.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct UsedRecord {
    family: String,
    expires_at: i64,
    /// When it was rotated, and by which client — a same-client retry within
    /// `REUSE_GRACE_SECS` (lost response, concurrent refresh) is refused
    /// WITHOUT revoking the family.
    #[serde(default)]
    rotated_at: i64,
    #[serde(default)]
    client_id: String,
}

/// Same-client retry window for an already-rotated refresh token.
const REUSE_GRACE_SECS: i64 = 60;

/// Verified access-token claims (all fields required: tokens of an older
/// format never parse, so they are rejected).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct AccessClaims {
    pub pid: String,
    pub uiss: String,
    pub sub: String,
    pub email: String,
    pub cid: String,
    /// The redirect URI the grant was issued for (F2).
    pub ruri: String,
    pub aud: String,
    pub iat: i64,
    pub exp: i64,
}

/// Tokens returned to a client at `/token`.
pub struct TokenSet {
    pub access_token: String,
    pub expires_in: i64,
    pub refresh_token: String,
}

/// A refresh token accepted at `/token` (`Store::redeem_refresh`).
#[derive(Debug)]
pub struct Redeemed {
    pub record: RefreshRecord,
    /// The revocation epoch at redemption (pass it on to the issuance).
    pub epoch: u64,
    /// `true`: the token belongs to an app added by hand and stays in the
    /// store (issue with `renew_kept_refresh`); `false`: it was rotated away
    /// (issue with `issue_tokens` in the same family).
    pub kept: bool,
}

/// Why a refresh token was refused.
#[derive(Debug, PartialEq)]
pub enum RefreshError {
    /// Unknown, expired, or presented by another client.
    Invalid,
    /// An already-rotated token was presented: its whole family was revoked.
    Reused,
}

/// An ESTABLISHED client, for the dashboard.
#[derive(Clone, Debug)]
pub struct ClientInfo {
    pub client_id: String,
    pub name: String,
    pub redirect_uris: Vec<String>,
    pub created_at: i64,
    /// Live refresh tokens.
    pub active_sessions: usize,
    /// Added by hand in the dashboard.
    pub manual: bool,
}

/// On-disk shape. Refresh records are kept as raw JSON here so a record of
/// an older shape can be dropped individually on load.
#[derive(Serialize, Deserialize)]
struct StoreFile {
    version: u32,
    signing_key: String,
    #[serde(default)]
    clients: HashMap<String, Client>,
    #[serde(default)]
    refresh_tokens: HashMap<String, serde_json::Value>,
    #[serde(default)]
    used_refresh_tokens: HashMap<String, UsedRecord>,
}

/// The v1 store: only the parts that survive the upgrade are read (tokens
/// are dropped, so their old shape is irrelevant).
#[derive(Deserialize)]
struct StoreFileV1 {
    signing_key: String,
    #[serde(default)]
    clients: HashMap<String, Client>,
}

struct Inner {
    key: [u8; 32],
    /// Established clients (persisted). Registrations are NOT stored.
    clients: HashMap<String, Client>,
    /// Client ids the operator removed (id ↦ until): their sealed
    /// registration must not resolve again for its remaining 24 h. Memory
    /// only (sealed ids are per-boot anyway); written only by `remove_client`
    /// (an authenticated operator action), so it can't be flooded.
    removed: HashMap<String, i64>,
    /// Keyed by SHA-256 hex of the refresh token.
    refresh: HashMap<String, RefreshRecord>,
    /// Rotated refresh-token hashes → family (reuse detection).
    used: HashMap<String, UsedRecord>,
    /// Bumped by `revoke_all`; issuance started under an older epoch is refused.
    epoch: u64,
    /// Bumped on every mutation of PERSISTED state; persistence writes only
    /// newer generations (so an unchanged store is never rewritten).
    generation: u64,
}

pub struct Store {
    path: Option<PathBuf>,
    inner: Mutex<Inner>,
    /// Serializes file writes and remembers the last generation written, so a
    /// slow older write can never overwrite a newer state.
    written: tokio::sync::Mutex<u64>,
    /// Number of completed file writes (tests / diagnostics).
    writes: std::sync::atomic::AtomicU64,
    /// Per-boot key sealing registrations (separate from token/ticket keys).
    client_seal_key: [u8; 32],
    /// Per-boot key deriving confidential clients' secrets.
    client_secret_key: [u8; 32],
}

fn fresh_key() -> [u8; 32] {
    use rand::Rng as _;
    rand::rng().random()
}

fn sign(key: &[u8; 32], input: &str) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(input.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

fn mint_with_key(
    key: &[u8; 32],
    id: &TokenIdentity,
    client_id: &str,
    redirect_uri: &str,
    aud: &str,
) -> String {
    let iat = now();
    let claims = AccessClaims {
        pid: id.pid.clone(),
        uiss: id.uiss.clone(),
        sub: id.sub.clone(),
        email: id.email.clone(),
        cid: client_id.to_string(),
        ruri: redirect_uri.to_string(),
        aud: aud.to_string(),
        iat,
        exp: iat + ACCESS_TOKEN_TTL_SECS,
    };
    let payload = B64.encode(serde_json::to_vec(&claims).unwrap_or_default());
    let signing_input = format!("{TOKEN_PREFIX}.{payload}");
    let sig = B64.encode(sign(key, &signing_input));
    format!("{signing_input}.{sig}")
}

fn decode_key(s: &str) -> Option<[u8; 32]> {
    let k = B64.decode(s.as_bytes()).ok()?;
    (k.len() == 32).then(|| {
        let mut key = [0u8; 32];
        key.copy_from_slice(&k);
        key
    })
}

impl Inner {
    fn insert_refresh(
        &mut self,
        client_id: &str,
        id: &TokenIdentity,
        redirect_uri: &str,
        family: &str,
    ) -> String {
        let token = super::random_token();
        let t = now();
        self.refresh.retain(|_, r| r.expires_at > t);
        // At the limit the token that EXPIRES first goes, not the one made
        // first: a kept token (an app added by hand) keeps the date of its
        // first sign-in but its 30 days start again at each renewal, and for
        // a token that rotates the two orders are the same (30 days from its
        // creation).
        while self.refresh.len() >= MAX_REFRESH_TOKENS {
            let oldest = self
                .refresh
                .iter()
                .min_by_key(|(_, r)| r.expires_at)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => {
                    self.refresh.remove(&k);
                }
                None => break,
            }
        }
        self.refresh.insert(
            sha256_hex(&token),
            RefreshRecord {
                client_id: client_id.to_string(),
                pid: id.pid.clone(),
                uiss: id.uiss.clone(),
                sub: id.sub.clone(),
                email: id.email.clone(),
                redirect_uri: redirect_uri.to_string(),
                family: family.to_string(),
                created_at: t,
                expires_at: t + REFRESH_TOKEN_TTL_SECS,
            },
        );
        self.generation += 1;
        token
    }

    fn remember_used(&mut self, hash: String, family: String, client_id: String, expires_at: i64) {
        let t = now();
        self.used.retain(|_, u| u.expires_at > t);
        while self.used.len() >= MAX_USED_REFRESH {
            let oldest = self
                .used
                .iter()
                .min_by_key(|(_, u)| u.expires_at)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => {
                    self.used.remove(&k);
                }
                None => break,
            }
        }
        self.used.insert(
            hash,
            UsedRecord {
                family,
                expires_at,
                rotated_at: t,
                client_id,
            },
        );
    }

    /// Evict the least recently used established client among those for
    /// which `pick` is true (and its refresh tokens). `false` if none.
    fn evict_lru(&mut self, pick: impl Fn(&Client) -> bool) -> bool {
        let victim = self
            .clients
            .iter()
            // An app added by hand is never evicted.
            .filter(|(_, c)| !c.manual && pick(c))
            .min_by_key(|(_, c)| (c.last_used, c.created_at))
            .map(|(id, _)| id.clone());
        match victim {
            Some(v) => {
                self.clients.remove(&v);
                self.refresh.retain(|_, r| r.client_id != v);
                true
            }
            None => false,
        }
    }

    /// Establish a client at a code redemption (or touch an established one
    /// at a refresh). `sealed` is the client resolved from its sealed id when
    /// it is not established yet; `false` if neither exists. Caps: 25 per
    /// identity (its own LRU first), then 200 overall (global LRU).
    fn establish(&mut self, client_id: &str, owner: &str, sealed: Option<Client>) -> bool {
        let t = now();
        if let Some(c) = self.clients.get_mut(client_id) {
            c.last_used = t;
            self.generation += 1;
            return true;
        }
        let Some(mut c) = sealed else {
            return false;
        };
        // Both caps count self-registered clients only: apps added by hand
        // have their own cap (`MAX_MANUAL_CLIENTS`) and are never evicted.
        while self
            .clients
            .values()
            .filter(|c| !c.manual && c.owner == owner)
            .count()
            >= MAX_ESTABLISHED_PER_IDENTITY
        {
            if !self.evict_lru(|c| c.owner == owner) {
                break;
            }
            tracing::warn!(target: "oauth", "per-identity client cap reached: that identity's least recently used client evicted");
        }
        while self.clients.values().filter(|c| !c.manual).count() >= MAX_ESTABLISHED {
            if !self.evict_lru(|_| true) {
                break;
            }
            tracing::warn!(target: "oauth", "established-client cap reached: least recently used client evicted");
        }
        c.last_used = t;
        c.owner = owner.to_string();
        self.clients.insert(client_id.to_string(), c);
        self.generation += 1;
        true
    }
}

impl Store {
    /// In-memory store (tests, or when no config path is known — then nothing
    /// is written to disk and a restart signs every client out).
    pub fn in_memory() -> Self {
        Self::from_parts(
            None,
            fresh_key(),
            HashMap::new(),
            HashMap::new(),
            HashMap::new(),
        )
    }

    fn from_parts(
        path: Option<PathBuf>,
        key: [u8; 32],
        clients: HashMap<String, Client>,
        refresh: HashMap<String, RefreshRecord>,
        used: HashMap<String, UsedRecord>,
    ) -> Self {
        // Loaded generation 0 counts as "written"; a v1 upgrade bumps it so
        // the next persist rewrites the file in v2 shape.
        Self {
            path,
            inner: Mutex::new(Inner {
                key,
                clients,
                removed: HashMap::new(),
                refresh,
                used,
                epoch: 0,
                generation: 0,
            }),
            written: tokio::sync::Mutex::new(0),
            writes: std::sync::atomic::AtomicU64::new(0),
            client_seal_key: fresh_key(),
            client_secret_key: fresh_key(),
        }
    }

    /// Load from `path`; absent or unreadable → a fresh store (logged). A v1
    /// store keeps its key and clients and drops all tokens.
    pub fn load(path: PathBuf) -> Self {
        type Parts = (
            [u8; 32],
            HashMap<String, Client>,
            HashMap<String, RefreshRecord>,
            HashMap<String, UsedRecord>,
            bool,
        );
        let parse = |text: &str| -> Result<Parts, String> {
            let raw: serde_json::Value =
                serde_json::from_str(text).map_err(|e| json_position(&e))?;
            match raw.get("version").and_then(serde_json::Value::as_u64) {
                Some(1) => {
                    let f: StoreFileV1 = serde_json::from_value(raw)
                        .map_err(|_| "unexpected v1 store structure".to_string())?;
                    let key = decode_key(&f.signing_key).ok_or("invalid signing key")?;
                    Ok((key, f.clients, HashMap::new(), HashMap::new(), true))
                }
                Some(v) if v == u64::from(STORE_VERSION) => {
                    let f: StoreFile = serde_json::from_value(raw)
                        .map_err(|_| "unexpected store structure".to_string())?;
                    let key = decode_key(&f.signing_key).ok_or("invalid signing key")?;
                    let total = f.refresh_tokens.len();
                    let refresh: HashMap<String, RefreshRecord> = f
                        .refresh_tokens
                        .into_iter()
                        .filter_map(|(k, v)| serde_json::from_value(v).ok().map(|r| (k, r)))
                        .collect();
                    let dropped = total - refresh.len();
                    if dropped > 0 {
                        tracing::warn!(target: "oauth", dropped, "OAuth store: refresh records of an older shape dropped");
                    }
                    Ok((key, f.clients, refresh, f.used_refresh_tokens, dropped > 0))
                }
                _ => Err("unsupported store version".into()),
            }
        };
        let parsed = match std::fs::read_to_string(&path) {
            Ok(text) => match parse(&text) {
                Ok(p) => Some(p),
                Err(e) => {
                    tracing::error!(target: "oauth", "OAuth store unreadable ({e}); starting fresh (clients must re-authorize)");
                    None
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                tracing::error!(target: "oauth", "OAuth store read failed ({e}); starting fresh");
                None
            }
        };
        match parsed {
            Some((key, clients, refresh, used, rewrite)) => {
                let s = Self::from_parts(Some(path), key, clients, refresh, used);
                {
                    let mut g = s.lock();
                    let t = now();
                    g.refresh.retain(|_, r| r.expires_at > t);
                    g.used.retain(|_, u| u.expires_at > t);
                    if rewrite {
                        g.generation += 1;
                        tracing::warn!(target: "oauth", clients = g.clients.len(), "OAuth store upgraded: registered apps kept, apps with dropped tokens must sign in once more");
                    }
                }
                s
            }
            None => Self::from_parts(
                Some(path),
                fresh_key(),
                HashMap::new(),
                HashMap::new(),
                HashMap::new(),
            ),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Does this store have a file to write to? `false` for an in-memory
    /// store (no config file): what it holds is gone after a restart.
    pub fn is_persistent(&self) -> bool {
        self.path.is_some()
    }

    /// A refresh by an app added by hand was refused because the person is no
    /// longer on the list or the app's redirect address is no longer allowed:
    /// its kept token ends here, as the same refusal uses up a token that
    /// rotates. Only the token of this very client, and only for an app added
    /// by hand (every other token is ended by `rotate_refresh`). Returns
    /// whether a token was removed.
    pub fn end_kept_refresh(&self, token: &str, client_id: &str) -> bool {
        let hash = sha256_hex(token);
        let mut g = self.lock();
        let by_hand = g.clients.get(client_id).is_some_and(Client::is_by_hand);
        let own = g
            .refresh
            .get(&hash)
            .is_some_and(|r| r.client_id == client_id);
        if by_hand && own {
            g.refresh.remove(&hash);
            g.generation += 1;
            true
        } else {
            false
        }
    }

    /// Put a client record into the established table exactly as given
    /// (tests of other modules: a record that no flow makes).
    #[cfg(test)]
    pub(crate) fn put_client_for_tests(&self, client_id: &str, c: Client) {
        let mut g = self.lock();
        g.clients.insert(client_id.to_string(), c);
        g.generation += 1;
    }

    /// Completed file writes since start (tests).
    #[cfg(test)]
    pub fn write_count(&self) -> u64 {
        self.writes.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Persist the current state if PERSISTED state changed since the last
    /// write (no-op for in-memory stores). The in-memory state stays
    /// authoritative either way; the error is returned so callers where
    /// durability matters (revocation) can surface it.
    pub async fn persist(&self) -> Result<(), String> {
        let Some(path) = self.path.clone() else {
            return Ok(());
        };
        let mut written = self.written.lock().await;
        let (generation, json) = {
            let g = self.lock();
            if g.generation <= *written {
                return Ok(());
            }
            let file = StoreFile {
                version: STORE_VERSION,
                signing_key: B64.encode(g.key),
                clients: g.clients.clone(),
                refresh_tokens: g
                    .refresh
                    .iter()
                    .filter_map(|(k, r)| serde_json::to_value(r).ok().map(|v| (k.clone(), v)))
                    .collect(),
                used_refresh_tokens: g.used.clone(),
            };
            (g.generation, serde_json::to_string_pretty(&file))
        };
        let json = json.map_err(|e| format!("serialize failed: {e}"))?;
        // Writers are not floodable from outside: `/register` stores nothing
        // (stateless sealed ids), and an unknown or invalid refresh
        // token changes nothing persisted — the generation check above skips
        // the write. Only real token issuance / rotation / admin actions write.
        let res = tokio::task::spawn_blocking(move || {
            crate::state::write_private_atomic(&path, json.as_bytes())
        })
        .await;
        let err = match res {
            Ok(Ok(())) => {
                *written = generation;
                self.writes
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return Ok(());
            }
            Ok(Err(e)) => format!("write failed: {e}"),
            Err(e) => format!("write task failed: {e}"),
        };
        tracing::error!(target: "oauth", "OAuth store {err}");
        Err(err)
    }

    /// Persist, logging (inside `persist`) on failure — for paths where the
    /// in-memory state being ahead of the file is acceptable.
    pub async fn persist_best_effort(&self) {
        let _ = self.persist().await;
    }

    // ── Clients ──

    /// Register a client STATELESSLY: the returned `client_id` is the sealed
    /// registration (nothing is stored). Returns `(client_id, Some(secret))`
    /// for confidential clients (secret derived from the id), `(client_id,
    /// None)` for public ones. `Err` (→ `invalid_client_metadata`) when the
    /// metadata can't be encoded or the id would exceed `MAX_CLIENT_ID_LEN`.
    pub fn register_client(
        &self,
        redirect_uris: Vec<String>,
        client_name: String,
        auth_method: String,
    ) -> Result<(String, Option<String>), String> {
        let method =
            auth_method_code(&auth_method).ok_or("unsupported token_endpoint_auth_method")?;
        if redirect_uris.is_empty() || redirect_uris.len() > 10 {
            return Err("redirect_uris must list 1-10 URIs".into());
        }
        let name: String = client_name.chars().take(MAX_CLIENT_NAME_CHARS).collect();
        let issued = u32::try_from(now()).map_err(|_| "clock out of range")?;
        // A random nonce makes every registration's id (and derived secret)
        // unique — identical metadata registered in the same second must not
        // yield the same client (two apps would share one id / secret).
        let nonce: [u8; SEALED_NONCE_LEN] = {
            use rand::Rng as _;
            rand::rng().random()
        };
        let mut payload = vec![SEALED_CLIENT_VERSION];
        payload.extend_from_slice(&nonce);
        payload.extend_from_slice(&issued.to_be_bytes());
        payload.push(method);
        payload.push(u8::try_from(name.len()).map_err(|_| "client name too long")?);
        payload.extend_from_slice(name.as_bytes());
        payload.push(redirect_uris.len() as u8);
        for u in &redirect_uris {
            let len = u16::try_from(u.len()).map_err(|_| "redirect URI too long")?;
            payload.extend_from_slice(&len.to_be_bytes());
            payload.extend_from_slice(u.as_bytes());
        }
        let tag = mac16(&self.client_seal_key, "sfs-client.", &payload);
        payload.extend_from_slice(&tag);
        let client_id = format!("{SEALED_CLIENT_PREFIX}{}", B64.encode(&payload));
        if client_id.len() > MAX_CLIENT_ID_LEN {
            return Err(format!(
                "registration too large (the client_id would exceed {MAX_CLIENT_ID_LEN} characters): use fewer or shorter redirect URIs"
            ));
        }
        let secret = (method != 0).then(|| self.derive_client_secret(&client_id));
        Ok((client_id, secret))
    }

    /// The confidential client's secret, derived from its id (never stored).
    fn derive_client_secret(&self, client_id: &str) -> String {
        let mut mac = HmacSha256::new_from_slice(&self.client_secret_key)
            .expect("HMAC accepts any key length");
        mac.update(b"sfs-client-secret.");
        mac.update(client_id.as_bytes());
        B64.encode(mac.finalize().into_bytes())
    }

    /// Verify and decode a sealed registration (tag first, constant time;
    /// then the 24 h window). `None` for anything else.
    fn open_sealed_client(&self, client_id: &str) -> Option<Client> {
        if client_id.len() > MAX_CLIENT_ID_LEN {
            return None;
        }
        let raw = B64
            .decode(client_id.strip_prefix(SEALED_CLIENT_PREFIX)?.as_bytes())
            .ok()?;
        if raw.len() < 8 + SEALED_NONCE_LEN + SEALED_MAC_LEN {
            return None;
        }
        let (payload, tag) = raw.split_at(raw.len() - SEALED_MAC_LEN);
        if !ct_eq(&mac16(&self.client_seal_key, "sfs-client.", payload), tag) {
            return None;
        }
        let mut cur = payload;
        let mut take = |n: usize| -> Option<&[u8]> {
            let (a, b) = (cur.get(..n)?, cur.get(n..)?);
            cur = b;
            Some(a)
        };
        if take(1)?[0] != SEALED_CLIENT_VERSION {
            return None;
        }
        take(SEALED_NONCE_LEN)?;
        let issued = i64::from(u32::from_be_bytes(take(4)?.try_into().ok()?));
        let t = now();
        if issued + SEALED_CLIENT_TTL_SECS <= t || issued > t + 300 {
            return None;
        }
        let method = auth_method_name(take(1)?[0])?;
        let name_len = usize::from(take(1)?[0]);
        let name = std::str::from_utf8(take(name_len)?).ok()?.to_string();
        let count = usize::from(take(1)?[0]);
        let mut redirect_uris = Vec::with_capacity(count);
        for _ in 0..count {
            let len = usize::from(u16::from_be_bytes(take(2)?.try_into().ok()?));
            redirect_uris.push(std::str::from_utf8(take(len)?).ok()?.to_string());
        }
        if !cur.is_empty() || redirect_uris.is_empty() {
            return None;
        }
        Some(Client {
            redirect_uris,
            client_name: name,
            auth_method: method.to_string(),
            secret_sha256: (method != "none")
                .then(|| sha256_hex(&self.derive_client_secret(client_id))),
            created_at: issued,
            last_used: 0,
            owner: String::new(),
            manual: false,
        })
    }

    /// THE client resolver: an established client, else a valid sealed
    /// registration (issued by this process, < 24 h old).
    pub fn client(&self, client_id: &str) -> Option<Client> {
        {
            let g = self.lock();
            if let Some(c) = g.clients.get(client_id) {
                return Some(c.clone());
            }
            if g.removed.get(client_id).is_some_and(|until| *until > now()) {
                return None;
            }
        }
        self.open_sealed_client(client_id)
    }

    /// An ESTABLISHED client (tokens only ever exist for these).
    pub fn established_client(&self, client_id: &str) -> Option<Client> {
        self.lock().clients.get(client_id).cloned()
    }

    /// How many apps were added by hand.
    pub fn manual_client_count(&self) -> usize {
        self.lock().clients.values().filter(|c| c.manual).count()
    }

    /// Add an app BY HAND (the dashboard's `add_app_by_hand`): stored at once
    /// as an established client with no owner, `manual`, a secret (only its
    /// SHA-256 is kept) and exactly one redirect URI (the caller has checked
    /// it against the redirect rules). Returns `(client_id, secret)`; the
    /// secret exists nowhere else afterwards. Refused at
    /// `MAX_MANUAL_CLIENTS`.
    pub fn create_manual_client(
        &self,
        name: &str,
        redirect_uri: &str,
    ) -> Result<(String, String), String> {
        let name: String = name.trim().chars().take(MAX_CLIENT_NAME_CHARS).collect();
        let name = name.trim().to_string();
        if name.is_empty() {
            return Err("a name is required".into());
        }
        if redirect_uri.trim().is_empty() {
            return Err("a redirect address is required".into());
        }
        let mut g = self.lock();
        if g.clients.values().filter(|c| c.manual).count() >= MAX_MANUAL_CLIENTS {
            return Err(format!(
                "at most {MAX_MANUAL_CLIENTS} apps can be added by hand; remove one first"
            ));
        }
        // The id and the secret come from the same generator as every key and
        // token of this store (`rand::rng()`, a CSPRNG).
        let client_id = (0..8)
            .find_map(|_| {
                let raw: [u8; 18] = {
                    use rand::Rng as _;
                    rand::rng().random()
                };
                let id = format!("{MANUAL_CLIENT_PREFIX}{}", B64.encode(raw));
                (!g.clients.contains_key(&id)).then_some(id)
            })
            .ok_or("no unused client ID could be made; try again")?;
        let secret = B64.encode(fresh_key());
        g.clients.insert(
            client_id.clone(),
            Client {
                redirect_uris: vec![redirect_uri.to_string()],
                client_name: name,
                auth_method: "client_secret_basic".into(),
                secret_sha256: Some(sha256_hex(&secret)),
                created_at: now(),
                last_used: 0,
                owner: String::new(),
                manual: true,
            },
        );
        g.generation += 1;
        Ok((client_id, secret))
    }

    /// Remove an ESTABLISHED client and every refresh token issued to it.
    /// Its access tokens die at the next `/mcp` request (`check_bearer`
    /// requires an established client). Returns whether the client existed.
    /// (A sealed registration can't be removed — it simply expires.)
    pub fn remove_client(&self, client_id: &str) -> bool {
        let mut g = self.lock();
        if g.clients.remove(client_id).is_none() {
            return false;
        }
        // Its sealed registration must not resolve (and re-establish) again.
        let t = now();
        g.removed.retain(|_, until| *until > t);
        g.removed
            .insert(client_id.to_string(), t + SEALED_CLIENT_TTL_SECS);
        g.refresh.retain(|_, r| r.client_id != client_id);
        g.generation += 1;
        true
    }

    /// Established clients, newest first, with their live session counts.
    pub fn list_clients(&self) -> Vec<ClientInfo> {
        let g = self.lock();
        let t = now();
        let mut sessions: HashMap<&str, usize> = HashMap::new();
        for r in g.refresh.values().filter(|r| r.expires_at > t) {
            *sessions.entry(r.client_id.as_str()).or_default() += 1;
        }
        let mut v: Vec<ClientInfo> = g
            .clients
            .iter()
            .map(|(id, c)| ClientInfo {
                client_id: id.clone(),
                name: c.client_name.clone(),
                redirect_uris: c.redirect_uris.clone(),
                created_at: c.created_at,
                active_sessions: sessions.get(id.as_str()).copied().unwrap_or(0),
                manual: c.manual,
            })
            .collect();
        v.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then(a.client_id.cmp(&b.client_id))
        });
        v
    }

    // ── Access tokens (stateless, HMAC-signed) ──

    /// Mint a standalone access token (no refresh token, no epoch check).
    /// Production issuance goes through `issue_tokens`.
    #[cfg(test)]
    pub fn mint_access_token(
        &self,
        id: &TokenIdentity,
        client_id: &str,
        redirect_uri: &str,
        aud: &str,
    ) -> (String, i64) {
        let key = self.lock().key;
        (
            mint_with_key(&key, id, client_id, redirect_uri, aud),
            ACCESS_TOKEN_TTL_SECS,
        )
    }

    /// Verify signature (constant time), expiry and audience.
    pub fn verify_access_token(&self, token: &str, aud: &str) -> Option<AccessClaims> {
        if token.len() > 4096 {
            return None;
        }
        let mut parts = token.split('.');
        let (Some(prefix), Some(payload), Some(sig), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return None;
        };
        if prefix != TOKEN_PREFIX {
            return None;
        }
        let sig = B64.decode(sig.as_bytes()).ok()?;
        let key = self.lock().key;
        let mut mac = HmacSha256::new_from_slice(&key).ok()?;
        mac.update(format!("{prefix}.{payload}").as_bytes());
        mac.verify_slice(&sig).ok()?;
        let claims: AccessClaims =
            serde_json::from_slice(&B64.decode(payload.as_bytes()).ok()?).ok()?;
        (claims.exp > now() && claims.aud == aud).then_some(claims)
    }

    // ── Issuance (epoch-checked) ──

    /// Current revocation epoch — capture it when an authorization or refresh
    /// starts, and pass it to `issue_tokens`.
    pub fn epoch(&self) -> u64 {
        self.lock().epoch
    }

    /// Mint an access token + a refresh token in ONE critical section, refusing
    /// (`None`) if `revoke_all` ran since `expected_epoch` was captured or the
    /// client no longer exists. The client becomes (or stays) ESTABLISHED.
    /// `family = None` starts a new token family (a fresh authorization).
    pub fn issue_tokens(
        &self,
        id: &TokenIdentity,
        client_id: &str,
        redirect_uri: &str,
        aud: &str,
        family: Option<&str>,
        expected_epoch: u64,
    ) -> Option<TokenSet> {
        // Resolved before locking (the seal needs no lock); only used if the
        // client isn't established yet.
        let sealed = self.open_sealed_client(client_id);
        let mut g = self.lock();
        let sealed = sealed.filter(|_| !g.removed.contains_key(client_id));
        if g.epoch != expected_epoch || !g.establish(client_id, &identity_owner_key(id), sealed) {
            return None;
        }
        let family = family.map(String::from).unwrap_or_else(super::random_token);
        let access_token = mint_with_key(&g.key, id, client_id, redirect_uri, aud);
        let refresh_token = g.insert_refresh(client_id, id, redirect_uri, &family);
        Some(TokenSet {
            access_token,
            expires_in: ACCESS_TOKEN_TTL_SECS,
            refresh_token,
        })
    }

    // ── Refresh tokens (stored hashed, rotated on use, reuse-detected) ──

    /// Issue a refresh token in a new family (tests / helpers).
    #[cfg(test)]
    pub fn issue_refresh_token(
        &self,
        client_id: &str,
        id: &TokenIdentity,
        redirect_uri: &str,
    ) -> String {
        let family = super::random_token();
        self.lock()
            .insert_refresh(client_id, id, redirect_uri, &family)
    }

    /// `/token`'s refresh step. The presenting client (already authenticated)
    /// decides, from its STORED record, what happens: an app added by hand
    /// keeps its token (`kept`; nothing changes here — the issuance renews
    /// it), provided the token is its own and not expired; every other case
    /// is `rotate_refresh` (rotation, burn on mismatch or expiry, reuse
    /// detection), unchanged. One critical section.
    pub fn redeem_refresh(&self, token: &str, client_id: &str) -> Result<Redeemed, RefreshError> {
        let hash = sha256_hex(token);
        let mut guard = self.lock();
        let g = &mut *guard;
        if g.clients.get(client_id).is_some_and(Client::is_by_hand) {
            let t = now();
            if let Some(rec) = g
                .refresh
                .get(&hash)
                .filter(|r| r.client_id == client_id && r.expires_at > t)
            {
                return Ok(Redeemed {
                    record: rec.clone(),
                    epoch: g.epoch,
                    kept: true,
                });
            }
        }
        Self::rotate_refresh(g, hash, client_id).map(|(record, epoch)| Redeemed {
            record,
            epoch,
            kept: false,
        })
    }

    /// Issue for a KEPT refresh token (an app added by hand): in one critical
    /// section, refuse (`None`) if `revoke_all` ran since `expected_epoch`,
    /// the client is gone or not added by hand, or the token is gone, not its
    /// own or expired; else mint an access token from the STORED record
    /// (identity, redirect URI) and give the same refresh token back. Its 30
    /// days start again when the last start is a day old or more (one store
    /// write a day at most).
    pub fn renew_kept_refresh(
        &self,
        refresh_token: &str,
        client_id: &str,
        aud: &str,
        expected_epoch: u64,
    ) -> Option<TokenSet> {
        let hash = sha256_hex(refresh_token);
        let mut guard = self.lock();
        let g = &mut *guard;
        if g.epoch != expected_epoch || !g.clients.get(client_id).is_some_and(Client::is_by_hand) {
            return None;
        }
        let t = now();
        let rec = g
            .refresh
            .get_mut(&hash)
            .filter(|r| r.client_id == client_id && r.expires_at > t)?;
        let renew = t + REFRESH_TOKEN_TTL_SECS - rec.expires_at >= KEPT_REFRESH_RENEW_SECS;
        if renew {
            rec.expires_at = t + REFRESH_TOKEN_TTL_SECS;
        }
        let (identity, redirect_uri) = (rec.identity(), rec.redirect_uri.clone());
        if renew {
            g.generation += 1;
        }
        Some(TokenSet {
            access_token: mint_with_key(&g.key, &identity, client_id, &redirect_uri, aud),
            expires_in: ACCESS_TOKEN_TTL_SECS,
            refresh_token: refresh_token.to_string(),
        })
    }

    /// Consume a refresh token (single use) — `rotate_refresh` under the lock.
    /// Production goes through `redeem_refresh`.
    #[cfg(test)]
    pub fn redeem_refresh_token(
        &self,
        token: &str,
        client_id: &str,
    ) -> Result<(RefreshRecord, u64), RefreshError> {
        Self::rotate_refresh(&mut self.lock(), sha256_hex(token), client_id)
    }

    /// Consume a refresh token (single use). On success returns the record and
    /// the epoch at redemption (pass both to `issue_tokens`). A token presented
    /// by another client or expired is burned and refused. An already-rotated
    /// token revokes its entire family (`RefreshError::Reused`). An unknown
    /// token changes nothing (no store write).
    fn rotate_refresh(
        g: &mut Inner,
        hash: String,
        client_id: &str,
    ) -> Result<(RefreshRecord, u64), RefreshError> {
        if let Some(rec) = g.refresh.remove(&hash) {
            g.generation += 1;
            g.remember_used(
                hash,
                rec.family.clone(),
                rec.client_id.clone(),
                rec.expires_at,
            );
            if rec.expires_at > now() && rec.client_id == client_id {
                let epoch = g.epoch;
                return Ok((rec, epoch));
            }
            return Err(RefreshError::Invalid);
        }
        let Some(used) = g.used.get(&hash).cloned() else {
            return Err(RefreshError::Invalid);
        };
        // A quick same-client retry (response lost through the tunnel, or two
        // concurrent refreshes) is not theft: refuse, but keep the family.
        if used.client_id == client_id && now() - used.rotated_at < REUSE_GRACE_SECS {
            return Err(RefreshError::Invalid);
        }
        let before = g.refresh.len();
        g.refresh.retain(|_, r| r.family != used.family);
        if g.refresh.len() != before {
            g.generation += 1;
        }
        tracing::warn!(target: "oauth", revoked = before - g.refresh.len(), "refresh token REUSE detected — token family revoked");
        Err(RefreshError::Reused)
    }

    // ── Admin ──

    /// Rotate the signing key, drop every refresh token and bump the epoch.
    /// Returns how many refresh tokens were revoked.
    pub fn revoke_all(&self) -> usize {
        let mut g = self.lock();
        let n = g.refresh.len();
        g.refresh.clear();
        g.used.clear();
        g.key = fresh_key();
        g.epoch += 1;
        g.generation += 1;
        n
    }

    /// `(established clients, live refresh tokens)`.
    pub fn stats(&self) -> (usize, usize) {
        let g = self.lock();
        let t = now();
        (
            g.clients.len(),
            g.refresh.values().filter(|r| r.expires_at > t).count(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AUD: &str = "https://mcp.example.com/mcp";
    const RURI: &str = "https://app.example.com/cb";

    fn me() -> TokenIdentity {
        TokenIdentity {
            pid: "idp".into(),
            uiss: "https://idp.example.com".into(),
            sub: "user-1".into(),
            email: "me@example.com".into(),
        }
    }

    /// A store with one ESTABLISHED client `cid`.
    fn with_client() -> (Store, String) {
        let s = Store::in_memory();
        let (cid, _) = reg(&s, "C", "none");
        let sealed = s.open_sealed_client(&cid);
        assert!(s.lock().establish(&cid, "owner-a", sealed));
        (s, cid)
    }

    fn reg(s: &Store, name: &str, method: &str) -> (String, Option<String>) {
        s.register_client(vec![RURI.into()], name.into(), method.into())
            .unwrap()
    }

    #[test]
    fn access_token_roundtrip_and_tamper() {
        let s = Store::in_memory();
        let (tok, ttl) = s.mint_access_token(&me(), "cid", RURI, AUD);
        assert!(tok.starts_with("sfs2."));
        assert_eq!(ttl, ACCESS_TOKEN_TTL_SECS);
        let c = s.verify_access_token(&tok, AUD).expect("valid");
        assert_eq!(
            (c.pid.as_str(), c.uiss.as_str(), c.sub.as_str()),
            ("idp", "https://idp.example.com", "user-1")
        );
        assert_eq!(c.email, "me@example.com");
        assert_eq!(c.cid, "cid");
        assert_eq!(c.ruri, RURI, "grant bound to its redirect URI (F2)");
        // Wrong audience.
        assert!(s.verify_access_token(&tok, "https://other/mcp").is_none());
        // Tampered payload (claims swapped for another subject, old signature kept).
        let parts: Vec<&str> = tok.split('.').collect();
        let mut forged = s.verify_access_token(&tok, AUD).unwrap();
        forged.sub = "someone-else".into();
        let forged_claims = B64.encode(serde_json::to_vec(&forged).unwrap());
        assert!(s
            .verify_access_token(&format!("{}.{}.{}", parts[0], forged_claims, parts[2]), AUD)
            .is_none());
        // Garbage / wrong shape / other store's key.
        for bad in ["", "sfs2", "sfs2.a.b", "x.y.z", &format!("{tok}.extra")] {
            assert!(s.verify_access_token(bad, AUD).is_none(), "{bad}");
        }
        assert!(Store::in_memory().verify_access_token(&tok, AUD).is_none());
    }

    /// Tokens of an older shape never verify — the v1 email-only format, and
    /// the earlier v2 shape WITHOUT `ruri` — even when signed with the
    /// current key.
    #[test]
    fn older_format_access_tokens_rejected() {
        let s = Store::in_memory();
        let key = s.lock().key;
        let v1 = serde_json::json!({"sub":"me@example.com","cid":"c","aud":AUD,"iat":now(),"exp":now()+3600});
        let v2_no_ruri = serde_json::json!({"pid":"idp","uiss":"i","sub":"s","email":"","cid":"c","aud":AUD,"iat":now(),"exp":now()+3600});
        for claims in [&v1, &v2_no_ruri] {
            for prefix in ["sfs1", "sfs2"] {
                let input = format!("{prefix}.{}", B64.encode(claims.to_string()));
                let tok = format!("{input}.{}", B64.encode(sign(&key, &input)));
                assert!(
                    s.verify_access_token(&tok, AUD).is_none(),
                    "{prefix} {claims}"
                );
            }
        }
    }

    #[test]
    fn expired_access_token_rejected() {
        let s = Store::in_memory();
        let claims = AccessClaims {
            pid: "idp".into(),
            uiss: "i".into(),
            sub: "s".into(),
            email: String::new(),
            cid: "cid".into(),
            ruri: RURI.into(),
            aud: AUD.into(),
            iat: now() - 7200,
            exp: now() - 1,
        };
        let payload = B64.encode(serde_json::to_vec(&claims).unwrap());
        let input = format!("{TOKEN_PREFIX}.{payload}");
        let key = s.lock().key;
        let tok = format!("{input}.{}", B64.encode(sign(&key, &input)));
        assert!(s.verify_access_token(&tok, AUD).is_none());
    }

    #[test]
    fn refresh_tokens_single_use_and_client_bound() {
        let s = Store::in_memory();
        let rt = s.issue_refresh_token("cid", &me(), RURI);
        assert_eq!(
            s.redeem_refresh_token(&rt, "other").unwrap_err(),
            RefreshError::Invalid
        );
        assert!(
            s.redeem_refresh_token(&rt, "cid").is_err(),
            "burned by mismatch"
        );
        let rt = s.issue_refresh_token("cid", &me(), RURI);
        let (rec, _) = s.redeem_refresh_token(&rt, "cid").unwrap();
        assert_eq!(rec.identity(), me());
        assert_eq!(rec.redirect_uri, RURI);
        assert!(s.redeem_refresh_token(&rt, "cid").is_err(), "single use");
        assert!(s.redeem_refresh_token("never-issued", "cid").is_err());
    }

    #[test]
    fn refresh_reuse_revokes_family() {
        let (s, cid) = with_client();
        let first = s
            .issue_tokens(&me(), &cid, RURI, AUD, None, s.epoch())
            .unwrap();
        // Legit rotation.
        let (rec, ep) = s.redeem_refresh_token(&first.refresh_token, &cid).unwrap();
        let second = s
            .issue_tokens(&rec.identity(), &cid, RURI, AUD, Some(&rec.family), ep)
            .unwrap();
        // Unrelated family survives.
        let other = s
            .issue_tokens(&me(), &cid, RURI, AUD, None, s.epoch())
            .unwrap();
        // A quick same-client retry (lost response) is refused but harmless.
        assert_eq!(
            s.redeem_refresh_token(&first.refresh_token, &cid)
                .unwrap_err(),
            RefreshError::Invalid
        );
        assert!(
            s.lock().refresh.len() == 2,
            "family intact after a grace retry"
        );
        // Outside the grace window → treated as theft.
        for u in s.lock().used.values_mut() {
            u.rotated_at -= REUSE_GRACE_SECS + 1;
        }
        // Attacker replays the rotated-away token → whole family dies.
        assert_eq!(
            s.redeem_refresh_token(&first.refresh_token, &cid)
                .unwrap_err(),
            RefreshError::Reused
        );
        assert_eq!(
            s.redeem_refresh_token(&second.refresh_token, &cid)
                .unwrap_err(),
            RefreshError::Invalid,
            "current token of the reused family is revoked"
        );
        assert!(s.redeem_refresh_token(&other.refresh_token, &cid).is_ok());
    }

    #[test]
    fn reuse_by_another_client_is_never_graced() {
        let (s, cid) = with_client();
        let set = s
            .issue_tokens(&me(), &cid, RURI, AUD, None, s.epoch())
            .unwrap();
        let (rec, ep) = s.redeem_refresh_token(&set.refresh_token, &cid).unwrap();
        let next = s
            .issue_tokens(&rec.identity(), &cid, RURI, AUD, Some(&rec.family), ep)
            .unwrap();
        // Immediate replay by a DIFFERENT client → no grace, family revoked.
        assert_eq!(
            s.redeem_refresh_token(&set.refresh_token, "thief")
                .unwrap_err(),
            RefreshError::Reused
        );
        assert!(s.redeem_refresh_token(&next.refresh_token, &cid).is_err());
    }

    #[test]
    fn revoke_all_kills_access_refresh_and_inflight_issuance() {
        let (s, cid) = with_client();
        let set = s
            .issue_tokens(&me(), &cid, RURI, AUD, None, s.epoch())
            .unwrap();
        // A refresh redeemed just before the revocation…
        let rt2 = s
            .issue_tokens(&me(), &cid, RURI, AUD, None, s.epoch())
            .unwrap()
            .refresh_token;
        let (rec, ep) = s.redeem_refresh_token(&rt2, &cid).unwrap();
        assert_eq!(s.revoke_all(), 1);
        assert!(s.verify_access_token(&set.access_token, AUD).is_none());
        assert!(s.redeem_refresh_token(&set.refresh_token, &cid).is_err());
        // …can't mint tokens after it (epoch changed).
        assert!(s
            .issue_tokens(&rec.identity(), &cid, RURI, AUD, Some(&rec.family), ep)
            .is_none());
        assert!(s
            .issue_tokens(&me(), &cid, RURI, AUD, None, s.epoch())
            .is_some());
    }

    /// N2: registration is STATELESS — the sealed id resolves to the
    /// registration; the first issuance establishes it; issuance for an
    /// unknown/removed client is refused; listing/stats show established
    /// clients only; `remove_client` is for established clients.
    #[test]
    fn client_lifecycle_sealed_to_established() {
        let s = Store::in_memory();
        let (id, secret) = reg(&s, "C", "none");
        assert!(id.starts_with("sc1"));
        assert!(secret.is_none());
        let c = s.client(&id).unwrap();
        assert!(c.secret_sha256.is_none());
        assert_eq!(c.redirect_uris, vec![RURI.to_string()]);
        assert_eq!(c.client_name, "C");
        assert!((now() - c.created_at).abs() < 5, "issue time from the seal");
        assert!(s.established_client(&id).is_none(), "not stored at first");
        assert_eq!(s.stats().0, 0);
        assert!(s.list_clients().is_empty());
        let gen0 = s.lock().generation;
        let (id2, secret2) = reg(&s, "C", "client_secret_post");
        assert_eq!(
            s.client(&id2).unwrap().secret_sha256.unwrap(),
            sha256_hex(&secret2.unwrap()),
            "derived secret verified by recomputation"
        );
        assert_eq!(
            s.lock().generation,
            gen0,
            "registration never dirties the store"
        );
        assert!(
            s.lock().clients.is_empty(),
            "nothing stored for a registration"
        );
        let set = s
            .issue_tokens(&me(), &id, RURI, AUD, None, s.epoch())
            .unwrap();
        assert!(
            s.established_client(&id).is_some(),
            "established by first issuance"
        );
        let listed = s.list_clients();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].active_sessions, 1);
        assert!(s
            .issue_tokens(&me(), "never-registered", RURI, AUD, None, s.epoch())
            .is_none());
        // remove_client drops an established client and its refresh tokens,
        // and its sealed id can't resolve / re-establish afterwards.
        assert!(s.remove_client(&id));
        assert!(!s.remove_client(&id));
        assert!(s.client(&id).is_none(), "removed id no longer resolves");
        assert!(s
            .issue_tokens(&me(), &id, RURI, AUD, None, s.epoch())
            .is_none());
        assert!(s.redeem_refresh_token(&set.refresh_token, &id).is_err());
        assert!(
            !s.remove_client(&id2),
            "a sealed registration is not stored, so there is nothing to remove"
        );
    }

    /// N2: the seal is tamper-proof, time-limited (24 h), per-boot (another
    /// process's key → unknown client), and size-limited (1024).
    #[test]
    fn sealed_registration_rules() {
        let s = Store::in_memory();
        let (id, _) = reg(&s, "App", "none");
        // Typical single-redirect-URI id length (reported): well under 255.
        assert!(id.len() < 255, "{} chars", id.len());
        // Identical metadata → distinct clients (random nonce).
        let (twin, _) = reg(&s, "App", "none");
        assert_ne!(id, twin);
        let (a1, s1) = reg(&s, "Same", "client_secret_post");
        let (a2, s2) = reg(&s, "Same", "client_secret_post");
        assert_ne!(a1, a2);
        assert_ne!(s1, s2, "derived secrets differ too");
        // Another boot (fresh keys) can't open it.
        assert!(Store::in_memory().client(&id).is_none());
        // Any modification breaks the tag.
        let raw = B64.decode(&id[3..]).unwrap();
        for i in [0, 5, raw.len() / 2, raw.len() - 1] {
            let mut r = raw.clone();
            r[i] ^= 1;
            assert!(
                s.client(&format!("sc1{}", B64.encode(&r))).is_none(),
                "byte {i}"
            );
        }
        for bad in [
            "",
            "sc1",
            "sc1!!!",
            "nope",
            &format!("{id}x"),
            &id[..id.len() - 2],
        ] {
            assert!(s.client(bad).is_none(), "{bad}");
        }
        // 24 h window: build a correctly sealed id issued 24 h + 1 s ago.
        let mut payload = raw[..raw.len() - SEALED_MAC_LEN].to_vec();
        let old = u32::try_from(now() - SEALED_CLIENT_TTL_SECS - 1).unwrap();
        let at = 1 + SEALED_NONCE_LEN;
        payload[at..at + 4].copy_from_slice(&old.to_be_bytes());
        let tag = mac16(&s.client_seal_key, "sfs-client.", &payload);
        let mut aged = payload.clone();
        aged.extend_from_slice(&tag);
        assert!(
            s.client(&format!("sc1{}", B64.encode(&aged))).is_none(),
            "expired"
        );
        let fresh = u32::try_from(now() - SEALED_CLIENT_TTL_SECS + 60).unwrap();
        payload[at..at + 4].copy_from_slice(&fresh.to_be_bytes());
        let tag = mac16(&s.client_seal_key, "sfs-client.", &payload);
        payload.extend_from_slice(&tag);
        assert!(
            s.client(&format!("sc1{}", B64.encode(&payload))).is_some(),
            "within 24 h"
        );
        // Size limit.
        let long: Vec<String> = (0..10)
            .map(|n| format!("https://app.example.com/{n}/{}", "a".repeat(200)))
            .collect();
        let e = s
            .register_client(long, "x".into(), "none".into())
            .unwrap_err();
        assert!(e.contains("1024"), "{e}");
        assert!(s
            .register_client(vec![], "x".into(), "none".into())
            .is_err());
        assert!(s
            .register_client(vec![RURI.into()], "x".into(), "private_key_jwt".into())
            .is_err());
        // Names are kept to 40 characters.
        let (id, _) = reg(&s, &"n".repeat(100), "none");
        assert_eq!(
            s.client(&id).unwrap().client_name.len(),
            MAX_CLIENT_NAME_CHARS
        );
        // Derived secrets are bound to the id.
        let (a, sa) = reg(&s, "A", "client_secret_basic");
        let (b, _) = reg(&s, "B", "client_secret_basic");
        assert_ne!(
            s.client(&a).unwrap().secret_sha256,
            s.client(&b).unwrap().secret_sha256
        );
        assert_eq!(sa.unwrap(), s.derive_client_secret(&a));
    }

    /// Port of sr3_sealed_id_canonical_and_tamper: a sealed id has exactly
    /// one accepted encoding (no padding, no non-canonical trailing bits);
    /// tag or payload tampering fails.
    #[test]
    fn sealed_id_is_canonical_and_tamper_proof() {
        let s = Store::in_memory();
        let (id, _) = reg(&s, "App", "none");
        assert!(s.client(&id).is_some());
        let body = id.strip_prefix(SEALED_CLIENT_PREFIX).unwrap();
        let raw = B64.decode(body).unwrap();
        let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let last = body.chars().last().unwrap();
        let mut variants = vec![format!("{id}="), format!("{id}==")];
        for c in alphabet.chars().filter(|c| *c != last) {
            let v = format!("{SEALED_CLIENT_PREFIX}{}{c}", &body[..body.len() - 1]);
            if B64.decode(&v[3..]).map(|d| d == raw).unwrap_or(false) {
                variants.push(v);
            }
        }
        for v in &variants {
            assert!(s.client(v).is_none(), "alternate encoding accepted: {v}");
        }
        let mut t = raw.clone();
        let n = t.len() - 1;
        t[n] ^= 1;
        assert!(s
            .client(&format!("{SEALED_CLIENT_PREFIX}{}", B64.encode(&t)))
            .is_none());
        let mut t = raw.clone();
        t[20] ^= 1;
        assert!(s
            .client(&format!("{SEALED_CLIENT_PREFIX}{}", B64.encode(&t)))
            .is_none());
    }

    /// N2: 100 000 registrations allocate nothing that outlives the call and
    /// write nothing; an established client is untouched.
    #[tokio::test]
    async fn registration_flood_allocates_and_writes_nothing() {
        let dir = std::env::temp_dir().join(format!("sfs-oauth-store-n2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("store.json");
        let s = Store::load(path.clone());
        let (est, _) = reg(&s, "mine", "none");
        s.issue_tokens(&me(), &est, RURI, AUD, None, s.epoch())
            .unwrap();
        s.persist().await.unwrap();
        let gen = s.lock().generation;
        for _ in 0..100_000 {
            let _ = reg(&s, "spam", "none");
        }
        s.persist().await.unwrap();
        assert_eq!(s.lock().clients.len(), 1, "no table grew");
        assert_eq!(s.lock().generation, gen, "nothing became dirty");
        assert_eq!(s.write_count(), 1, "only the real issuance wrote");
        assert!(s.established_client(&est).is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// N2: one identity may hold at most 25 established clients (its own
    /// least recently used is evicted first, others' apps are untouched).
    #[test]
    fn per_identity_cap_evicts_own_lru_first() {
        let s = Store::in_memory();
        let other = TokenIdentity {
            sub: "other-user".into(),
            ..me()
        };
        let (others, _) = reg(&s, "theirs", "none");
        s.issue_tokens(&other, &others, RURI, AUD, None, s.epoch())
            .unwrap();
        let mut mine = Vec::new();
        for _ in 0..MAX_ESTABLISHED_PER_IDENTITY {
            let (id, _) = reg(&s, "mine", "none");
            s.issue_tokens(&me(), &id, RURI, AUD, None, s.epoch())
                .unwrap();
            mine.push(id);
        }
        {
            let mut g = s.lock();
            for (n, id) in mine.iter().enumerate() {
                g.clients.get_mut(id).unwrap().last_used = 1000 + n as i64;
            }
            g.clients.get_mut(&others).unwrap().last_used = 1; // globally the oldest
        }
        let (extra, _) = reg(&s, "mine", "none");
        s.issue_tokens(&me(), &extra, RURI, AUD, None, s.epoch())
            .unwrap();
        assert!(s.established_client(&mine[0]).is_none(), "own LRU evicted");
        assert!(
            s.established_client(&others).is_some(),
            "someone else's app kept"
        );
        assert_eq!(
            s.lock()
                .clients
                .values()
                .filter(|c| c.owner == identity_owner_key(&me()))
                .count(),
            MAX_ESTABLISHED_PER_IDENTITY
        );
    }

    /// The established table has its own cap; at the cap the LEAST RECENTLY
    /// USED established client is evicted (with its tokens).
    #[test]
    fn established_cap_evicts_least_recently_used() {
        let s = Store::in_memory();
        let mut ids = Vec::new();
        for n in 0..MAX_ESTABLISHED {
            let (id, _) = reg(&s, "c", "none");
            let sealed = s.open_sealed_client(&id);
            // Distinct owners so the per-identity cap doesn't interfere.
            assert!(s.lock().establish(&id, &format!("owner-{n}"), sealed));
            ids.push(id);
        }
        {
            let mut g = s.lock();
            for (n, id) in ids.iter().enumerate() {
                g.clients.get_mut(id).unwrap().last_used = 1000 + n as i64;
            }
            g.clients.get_mut(&ids[0]).unwrap().last_used = 5000; // recently used
        }
        let (new, _) = reg(&s, "c", "none");
        assert!(s
            .issue_tokens(&me(), &new, RURI, AUD, None, s.epoch())
            .is_some());
        assert_eq!(s.stats().0, MAX_ESTABLISHED);
        assert!(
            s.established_client(&ids[0]).is_some(),
            "recently used kept"
        );
        assert!(s.established_client(&ids[1]).is_none(), "LRU evicted");
    }

    #[tokio::test]
    async fn persistence_roundtrip() {
        let dir = std::env::temp_dir().join(format!("sfs-oauth-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("surgicalfs-oauth-store.json");
        let s = Store::load(path.clone());
        let (id, _) = reg(&s, "C", "none");
        let (unconfirmed, _) = reg(&s, "U", "none");
        let set = s
            .issue_tokens(&me(), &id, RURI, AUD, None, s.epoch())
            .unwrap();
        s.persist().await.unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            !text.contains(&set.refresh_token),
            "refresh token must be stored hashed only"
        );
        assert!(text.contains("\"version\": 2"));
        assert!(
            !text.contains(&unconfirmed),
            "registrations are never persisted"
        );
        let s2 = Store::load(path.clone());
        assert!(s2.established_client(&id).is_some());
        assert!(
            s2.client(&unconfirmed).is_none(),
            "a sealed id from before a restart is unknown (per-boot key)"
        );
        assert!(
            s2.verify_access_token(&set.access_token, AUD).is_some(),
            "key persisted"
        );
        let (rec, _) = s2.redeem_refresh_token(&set.refresh_token, &id).unwrap();
        assert_eq!(rec.redirect_uri, RURI);
        s2.persist().await.unwrap();
        // The rotated-away hash survives a restart, so reuse is still detected
        // (once outside the same-client grace window).
        let s3 = Store::load(path.clone());
        for u in s3.lock().used.values_mut() {
            u.rotated_at -= REUSE_GRACE_SECS + 1;
        }
        assert_eq!(
            s3.redeem_refresh_token(&set.refresh_token, &id)
                .unwrap_err(),
            RefreshError::Reused
        );
        assert_eq!(rec.identity(), me());
        // Corrupt file → fresh store, old tokens invalid.
        std::fs::write(&path, "garbage").unwrap();
        let s4 = Store::load(path.clone());
        assert!(s4.verify_access_token(&set.access_token, AUD).is_none());
        // Unknown future version → fresh store too.
        std::fs::write(&path, r#"{"version":9,"signing_key":"x"}"#).unwrap();
        assert!(Store::load(path).stats() == (0, 0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// F8 (store level): registrations and unknown refresh tokens never
    /// cause a file write; only persisted-state changes do.
    #[tokio::test]
    async fn unauthenticated_activity_never_writes_the_store() {
        let dir = std::env::temp_dir().join(format!("sfs-oauth-store-f8-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("store.json");
        let s = Store::load(path.clone());
        for _ in 0..10 {
            let (cid, _) = reg(&s, "x", "none");
            assert!(s.redeem_refresh_token("garbage", &cid).is_err());
            s.persist().await.unwrap();
        }
        assert_eq!(s.write_count(), 0);
        assert!(!path.exists());
        let (cid, _) = reg(&s, "x", "none");
        s.issue_tokens(&me(), &cid, RURI, AUD, None, s.epoch())
            .unwrap();
        s.persist().await.unwrap();
        s.persist().await.unwrap();
        assert_eq!(s.write_count(), 1, "one real change → exactly one write");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Store v1 → v2: the signing key and the registered clients are kept (as
    /// ESTABLISHED clients, so an app's client_id keeps working); every
    /// refresh / rotated token is dropped; the next persist writes v2.
    #[tokio::test]
    async fn store_v1_upgrade_keeps_clients_and_key_drops_tokens() {
        let dir = std::env::temp_dir().join(format!("sfs-oauth-store-v1-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.json");
        let key = [7u8; 32];
        let rec = |c: &str| serde_json::json!({"client_id": c, "sub": "me@example.com", "family": "f", "created_at": now(), "expires_at": now() + 999});
        let file = serde_json::json!({
            "version": 1,
            "signing_key": B64.encode(key),
            "clients": { "app-1": { "redirect_uris": ["https://app.example.com/cb"], "client_name": "App", "auth_method": "none", "created_at": 5 } },
            "refresh_tokens": { "h1": rec("app-1"), "h2": rec("app-1") },
            "used_refresh_tokens": { "h3": {"family": "f", "expires_at": now() + 999} },
        });
        std::fs::write(&path, file.to_string()).unwrap();
        let s = Store::load(path.clone());
        assert!(
            s.established_client("app-1").is_some(),
            "client kept as established"
        );
        assert_eq!(s.lock().key, key, "signing key kept");
        assert_eq!(s.stats(), (1, 0), "refresh tokens dropped");
        assert!(s.lock().used.is_empty(), "rotated tokens dropped");
        s.persist().await.unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"version\": 2"));
        assert!(Store::load(path).established_client("app-1").is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// F2: an earlier v2-shaped refresh record WITHOUT `redirect_uri` is
    /// dropped on load (never accepted); valid records, key and clients stay.
    #[tokio::test]
    async fn v2_refresh_record_without_redirect_uri_is_dropped() {
        let dir =
            std::env::temp_dir().join(format!("sfs-oauth-store-v2old-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.json");
        let good_token = "good-refresh-token";
        let old = serde_json::json!({"client_id": "app-1", "pid": "idp", "uiss": "i", "sub": "s", "email": "", "family": "f1", "created_at": now(), "expires_at": now() + 999});
        let mut good = old.clone();
        good["redirect_uri"] = serde_json::json!(RURI);
        good["family"] = serde_json::json!("f2");
        let file = serde_json::json!({
            "version": 2,
            "signing_key": B64.encode([9u8; 32]),
            "clients": { "app-1": { "redirect_uris": [RURI], "client_name": "App", "auth_method": "none", "created_at": 5 } },
            "refresh_tokens": { sha256_hex("old-refresh-token"): old, sha256_hex(good_token): good },
        });
        std::fs::write(&path, file.to_string()).unwrap();
        let s = Store::load(path);
        assert_eq!(
            s.stats(),
            (1, 1),
            "the record without redirect_uri is dropped"
        );
        assert!(s
            .redeem_refresh_token("old-refresh-token", "app-1")
            .is_err());
        let (rec, _) = s.redeem_refresh_token(good_token, "app-1").unwrap();
        assert_eq!(rec.redirect_uri, RURI);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ── Apps added by hand (0.7.2) ──

    /// Made at once: an established client marked `manual`, no owner, one
    /// redirect URI, a fresh id and secret; only the secret's hash is kept,
    /// in memory and on disk; it survives a restart; listed with its mark.
    #[tokio::test]
    async fn manual_client_is_stored_listed_and_keeps_only_a_hash() {
        let dir =
            std::env::temp_dir().join(format!("sfs-oauth-store-manual-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("store.json");
        let s = Store::load(path.clone());
        let gen0 = s.lock().generation;
        let (id, secret) = s.create_manual_client("  Work assistant ", RURI).unwrap();
        assert!(id.starts_with(MANUAL_CLIENT_PREFIX), "{id}");
        assert_eq!(id.len(), MANUAL_CLIENT_PREFIX.len() + 24);
        assert_eq!(
            B64.decode(&id[MANUAL_CLIENT_PREFIX.len()..]).unwrap().len(),
            18
        );
        assert_eq!(B64.decode(&secret).unwrap().len(), 32);
        assert!(
            s.lock().generation > gen0,
            "stored at once, so it is written"
        );
        let c = s.established_client(&id).expect("established at once");
        assert!(c.manual);
        assert_eq!(c.client_name, "Work assistant");
        assert_eq!(c.redirect_uris, vec![RURI.to_string()]);
        assert_eq!(
            c.secret_sha256.as_deref(),
            Some(sha256_hex(&secret).as_str())
        );
        assert!(c.owner.is_empty(), "no owner");
        assert!(s.client(&id).unwrap().manual, "THE resolver finds it");
        assert_eq!(s.manual_client_count(), 1);
        let listed = s.list_clients();
        assert_eq!(listed.len(), 1);
        assert!(listed[0].manual);
        assert_eq!(listed[0].name, "Work assistant");
        // A self-registered client is listed without the mark.
        let (sealed, _) = reg(&s, "C", "none");
        s.issue_tokens(&me(), &sealed, RURI, AUD, None, s.epoch())
            .unwrap();
        let listed = s.list_clients();
        assert!(
            !listed
                .iter()
                .find(|c| c.client_id == sealed)
                .unwrap()
                .manual
        );
        // Two apps never share an id or a secret; names are kept to 40 chars.
        let (id2, secret2) = s.create_manual_client(&"n".repeat(100), RURI).unwrap();
        assert_ne!(id, id2);
        assert_ne!(secret, secret2);
        assert_eq!(
            s.established_client(&id2).unwrap().client_name.len(),
            MAX_CLIENT_NAME_CHARS
        );
        assert!(
            s.create_manual_client("   ", RURI).is_err(),
            "a name is needed"
        );
        assert!(
            s.create_manual_client("X", "").is_err(),
            "an address is needed"
        );
        // On disk: the mark and the hash, never the secret.
        s.persist().await.unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains(&secret) && !text.contains(&secret2));
        assert!(text.contains(&sha256_hex(&secret)));
        assert!(text.contains("\"manual\": true"));
        let s2 = Store::load(path);
        assert!(s2.established_client(&id).unwrap().manual);
        assert!(!s2.established_client(&sealed).unwrap().manual);
        assert_eq!(s2.manual_client_count(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// At most 20 apps by hand; the 21st is refused with words that say so;
    /// removing one makes room.
    #[test]
    fn at_most_twenty_apps_by_hand() {
        let s = Store::in_memory();
        for n in 0..MAX_MANUAL_CLIENTS {
            s.create_manual_client(&format!("App {n}"), RURI).unwrap();
        }
        let e = s.create_manual_client("One more", RURI).unwrap_err();
        assert!(e.contains("20") && e.contains("by hand"), "{e}");
        assert_eq!(s.manual_client_count(), MAX_MANUAL_CLIENTS);
        assert_eq!(s.stats().0, MAX_MANUAL_CLIENTS);
        let id = s.list_clients()[0].client_id.clone();
        assert!(s.remove_client(&id));
        assert!(s.create_manual_client("Again", RURI).is_ok());
    }

    /// The per-identity cap: an app added by hand (even one the same person
    /// uses, even the least recently used of all) is never evicted and does
    /// not count toward the 25; the person's oldest self-registered app goes.
    #[test]
    fn manual_client_is_never_evicted_and_not_counted_per_person() {
        let s = Store::in_memory();
        let (manual, _) = s.create_manual_client("By hand", RURI).unwrap();
        s.issue_tokens(&me(), &manual, RURI, AUD, None, s.epoch())
            .unwrap();
        let mut mine = Vec::new();
        for _ in 0..MAX_ESTABLISHED_PER_IDENTITY {
            let (id, _) = reg(&s, "mine", "none");
            s.issue_tokens(&me(), &id, RURI, AUD, None, s.epoch())
                .unwrap();
            mine.push(id);
        }
        {
            let mut g = s.lock();
            for (n, id) in mine.iter().enumerate() {
                g.clients.get_mut(id).unwrap().last_used = 1000 + n as i64;
            }
            g.clients.get_mut(&manual).unwrap().last_used = 1; // the oldest of all
        }
        assert_eq!(s.stats().0, MAX_ESTABLISHED_PER_IDENTITY + 1);
        let (extra, _) = reg(&s, "mine", "none");
        s.issue_tokens(&me(), &extra, RURI, AUD, None, s.epoch())
            .unwrap();
        assert!(s.established_client(&manual).is_some(), "never evicted");
        assert!(
            s.established_client(&mine[0]).is_none(),
            "the person's oldest self-registered app goes"
        );
        assert!(s.established_client(&mine[1]).is_some());
        let owner = identity_owner_key(&me());
        assert_eq!(
            s.lock()
                .clients
                .values()
                .filter(|c| !c.manual && c.owner == owner)
                .count(),
            MAX_ESTABLISHED_PER_IDENTITY
        );
        assert!(s.established_client(&manual).unwrap().owner.is_empty());
    }

    /// The overall cap of 200 counts self-registered apps only and never
    /// evicts an app added by hand.
    #[test]
    fn overall_cap_never_evicts_manual_and_does_not_count_it() {
        let s = Store::in_memory();
        let (manual, _) = s.create_manual_client("By hand", RURI).unwrap();
        let mut ids = Vec::new();
        for n in 0..MAX_ESTABLISHED {
            let (id, _) = reg(&s, "c", "none");
            let sealed = s.open_sealed_client(&id);
            assert!(s.lock().establish(&id, &format!("owner-{n}"), sealed));
            ids.push(id);
        }
        {
            let mut g = s.lock();
            for (n, id) in ids.iter().enumerate() {
                g.clients.get_mut(id).unwrap().last_used = 1000 + n as i64;
            }
            g.clients.get_mut(&manual).unwrap().last_used = 1;
        }
        let (new, _) = reg(&s, "c", "none");
        assert!(s
            .issue_tokens(&me(), &new, RURI, AUD, None, s.epoch())
            .is_some());
        assert!(s.established_client(&manual).is_some(), "never evicted");
        assert!(
            s.established_client(&ids[0]).is_none(),
            "LRU self-registered"
        );
        assert!(s.established_client(&ids[1]).is_some());
        assert_eq!(s.stats().0, MAX_ESTABLISHED + 1, "200 self-registered + 1");
    }

    /// The refresh token of an app added by hand is kept: five uses in a
    /// row and two at the same moment all work, each with a fresh access
    /// token and the same refresh token; its 30 days start again at most once
    /// a day; the epoch, the client and the expiry are still checked.
    #[test]
    fn manual_refresh_token_is_kept_and_renewed() {
        let s = Store::in_memory();
        let (id, _) = s.create_manual_client("By hand", RURI).unwrap();
        let rt = s
            .issue_tokens(&me(), &id, RURI, AUD, None, s.epoch())
            .unwrap()
            .refresh_token;
        for _ in 0..5 {
            let r = s.redeem_refresh(&rt, &id).unwrap();
            assert!(r.kept);
            assert_eq!(r.record.identity(), me());
            assert_eq!(r.record.redirect_uri, RURI);
            let set = s.renew_kept_refresh(&rt, &id, AUD, r.epoch).unwrap();
            assert_eq!(set.refresh_token, rt, "the same refresh token back");
            assert_eq!(set.expires_in, ACCESS_TOKEN_TTL_SECS);
            let c = s.verify_access_token(&set.access_token, AUD).unwrap();
            assert_eq!(
                (c.cid.as_str(), c.ruri.as_str(), c.sub.as_str()),
                (id.as_str(), RURI, "user-1")
            );
        }
        // Twice at the same moment: both redeemed before either issues.
        let a = s.redeem_refresh(&rt, &id).unwrap();
        let b = s.redeem_refresh(&rt, &id).unwrap();
        assert!(s.renew_kept_refresh(&rt, &id, AUD, a.epoch).is_some());
        assert!(s.renew_kept_refresh(&rt, &id, AUD, b.epoch).is_some());
        assert_eq!(s.stats().1, 1, "still exactly one refresh token");
        assert!(s.lock().used.is_empty(), "nothing rotated away");
        // Renewed less than a day ago: nothing changes, nothing to write.
        let h = sha256_hex(&rt);
        let (gen, exp) = {
            let g = s.lock();
            (g.generation, g.refresh[&h].expires_at)
        };
        let r = s.redeem_refresh(&rt, &id).unwrap();
        s.renew_kept_refresh(&rt, &id, AUD, r.epoch).unwrap();
        assert_eq!(s.lock().generation, gen);
        assert_eq!(s.lock().refresh[&h].expires_at, exp);
        // A day or more since the last start: the 30 days start again (written).
        s.lock().refresh.get_mut(&h).unwrap().expires_at -= KEPT_REFRESH_RENEW_SECS + 5;
        let r = s.redeem_refresh(&rt, &id).unwrap();
        s.renew_kept_refresh(&rt, &id, AUD, r.epoch).unwrap();
        assert!(s.lock().refresh[&h].expires_at >= now() + REFRESH_TOKEN_TTL_SECS - 5);
        assert!(s.lock().generation > gen, "one write for the renewal");
        // A stale epoch (sign-out in between) mints nothing.
        let r = s.redeem_refresh(&rt, &id).unwrap();
        assert!(s.renew_kept_refresh(&rt, &id, AUD, r.epoch + 1).is_none());
        // An expired token is refused (and burned, as for every app).
        s.lock().refresh.get_mut(&h).unwrap().expires_at = now() - 1;
        assert_eq!(
            s.redeem_refresh(&rt, &id).unwrap_err(),
            RefreshError::Invalid
        );
        assert!(!s.lock().refresh.contains_key(&h));
        // Presented by another client: refused and burned, as for every app.
        let rt2 = s
            .issue_tokens(&me(), &id, RURI, AUD, None, s.epoch())
            .unwrap()
            .refresh_token;
        assert_eq!(
            s.redeem_refresh(&rt2, "someone-else").unwrap_err(),
            RefreshError::Invalid
        );
        assert!(s.redeem_refresh(&rt2, &id).is_err());
    }

    /// For a self-registered app nothing changed: `redeem_refresh` rotates
    /// the token, a quick retry is refused, a later reuse revokes the family;
    /// `renew_kept_refresh` refuses it.
    #[test]
    fn self_registered_refresh_still_rotates_through_redeem_refresh() {
        let (s, cid) = with_client();
        let first = s
            .issue_tokens(&me(), &cid, RURI, AUD, None, s.epoch())
            .unwrap();
        let r = s.redeem_refresh(&first.refresh_token, &cid).unwrap();
        assert!(!r.kept);
        assert!(
            s.renew_kept_refresh(&first.refresh_token, &cid, AUD, r.epoch)
                .is_none(),
            "only for an app added by hand"
        );
        let next = s
            .issue_tokens(
                &r.record.identity(),
                &cid,
                RURI,
                AUD,
                Some(&r.record.family),
                r.epoch,
            )
            .unwrap();
        assert_ne!(next.refresh_token, first.refresh_token, "rotated");
        assert_eq!(
            s.redeem_refresh(&first.refresh_token, &cid).unwrap_err(),
            RefreshError::Invalid
        );
        for u in s.lock().used.values_mut() {
            u.rotated_at -= REUSE_GRACE_SECS + 1;
        }
        assert_eq!(
            s.redeem_refresh(&first.refresh_token, &cid).unwrap_err(),
            RefreshError::Reused
        );
        assert!(
            s.redeem_refresh(&next.refresh_token, &cid).is_err(),
            "a token used twice signs the app out"
        );
    }

    /// "Sign out everyone" and removing the app end an app added by hand's
    /// tokens, also a refresh that was in flight.
    #[test]
    fn sign_out_everyone_and_removal_end_a_manual_apps_tokens() {
        let s = Store::in_memory();
        let (id, _) = s.create_manual_client("By hand", RURI).unwrap();
        let set = s
            .issue_tokens(&me(), &id, RURI, AUD, None, s.epoch())
            .unwrap();
        let in_flight = s.redeem_refresh(&set.refresh_token, &id).unwrap();
        assert_eq!(s.revoke_all(), 1);
        assert!(s.verify_access_token(&set.access_token, AUD).is_none());
        assert!(s.redeem_refresh(&set.refresh_token, &id).is_err());
        assert!(s
            .renew_kept_refresh(&set.refresh_token, &id, AUD, in_flight.epoch)
            .is_none());
        assert!(
            s.established_client(&id).is_some(),
            "the app itself stays, like every app"
        );
        let set = s
            .issue_tokens(&me(), &id, RURI, AUD, None, s.epoch())
            .unwrap();
        let in_flight = s.redeem_refresh(&set.refresh_token, &id).unwrap();
        assert!(s.remove_client(&id));
        assert!(s
            .renew_kept_refresh(&set.refresh_token, &id, AUD, in_flight.epoch)
            .is_none());
        assert!(s.redeem_refresh(&set.refresh_token, &id).is_err());
        assert!(s.client(&id).is_none());
        assert!(s
            .issue_tokens(&me(), &id, RURI, AUD, None, s.epoch())
            .is_none());
        assert_eq!(s.manual_client_count(), 0);
    }

    /// A store written by 0.7.1 (no `manual` field) loads; its clients are
    /// self-registered.
    #[test]
    fn store_without_the_manual_field_loads() {
        let dir =
            std::env::temp_dir().join(format!("sfs-oauth-store-nomanual-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.json");
        let file = serde_json::json!({
            "version": 2,
            "signing_key": B64.encode([5u8; 32]),
            "clients": {
                "app-1": { "redirect_uris": [RURI], "client_name": "App", "auth_method": "none", "created_at": 5 },
                "sfsapp_x": { "redirect_uris": [RURI], "client_name": "Hand", "auth_method": "client_secret_basic", "secret_sha256": "ab", "created_at": 6, "manual": true },
            },
        });
        std::fs::write(&path, file.to_string()).unwrap();
        let s = Store::load(path);
        assert_eq!(s.stats().0, 2);
        assert!(!s.established_client("app-1").unwrap().manual);
        assert!(s.established_client("sfsapp_x").unwrap().manual);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ── Fix round after the review of part 2 ──

    /// At the limit of 500 live refresh tokens the one that EXPIRES first is
    /// pushed out. A kept token (an app added by hand) keeps the date of its
    /// first sign-in, so by the date it would be the first to go after a
    /// month; its 30 days start again at each renewal, so by the expiry it is
    /// not.
    #[test]
    fn kept_token_is_not_the_first_to_go_at_the_token_limit() {
        let s = Store::in_memory();
        let (manual, _) = s.create_manual_client("By hand", RURI).unwrap();
        let kept = s
            .issue_tokens(&me(), &manual, RURI, AUD, None, s.epoch())
            .unwrap()
            .refresh_token;
        let kept_hash = sha256_hex(&kept);
        // First signed in 40 days ago; renewed since (its expiry is 30 days off).
        s.lock().refresh.get_mut(&kept_hash).unwrap().created_at = now() - 40 * 24 * 3600;
        let mut others = Vec::new();
        for _ in 0..(MAX_REFRESH_TOKENS - 1) {
            others.push(sha256_hex(&s.issue_refresh_token("sc1-other", &me(), RURI)));
        }
        // One of them expires before all the rest.
        let first_out = others[7].clone();
        s.lock().refresh.get_mut(&first_out).unwrap().expires_at = now() + 3600;
        assert_eq!(s.stats().1, MAX_REFRESH_TOKENS);
        // One more sign-in at the limit.
        let newest = sha256_hex(&s.issue_refresh_token("sc1-other", &me(), RURI));
        let g = s.lock();
        assert_eq!(g.refresh.len(), MAX_REFRESH_TOKENS, "still at the limit");
        assert!(g.refresh.contains_key(&kept_hash), "the kept token stays");
        assert!(g.refresh.contains_key(&newest));
        assert!(
            !g.refresh.contains_key(&first_out),
            "the token that expires first is pushed out"
        );
    }

    /// An in-memory store has no file; a store loaded from a path has one,
    /// also before anything was written to it.
    #[test]
    fn a_store_knows_whether_it_has_a_file() {
        assert!(!Store::in_memory().is_persistent());
        let dir = std::env::temp_dir().join(format!("sfs-oauth-store-pers-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let s = Store::load(dir.join("store.json"));
        assert!(s.is_persistent());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `is_by_hand` is the mark AND a stored secret; a record with the mark
    /// and no secret hash (no flow makes one) is an ordinary app at every
    /// place in the store: its refresh token rotates and is never kept.
    #[test]
    fn a_mark_without_a_secret_is_an_ordinary_app_in_the_store() {
        let record = |manual: bool, secret: Option<&str>| Client {
            redirect_uris: vec![RURI.into()],
            client_name: "X".into(),
            auth_method: "none".into(),
            secret_sha256: secret.map(sha256_hex),
            created_at: now(),
            last_used: 0,
            owner: String::new(),
            manual,
        };
        assert!(record(true, Some("s")).is_by_hand());
        assert!(
            !record(true, None).is_by_hand(),
            "the mark alone is not enough"
        );
        assert!(
            !record(false, Some("s")).is_by_hand(),
            "a secret alone is not either"
        );
        assert!(!record(false, None).is_by_hand());

        let s = Store::in_memory();
        s.put_client_for_tests("marked", record(true, None));
        let rt = s
            .issue_tokens(&me(), "marked", RURI, AUD, None, s.epoch())
            .unwrap()
            .refresh_token;
        let rt2 = s
            .issue_tokens(&me(), "marked", RURI, AUD, None, s.epoch())
            .unwrap()
            .refresh_token;
        // renew_kept_refresh refuses it and leaves the token where it was.
        assert!(s
            .renew_kept_refresh(&rt2, "marked", AUD, s.epoch())
            .is_none());
        assert!(s.lock().refresh.contains_key(&sha256_hex(&rt2)));
        // redeem_refresh rotates: not kept, the token is used up.
        let r = s.redeem_refresh(&rt, "marked").unwrap();
        assert!(!r.kept);
        assert!(!s.lock().refresh.contains_key(&sha256_hex(&rt)));
        assert!(s.lock().used.contains_key(&sha256_hex(&rt)));
        assert_eq!(
            s.redeem_refresh(&rt, "marked").unwrap_err(),
            RefreshError::Invalid
        );
    }

    /// Another app added by hand, with its own secret, cannot use this
    /// app's kept token: refused, and the token is used up (as a token
    /// presented by another client is today); the client check in
    /// `renew_kept_refresh` holds on its own.
    #[test]
    fn another_app_by_hand_cannot_use_a_kept_token() {
        let s = Store::in_memory();
        let (a, _) = s.create_manual_client("A", RURI).unwrap();
        let (b, _) = s.create_manual_client("B", RURI).unwrap();
        // The check in `renew_kept_refresh` alone: it mints nothing for B and
        // leaves A's token where it was.
        let rt = s
            .issue_tokens(&me(), &a, RURI, AUD, None, s.epoch())
            .unwrap()
            .refresh_token;
        assert!(s.renew_kept_refresh(&rt, &b, AUD, s.epoch()).is_none());
        assert!(
            s.redeem_refresh(&rt, &a).unwrap().kept,
            "A's token is intact"
        );
        // `redeem_refresh`: B presents A's token.
        let res = s.redeem_refresh(&rt, &b);
        assert_eq!(res.unwrap_err(), RefreshError::Invalid);
        assert!(
            s.redeem_refresh(&rt, &a).is_err(),
            "burned for A too, as for every app"
        );
        // A stranger (any other client) presenting a leaked kept token burns it too.
        let rt = s
            .issue_tokens(&me(), &a, RURI, AUD, None, s.epoch())
            .unwrap()
            .refresh_token;
        let (sealed, _) = reg(&s, "anyone", "none");
        assert!(s.redeem_refresh(&rt, &sealed).is_err());
        assert!(s.redeem_refresh(&rt, &a).is_err());
    }

    /// A refused refresh ends a kept token — only the token of the app that
    /// presents it, and only for an app added by hand (the others' tokens are
    /// ended by rotation).
    #[test]
    fn a_refused_refresh_ends_only_a_kept_token_of_its_own_app() {
        let s = Store::in_memory();
        let (a, _) = s.create_manual_client("A", RURI).unwrap();
        let (b, _) = s.create_manual_client("B", RURI).unwrap();
        let (sealed, _) = reg(&s, "Self", "none");
        let issue = |cid: &str| {
            s.issue_tokens(&me(), cid, RURI, AUD, None, s.epoch())
                .unwrap()
                .refresh_token
        };
        let (rt_a, rt_b, rt_s) = (issue(&a), issue(&b), issue(&sealed));
        let gen = s.lock().generation;
        assert!(!s.end_kept_refresh(&rt_a, &b), "not B's token");
        assert!(!s.end_kept_refresh(&rt_s, &sealed), "not an ordinary app's");
        assert!(!s.end_kept_refresh("never-issued", &a));
        assert_eq!(
            s.lock().generation,
            gen,
            "nothing changed, nothing to write"
        );
        assert_eq!(s.stats().1, 3);
        assert!(s.end_kept_refresh(&rt_a, &a));
        assert!(s.lock().generation > gen, "one write for the end");
        assert_eq!(s.stats().1, 2);
        assert_eq!(
            s.redeem_refresh(&rt_a, &a).unwrap_err(),
            RefreshError::Invalid
        );
        assert!(s.redeem_refresh(&rt_b, &b).unwrap().kept, "B's is intact");
        assert!(!s.redeem_refresh(&rt_s, &sealed).unwrap().kept);
    }
}
