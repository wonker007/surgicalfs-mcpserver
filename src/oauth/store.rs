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
//! Refresh tokens rotate on every use and belong to a *family* (one per
//! authorization). Presenting an already-rotated token is treated as theft: the
//! whole family is revoked (OAuth 2.1 §4.3.1 / BCP refresh-token reuse
//! detection).
//!
//! "Sign out all clients" rotates the key (every outstanding access token dies
//! immediately), drops every refresh token and bumps a revocation **epoch**:
//! token issuance that started before the revocation (a code issued, or a
//! refresh token redeemed, under the old epoch) is refused, so an in-flight
//! request can't mint a token that outlives the revocation.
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
/// Refresh-token lifetime (seconds); rotated on every use.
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
/// Live refresh-token cap (expired ones are pruned first, then oldest).
const MAX_REFRESH_TOKENS: usize = 500;
/// Remembered rotated-token hashes (reuse detection), oldest dropped first.
const MAX_USED_REFRESH: usize = 2000;
const TOKEN_PREFIX: &str = "sfs2";
/// On-disk store format version.
const STORE_VERSION: u32 = 2;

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
        while self.refresh.len() >= MAX_REFRESH_TOKENS {
            let oldest = self
                .refresh
                .iter()
                .min_by_key(|(_, r)| r.created_at)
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
            .filter(|(_, c)| pick(c))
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
        while self.clients.values().filter(|c| c.owner == owner).count()
            >= MAX_ESTABLISHED_PER_IDENTITY
        {
            if !self.evict_lru(|c| c.owner == owner) {
                break;
            }
            tracing::warn!(target: "oauth", "per-identity client cap reached: that identity's least recently used client evicted");
        }
        while self.clients.len() >= MAX_ESTABLISHED {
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

    /// Consume a refresh token (single use). On success returns the record and
    /// the epoch at redemption (pass both to `issue_tokens`). A token presented
    /// by another client or expired is burned and refused. An already-rotated
    /// token revokes its entire family (`RefreshError::Reused`). An unknown
    /// token changes nothing (no store write).
    pub fn redeem_refresh_token(
        &self,
        token: &str,
        client_id: &str,
    ) -> Result<(RefreshRecord, u64), RefreshError> {
        let hash = sha256_hex(token);
        let mut g = self.lock();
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
}
