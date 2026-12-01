//! Full-mode OAuth persistence and token cryptography.
//!
//! What is stored (`surgicalfs-oauth-store.json`, rewritten atomically,
//! owner-only ACL — it holds the signing key):
//! - the 32-byte HMAC-SHA256 **signing key** for access tokens,
//! - registered **clients** (RFC 7591; client secrets only as SHA-256 hashes),
//! - **refresh tokens only as SHA-256 hashes** (client, subject, family, expiry),
//! - hashes of already-**rotated** refresh tokens, for reuse detection.
//!
//! Access tokens are stateless and self-verifying:
//! `sfs1.<base64url(JSON claims)>.<base64url(HMAC-SHA256(key, "sfs1.<claims>"))>`
//! with claims `{sub, cid, aud, iat, exp}`. Verifying one costs an HMAC and no
//! I/O, so the `/mcp` guard adds negligible latency.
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
//! The store survives restarts, so a deploy doesn't sign Claude out. A missing
//! or unreadable store is replaced by a fresh one (new key ⇒ clients must
//! re-authorize) — logged, never fatal.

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
/// Registered-client cap. Registration is reachable by anyone who passes the
/// edge, so the table is bounded; eviction prefers clients with no live
/// refresh token, oldest first.
const MAX_CLIENTS: usize = 200;
/// Live refresh-token cap (expired ones are pruned first, then oldest).
const MAX_REFRESH_TOKENS: usize = 500;
/// Remembered rotated-token hashes (reuse detection), oldest dropped first.
const MAX_USED_REFRESH: usize = 2000;
const TOKEN_PREFIX: &str = "sfs1";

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
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RefreshRecord {
    pub client_id: String,
    pub sub: String,
    /// Token family (one per authorization); reuse revokes the whole family.
    #[serde(default)]
    pub family: String,
    pub created_at: i64,
    pub expires_at: i64,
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

/// Verified access-token claims.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct AccessClaims {
    pub sub: String,
    pub cid: String,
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

#[derive(Serialize, Deserialize)]
struct StoreFile {
    version: u32,
    signing_key: String,
    #[serde(default)]
    clients: HashMap<String, Client>,
    #[serde(default)]
    refresh_tokens: HashMap<String, RefreshRecord>,
    #[serde(default)]
    used_refresh_tokens: HashMap<String, UsedRecord>,
}

struct Inner {
    key: [u8; 32],
    clients: HashMap<String, Client>,
    /// Keyed by SHA-256 hex of the refresh token.
    refresh: HashMap<String, RefreshRecord>,
    /// Rotated refresh-token hashes → family (reuse detection).
    used: HashMap<String, UsedRecord>,
    /// Bumped by `revoke_all`; issuance started under an older epoch is refused.
    epoch: u64,
    /// Bumped on every mutation; persistence writes only newer generations.
    generation: u64,
}

pub struct Store {
    path: Option<PathBuf>,
    inner: Mutex<Inner>,
    /// Serializes file writes and remembers the last generation written, so a
    /// slow older write can never overwrite a newer state.
    written: tokio::sync::Mutex<u64>,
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

fn mint_with_key(key: &[u8; 32], sub: &str, client_id: &str, aud: &str) -> String {
    let iat = now();
    let claims = AccessClaims {
        sub: sub.to_string(),
        cid: client_id.to_string(),
        aud: aud.to_string(),
        iat,
        exp: iat + ACCESS_TOKEN_TTL_SECS,
    };
    let payload = B64.encode(serde_json::to_vec(&claims).unwrap_or_default());
    let signing_input = format!("{TOKEN_PREFIX}.{payload}");
    let sig = B64.encode(sign(key, &signing_input));
    format!("{signing_input}.{sig}")
}

impl Inner {
    fn insert_refresh(&mut self, client_id: &str, sub: &str, family: &str) -> String {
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
                sub: sub.to_string(),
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
        Self {
            path,
            inner: Mutex::new(Inner {
                key,
                clients,
                refresh,
                used,
                epoch: 0,
                generation: 0,
            }),
            written: tokio::sync::Mutex::new(0),
        }
    }

    /// Load from `path`; absent or unreadable → a fresh store (logged).
    pub fn load(path: PathBuf) -> Self {
        let parsed = match std::fs::read_to_string(&path) {
            Ok(text) => match serde_json::from_str::<StoreFile>(&text) {
                Ok(f) => match B64.decode(f.signing_key.as_bytes()) {
                    Ok(k) if k.len() == 32 => {
                        let mut key = [0u8; 32];
                        key.copy_from_slice(&k);
                        Some((key, f.clients, f.refresh_tokens, f.used_refresh_tokens))
                    }
                    _ => {
                        tracing::error!(target: "oauth", "OAuth store has an invalid signing key; starting fresh (clients must re-authorize)");
                        None
                    }
                },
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
            Some((key, clients, refresh, used)) => {
                let s = Self::from_parts(Some(path), key, clients, refresh, used);
                {
                    let mut g = s.lock();
                    let t = now();
                    g.refresh.retain(|_, r| r.expires_at > t);
                    g.used.retain(|_, u| u.expires_at > t);
                    // Records from before token families existed: give each its
                    // own family so one reuse can't revoke all of them.
                    for r in g.refresh.values_mut().filter(|r| r.family.is_empty()) {
                        r.family = super::random_token();
                    }
                    for u in g.used.values_mut().filter(|u| u.family.is_empty()) {
                        u.family = super::random_token();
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

    /// Persist the current state (no-op for in-memory stores). The in-memory
    /// state stays authoritative either way; the error is returned so callers
    /// where durability matters (revocation) can surface it.
    pub async fn persist(&self) -> Result<(), String> {
        let Some(path) = self.path.clone() else {
            return Ok(());
        };
        let mut written = self.written.lock().await;
        let (generation, json) = {
            let g = self.lock();
            let file = StoreFile {
                version: 1,
                signing_key: B64.encode(g.key),
                clients: g.clients.clone(),
                refresh_tokens: g.refresh.clone(),
                used_refresh_tokens: g.used.clone(),
            };
            (g.generation, serde_json::to_string_pretty(&file))
        };
        if generation <= *written {
            return Ok(());
        }
        let json = json.map_err(|e| format!("serialize failed: {e}"))?;
        let res = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let tmp = path.with_extension("json.tmp");
            std::fs::write(&tmp, json)?;
            std::fs::rename(&tmp, &path)?;
            // The renamed file carries the tmp file's (inherited) ACL, so this
            // must run on every write. Writers are not floodable from outside:
            // `/register` does not persist (see full.rs); `/token` needs a valid
            // code or refresh token; an unknown token changes nothing, so the
            // generation check skips the write.
            crate::state::restrict_owner_acl(&path);
            Ok(())
        })
        .await;
        let err = match res {
            Ok(Ok(())) => {
                *written = generation;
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

    /// Register a client. Returns `(client_id, Some(secret))` for confidential
    /// clients, `(client_id, None)` for public ones.
    pub fn register_client(
        &self,
        redirect_uris: Vec<String>,
        client_name: String,
        auth_method: String,
    ) -> (String, Option<String>) {
        let client_id = super::random_token();
        let secret = (auth_method != "none").then(super::random_token);
        let mut g = self.lock();
        if g.clients.len() >= MAX_CLIENTS {
            let in_use: std::collections::HashSet<String> =
                g.refresh.values().map(|r| r.client_id.clone()).collect();
            let victim = g
                .clients
                .iter()
                .min_by_key(|(id, c)| (in_use.contains(*id), c.created_at))
                .map(|(id, _)| id.clone());
            if let Some(v) = victim {
                g.clients.remove(&v);
                g.refresh.retain(|_, r| r.client_id != v);
            }
        }
        g.clients.insert(
            client_id.clone(),
            Client {
                redirect_uris,
                client_name,
                auth_method,
                secret_sha256: secret.as_deref().map(sha256_hex),
                created_at: now(),
            },
        );
        g.generation += 1;
        (client_id, secret)
    }

    pub fn client(&self, client_id: &str) -> Option<Client> {
        self.lock().clients.get(client_id).cloned()
    }

    // ── Access tokens (stateless, HMAC-signed) ──

    /// Mint a standalone access token (no refresh token, no epoch check).
    /// Production issuance goes through `issue_tokens`.
    #[cfg(test)]
    pub fn mint_access_token(&self, sub: &str, client_id: &str, aud: &str) -> (String, i64) {
        let key = self.lock().key;
        (
            mint_with_key(&key, sub, client_id, aud),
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
    /// (`None`) if `revoke_all` ran since `expected_epoch` was captured.
    /// `family = None` starts a new token family (a fresh authorization).
    pub fn issue_tokens(
        &self,
        sub: &str,
        client_id: &str,
        aud: &str,
        family: Option<&str>,
        expected_epoch: u64,
    ) -> Option<TokenSet> {
        let mut g = self.lock();
        if g.epoch != expected_epoch {
            return None;
        }
        let family = family.map(String::from).unwrap_or_else(super::random_token);
        let access_token = mint_with_key(&g.key, sub, client_id, aud);
        let refresh_token = g.insert_refresh(client_id, sub, &family);
        Some(TokenSet {
            access_token,
            expires_in: ACCESS_TOKEN_TTL_SECS,
            refresh_token,
        })
    }

    // ── Refresh tokens (stored hashed, rotated on use, reuse-detected) ──

    /// Issue a refresh token in a new family (tests / helpers).
    #[cfg(test)]
    pub fn issue_refresh_token(&self, client_id: &str, sub: &str) -> String {
        let family = super::random_token();
        self.lock().insert_refresh(client_id, sub, &family)
    }

    /// Consume a refresh token (single use). On success returns the record and
    /// the epoch at redemption (pass both to `issue_tokens`). A token presented
    /// by another client or expired is burned and refused. An already-rotated
    /// token revokes its entire family (`RefreshError::Reused`).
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

    /// `(registered clients, live refresh tokens)`.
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

    #[test]
    fn access_token_roundtrip_and_tamper() {
        let s = Store::in_memory();
        let (tok, ttl) = s.mint_access_token("me@example.com", "cid", AUD);
        assert_eq!(ttl, ACCESS_TOKEN_TTL_SECS);
        let c = s.verify_access_token(&tok, AUD).expect("valid");
        assert_eq!(c.sub, "me@example.com");
        assert_eq!(c.cid, "cid");
        // Wrong audience.
        assert!(s.verify_access_token(&tok, "https://other/mcp").is_none());
        // Tampered payload (claims swapped for another sub, old signature kept).
        let parts: Vec<&str> = tok.split('.').collect();
        let forged_claims = B64.encode(
            serde_json::to_vec(&AccessClaims {
                sub: "evil@example.com".into(),
                cid: "cid".into(),
                aud: AUD.into(),
                iat: now(),
                exp: now() + 3600,
            })
            .unwrap(),
        );
        assert!(s
            .verify_access_token(&format!("{}.{}.{}", parts[0], forged_claims, parts[2]), AUD)
            .is_none());
        // Garbage / wrong shape / other store's key.
        for bad in ["", "sfs1", "sfs1.a.b", "x.y.z", &format!("{tok}.extra")] {
            assert!(s.verify_access_token(bad, AUD).is_none(), "{bad}");
        }
        assert!(Store::in_memory().verify_access_token(&tok, AUD).is_none());
    }

    #[test]
    fn expired_access_token_rejected() {
        let s = Store::in_memory();
        let claims = AccessClaims {
            sub: "me@example.com".into(),
            cid: "cid".into(),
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
        let rt = s.issue_refresh_token("cid", "me@example.com");
        assert_eq!(
            s.redeem_refresh_token(&rt, "other").unwrap_err(),
            RefreshError::Invalid
        );
        assert!(
            s.redeem_refresh_token(&rt, "cid").is_err(),
            "burned by mismatch"
        );
        let rt = s.issue_refresh_token("cid", "me@example.com");
        assert_eq!(
            s.redeem_refresh_token(&rt, "cid").unwrap().0.sub,
            "me@example.com"
        );
        assert!(s.redeem_refresh_token(&rt, "cid").is_err(), "single use");
        assert!(s.redeem_refresh_token("never-issued", "cid").is_err());
    }

    #[test]
    fn refresh_reuse_revokes_family() {
        let s = Store::in_memory();
        let first = s
            .issue_tokens("me@example.com", "cid", AUD, None, s.epoch())
            .unwrap();
        // Legit rotation.
        let (rec, ep) = s.redeem_refresh_token(&first.refresh_token, "cid").unwrap();
        let second = s
            .issue_tokens(&rec.sub, "cid", AUD, Some(&rec.family), ep)
            .unwrap();
        // Unrelated family survives.
        let other = s
            .issue_tokens("me@example.com", "cid", AUD, None, s.epoch())
            .unwrap();
        // A quick same-client retry (lost response) is refused but harmless.
        assert_eq!(
            s.redeem_refresh_token(&first.refresh_token, "cid")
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
            s.redeem_refresh_token(&first.refresh_token, "cid")
                .unwrap_err(),
            RefreshError::Reused
        );
        assert_eq!(
            s.redeem_refresh_token(&second.refresh_token, "cid")
                .unwrap_err(),
            RefreshError::Invalid,
            "current token of the reused family is revoked"
        );
        assert!(s.redeem_refresh_token(&other.refresh_token, "cid").is_ok());
    }

    #[test]
    fn reuse_by_another_client_is_never_graced_and_legacy_families_split() {
        let s = Store::in_memory();
        let set = s
            .issue_tokens("me@example.com", "cid", AUD, None, s.epoch())
            .unwrap();
        let (rec, ep) = s.redeem_refresh_token(&set.refresh_token, "cid").unwrap();
        let next = s
            .issue_tokens(&rec.sub, "cid", AUD, Some(&rec.family), ep)
            .unwrap();
        // Immediate replay by a DIFFERENT client → no grace, family revoked.
        assert_eq!(
            s.redeem_refresh_token(&set.refresh_token, "thief")
                .unwrap_err(),
            RefreshError::Reused
        );
        assert!(s.redeem_refresh_token(&next.refresh_token, "cid").is_err());

        // Pre-family records (family = "") each get their own family on load.
        let dir = std::env::temp_dir().join(format!("sfs-oauth-legacy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.json");
        let rec = |c: &str| serde_json::json!({"client_id": c, "sub": "me@example.com", "created_at": now(), "expires_at": now() + 999});
        let file = serde_json::json!({
            "version": 1,
            "signing_key": B64.encode([7u8; 32]),
            "refresh_tokens": { "h1": rec("a"), "h2": rec("b") },
        });
        std::fs::write(&path, file.to_string()).unwrap();
        let s = Store::load(path);
        let g = s.lock();
        let fams: std::collections::HashSet<_> =
            g.refresh.values().map(|r| r.family.clone()).collect();
        assert_eq!(fams.len(), 2);
        assert!(!fams.contains(""));
        drop(g);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn revoke_all_kills_access_refresh_and_inflight_issuance() {
        let s = Store::in_memory();
        let set = s
            .issue_tokens("me@example.com", "cid", AUD, None, s.epoch())
            .unwrap();
        // A refresh redeemed just before the revocation…
        let rt2 = s
            .issue_tokens("me@example.com", "cid", AUD, None, s.epoch())
            .unwrap()
            .refresh_token;
        let (rec, ep) = s.redeem_refresh_token(&rt2, "cid").unwrap();
        assert_eq!(s.revoke_all(), 1);
        assert!(s.verify_access_token(&set.access_token, AUD).is_none());
        assert!(s.redeem_refresh_token(&set.refresh_token, "cid").is_err());
        // …can't mint tokens after it (epoch changed).
        assert!(s
            .issue_tokens(&rec.sub, "cid", AUD, Some(&rec.family), ep)
            .is_none());
        assert!(s
            .issue_tokens("me@example.com", "cid", AUD, None, s.epoch())
            .is_some());
    }

    #[test]
    fn client_registration_and_cap() {
        let s = Store::in_memory();
        let (id, secret) =
            s.register_client(vec!["https://x/cb".into()], "C".into(), "none".into());
        assert!(secret.is_none());
        assert!(s.client(&id).unwrap().secret_sha256.is_none());
        let (id2, secret2) = s.register_client(
            vec!["https://x/cb".into()],
            "C".into(),
            "client_secret_post".into(),
        );
        let secret2 = secret2.unwrap();
        assert_eq!(
            s.client(&id2).unwrap().secret_sha256.unwrap(),
            sha256_hex(&secret2)
        );
        // A client with a live refresh token survives eviction pressure.
        let _rt = s.issue_refresh_token(&id, "me@example.com");
        for _ in 0..MAX_CLIENTS + 10 {
            s.register_client(vec!["https://x/cb".into()], "spam".into(), "none".into());
        }
        assert_eq!(s.stats().0, MAX_CLIENTS);
        assert!(s.client(&id).is_some(), "in-use client must not be evicted");
    }

    #[tokio::test]
    async fn persistence_roundtrip() {
        let dir = std::env::temp_dir().join(format!("sfs-oauth-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("surgicalfs-oauth-store.json");
        let s = Store::load(path.clone());
        let (id, _) = s.register_client(vec!["https://x/cb".into()], "C".into(), "none".into());
        let set = s
            .issue_tokens("me@example.com", &id, AUD, None, s.epoch())
            .unwrap();
        s.persist().await.unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            !text.contains(&set.refresh_token),
            "refresh token must be stored hashed only"
        );
        let s2 = Store::load(path.clone());
        assert!(s2.client(&id).is_some());
        assert!(
            s2.verify_access_token(&set.access_token, AUD).is_some(),
            "key persisted"
        );
        let (rec, _) = s2.redeem_refresh_token(&set.refresh_token, &id).unwrap();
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
        assert_eq!(rec.sub, "me@example.com");
        // Corrupt file → fresh store, old tokens invalid.
        std::fs::write(&path, "garbage").unwrap();
        let s4 = Store::load(path);
        assert!(s4.verify_access_token(&set.access_token, AUD).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
