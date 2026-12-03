//! The ONE persist-then-apply path for OAuth settings changes — used by the
//! control plane (`/admin/oauth`) AND by the data plane's invite enrolment.
//!
//! Every change: take the write lock → read the staged settings (`staged`)
//! → modify → `commit`: write the sidecar FIRST (owner-only ACL), and only if
//! that succeeded update the live policy and the blocked-provider set. A
//! failed write changes nothing live. An unreadable sidecar refuses every
//! change except `reset` (the operator's file is never silently overwritten).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use axum::http::StatusCode;

use super::policy::{Policy, PolicyData};
use super::providers::normalize_provider;
use crate::state::OAuthSettings;

/// An HTTP status + a message for the caller to show.
pub type WriteErr = (StatusCode, String);

pub struct SettingsWriter {
    sidecar: PathBuf,
    lock: tokio::sync::Mutex<()>,
    /// What this process booted with (restart-applied fields are fixed).
    running: OAuthSettings,
    /// What the next boot applies when there is no sidecar.
    toml: OAuthSettings,
    policy: Arc<Policy>,
}

/// Proof that the write lock is held (all writes go through this).
pub struct WriteGuard<'a> {
    _g: tokio::sync::MutexGuard<'a, ()>,
    w: &'a SettingsWriter,
}

/// Why a running provider is blocked.
pub const BLOCKED_OFF: &str = "turned off";
pub const BLOCKED_REMOVED: &str = "removed";
pub const BLOCKED_CHANGED: &str = "changed — restart to apply";

/// Running ENABLED providers whose staged entry (in `next`) is missing,
/// disabled, or differs in any field that defines who a sign-in is (`kind`,
/// `issuer`, `base_url`, `api_url`, `client_id`) → id ↦ reason. Such a
/// provider is denied immediately (F7 / N1): the running instance still has
/// the OLD configuration, and must not serve sign-ins that the staged
/// settings would interpret differently. Compared field by field on the
/// normalised entries, so `next == running` (at boot) blocks nothing.
/// Providers not running are not "blocked" (they don't exist until a restart).
pub fn blocked_providers(
    running: &OAuthSettings,
    next: &OAuthSettings,
) -> HashMap<String, &'static str> {
    let staged: HashMap<String, crate::state::ProviderSettings> = next
        .providers
        .iter()
        .map(normalize_provider)
        .map(|p| (p.id.clone(), p))
        .collect();
    running
        .providers
        .iter()
        .map(normalize_provider)
        .filter(|r| r.enabled)
        .filter_map(|r| {
            let reason = match staged.get(&r.id) {
                None => BLOCKED_REMOVED,
                Some(s) if !s.enabled => BLOCKED_OFF,
                Some(s)
                    if s.kind != r.kind
                        || s.issuer != r.issuer
                        || s.base_url != r.base_url
                        || s.api_url != r.api_url
                        || s.client_id != r.client_id =>
                {
                    BLOCKED_CHANGED
                }
                Some(_) => return None,
            };
            Some((r.id, reason))
        })
        .collect()
}

impl SettingsWriter {
    pub fn new(
        sidecar: PathBuf,
        running: OAuthSettings,
        toml: OAuthSettings,
        policy: Arc<Policy>,
    ) -> Self {
        let w = Self {
            sidecar,
            lock: tokio::sync::Mutex::new(()),
            running,
            toml,
            policy,
        };
        if let Ok(next) = w.next_boot() {
            w.policy.set_blocked(blocked_providers(&w.running, &next));
        }
        w
    }

    #[cfg(test)]
    pub(crate) fn sidecar_path(&self) -> &std::path::Path {
        &self.sidecar
    }

    /// What the next boot applies when there is no sidecar.
    pub fn toml(&self) -> &OAuthSettings {
        &self.toml
    }

    /// What the next boot applies: the sidecar, else the TOML.
    pub fn next_boot(&self) -> Result<OAuthSettings, String> {
        Ok(crate::state::read_oauth_sidecar(&self.sidecar)?.unwrap_or_else(|| self.toml.clone()))
    }

    pub async fn lock(&self) -> WriteGuard<'_> {
        WriteGuard {
            _g: self.lock.lock().await,
            w: self,
        }
    }
}

impl WriteGuard<'_> {
    /// The staged settings to modify: the sidecar; when absent, the
    /// restart-applied fields of the NEXT BOOT (the TOML — so a `reset` is
    /// never undone by a later live change, F4) plus the LIVE lists.
    pub fn staged(&self) -> Result<OAuthSettings, WriteErr> {
        match crate::state::read_oauth_sidecar(&self.w.sidecar) {
            Ok(Some(s)) => Ok(s),
            Ok(None) => {
                let live = self.w.policy.snapshot();
                Ok(OAuthSettings {
                    allow_loopback_redirects: live.allow_loopback_redirects,
                    allowed_redirect_uris: live.allowed_redirect_uris,
                    identities: live.identities,
                    ..self.w.toml.clone()
                })
            }
            Err(e) => Err((
                StatusCode::CONFLICT,
                format!("the OAuth settings file is unreadable ({e}); fix it, or use 'reset'"),
            )),
        }
    }

    /// Persist `new` FIRST; only on success apply the live lists (when
    /// `live`) and recompute the blocked providers. A failure changes nothing.
    ///
    /// The file write and the ACL process run on the blocking pool
    /// (`spawn_blocking`), never on an async worker (N5) — this path is
    /// reachable from the public data plane (invite admission).
    pub async fn commit(&self, new: &OAuthSettings, live: bool) -> Result<(), WriteErr> {
        let mut new = new.clone();
        new.version = crate::state::OAUTH_SETTINGS_VERSION;
        let (path, to_write) = (self.w.sidecar.clone(), new.clone());
        let written = tokio::task::spawn_blocking(move || {
            crate::state::write_oauth_sidecar(&path, &to_write)
        })
        .await
        .map_err(std::io::Error::other)
        .and_then(|r| r);
        written.map_err(|e| {
            tracing::error!(target: "oauth", "OAuth settings write failed: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("saving the OAuth settings failed: {e}"),
            )
        })?;
        if live {
            self.w.policy.replace(PolicyData::from_settings(&new));
        }
        self.w
            .policy
            .set_blocked(blocked_providers(&self.w.running, &new));
        Ok(())
    }

    /// Delete the sidecar (the TOML applies at the next restart); providers
    /// the TOML lacks are blocked right away.
    pub fn reset(&self) -> Result<(), WriteErr> {
        crate::state::clear_oauth_sidecar(&self.w.sidecar).map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("reset failed: {e}"),
            )
        })?;
        self.w
            .policy
            .set_blocked(blocked_providers(&self.w.running, &self.w.toml));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::ProviderSettings;

    fn prov(id: &str, enabled: bool) -> ProviderSettings {
        ProviderSettings {
            id: id.into(),
            kind: "github".into(),
            enabled,
            ..Default::default()
        }
    }

    #[test]
    fn blocked_is_running_enabled_minus_next_enabled() {
        let running = OAuthSettings {
            providers: vec![prov("a", true), prov("b", true), prov("off", false)],
            ..Default::default()
        };
        let next = OAuthSettings {
            providers: vec![
                prov("a", true),
                prov("b", false),
                prov("off", true),
                prov("new", true),
            ],
            ..Default::default()
        };
        let b = blocked_providers(&running, &next);
        assert_eq!(b, [("b".to_string(), BLOCKED_OFF)].into_iter().collect());
        let gone = OAuthSettings::default();
        let b = blocked_providers(&running, &gone);
        assert_eq!(b.len(), 2);
        assert_eq!(b["a"], BLOCKED_REMOVED);
        // Boot: staged == running → nothing blocked.
        assert!(blocked_providers(&running, &running).is_empty());
    }

    /// N1: any change to a field that defines who a sign-in is blocks the
    /// running provider ("changed — restart to apply"); a label/secret change
    /// does not; changing it back unblocks.
    #[test]
    fn repointed_provider_is_blocked() {
        let mut base = prov("a", true);
        base.base_url = "https://gh.example".into();
        base.api_url = "https://api.gh.example".into();
        base.client_id = "cid".into();
        let running = OAuthSettings {
            providers: vec![base.clone()],
            ..Default::default()
        };
        type Change = fn(&mut crate::state::ProviderSettings);
        let changes: [(&str, Change); 5] = [
            ("kind", |p| p.kind = "oidc".into()),
            ("issuer", |p| p.issuer = "https://other.example".into()),
            ("base_url", |p| p.base_url = "https://ghe.example".into()),
            ("api_url", |p| p.api_url = "https://api.ghe.example".into()),
            ("client_id", |p| p.client_id = "other".into()),
        ];
        for (what, change) in changes {
            let mut p = base.clone();
            change(&mut p);
            let next = OAuthSettings {
                providers: vec![p],
                ..Default::default()
            };
            assert_eq!(
                blocked_providers(&running, &next).get("a"),
                Some(&BLOCKED_CHANGED),
                "{what}"
            );
        }
        let mut p = base.clone();
        p.name = "Renamed".into();
        p.client_secret = "rotated".into();
        let next = OAuthSettings {
            providers: vec![p],
            ..Default::default()
        };
        assert!(
            blocked_providers(&running, &next).is_empty(),
            "label/secret only"
        );
    }

    /// A failed sidecar write changes nothing live; a good one applies.
    #[tokio::test]
    async fn commit_is_persist_then_apply() {
        let dir = std::env::temp_dir().join(format!("sfs-oauth-writer-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("surgicalfs-oauth.json");
        let policy = Arc::new(Policy::default());
        let w = SettingsWriter::new(
            path.clone(),
            OAuthSettings::default(),
            OAuthSettings::default(),
            policy.clone(),
        );
        let g = w.lock().await;
        let mut s = g.staged().unwrap();
        s.allowed_redirect_uris
            .push("https://a.example.com/cb".into());
        std::fs::create_dir_all(dir.join("surgicalfs-oauth.json.tmp")).unwrap();
        assert_eq!(
            g.commit(&s, true).await.unwrap_err().0,
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert!(!policy.redirect_allowed("https://a.example.com/cb"));
        std::fs::remove_dir_all(dir.join("surgicalfs-oauth.json.tmp")).unwrap();
        g.commit(&s, true).await.unwrap();
        assert!(policy.redirect_allowed("https://a.example.com/cb"));
        assert!(!dir.join("surgicalfs-oauth.json.tmp").exists());
        drop(g);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
