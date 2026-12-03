//! Per-boot control-plane authentication token (DEC-DRAFT-M).
//!
//! A fresh token is minted at every HTTP-mode startup and written next to the
//! config file (or the per-user state directory — see [`state_dir`]). The
//! running server holds it in memory and injects it into `/dashboard`; the
//! control routes validate it. It is never logged (DOC-003 §"What NOT to do")
//! and never committed. Every secret-bearing file goes through
//! [`write_private_atomic`] (private from the first byte).
//!
//! The token is URL-safe, unpadded base64 (alphabet `A–Z a–z 0–9 - _`), so it
//! is safe inside an HTML attribute and as an `Authorization: Bearer` value.

use std::path::{Path, PathBuf};

/// Generate a 32-byte CSPRNG token, URL-safe base64 (43 chars, no padding).
///
/// Uses `rand::rng()` (a ChaCha-based CSPRNG seeded from the OS), not
/// `OsRng::random()` — in rand 0.9 `OsRng` implements only `TryRngCore`, so
/// `Rng::random()` is not available on it.
pub fn generate_ctl_token() -> String {
    use base64::Engine as _;
    use rand::Rng as _;
    let bytes: [u8; 32] = rand::rng().random();
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// Write the control token through the private-file writer (F6).
pub fn write_ctl_token(path: &Path, token: &str) -> std::io::Result<()> {
    write_private_atomic(path, token.as_bytes())
}

// ─── Where state files live ───────────────────────────────────────────────────

/// Shown when no private folder could be determined for state files.
pub const NO_STATE_DIR: &str = "no private folder for settings is available on this computer \
     (start the server with a config file, or make sure LOCALAPPDATA / HOME is set)";

/// The per-user state directory used when the server runs without a config
/// file: `%LOCALAPPDATA%\surgicalfs` on Windows, else `$XDG_STATE_HOME/surgicalfs`
/// or `$HOME/.local/state/surgicalfs`. Pure (env lookup injected) for tests.
fn per_user_state_dir_from(env: impl Fn(&str) -> Option<String>, windows: bool) -> Option<PathBuf> {
    let non_empty = |k: &str| env(k).filter(|v| !v.trim().is_empty()).map(PathBuf::from);
    let dir = if windows {
        non_empty("LOCALAPPDATA")?
    } else if let Some(x) = non_empty("XDG_STATE_HOME") {
        x
    } else {
        non_empty("HOME")?.join(".local").join("state")
    };
    // Only absolute bases: a relative one would land in the working directory.
    dir.is_absolute().then(|| dir.join("surgicalfs"))
}

/// Create the per-user directory privately (Unix `0700`; on Windows it
/// inherits the profile's per-user permissions). Computed once per process.
fn per_user_state_dir() -> Option<PathBuf> {
    static DIR: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();
    DIR.get_or_init(|| {
        let dir = per_user_state_dir_from(|k| std::env::var(k).ok(), cfg!(windows));
        let made = dir.and_then(|d| match create_private_dir(&d) {
            Ok(()) => Some(d),
            Err(e) => {
                tracing::error!("could not create the state folder {}: {e}", d.display());
                None
            }
        });
        if made.is_none() {
            tracing::error!("state files: {NO_STATE_DIR}; secrets will not be written to disk");
        }
        made
    })
    .clone()
}

#[cfg(unix)]
fn create_private_dir(d: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(d)?;
    std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn create_private_dir(d: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(d)
}

/// The ONE rule for where state files live: next to the config file when there
/// is one, else the per-user state directory. `None` = no private folder.
pub fn state_dir(config_path: Option<&Path>) -> Option<PathBuf> {
    if let Some(parent) = config_path.and_then(Path::parent) {
        return Some(parent.to_path_buf());
    }
    per_user_state_dir()
}

/// `state_dir()/name`, or an EMPTY path when there is no private folder. Every
/// reader treats the empty path as "absent" and every writer refuses it with
/// [`NO_STATE_DIR`] — nothing is ever written to a shared or relative location.
fn state_file(config_path: Option<&Path>, name: &str) -> PathBuf {
    state_dir(config_path)
        .map(|d| d.join(name))
        .unwrap_or_default()
}

fn no_state_dir_error() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::NotFound, NO_STATE_DIR)
}

// ─── Secret files: private from the first byte ───────────────────────────────

/// `%SystemRoot%\System32\<name>` — the helper programs are never run by bare
/// name (R3: a planted `icacls.exe` in the working directory or on PATH must
/// not run). `None` when `SystemRoot` is unset or not absolute: the caller
/// then refuses the write.
#[cfg(windows)]
fn system32_tool(name: &str) -> Option<PathBuf> {
    let root = PathBuf::from(std::env::var_os("SystemRoot")?);
    root.is_absolute().then(|| root.join("System32").join(name))
}

/// The current user's SID (`S-1-5-…`), looked up once per process with
/// `whoami /user /fo csv /nh` (output: `"domain\user","S-1-5-…"`).
#[cfg(windows)]
fn current_user_sid() -> Option<String> {
    static SID: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    SID.get_or_init(|| {
        let out = std::process::Command::new(system32_tool("whoami.exe")?)
            .args(["/user", "/fo", "csv", "/nh"])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        parse_whoami_sid(&String::from_utf8_lossy(&out.stdout))
    })
    .clone()
}

/// Pull the SID out of one `whoami /user /fo csv /nh` line.
#[cfg_attr(not(windows), allow(dead_code))]
fn parse_whoami_sid(line: &str) -> Option<String> {
    let sid = line.trim().rsplit(',').next()?.trim().trim_matches('"');
    let ok = sid.starts_with("S-1-")
        && sid.len() <= 184
        && sid
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'-' || b == b'S');
    ok.then(|| sid.to_string())
}

/// Restrict a just-created (still empty) file to: the current user (by SID)
/// with Modify, SYSTEM (`S-1-5-18`) and Administrators (`S-1-5-32-544`) with
/// Full — SYSTEM on purpose, so a file created by an interactively started
/// instance stays writable by the service — inheritance removed. Any failure
/// is an ERROR: the caller deletes the file and the write fails.
#[cfg(windows)]
pub(crate) fn restrict_owner_acl(path: &Path) -> std::io::Result<()> {
    let sid = current_user_sid()
        .ok_or_else(|| std::io::Error::other("could not determine the current user's SID"))?;
    let icacls = system32_tool("icacls.exe")
        .ok_or_else(|| std::io::Error::other("SystemRoot is not set; cannot run icacls.exe"))?;
    let out = std::process::Command::new(icacls)
        .arg(path)
        .args([
            "/inheritance:r",
            "/grant:r",
            &format!("*{sid}:(M)"),
            "/grant:r",
            "*S-1-5-18:(F)",
            "/grant:r",
            "*S-1-5-32-544:(F)",
        ])
        .output()?;
    if out.status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(format!(
            "icacls failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

/// Unix: the file is created with mode `0600` by [`write_private_atomic`].
#[cfg(not(windows))]
pub(crate) fn restrict_owner_acl(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

/// Determine the token file path (see [`state_dir`]).
pub fn ctl_token_path(config_path: Option<&Path>) -> PathBuf {
    state_file(config_path, "surgicalfs-ctl.token")
}

// ─── Sidecar tool-state persistence (Stage 4, DEC-DRAFT-C) ─────────────────────
//
// The TOML `[tools] enable` is the BOOT DEFAULT; this sidecar is the RUNTIME
// overlay, rewritten on every tool toggle and loaded over the TOML defaults at
// startup. Holds no secrets (only tool names) and lives next to the config (or in
// the temp dir). A deliberate reset is "delete the sidecar".

/// On-disk runtime tool state. `version` lets the schema evolve; `updated_at` is
/// an ISO-8601 timestamp for operator diffing.
///
/// `known_tools` (version 2, v0.7) lists every tool that existed when the file was
/// written. Without it the file could only say which tools are ENABLED, so a tool
/// added by an upgrade looked exactly like one the operator had switched off and
/// booted disabled. A tool absent from `known_tools` is new to the sidecar and
/// takes its config default instead (see `SharedState::new`). Absent from the
/// file (version 1) = a legacy sidecar: it knows the pre-v0.7 tools.
#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct SidecarState {
    pub version: u32,
    pub enabled_tools: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known_tools: Option<Vec<String>>,
    pub updated_at: String,
}

impl SidecarState {
    /// The tools the operator has enabled.
    pub fn enabled_set(&self) -> std::collections::HashSet<String> {
        self.enabled_tools.iter().cloned().collect()
    }

    /// The tools this sidecar already knew about: its recorded `known_tools`, or
    /// — for a legacy file that has none, or an EMPTY list (treated the same, not
    /// as "knows nothing") — every tool that existed before v0.7.
    pub fn known_set(&self) -> std::collections::HashSet<String> {
        match &self.known_tools {
            Some(k) if !k.is_empty() => k.iter().cloned().collect(),
            _ => crate::config::legacy_known_tool_names(),
        }
    }

    /// The tool set to boot with: what the sidecar enables, plus each tool it
    /// never knew (added by an upgrade) that `defaults` (the config) enables —
    /// but only when the operator left at least one ALREADY-KNOWN tool of the same
    /// category enabled. A category the operator had switched off entirely stays
    /// off; a category with no known tool at all (wholly new) takes the default.
    /// Returns the set and the new tools that were switched on.
    pub fn overlay(
        &self,
        defaults: &std::collections::HashSet<String>,
    ) -> (std::collections::HashSet<String>, Vec<String>) {
        let known = self.known_set();
        let mut merged = self.enabled_set();
        let mut added = Vec::new();
        let mut new_defaults: Vec<&String> =
            defaults.iter().filter(|t| !known.contains(*t)).collect();
        new_defaults.sort();
        for t in new_defaults {
            let category_tools = crate::config::ALL_TOOL_CATEGORIES
                .iter()
                .map(|c| crate::config::tools_in_category(c))
                .find(|tools| tools.contains(&t.as_str()))
                .unwrap_or_default();
            let mut known_peers = category_tools
                .iter()
                .filter(|p| **p != t.as_str() && known.contains(**p))
                .peekable();
            let wholly_new = known_peers.peek().is_none();
            let peer_enabled = known_peers.any(|p| merged.contains(*p));
            if wholly_new || peer_enabled {
                merged.insert(t.clone());
                added.push(t.clone());
            }
        }
        (merged, added)
    }
}

/// Derive the sidecar path: next to the config file, or in the temp dir.
pub fn sidecar_path(config_path: Option<&Path>) -> PathBuf {
    state_file(config_path, "surgicalfs-state.json")
}

/// Write the sidecar atomically: write to a sibling `.tmp`, then rename over the
/// target. The rename is atomic on a single volume, so a hard kill mid-write
/// never leaves a torn file in place (DEC-DRAFT-C). Every write records the full
/// current tool list as `known_tools`, so tools added by a later upgrade can be
/// told apart from tools the operator switched off.
pub fn write_sidecar(
    path: &Path,
    enabled_tools: &std::collections::HashSet<String>,
) -> std::io::Result<()> {
    if path.as_os_str().is_empty() {
        return Err(no_state_dir_error());
    }
    let sorted = |names: Vec<String>| {
        let mut v = names;
        v.sort(); // deterministic on disk for diffing
        v
    };
    let state = SidecarState {
        version: 2,
        enabled_tools: sorted(enabled_tools.iter().cloned().collect()),
        known_tools: Some(sorted(crate::config::all_tool_names())),
        updated_at: chrono::Utc::now().to_rfc3339(),
    };
    let json = serde_json::to_string_pretty(&state).map_err(std::io::Error::other)?;

    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, &json)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Read the sidecar. `Ok(None)` if the file is absent (use TOML defaults);
/// `Err` only on a parse failure (corrupt file), so the caller can log-and-skip
/// rather than abort startup.
pub fn read_sidecar(path: &Path) -> Result<Option<SidecarState>, String> {
    if !path.exists() {
        return Ok(None);
    }
    let content = std::fs::read_to_string(path)
        .map_err(|e| format!("Failed to read sidecar {}: {e}", path.display()))?;
    let state: SidecarState = serde_json::from_str(&content)
        .map_err(|e| format!("Failed to parse sidecar {}: {e}", path.display()))?;
    Ok(Some(state))
}

// ─── MCP auth-token sidecar (Phase 3) ──────────────────────────────────────────
//
// The `[server] auth_token` TOML value is the BOOT DEFAULT; this sidecar is a
// persistent OVERRIDE (unlike the per-boot ctl token, it is NOT regenerated each
// boot). It is a plain-text file holding just the bearer value (no JSON, no
// newline) so the operator can copy it verbatim. Present + non-empty → that token;
// present + empty → auth disabled; absent → fall back to the TOML default. A
// deliberate reset is "delete the sidecar". Rationale mirrors DEC-DRAFT-C: never
// rewrite the TOML (it would destroy comments/formatting).

/// Derive the auth sidecar path: next to the config file, or in the temp dir.
pub fn auth_sidecar_path(config_path: Option<&Path>) -> PathBuf {
    state_file(config_path, "surgicalfs-auth.token")
}

/// Write the bearer token to the auth sidecar (owner-only ACL on Windows — it
/// holds a secret). The value is written verbatim, no trailing newline.
///
/// Atomic (`.tmp` → rename) like the other sidecars: a hard kill mid-write must
/// never leave an empty/torn file, because an empty auth sidecar reads as "auth
/// disabled" (`read_auth_sidecar` → `Some("")`), which would fail the boot OPEN
/// (`/mcp` unauthenticated). The all-or-nothing rename makes that impossible.
pub fn write_auth_sidecar(path: &Path, token: &str) -> std::io::Result<()> {
    write_private_atomic(path, token.as_bytes())
}

/// Read the auth sidecar. `None` if the file is absent (use the TOML default);
/// `Some(token)` otherwise — where an empty string means "auth disabled". A
/// trailing newline (if an operator added one by hand) is trimmed.
pub fn read_auth_sidecar(path: &Path) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim_end_matches(['\r', '\n']).to_string())
}

/// Delete the auth sidecar (reset to the TOML default on next boot). Succeeds if
/// the file is already absent.
pub fn clear_auth_sidecar(path: &Path) -> std::io::Result<()> {
    if path.as_os_str().is_empty() {
        return Ok(());
    }
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

// ─── Logging sidecar (Phase 4) ─────────────────────────────────────────────────
//
// `surgicalfs-logging.json` next to the config overrides `[logging] log_dir` and
// `retention_days` at boot — so the dashboard can enable/disable file logging
// without rewriting the TOML (same rationale as the auth sidecar / DEC-DRAFT-C).
// Holds no secrets (just a directory path + retention). Read BEFORE `setup_logging`
// because tracing-appender needs the final `log_dir`.

/// On-disk logging override: tracing-log dir + retention, AND (Phase 4.5) the
/// analytics JSONL dir + retention so the dashboard's single "Enable Logging"
/// toggle turns on BOTH subsystems. The analytics fields are `#[serde(default)]`,
/// so pre-4.5 sidecars (without them) still parse — backward compatible.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct LoggingSidecar {
    pub log_dir: String,
    #[serde(default)]
    pub retention_days: u32,
    /// Analytics JSONL log directory. When non-empty, overrides `[analytics] log_dir`.
    #[serde(default)]
    pub analytics_log_dir: String,
    /// Analytics retention days. Overrides `[analytics] retention_days` when the
    /// sidecar is present.
    #[serde(default = "default_analytics_retention")]
    pub analytics_retention_days: u32,
}

fn default_analytics_retention() -> u32 {
    90
}

impl LoggingSidecar {
    /// Phase 4.6: when file logging is enabled (`log_dir` non-empty) but the
    /// sidecar omits an analytics dir — e.g. a pre-4.5 sidecar, where
    /// `analytics_log_dir` deserializes to "" — default analytics to the same
    /// directory so a single "Enable Logging" toggle drives BOTH subsystems.
    /// Analytics is NEVER force-enabled when file logging itself is off (empty
    /// `log_dir`). A non-empty analytics dir with zero retention is clamped to
    /// the default so it does not prune immediately.
    pub fn apply_analytics_fallback(&mut self) {
        if !self.log_dir.is_empty() && self.analytics_log_dir.is_empty() {
            self.analytics_log_dir = self.log_dir.clone();
        }
        if !self.analytics_log_dir.is_empty() && self.analytics_retention_days == 0 {
            self.analytics_retention_days = default_analytics_retention();
        }
    }
}

/// Derive the logging sidecar path: next to the config file, or in the temp dir.
pub fn logging_sidecar_path(config_path: Option<&Path>) -> PathBuf {
    state_file(config_path, "surgicalfs-logging.json")
}

/// Write the logging sidecar atomically (`.tmp` → rename).
pub fn write_logging_sidecar(
    path: &Path,
    log_dir: &str,
    retention_days: u32,
    analytics_log_dir: &str,
    analytics_retention_days: u32,
) -> std::io::Result<()> {
    if path.as_os_str().is_empty() {
        return Err(no_state_dir_error());
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let state = LoggingSidecar {
        log_dir: log_dir.to_string(),
        retention_days,
        analytics_log_dir: analytics_log_dir.to_string(),
        analytics_retention_days,
    };
    let json = serde_json::to_string_pretty(&state).map_err(std::io::Error::other)?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, &json)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Read the logging sidecar. `None` if absent or unparseable (fall back to TOML).
pub fn read_logging_sidecar(path: &Path) -> Option<LoggingSidecar> {
    let content = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&content).ok()
}

/// Delete the logging sidecar (reset to the TOML default on next boot). Succeeds
/// if the file is already absent. Retained utility (mirrors `clear_auth_sidecar`):
/// since Phase 4.6 the `disable` action WRITES an empty sidecar instead of
/// deleting, so this has no non-test caller — kept for a future "reset to TOML
/// default" and exercised by the round-trip test.
#[allow(dead_code)]
pub fn clear_logging_sidecar(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

// ─── File-size limits sidecar ────────────────────────────────────────────────
//
// `surgicalfs-limits.json` next to the config: a runtime overlay of `[security]
// max_file_size` / `max_pdf_file_size` written by `POST /admin/limits`. Unlike the
// logging sidecar it is also applied LIVE (the limits are atomics), and read at
// boot by `SharedState::new` (TOML = boot default, sidecar = runtime overlay, as
// DEC-DRAFT-C). Holds no secrets.

/// On-disk size-limit override. `max_pdf_file_size: None` = PDFs follow
/// `max_file_size`.
///
/// The image and deck limits (v0.7) are three-state, because a sidecar written
/// before v0.7 has no such keys and must not silently discard a TOML
/// `max_image_file_size` / `max_pptx_file_size`: key ABSENT (`None`) = not
/// recorded, use the TOML value; `null` (`Some(None)`) = follow `max_file_size`;
/// a number (`Some(Some(n))`) = override. Every write records all four keys.
#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct LimitsSidecar {
    pub max_file_size: u64,
    #[serde(default)]
    pub max_pdf_file_size: Option<u64>,
    #[serde(default, deserialize_with = "present_or_null")]
    pub max_image_file_size: Option<Option<u64>>,
    #[serde(default, deserialize_with = "present_or_null")]
    pub max_pptx_file_size: Option<Option<u64>>,
}

/// Deserialize a key that is present (null or a number) as `Some(..)`; paired with
/// `#[serde(default)]`, an absent key stays `None`. Plain `Option<Option<T>>` would
/// collapse `null` and absent into the same `None`.
pub(crate) fn present_or_null<'de, D>(d: D) -> Result<Option<Option<u64>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    <Option<u64> as serde::Deserialize>::deserialize(d).map(Some)
}

/// Derive the limits sidecar path: next to the config file, or in the temp dir.
pub fn limits_sidecar_path(config_path: Option<&Path>) -> PathBuf {
    state_file(config_path, "surgicalfs-limits.json")
}

/// Write the limits sidecar atomically (`.tmp` → rename).
pub fn write_limits_sidecar(path: &Path, limits: &LimitsSidecar) -> std::io::Result<()> {
    if path.as_os_str().is_empty() {
        return Err(no_state_dir_error());
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(limits).map_err(std::io::Error::other)?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, &json)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Read the limits sidecar. `Ok(None)` if absent; `Err` if unreadable, corrupt,
/// or out of bounds (the caller logs and falls back to the TOML values).
pub fn read_limits_sidecar(path: &Path) -> Result<Option<LimitsSidecar>, String> {
    if path.as_os_str().is_empty() {
        return Ok(None);
    }
    let content = match std::fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    let sc: LimitsSidecar = serde_json::from_str(&content)
        .map_err(|e| format!("cannot parse {}: {e}", path.display()))?;
    let in_bounds = crate::pathguard::SizeLimits::in_bounds;
    if !in_bounds(sc.max_file_size)
        || !sc.max_pdf_file_size.is_none_or(in_bounds)
        || !sc.max_image_file_size.flatten().is_none_or(in_bounds)
        || !sc.max_pptx_file_size.flatten().is_none_or(in_bounds)
    {
        return Err(format!("out-of-range limits in {}", path.display()));
    }
    Ok(Some(sc))
}

/// Delete the limits sidecar (reset to the TOML values). Succeeds if absent.
pub fn clear_limits_sidecar(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

// ─── OAuth sidecar (dashboard OAuth panel) ─────────────────────────────────────
//
// `surgicalfs-oauth.json` next to the config overrides `[server] oauth_mode` and
// the whole `[oauth]` section at boot (restart required — the OAuth routes and
// the `/mcp` guard are built in `run_http`) for `mode`, `issuer` and
// `providers`; the access lists (`allow_loopback_redirects`,
// `allowed_redirect_uris`, `identities`) are LIVE — the control plane writes the
// sidecar, then updates `oauth::Policy`. Holds provider client SECRETS, so it
// gets the owner-only ACL like the auth sidecar. Only the server process (the
// service, via the dashboard) should write it: a copy written by another account
// can end up unwritable for the service account.

/// Current on-disk version of the OAuth settings.
pub const OAUTH_SETTINGS_VERSION: u32 = 2;

fn oauth_settings_version() -> u32 {
    OAUTH_SETTINGS_VERSION
}

fn serde_true() -> bool {
    true
}

/// Effective OAuth settings — the sidecar's on-disk shape and the resolved
/// boot-time settings. `mode` ∈ `config::OAUTH_MODES`.
#[derive(Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct OAuthSettings {
    #[serde(default = "oauth_settings_version")]
    pub version: u32,
    pub mode: String,
    /// THIS server's public origin (restart-applied).
    #[serde(default)]
    pub issuer: String,
    /// Upstream sign-in providers (restart-applied).
    #[serde(default)]
    pub providers: Vec<ProviderSettings>,
    /// Live: accept `http://127.0.0.1|localhost|[::1]` redirect URIs.
    #[serde(default = "serde_true")]
    pub allow_loopback_redirects: bool,
    /// Live: exact-match redirect URIs of allowed apps.
    #[serde(default)]
    pub allowed_redirect_uris: Vec<String>,
    /// Live: who may sign in.
    #[serde(default)]
    pub identities: Vec<IdentityEntry>,
}

impl Default for OAuthSettings {
    fn default() -> Self {
        Self {
            version: OAUTH_SETTINGS_VERSION,
            mode: "off".into(),
            issuer: String::new(),
            providers: Vec::new(),
            allow_loopback_redirects: true,
            allowed_redirect_uris: Vec::new(),
            identities: Vec::new(),
        }
    }
}

/// Manual `Debug` so no client secret reaches logs via `{:?}`.
impl std::fmt::Debug for OAuthSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthSettings")
            .field("version", &self.version)
            .field("mode", &self.mode)
            .field("issuer", &self.issuer)
            .field("providers", &self.providers)
            .field("allow_loopback_redirects", &self.allow_loopback_redirects)
            .field("allowed_redirect_uris", &self.allowed_redirect_uris.len())
            .field("identities", &self.identities.len())
            .finish()
    }
}

/// One upstream sign-in provider (`kind` ∈ `oauth::providers::KINDS`).
#[derive(Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ProviderSettings {
    /// Slug `[a-z0-9-]{1,32}`; appears in the callback path.
    pub id: String,
    pub kind: String,
    /// Label on the sign-in page; defaults to `id`.
    #[serde(default)]
    pub name: String,
    /// `oidc`: the provider's issuer URL.
    #[serde(default)]
    pub issuer: String,
    /// `github`: web base URL (default: the public GitHub site; see `oauth::providers::github`).
    #[serde(default)]
    pub base_url: String,
    /// `github`: API base URL (default: the public GitHub API).
    #[serde(default)]
    pub api_url: String,
    #[serde(default)]
    pub client_id: String,
    /// SECRET — redacted in `Debug`, never returned by the control plane.
    #[serde(default)]
    pub client_secret: String,
    #[serde(default = "serde_true")]
    pub enabled: bool,
}

impl std::fmt::Debug for ProviderSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProviderSettings")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("name", &self.name)
            .field("issuer", &self.issuer)
            .field("base_url", &self.base_url)
            .field("api_url", &self.api_url)
            .field("client_id", &self.client_id)
            .field("client_secret_set", &!self.client_secret.is_empty())
            .field("enabled", &self.enabled)
            .finish()
    }
}

/// An allowed identity: EITHER pinned (`issuer` + `subject`) OR a
/// provider-verified `email` (ASCII, lowercased). See `oauth::policy`.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct IdentityEntry {
    pub provider: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default)]
    pub label: String,
    /// When it was added (Unix seconds); absent for entries that predate it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub added_at: Option<i64>,
    /// How it was added: `invite` | `email` | `config`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
}

/// Accepted `IdentityEntry::via` values.
pub const IDENTITY_VIA: &[&str] = &["invite", "email", "config"];

/// The v1 (v0.6) sidecar shape — read only, for migration.
#[derive(serde::Deserialize)]
struct LegacyOAuthSettingsV1 {
    mode: String,
    #[serde(default)]
    issuer: String,
    #[serde(default)]
    google_client_id: String,
    #[serde(default)]
    google_client_secret: String,
    #[serde(default)]
    allowed_emails: Vec<String>,
}

/// LEGACY MIGRATION (sidecar v1 → v2, in memory at read time; the file is
/// rewritten in v2 shape on the next dashboard save). See
/// `oauth::legacy_google_settings` for the mapping.
fn migrate_legacy_sidecar(v1: LegacyOAuthSettingsV1) -> OAuthSettings {
    crate::oauth::legacy_google_settings(
        &v1.mode,
        &v1.issuer,
        &v1.google_client_id,
        &v1.google_client_secret,
        &v1.allowed_emails,
    )
}

/// Derive the OAuth sidecar path: next to the config file, or in the temp dir.
pub fn oauth_sidecar_path(config_path: Option<&Path>) -> PathBuf {
    state_file(config_path, "surgicalfs-oauth.json")
}

/// Derive the OAuth store path (registered clients, refresh-token HASHES, the
/// access-token signing key): next to the config file, or in the temp dir.
pub fn oauth_store_path(config_path: Option<&Path>) -> PathBuf {
    state_file(config_path, "surgicalfs-oauth-store.json")
}

/// Write the OAuth sidecar atomically (`.tmp` → rename), owner-only ACL.
pub fn write_oauth_sidecar(path: &Path, settings: &OAuthSettings) -> std::io::Result<()> {
    let json = serde_json::to_string_pretty(settings).map_err(std::io::Error::other)?;
    write_private_atomic(path, json.as_bytes())
}

/// THE writer for every secret-bearing file (control token, MCP-access
/// sidecar, OAuth settings, OAuth store): the temp file is created NEW and
/// private (Unix `0600`; Windows SID-based ACL), THEN filled, THEN renamed over
/// `path` (a rename keeps the file's permissions) — so no secret ever sits in
/// a file with inherited permissions. If the permissions cannot be set, the
/// temp file is deleted and the write FAILS.
pub(crate) fn write_private_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    write_private_atomic_with(path, bytes, restrict_owner_acl)
}

/// [`write_private_atomic`] with the permission step injected (tests).
fn write_private_atomic_with(
    path: &Path,
    bytes: &[u8],
    restrict: impl FnOnce(&Path) -> std::io::Result<()>,
) -> std::io::Result<()> {
    use std::io::Write as _;
    if path.as_os_str().is_empty() {
        return Err(no_state_dir_error());
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".tmp");
    let tmp = path.with_file_name(name);
    let _ = std::fs::remove_file(&tmp); // a stale temp from a killed write
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    // R3: no sharing — until this handle closes (after the permissions are
    // set AND the secret is written), no second handle can read, write or
    // delete the temp file. `icacls` still works: it only changes the ACL.
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.share_mode(0);
    }
    let mut file = opts.open(&tmp)?;
    let result = restrict(&tmp)
        .and_then(|()| file.write_all(bytes))
        .and_then(|()| file.sync_all());
    drop(file);
    if let Err(e) = result {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    std::fs::rename(&tmp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

/// Read the OAuth sidecar. `Ok(None)` when absent (use the TOML settings);
/// `Err` when present but unreadable/corrupt, of an unknown version, or
/// carrying an unknown mode (the caller FAILS CLOSED — see `main.rs`). A v1
/// (pre-provider) file is migrated in memory (`migrate_legacy_sidecar`).
pub fn read_oauth_sidecar(path: &Path) -> Result<Option<OAuthSettings>, String> {
    if path.as_os_str().is_empty() {
        return Ok(None);
    }
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("read {}: {e}", path.display())),
    };
    // Errors carry a POSITION only — never file content (it may hold
    // secrets, and these strings reach logs and the dashboard).
    let parse_err = |e: serde_json::Error| {
        format!(
            "parse {}: invalid JSON at line {} column {}",
            path.display(),
            e.line(),
            e.column()
        )
    };
    let shape_err =
        |_: serde_json::Error| format!("parse {}: unexpected settings structure", path.display());
    let raw: serde_json::Value = serde_json::from_str(&text).map_err(parse_err)?;
    let s: OAuthSettings = match raw.get("version").map(serde_json::Value::as_u64) {
        None | Some(Some(1)) => migrate_legacy_sidecar(
            serde_json::from_value::<LegacyOAuthSettingsV1>(raw).map_err(shape_err)?,
        ),
        Some(Some(v)) if v == u64::from(OAUTH_SETTINGS_VERSION) => {
            serde_json::from_value(raw).map_err(shape_err)?
        }
        Some(_) => {
            return Err(format!(
                "unsupported settings version in {}",
                path.display()
            ))
        }
    };
    if !crate::config::OAUTH_MODES.contains(&s.mode.as_str()) {
        return Err(format!("unknown oauth mode in {}", path.display()));
    }
    Ok(Some(s))
}

/// Delete the OAuth sidecar (reset to the TOML settings on next boot).
pub fn clear_oauth_sidecar(path: &Path) -> std::io::Result<()> {
    if path.as_os_str().is_empty() {
        return Ok(());
    }
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A config folder (need not exist), spelled the way this system spells paths.
    #[cfg(windows)]
    const CFG_DIR: &str = "C:\\some\\dir";
    #[cfg(not(windows))]
    const CFG_DIR: &str = "/some/dir";

    #[test]
    fn oauth_sidecar_roundtrip_and_errors() {
        let dir = std::env::temp_dir().join(format!("sfs-oauth-sc-{}", std::process::id()));
        let path = dir.join("surgicalfs-oauth.json");
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(read_oauth_sidecar(&path), Ok(None));
        let s = OAuthSettings {
            mode: "full".into(),
            issuer: "https://mcp.example.com".into(),
            providers: vec![ProviderSettings {
                id: "idp".into(),
                kind: "oidc".into(),
                name: "IdP".into(),
                issuer: "https://idp.example.com".into(),
                client_id: "cid".into(),
                client_secret: "shh-fake".into(),
                enabled: true,
                ..Default::default()
            }],
            allowed_redirect_uris: vec!["https://app.example.com/cb".into()],
            identities: vec![IdentityEntry {
                provider: "idp".into(),
                email: Some("me@example.com".into()),
                label: "me".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        write_oauth_sidecar(&path, &s).unwrap();
        assert_eq!(read_oauth_sidecar(&path), Ok(Some(s.clone())));
        assert!(
            !format!("{s:?}").contains("shh-fake"),
            "Debug must not leak the secret"
        );
        std::fs::write(&path, r#"{"mode":"bogus"}"#).unwrap();
        assert!(read_oauth_sidecar(&path).is_err());
        std::fs::write(&path, r#"{"version":2,"mode":"bogus"}"#).unwrap();
        assert!(read_oauth_sidecar(&path).is_err());
        std::fs::write(&path, r#"{"version":99,"mode":"full"}"#).unwrap();
        assert!(read_oauth_sidecar(&path).is_err(), "unknown version");
        std::fs::write(&path, "not json").unwrap();
        assert!(read_oauth_sidecar(&path).is_err());
        // Parse errors carry a position only — never file content.
        for bad in [
            r#"{"version":2,"mode":"full","providers":[{"id":"x","kind":"oidc","client_secret":SECRET-XYZ}]}"#,
            r#"{"version":2,"mode":"full","providers":[{"id":"x","kind":"oidc","client_secret":["SECRET-XYZ"]}]}"#,
            r#"{"version":2,"mode":"SECRET-XYZ"}"#,
            r#"{"mode":"full","google_client_secret":7,"allowed_emails":"SECRET-XYZ"}"#,
        ] {
            std::fs::write(&path, bad).unwrap();
            let e = read_oauth_sidecar(&path).unwrap_err();
            assert!(!e.contains("SECRET-XYZ"), "{e}");
        }
        std::fs::write(&path, "{\n  \"version\": 2,\n  oops\n}").unwrap();
        assert!(read_oauth_sidecar(&path)
            .unwrap_err()
            .contains("line 3 column"));
        clear_oauth_sidecar(&path).unwrap();
        clear_oauth_sidecar(&path).unwrap(); // idempotent
        assert_eq!(read_oauth_sidecar(&path), Ok(None));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A v1 (pre-provider) sidecar migrates in memory to one `google` oidc
    /// provider + one email identity per allowed email, NO allowed redirect
    /// URIs, loopback allowed.
    #[test]
    fn oauth_sidecar_legacy_v1_migrates() {
        let dir = std::env::temp_dir().join(format!("sfs-oauth-sc-v1-{}", std::process::id()));
        let path = dir.join("surgicalfs-oauth.json");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            &path,
            r#"{"mode":"full","issuer":"https://mcp.example.com","google_client_id":"gid","google_client_secret":"fake-secret","allowed_emails":["Me@Example.com","you@example.com"]}"#,
        )
        .unwrap();
        let s = read_oauth_sidecar(&path).unwrap().unwrap();
        assert_eq!(s.version, OAUTH_SETTINGS_VERSION);
        assert_eq!(s.mode, "full");
        assert_eq!(s.issuer, "https://mcp.example.com");
        assert_eq!(s.providers.len(), 1);
        let p = &s.providers[0];
        assert_eq!((p.id.as_str(), p.kind.as_str()), ("google", "oidc"));
        assert_eq!(
            p.issuer,
            crate::oauth::providers::preset("google").unwrap().issuer
        );
        assert_eq!(p.client_id, "gid");
        assert_eq!(p.client_secret, "fake-secret");
        assert!(p.enabled);
        assert!(s.allowed_redirect_uris.is_empty(), "no app is pre-approved");
        assert!(s.allow_loopback_redirects);
        let emails: Vec<_> = s
            .identities
            .iter()
            .map(|i| (i.provider.as_str(), i.email.as_deref()))
            .collect();
        assert_eq!(
            emails,
            vec![
                ("google", Some("me@example.com")),
                ("google", Some("you@example.com"))
            ]
        );
        assert!(s.identities.iter().all(|i| i.subject.is_none()));
        // Explicit version 1 is the same shape.
        std::fs::write(&path, r#"{"version":1,"mode":"auto_approve"}"#).unwrap();
        let s = read_oauth_sidecar(&path).unwrap().unwrap();
        assert_eq!(s.mode, "auto_approve");
        assert!(s.providers.is_empty() && s.identities.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn token_is_43_chars_url_safe_base64() {
        let t = generate_ctl_token();
        // 32 bytes → ceil(32 * 8 / 6) = 43 base64 chars, no padding.
        assert_eq!(t.len(), 43, "token was {:?}", t);
        assert!(
            t.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
            "token has non-URL-safe chars: {t}"
        );
    }

    #[test]
    fn tokens_are_unique_per_call() {
        let a = generate_ctl_token();
        let b = generate_ctl_token();
        assert_ne!(a, b, "CSPRNG produced identical tokens");
    }

    #[test]
    fn write_then_read_round_trips() {
        // Unique dir per test run to avoid cross-test races.
        let dir = std::env::temp_dir().join(format!(
            "sfs-ctl-state-test-{}-{}",
            std::process::id(),
            generate_ctl_token().get(..8).unwrap_or("x")
        ));
        let path = dir.join("surgicalfs-ctl.token");
        let token = generate_ctl_token();
        write_ctl_token(&path, &token).expect("write should succeed");
        let read_back = std::fs::read_to_string(&path).expect("read should succeed");
        assert_eq!(read_back, token);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Regression: the token is rewritten on every HTTP boot, so a second
    /// `write_ctl_token` to the same path MUST succeed. With a read-only owner ACL
    /// it would fail with Access Denied on Windows (the owner couldn't truncate);
    /// the owner is granted MODIFY so the rewrite works. On non-Windows this just
    /// confirms the overwrite path.
    #[test]
    fn write_twice_to_same_path_succeeds() {
        let dir = std::env::temp_dir().join(format!(
            "sfs-ctl-rewrite-test-{}-{}",
            std::process::id(),
            generate_ctl_token().get(..8).unwrap_or("x")
        ));
        let path = dir.join("surgicalfs-ctl.token");
        let first = generate_ctl_token();
        write_ctl_token(&path, &first).expect("first write should succeed");
        let second = generate_ctl_token();
        write_ctl_token(&path, &second).expect("second write (rewrite) must succeed");
        let read_back = std::fs::read_to_string(&path).expect("read should succeed");
        assert_eq!(read_back, second, "rewrite should replace the old token");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn path_next_to_config_when_provided() {
        let cfg = Path::new(CFG_DIR).join("surgicalfs.toml");
        let p = ctl_token_path(Some(&cfg));
        assert!(p.ends_with("surgicalfs-ctl.token"));
        assert_eq!(p.parent().unwrap(), Path::new(CFG_DIR));
    }

    /// F6.5: without a config file, state lives in a per-user directory — never
    /// the shared temp dir — and with no usable base nothing is written at all.
    #[test]
    fn per_user_state_dir_rule() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                pairs
                    .iter()
                    .find(|(n, _)| *n == k)
                    .map(|(_, v)| v.to_string())
            }
        };
        #[cfg(windows)]
        let (lad, home, xdg) = ("C:\\Users\\u\\AppData\\Local", "C:\\Users\\u", "C:\\x");
        #[cfg(not(windows))]
        let (lad, home, xdg) = ("/home/u/AppData", "/home/u", "/home/u/.state");
        assert_eq!(
            per_user_state_dir_from(env(&[("LOCALAPPDATA", "")]), true),
            None
        );
        let p = per_user_state_dir_from(
            move |k| (k == "LOCALAPPDATA").then(|| lad.to_string()),
            true,
        );
        assert_eq!(p, Some(Path::new(lad).join("surgicalfs")));
        let p = per_user_state_dir_from(
            move |k| (k == "XDG_STATE_HOME").then(|| xdg.to_string()),
            false,
        );
        assert_eq!(p, Some(Path::new(xdg).join("surgicalfs")));
        let p = per_user_state_dir_from(move |k| (k == "HOME").then(|| home.to_string()), false);
        assert_eq!(
            p,
            Some(
                Path::new(home)
                    .join(".local")
                    .join("state")
                    .join("surgicalfs")
            )
        );
        // Relative or missing bases never yield a directory.
        assert_eq!(
            per_user_state_dir_from(env(&[("HOME", "rel")]), false),
            None
        );
        assert_eq!(per_user_state_dir_from(env(&[]), false), None);
        // With a config file, every state file sits next to it.
        let cfg = Path::new(CFG_DIR).join("surgicalfs.toml");
        let cfg = cfg.as_path();
        for p in [
            ctl_token_path(Some(cfg)),
            sidecar_path(Some(cfg)),
            auth_sidecar_path(Some(cfg)),
            logging_sidecar_path(Some(cfg)),
            limits_sidecar_path(Some(cfg)),
            oauth_sidecar_path(Some(cfg)),
            oauth_store_path(Some(cfg)),
        ] {
            assert_eq!(p.parent().unwrap(), Path::new(CFG_DIR));
        }
    }

    /// The empty path ("no private folder") is refused by every writer and
    /// read as "absent" by every reader.
    #[test]
    fn no_state_dir_writes_nothing() {
        let none = Path::new("");
        assert!(write_private_atomic(none, b"x").is_err());
        assert!(write_ctl_token(none, "t").is_err());
        assert!(write_auth_sidecar(none, "t").is_err());
        assert!(write_logging_sidecar(none, "", 1, "", 1).is_err());
        assert!(write_sidecar(none, &Default::default()).is_err());
        assert_eq!(read_auth_sidecar(none), None);
        assert!(matches!(read_oauth_sidecar(none), Ok(None)));
        assert!(clear_auth_sidecar(none).is_ok() && clear_oauth_sidecar(none).is_ok());
    }

    /// F6.1: the private writer creates the temp file NEW and EMPTY, restricts
    /// it, and only then writes; a failed restriction deletes it and fails.
    #[test]
    fn private_writer_restricts_before_writing_and_fails_closed() {
        let dir = unique_sidecar_dir("private");
        let path = dir.join("secret.token");
        let mut seen_len = None;
        write_private_atomic_with(&path, b"s3cret", |tmp| {
            seen_len = Some(std::fs::metadata(tmp)?.len());
            Ok(())
        })
        .unwrap();
        assert_eq!(seen_len, Some(0), "restricted while still empty");
        assert_eq!(std::fs::read(&path).unwrap(), b"s3cret");
        // A failed permission step leaves nothing behind and keeps the old file.
        let err =
            write_private_atomic_with(&path, b"new-secret", |_| Err(std::io::Error::other("acl")));
        assert!(err.is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"s3cret");
        assert!(!dir.join("secret.token.tmp").exists(), "temp file deleted");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn private_writer_uses_mode_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = unique_sidecar_dir("mode");
        let path = dir.join("surgicalfs-ctl.token");
        write_ctl_token(&path, "t").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn whoami_sid_parsing() {
        assert_eq!(
            parse_whoami_sid("\"desktop-1\\dn\",\"S-1-5-21-1-2-3-1001\"\r\n").as_deref(),
            Some("S-1-5-21-1-2-3-1001")
        );
        assert_eq!(parse_whoami_sid("\"x\",\"not-a-sid\""), None);
        assert_eq!(parse_whoami_sid("\"x\",\"S-1-5-21-1 & del\""), None);
    }

    // ── Sidecar persistence ──

    /// Unique sidecar dir per test to avoid cross-test races.
    fn unique_sidecar_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sfs-sidecar-{tag}-{}-{}",
            std::process::id(),
            generate_ctl_token().get(..8).unwrap_or("x")
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn set_of(names: &[&str]) -> std::collections::HashSet<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn sidecar_write_read_round_trip() {
        let dir = unique_sidecar_dir("rt");
        let path = dir.join("surgicalfs-state.json");
        let tools = set_of(&["file_info", "file_head", "json_query"]);
        write_sidecar(&path, &tools).expect("write should succeed");
        let read = read_sidecar(&path).expect("read should succeed");
        assert_eq!(read.map(|s| s.enabled_set()), Some(tools));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sidecar_write_is_sorted_on_disk() {
        let dir = unique_sidecar_dir("sort");
        let path = dir.join("surgicalfs-state.json");
        write_sidecar(&path, &set_of(&["zzz", "aaa", "mmm"])).unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        let parsed: SidecarState = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed.enabled_tools, vec!["aaa", "mmm", "zzz"]);
        assert_eq!(parsed.version, 2);
        let known = parsed.known_tools.expect("known_tools recorded");
        assert_eq!(known.len(), crate::config::all_tool_names().len());
        assert!(known.windows(2).all(|w| w[0] <= w[1]), "known_tools sorted");
        assert!(!parsed.updated_at.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sidecar_atomic_tmp_is_cleaned_up() {
        let dir = unique_sidecar_dir("tmp");
        let path = dir.join("surgicalfs-state.json");
        write_sidecar(&path, &set_of(&["file_info"])).unwrap();
        // The rename consumes the `.tmp`; only the final file should remain.
        assert!(path.exists());
        assert!(!path.with_extension("json.tmp").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sidecar_overwrites_existing() {
        let dir = unique_sidecar_dir("ow");
        let path = dir.join("surgicalfs-state.json");
        write_sidecar(&path, &set_of(&["file_info"])).unwrap();
        write_sidecar(&path, &set_of(&["json_query", "csv_read"])).unwrap();
        let read = read_sidecar(&path).unwrap();
        assert_eq!(
            read.map(|s| s.enabled_set()),
            Some(set_of(&["json_query", "csv_read"]))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A v1 sidecar (no `known_tools`) must still parse and be treated as knowing
    /// exactly the pre-v0.7 tools; a v2 sidecar reports its own recorded list.
    #[test]
    fn sidecar_known_set_legacy_vs_v2() {
        let dir = unique_sidecar_dir("known");
        let path = dir.join("surgicalfs-state.json");
        std::fs::write(
            &path,
            r#"{"version":1,"enabled_tools":["file_info"],"updated_at":"x"}"#,
        )
        .unwrap();
        let legacy = read_sidecar(&path).unwrap().unwrap();
        assert!(legacy.known_tools.is_none());
        let known = legacy.known_set();
        assert!(known.contains("pdf_info"));
        assert!(!known.contains("pptx_info"), "legacy sidecars predate pptx");
        assert_eq!(known.len(), 47);

        std::fs::write(
            &path,
            r#"{"version":2,"enabled_tools":["file_info"],"known_tools":["file_info","pptx_info"],"updated_at":"x"}"#,
        )
        .unwrap();
        let v2 = read_sidecar(&path).unwrap().unwrap();
        assert_eq!(v2.known_set(), set_of(&["file_info", "pptx_info"]));
        assert_eq!(v2.enabled_set(), set_of(&["file_info"]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sidecar_missing_returns_none() {
        let dir = unique_sidecar_dir("missing");
        let path = dir.join("surgicalfs-state.json");
        assert_eq!(read_sidecar(&path).unwrap(), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sidecar_corrupt_returns_err() {
        let dir = unique_sidecar_dir("corrupt");
        let path = dir.join("surgicalfs-state.json");
        std::fs::write(&path, "{ not valid json ]").unwrap();
        assert!(read_sidecar(&path).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sidecar_path_next_to_config() {
        let cfg = Path::new(CFG_DIR).join("surgicalfs.toml");
        let p = sidecar_path(Some(&cfg));
        assert!(p.ends_with("surgicalfs-state.json"));
        assert_eq!(p.parent().unwrap(), Path::new(CFG_DIR));
    }

    // ── Auth-token sidecar (Phase 3) ──

    #[test]
    fn auth_sidecar_read_write_roundtrip() {
        let dir = unique_sidecar_dir("auth-rt");
        let path = dir.join("surgicalfs-auth.token");
        write_auth_sidecar(&path, "s3cret-bearer-AZ09").unwrap();
        assert_eq!(
            read_auth_sidecar(&path).as_deref(),
            Some("s3cret-bearer-AZ09")
        );
        // Empty sidecar = "auth disabled" (Some(""), not None).
        write_auth_sidecar(&path, "").unwrap();
        assert_eq!(read_auth_sidecar(&path).as_deref(), Some(""));
        // Clear removes it → back to None (TOML default).
        clear_auth_sidecar(&path).unwrap();
        assert_eq!(read_auth_sidecar(&path), None);
        // Clearing an already-absent file is not an error.
        clear_auth_sidecar(&path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn auth_sidecar_missing_returns_none() {
        let dir = unique_sidecar_dir("auth-missing");
        let path = dir.join("surgicalfs-auth.token");
        assert_eq!(read_auth_sidecar(&path), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn auth_sidecar_path_next_to_config_and_temp_fallback() {
        let cfg = Path::new(CFG_DIR).join("surgicalfs.toml");
        let p = auth_sidecar_path(Some(&cfg));
        assert!(p.ends_with("surgicalfs-auth.token"));
        assert_eq!(p.parent().unwrap(), Path::new(CFG_DIR));
    }

    // ── Logging sidecar (Phase 4) ──

    #[test]
    fn logging_sidecar_read_write_roundtrip() {
        let dir = unique_sidecar_dir("logging");
        let path = dir.join("surgicalfs-logging.json");
        write_logging_sidecar(&path, "C:\\logs\\sfs", 45, "", 90).unwrap();
        let s = read_logging_sidecar(&path).expect("sidecar should read back");
        assert_eq!(s.log_dir, "C:\\logs\\sfs");
        assert_eq!(s.retention_days, 45);
        // Clear removes it → None (TOML default).
        clear_logging_sidecar(&path).unwrap();
        assert!(read_logging_sidecar(&path).is_none());
        // Clearing an already-absent file is not an error.
        clear_logging_sidecar(&path).unwrap();
        // Path derivation.
        let cfg = Path::new("C:\\d\\surgicalfs.toml");
        assert!(logging_sidecar_path(Some(cfg)).ends_with("surgicalfs-logging.json"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    // ── Logging sidecar analytics fields (Phase 4.5) ──

    #[test]
    fn logging_sidecar_includes_analytics_fields() {
        let dir = unique_sidecar_dir("logging-an");
        let path = dir.join("surgicalfs-logging.json");
        write_logging_sidecar(&path, "C:\\logs", 30, "C:\\logs\\an", 60).unwrap();
        let s = read_logging_sidecar(&path).expect("sidecar should read back");
        assert_eq!(s.log_dir, "C:\\logs");
        assert_eq!(s.retention_days, 30);
        assert_eq!(s.analytics_log_dir, "C:\\logs\\an");
        assert_eq!(s.analytics_retention_days, 60);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn logging_sidecar_backward_compat() {
        // A pre-4.5 sidecar (no analytics fields) must still parse, with defaults
        // applied (analytics_log_dir = "", analytics_retention_days = 90).
        let dir = unique_sidecar_dir("logging-bc");
        let path = dir.join("surgicalfs-logging.json");
        std::fs::write(&path, r#"{"log_dir":"C:\\old","retention_days":15}"#).unwrap();
        let s = read_logging_sidecar(&path).expect("old sidecar should still parse");
        assert_eq!(s.log_dir, "C:\\old");
        assert_eq!(s.retention_days, 15);
        assert_eq!(s.analytics_log_dir, "");
        assert_eq!(s.analytics_retention_days, 90);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn analytics_defaults_to_log_dir_when_empty() {
        // Phase 4.6: a pre-4.5 sidecar (log_dir set, analytics_log_dir empty)
        // gets analytics defaulted to the same dir + default retention, so one
        // "Enable Logging" toggle drives BOTH subsystems.
        let mut sc = LoggingSidecar {
            log_dir: "C:\\logs".to_string(),
            retention_days: 15,
            analytics_log_dir: String::new(),
            analytics_retention_days: 0,
        };
        sc.apply_analytics_fallback();
        assert_eq!(sc.analytics_log_dir, "C:\\logs");
        assert_eq!(sc.analytics_retention_days, 90);

        // A disabled sidecar (empty log_dir) must NOT force analytics on.
        let mut off = LoggingSidecar {
            log_dir: String::new(),
            retention_days: 0,
            analytics_log_dir: String::new(),
            analytics_retention_days: 0,
        };
        off.apply_analytics_fallback();
        assert!(off.analytics_log_dir.is_empty());

        // An explicit analytics dir is preserved (not clobbered).
        let mut keep = LoggingSidecar {
            log_dir: "C:\\logs".to_string(),
            retention_days: 30,
            analytics_log_dir: "C:\\other".to_string(),
            analytics_retention_days: 45,
        };
        keep.apply_analytics_fallback();
        assert_eq!(keep.analytics_log_dir, "C:\\other");
        assert_eq!(keep.analytics_retention_days, 45);
    }

    /// A pre-v0.7 sidecar has no image/pptx keys: they must read back as ABSENT
    /// (`None` — fall back to the TOML value), distinct from an explicit `null`
    /// (`Some(None)` — follow max_file_size).
    #[test]
    fn limits_sidecar_absent_vs_null_vs_number() {
        let dir = std::env::temp_dir().join(format!(
            "sfs-limits-tristate-{}-{}",
            std::process::id(),
            generate_ctl_token().get(..8).unwrap_or("x")
        ));
        let path = dir.join("surgicalfs-limits.json");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&path, r#"{"max_file_size": 2097152}"#).unwrap();
        let sc = read_limits_sidecar(&path).unwrap().unwrap();
        assert_eq!(sc.max_image_file_size, None);
        assert_eq!(sc.max_pptx_file_size, None);
        std::fs::write(
            &path,
            r#"{"max_file_size": 2097152, "max_image_file_size": null, "max_pptx_file_size": 3145728}"#,
        )
        .unwrap();
        let sc = read_limits_sidecar(&path).unwrap().unwrap();
        assert_eq!(sc.max_image_file_size, Some(None));
        assert_eq!(sc.max_pptx_file_size, Some(Some(3_145_728)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn limits_sidecar_roundtrip_bounds_and_clear() {
        let dir = std::env::temp_dir().join(format!(
            "sfs-limits-sidecar-{}-{}",
            std::process::id(),
            generate_ctl_token().get(..8).unwrap_or("x")
        ));
        let path = limits_sidecar_path(Some(&dir.join("surgicalfs.toml")));
        assert_eq!(path, dir.join("surgicalfs-limits.json"));

        // Absent → Ok(None); clearing an absent sidecar succeeds.
        assert_eq!(read_limits_sidecar(&path), Ok(None));
        assert!(clear_limits_sidecar(&path).is_ok());

        // Round trip, with and without per-type overrides.
        let sc = LimitsSidecar {
            max_file_size: 20 << 20,
            max_pdf_file_size: Some(40 << 20),
            max_image_file_size: Some(Some(30 << 20)),
            max_pptx_file_size: Some(None),
        };
        write_limits_sidecar(&path, &sc).unwrap();
        assert_eq!(read_limits_sidecar(&path), Ok(Some(sc)));
        let inherit = LimitsSidecar {
            max_file_size: 8 << 20,
            max_pdf_file_size: None,
            max_image_file_size: Some(None),
            max_pptx_file_size: Some(None),
        };
        write_limits_sidecar(&path, &inherit).unwrap();
        assert_eq!(read_limits_sidecar(&path), Ok(Some(inherit)));

        // Out-of-range or corrupt → Err (caller falls back to TOML).
        std::fs::write(&path, r#"{"max_file_size": 10}"#).unwrap();
        assert!(read_limits_sidecar(&path).is_err());
        std::fs::write(
            &path,
            r#"{"max_file_size": 2097152, "max_pdf_file_size": 99999999999}"#,
        )
        .unwrap();
        assert!(read_limits_sidecar(&path).is_err());
        std::fs::write(
            &path,
            r#"{"max_file_size": 2097152, "max_image_file_size": 5}"#,
        )
        .unwrap();
        assert!(read_limits_sidecar(&path).is_err(), "image limit below MIN");
        std::fs::write(
            &path,
            r#"{"max_file_size": 2097152, "max_pptx_file_size": 99999999999}"#,
        )
        .unwrap();
        assert!(read_limits_sidecar(&path).is_err(), "pptx limit above MAX");
        std::fs::write(&path, "not json").unwrap();
        assert!(read_limits_sidecar(&path).is_err());

        clear_limits_sidecar(&path).unwrap();
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// R3 (Windows): while the permissions are being set, the temp file is
    /// held with NO sharing — no second handle can read, write or delete it.
    #[cfg(windows)]
    #[test]
    fn private_temp_file_is_exclusive_while_restricting() {
        let dir = unique_sidecar_dir("exclusive");
        let path = dir.join("secret.token");
        let mut checked = false;
        write_private_atomic_with(&path, b"s3cret", |tmp| {
            assert!(std::fs::File::open(tmp).is_err(), "second reader refused");
            assert!(
                std::fs::OpenOptions::new().write(true).open(tmp).is_err(),
                "second writer refused"
            );
            assert!(std::fs::remove_file(tmp).is_err(), "delete refused");
            checked = true;
            Ok(())
        })
        .unwrap();
        assert!(checked);
        assert_eq!(std::fs::read(&path).unwrap(), b"s3cret");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// R3: the two helper programs are run by full path under %SystemRoot%.
    #[cfg(windows)]
    #[test]
    fn system_tools_are_run_by_full_path() {
        let p = system32_tool("icacls.exe").expect("SystemRoot is set on Windows");
        assert!(
            p.is_absolute() && p.ends_with("System32\\icacls.exe"),
            "{}",
            p.display()
        );
    }
}
