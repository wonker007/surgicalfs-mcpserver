//! Per-boot control-plane authentication token (DEC-DRAFT-M).
//!
//! A fresh token is minted at every HTTP-mode startup and written next to the
//! config file (or the per-user state directory — see [`state_dir`]). The
//! running server holds it in memory and gives it at `POST /session` to whoever
//! answers the server's question with the right proof (0.7.3: an HMAC of the
//! server's own nonce, made with the dashboard key; the key itself never
//! travels, and the dashboard page holds no secret); the control routes validate
//! it. It is never logged (DOC-003 §"What NOT to do") and never committed. Every
//! secret-bearing file goes through [`write_private_atomic`] (private from the
//! first byte).
//!
//! The token is URL-safe, unpadded base64 (alphabet `A–Z a–z 0–9 - _`), so it
//! is safe inside an HTML attribute and as an `Authorization: Bearer` value.
//!
//! The dashboard key (0.7.3, `surgicalfs-dashboard.key`): made once, kept across
//! restarts, and used by a linked browser (and by scripts) to prove, at each
//! start of the server, that it is linked. See [`write_dashboard_key`] for who may
//! read it.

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
pub(crate) fn current_user_sid() -> Option<String> {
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
    restrict_acl(path, None)
}

/// [`restrict_owner_acl`], and, when `also_read` names an account (a SID), read
/// access (`R`, read only) for it as well: the dashboard key file's folder owner
/// (see [`write_dashboard_key`]). Text that is not a SID is refused here too.
#[cfg(windows)]
fn restrict_acl(path: &Path, also_read: Option<&str>) -> std::io::Result<()> {
    // Text that is no SID never reaches the access-list program, and is refused
    // before anything else is looked up.
    if let Some(reader) = also_read {
        if !looks_like_sid(reader) {
            return Err(std::io::Error::other("the extra reader is not an account"));
        }
    }
    let sid = current_user_sid()
        .ok_or_else(|| std::io::Error::other("could not determine the current user's SID"))?;
    let icacls = system32_tool("icacls.exe")
        .ok_or_else(|| std::io::Error::other("SystemRoot is not set; cannot run icacls.exe"))?;
    let mut command = std::process::Command::new(icacls);
    command.arg(path).args([
        "/inheritance:r",
        "/grant:r",
        &format!("*{sid}:(M)"),
        "/grant:r",
        "*S-1-5-18:(F)",
        "/grant:r",
        "*S-1-5-32-544:(F)",
    ]);
    if let Some(reader) = also_read {
        command.args(["/grant:r", &format!("*{reader}:(R)")]);
    }
    let out = command.output()?;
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

// ─── The dashboard key (0.7.3) ────────────────────────────────────────────────
//
// A browser is linked to the dashboard once, with this key. The page holds no
// secret: the page's script sends the key to `POST /session` and gets the
// control token of this start in return. The key is made at the first HTTP start
// that finds none and kept across restarts; "Unlink all browsers" replaces it.

/// The name of the key file, next to the config (see [`state_dir`]).
pub const DASHBOARD_KEY_FILE: &str = "surgicalfs-dashboard.key";

/// Where the server keeps the dashboard key (see [`state_dir`]).
pub fn dashboard_key_path(config_path: Option<&Path>) -> PathBuf {
    state_file(config_path, DASHBOARD_KEY_FILE)
}

/// Where `--dashboard-link` looks for the key: the rule of [`state_dir`], except
/// that the per-user folder is only worked out, never made (the command writes
/// nothing). `None` when no folder can be worked out.
pub fn dashboard_key_path_to_read(config_path: Option<&Path>) -> Option<PathBuf> {
    let dir = match config_path.and_then(Path::parent) {
        Some(parent) => parent.to_path_buf(),
        None => per_user_state_dir_from(|k| std::env::var(k).ok(), cfg!(windows))?,
    };
    Some(dir.join(DASHBOARD_KEY_FILE))
}

/// The folder the settings files live in, worked out as [`state_dir`] does, except
/// that the per-user folder is only worked out, never made (a caller that only
/// wants to know where the files are, such as the list of protected places of the
/// dashboard's folder setting). `None` when no folder can be worked out.
pub fn state_dir_to_read(config_path: Option<&Path>) -> Option<PathBuf> {
    match config_path.and_then(Path::parent) {
        Some(parent) => Some(parent.to_path_buf()),
        None => per_user_state_dir_from(|k| std::env::var(k).ok(), cfg!(windows)),
    }
}

/// A dashboard key has the form [`generate_ctl_token`] gives: 43 characters of
/// URL-safe base64.
pub fn is_dashboard_key(s: &str) -> bool {
    s.len() == 43
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The mark of an error that says "the file was read, and it holds no dashboard
/// key" (as against "the file could not be read"): see [`is_no_key_error`].
#[derive(Debug)]
struct NoKeyInFile;

impl std::fmt::Display for NoKeyInFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the file does not hold a dashboard key")
    }
}

impl std::error::Error for NoKeyInFile {}

/// Is `e`, an error of [`read_dashboard_key`], "the file was read and holds no key
/// of the right form" (not found out by the error's kind, which a system error
/// can share)?
pub fn is_no_key_error(e: &std::io::Error) -> bool {
    e.get_ref().is_some_and(|inner| inner.is::<NoKeyInFile>())
}

/// Read the dashboard key. `Ok(None)`: there is no key file (or no private
/// folder). `Err`: the file is there but cannot be read, or does not hold a key
/// of the right form ([`is_no_key_error`] tells the two apart); the error never
/// quotes the file. A line end or spaces around the key (an operator's editor)
/// are allowed.
pub fn read_dashboard_key(path: &Path) -> std::io::Result<Option<String>> {
    use std::io::Read as _;
    if path.as_os_str().is_empty() {
        return Ok(None);
    }
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    // A key file is 43 bytes; reading a little more is enough to tell that a
    // larger file is no key, and never reads a large file whole.
    let mut bytes = Vec::new();
    file.take(1024).read_to_end(&mut bytes)?;
    let no_key = || std::io::Error::new(std::io::ErrorKind::InvalidData, NoKeyInFile);
    let text = String::from_utf8(bytes).map_err(|_| no_key())?;
    let key = text.trim_start_matches('\u{feff}').trim();
    if is_dashboard_key(key) {
        Ok(Some(key.to_string()))
    } else {
        Err(no_key())
    }
}

/// Who besides the account the server runs as, SYSTEM and the administrators may
/// read the dashboard key file (as [`write_dashboard_key`] decided it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyAccess {
    /// Also the owner of the key file's folder, an account other than the
    /// server's own (its SID).
    #[cfg_attr(not(windows), allow(dead_code))]
    AlsoFolderOwner(String),
    /// Nobody else, for this reason.
    OnlyServerAndAdmins(&'static str),
}

/// The one log line about a key file just written: where, and who can read it.
/// Never the key.
pub fn describe_key_access(path: &Path, access: &KeyAccess) -> String {
    match access {
        KeyAccess::AlsoFolderOwner(sid) => format!(
            "Dashboard key saved to {} (value not logged); it can be read by the account the \
             server runs as, SYSTEM, the administrators, and the owner of its folder ({sid})",
            path.display()
        ),
        KeyAccess::OnlyServerAndAdmins(why) if cfg!(windows) => format!(
            "Dashboard key saved to {} (value not logged); only the account the server runs as, \
             SYSTEM and the administrators can read it: {why}. To link a browser, run \
             --dashboard-link as one of them",
            path.display()
        ),
        // Elsewhere there is no SYSTEM and no group of administrators: the file is the
        // server's account's own (mode 0600), and the system's superuser can read it.
        KeyAccess::OnlyServerAndAdmins(why) => format!(
            "Dashboard key saved to {} (value not logged); only the account the server runs \
             as (and the system's superuser) can read it: {why}. To link a browser, run \
             --dashboard-link as that account",
            path.display()
        ),
    }
}

/// Write the dashboard key through the private-file writer. On Windows the file
/// is also readable (read only) by the owner of its folder, as Windows records
/// it, when that owner is an account or group that is not a built-in one and not
/// the server's own: who owns that folder can already replace the config, so the
/// key gives them nothing they do not have, and an operator whose server runs as
/// a service (LocalSystem) can link a browser without an administrator's rights.
/// When the owner cannot be found out, or already has access, the usual access
/// stays. Elsewhere: mode `0600`, as every private file.
pub fn write_dashboard_key(path: &Path, key: &str) -> std::io::Result<KeyAccess> {
    if path.as_os_str().is_empty() {
        return Err(no_state_dir_error());
    }
    #[cfg(windows)]
    {
        let folder = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        write_dashboard_key_for_owner(path, key, folder_owner_sid(folder))
    }
    #[cfg(not(windows))]
    {
        write_private_atomic(path, key.as_bytes())?;
        Ok(KeyAccess::OnlyServerAndAdmins(
            "on this system the file has mode 0600",
        ))
    }
}

/// What happened to the key at start-up (see [`load_or_make_dashboard_key`]).
#[derive(Debug, PartialEq, Eq)]
pub enum KeyAtStart {
    /// Read from the file.
    Read,
    /// No file yet: a new key was made and saved.
    Made(KeyAccess),
    /// The file was read and holds no key (the reason, without its content): a
    /// new key was made and saved, and every browser must be linked again.
    Replaced(String, KeyAccess),
    /// A new key was made but could not be saved (the reason): it exists in
    /// memory only, so no browser can be linked until it can be saved.
    NotSaved(String),
    /// The file is there but could not be read, also after several tries (the
    /// reason): this start uses a key in memory and the file is left as it is.
    /// The file may hold a good key that a passing fault kept from being read, so
    /// it is never replaced for this. No browser can be linked with this start's
    /// key (nobody can read it) until the file can be read: `control.rs` then
    /// reads it again whenever a proof is refused (at most every five seconds) and
    /// takes the key it holds.
    Unreadable(String),
}

/// How often, and how long apart, an unreadable key file is read again before the
/// start gives up on it (five reads within one second).
const KEY_READ_TRIES: u32 = 5;
const KEY_READ_PAUSE: std::time::Duration = std::time::Duration::from_millis(200);

/// The key this start uses.
///
/// - The file holds a key: that key.
/// - There is no file, or it was read and holds no key (wrong form, not text,
///   empty): a new key is made and saved; in the second case it replaces the
///   file and every browser must be linked again.
/// - Any other error when reading (a file another program holds for a moment, a
///   fault of the disk or of the account's rights): the read is repeated a few
///   times within a second; if it stays, this start uses a key in memory and the
///   file is LEFT ALONE. A key file that is unreadable is not a key file that
///   holds no key: replacing it would unlink every browser for a fault that may
///   pass.
///
/// Never fails: a key that cannot be saved is kept in memory and the outcome says
/// so.
pub fn load_or_make_dashboard_key(path: &Path) -> (String, KeyAtStart) {
    load_or_make_dashboard_key_with(path, read_dashboard_key, std::thread::sleep)
}

/// [`load_or_make_dashboard_key`] with the read and the pause given (tests).
fn load_or_make_dashboard_key_with(
    path: &Path,
    mut read: impl FnMut(&Path) -> std::io::Result<Option<String>>,
    pause: impl Fn(std::time::Duration),
) -> (String, KeyAtStart) {
    let mut tries = 0;
    let problem = loop {
        tries += 1;
        match read(path) {
            Ok(Some(key)) => return (key, KeyAtStart::Read),
            Ok(None) => break None,
            // The error text is ours or the system's, never the file's content.
            Err(e) if is_no_key_error(&e) => break Some(e.to_string()),
            Err(_) if tries < KEY_READ_TRIES => pause(KEY_READ_PAUSE),
            Err(e) => return (generate_ctl_token(), KeyAtStart::Unreadable(e.to_string())),
        }
    };
    let key = generate_ctl_token();
    let outcome = match (write_dashboard_key(path, &key), problem) {
        (Ok(access), None) => KeyAtStart::Made(access),
        (Ok(access), Some(why)) => KeyAtStart::Replaced(why, access),
        (Err(e), _) => KeyAtStart::NotSaved(e.to_string()),
    };
    (key, outcome)
}

/// Whether the owner of the key file's folder also gets read access: `Ok(SID)`
/// when it is an account or group that is not a built-in one and not the
/// server's own, else the reason why not. `owner` and `process` are SIDs as text.
/// Pure, so it is tested on every system.
#[cfg_attr(not(windows), allow(dead_code))]
fn extra_key_reader(owner: Option<&str>, process: Option<&str>) -> Result<String, &'static str> {
    let Some(owner) = owner.filter(|o| looks_like_sid(o)) else {
        return Err("the owner of its folder could not be found out");
    };
    if process == Some(owner) {
        return Err("its folder belongs to the account the server runs as");
    }
    if owner == "S-1-5-18" || owner == "S-1-5-32-544" {
        return Err("its folder belongs to SYSTEM or the administrators");
    }
    if !is_ordinary_account_or_group(owner) {
        return Err("its folder belongs to a built-in account or group");
    }
    Ok(owner.to_string())
}

/// `S-1-` and then only digits and dashes, as Windows writes a SID: nothing else
/// ever reaches the access-list program.
#[cfg_attr(not(windows), allow(dead_code))]
fn looks_like_sid(s: &str) -> bool {
    s.len() <= 184
        && s.strip_prefix("S-1-").is_some_and(|rest| {
            !rest.is_empty()
                && rest.split('-').all(|part| {
                    !part.is_empty() && part.len() <= 10 && part.bytes().all(|b| b.is_ascii_digit())
                })
        })
}

/// An account or group that is not a built-in one: of this computer or of a domain
/// (`S-1-5-21-a-b-c-RID`: the built-in Administrator account (RID 500), or RID 1000
/// and up, which is an account a person signs in with but also any group somebody
/// made, a domain group included; the RIDs between are built-in accounts and
/// groups such as Guest or "Domain Users"), or of a cloud directory
/// (`S-1-12-1-a-b-c-d`). Built-in groups such as Everyone or Users, and service
/// accounts, are not. So the owner who gets to read the key may be a group: the
/// folder's owner, whoever that is, can already replace the config.
#[cfg_attr(not(windows), allow(dead_code))]
fn is_ordinary_account_or_group(sid: &str) -> bool {
    let parts: Vec<&str> = sid.split('-').collect();
    let numbers = |p: &[&str]| p.iter().all(|x| x.parse::<u32>().is_ok());
    match parts.as_slice() {
        ["S", "1", "5", "21", domain @ .., rid] if domain.len() == 3 && numbers(domain) => {
            rid.parse::<u32>().is_ok_and(|r| r == 500 || r >= 1000)
        }
        ["S", "1", "12", "1", rest @ ..] => rest.len() == 4 && numbers(rest),
        _ => false,
    }
}

/// How a write that names an extra reader ended.
#[cfg_attr(not(windows), allow(dead_code))]
enum ExtraReaderWrite {
    /// Written, with the extra reader on its access list.
    Added,
    /// The access list could not be set (the step `restrict` failed): nothing
    /// was saved. This is the one failure that may be answered by saving without
    /// the extra reader.
    AccessListFailed,
    /// The write, the flush or the rename failed: an error of the save itself.
    SaveFailed(std::io::Error),
}

/// Write `bytes` through the private-file writer with `restrict` as its access
/// step, and say which kind of failure it was, if any: a failure of the access
/// list is not a failure of the save.
#[cfg_attr(not(windows), allow(dead_code))]
fn write_with_extra_reader(
    path: &Path,
    bytes: &[u8],
    restrict: impl FnOnce(&Path) -> std::io::Result<()>,
) -> ExtraReaderWrite {
    let mut access_list_failed = false;
    let result = write_private_atomic_with(path, bytes, |tmp| {
        let r = restrict(tmp);
        access_list_failed = r.is_err();
        r
    });
    match result {
        Ok(()) => ExtraReaderWrite::Added,
        Err(_) if access_list_failed => ExtraReaderWrite::AccessListFailed,
        Err(e) => ExtraReaderWrite::SaveFailed(e),
    }
}

/// [`write_dashboard_key`] with the folder's owner given (tests give one that
/// is not this account, which a test cannot make Windows record).
#[cfg(windows)]
fn write_dashboard_key_for_owner(
    path: &Path,
    key: &str,
    owner: Option<String>,
) -> std::io::Result<KeyAccess> {
    match extra_key_reader(owner.as_deref(), current_user_sid().as_deref()) {
        Ok(sid) => {
            match write_with_extra_reader(path, key.as_bytes(), |tmp| restrict_acl(tmp, Some(&sid)))
            {
                ExtraReaderWrite::Added => return Ok(KeyAccess::AlsoFolderOwner(sid)),
                // A failed write, flush or rename is an error, as for every secret
                // file: the key is not saved, and the caller says so.
                ExtraReaderWrite::SaveFailed(e) => return Err(e),
                // The owner could not be added (icacls cannot name an account that
                // was deleted, or a domain account while the domain is out of
                // reach). The key is saved with the usual access, never left
                // unsaved for this; a failed write leaves no temp file and the old
                // file as it was.
                ExtraReaderWrite::AccessListFailed => {}
            }
            write_private_atomic(path, key.as_bytes())?;
            Ok(KeyAccess::OnlyServerAndAdmins(
                "the owner of its folder could not be added to its access list",
            ))
        }
        Err(why) => {
            write_private_atomic(path, key.as_bytes())?;
            Ok(KeyAccess::OnlyServerAndAdmins(why))
        }
    }
}

/// The owner of a folder as Windows records it (a SID as text).
#[cfg(windows)]
fn folder_owner_sid(dir: &Path) -> Option<String> {
    win_security::owner_sid(dir)
}

/// The access list of a file in SDDL form (tests read it back).
#[cfg(all(windows, test))]
fn dacl_sddl(path: &Path) -> Option<String> {
    win_security::dacl_sddl(path)
}

/// The few Windows calls that read who owns a folder (and, for the tests, a
/// file's access list), declared by hand as the project's other Windows calls
/// are. Both answers are copied into Rust strings before the system's buffers
/// are freed; no pointer leaves this module.
#[cfg(windows)]
mod win_security {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt as _;
    use std::path::Path;
    use std::ptr::null_mut;

    /// `SE_FILE_OBJECT` of the `SE_OBJECT_TYPE` enumeration.
    const SE_FILE_OBJECT: u32 = 1;
    const OWNER_SECURITY_INFORMATION: u32 = 0x1;
    #[cfg(test)]
    const DACL_SECURITY_INFORMATION: u32 = 0x4;

    #[link(name = "advapi32")]
    extern "system" {
        fn GetNamedSecurityInfoW(
            object_name: *const u16,
            object_type: u32,
            security_info: u32,
            owner: *mut *mut c_void,
            group: *mut *mut c_void,
            dacl: *mut *mut c_void,
            sacl: *mut *mut c_void,
            descriptor: *mut *mut c_void,
        ) -> u32;
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
        #[cfg(test)]
        fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor: *mut c_void,
            revision: u32,
            security_info: u32,
            string: *mut *mut u16,
            length: *mut u32,
        ) -> i32;
    }
    extern "system" {
        fn LocalFree(memory: *mut c_void) -> *mut c_void;
    }

    /// The path as the NUL-ended wide text the calls take; `None` for a path
    /// with a NUL inside.
    fn wide(path: &Path) -> Option<Vec<u16>> {
        let mut w: Vec<u16> = path.as_os_str().encode_wide().collect();
        if w.contains(&0) {
            return None;
        }
        w.push(0);
        Some(w)
    }

    /// Copy a NUL-ended wide text the system allocated, reading at most `max`
    /// units, then free it with `LocalFree`.
    ///
    /// SAFETY: `text` is null or a NUL-ended wide text from `LocalAlloc`,
    /// owned by the caller and not used after this call.
    unsafe fn take_local_text(text: *mut u16, max: usize) -> Option<String> {
        if text.is_null() {
            return None;
        }
        let mut len = 0;
        while len < max && *text.add(len) != 0 {
            len += 1;
        }
        let ended = len < max;
        let s = String::from_utf16(std::slice::from_raw_parts(text, len)).ok();
        LocalFree(text.cast());
        s.filter(|_| ended)
    }

    /// The security descriptor of a file or folder with the parts `info` asks
    /// for, and the owner's SID when `info` asks for the owner. The caller frees
    /// the descriptor with `LocalFree`.
    fn descriptor(path: &Path, info: u32) -> Option<(*mut c_void, *mut c_void)> {
        let name = wide(path)?;
        let mut owner: *mut c_void = null_mut();
        let mut dacl: *mut c_void = null_mut();
        let mut sd: *mut c_void = null_mut();
        // SAFETY: `name` is NUL-ended and outlives the call; every out pointer
        // points to a local; the group and the SACL are not asked for, and null
        // is allowed for them.
        let rc = unsafe {
            GetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                info,
                &mut owner,
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut sd,
            )
        };
        (rc == 0 && !sd.is_null()).then_some((sd, owner))
    }

    /// The owner of `dir` as a SID in text form, or `None` when Windows does not
    /// say (no such folder, no right to read its owner, an unusual SID).
    pub fn owner_sid(dir: &Path) -> Option<String> {
        let (sd, owner) = descriptor(dir, OWNER_SECURITY_INFORMATION)?;
        let mut text: *mut u16 = null_mut();
        // SAFETY: `owner` points into `sd`, which is still allocated; `text` is
        // a local out pointer. Both buffers are freed exactly once below.
        let sid = unsafe {
            let converted = !owner.is_null() && ConvertSidToStringSidW(owner, &mut text) != 0;
            let sid = if converted {
                take_local_text(text, 256)
            } else {
                None
            };
            LocalFree(sd);
            sid
        };
        sid.filter(|s| super::looks_like_sid(s))
    }

    /// The access list (DACL) of `path` in SDDL form.
    #[cfg(test)]
    pub fn dacl_sddl(path: &Path) -> Option<String> {
        let (sd, _) = descriptor(path, DACL_SECURITY_INFORMATION)?;
        let mut text: *mut u16 = null_mut();
        // SAFETY: `sd` is the descriptor just returned; `text` is a local out
        // pointer; both are freed exactly once.
        unsafe {
            let ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                1,
                DACL_SECURITY_INFORMATION,
                &mut text,
                null_mut(),
            ) != 0;
            let sddl = if ok {
                take_local_text(text, 1 << 16)
            } else {
                None
            };
            LocalFree(sd);
            sddl
        }
    }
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

/// What follows the config file's own name in the name of the dashboard's list of
/// allowed folders (0.7.3, part B): for `surgicalfs.toml` the list is
/// `surgicalfs.toml.folders.json`. Not a secret. Its reading, writing and rules are in
/// `folders.rs`; only where it lives is decided here.
pub const FOLDERS_FILE_SUFFIX: &str = ".folders.json";

/// Where the dashboard's list of allowed folders is kept: in the folder the config
/// path was given in (where the other settings files lie), named after the config
/// file's REAL name (see [`list_file_name`] and [`FOLDERS_FILE_SUFFIX`]), so that the
/// list belongs to that ONE config file however its path is spelled (another case, a
/// closing dot, a short name, `::$DATA`: the system gives all of them the one real
/// name). A second config file in the same folder has a list of its own. The older name
/// `surgicalfs-folders.json` (never released) is not used. EMPTY when there is no
/// config file or no name can be made (a reader then sees "no file", a writer refuses
/// with [`NO_STATE_DIR`], and the config's own list runs). Asks the system for the real
/// name (one look at the disk).
pub fn folders_file_path(config_path: Option<&Path>) -> PathBuf {
    let Some(config) = config_path else {
        return PathBuf::new();
    };
    // A path that ends in no name (a root, `..`) names no config file, whatever the
    // system makes of it.
    let Some(given) = config.file_name() else {
        return PathBuf::new();
    };
    let real = dunce::canonicalize(config)
        .ok()
        .and_then(|real| real.file_name().map(std::ffi::OsStr::to_os_string));
    let Some(list_name) = list_file_name(Some(given), real.as_deref()) else {
        return PathBuf::new();
    };
    match config.parent() {
        Some(folder) => folder.join(list_name),
        None => PathBuf::from(list_name),
    }
}

/// The name of the dashboard's list for a config file: `<name>.folders.json`, where
/// `<name>` is the config file's real file name (`real`) when it is one plain name
/// (`pathguard::is_plain_file_name`), else the name the path was given with (`given`)
/// when that is plain, else none. A given name that Windows reads as something else
/// (`x.toml::$DATA` is a stream, `x.toml.` is `x.toml`) never makes a list's name.
/// Pure: the system's answer is passed in.
pub fn list_file_name(
    given: Option<&std::ffi::OsStr>,
    real: Option<&std::ffi::OsStr>,
) -> Option<std::ffi::OsString> {
    let plain = |name: &&std::ffi::OsStr| crate::pathguard::is_plain_file_name(name);
    let name = real.filter(plain).or_else(|| given.filter(plain))?;
    let mut list_name = name.to_os_string();
    list_name.push(FOLDERS_FILE_SUFFIX);
    Some(list_name)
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
/// sidecar, OAuth settings, OAuth store; the dashboard key through
/// [`write_dashboard_key`], with its one extra reader): the temp file is created NEW and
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

    /// 0.7.3 part B, after the review: the dashboard's list belongs to ONE config
    /// file. It is named after the config file, beside it; two config files in one
    /// folder have two lists; the old shared name (never released) is not used; no
    /// config file, no list.
    #[test]
    fn the_folders_list_is_named_after_its_config_file() {
        let dir = Path::new(CFG_DIR);
        let a = folders_file_path(Some(&dir.join("surgicalfs.toml")));
        let b = folders_file_path(Some(&dir.join("other.toml")));
        assert_eq!(a, dir.join("surgicalfs.toml.folders.json"));
        assert_eq!(b, dir.join("other.toml.folders.json"));
        assert_ne!(a, b, "two config files in one folder keep two lists");
        // The same config file, spelled the same way, always gives the same file.
        assert_eq!(a, folders_file_path(Some(&dir.join("surgicalfs.toml"))));
        // A config file with no folder part: the list is beside it, relative as it is.
        assert_eq!(
            folders_file_path(Some(Path::new("sfs.toml"))),
            Path::new("sfs.toml.folders.json")
        );
        // The file name is kept whole, dots and all.
        assert_eq!(
            folders_file_path(Some(&dir.join("my.server.v2.toml")))
                .file_name()
                .unwrap(),
            "my.server.v2.toml.folders.json"
        );
        // The old name is never the answer, and no config file means no list (empty:
        // a reader sees "no file", a writer refuses).
        assert_ne!(a.file_name().unwrap(), "surgicalfs-folders.json");
        assert!(folders_file_path(None).as_os_str().is_empty());
        // A path with no file name (a root, or `..`) cannot name a list either.
        assert!(folders_file_path(Some(Path::new("..")))
            .as_os_str()
            .is_empty());
        assert!(folders_file_path(Some(Path::new("/")))
            .as_os_str()
            .is_empty());
    }

    /// The list's name is made from the config file's REAL name when that is one plain
    /// name, else from the name the path was given with when that is plain, else there
    /// is none. Pure: the system's answer is passed in (every system).
    #[test]
    fn the_list_name_is_made_from_the_real_name_of_the_config_file() {
        use std::ffi::OsStr;
        let name = |given: Option<&str>, real: Option<&str>| {
            list_file_name(given.map(OsStr::new), real.map(OsStr::new))
                .map(|n| n.to_string_lossy().into_owned())
        };
        let list = Some("surgicalfs.toml.folders.json".to_string());
        // The real name wins over whatever the path was given with.
        assert_eq!(name(Some("surgicalfs.toml"), Some("surgicalfs.toml")), list);
        assert_eq!(name(Some("SURGIC~1.TOM"), Some("surgicalfs.toml")), list);
        assert_eq!(name(Some("SURGICALFS.TOML"), Some("surgicalfs.toml")), list);
        assert_eq!(
            name(Some("surgicalfs.toml."), Some("surgicalfs.toml")),
            list
        );
        assert_eq!(name(Some("link.toml"), Some("surgicalfs.toml")), list);
        // The system gave no real name: the given name, when it is plain.
        assert_eq!(name(Some("surgicalfs.toml"), None), list);
        assert_eq!(name(None, Some("surgicalfs.toml")), list);
        assert_eq!(name(None, None), None);
        if cfg!(windows) {
            // A name that Windows reads as something else makes no list's name: a stream
            // (`::$DATA`), a closing dot, a closing space, a device.
            for odd in [
                "surgicalfs.toml::$DATA",
                "surgicalfs.toml.",
                "surgicalfs.toml ",
                "NUL",
                "a:b",
            ] {
                assert_eq!(name(Some(odd), None), None, "{odd}");
                // ... and a real name that is not plain is passed over, for a given one that is.
                assert_eq!(name(Some("surgicalfs.toml"), Some(odd)), list, "{odd}");
            }
        }
        // The list belongs to the folder the path was given in.
        let dir = Path::new(CFG_DIR);
        assert_eq!(
            folders_file_path(Some(&dir.join("nowhere-at-all.toml"))),
            dir.join("nowhere-at-all.toml.folders.json")
        );
        if cfg!(windows) {
            // A config file that is not there (so its real name cannot be asked) with a
            // name that is a stream names no list.
            assert!(folders_file_path(Some(&dir.join("x.toml::$DATA")))
                .as_os_str()
                .is_empty());
        }
    }

    /// Windows: one config file has one list, however its path is spelled. Another
    /// case, a closing dot, a closing space, `::$DATA` (the file's own data) and the
    /// short name are all the system's names for the one file, and give the one list in
    /// the one folder (the folder the path was given in). Never a list that cannot be
    /// read (which would mean no folder at all). The short name is skipped with a note
    /// where the system keeps no short names.
    #[cfg(windows)]
    #[test]
    fn every_spelling_of_a_config_file_has_the_one_list() {
        use std::os::windows::process::CommandExt as _;
        struct Gone(PathBuf);
        impl Drop for Gone {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let dir = std::env::temp_dir().join(format!(
            "sfs-listname-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let _gone = Gone(dir.clone());
        let long = "surgicalfs-config-with-a-long-name.toml";
        let cfg = dir.join(long);
        std::fs::write(&cfg, "[security]\n").unwrap();
        let plain = folders_file_path(Some(&cfg));
        assert_eq!(plain, dir.join(format!("{long}.folders.json")));
        let mut spellings = vec![
            format!("{long}."),
            format!("{long} "),
            long.to_uppercase(),
            format!("{long}::$DATA"),
            format!("{}::$DATA", long.to_uppercase()),
        ];
        // The short name, as the system gives it.
        let short = std::env::var_os("SystemRoot")
            .map(|root| PathBuf::from(root).join("System32").join("cmd.exe"))
            .and_then(|cmd| {
                std::process::Command::new(cmd)
                    .arg("/C")
                    .raw_arg(format!("for %I in (\"{}\") do @echo %~sI", cfg.display()))
                    .output()
                    .ok()
            })
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .and_then(|path| {
                Path::new(&path)
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
            })
            .filter(|name| name.contains('~'));
        match short {
            Some(short) => spellings.push(short),
            None => eprintln!("NOTE (skipped) the system keeps no short name for the config file"),
        }
        for spelled in spellings {
            let got = folders_file_path(Some(&dir.join(&spelled)));
            assert_eq!(got, plain, "{spelled}");
            // It is a name that can be written and read as an ordinary file.
            assert!(
                crate::pathguard::is_plain_file_name(got.file_name().unwrap()),
                "{spelled}"
            );
        }
        // One that is not there names no real file: the stream's name names no list.
        assert!(folders_file_path(Some(&dir.join("not-there.toml::$DATA")))
            .as_os_str()
            .is_empty());
    }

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

    // ── The dashboard key (0.7.3) ──

    #[test]
    fn dashboard_key_has_the_form_of_a_generated_token() {
        for _ in 0..20 {
            assert!(is_dashboard_key(&generate_ctl_token()));
        }
        let good = generate_ctl_token();
        for bad in [
            String::new(),
            good[..42].to_string(),
            format!("{good}A"),
            format!("{}+", &good[..42]),
            format!("{}=", &good[..42]),
            format!("{} ", &good[..42]),
            format!("{}é", &good[..41]),
        ] {
            assert!(!is_dashboard_key(&bad), "{bad:?}");
        }
    }

    /// Made at the first start that finds none, kept across restarts, private.
    #[test]
    fn dashboard_key_is_made_once_and_kept() {
        let dir = unique_sidecar_dir("dashkey");
        let path = dir.join(DASHBOARD_KEY_FILE);
        assert!(matches!(read_dashboard_key(&path), Ok(None)), "absent");
        let (first, outcome) = load_or_make_dashboard_key(&path);
        assert!(is_dashboard_key(&first));
        assert!(matches!(outcome, KeyAtStart::Made(_)), "{outcome:?}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), first);
        // The next start reads the same key and writes nothing.
        let modified = std::fs::metadata(&path).unwrap().modified().unwrap();
        let (second, outcome) = load_or_make_dashboard_key(&path);
        assert_eq!(outcome, KeyAtStart::Read);
        assert_eq!(second, first);
        assert_eq!(
            std::fs::metadata(&path).unwrap().modified().unwrap(),
            modified
        );
        assert!(!dir.join(format!("{DASHBOARD_KEY_FILE}.tmp")).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An operator's editor may add a line end, spaces or a byte-order mark; the
    /// key is still read. Anything else is no key, and the error never quotes the
    /// file.
    #[test]
    fn dashboard_key_reading_is_strict_about_the_key_only() {
        let dir = unique_sidecar_dir("dashkey-read");
        let path = dir.join(DASHBOARD_KEY_FILE);
        let key = generate_ctl_token();
        for text in [
            key.clone(),
            format!("{key}\r\n"),
            format!("{key}\n"),
            format!("  {key} \n"),
            format!("\u{feff}{key}\r\n"),
        ] {
            std::fs::write(&path, &text).unwrap();
            assert_eq!(
                read_dashboard_key(&path).unwrap(),
                Some(key.clone()),
                "{text:?}"
            );
        }
        for text in [
            String::new(),
            "SECRET-LOOKING-TEXT".to_string(),
            format!("{key}{key}"),
            format!("{key}\nsecond line"),
        ] {
            std::fs::write(&path, &text).unwrap();
            let e = read_dashboard_key(&path).unwrap_err();
            assert_eq!(e.kind(), std::io::ErrorKind::InvalidData, "{text:?}");
            assert!(!e.to_string().contains("SECRET"), "{e}");
            assert!(!e.to_string().contains(&key[..10]), "{e}");
        }
        std::fs::write(&path, [0xff, 0xfe, 0x00]).unwrap();
        assert!(read_dashboard_key(&path).is_err(), "not text");
        // No private folder: no key, and nothing can be written.
        assert!(matches!(read_dashboard_key(Path::new("")), Ok(None)));
        assert!(write_dashboard_key(Path::new(""), &key).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A damaged key file is replaced by a new key at start-up (every browser
    /// is then linked again); the server never stops for it.
    #[test]
    fn a_damaged_dashboard_key_file_is_replaced() {
        let dir = unique_sidecar_dir("dashkey-damaged");
        let path = dir.join(DASHBOARD_KEY_FILE);
        std::fs::write(&path, "not a key").unwrap();
        let (key, outcome) = load_or_make_dashboard_key(&path);
        assert!(is_dashboard_key(&key));
        match &outcome {
            KeyAtStart::Replaced(why, _) => assert!(!why.contains("not a key"), "{why}"),
            other => panic!("{other:?}"),
        }
        assert_eq!(read_dashboard_key(&path).unwrap(), Some(key.clone()));
        // No private folder at all: a key in memory, and the outcome says so.
        let (mem, outcome) = load_or_make_dashboard_key(Path::new(""));
        assert!(is_dashboard_key(&mem));
        assert!(matches!(outcome, KeyAtStart::NotSaved(_)), "{outcome:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `--dashboard-link` reads the key where the server keeps it.
    #[test]
    fn dashboard_key_paths_agree() {
        let cfg = Path::new(CFG_DIR).join("surgicalfs.toml");
        let server = dashboard_key_path(Some(&cfg));
        assert_eq!(server.parent().unwrap(), Path::new(CFG_DIR));
        assert!(server.ends_with(DASHBOARD_KEY_FILE));
        assert_eq!(dashboard_key_path_to_read(Some(&cfg)), Some(server));
    }

    /// The key file is replaced at start-up only when it is not there or was read
    /// and holds no key. Not there: made. No key in it (also not text, empty): a
    /// new key replaces it, with no repeated reading.
    #[test]
    fn the_key_file_is_replaced_only_when_it_is_missing_or_holds_no_key() {
        let dir = unique_sidecar_dir("dashkey-start");
        let path = dir.join(DASHBOARD_KEY_FILE);
        let pauses = std::cell::Cell::new(0u32);
        let pause = |_d: std::time::Duration| pauses.set(pauses.get() + 1);

        // Not there.
        let (key, outcome) = load_or_make_dashboard_key_with(&path, read_dashboard_key, pause);
        assert!(matches!(outcome, KeyAtStart::Made(_)), "{outcome:?}");
        assert_eq!(read_dashboard_key(&path).unwrap(), Some(key));

        // No key in it, in each way a file can hold none: a new key, no retries.
        for content in [
            b"".to_vec(),
            b"not a key".to_vec(),
            vec![0xff, 0xfe, 0x00],
            format!("{0}{0}", generate_ctl_token()).into_bytes(),
        ] {
            std::fs::write(&path, &content).unwrap();
            let (key, outcome) = load_or_make_dashboard_key_with(&path, read_dashboard_key, pause);
            assert!(matches!(outcome, KeyAtStart::Replaced(..)), "{outcome:?}");
            assert_eq!(read_dashboard_key(&path).unwrap(), Some(key));
        }
        assert_eq!(
            pauses.get(),
            0,
            "a file that holds no key is not read again"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Any other read error is tried again a few times within one second. One
    /// that goes away: the file's key is used and the file is not written. One
    /// that stays: a key in memory for this start, an outcome that says so, and
    /// the file left exactly as it is.
    #[test]
    fn a_key_file_that_cannot_be_read_is_never_replaced() {
        let dir = unique_sidecar_dir("dashkey-unreadable");
        let path = dir.join(DASHBOARD_KEY_FILE);
        let good = generate_ctl_token();
        std::fs::write(&path, &good).unwrap();
        let modified = std::fs::metadata(&path).unwrap().modified().unwrap();
        let busy = || std::io::Error::from(std::io::ErrorKind::PermissionDenied);

        // An error that goes away after two reads.
        let reads = std::cell::Cell::new(0u32);
        let slept = std::cell::Cell::new(std::time::Duration::ZERO);
        let (key, outcome) = load_or_make_dashboard_key_with(
            &path,
            |p| {
                reads.set(reads.get() + 1);
                if reads.get() <= 2 {
                    Err(busy())
                } else {
                    read_dashboard_key(p)
                }
            },
            |d| slept.set(slept.get() + d),
        );
        assert_eq!((key.as_str(), &outcome), (good.as_str(), &KeyAtStart::Read));
        assert_eq!(reads.get(), 3);
        assert!(slept.get() > std::time::Duration::ZERO);

        // An error that stays: tried KEY_READ_TRIES times, within one second.
        let reads = std::cell::Cell::new(0u32);
        let slept = std::cell::Cell::new(std::time::Duration::ZERO);
        let (key, outcome) = load_or_make_dashboard_key_with(
            &path,
            |_| {
                reads.set(reads.get() + 1);
                Err(busy())
            },
            |d| slept.set(slept.get() + d),
        );
        assert!(is_dashboard_key(&key));
        assert_ne!(key, good, "a key in memory, not the file's");
        assert!(matches!(outcome, KeyAtStart::Unreadable(_)), "{outcome:?}");
        assert_eq!(reads.get(), KEY_READ_TRIES);
        assert!(
            slept.get() <= std::time::Duration::from_secs(1),
            "{:?}",
            slept.get()
        );
        // The file is as it was: the same key, not written again.
        assert_eq!(read_dashboard_key(&path).unwrap(), Some(good));
        assert_eq!(
            std::fs::metadata(&path).unwrap().modified().unwrap(),
            modified
        );
        assert!(!dir.join(format!("{DASHBOARD_KEY_FILE}.tmp")).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A real read error that stays (the path is a folder): this start gets a key
    /// in memory and the folder is left alone.
    #[test]
    fn a_key_path_that_cannot_be_read_is_left_alone() {
        let dir = unique_sidecar_dir("dashkey-dirpath");
        let path = dir.join(DASHBOARD_KEY_FILE);
        std::fs::create_dir(&path).unwrap();
        // The pause is shortened so that the test does not wait a second.
        let (key, outcome) = load_or_make_dashboard_key_with(&path, read_dashboard_key, |_| {});
        assert!(is_dashboard_key(&key));
        assert!(matches!(outcome, KeyAtStart::Unreadable(_)), "{outcome:?}");
        assert!(path.is_dir(), "the path was not replaced");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Failing at the access list is the only failure that is answered by saving
    /// without the extra reader; a failed write, flush or rename is an error.
    #[test]
    fn only_a_failed_access_list_falls_back_to_the_usual_access() {
        let dir = unique_sidecar_dir("dashkey-extra");
        let path = dir.join(DASHBOARD_KEY_FILE);
        std::fs::write(&path, "old").unwrap();
        let tmp = dir.join(format!("{DASHBOARD_KEY_FILE}.tmp"));

        // The access list step fails: nothing is saved, the old file stays, and
        // the answer says "access list".
        let r = write_with_extra_reader(&path, b"new", |_| Err(std::io::Error::other("acl")));
        assert!(matches!(r, ExtraReaderWrite::AccessListFailed));
        assert_eq!(std::fs::read(&path).unwrap(), b"old");
        assert!(!tmp.exists());

        // It succeeds: saved.
        let r = write_with_extra_reader(&path, b"new", |_| Ok(()));
        assert!(matches!(r, ExtraReaderWrite::Added));
        assert_eq!(std::fs::read(&path).unwrap(), b"new");

        // The access list is set, and the rename then fails (a folder stands at
        // the target): a failure of the save, not of the access list.
        let blocked = dir.join("blocked.key");
        std::fs::create_dir(&blocked).unwrap();
        let r = write_with_extra_reader(&blocked, b"new", |_| Ok(()));
        assert!(matches!(r, ExtraReaderWrite::SaveFailed(_)));
        assert!(blocked.is_dir());
        assert!(!dir.join("blocked.key.tmp").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `restrict_acl` takes only text that is a SID for the extra reader; nothing
    /// else is ever given to the access-list program.
    #[cfg(windows)]
    #[test]
    fn restrict_acl_refuses_text_that_is_no_sid() {
        let dir = unique_sidecar_dir("acl-no-sid");
        let path = dir.join("file.txt");
        std::fs::write(&path, "x").unwrap();
        for junk in [
            "",
            "Everyone",
            "S-1-5-21-1-2-3-1001 /grant *S-1-1-0:(F)",
            "*S-1-5-21-1-2-3-1001",
            "S-1-5-21-1-2-3-1001:(F)",
            "S-1-5-21-1-2-x-1001",
            "S-1-",
            "../x",
        ] {
            let e = restrict_acl(&path, Some(junk)).unwrap_err();
            assert!(e.to_string().contains("not an account"), "{junk:?}: {e}");
        }
        // A real SID is taken (this account's own, which every file has already).
        let me = current_user_sid().expect("whoami gives this account's SID");
        restrict_acl(&path, Some(&me)).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Who besides the server's account, SYSTEM and the administrators may read
    /// the key: the folder's owner, when that is an account or group that is not
    /// a built-in one.
    #[test]
    fn the_folder_owner_reads_the_key_only_when_it_is_not_a_built_in_one() {
        let me = "S-1-5-21-111-222-333-1001";
        let other = "S-1-5-21-111-222-333-1002";
        assert_eq!(
            extra_key_reader(Some(other), Some(me)),
            Ok(other.to_string())
        );
        // An account of a cloud directory, and the built-in Administrator account.
        let cloud = "S-1-12-1-1111-2222-3333-4444";
        assert_eq!(
            extra_key_reader(Some(cloud), Some(me)),
            Ok(cloud.to_string())
        );
        let admin = "S-1-5-21-111-222-333-500";
        assert_eq!(
            extra_key_reader(Some(admin), Some(me)),
            Ok(admin.to_string())
        );
        // Unknown, or one that already has access.
        assert!(extra_key_reader(None, Some(me)).is_err());
        assert!(extra_key_reader(Some(me), Some(me)).is_err());
        assert!(extra_key_reader(Some("s-1-5-21-111-222-333-1001"), Some(me)).is_err());
        assert!(extra_key_reader(Some("S-1-5-18"), Some(me)).is_err());
        assert!(extra_key_reader(Some("S-1-5-18"), Some("S-1-5-18")).is_err());
        assert!(extra_key_reader(Some("S-1-5-32-544"), Some("S-1-5-18")).is_err());
        // Groups and built-in accounts that stand for many people or none.
        for group in [
            "S-1-1-0",                  // Everyone
            "S-1-5-11",                 // Authenticated Users
            "S-1-5-32-545",             // Users
            "S-1-5-32-546",             // Guests
            "S-1-5-4",                  // Interactive
            "S-1-5-19",                 // Local Service
            "S-1-5-20",                 // Network Service
            "S-1-5-21-111-222-333-513", // Domain Users / "None"
            "S-1-5-21-111-222-333-501", // Guest
            "S-1-5-80-1-2-3-4-5",       // a service
            "S-1-15-2-1",               // all app packages
        ] {
            assert!(extra_key_reader(Some(group), Some(me)).is_err(), "{group}");
        }
        // Text that is no SID never reaches icacls.
        for junk in [
            "",
            "S-1-5-21-1-2-3-1001 /grant *S-1-1-0:(F)",
            "*S-1-5-21-1-2-3-1001",
            "S-1-5-21-1-2-3-1001:(F)",
            "S-1-5-21-1-2-x-1001",
            "S-1-5-21-1-2-1001",
        ] {
            assert!(extra_key_reader(Some(junk), Some(me)).is_err(), "{junk:?}");
        }
    }

    /// The log line names the file and who can read it, never the key.
    #[test]
    fn the_key_log_line_says_who_can_read_it() {
        let path = Path::new(CFG_DIR).join(DASHBOARD_KEY_FILE);
        let line = describe_key_access(
            &path,
            &KeyAccess::AlsoFolderOwner("S-1-5-21-1-2-3-1001".into()),
        );
        assert!(line.contains(DASHBOARD_KEY_FILE), "{line}");
        assert!(line.contains("S-1-5-21-1-2-3-1001"), "{line}");
        assert!(line.contains("owner of its folder"), "{line}");
        let line = describe_key_access(&path, &KeyAccess::OnlyServerAndAdmins("a reason"));
        assert!(line.contains("a reason"), "{line}");
        assert!(!line.contains(&generate_ctl_token()), "{line}");
        if cfg!(windows) {
            assert!(line.contains("SYSTEM and the administrators"), "{line}");
        } else {
            // No SYSTEM and no group of administrators on other systems.
            assert!(!line.contains("SYSTEM"), "{line}");
            assert!(!line.contains("administrators"), "{line}");
            assert!(line.contains("that account"), "{line}");
        }
    }

    /// Rights of one ACE in SDDL (the forms icacls leaves behind).
    #[cfg(windows)]
    fn sddl_rights(r: &str) -> u32 {
        match r {
            "FA" => 0x001f_01ff,
            "FR" => 0x0012_0089,
            "FX" => 0x0012_00a0,
            "FW" => 0x0012_0116,
            hex => u32::from_str_radix(hex.trim_start_matches("0x"), 16).unwrap(),
        }
    }

    /// The ACEs of a file's access list: (type, flags, rights, SID or alias).
    #[cfg(windows)]
    fn aces(sddl: &str) -> Vec<(String, String, u32, String)> {
        let dacl = sddl.strip_prefix("D:").expect("a DACL");
        dacl.split('(')
            .skip(1)
            .map(|ace| {
                let f: Vec<&str> = ace.trim_end_matches(')').split(';').collect();
                (
                    f[0].to_string(),
                    f[1].to_string(),
                    sddl_rights(f[2]),
                    f[5].to_string(),
                )
            })
            .collect()
    }

    /// Any right that writes, deletes or changes the access of a file.
    #[cfg(windows)]
    const WRITE_BITS: u32 = 0x2 | 0x4 | 0x10 | 0x100 | 0x1_0000 | 0x4_0000 | 0x8_0000;

    /// A folder made by the test, a key file written through the real path, and
    /// its access list read back: no inheritance; SYSTEM and the administrators
    /// in full; this account (the server's, here) may change it; and the folder's
    /// owner reads it only when it is another person's account. A test cannot
    /// make Windows record another owner, so the second write gives one.
    #[cfg(windows)]
    #[test]
    fn dashboard_key_file_access_is_read_back() {
        let dir = unique_sidecar_dir("dashkey-acl");
        let path = dir.join(DASHBOARD_KEY_FILE);
        let me = current_user_sid().expect("whoami gives this account's SID");
        let owner = folder_owner_sid(&dir).expect("the folder's owner is found");
        assert!(owner.starts_with("S-1-"), "{owner}");

        // The real path: the owner is looked up, and the access follows the rule.
        let key = generate_ctl_token();
        let access = write_dashboard_key(&path, &key).unwrap();
        assert_eq!(read_dashboard_key(&path).unwrap(), Some(key.clone()));
        let expected = match extra_key_reader(Some(&owner), Some(&me)) {
            Ok(sid) => KeyAccess::AlsoFolderOwner(sid),
            Err(why) => KeyAccess::OnlyServerAndAdmins(why),
        };
        assert_eq!(access, expected);
        let sddl = dacl_sddl(&path).expect("the access list is read back");
        assert!(sddl.starts_with("D:P"), "inheritance removed: {sddl}");
        let list = aces(&sddl);
        let rights_of = |who: &str| {
            list.iter()
                .filter(|a| a.3 == who)
                .map(|a| a.2)
                .collect::<Vec<_>>()
        };
        assert!(list.iter().all(|a| a.0 == "A" && a.1.is_empty()), "{sddl}");
        assert_eq!(rights_of("SY"), vec![0x001f_01ff], "{sddl}");
        assert_eq!(rights_of("BA"), vec![0x001f_01ff], "{sddl}");
        let mine = rights_of(&me);
        assert_eq!(mine.len(), 1, "{sddl}");
        assert_ne!(mine[0] & 0x2, 0, "this account may rewrite it: {sddl}");
        let extra = match &access {
            KeyAccess::AlsoFolderOwner(_) => 1,
            KeyAccess::OnlyServerAndAdmins(_) => 0,
        };
        assert_eq!(list.len(), 3 + extra, "{sddl}");

        // An owner that icacls cannot name (no account has this SID: a deleted
        // account, or a domain account while the domain is out of reach): the key
        // is still saved, with the usual access, and the reason says so.
        let gone = "S-1-5-21-1000000001-1000000002-1000000003-1234".to_string();
        let key_gone = generate_ctl_token();
        let access = write_dashboard_key_for_owner(&path, &key_gone, Some(gone.clone())).unwrap();
        match &access {
            KeyAccess::OnlyServerAndAdmins(why) => {
                assert!(why.contains("could not be added"), "{why}")
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(read_dashboard_key(&path).unwrap(), Some(key_gone));
        let sddl = dacl_sddl(&path).unwrap();
        assert!(sddl.starts_with("D:P"), "{sddl}");
        assert_eq!(aces(&sddl).len(), 3, "{sddl}");
        assert!(!dir.join(format!("{DASHBOARD_KEY_FILE}.tmp")).exists());

        // Another person's account owns the folder: it may read, and only read.
        // icacls takes only a SID that names an account, so the other account is
        // this computer's built-in Administrator (RID 500; it exists, also when
        // it is switched off), derived from this account's SID.
        let Some(base) = me.rsplit_once('-').map(|(b, _)| b) else {
            panic!("{me}");
        };
        let other = format!("{base}-500");
        let key2 = generate_ctl_token();
        let access = write_dashboard_key_for_owner(&path, &key2, Some(other.clone())).unwrap();
        if access != KeyAccess::AlsoFolderOwner(other.clone()) {
            // A domain account whose domain is out of reach: the halves above
            // still ran.
            eprintln!("skipped the other-owner half: {other} does not map here ({access:?})");
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        assert_eq!(read_dashboard_key(&path).unwrap(), Some(key2));
        let sddl = dacl_sddl(&path).unwrap();
        let list = aces(&sddl);
        assert!(sddl.starts_with("D:P"), "{sddl}");
        assert_eq!(list.len(), 4, "{sddl}");
        // SDDL writes this computer's Administrator account as the alias `LA`.
        let theirs: Vec<u32> = list
            .iter()
            .filter(|a| a.3 == other || a.3 == "LA")
            .map(|a| a.2)
            .collect();
        assert_eq!(theirs.len(), 1, "{sddl}");
        assert_ne!(theirs[0] & 0x1, 0, "it may read the content: {sddl}");
        assert_eq!(theirs[0] & WRITE_BITS, 0, "read only: {sddl}");
        // The server's own account can still replace the file (Unlink all).
        let access = write_dashboard_key_for_owner(&path, &key, Some(me.clone())).unwrap();
        assert!(
            matches!(access, KeyAccess::OnlyServerAndAdmins(_)),
            "{access:?}"
        );
        assert_eq!(aces(&dacl_sddl(&path).unwrap()).len(), 3);
        // The owner cannot be found: the usual access.
        let access = write_dashboard_key_for_owner(&path, &key, None).unwrap();
        assert!(
            matches!(access, KeyAccess::OnlyServerAndAdmins(_)),
            "{access:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
