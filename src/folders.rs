//! The folders the tools may reach, as the dashboard keeps them (0.7.3, part B;
//! backlog BL-40).
//!
//! **The list.** `<config file name>.folders.json` next to the config file (for
//! `surgicalfs.toml`: `surgicalfs.toml.folders.json`) holds
//! `{"version": 1, "allowed_directories": [...]}`, written by the dashboard
//! through [`save`] (and `tools::atomic_write`). It belongs to that ONE config file:
//! another config file in the same folder has a list of its own, and a server
//! started with that other config file never sees it. While the file exists it IS
//! the list for every start with that config file (stdio too: a server without a
//! dashboard still follows it): the config file's `[security] allowed_directories`
//! is not used, and the config file is never rewritten. "Back to the config file"
//! ([`clear_file`]) removes it. It is not a secret and gets no access list of its
//! own: it is as protected as the folder it lies in (everyone who may create files
//! in that folder can set the allowed folders, as with the other settings files
//! there).
//!
//! **At start-up** ([`settle`], called by `main` right after the config is loaded
//! and before anything uses the folders; both transports):
//! - folders on the command line (no config file): that list; the file is not
//!   read at all and nothing can be changed in the dashboard;
//! - no file: the config's list, untouched (`PathGuard::new` checks it as it always
//!   did, and a missing folder there still stops the start);
//! - a file that can be read: its entries, each looked at again ([`look_again`]);
//!   an entry that is gone, is no folder, is no full path, or now leads somewhere
//!   else (a link was put in its place) is left out with that reason, and the
//!   server starts with the rest, also with none;
//! - a file that is there and cannot be read (damaged, another version, over
//!   1 MiB, not an ordinary file): **no folder at all** and an error in the log. The
//!   config's list is not used then: it may be wider than the one the operator
//!   chose, and the boundary must never widen silently. A read that fails for another
//!   reason than "no such file" or "cannot be parsed" is tried again a few times
//!   within a second first, so that a file another program holds for a moment is not
//!   taken for a damaged one.
//!
//! A start whose list (from any source) holds one of the server's own places says so
//! in the log, once for each such folder, and starts all the same ([`StartFacts::log`]).
//!
//! **A change applies at the next restart** (nothing here changes the running
//! list). What this start did is kept as [`StartFacts`] in `SharedState`, and
//! [`status_json`] sets it against the file as it is now, and against the config
//! file as it is now ([`config_now`]: "Back to the config file" is refused while the
//! server would not start from it).
//!
//! **What the dashboard refuses to allow** ([`check_list`]): a folder that IS or
//! HOLDS (at any depth) the server's own program, its config file or the folder of
//! its settings files ([`protected_places`]), compared twice (by the real paths'
//! text, and as files with `same-file`, so that another spelling of the same
//! folder, such as a share onto the same disk, is refused too); a path that is no
//! full path, does not exist, is no folder, or names a device or a raw system
//! path; a link that leads to another computer ([`walk`] reads each link on the way
//! without following it, so that nothing on another computer is opened for it). A
//! folder that only lies BESIDE the protected places, or inside the folder that holds
//! them, is allowed. With a plain warning: the top of a drive, a folder on another
//! computer, a path that went through a link, a folder of the operating system or of
//! installed programs, a user's whole profile folder, an empty list. At most 100
//! entries of at most 4,096 bytes; an entry inside another is dropped. `save` writes
//! only what `check` answered ([`save`]).
//!
//! **Listing** ([`list`]): the folders directly inside one folder, or the drives.
//! A path on another computer, a device or a raw system path is refused from its
//! text alone, before anything is opened (listing it would make the server
//! connect there as its own account for a mere look); so is a path with a link at
//! any part, found by the same walk. A link in a listing is shown with where it
//! leads, as text (it is read, never opened).

use serde_json::{json, Value};
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The version the file is written with and the only one it is read with.
pub const FILE_VERSION: u64 = 1;
/// At most this many entries in a list.
pub const MAX_ENTRIES: usize = 100;
/// At most this many bytes in one entry.
pub const MAX_ENTRY_BYTES: usize = 4096;
/// A file over this size is not read: it is "damaged".
pub const MAX_FILE_BYTES: u64 = 1 << 20;
/// A read that fails for another reason than "no such file" is tried this often
/// ...
const READ_TRIES: u32 = 5;
/// ... with this pause between the tries (about a second in all).
const READ_PAUSE: Duration = Duration::from_millis(200);
/// A listing gives at most this many folders (`truncated` beyond that),
pub const MAX_LISTED: usize = 2000;
/// looks at no more than this many directory entries,
pub const MAX_LOOKED_AT: usize = 20_000;
/// and spends no more than this long on one call.
pub const LIST_TIME: Duration = Duration::from_secs(2);

// ─── What this start made of the list ────────────────────────────────────────

/// Where the running list came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// The config file's `[security] allowed_directories`.
    Config,
    /// The dashboard's file.
    Dashboard,
    /// Folders given on the command line (no config file).
    CommandLine,
}

impl Source {
    /// The word the control port gives.
    pub fn as_str(self) -> &'static str {
        match self {
            Source::Config => "config",
            Source::Dashboard => "dashboard",
            Source::CommandLine => "command line",
        }
    }
}

/// What the dashboard's file is, as read.
#[derive(Clone, Debug)]
pub enum FileState {
    /// There is no such file (or there is no private folder to keep one in).
    Missing,
    /// The file's list, as written (not yet looked at again).
    List(Vec<String>),
    /// The file is there and cannot be read; the words say why (for the log).
    Unreadable(String),
}

impl FileState {
    /// Would a restart run something else than `other` made this start run? Two
    /// lists are the same when they hold the same entries, whatever their order;
    /// two files that cannot be read are the same, whatever the reason.
    pub fn differs_from(&self, other: &FileState) -> bool {
        match (self, other) {
            (FileState::Missing, FileState::Missing) => false,
            (FileState::Unreadable(_), FileState::Unreadable(_)) => false,
            (FileState::List(a), FileState::List(b)) => {
                let (mut a, mut b) = (a.clone(), b.clone());
                a.sort();
                b.sort();
                a != b
            }
            _ => true,
        }
    }
}

/// Why an entry of the dashboard's list was left out at start-up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeftOutReason {
    NotFound,
    NotAFolder,
    NotAFullPath,
    LeadsElsewhere,
    /// A part of the path cannot be looked at by the server (access refused, or any
    /// other error but "not found"): what lies there is not known.
    CannotBeLookedAt,
}

impl LeftOutReason {
    /// The words the control port and the log give.
    pub fn as_str(self) -> &'static str {
        match self {
            LeftOutReason::NotFound => "not found",
            LeftOutReason::NotAFolder => "not a folder",
            LeftOutReason::NotAFullPath => "not a full path",
            LeftOutReason::LeadsElsewhere => "leads somewhere else now",
            LeftOutReason::CannotBeLookedAt => "cannot be looked at",
        }
    }
}

/// An entry the start left out, as it stood in the file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeftOut {
    pub path: String,
    pub reason: LeftOutReason,
}

/// What this start made of the allowed folders. Kept in `SharedState` for the
/// control port; never changes while the server runs.
#[derive(Clone, Debug)]
pub struct StartFacts {
    /// Where the running list came from.
    pub source: Source,
    /// The config file's own list as read at this start (empty for folders given
    /// on the command line: there is no config file).
    pub config_list: Vec<String>,
    /// What the dashboard's file was at this start.
    pub file_at_start: FileState,
    /// The list this start runs with: what `cfg.security.allowed_directories` was
    /// set to.
    pub running: Vec<String>,
    /// Entries of the dashboard's file this start left out.
    pub left_out: Vec<LeftOut>,
}

impl StartFacts {
    /// A start that read the config's list and found no file (what a test, or a
    /// server whose start did not record its facts, reports).
    pub fn config_only(list: &[String]) -> Self {
        Self {
            source: Source::Config,
            config_list: list.to_vec(),
            file_at_start: FileState::Missing,
            running: list.to_vec(),
            left_out: Vec::new(),
        }
    }

    /// Did this start find a dashboard's file it could not read (and so run with no
    /// folder)?
    pub fn started_unreadable(&self) -> bool {
        matches!(self.file_at_start, FileState::Unreadable(_))
    }

    /// Can the folders be changed in the dashboard? Not when they were given on
    /// the command line.
    pub fn can_change(&self) -> bool {
        self.source != Source::CommandLine
    }

    /// What the log says when the dashboard's file could not be read: no folder is
    /// allowed, the config's list is not used, and how to get out (named for a server
    /// over stdio, which has no dashboard to do it in). The file's path is written in
    /// its `Debug` form, so that a name with a line break in it cannot make a line of
    /// its own.
    pub fn unreadable_words(&self, file: Option<&Path>, stdio: bool) -> String {
        let why = match &self.file_at_start {
            FileState::Unreadable(why) => why.as_str(),
            _ => "it could not be read",
        };
        let named = file.map_or(String::new(), |f| format!(" ({f:?})"));
        let way_out = if stdio {
            format!(
                "This server runs over stdio and has no dashboard: start it over HTTP and save \
                 the list in its dashboard, or delete the file{named}."
            )
        } else {
            format!(
                "Save the list again in the dashboard, or choose \"Back to the config file\" \
                 there, or delete the file{named}."
            )
        };
        format!(
            "The dashboard's list of allowed folders{named} cannot be read ({why}). The server \
             runs with NO allowed folder: every path is refused. The config file's list is NOT \
             used, because it may be wider than the list chosen in the dashboard. {way_out} Then \
             restart."
        )
    }

    /// One line for each running folder that is, or holds, one of the server's own
    /// places (its program, its config file, its settings folder): which place, and
    /// what to do. The server starts all the same. Paths are in their `Debug` form.
    pub fn holds_warnings(&self, protected: &[Protected]) -> Vec<String> {
        let shields = shields(protected);
        self.running
            .iter()
            .filter_map(|folder| {
                holds_a_protected_place(Path::new(folder), &shields).map(|shield| {
                    format!(
                        "Allowed folder {folder:?} is, or holds, {} ({}). {} Take it out of the \
                         list of allowed folders (in the dashboard, or in the config file). The \
                         server starts all the same.",
                        shield.place(),
                        shield.shown,
                        shield.risk()
                    )
                })
            })
            .collect()
    }

    /// What the log says about this start: where the list came from, what was left
    /// out, and each folder that holds one of the server's own places. `file` is where
    /// the dashboard's list lives, `config` the config file, `stdio` whether the server
    /// runs over stdio (no dashboard). Paths are written in their `Debug` form, so that
    /// a path with a line break in it cannot make a line of its own.
    pub fn log(&self, file: Option<&Path>, config: Option<&Path>, stdio: bool) {
        let n = self.running.len();
        match (&self.source, &self.file_at_start) {
            (Source::CommandLine, _) => tracing::info!(
                "Allowed folders: {n} given on the command line (they cannot be changed in the \
                 dashboard)"
            ),
            (Source::Config, _) => tracing::info!("Allowed folders: {n} from the config file"),
            (Source::Dashboard, FileState::Unreadable(_)) => {
                tracing::error!("{}", self.unreadable_words(file, stdio))
            }
            (Source::Dashboard, _) => tracing::info!(
                "Allowed folders: {n} from the dashboard's list{}, which takes the place of the \
                 config file's list ({} folders)",
                file.map_or(String::new(), |f| format!(" ({})", f.display())),
                self.config_list.len()
            ),
        }
        for l in &self.left_out {
            tracing::warn!(
                "Allowed folder left out: {:?} ({})",
                l.path,
                l.reason.as_str()
            );
        }
        for line in self.holds_warnings(&protected_places(config)) {
            tracing::warn!("{line}");
        }
        if n == 0 {
            tracing::warn!(
                "No allowed folder is left: every path will be refused until folders are \
                 allowed in the dashboard (and the server is restarted)"
            );
        }
    }
}

// ─── The file ────────────────────────────────────────────────────────────────

/// Why the file at `path` is not an ordinary file, asked without following anything
/// (`symlink_metadata`): a folder, a link, a named pipe or a device is never read
/// (reading a named pipe would wait for a writer, and the server's start with it).
/// `None` for an ordinary file, and for no file at all (that is "missing", not a kind).
fn not_an_ordinary_file(path: &Path) -> Option<String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_file() => Some(
            "it is not an ordinary file (it is a folder, a link or something else)".to_string(),
        ),
        _ => None,
    }
}

/// Read the dashboard's file as it is now. An empty path (no private folder) is
/// "no file". Only an ordinary file is read: anything else at that name is "cannot be
/// read" at once.
pub fn read_file_state(path: &Path) -> FileState {
    if path.as_os_str().is_empty() {
        return FileState::Missing;
    }
    if let Some(why) = not_an_ordinary_file(path) {
        return FileState::Unreadable(why);
    }
    read_file_state_with(
        || {
            use std::io::Read as _;
            let mut bytes = Vec::new();
            std::fs::File::open(path)?
                .take(MAX_FILE_BYTES + 1)
                .read_to_end(&mut bytes)?;
            Ok(bytes)
        },
        READ_TRIES,
        READ_PAUSE,
    )
}

/// The reading, with the read and the pause given (for tests). `read` returns the
/// file's bytes, at most [`MAX_FILE_BYTES`] + 1 of them. "No such file" is
/// [`FileState::Missing`] at once; a parse failure is [`FileState::Unreadable`] at
/// once; any other read error is tried again, up to `tries` times in all with
/// `pause` between, before it counts as unreadable.
pub fn read_file_state_with(
    mut read: impl FnMut() -> io::Result<Vec<u8>>,
    tries: u32,
    pause: Duration,
) -> FileState {
    let mut last = String::new();
    for attempt in 0..tries.max(1) {
        if attempt > 0 {
            std::thread::sleep(pause);
        }
        match read() {
            Ok(bytes) => return parse_file(&bytes),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return FileState::Missing,
            Err(e) => last = e.to_string(),
        }
    }
    FileState::Unreadable(format!(
        "it could not be read: {}",
        crate::oauth::providers::sanitize(&last, 200)
    ))
}

/// The file's bytes as a list: version exactly 1, a list of at most 100 texts.
/// A byte order mark in front (an editor may write one) is not damage. Another
/// key beside the two is ignored.
fn parse_file(bytes: &[u8]) -> FileState {
    #[derive(serde::Deserialize)]
    struct Raw {
        version: u64,
        allowed_directories: Vec<String>,
    }
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return FileState::Unreadable("it is larger than 1 MiB".to_string());
    }
    let body = bytes.strip_prefix(&[0xef, 0xbb, 0xbf][..]).unwrap_or(bytes);
    match serde_json::from_slice::<Raw>(body) {
        Err(e) => FileState::Unreadable(format!(
            "it cannot be understood ({})",
            crate::oauth::providers::sanitize(&e.to_string(), 200)
        )),
        Ok(raw) if raw.version != FILE_VERSION => FileState::Unreadable(format!(
            "it is of version {}, and this server reads version {FILE_VERSION}",
            raw.version
        )),
        Ok(raw) if raw.allowed_directories.len() > MAX_ENTRIES => {
            FileState::Unreadable(format!("it lists more than {MAX_ENTRIES} folders"))
        }
        Ok(raw) => FileState::List(raw.allowed_directories),
    }
}

/// Write the list: `{"version": 1, "allowed_directories": [...]}`, through the
/// one safe-save step (`tools::atomic_write`). Err: why not, in words.
pub fn write_file(path: &Path, folders: &[String]) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err(format!(
            "the list cannot be saved: {}",
            crate::state::NO_STATE_DIR
        ));
    }
    let mut text = serde_json::to_string_pretty(&json!({
        "version": FILE_VERSION,
        "allowed_directories": folders,
    }))
    .map_err(|e| e.to_string())?;
    text.push('\n');
    crate::tools::atomic_write(path, text.as_bytes()).map_err(|e| e.0.message)
}

/// Remove the file ("Back to the config file"). Succeeds when it is not there.
pub fn clear_file(path: &Path) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

// ─── Start-up ────────────────────────────────────────────────────────────────

/// Settle the running list at start-up (see the module's header). `command_line`:
/// the server was started with folders and no config file. `file`: where the
/// dashboard's file lives (`None` for a start with no config file). Reads the file
/// unless the folders came from the command line.
pub fn settle(command_line: bool, config_list: &[String], file: Option<&Path>) -> StartFacts {
    let state = match file {
        Some(path) if !command_line => read_file_state(path),
        _ => FileState::Missing,
    };
    settle_with(command_line, config_list, state)
}

/// [`settle`] with the file's state given (for tests).
pub fn settle_with(command_line: bool, config_list: &[String], file: FileState) -> StartFacts {
    if command_line {
        return StartFacts {
            source: Source::CommandLine,
            // There is no config file.
            config_list: Vec::new(),
            file_at_start: FileState::Missing,
            running: config_list.to_vec(),
            left_out: Vec::new(),
        };
    }
    match file {
        FileState::Missing => StartFacts::config_only(config_list),
        // The file is there and cannot be read: no folder, and never the config's
        // list (it may be wider than the one the operator chose).
        FileState::Unreadable(why) => StartFacts {
            source: Source::Dashboard,
            config_list: config_list.to_vec(),
            file_at_start: FileState::Unreadable(why),
            running: Vec::new(),
            left_out: Vec::new(),
        },
        FileState::List(entries) => {
            let mut running = Vec::new();
            let mut left_out = Vec::new();
            for entry in &entries {
                match look_again(entry) {
                    Ok(real) => running.push(real),
                    Err(reason) => left_out.push(LeftOut {
                        path: entry.clone(),
                        reason,
                    }),
                }
            }
            StartFacts {
                source: Source::Dashboard,
                config_list: config_list.to_vec(),
                file_at_start: FileState::List(entries),
                running,
                left_out,
            }
        }
    }
}

/// What `check` says of an entry that holds a `.` or `..` part.
const DOT_PARTS: &str = "Write the path without \".\" and \"..\" parts.";

/// Does this path's text hold a part that is `.` or `..` (parts are separated by `/`,
/// and on Windows by `\` too)?
fn has_dot_part(text: &str) -> bool {
    let separators: &[char] = if cfg!(windows) { &['/', '\\'] } else { &['/'] };
    text.split(separators)
        .any(|part| part == "." || part == "..")
}

/// What is wrong with an entry's text alone, found before anything is opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TextProblem {
    /// Nothing, or only spaces.
    Blank,
    /// A NUL character.
    Nul,
    /// Over [`MAX_ENTRY_BYTES`].
    TooLong,
    /// A device, a raw system path, or a path on another computer's pipe or the
    /// like (Windows; see `pathguard::text_stays_on_this_computer`). A share is
    /// not this: it is allowed, with a warning.
    Device,
    /// Not a full path.
    NotFull,
}

impl TextProblem {
    fn words(self) -> String {
        match self {
            TextProblem::Blank | TextProblem::NotFull => {
                "This is not a full path. Give the whole path, from the top of a drive (such \
                 as C:\\) or from /."
                    .to_string()
            }
            TextProblem::Nul => "The path holds a character that cannot be in a path.".to_string(),
            TextProblem::TooLong => "The path is longer than 4,096 bytes.".to_string(),
            TextProblem::Device => {
                "This names a device or a raw system path, which cannot be allowed.".to_string()
            }
        }
    }
}

/// Judge an entry from its text alone. A share (a path on another computer) passes:
/// it may be allowed, with a warning. The rule for the rest is the path check's own
/// (`pathguard::text_stays_on_this_computer`), with the entry itself as the allowed
/// folder, so that only a share that names itself is let through.
fn text_problem(entry: &str) -> Option<TextProblem> {
    if entry.trim().is_empty() {
        return Some(TextProblem::Blank);
    }
    if entry.contains('\0') {
        return Some(TextProblem::Nul);
    }
    if entry.len() > MAX_ENTRY_BYTES {
        return Some(TextProblem::TooLong);
    }
    if !crate::pathguard::text_stays_on_this_computer(entry, &[PathBuf::from(entry)]) {
        return Some(TextProblem::Device);
    }
    if !Path::new(entry).is_absolute() {
        return Some(TextProblem::NotFull);
    }
    None
}

/// Are these two paths the same text (without regard to case on Windows, and
/// whatever the separators)? Not "the same file": that is `same-file`'s question.
fn path_text_same(a: &Path, b: &Path) -> bool {
    crate::pathguard::path_starts_with_ci(a, b) && crate::pathguard::path_starts_with_ci(b, a)
}

/// Look at one entry of the dashboard's file again at start-up. Ok: the entry's
/// real path (what the server will run with). Err: why it is left out.
///
/// An entry is the real path of a folder as the system gave it when the operator
/// saved. One whose real path is not that any more (a link or junction was put in
/// its place) leads somewhere else now: it is left out, and never followed.
pub fn look_again(entry: &str) -> Result<String, LeftOutReason> {
    if text_problem(entry).is_some() {
        return Err(LeftOutReason::NotAFullPath);
    }
    // A link on the way is found WITHOUT following it: one that leads to another
    // computer must not be opened (this would connect there as the server's own
    // account). Any link at all means the entry leads somewhere else now.
    let typed = Path::new(entry);
    if !on_another_computer(typed, &is_network_drive) {
        match walk(typed) {
            Walk::Path { links: 0, .. } => {}
            // A part that cannot be looked at may be a link: it is not known, so
            // nothing past it is followed, and the entry is left out for that reason.
            Walk::CannotLook => return Err(LeftOutReason::CannotBeLookedAt),
            _ => return Err(LeftOutReason::LeadsElsewhere),
        }
    }
    let real = dunce::canonicalize(entry).map_err(|_| LeftOutReason::NotFound)?;
    if !path_text_same(&real, Path::new(entry)) {
        return Err(LeftOutReason::LeadsElsewhere);
    }
    if !real.is_dir() {
        return Err(LeftOutReason::NotAFolder);
    }
    real.to_str()
        .map(str::to_string)
        .ok_or(LeftOutReason::NotFound)
}

// ─── The protected places ────────────────────────────────────────────────────

/// Which protected place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum What {
    /// The server's own program file.
    Program,
    /// The config file.
    Config,
    /// The folder of the settings files (the dashboard key, the sign-in files).
    Settings,
}

impl What {
    /// The word the control port gives.
    pub fn as_str(self) -> &'static str {
        match self {
            What::Program => "program",
            What::Config => "config",
            What::Settings => "settings",
        }
    }
}

/// A place an allowed folder must not be or hold.
#[derive(Clone, Debug)]
pub struct Protected {
    /// Its real path.
    pub path: PathBuf,
    pub what: What,
}

/// The places for this server: its own program, the config file (when there is
/// one), and the folders of the settings files: the folder the settings files are
/// really written in (`state::state_dir_to_read` for the config path as it was given;
/// a config file reached through a link has its settings files beside the LINK) and
/// the real config file's own folder. Both are protected; where they are one folder
/// there is one entry.
pub fn protected_places(config_path: Option<&Path>) -> Vec<Protected> {
    let program = std::env::current_exe().ok();
    let mut settings: Vec<PathBuf> = Vec::new();
    if let Some(config) = config_path {
        if let Some(own_folder) = real_path(config).parent() {
            settings.push(own_folder.to_path_buf());
        }
    }
    // With no config file this is the per-user folder, which is only worked out here,
    // never made. A config path with no folder part ("sfs.toml") has its files in the
    // current folder.
    if let Some(dir) = crate::state::state_dir_to_read(config_path) {
        settings.push(if dir.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            dir
        });
    }
    protected_from(program.as_deref(), config_path, &settings)
}

/// The real path of something, or, when it cannot be found, its absolute path.
fn real_path(p: &Path) -> PathBuf {
    dunce::canonicalize(p)
        .or_else(|_| std::path::absolute(p))
        .unwrap_or_else(|_| p.to_path_buf())
}

/// [`protected_places`] from the facts, which are not looked up here (for tests). Each
/// is made a real path; a settings folder that is the same folder as one already
/// named (by its real path's text, without regard to case on Windows) is named once.
pub fn protected_from(
    program: Option<&Path>,
    config: Option<&Path>,
    settings: &[PathBuf],
) -> Vec<Protected> {
    let mut places: Vec<Protected> = [(program, What::Program), (config, What::Config)]
        .into_iter()
        .filter_map(|(p, what)| {
            p.map(|p| Protected {
                path: real_path(p),
                what,
            })
        })
        .collect();
    for folder in settings {
        let path = real_path(folder);
        let again = places
            .iter()
            .any(|p| p.what == What::Settings && path_text_same(&p.path, &path));
        if !again {
            places.push(Protected {
                path,
                what: What::Settings,
            });
        }
    }
    places
}

/// The places an entry is compared with, with the files opened once.
pub struct Shield {
    what: What,
    shown: String,
    /// The place itself and every folder above it, each with its file opened
    /// (`None` when it cannot be opened: the text is then all that is compared).
    ancestors: Vec<(PathBuf, Option<same_file::Handle>)>,
}

impl Shield {
    /// Which place, in words.
    fn place(&self) -> &'static str {
        match self.what {
            What::Program => "the folder of the server's own program",
            What::Config => "the folder of the server's config file",
            What::Settings => "the folder of the server's settings files",
        }
    }

    /// What a tool could do there, in words.
    fn risk(&self) -> &'static str {
        match self.what {
            What::Program => "A tool could then replace the program.",
            What::Config => "A tool could then change the config file.",
            What::Settings => {
                "The dashboard key and the sign-in files are kept there; a tool could then read \
                 or change them."
            }
        }
    }

    /// The refusal's reason, in plain words.
    fn words(&self) -> String {
        format!(
            "This folder is, or lies above, {} ({}). {}",
            self.place(),
            self.shown,
            self.risk()
        )
    }
}

/// Open each protected place and every folder above it, once.
pub fn shields(protected: &[Protected]) -> Vec<Shield> {
    protected
        .iter()
        .map(|p| Shield {
            what: p.what,
            shown: crate::oauth::providers::sanitize(&p.path.to_string_lossy(), 400),
            ancestors: p
                .path
                .ancestors()
                .filter(|a| !a.as_os_str().is_empty())
                .map(|a| (a.to_path_buf(), same_file::Handle::from_path(a).ok()))
                .collect(),
        })
        .collect()
}

/// Is `entry` (a folder) or does it hold, at any depth, one of the protected
/// places? Compared twice: by the paths' text (without regard to case on Windows)
/// and as files (the entry against each protected place and every folder above
/// it), so that another spelling of the same folder counts too.
pub fn holds_a_protected_place<'a>(entry: &Path, shields: &'a [Shield]) -> Option<&'a Shield> {
    let handle = same_file::Handle::from_path(entry).ok();
    shields.iter().find(|shield| {
        shield.ancestors.iter().any(|(above, file)| {
            path_text_same(entry, above) || matches!((&handle, file), (Some(a), Some(b)) if a == b)
        })
    })
}

// ─── Walking a path without following anything ───────────────────────────────

/// The most links one path may go through.
pub const MAX_LINKS: usize = 40;

/// What `check` and the listing say of a path with a part the server cannot look at.
pub const CANNOT_LOOK: &str = "A part of this path cannot be looked at by the server.";

/// What walking a path part by part, without following anything, found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Walk {
    /// The path with no link left in it; `links` is how many links were followed on
    /// the way. (A disk mounted in a folder is a folder here, and is not counted.)
    Path { path: PathBuf, links: usize },
    /// A link on the way leads off this computer (another computer, or a network
    /// drive); `target` is where it leads, as text.
    Leaves { target: String },
    /// More than [`MAX_LINKS`] links.
    TooManyLinks,
    /// A part of the path cannot be looked at: asking what it is gave an error other
    /// than "not found" (access refused, say). What is there is not known (it may be a
    /// link that leads anywhere), so nothing past it is followed.
    CannotLook,
    /// The path cannot be followed: a link that cannot be read, a link written in a
    /// form that is not followed, a name that holds a colon. The words say which.
    CannotFollow(String),
}

/// Is this drive letter a network drive (Windows)? Only the system's list of drive
/// letters is asked: nothing is opened and nothing is connected. Elsewhere: no.
fn is_network_drive(letter: char) -> bool {
    #[cfg(windows)]
    {
        // DRIVE_REMOTE.
        letter.is_ascii_alphabetic() && win::drive_type(letter) == 4
    }
    #[cfg(not(windows))]
    {
        let _ = letter;
        false
    }
}

/// Is this path, judged by its text and its drive letter alone, on another
/// computer: `\\server\share\...` (also `\\?\UNC\...`), or a drive letter that is a
/// network drive? (Windows; elsewhere no path is.)
fn on_another_computer(path: &Path, network_drive: &dyn Fn(char) -> bool) -> bool {
    use std::path::{Component, Prefix};
    match path.components().next() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::UNC(..) | Prefix::VerbatimUNC(..) => true,
            Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => {
                network_drive(char::from(letter))
            }
            _ => false,
        },
        _ => false,
    }
}

/// What a link's target is, read from its TEXT alone (see [`target_form`]).
#[derive(Clone, Debug, PartialEq, Eq)]
enum TargetForm {
    /// An ordinary path, as written, or, for a form of the system's own that names a
    /// drive (`\??\C:\x`), as the path it names (`C:\x`).
    Ordinary(String),
    /// A volume's own name (`\??\Volume{...}\`, `\\?\Volume{...}\`): a disk mounted in
    /// a folder. It is of this computer.
    MountedDisk,
    /// Names the network in the system's own form (`\??\UNC\...`, `\Device\Mup\...`):
    /// the text to show.
    Network(String),
    /// Starts at a root with no drive letter (`\Users\x`, `\Device\Harddisk...`): it
    /// may be relative to the root of the link's drive, or a name in the system's own
    /// namespace, and the text does not say which.
    Unfollowed,
}

/// `text` without `prefix`, when it starts with it (ASCII letters in either case).
fn strip_prefix_ci<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &text[prefix.len()..])
}

/// Does this text start with a drive letter and a colon (`C:`)?
fn starts_with_drive(text: &str) -> bool {
    let b = text.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

/// Tell from a link target's text what it is: a plain path, a disk mounted in a folder,
/// something on the network in the system's own form, or a form that is not followed.
/// Pure and the same on every system, so that it is tested everywhere; the walk asks it
/// only on Windows (elsewhere every target is an ordinary path, and `\Users` is a name).
///
/// The forms (the case of the letters does not matter):
/// - `\??\Volume{`, `\\?\Volume{` (and under `\GLOBAL??\`, `\DosDevices\`): a disk
///   mounted in a folder;
/// - `\??\X:\...`, `\GLOBAL??\X:\...`, `\DosDevices\X:\...`: the path `X:\...`;
/// - `\??\UNC\...`, `\GLOBAL??\UNC\...`, `\DosDevices\UNC\...`, `\Device\Mup\...`,
///   `\Device\LanmanRedirector\...`: the network;
/// - any other text that starts with ONE separator (`\Users\x`, `\Device\Harddisk0\x`,
///   `\??\GLOBALROOT\...`): not followed (the caller still asks the text rule of the
///   path check first, which calls some of them another computer);
/// - everything else, `\\server\share`, `\\?\C:\x` and `\\.\pipe` included: an ordinary
///   path, left to the text rule.
fn target_form(text: &str) -> TargetForm {
    if strip_prefix_ci(text, r"\\?\Volume{").is_some() {
        return TargetForm::MountedDisk;
    }
    for root in [r"\??\", r"\GLOBAL??\", r"\DosDevices\"] {
        if let Some(rest) = strip_prefix_ci(text, root) {
            if strip_prefix_ci(rest, "Volume{").is_some() {
                return TargetForm::MountedDisk;
            }
            if let Some(unc) = strip_prefix_ci(rest, r"UNC\") {
                return TargetForm::Network(format!(r"\\{unc}"));
            }
            if starts_with_drive(rest) {
                return TargetForm::Ordinary(rest.to_string());
            }
            return TargetForm::Unfollowed;
        }
    }
    for device in [r"\Device\Mup\", r"\Device\LanmanRedirector\"] {
        if strip_prefix_ci(text, device).is_some() {
            return TargetForm::Network(text.to_string());
        }
    }
    let one_separator =
        text.starts_with(['\\', '/']) && !text.starts_with(r"\\") && !text.starts_with("//");
    if one_separator {
        TargetForm::Unfollowed
    } else {
        TargetForm::Ordinary(text.to_string())
    }
}

/// Where a link leads, as far as its text and the drive letters say.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Leads {
    /// A disk mounted in a folder: an ordinary folder of this computer. The walk
    /// passes through it, and the listing shows it as a folder.
    MountedDisk,
    /// Off this computer (another computer, a device, a raw system path, a network
    /// drive); the text to show.
    Away(String),
    /// A path on this computer that the walk follows: the text it follows.
    Here(String),
    /// A form the server does not follow: the words that say so (`check`'s refusal).
    NotFollowed(String),
}

/// What a refusal says of a link written in a form that is not followed.
fn not_followed_words(target: &str) -> String {
    format!(
        "This link is written in a form the server does not follow ({}). If you mean the \
         folder it leads to, add that folder by its own path.",
        crate::oauth::providers::sanitize(target, 300)
    )
}

/// Sort a link's target (as the system gave it) into where it leads. The ONE place the
/// rules for a target are written: the walk, the listing's `leaves` and `can_add`. By the
/// target's form ([`target_form`], Windows), then by the text rule of the path check
/// (another computer, a device, a raw system path: the one place it is written) and a
/// network drive letter; a relative target stays on this computer; a target with a
/// drive and no root (`C:x`) is not followed.
fn where_it_leads(raw: &str, network_drive: &dyn Fn(char) -> bool) -> Leads {
    let away = |text: &str| {
        !crate::pathguard::text_stays_on_this_computer(text, &[])
            || on_another_computer(Path::new(text), network_drive)
    };
    let form = if cfg!(windows) {
        target_form(raw)
    } else {
        TargetForm::Ordinary(raw.to_string())
    };
    match form {
        TargetForm::MountedDisk => Leads::MountedDisk,
        TargetForm::Network(text) => Leads::Away(text),
        TargetForm::Unfollowed if away(raw) => Leads::Away(raw.to_string()),
        TargetForm::Unfollowed => Leads::NotFollowed(not_followed_words(raw)),
        TargetForm::Ordinary(text) if away(&text) => Leads::Away(text),
        TargetForm::Ordinary(text) => {
            let (prefix, rooted, _) = split_path(Path::new(&text));
            if prefix.is_some() && !rooted {
                Leads::NotFollowed(not_followed_words(raw))
            } else {
                Leads::Here(text)
            }
        }
    }
}

/// One part of a path still to be walked.
enum Part {
    /// `.`
    Cur,
    /// `..`
    Up,
    Name(std::ffi::OsString),
}

/// A path taken apart: its prefix (a drive, a share) if it has one, whether it has a
/// root, and its parts.
fn split_path(path: &Path) -> (Option<std::ffi::OsString>, bool, Vec<Part>) {
    use std::path::Component;
    let mut prefix = None;
    let mut rooted = false;
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::Prefix(p) => prefix = Some(p.as_os_str().to_os_string()),
            Component::RootDir => rooted = true,
            Component::CurDir => parts.push(Part::Cur),
            Component::ParentDir => parts.push(Part::Up),
            Component::Normal(name) => parts.push(Part::Name(name.to_os_string())),
        }
    }
    (prefix, rooted, parts)
}

/// The prefix and root of a path, as a path of their own (`C:\`, `\\?\C:\`, `/`; empty
/// for a path with neither).
fn root_of(prefix: Option<std::ffi::OsString>, rooted: bool) -> PathBuf {
    let mut root = prefix.map_or_else(PathBuf::new, PathBuf::from);
    if rooted {
        root.push(std::path::Component::RootDir.as_os_str());
    }
    root
}

/// What looking at one part of a path found (the part itself, never what it leads to).
enum Seen {
    /// Nothing is there, or what is there is no folder, so nothing lies beyond it: the
    /// system's own "not found" answers. The rest of the path is not there either.
    Missing,
    /// There, and no link.
    Plain,
    /// A link, read: where it leads, as the system gives it.
    Link(PathBuf),
    /// A link that cannot be read.
    LinkUnreadable,
    /// Something is asked for that the server cannot look at: asking what it is gave
    /// any error but "not found" (access refused, say).
    Blind,
}

/// The real look at a part (`symlink_metadata`, and `read_link` for a link).
fn look_at_part(part: &Path) -> Seen {
    match std::fs::symlink_metadata(part) {
        Ok(meta) if meta.file_type().is_symlink() => match std::fs::read_link(part) {
            Ok(target) => Seen::Link(target),
            Err(_) => Seen::LinkUnreadable,
        },
        Ok(_) => Seen::Plain,
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Seen::Missing
        }
        Err(_) => Seen::Blind,
    }
}

/// Walk `path` part by part and give back a path with no link left in it, WITHOUT
/// following anything: each part is looked at with `symlink_metadata`, a link is read
/// (`read_link`) and resolved here (a relative target against the folder the link lies
/// in, an absolute one from its own root, at most [`MAX_LINKS`] links in all), `.` and
/// `..` are read in the text. A link whose target leads off this computer (another
/// computer; a network drive) ends the walk at once: that target is never opened, and
/// no part after it is looked at. Nothing on another computer is opened by this
/// function; a path that STARTS on another computer is not walked either.
///
/// A part that does not exist ends no walk: the rest of the path is kept as it is (the
/// caller's own look says "not found"). A part that cannot be looked at for any other
/// reason ends it ([`Walk::CannotLook`]): it may be a link, and a link the server cannot
/// see must not be followed by the next step. A link in the system's own forms is
/// sorted by [`where_it_leads`]: a disk mounted in a folder is passed through as the
/// folder it is (the path keeps the folder's name), a target that names the network
/// leaves the computer, and a root with no drive is not followed.
pub fn walk(path: &Path) -> Walk {
    walk_with(path, &is_network_drive)
}

fn walk_with(path: &Path, network_drive: &dyn Fn(char) -> bool) -> Walk {
    walk_looking(path, network_drive, &look_at_part)
}

/// [`walk`] with the look at a part given (for tests, which stand in for a part that
/// cannot be looked at).
fn walk_looking(
    path: &Path,
    network_drive: &dyn Fn(char) -> bool,
    look: &dyn Fn(&Path) -> Seen,
) -> Walk {
    if on_another_computer(path, network_drive) {
        return Walk::Leaves {
            target: path.to_string_lossy().into_owned(),
        };
    }
    let (prefix, rooted, parts) = split_path(path);
    let mut done = root_of(prefix, rooted);
    let mut todo: Vec<Part> = parts.into_iter().rev().collect();
    let mut links = 0usize;
    while let Some(part) = todo.pop() {
        let name = match part {
            Part::Cur => continue,
            Part::Up => {
                // `done` holds no link, so its parent in the text is its real parent.
                done.pop();
                continue;
            }
            Part::Name(name) => name,
        };
        // On Windows a name with a colon is no name: `d:rel` joined to a folder
        // would replace it with a path on drive D, and `x:stream` is a hidden stream.
        if cfg!(windows) && name.to_string_lossy().contains(':') {
            return Walk::CannotFollow(
                "A part of this path holds a colon, which Windows reads as something other \
                 than a name."
                    .to_string(),
            );
        }
        let next = done.join(&name);
        let target = match look(&next) {
            Seen::Missing | Seen::Plain => {
                done = next;
                continue;
            }
            Seen::Blind => return Walk::CannotLook,
            Seen::LinkUnreadable => {
                return Walk::CannotFollow(
                    "This path goes through a link that cannot be read.".to_string(),
                )
            }
            Seen::Link(target) => target,
        };
        let text = match where_it_leads(&target.to_string_lossy(), network_drive) {
            // A disk mounted in a folder is a folder: on through it, under its own name.
            Leads::MountedDisk => {
                done = next;
                continue;
            }
            Leads::Away(target) => return Walk::Leaves { target },
            Leads::NotFollowed(words) => return Walk::CannotFollow(words),
            Leads::Here(text) => text,
        };
        links += 1;
        if links > MAX_LINKS {
            return Walk::TooManyLinks;
        }
        // Follow it here: an absolute target starts over from its own root, a
        // relative one goes on from the folder the link lies in.
        let (t_prefix, t_rooted, t_parts) = split_path(Path::new(&text));
        match (t_prefix, t_rooted) {
            (Some(prefix), true) => done = root_of(Some(prefix), true),
            // `where_it_leads` has sent a drive with no root to `NotFollowed`.
            (Some(_), false) => return Walk::CannotFollow(not_followed_words(&text)),
            // A root with no drive: `/` (a system that has no drives).
            (None, true) => {
                let own_prefix = done.components().next().and_then(|c| match c {
                    std::path::Component::Prefix(p) => Some(p.as_os_str().to_os_string()),
                    _ => None,
                });
                done = root_of(own_prefix, true);
            }
            (None, false) => {}
        }
        todo.extend(t_parts.into_iter().rev());
    }
    Walk::Path { path: done, links }
}

// ─── The config file as it is now ────────────────────────────────────────────

/// The config file as a restart would read it, and whether its folders can be found:
/// "Back to the config file" is allowed only while the server would start from it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigNow {
    /// Can the config file be read and does it hold up (`Config::load`)?
    pub readable: bool,
    /// Why not, in a few plain words (never text of the file).
    pub problem: Option<String>,
    /// Each folder of its list, with whether it can be found now.
    pub folders: Vec<(String, bool)>,
}

impl ConfigNow {
    /// `{"readable", "problem", "folders": [{"path", "found"}]}`.
    pub fn to_json(&self) -> Value {
        json!({
            "readable": self.readable,
            "problem": self.problem,
            "folders": self.folders.iter()
                .map(|(path, found)| json!({ "path": path, "found": found }))
                .collect::<Vec<_>>(),
        })
    }

    /// Why "Back to the config file" must be refused now, in plain words: the config
    /// file cannot be read, lists no folder, or names a folder that cannot be found
    /// (the first one, cleaned). A restart from such a config file would not start (and
    /// under a service that is a restart loop with no dashboard). `None`: the way back is
    /// open.
    pub fn refusal(&self) -> Option<String> {
        const WHAT_TO_DO: &str = "A server started from the config file would not start. \
                                  Correct the config file, or keep the dashboard's list.";
        if !self.readable {
            return Some(format!(
                "The config file cannot be read now ({}). {WHAT_TO_DO}",
                self.problem.as_deref().unwrap_or("it cannot be used")
            ));
        }
        if self.folders.is_empty() {
            return Some(format!("The config file lists no folder. {WHAT_TO_DO}"));
        }
        self.folders
            .iter()
            .find(|(_, found)| !found)
            .map(|(path, _)| {
                format!(
                    "The config file's folder {} cannot be found now. {WHAT_TO_DO}",
                    crate::oauth::providers::sanitize(path, 300)
                )
            })
    }
}

/// A config file over this size is not read by [`config_now`].
pub const MAX_CONFIG_BYTES: u64 = 1 << 20;
/// ... and its reason is these words.
pub const CONFIG_TOO_LARGE: &str = "the config file is too large";

/// A few plain words for why a config file does not load. Never text of the file: a
/// TOML error quotes the line it stopped at, and that line may hold a secret.
fn config_problem(e: &anyhow::Error) -> String {
    if e.chain().any(|c| c.is::<toml::de::Error>()) {
        return "it is not valid TOML, or a value has the wrong form".to_string();
    }
    if let Some(io) = e.chain().find_map(|c| c.downcast_ref::<io::Error>()) {
        return format!(
            "it could not be opened or read: {}",
            crate::oauth::providers::sanitize(&io.to_string(), 160)
        );
    }
    crate::oauth::providers::sanitize(&e.root_cause().to_string(), 200)
}

/// The config file as it is on disk NOW, read as a start would read it
/// (`Config::load`, which has no side effects): readable or not, and each folder of
/// its list with whether it can be found (`dunce::canonicalize` works, as
/// `PathGuard::new` asks at start-up). `None` for a start with no config file.
pub fn config_now(config: Option<&Path>) -> Option<ConfigNow> {
    let path = config?;
    // Its size is asked before it is read: a config file of this size is no config
    // file, and reading it whole would only cost memory.
    if std::fs::metadata(path).is_ok_and(|m| m.len() > MAX_CONFIG_BYTES) {
        return Some(ConfigNow {
            readable: false,
            problem: Some(CONFIG_TOO_LARGE.to_string()),
            folders: Vec::new(),
        });
    }
    Some(match crate::config::Config::load(path) {
        Err(e) => ConfigNow {
            readable: false,
            problem: Some(config_problem(&e)),
            folders: Vec::new(),
        },
        Ok(cfg) => ConfigNow {
            readable: true,
            problem: None,
            folders: cfg
                .security
                .allowed_directories
                .iter()
                .map(|dir| (dir.clone(), dunce::canonicalize(dir).is_ok()))
                .collect(),
        },
    })
}

// ─── Checking a list for saving ──────────────────────────────────────────────

/// An entry the check dropped because another entry holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dropped {
    pub path: String,
    pub inside: String,
}

/// A plain warning for the confirm step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Warning {
    pub path: String,
    /// `"drive"` (the top of a drive, or `/`), `"share"` (a folder on another
    /// computer), `"link"` (the entry's real path is not what was typed: a link or
    /// another spelling led somewhere else), `"system"` (the operating system's or
    /// installed programs' folders) or `"profile"` (a user's whole profile folder).
    pub kind: &'static str,
    /// Only for `"link"`: the text that was given, cleaned for showing.
    pub from: Option<String>,
}

impl Warning {
    fn new(path: String, kind: &'static str) -> Self {
        Self {
            path,
            kind,
            from: None,
        }
    }

    fn to_json(&self) -> Value {
        match &self.from {
            Some(from) => json!({ "path": self.path, "kind": self.kind, "from": from }),
            None => json!({ "path": self.path, "kind": self.kind }),
        }
    }
}

/// A list as it would be saved.
#[derive(Clone, Debug)]
pub struct Checked {
    /// Real paths, entries inside another dropped, in name order.
    pub folders: Vec<String>,
    pub dropped: Vec<Dropped>,
    pub warnings: Vec<Warning>,
}

impl Checked {
    /// The answer of `POST /admin/folders` `check`.
    pub fn to_json(&self) -> Value {
        json!({
            "folders": self.folders,
            "dropped": self.dropped.iter()
                .map(|d| json!({ "path": d.path, "inside": d.inside }))
                .collect::<Vec<_>>(),
            "warnings": self.warnings.iter().map(Warning::to_json).collect::<Vec<_>>(),
            "empty": self.folders.is_empty(),
        })
    }
}

/// The first refusal: the entry (cleaned for showing) and the reason in plain
/// words.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal(pub String);

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Check a list for saving (see the module's header). Saves nothing. Ok: the list
/// as it would be saved, what was dropped and the warnings. Err: the first
/// refusal, in the order of the list.
pub fn check_list(entries: &[String], protected: &[Protected]) -> Result<Checked, Refusal> {
    check_list_with(entries, protected, &Places::this_computer())
}

/// The places of this computer that get a warning of their own.
#[derive(Clone, Debug, Default)]
pub struct Places {
    /// The folders of the operating system and of installed programs (real paths):
    /// `system`.
    pub system: Vec<PathBuf>,
    /// Windows' way of telling a user's profile: a folder that has a child folder named
    /// `AppData` (or holds one that has), or lies inside one: `profile`.
    pub by_appdata: bool,
    /// The other systems' way: the home folder of the server's account (real path).
    pub home: Option<PathBuf>,
    /// ... and the folders that hold the homes (`/home`, `/Users`; real paths).
    pub homes: Vec<PathBuf>,
}

/// At most this many children of an entry are looked at for a profile.
const MAX_PROFILE_CHILDREN: usize = 200;

impl Places {
    /// The places of THIS computer. Windows: the folders named by `SystemRoot`,
    /// `ProgramFiles`, `ProgramFiles(x86)` and `ProgramData` (one that is not set is
    /// skipped). Elsewhere: `/etc`, `/usr`, `/bin`, `/sbin`, `/lib`, `/boot`, `/var`,
    /// `/root`, `/System`, `/Library`, the home folder of the server's account, `/home`
    /// and `/Users`. Each is made a real path; one that cannot is skipped.
    pub fn this_computer() -> Self {
        let real = |p: &std::ffi::OsStr| dunce::canonicalize(p).ok();
        if cfg!(windows) {
            let system = [
                "SystemRoot",
                "ProgramFiles",
                "ProgramFiles(x86)",
                "ProgramData",
            ]
            .iter()
            .filter_map(std::env::var_os)
            .filter_map(|value| real(&value))
            .collect();
            Places {
                system,
                by_appdata: true,
                home: None,
                homes: Vec::new(),
            }
        } else {
            let fixed = |list: &[&str]| -> Vec<PathBuf> {
                list.iter()
                    .filter_map(|p| real(std::ffi::OsStr::new(p)))
                    .collect()
            };
            Places {
                system: fixed(&[
                    "/etc", "/usr", "/bin", "/sbin", "/lib", "/boot", "/var", "/root", "/System",
                    "/Library",
                ]),
                by_appdata: false,
                home: dirs::home_dir().and_then(|h| real(h.as_os_str())),
                homes: fixed(&["/home", "/Users"]),
            }
        }
    }

    /// Does an entry (a real path) get the `profile` warning?
    fn profile(&self, entry: &Path) -> bool {
        (self.by_appdata && profile_by_appdata(entry))
            || profile_by_home(entry, self.home.as_deref())
            || self.homes.iter().any(|h| path_text_same(entry, h))
    }
}

/// Is `entry` the same as, holds, or lies inside one of these folders?
fn system_by_places(entry: &Path, places: &[PathBuf]) -> bool {
    places.iter().any(|place| {
        crate::pathguard::path_starts_with_ci(entry, place)
            || crate::pathguard::path_starts_with_ci(place, entry)
    })
}

/// Windows' way of telling a profile: [`profile_by_appdata_with`] with the usual cap.
fn profile_by_appdata(entry: &Path) -> bool {
    profile_by_appdata_with(entry, MAX_PROFILE_CHILDREN)
}

/// Is `entry` a whole profile folder (it has a child named `AppData`), does it hold one
/// (a direct child of it has such a child; at most `max_children` of its children are
/// looked at, links never followed), or does it lie in a profile's settings (one of its
/// own parts is named `AppData`)?
fn profile_by_appdata_with(entry: &Path, max_children: usize) -> bool {
    has_a_part_named_appdata(entry) || holds_a_profile(entry, max_children)
}

/// Does one of the path's own parts carry the name `AppData` (in any case)?
fn has_a_part_named_appdata(path: &Path) -> bool {
    path.components().any(|part| {
        matches!(part, std::path::Component::Normal(n) if n.to_string_lossy().eq_ignore_ascii_case("appdata"))
    })
}

/// Does `entry` have a child named `AppData`, or does a direct child of it (at most
/// `max_children` of its children are looked at; a link is never followed)?
fn holds_a_profile(entry: &Path, max_children: usize) -> bool {
    let has_appdata = |folder: &Path| std::fs::symlink_metadata(folder.join("AppData")).is_ok();
    if has_appdata(entry) {
        return true;
    }
    let Ok(children) = std::fs::read_dir(entry) else {
        return false;
    };
    children
        .take(max_children)
        .flatten()
        .any(|child| child.file_type().is_ok_and(|t| t.is_dir()) && has_appdata(&child.path()))
}

/// The other systems' way of telling a profile: `entry` is, or holds, the home folder.
fn profile_by_home(entry: &Path, home: Option<&Path>) -> bool {
    home.is_some_and(|home| crate::pathguard::path_starts_with_ci(home, entry))
}

/// What a real path that fails the text rule is refused with (a volume without a drive
/// letter, a device: the server could not look at it again at start-up).
fn real_path_words(problem: TextProblem) -> String {
    match problem {
        TextProblem::Device => "The real path of this folder has no drive letter (it is a volume \
                                without one, or a device), so it cannot be allowed."
            .to_string(),
        other => format!(
            "The real path of this folder cannot be allowed. {}",
            other.words()
        ),
    }
}

/// A path read in its text alone: `.` taken out, `..` taken as the parent. (Only for a
/// path with no link in it, which is what a walk gives; used to tell a spelling from
/// a real difference.)
fn lexical(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// A path with the verbatim spelling taken off (`\\?\UNC\host\share\x` is `\\host\share\x`,
/// `\\?\C:\x` is `C:\x`), so that two spellings of one place can be told from two places.
fn plain_form(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    if let Some(rest) = text.strip_prefix(r"\\?\") {
        let b = rest.as_bytes();
        if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
            return PathBuf::from(rest);
        }
    }
    path.to_path_buf()
}

/// An entry that passed the look at it.
struct Looked {
    real: PathBuf,
    /// The text that was given, when the real path is not it by more than spelling.
    from: Option<String>,
    /// On another computer (a share, or a network drive).
    remote: bool,
}

/// [`check_list`] with the places of this computer given (for tests).
pub fn check_list_with(
    entries: &[String],
    protected: &[Protected],
    places: &Places,
) -> Result<Checked, Refusal> {
    if entries.len() > MAX_ENTRIES {
        return Err(Refusal(format!(
            "The list holds {} folders; at most {MAX_ENTRIES} can be allowed.",
            entries.len()
        )));
    }
    let shields = shields(protected);
    let mut real: Vec<Looked> = Vec::with_capacity(entries.len());
    for entry in entries {
        let shown = crate::oauth::providers::sanitize(entry, 300);
        let refuse = |why: &str| Refusal(format!("{shown}: {why}"));
        // The text first: nothing is opened for a path that fails here.
        if let Some(problem) = text_problem(entry) {
            return Err(refuse(&problem.words()));
        }
        // Windows applies a `..` before it follows a link and the walk applies it after,
        // so the two could name different folders: a path with a `.` or `..` part is
        // asked to be written without it.
        if has_dot_part(entry) {
            return Err(refuse(DOT_PARTS));
        }
        // A typed path on another computer (a share, a network drive letter) is opened
        // as it was typed: the server must look to tell the real path, and it warns.
        // Any other is walked part by part WITHOUT following anything first, so that a
        // link that leads to another computer is never opened.
        let typed = Path::new(entry);
        let typed_remote = on_another_computer(typed, &is_network_drive);
        let mut met_link = false;
        let to_open = if typed_remote {
            typed.to_path_buf()
        } else {
            match walk(typed) {
                Walk::Path { path, links } => {
                    met_link = links > 0;
                    path
                }
                Walk::Leaves { target } => {
                    return Err(refuse(&format!(
                        "This is a link to another computer ({}). If you mean that folder, add \
                         it by its own path.",
                        crate::oauth::providers::sanitize(&target, 300)
                    )))
                }
                Walk::TooManyLinks => {
                    return Err(refuse(&format!(
                        "This path goes through more than {MAX_LINKS} links."
                    )))
                }
                Walk::CannotLook => return Err(refuse(CANNOT_LOOK)),
                Walk::CannotFollow(why) => return Err(refuse(&why)),
            }
        };
        let path = dunce::canonicalize(&to_open)
            .map_err(|_| refuse("This folder was not found, or the server cannot reach it."))?;
        if !path.is_dir() {
            return Err(refuse("This is not a folder."));
        }
        match path.to_str() {
            None => {
                return Err(refuse(
                    "The real path of this folder is not valid text, and cannot be saved.",
                ))
            }
            Some(text) if text.len() > MAX_ENTRY_BYTES => {
                return Err(refuse(
                    "The real path of this folder is longer than 4,096 bytes.",
                ))
            }
            // The text rule holds for the real path as well: one that fails it (a
            // volume without a drive letter) would be left out at every start.
            Some(text) => {
                if let Some(problem) = text_problem(text) {
                    return Err(refuse(&real_path_words(problem)));
                }
            }
        }
        if let Some(shield) = holds_a_protected_place(&path, &shields) {
            return Err(refuse(&shield.words()));
        }
        let from = (met_link || !path_text_same(&plain_form(&path), &plain_form(&lexical(typed))))
            .then(|| shown.clone());
        let remote = typed_remote || on_another_computer(&path, &is_network_drive);
        real.push(Looked {
            real: path,
            from,
            remote,
        });
    }

    // Name order (without regard to case on Windows). A folder that lies inside
    // another one in the list, or is the same one again, adds nothing: it is
    // dropped. A folder sorts after the one that holds it, but not necessarily
    // right after it, so each is compared with every one kept.
    let key = |p: &Path| {
        let text = p.to_string_lossy();
        if cfg!(windows) {
            text.to_lowercase()
        } else {
            text.into_owned()
        }
    };
    real.sort_by(|a, b| {
        key(&a.real)
            .cmp(&key(&b.real))
            .then_with(|| a.real.cmp(&b.real))
    });
    let text = |p: &Path| p.to_string_lossy().into_owned();
    let mut kept: Vec<Looked> = Vec::new();
    let mut dropped = Vec::new();
    for entry in real {
        match kept
            .iter()
            .find(|k| crate::pathguard::path_starts_with_ci(&entry.real, &k.real))
        {
            Some(holder) => dropped.push(Dropped {
                path: text(&entry.real),
                inside: text(&holder.real),
            }),
            None => kept.push(entry),
        }
    }
    // At most one warning of each kind per entry. The top of a drive keeps `drive`
    // only, and a folder on another computer `share`: the rest is about places on this
    // computer.
    let mut warnings = Vec::new();
    for k in &kept {
        let shown = text(&k.real);
        if let Some(from) = &k.from {
            warnings.push(Warning {
                path: shown.clone(),
                kind: "link",
                from: Some(from.clone()),
            });
        }
        if k.remote {
            warnings.push(Warning::new(shown, "share"));
        } else if k.real.parent().is_none() {
            warnings.push(Warning::new(shown, "drive"));
        } else {
            if system_by_places(&k.real, &places.system) {
                warnings.push(Warning::new(shown.clone(), "system"));
            }
            if places.profile(&k.real) {
                warnings.push(Warning::new(shown, "profile"));
            }
        }
    }
    Ok(Checked {
        folders: kept.iter().map(|k| text(&k.real)).collect(),
        dropped,
        warnings,
    })
}

/// Why a list was not saved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SaveError {
    /// The check refused the list.
    Refused(Refusal),
    /// The check passed, but its answer is not the list that was given: a folder
    /// changed (a link was put in its place) since the list was checked. Nothing was
    /// written.
    NotAsChecked,
    /// The check passed and the file could not be written.
    NotSaved(String),
}

/// What `POST /admin/folders` `save` answers (409) when the folders are not as they
/// were checked.
pub const NOT_AS_CHECKED: &str = "The folders are not as they were checked. Check the list again.";

/// Check a list and, when it passes, write it. Nothing is written on a refusal, and
/// nothing is written that `check` would not have answered: the save's own check must
/// give back exactly the entries it was given (the same count, the same order, each
/// the same text, nothing dropped). The dashboard sends what `check` answered, so a
/// folder that was swapped for a link between the confirm step and the save is not
/// written ([`SaveError::NotAsChecked`]).
pub fn save(
    path: &Path,
    entries: &[String],
    protected: &[Protected],
) -> Result<Checked, SaveError> {
    let checked = check_list(entries, protected).map_err(SaveError::Refused)?;
    if !checked.dropped.is_empty() || checked.folders.as_slice() != entries {
        return Err(SaveError::NotAsChecked);
    }
    write_file(path, &checked.folders).map_err(SaveError::NotSaved)?;
    Ok(checked)
}

// ─── What `GET /admin/folders` answers ───────────────────────────────────────

/// The answer of `GET /admin/folders` (also of `save` and `config`): this start's
/// facts set against the file as it is now, and against the config file as it is now.
/// `file` is where the dashboard's file lives (`None` for a start with folders on the
/// command line, which reads none), `config` the config file. Looks at the disk: run
/// it off the async threads.
pub fn status_json(facts: &StartFacts, file: Option<&Path>, config: Option<&Path>) -> Value {
    let command_line = facts.source == Source::CommandLine;
    // A start with folders on the command line reads no such file, and a restart
    // would not either.
    let now = match file {
        Some(path) if !command_line => read_file_state(path),
        _ => FileState::Missing,
    };
    let (saved, saved_unreadable) = match &now {
        FileState::List(list) => (json!(list), false),
        FileState::Missing => (Value::Null, false),
        FileState::Unreadable(_) => (Value::Null, true),
    };
    let protected = protected_places(config);
    let shields = shields(&protected);
    json!({
        "source": facts.source.as_str(),
        "can_change": facts.can_change(),
        "why_not": if command_line { json!(WHY_NOT_COMMAND_LINE) } else { Value::Null },
        "running": facts.running.iter()
            .map(|p| json!({
                "path": p,
                "found": Path::new(p).is_dir(),
                "holds": holds_a_protected_place(Path::new(p), &shields).map(|s| s.what.as_str()),
            }))
            .collect::<Vec<_>>(),
        "left_out": facts.left_out.iter()
            .map(|l| json!({ "path": l.path, "reason": l.reason.as_str() }))
            .collect::<Vec<_>>(),
        "config": facts.config_list,
        "config_now": if command_line { Value::Null } else { config_now(config).map_or(Value::Null, |c| c.to_json()) },
        "saved": saved,
        "saved_unreadable": saved_unreadable,
        "started_unreadable": facts.started_unreadable(),
        "restart_required": !command_line && facts.file_at_start.differs_from(&now),
        "max_entries": MAX_ENTRIES,
        "separator": std::path::MAIN_SEPARATOR_STR,
        "ignore_case": cfg!(windows),
        "protected": protected.iter()
            .map(|p| json!({ "path": p.path.to_string_lossy(), "what": p.what.as_str() }))
            .collect::<Vec<_>>(),
    })
}

/// Why the folders cannot be changed, for a server started with them on the
/// command line.
pub const WHY_NOT_COMMAND_LINE: &str = "This server was started with its folders on the command \
     line, so they cannot be changed here. Start it with a config file to choose them in the \
     dashboard.";

// ─── Listing ─────────────────────────────────────────────────────────────────

/// The caps of one listing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub listed: usize,
    pub looked_at: usize,
    pub time: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            listed: MAX_LISTED,
            looked_at: MAX_LOOKED_AT,
            time: LIST_TIME,
        }
    }
}

/// One folder in a listing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Folder {
    /// Cleaned for showing.
    pub name: String,
    /// The real text to send back.
    pub path: String,
    pub link: bool,
    /// For a link: where it leads, as text, cleaned for showing (the link is read,
    /// never opened). `None` for a folder.
    pub target: Option<String>,
    /// For a link: does it lead off this computer (another computer, or a network
    /// drive)? Always false for a folder.
    pub leaves: bool,
    /// Is this a link the walk follows on this computer, so that "Add the folder this
    /// leads to" can be offered? Always false for a folder.
    pub can_add: bool,
}

impl Folder {
    /// A folder that is no link.
    fn plain(name: String, path: String) -> Self {
        Self {
            name,
            path,
            link: false,
            target: None,
            leaves: false,
            can_add: false,
        }
    }
}

/// What `GET /admin/folders/list` answers.
#[derive(Clone, Debug)]
pub struct Listing {
    pub path: Option<String>,
    pub folders: Vec<Folder>,
    pub truncated: bool,
    pub skipped: usize,
    pub unreadable: Option<String>,
}

impl Listing {
    pub fn to_json(&self) -> Value {
        json!({
            "path": self.path,
            "folders": self.folders.iter()
                .map(|f| json!({
                    "name": f.name,
                    "path": f.path,
                    "link": f.link,
                    "target": f.target,
                    "leaves": f.leaves,
                    "can_add": f.can_add,
                }))
                .collect::<Vec<_>>(),
            "truncated": self.truncated,
            "skipped": self.skipped,
            "unreadable": self.unreadable,
        })
    }
}

/// List the folders directly inside `path`, or, with no path, the drives. Err: why
/// the path is refused (from its text alone, before anything is opened).
pub fn list(path: Option<&str>) -> Result<Listing, String> {
    list_with(path, &Limits::default())
}

/// [`list`] with the caps given (for tests).
pub fn list_with(path: Option<&str>, limits: &Limits) -> Result<Listing, String> {
    match path {
        None => Ok(Listing {
            path: None,
            folders: drives(),
            truncated: false,
            skipped: 0,
            unreadable: None,
        }),
        Some(text) => Ok(list_folder(&listable(text)?, limits)),
    }
}

/// What a listing says to a path that goes through a link.
const LINK_IN_THE_PATH: &str =
    "This path goes through a link. Add the folder it leads to by its path.";

/// Judge the path a listing was asked for before anything is listed. Ok: the path as it
/// was given, to read as it is (it is not rebuilt from its parts). Err: why it is
/// refused, in words.
///
/// A path on another computer (also a network drive letter), a device or a raw system
/// path is refused from its text alone, because reading it would make the server
/// connect there as its own account for a mere look. A path with a link at ANY part is
/// refused too, found by walking it part by part without following anything ([`walk`]):
/// a link is never opened here. On Windows a part that holds a colon is refused (it is
/// a hidden stream, or a name on another drive, not a folder).
fn listable(text: &str) -> Result<PathBuf, String> {
    listable_with(text, &is_network_drive)
}

fn listable_with(text: &str, network_drive: &dyn Fn(char) -> bool) -> Result<PathBuf, String> {
    const ANOTHER_COMPUTER: &str = "This path names another computer, a device or a raw \
         system path, which is not listed here. A folder on another computer is added by its \
         path.";
    if text.trim().is_empty() {
        return Err("Give a full path.".to_string());
    }
    if text.contains('\0') {
        return Err("The path holds a character that cannot be in a path.".to_string());
    }
    if text.len() > MAX_ENTRY_BYTES {
        return Err("The path is longer than 4,096 bytes.".to_string());
    }
    if !crate::pathguard::text_stays_on_this_computer(text, &[])
        || on_another_computer(Path::new(text), network_drive)
    {
        return Err(ANOTHER_COMPUTER.to_string());
    }
    if has_dot_part(text) {
        return Err("The path must not hold a . or .. part. Give the real path.".to_string());
    }
    let path = PathBuf::from(text);
    if !path.is_absolute() {
        return Err(
            "This is not a full path. Give the whole path, from the top of a drive \
             (such as C:\\) or from /."
                .to_string(),
        );
    }
    if cfg!(windows)
        && path.components().any(|part| {
            matches!(part, std::path::Component::Normal(name) if name.to_string_lossy().contains(':'))
        })
    {
        return Err(
            "A part of this path holds a colon, which Windows reads as something other than a \
             folder's name."
                .to_string(),
        );
    }
    match walk_with(&path, network_drive) {
        Walk::Path { links: 0, .. } => Ok(path),
        Walk::CannotLook => Err(CANNOT_LOOK.to_string()),
        _ => Err(LINK_IN_THE_PATH.to_string()),
    }
}

/// The folders directly inside `dir` (a path with no link in it): name order, at most
/// `limits.listed`, at most `limits.looked_at` directory entries looked at, and the
/// clock looked at between entries. A link is listed and marked, with where it leads
/// (read, never opened), and never walked through; a folder that cannot be read says
/// so.
fn list_folder(dir: &Path, limits: &Limits) -> Listing {
    let mut out = Listing {
        path: Some(dir.to_string_lossy().into_owned()),
        folders: Vec::new(),
        truncated: false,
        skipped: 0,
        unreadable: None,
    };
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => {
            out.unreadable = Some(format!(
                "This folder cannot be read: {}",
                crate::oauth::providers::sanitize(&e.to_string(), 200)
            ));
            return out;
        }
    };
    let started = std::time::Instant::now();
    let mut found: Vec<(String, Folder)> = Vec::new();
    // `looked_at` entries have been looked at when the next one arrives.
    for (looked_at, entry) in entries.enumerate() {
        if looked_at >= limits.looked_at || started.elapsed() >= limits.time {
            out.truncated = true;
            break;
        }
        let Ok(entry) = entry else { continue };
        let Some(link) = folder_kind(&entry) else {
            continue;
        };
        // An entry is kept as text: a name that is not valid Unicode is counted.
        let Ok(name) = entry.file_name().into_string() else {
            out.skipped += 1;
            continue;
        };
        let path = dir.join(&name).to_string_lossy().into_owned();
        let mut folder = Folder::plain(crate::oauth::providers::sanitize(&name, 255), path);
        if link {
            folder.link = true;
            // Where it leads: read as text, never opened. A link whose target cannot
            // be read is not followed by the walk either (`can_add` stays false).
            if let Ok(target) = std::fs::read_link(entry.path()) {
                let shown = |text: &str| crate::oauth::providers::sanitize(text, 400);
                match where_it_leads(&target.to_string_lossy(), &is_network_drive) {
                    // A disk mounted in a folder is an ordinary folder.
                    Leads::MountedDisk => folder.link = false,
                    Leads::Away(text) => {
                        folder.leaves = true;
                        folder.target = Some(shown(&text));
                    }
                    Leads::Here(text) => {
                        folder.can_add = true;
                        folder.target = Some(shown(&text));
                    }
                    Leads::NotFollowed(_) => {
                        folder.target = Some(shown(&target.to_string_lossy()));
                    }
                }
            }
        }
        found.push((name, folder));
    }
    found.sort_by(|(a, _), (b, _)| {
        a.to_lowercase()
            .cmp(&b.to_lowercase())
            .then_with(|| a.cmp(b))
    });
    if found.len() > limits.listed {
        found.truncate(limits.listed);
        out.truncated = true;
    }
    out.folders = found.into_iter().map(|(_, f)| f).collect();
    out
}

/// Is this directory entry a folder (`Some(false)`) or a link that leads to one
/// (`Some(true)`)? Anything else (a file, a link to a file) is `None`. On Windows
/// whether a link leads to a folder is read from the entry's own attributes, so
/// nothing is opened; elsewhere a link is asked once, which follows it.
fn folder_kind(entry: &std::fs::DirEntry) -> Option<bool> {
    let kind = entry.file_type().ok()?;
    if kind.is_dir() {
        return Some(false);
    }
    if !kind.is_symlink() {
        return None;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
        let attributes = entry.metadata().ok()?.file_attributes();
        (attributes & FILE_ATTRIBUTE_DIRECTORY != 0).then_some(true)
    }
    #[cfg(not(windows))]
    {
        std::fs::metadata(entry.path())
            .ok()?
            .is_dir()
            .then_some(true)
    }
}

/// The two system calls about drive letters (Windows).
#[cfg(windows)]
mod win {
    extern "system" {
        fn GetLogicalDrives() -> u32;
        fn GetDriveTypeW(root_path_name: *const u16) -> u32;
    }

    /// The bit mask of the drive letters in use (bit 0 is `A`).
    pub fn logical_drives() -> u32 {
        // SAFETY: `GetLogicalDrives` takes no arguments and only reads the system's
        // list of drive letters.
        unsafe { GetLogicalDrives() }
    }

    /// The system's type for a drive letter: 0 unknown, 1 no such drive, 2 removable,
    /// 3 fixed, 4 remote (network), 5 optical, 6 RAM disk. Only the system's list of
    /// drives is asked: nothing is opened and nothing is connected.
    pub fn drive_type(letter: char) -> u32 {
        let root = format!("{}:\\", letter.to_ascii_uppercase());
        let wide: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: `wide` is a NUL-ended wide text that outlives the call.
        unsafe { GetDriveTypeW(wide.as_ptr()) }
    }
}

/// The computer's own drives: Windows, the logical drives that are removable,
/// fixed, optical or a RAM disk (never a network drive); elsewhere the one root.
#[cfg(windows)]
fn drives() -> Vec<Folder> {
    let mask = win::logical_drives();
    (0..26u32)
        .filter(|bit| mask & (1 << bit) != 0)
        .filter_map(|bit| {
            let letter = char::from(b'A' + bit as u8);
            // DRIVE_REMOVABLE 2, DRIVE_FIXED 3, DRIVE_CDROM 5, DRIVE_RAMDISK 6. Not
            // DRIVE_UNKNOWN 0 or DRIVE_NO_ROOT_DIR 1, and not DRIVE_REMOTE 4.
            matches!(win::drive_type(letter), 2 | 3 | 5 | 6).then(|| {
                let root = format!("{letter}:\\");
                Folder::plain(root.clone(), root)
            })
        })
        .collect()
}

#[cfg(not(windows))]
fn drives() -> Vec<Folder> {
    vec![Folder::plain("/".to_string(), "/".to_string())]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::fs;

    /// A folder of the test's own (its real path), removed when it is dropped.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "sfs-folders-{tag}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos())
            ));
            fs::create_dir_all(&dir).unwrap();
            Self(dunce::canonicalize(&dir).unwrap())
        }

        /// A folder (made) inside this one.
        fn dir(&self, rel: &str) -> PathBuf {
            let p = self.0.join(rel);
            fs::create_dir_all(&p).unwrap();
            dunce::canonicalize(&p).unwrap()
        }

        /// A file (made) inside this folder.
        fn file(&self, rel: &str, content: &str) -> PathBuf {
            let p = self.0.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, content).unwrap();
            dunce::canonicalize(&p).unwrap()
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn t(p: &Path) -> String {
        p.to_string_lossy().into_owned()
    }

    /// A note that a test did not try its case (a link the system will not make, a share
    /// this account cannot open). Written straight to the standard error stream, which
    /// the test harness does not hold back, so that a skipped case is seen in an
    /// ordinary run and a test never passes silently for a case it did not run.
    fn note(text: &str) {
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr(), "NOTE (skipped) {text}");
    }

    /// The check with no place of this computer given a warning of its own (a
    /// throwaway folder in the temp folder lies inside `AppData` on Windows).
    fn check(entries: &[String]) -> Result<Checked, Refusal> {
        check_list_with(entries, &[], &Places::default())
    }

    /// The dashboard's list for the config file `surgicalfs.toml` in this folder.
    fn list_file(s: &Scratch) -> PathBuf {
        crate::state::folders_file_path(Some(&s.0.join("surgicalfs.toml")))
    }

    fn sep() -> String {
        std::path::MAIN_SEPARATOR.to_string()
    }

    /// A link at `link` that leads to the folder `target`: a symbolic link, or on
    /// Windows, when that needs a right the account lacks, a junction. False where
    /// the system will not make one (the test then says so and ends).
    fn make_link(target: &Path, link: &Path) -> bool {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, link).is_ok()
        }
        #[cfg(windows)]
        {
            if std::os::windows::fs::symlink_dir(target, link).is_ok() {
                return true;
            }
            let Some(root) = std::env::var_os("SystemRoot") else {
                return false;
            };
            std::process::Command::new(PathBuf::from(root).join("System32").join("cmd.exe"))
                .args(["/C", "mklink", "/J"])
                .arg(link)
                .arg(target)
                .output()
                .is_ok_and(|o| o.status.success())
        }
    }

    fn state_of(bytes: &[u8]) -> FileState {
        read_file_state_with(|| Ok(bytes.to_vec()), 1, Duration::ZERO)
    }

    fn is_unreadable(s: &FileState) -> bool {
        matches!(s, FileState::Unreadable(_))
    }

    // ── the file ──

    /// B.5 "The file: read, written, missing". Written as version 1, read back,
    /// replaced, removed; no temp file stays; no private folder is "no file" for a
    /// reader and a refusal for a writer.
    #[test]
    fn the_file_is_written_as_version_1_and_read_back() {
        let s = Scratch::new("file");
        let file = list_file(&s);
        write_file(&file, &["A".to_string(), "B".to_string()]).unwrap();
        let v: Value = serde_json::from_str(&fs::read_to_string(&file).unwrap()).unwrap();
        assert_eq!(v["version"], 1);
        assert_eq!(v["allowed_directories"], json!(["A", "B"]));
        assert!(matches!(read_file_state(&file), FileState::List(l) if l == ["A", "B"]));
        let names: Vec<String> = fs::read_dir(&s.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            names,
            [file.file_name().unwrap().to_string_lossy().into_owned()],
            "no temp file is left"
        );
        write_file(&file, &[]).unwrap();
        assert!(matches!(read_file_state(&file), FileState::List(l) if l.is_empty()));
        clear_file(&file).unwrap();
        assert!(matches!(read_file_state(&file), FileState::Missing));
        clear_file(&file).expect("removing a file that is not there is not an error");
        assert!(matches!(read_file_state(Path::new("")), FileState::Missing));
        assert!(write_file(Path::new(""), &[]).is_err());
    }

    /// B.5 "damaged": each of these is a file that cannot be read, never a list.
    #[test]
    fn a_damaged_file_is_unreadable_and_never_a_list() {
        let many = format!(
            r#"{{"version":1,"allowed_directories":[{}]}}"#,
            vec![r#""x""#; 101].join(",")
        );
        let big = vec![b' '; (MAX_FILE_BYTES + 1) as usize];
        let cases: Vec<(&str, &[u8])> = vec![
            ("empty", b""),
            ("not json", b"not json"),
            ("junk", &[0xff, 0xfe, 0x00, 0x41]),
            (
                "another version",
                br#"{"version":2,"allowed_directories":[]}"#,
            ),
            (
                "version as text",
                br#"{"version":"1","allowed_directories":[]}"#,
            ),
            ("no version", br#"{"allowed_directories":[]}"#),
            ("no list", br#"{"version":1}"#),
            (
                "list as text",
                br#"{"version":1,"allowed_directories":"C:\\x"}"#,
            ),
            ("numbers", br#"{"version":1,"allowed_directories":[1,2]}"#),
            ("a list", b"[]"),
            ("null", b"null"),
            ("101 entries", many.as_bytes()),
            ("over 1 MiB", &big),
        ];
        for (what, bytes) in cases {
            assert!(is_unreadable(&state_of(bytes)), "{what}");
        }
        let hundred = format!(
            r#"{{"version":1,"allowed_directories":[{}]}}"#,
            vec![r#""x""#; 100].join(",")
        );
        assert!(matches!(state_of(hundred.as_bytes()), FileState::List(l) if l.len() == 100));
        // A byte order mark (Notepad writes one) is not damage.
        let mut bom = vec![0xef, 0xbb, 0xbf];
        bom.extend_from_slice(br#"{"version":1,"allowed_directories":["x"]}"#);
        assert!(matches!(state_of(&bom), FileState::List(l) if l == ["x"]));
        // Another key beside the two is not damage either.
        assert!(matches!(
            state_of(br#"{"version":1,"allowed_directories":[],"note":"x"}"#),
            FileState::List(_)
        ));
    }

    /// The real reader: a file over 1 MiB, and a folder where the file should be,
    /// are unreadable (the second after its few tries).
    #[test]
    fn the_real_reader_refuses_what_it_cannot_read() {
        let s = Scratch::new("real-reader");
        let big = s.file("big.json", "");
        fs::write(&big, vec![b' '; (MAX_FILE_BYTES + 1) as usize]).unwrap();
        assert!(is_unreadable(&read_file_state(&big)));
        let folder = s.dir("a-folder");
        assert!(is_unreadable(&read_file_state(&folder)));
    }

    /// B.5 "a read that fails once and then works is not 'damaged'", and the other
    /// ways a read ends.
    #[test]
    fn a_read_that_fails_once_and_then_works_is_not_damaged() {
        let good = br#"{"version":1,"allowed_directories":["x"]}"#.to_vec();
        let n = Cell::new(0);
        let st = read_file_state_with(
            || {
                n.set(n.get() + 1);
                if n.get() == 1 {
                    Err(io::Error::from(io::ErrorKind::PermissionDenied))
                } else {
                    Ok(good.clone())
                }
            },
            5,
            Duration::ZERO,
        );
        assert!(matches!(st, FileState::List(l) if l == ["x"]));
        assert_eq!(n.get(), 2);

        // A read that keeps failing is unreadable after its tries.
        let n = Cell::new(0);
        let st = read_file_state_with(
            || {
                n.set(n.get() + 1);
                Err(io::Error::from(io::ErrorKind::PermissionDenied))
            },
            5,
            Duration::ZERO,
        );
        assert!(is_unreadable(&st));
        assert_eq!(n.get(), 5);

        // "No such file" is no failure to try again, and a parse failure is not
        // either.
        let n = Cell::new(0);
        let st = read_file_state_with(
            || {
                n.set(n.get() + 1);
                Err(io::Error::from(io::ErrorKind::NotFound))
            },
            5,
            Duration::ZERO,
        );
        assert!(matches!(st, FileState::Missing));
        assert_eq!(n.get(), 1);
        let n = Cell::new(0);
        let st = read_file_state_with(
            || {
                n.set(n.get() + 1);
                Ok(b"not json".to_vec())
            },
            5,
            Duration::ZERO,
        );
        assert!(is_unreadable(&st));
        assert_eq!(n.get(), 1);
    }

    #[test]
    fn two_states_differ_when_a_restart_would_run_something_else() {
        let list = |v: &[&str]| FileState::List(v.iter().map(|s| s.to_string()).collect());
        let un = |w: &str| FileState::Unreadable(w.to_string());
        assert!(!FileState::Missing.differs_from(&FileState::Missing));
        assert!(!list(&["a", "b"]).differs_from(&list(&["b", "a"])));
        assert!(list(&["a"]).differs_from(&list(&["a", "b"])));
        assert!(!un("one").differs_from(&un("another")));
        assert!(FileState::Missing.differs_from(&list(&[])));
        assert!(list(&[]).differs_from(&FileState::Missing));
        assert!(un("x").differs_from(&FileState::Missing));
        assert!(FileState::Missing.differs_from(&un("x")));
        assert!(un("x").differs_from(&list(&["a"])));
        assert!(list(&["a"]).differs_from(&un("x")));
    }

    // ── start-up ──

    /// B.1 "When there is no such file, the config's list is used, as before":
    /// untouched, even where an entry is no folder (`PathGuard::new` still judges
    /// the config's list).
    #[test]
    fn without_the_file_the_config_list_is_kept_as_it_is() {
        let cfg = vec![r"C:\does\not\exist".to_string(), "relative".to_string()];
        let f = settle_with(false, &cfg, FileState::Missing);
        assert_eq!(f.source, Source::Config);
        assert_eq!(f.running, cfg);
        assert_eq!(f.config_list, cfg);
        assert!(f.left_out.is_empty());
        assert!(!f.started_unreadable());
        assert!(f.can_change());
        assert!(matches!(f.file_at_start, FileState::Missing));
    }

    /// B.5 "the list takes the config's place".
    #[test]
    fn the_file_takes_the_place_of_the_config_list() {
        let s = Scratch::new("takes-place");
        let (a, b, c) = (s.dir("a"), s.dir("b"), s.dir("c"));
        let f = settle_with(false, &[t(&c)], FileState::List(vec![t(&a), t(&b)]));
        assert_eq!(f.source, Source::Dashboard);
        assert_eq!(f.running, [t(&a), t(&b)]);
        assert_eq!(f.config_list, [t(&c)]);
        assert!(f.left_out.is_empty());
        assert!(!f.started_unreadable());
    }

    /// B.5 start-up: an entry that is gone, that is a file, that is no full path
    /// is left out and named, and the rest runs.
    #[test]
    fn an_entry_that_is_gone_or_no_folder_or_no_full_path_is_left_out_and_named() {
        let s = Scratch::new("left-out");
        let ok = s.dir("ok");
        let gone = s.0.join("gone");
        let file = s.file("f.txt", "x");
        let entries = vec![
            t(&ok),
            t(&gone),
            t(&file),
            format!("relative{}dir", sep()),
            String::new(),
            "x\0y".to_string(),
            "a".repeat(MAX_ENTRY_BYTES + 1),
        ];
        let f = settle_with(false, &[], FileState::List(entries.clone()));
        assert_eq!(f.running, [t(&ok)]);
        let got: Vec<(&str, LeftOutReason)> = f
            .left_out
            .iter()
            .map(|l| (l.path.as_str(), l.reason))
            .collect();
        assert_eq!(
            got,
            [
                (entries[1].as_str(), LeftOutReason::NotFound),
                (entries[2].as_str(), LeftOutReason::NotAFolder),
                (entries[3].as_str(), LeftOutReason::NotAFullPath),
                (entries[4].as_str(), LeftOutReason::NotAFullPath),
                (entries[5].as_str(), LeftOutReason::NotAFullPath),
                (entries[6].as_str(), LeftOutReason::NotAFullPath),
            ]
        );
        assert_eq!(LeftOutReason::NotFound.as_str(), "not found");
        assert_eq!(LeftOutReason::NotAFolder.as_str(), "not a folder");
        assert_eq!(LeftOutReason::NotAFullPath.as_str(), "not a full path");
        assert_eq!(
            LeftOutReason::LeadsElsewhere.as_str(),
            "leads somewhere else now"
        );
    }

    /// B.5 start-up: an entry that now leads somewhere else (a link or junction
    /// was put in its place) is left out. Skipped where the system will not make a
    /// link.
    #[test]
    fn an_entry_that_now_leads_somewhere_else_is_left_out() {
        let s = Scratch::new("elsewhere");
        let other = s.dir("other");
        let named = s.dir("named");
        fs::remove_dir(&named).unwrap();
        if !make_link(&other, &named) {
            note("this system will not make a link or junction here");
            return;
        }
        let f = settle_with(false, &[], FileState::List(vec![t(&named)]));
        assert!(f.running.is_empty());
        assert_eq!(
            f.left_out,
            [LeftOut {
                path: t(&named),
                reason: LeftOutReason::LeadsElsewhere
            }]
        );
    }

    /// B.5: with none left the start still settles, with no folder (and the
    /// config's list does not come back).
    #[test]
    fn with_none_left_the_start_runs_with_no_folder() {
        let s = Scratch::new("none-left");
        let config = s.dir("config-folder");
        let f = settle_with(
            false,
            &[t(&config)],
            FileState::List(vec![t(&s.0.join("gone"))]),
        );
        assert_eq!(f.source, Source::Dashboard);
        assert!(f.running.is_empty(), "{:?}", f.running);
        assert_eq!(f.left_out.len(), 1);
        assert!(!f.started_unreadable());
    }

    /// B.5 "the damaged file starts the server with no folder and never with the
    /// config's list", also through the path.
    #[test]
    fn a_damaged_file_gives_no_folder_and_never_the_config_list() {
        let s = Scratch::new("damaged");
        let config = s.dir("config-folder");
        let cfg = vec![t(&config)];
        let f = settle_with(false, &cfg, FileState::Unreadable("x".to_string()));
        assert_eq!(f.source, Source::Dashboard);
        assert!(f.running.is_empty());
        assert!(f.started_unreadable());
        assert_eq!(f.config_list, cfg, "the config's own list is still shown");
        let file = s.file("surgicalfs.toml.folders.json", "{ not json");
        let f = settle(false, &cfg, Some(&file));
        assert_eq!(f.source, Source::Dashboard);
        assert!(f.running.is_empty());
        assert!(f.started_unreadable());
    }

    /// B.1: a server started with folders on the command line reads no such file,
    /// however it looks.
    #[test]
    fn folders_on_the_command_line_never_read_the_file() {
        let s = Scratch::new("command-line");
        let (a, b) = (s.dir("a"), s.dir("b"));
        let args = vec![t(&a)];
        for content in [
            "{ damaged",
            &format!(r#"{{"version":1,"allowed_directories":[{:?}]}}"#, t(&b)),
        ] {
            let file = s.file("surgicalfs.toml.folders.json", content);
            let f = settle(true, &args, Some(&file));
            assert_eq!(f.source, Source::CommandLine);
            assert_eq!(f.running, args);
            assert!(f.config_list.is_empty(), "there is no config file");
            assert!(!f.started_unreadable());
            assert!(!f.can_change());
            assert!(f.left_out.is_empty());
        }
    }

    #[test]
    fn settle_reads_the_file_at_the_path() {
        let s = Scratch::new("settle-path");
        let (a, c) = (s.dir("a"), s.dir("c"));
        let file = list_file(&s);
        let f = settle(false, &[t(&c)], Some(&file));
        assert_eq!(f.source, Source::Config, "no file: the config's list");
        assert_eq!(f.running, [t(&c)]);
        write_file(&file, &[t(&a)]).unwrap();
        let f = settle(false, &[t(&c)], Some(&file));
        assert_eq!(f.source, Source::Dashboard);
        assert_eq!(f.running, [t(&a)]);
        assert!(matches!(&f.file_at_start, FileState::List(l) if *l == [t(&a)]));
        assert_eq!(settle(false, &[t(&c)], None).source, Source::Config);
    }

    /// A hand-written spelling of the same folder (a closing separator, another
    /// case on Windows) is still that folder; the server runs with its real path.
    #[test]
    fn another_spelling_of_the_same_folder_is_still_that_folder() {
        let s = Scratch::new("spelling");
        let a = s.dir("Mixed-Case");
        let mut spellings = vec![format!("{}{}", t(&a), sep())];
        if cfg!(windows) {
            spellings.push(t(&a).to_lowercase());
        }
        for spelled in spellings {
            let f = settle_with(false, &[], FileState::List(vec![spelled.clone()]));
            assert_eq!(f.running, [t(&a)], "{spelled}");
            assert!(f.left_out.is_empty(), "{spelled}");
        }
    }

    // ── the protected places ──

    fn protected_set(s: &Scratch) -> (Vec<Protected>, PathBuf, PathBuf) {
        let prog_dir = s.dir("prog/bin");
        let prog = s.file("prog/bin/sfs.exe", "x");
        let cfg_dir = s.dir("cfg");
        let cfg = s.file("cfg/surgicalfs.toml", "");
        (
            vec![
                Protected {
                    path: prog,
                    what: What::Program,
                },
                Protected {
                    path: cfg,
                    what: What::Config,
                },
                Protected {
                    path: cfg_dir.clone(),
                    what: What::Settings,
                },
            ],
            prog_dir,
            cfg_dir,
        )
    }

    /// B.1: a folder that is or holds the program, the config or the settings
    /// folder is refused, each with its own words; a folder inside one, or beside
    /// them, is allowed. B.5: "the program's folder, the config's folder, the
    /// settings folder, each of them as the entry itself, a folder above it, a
    /// folder inside it".
    #[test]
    fn a_folder_that_is_or_holds_a_protected_place_is_refused_and_one_inside_or_beside_is_not() {
        let s = Scratch::new("protected");
        let (protected, prog_dir, cfg_dir) = protected_set(&s);
        for (entry, word) in [
            (prog_dir.clone(), "program"),
            (s.0.join("prog"), "program"),
            (s.0.clone(), "program"),
            (cfg_dir.clone(), "config"),
        ] {
            let r = check_list(&[t(&entry)], &protected).expect_err(&t(&entry));
            assert!(r.0.contains(word), "{}: {}", t(&entry), r.0);
            assert!(r.0.contains(&t(&entry)), "names its entry: {}", r.0);
        }
        // The settings folder alone (no config or program in the way).
        let settings_only = vec![Protected {
            path: cfg_dir.clone(),
            what: What::Settings,
        }];
        for entry in [cfg_dir.clone(), s.0.clone()] {
            let r = check_list(&[t(&entry)], &settings_only).unwrap_err();
            assert!(r.0.contains("settings"), "{}", r.0);
        }
        // Inside them, and beside them, is allowed.
        let inside_cfg = s.dir("cfg/projects");
        let inside_prog = s.dir("prog/bin/tools");
        let beside = s.dir("other");
        let ok = check_list(&[t(&inside_cfg), t(&inside_prog), t(&beside)], &protected).unwrap();
        assert_eq!(ok.folders.len(), 3);
    }

    /// B.1: a folder beside the config file, in the same folder, is allowed; the
    /// folder that holds the config is not.
    #[test]
    fn a_folder_beside_the_config_in_the_same_folder_is_allowed() {
        let s = Scratch::new("beside");
        let cfg = s.file("surgicalfs.toml", "");
        let projects = s.dir("projects");
        let protected = protected_from(None, Some(&cfg), std::slice::from_ref(&s.0));
        assert_eq!(protected.len(), 2);
        assert!(check_list(&[t(&s.0)], &protected).is_err());
        let ok = check_list(&[t(&projects)], &protected).unwrap();
        assert_eq!(ok.folders, [t(&projects)]);
    }

    /// The text look: a protected place that is not on the disk (so no file can be
    /// compared) is still found by the text of its path.
    #[test]
    fn the_first_look_compares_text_and_needs_no_file() {
        let s = Scratch::new("text-look");
        let ghost = s.0.join("ghost").join("inner").join("x.exe");
        let protected = vec![Protected {
            path: ghost,
            what: What::Program,
        }];
        let sh = shields(&protected);
        assert!(holds_a_protected_place(&s.0.join("ghost"), &sh).is_some());
        assert!(holds_a_protected_place(&s.0.join("ghost").join("inner"), &sh).is_some());
        assert!(holds_a_protected_place(&s.0, &sh).is_some());
        assert!(holds_a_protected_place(&s.0.join("ghosts"), &sh).is_none());
        assert!(holds_a_protected_place(&s.0.join("ghost").join("inner2"), &sh).is_none());
        if cfg!(windows) {
            let upper = t(&s.0.join("ghost")).to_uppercase();
            assert!(holds_a_protected_place(Path::new(&upper), &sh).is_some());
        }
    }

    /// The file look: the entry is the very same folder as a protected one, though
    /// its text is not the same (a `..` in it; a share onto the same disk is the
    /// real-world case, below).
    #[test]
    fn the_second_look_compares_files_not_text() {
        let s = Scratch::new("file-look");
        let (protected, _prog_dir, cfg_dir) = protected_set(&s);
        let sh = shields(&protected);
        let spelled = cfg_dir.join("..").join("cfg");
        assert!(
            !path_text_same(&spelled, &cfg_dir),
            "the text must differ for this to show the second look"
        );
        assert!(holds_a_protected_place(&spelled, &sh).is_some());
        let beside = s.dir("beside");
        assert!(holds_a_protected_place(&beside.join("..").join("beside"), &sh).is_none());
    }

    fn path_text_same(a: &Path, b: &Path) -> bool {
        crate::pathguard::path_starts_with_ci(a, b) && crate::pathguard::path_starts_with_ci(b, a)
    }

    /// B.5 "a protected place reached by another spelling (a link) is refused": a
    /// link to the settings folder is refused as that folder, with a `..`, and
    /// (Windows) in another case.
    #[test]
    fn a_protected_folder_reached_by_another_spelling_is_refused() {
        let s = Scratch::new("spellings");
        let (protected, _prog_dir, cfg_dir) = protected_set(&s);
        let mut entries = vec![format!("{}{}", t(&cfg_dir), sep())];
        if cfg!(windows) {
            entries.push(t(&cfg_dir).to_uppercase());
            entries.push(t(&cfg_dir).replace('\\', "/"));
        }
        let link = s.0.join("link-to-cfg");
        if make_link(&cfg_dir, &link) {
            entries.push(t(&link));
        } else {
            note("the link was not tried: this system will not make one here");
        }
        for e in entries {
            let r = check_list(std::slice::from_ref(&e), &protected).expect_err(&e);
            assert!(
                r.0.contains("config") || r.0.contains("settings"),
                "{e}: {}",
                r.0
            );
        }
    }

    /// B.5 "(a share onto the same disk where the test can name one)": the
    /// administrative share of the disk names the same folder with other text; only
    /// the comparison of files catches it. Skipped where no such share can be
    /// opened.
    #[cfg(windows)]
    #[test]
    fn a_share_onto_the_same_disk_is_refused_as_the_folder_it_is() {
        let s = Scratch::new("share");
        let (protected, _prog_dir, cfg_dir) = protected_set(&s);
        let Some(unc) = share_spelling(&cfg_dir) else {
            note("this account cannot open the disk's administrative share");
            return;
        };
        assert_ne!(
            t(&dunce::canonicalize(&unc).unwrap()).to_lowercase(),
            t(&cfg_dir).to_lowercase(),
            "the share's real path is not the folder's own text"
        );
        let r = check_list(&[t(&unc)], &protected).unwrap_err();
        assert!(
            r.0.contains("config") || r.0.contains("settings"),
            "{}",
            r.0
        );
    }

    /// `C:\x\y` as `\\localhost\C$\x\y`, when that can be opened.
    #[cfg(windows)]
    fn share_spelling(p: &Path) -> Option<PathBuf> {
        let text = t(p);
        let (drive, rest) = text.split_once(r":\")?;
        let unc = PathBuf::from(format!(r"\\localhost\{drive}$\{rest}"));
        fs::metadata(&unc).ok().map(|_| unc)
    }

    /// The real places: this program, the config file, the config's folder.
    #[test]
    fn the_protected_places_are_the_program_the_config_and_the_settings_folder() {
        let s = Scratch::new("places");
        let cfg = s.file("surgicalfs.toml", "");
        let places = protected_places(Some(&cfg));
        let exe = dunce::canonicalize(std::env::current_exe().unwrap()).unwrap();
        let by = |w: What| places.iter().find(|p| p.what == w).map(|p| p.path.clone());
        assert_eq!(by(What::Program), Some(exe.clone()));
        assert_eq!(by(What::Config), Some(cfg.clone()));
        assert_eq!(by(What::Settings), Some(s.0.clone()));
        assert_eq!(places.len(), 3);
        // The folder this test program lives in is refused.
        let r = check_list(&[t(exe.parent().unwrap())], &places).unwrap_err();
        assert!(r.0.contains("program"), "{}", r.0);
        assert!(protected_from(None, None, &[]).is_empty());
        let only_exe = protected_from(Some(&exe), None, &[]);
        assert_eq!(only_exe.len(), 1);
        assert_eq!(What::Program.as_str(), "program");
        assert_eq!(What::Config.as_str(), "config");
        assert_eq!(What::Settings.as_str(), "settings");
    }

    // ── checking a list ──

    /// B.5 "`check` saves nothing and answers what `save` then writes": real
    /// paths in name order, whatever the spelling, and no file made.
    #[test]
    fn check_gives_real_paths_in_name_order_and_saves_nothing() {
        let s = Scratch::new("check-order");
        let (a, b) = (s.dir("a"), s.dir("b"));
        let spelled_a = format!("{}{}", t(&a), sep());
        let r = check(&[t(&b), spelled_a]).unwrap();
        assert_eq!(r.folders, [t(&a), t(&b)]);
        assert!(r.dropped.is_empty());
        assert!(r.warnings.is_empty());
        let mut names: Vec<String> = fs::read_dir(&s.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, ["a", "b"], "nothing was made");
    }

    /// B.1: an entry inside another is dropped when the list is saved, and a repeat
    /// too; the answer names what it is inside.
    #[test]
    fn an_entry_inside_another_is_dropped_and_a_repeat_too() {
        let s = Scratch::new("dropped");
        let outer = s.dir("outer");
        let inner = s.dir("outer/inner");
        let deep = s.dir("outer/inner/deep");
        let other = s.dir("other");
        let mut entries = vec![t(&inner), t(&outer), t(&other), t(&outer), t(&deep)];
        if cfg!(windows) {
            entries.push(t(&outer).to_uppercase());
        }
        let r = check_list(&entries, &[]).unwrap();
        assert_eq!(r.folders, [t(&other), t(&outer)]);
        let got: std::collections::BTreeSet<(String, String)> = r
            .dropped
            .iter()
            .map(|d| (d.path.clone(), d.inside.clone()))
            .collect();
        let mut want: std::collections::BTreeSet<(String, String)> = [
            (t(&inner), t(&outer)),
            (t(&deep), t(&outer)),
            (t(&outer), t(&outer)),
        ]
        .into_iter()
        .collect();
        if cfg!(windows) {
            assert_eq!(r.dropped.len(), 4);
            want.insert((t(&outer), t(&outer)));
        } else {
            assert_eq!(r.dropped.len(), 3);
        }
        assert_eq!(got, want);
    }

    /// B.5 saving: each refusal names its entry and gives its reason in words, and
    /// the first one in the list wins.
    #[test]
    fn each_refusal_names_its_entry_and_gives_its_reason() {
        let s = Scratch::new("refusals");
        let ok = s.dir("ok");
        let gone = t(&s.0.join("gone"));
        let file = t(&s.file("f.txt", "x"));
        let mut table: Vec<(String, &str)> = vec![
            (gone.clone(), "not found"),
            (file.clone(), "not a folder"),
            ("relative".to_string(), "full path"),
            (String::new(), "full path"),
            ("   ".to_string(), "full path"),
        ];
        if cfg!(windows) {
            table.push((r"C:\nul".to_string(), "device"));
            table.push((r"\\.\pipe\sfs-no-pipe".to_string(), "device"));
            table.push((r"\??\C:\Windows".to_string(), "device"));
            table.push((r"\\?\GLOBALROOT\Device\Null".to_string(), "device"));
            table.push(("C:".to_string(), "full path"));
        }
        for (entry, word) in table {
            let r = check_list(std::slice::from_ref(&entry), &[]).expect_err(&entry);
            assert!(r.0.contains(word), "{entry:?}: {}", r.0);
            if !entry.trim().is_empty() {
                assert!(r.0.contains(&entry), "names its entry: {}", r.0);
            }
        }
        let r = check_list(&["x\0y".to_string()], &[]).unwrap_err();
        assert!(r.0.contains("cannot be in a path"), "{}", r.0);
        let r = check_list(&["a".repeat(MAX_ENTRY_BYTES + 1)], &[]).unwrap_err();
        assert!(r.0.contains("4,096"), "{}", r.0);
        assert!(r.0.len() < 1000, "a long entry is cut when it is shown");
        // The first refusal, in the list's order.
        let r = check_list(&[t(&ok), file.clone(), gone.clone()], &[]).unwrap_err();
        assert!(
            r.0.contains("not a folder") && r.0.contains(&file),
            "{}",
            r.0
        );
    }

    /// B.1 "At most 100 entries".
    #[test]
    fn a_list_of_101_is_refused_and_100_is_not() {
        let s = Scratch::new("hundred");
        let a = t(&s.dir("a"));
        let hundred = vec![a.clone(); 100];
        let r = check_list(&hundred, &[]).unwrap();
        assert_eq!(r.folders, std::slice::from_ref(&a));
        assert_eq!(r.dropped.len(), 99);
        let r = check_list(&vec![a; 101], &[]).unwrap_err();
        assert!(r.0.contains("100") && r.0.contains("101"), "{}", r.0);
        assert_eq!(MAX_ENTRIES, 100);
        assert_eq!(MAX_ENTRY_BYTES, 4096);
    }

    /// B.1 "What it allows with a plain warning": the top of a drive (or `/`), an
    /// empty list.
    #[test]
    fn the_top_of_a_drive_and_an_empty_list_get_a_warning() {
        let s = Scratch::new("warnings");
        let x = s.dir("x");
        let root = s.0.ancestors().last().unwrap().to_path_buf();
        let r = check_list(&[t(&root), t(&x)], &[]).unwrap();
        assert_eq!(
            r.folders,
            [t(&root)],
            "the folder inside the top is dropped"
        );
        assert_eq!(r.warnings, [Warning::new(t(&root), "drive")]);
        assert_eq!(r.to_json()["warnings"][0]["kind"], "drive");
        let r = check_list(&[], &[]).unwrap();
        assert!(r.folders.is_empty() && r.warnings.is_empty());
        let v = r.to_json();
        assert_eq!(v["empty"], true);
        assert_eq!(v["folders"], json!([]));
        assert_eq!(check_list(&[t(&x)], &[]).unwrap().to_json()["empty"], false);
    }

    /// B.1: a folder on another computer is allowed with a warning (a share). The
    /// real share that can be opened here is the disk's administrative one.
    #[cfg(windows)]
    #[test]
    fn a_folder_on_a_share_gets_the_share_warning() {
        let s = Scratch::new("share-warning");
        let x = s.dir("x");
        let Some(unc) = share_spelling(&x) else {
            note("this account cannot open the disk's administrative share");
            return;
        };
        let r = check_list(&[t(&unc)], &[]).unwrap();
        assert_eq!(r.warnings.len(), 1, "{r:?}");
        assert_eq!(r.warnings[0].kind, "share");
        assert!(r.folders[0].starts_with(r"\\"), "{:?}", r.folders);
    }

    /// The answer's shape: `folders`, `dropped` (`path`, `inside`), `warnings`
    /// (`path`, `kind`), `empty`.
    #[test]
    fn the_answer_of_check_has_the_shape_the_page_reads() {
        let c = Checked {
            folders: vec!["A".to_string()],
            dropped: vec![Dropped {
                path: "A\\a".to_string(),
                inside: "A".to_string(),
            }],
            warnings: vec![Warning::new("A".to_string(), "drive")],
        };
        assert_eq!(
            c.to_json(),
            json!({
                "folders": ["A"],
                "dropped": [{"path": "A\\a", "inside": "A"}],
                "warnings": [{"path": "A", "kind": "drive"}],
                "empty": false,
            })
        );
    }

    // ── saving ──

    /// B.5: `check` answers what `save` writes; a refused save writes nothing and
    /// leaves the old file as it was.
    #[test]
    fn save_writes_what_check_answers_and_a_refusal_writes_nothing() {
        let s = Scratch::new("save");
        let file = list_file(&s);
        let (a, b) = (s.dir("a"), s.dir("b"));
        let entries = vec![t(&b), t(&a)];
        let checked = check_list(&entries, &[]).unwrap();
        assert!(!file.exists(), "check wrote nothing");
        // What check answered is what save takes (any other spelling is a 409).
        let saved = save(&file, &checked.folders, &[]).unwrap();
        assert_eq!(saved.folders, checked.folders);
        assert!(matches!(read_file_state(&file), FileState::List(l) if l == checked.folders));
        let before = fs::read(&file).unwrap();
        let bad = vec![t(&a), t(&s.0.join("gone"))];
        assert!(matches!(save(&file, &bad, &[]), Err(SaveError::Refused(_))));
        assert_eq!(
            fs::read(&file).unwrap(),
            before,
            "the old file is as it was"
        );
        // A refused save makes no file where there was none.
        let fresh = s.0.join("fresh.json");
        assert!(save(&fresh, &bad, &[]).is_err());
        assert!(!fresh.exists());
        // No private folder: not saved, and it says so.
        assert!(matches!(
            save(Path::new(""), &checked.folders, &[]),
            Err(SaveError::NotSaved(_))
        ));
    }

    // ── listing ──

    fn names(l: &Listing) -> Vec<&str> {
        l.folders.iter().map(|f| f.name.as_str()).collect()
    }

    /// B.2 "the folders directly inside `path`, names only, never files", in name
    /// order, each with its real path.
    #[test]
    fn the_listing_shows_folders_only_in_name_order() {
        let s = Scratch::new("list");
        for d in ["b", "A", "c"] {
            s.dir(d);
        }
        s.file("x.txt", "x");
        s.file("A/inner.txt", "x");
        let l = list(Some(&t(&s.0))).unwrap();
        assert_eq!(names(&l), ["A", "b", "c"]);
        assert_eq!(l.path, Some(t(&s.0)));
        assert_eq!(l.folders[0].path, t(&s.0.join("A")));
        assert!(l.folders.iter().all(|f| !f.link));
        assert!(!l.truncated);
        assert_eq!(l.skipped, 0);
        assert_eq!(l.unreadable, None);
        let v = l.to_json();
        assert_eq!(v["folders"][1]["name"], "b");
        assert_eq!(v["folders"][1]["link"], false);
        assert_eq!(v["folders"][1]["can_add"], false);
        assert_eq!(v["unreadable"], Value::Null);
        // The same folder spelled with forward slashes lists the same.
        if cfg!(windows) {
            let l = list(Some(&t(&s.0).replace('\\', "/"))).unwrap();
            assert_eq!(names(&l), ["A", "b", "c"]);
            // The path is read exactly as it was judged: it is not rebuilt.
            assert_eq!(l.path, Some(t(&s.0).replace('\\', "/")));
        }
    }

    /// B.2 "A link is listed and marked, and is not walked through by the
    /// listing"; after the review, a link is shown with where it leads (read, never
    /// opened), and a path that goes through a link at ANY part is refused. Skipped
    /// where the system will not make a link.
    #[test]
    fn a_link_is_listed_marked_with_its_target_and_never_walked() {
        let s = Scratch::new("list-link");
        let real = s.dir("real");
        s.dir("real/inner");
        let link = s.0.join("link");
        if !make_link(&real, &link) {
            note("this system will not make a link or junction here");
            return;
        }
        let l = list(Some(&t(&s.0))).unwrap();
        assert_eq!(names(&l), ["link", "real"]);
        assert!(l.folders[0].link, "the link is marked");
        assert_eq!(
            l.folders[0].target,
            Some(t(&real)),
            "and says where it leads"
        );
        assert!(!l.folders[0].leaves, "a link that stays on this computer");
        assert!(l.folders[0].can_add, "and one the walk follows");
        assert!(!l.folders[1].link);
        assert!(!l.folders[1].can_add, "a folder is no link to add");
        assert_eq!(
            (l.folders[1].target.clone(), l.folders[1].leaves),
            (None, false)
        );
        let v = l.to_json();
        assert_eq!(v["folders"][0]["target"], json!(t(&real)));
        assert_eq!(v["folders"][0]["leaves"], false);
        assert_eq!(v["folders"][0]["can_add"], true);
        assert_eq!(v["folders"][1]["target"], Value::Null);
        assert_eq!(v["folders"][1]["leaves"], false);
        assert_eq!(v["folders"][1]["can_add"], false);
        // Asked for the link's own contents, or for anything below it, the listing
        // is refused: a link is never opened here.
        for through in [t(&link), t(&link.join("inner"))] {
            let why = list(Some(&through)).unwrap_err();
            assert!(why.contains("goes through a link"), "{through}: {why}");
        }
    }

    /// A link to a file is no folder: never listed (Unix; a Windows link to a file
    /// needs a right most accounts lack).
    #[cfg(unix)]
    #[test]
    fn a_link_to_a_file_is_not_listed() {
        let s = Scratch::new("list-filelink");
        let file = s.file("f.txt", "x");
        std::os::unix::fs::symlink(&file, s.0.join("filelink")).unwrap();
        s.dir("real");
        let l = list(Some(&t(&s.0))).unwrap();
        assert_eq!(names(&l), ["real"]);
    }

    /// B.2 "At most 2,000 folders in name order (`truncated` beyond that); at most
    /// 20,000 directory entries looked at and two seconds": the numbers, and each
    /// cap at work (with smaller caps given).
    #[test]
    fn the_listing_stops_at_its_caps_and_says_so() {
        assert_eq!(
            Limits::default(),
            Limits {
                listed: 2000,
                looked_at: 20_000,
                time: Duration::from_secs(2)
            }
        );
        let s = Scratch::new("list-caps");
        for d in ["a", "b", "c", "d", "e", "f"] {
            s.dir(d);
        }
        let p = t(&s.0);
        let big = Duration::from_secs(60);
        let l = list_with(
            Some(&p),
            &Limits {
                listed: 3,
                looked_at: 100,
                time: big,
            },
        )
        .unwrap();
        assert_eq!(names(&l), ["a", "b", "c"], "the first in name order");
        assert!(l.truncated);
        let l = list_with(
            Some(&p),
            &Limits {
                listed: 100,
                looked_at: 4,
                time: big,
            },
        )
        .unwrap();
        assert_eq!(l.folders.len(), 4);
        assert!(l.truncated);
        let l = list_with(
            Some(&p),
            &Limits {
                listed: 100,
                looked_at: 100,
                time: Duration::ZERO,
            },
        )
        .unwrap();
        assert!(l.truncated, "the clock is looked at between entries");
        assert!(l.folders.len() < 6);
        // Exactly at a cap is not beyond it.
        let l = list_with(
            Some(&p),
            &Limits {
                listed: 6,
                looked_at: 6,
                time: big,
            },
        )
        .unwrap();
        assert_eq!(l.folders.len(), 6);
        assert!(!l.truncated);
    }

    /// The real cap: more than 2,000 folders give 2,000 and `truncated`.
    #[test]
    fn a_folder_of_more_than_2000_folders_gives_2000_and_says_so() {
        let s = Scratch::new("list-2000");
        for i in 0..2005 {
            fs::create_dir(s.0.join(format!("d{i:04}"))).unwrap();
        }
        let l = list(Some(&t(&s.0))).unwrap();
        assert_eq!(l.folders.len(), 2000);
        assert!(l.truncated);
        assert_eq!(l.folders[0].name, "d0000");
        assert_eq!(l.folders[1999].name, "d1999");
    }

    /// B.2 "A name that is not valid Unicode is left out and counted".
    #[cfg(unix)]
    #[test]
    fn a_name_that_is_not_unicode_is_left_out_and_counted() {
        use std::os::unix::ffi::OsStrExt as _;
        let s = Scratch::new("list-bytes");
        s.dir("fine");
        let odd = s.0.join(std::ffi::OsStr::from_bytes(b"odd-\xff-name"));
        fs::create_dir(&odd).unwrap();
        // A file with such a name is no folder and is not counted.
        fs::write(s.0.join(std::ffi::OsStr::from_bytes(b"file-\xfe")), "x").unwrap();
        let l = list(Some(&t(&s.0))).unwrap();
        assert_eq!(names(&l), ["fine"]);
        assert_eq!(l.skipped, 1);
    }

    /// B.2 "A folder that cannot be read says so and lists nothing."
    #[test]
    fn a_folder_that_cannot_be_read_says_so() {
        let s = Scratch::new("list-unreadable");
        let file = s.file("f.txt", "x");
        for p in [s.0.join("gone"), file] {
            let l = list(Some(&t(&p))).unwrap();
            assert!(l.folders.is_empty());
            assert!(!l.truncated);
            assert!(l.unreadable.as_deref().is_some_and(|w| !w.is_empty()));
            assert_eq!(l.to_json()["unreadable"], json!(l.unreadable));
        }
    }

    /// B.2 "Without `path`: the drives (Windows) or `/`".
    #[test]
    fn no_path_gives_the_drives_or_the_root() {
        let l = list(None).unwrap();
        assert_eq!(l.path, None);
        assert_eq!(l.to_json()["path"], Value::Null);
        assert!(!l.truncated && l.skipped == 0 && l.unreadable.is_none());
        if cfg!(windows) {
            assert!(!l.folders.is_empty());
            for f in &l.folders {
                assert_eq!(f.name, f.path);
                assert!(!f.link);
                let b = f.path.as_bytes();
                assert!(
                    b.len() == 3 && b[0].is_ascii_uppercase() && &f.path[1..] == r":\",
                    "{}",
                    f.path
                );
            }
            // The disk the scratch folder is on is a local one and is listed.
            let s = Scratch::new("drives");
            let mine =
                s.0.ancestors()
                    .last()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
            assert!(
                l.folders.iter().any(|f| f.path.eq_ignore_ascii_case(&mine)),
                "{mine} not in {:?}",
                l.folders
            );
        } else {
            assert_eq!(l.folders, [Folder::plain("/".to_string(), "/".to_string())]);
        }
    }

    /// B.2 "`path` must be a full path with no `.` or `..` part, at most 4,096
    /// bytes, and on this computer": each of these is refused from its text alone.
    #[test]
    fn a_path_that_is_not_allowed_is_refused_before_anything_is_opened() {
        let s = Scratch::new("list-refused");
        let here = t(&s.0);
        let mut refused: Vec<String> = vec![
            String::new(),
            "relative".to_string(),
            format!("rel{}dir", sep()),
            ".".to_string(),
            "..".to_string(),
            format!("{here}{}..", sep()),
            format!("{here}{}.{}x", sep(), sep()),
            format!("{here}/../x"),
            "a\0b".to_string(),
            "x".repeat(MAX_ENTRY_BYTES + 1),
        ];
        if cfg!(windows) {
            for p in [
                "C:",
                r"\\127.0.0.1\sfs-no-share\x",
                "//127.0.0.1/sfs-no-share/x",
                r"\\?\UNC\127.0.0.1\sfs-no-share\x",
                r"\\.\pipe\sfs-no-pipe",
                r"\??\C:\Windows",
                r"\\?\GLOBALROOT\Device\Null",
                r"C:\allowed\nul",
                r"\\127.0.0.1\\sfs-no-share\x",
            ] {
                refused.push(p.to_string());
            }
        }
        for p in refused {
            assert!(list(Some(&p)).is_err(), "{p:?}");
        }
        if cfg!(windows) {
            let why = list(Some(r"\\127.0.0.1\sfs-no-share\x")).unwrap_err();
            assert!(why.contains("another computer"), "{why}");
        }
        // A good path with a long name part is fine up to the cap.
        assert!(list(Some(&here)).is_ok());
    }

    // ── what GET /admin/folders answers ──

    /// The answer's fields, exactly as the page reads them.
    #[test]
    fn the_status_has_exactly_the_fields_the_page_reads() {
        let s = Scratch::new("status-shape");
        let a = s.dir("a");
        let cfg = s.file("surgicalfs.toml", &config_text(&[&a]));
        let facts = StartFacts::config_only(&[t(&a)]);
        let v = status_json(&facts, Some(&list_file(&s)), Some(&cfg));
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "can_change",
                "config",
                "config_now",
                "ignore_case",
                "left_out",
                "max_entries",
                "protected",
                "restart_required",
                "running",
                "saved",
                "saved_unreadable",
                "separator",
                "source",
                "started_unreadable",
                "why_not"
            ]
        );
        assert_eq!(v["source"], "config");
        assert_eq!(v["can_change"], true);
        assert_eq!(v["why_not"], Value::Null);
        assert_eq!(
            v["running"],
            json!([{"path": t(&a), "found": true, "holds": null}])
        );
        assert_eq!(v["left_out"], json!([]));
        assert_eq!(v["config"], json!([t(&a)]));
        assert_eq!(
            v["config_now"],
            json!({"readable": true, "problem": null, "folders": [{"path": t(&a), "found": true}]})
        );
        assert_eq!(v["saved"], Value::Null);
        assert_eq!(v["saved_unreadable"], false);
        assert_eq!(v["started_unreadable"], false);
        assert_eq!(v["restart_required"], false);
        assert_eq!(v["max_entries"], 100);
        assert_eq!(v["separator"], sep());
        assert_eq!(v["ignore_case"], cfg!(windows));
        let prot = v["protected"].as_array().unwrap();
        let whats: Vec<&str> = prot.iter().map(|p| p["what"].as_str().unwrap()).collect();
        assert_eq!(whats, ["program", "config", "settings"]);
        assert!(prot.iter().all(|p| p["path"].is_string()));
        assert_eq!(prot[2]["path"], t(&s.0));
    }

    /// `left_out` and `source` for a start that read the dashboard's file.
    #[test]
    fn the_status_names_what_this_start_left_out() {
        let s = Scratch::new("status-left-out");
        let cfg = s.file("surgicalfs.toml", "");
        let (a, c) = (s.dir("a"), s.dir("c"));
        let gone = t(&s.0.join("gone"));
        let file = list_file(&s);
        fs::write(
            &file,
            json!({"version": 1, "allowed_directories": [t(&a), gone]}).to_string(),
        )
        .unwrap();
        let facts = settle(false, &[t(&c)], Some(&file));
        let v = status_json(&facts, Some(&file), Some(&cfg));
        assert_eq!(v["source"], "dashboard");
        assert_eq!(
            v["running"],
            json!([{"path": t(&a), "found": true, "holds": null}])
        );
        assert_eq!(
            v["left_out"],
            json!([{"path": gone, "reason": "not found"}])
        );
        assert_eq!(v["config"], json!([t(&c)]));
        assert_eq!(v["saved"], json!([t(&a), gone]));
        assert_eq!(v["restart_required"], false);
    }

    /// B.2 `restart_required`: what a restart would run differs from what this
    /// start read (a file now where there was none; none now where there was one;
    /// another list; readable and unreadable swapped).
    #[test]
    fn a_restart_is_required_exactly_when_what_it_would_run_differs() {
        let s = Scratch::new("status-restart");
        let cfg = s.file("surgicalfs.toml", "");
        let (a, b) = (s.dir("a"), s.dir("b"));
        let file = list_file(&s);
        let now = |facts: &StartFacts| status_json(facts, Some(&file), Some(&cfg));

        // The start found no file.
        let facts = settle(false, &[t(&a)], Some(&file));
        assert_eq!(now(&facts)["restart_required"], false);
        write_file(&file, &[t(&b)]).unwrap();
        assert_eq!(now(&facts)["restart_required"], true, "a file now");
        assert_eq!(now(&facts)["saved"], json!([t(&b)]));
        clear_file(&file).unwrap();
        assert_eq!(now(&facts)["restart_required"], false);
        fs::write(&file, "{ damaged").unwrap();
        let v = now(&facts);
        assert_eq!(v["restart_required"], true, "unreadable now");
        assert_eq!(v["saved_unreadable"], true);
        assert_eq!(v["saved"], Value::Null);
        clear_file(&file).unwrap();

        // The start read a list.
        write_file(&file, &[t(&a)]).unwrap();
        let facts = settle(false, &[], Some(&file));
        assert_eq!(now(&facts)["restart_required"], false);
        write_file(&file, &[t(&a), t(&b)]).unwrap();
        assert_eq!(now(&facts)["restart_required"], true, "another list");
        write_file(&file, &[t(&a)]).unwrap();
        assert_eq!(now(&facts)["restart_required"], false);
        clear_file(&file).unwrap();
        assert_eq!(now(&facts)["restart_required"], true, "no file now");
        fs::write(&file, "{ damaged").unwrap();
        assert_eq!(now(&facts)["restart_required"], true, "damaged now");

        // The start found a file it could not read.
        let facts = settle(false, &[t(&a)], Some(&file));
        let v = now(&facts);
        assert_eq!(v["started_unreadable"], true);
        assert_eq!(v["saved_unreadable"], true);
        assert_eq!(v["restart_required"], false);
        assert_eq!(v["running"], json!([]));
        write_file(&file, &[t(&a)]).unwrap();
        assert_eq!(now(&facts)["restart_required"], true, "readable now");
        clear_file(&file).unwrap();
        assert_eq!(now(&facts)["restart_required"], true, "no file now");
    }

    /// `found` is looked at when the call is answered.
    #[test]
    fn found_is_looked_at_when_the_call_is_answered() {
        let s = Scratch::new("status-found");
        let a = s.dir("a");
        let facts = StartFacts::config_only(&[t(&a)]);
        assert_eq!(status_json(&facts, None, None)["running"][0]["found"], true);
        fs::remove_dir(&a).unwrap();
        assert_eq!(
            status_json(&facts, None, None)["running"][0]["found"],
            false
        );
    }

    /// B.1 / choice 7: folders given on the command line are shown, say so, and
    /// cannot be changed; the file is not looked at.
    #[test]
    fn folders_on_the_command_line_are_shown_and_cannot_be_changed() {
        let s = Scratch::new("status-command-line");
        let a = s.dir("a");
        let file = list_file(&s);
        fs::write(&file, "{ damaged").unwrap();
        let facts = settle(true, &[t(&a)], Some(&file));
        let v = status_json(&facts, None, None);
        assert_eq!(v["source"], "command line");
        assert_eq!(v["can_change"], false);
        assert!(v["why_not"]
            .as_str()
            .is_some_and(|w| w.contains("command line")));
        assert_eq!(
            v["running"],
            json!([{"path": t(&a), "found": true, "holds": null}])
        );
        assert_eq!(v["config"], json!([]));
        assert_eq!(v["saved"], Value::Null);
        assert_eq!(v["saved_unreadable"], false);
        assert_eq!(v["restart_required"], false);
    }

    // ═══ 0.7.3, part B, after the review ═══════════════════════════════════════

    /// A config file naming these folders (single-quoted: backslashes are plain).
    fn config_text(folders: &[&Path]) -> String {
        let list: Vec<String> = folders
            .iter()
            .map(|f| format!("'{}'", f.display()))
            .collect();
        format!("[security]\nallowed_directories = [{}]\n", list.join(", "))
    }

    /// A link at `link` whose target is the text `target` (read as it is written:
    /// relative to the link's own folder, or a path, also one that leads nowhere).
    /// False where the system will not make one.
    fn make_link_to_text(target: &str, link: &Path) -> bool {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, link).is_ok()
        }
        #[cfg(windows)]
        {
            std::os::windows::fs::symlink_dir(target, link).is_ok()
        }
    }

    /// Does a link with this target lead off this computer, by the rules of the walk?
    fn away(target: &str, network_drive: &dyn Fn(char) -> bool) -> bool {
        matches!(where_it_leads(target, network_drive), Leads::Away(_))
    }

    // ── 1. the list belongs to one config file ──

    /// Two config files in one folder have a list each: what is saved for one is
    /// not seen by a start with the other, and a start with the same config file
    /// sees it again.
    #[test]
    fn two_config_files_in_one_folder_have_their_own_lists() {
        let s = Scratch::new("two-configs");
        let (a, b, c) = (s.dir("a"), s.dir("b"), s.dir("c"));
        let first = crate::state::folders_file_path(Some(&s.0.join("first.toml")));
        let second = crate::state::folders_file_path(Some(&s.0.join("second.toml")));
        assert_ne!(first, second);
        write_file(&first, &[t(&a)]).unwrap();
        // The other config file's start does not see it: it runs with its own list.
        let f = settle(false, &[t(&c)], Some(&second));
        assert_eq!(f.source, Source::Config);
        assert_eq!(f.running, [t(&c)]);
        // The same config file's start does.
        let f = settle(false, &[t(&c)], Some(&first));
        assert_eq!(f.source, Source::Dashboard);
        assert_eq!(f.running, [t(&a)]);
        // And each saves its own.
        write_file(&second, &[t(&b)]).unwrap();
        assert_eq!(settle(false, &[], Some(&second)).running, [t(&b)]);
        assert_eq!(settle(false, &[], Some(&first)).running, [t(&a)]);
        // The older shared name is never read.
        fs::write(
            s.0.join("surgicalfs-folders.json"),
            json!({"version": 1, "allowed_directories": [t(&b)]}).to_string(),
        )
        .unwrap();
        let third = crate::state::folders_file_path(Some(&s.0.join("surgicalfs.toml")));
        let f = settle(false, &[t(&c)], Some(&third));
        assert_eq!(f.source, Source::Config, "the old name is not read");
    }

    // ── 2. "Back to the config file" only when the server would start from it ──

    /// The config file as a restart would read it: readable or not, and each folder
    /// with whether it can be found now.
    #[test]
    fn the_config_file_is_looked_at_as_it_is_now() {
        let s = Scratch::new("config-now");
        let (a, b) = (s.dir("a"), s.dir("b"));
        // A good config: both folders found; nothing to refuse.
        let good = s.file("good.toml", &config_text(&[&a, &b]));
        let c = config_now(Some(&good)).unwrap();
        assert!(c.readable && c.problem.is_none());
        assert_eq!(c.folders, [(t(&a), true), (t(&b), true)]);
        assert_eq!(c.refusal(), None);
        assert_eq!(
            c.to_json(),
            json!({"readable": true, "problem": null,
                   "folders": [{"path": t(&a), "found": true}, {"path": t(&b), "found": true}]})
        );
        // One folder gone: readable, and the refusal names the FIRST one that is missing.
        let (gone1, gone2) = (s.0.join("gone-one"), s.0.join("gone-two"));
        let half = s.file("half.toml", &config_text(&[&a, &gone1, &gone2]));
        let c = config_now(Some(&half)).unwrap();
        assert!(c.readable);
        assert_eq!(
            c.folders,
            [(t(&a), true), (t(&gone1), false), (t(&gone2), false)]
        );
        let why = c.refusal().unwrap();
        assert!(
            why.contains(&t(&gone1)) && !why.contains(&t(&gone2)),
            "{why}"
        );
        assert!(why.contains("config file"), "{why}");
        // The file is read as it is on disk NOW: the same path, a different answer.
        fs::write(&good, config_text(&[&gone2])).unwrap();
        assert!(config_now(Some(&good)).unwrap().refusal().is_some());
        // Not readable: missing, not TOML, an empty list; each with a short reason.
        let broken = s.file("broken.toml", "[security\nallowed_directories = ");
        let empty = s.file("empty.toml", "[security]\nallowed_directories = []\n");
        for path in [s.0.join("nowhere.toml"), broken, empty] {
            let c = config_now(Some(&path)).unwrap();
            assert!(!c.readable, "{path:?}");
            assert!(c.folders.is_empty());
            let problem = c.problem.clone().unwrap();
            assert!(!problem.is_empty() && problem.len() < 300, "{problem}");
            assert!(c.refusal().unwrap().contains(&problem));
            assert_eq!(c.to_json()["readable"], false);
        }
        // No config file (folders on the command line): nothing to say.
        assert!(config_now(None).is_none());
    }

    /// The reason never holds text of the config file: a broken line with a secret in
    /// it is not repeated.
    #[test]
    fn the_config_problem_never_repeats_text_of_the_file() {
        let s = Scratch::new("config-secret");
        let cfg = s.file(
            "secret.toml",
            "[[oauth.providers]]\nclient_secret = \"hunter2-SECRET\" oops\n",
        );
        let c = config_now(Some(&cfg)).unwrap();
        assert!(!c.readable);
        let all = format!("{:?} {:?}", c.problem, c.refusal());
        assert!(!all.contains("hunter2") && !all.contains("SECRET"), "{all}");
    }

    // ── 3. a link is never followed to another computer ──

    /// Dots are read in the text and nothing is opened for a path without links.
    #[test]
    fn a_path_without_a_link_comes_back_as_it_is() {
        let s = Scratch::new("walk-plain");
        let b = s.dir("a/b");
        let typed = b.join("..").join("b").join(".").join("not-there-yet");
        assert_eq!(
            walk(&typed),
            Walk::Path {
                path: b.join("not-there-yet"),
                links: 0
            }
        );
        assert_eq!(
            walk(&b),
            Walk::Path {
                path: b.clone(),
                links: 0
            }
        );
    }

    /// A chain of two local links is followed, with the rest of the path after them.
    #[test]
    fn a_chain_of_two_local_links_is_followed() {
        let s = Scratch::new("walk-chain");
        let real = s.dir("real/inner");
        let (l1, l2) = (s.0.join("l1"), s.0.join("l2"));
        if !make_link(&s.0.join("real"), &l1) || !make_link(&l1, &l2) {
            note("this system will not make a link or junction here");
            return;
        }
        assert_eq!(
            walk(&l2.join("inner")),
            Walk::Path {
                path: real.clone(),
                links: 2
            }
        );
        // A link at the end, and one with a part that is not there yet after it.
        assert!(matches!(walk(&l1), Walk::Path { links: 1, .. }));
        assert_eq!(
            walk(&l1.join("later")),
            Walk::Path {
                path: s.0.join("real").join("later"),
                links: 1
            }
        );
    }

    /// A relative target is read against the folder the link lies in, and `..` in it
    /// goes up from there.
    #[test]
    fn a_relative_link_is_read_against_its_own_folder() {
        let s = Scratch::new("walk-relative");
        let real = s.dir("one/real/inner");
        s.dir("two");
        let link = s.0.join("two").join("l");
        let target = format!("..{}one{}real", sep(), sep());
        if !make_link_to_text(&target, &link) {
            note("this system will not make a relative link here");
            return;
        }
        assert_eq!(
            walk(&link.join("inner")),
            Walk::Path {
                path: real,
                links: 1
            }
        );
    }

    /// 40 links in a chain are followed; 41 are refused.
    #[test]
    fn forty_links_in_a_chain_are_followed_and_forty_one_are_refused() {
        let s = Scratch::new("walk-many");
        let real = s.dir("real");
        let mut prev = real.clone();
        let mut chain = Vec::new();
        for i in 0..=MAX_LINKS {
            let link = s.0.join(format!("l{i:02}"));
            if !make_link(&prev, &link) {
                note(&format!(
                    "this system will not make {} links here",
                    MAX_LINKS + 1
                ));
                return;
            }
            prev = link.clone();
            chain.push(link);
        }
        assert_eq!(MAX_LINKS, 40);
        assert_eq!(
            walk(&chain[MAX_LINKS - 1]),
            Walk::Path {
                path: real,
                links: 40
            }
        );
        assert_eq!(walk(&chain[MAX_LINKS]), Walk::TooManyLinks);
        let why = check_list(&[t(&chain[MAX_LINKS])], &[]).unwrap_err();
        assert!(why.0.contains("more than 40 links"), "{}", why.0);
        let why = list(Some(&t(&chain[MAX_LINKS]))).unwrap_err();
        assert!(why.contains("link"), "{why}");
    }

    /// The text rule that says a link target leaves this computer: another computer
    /// (also this computer's own share), a device, a raw system path, a network
    /// drive. Network drives are given by letter here: this test makes none.
    #[test]
    fn a_link_target_leaves_the_computer_by_its_text_or_its_drive() {
        let net = |c: char| c.eq_ignore_ascii_case(&'z');
        if cfg!(windows) {
            for target in [
                r"\\127.0.0.1\C$\x",
                r"\\localhost\share\x",
                r"//host/share/x",
                r"\\?\UNC\host\share\x",
                r"\\.\pipe\x",
                r"\??\UNC\host\share\x",
                r"\??\GLOBALROOT\Device\Null",
                r"Z:\x",
                r"z:\x",
                r"\\?\Z:\x",
                r"\??\Z:\x",
                r"NUL",
            ] {
                assert!(away(target, &net), "{target}");
            }
            for target in [r"C:\x\y", r"\\?\C:\x", r"\??\C:\x", r"..\x", "sub", r"C:\"] {
                assert!(!away(target, &net), "{target}");
            }
        } else {
            for target in ["/x/y", "../x", "sub", "/"] {
                assert!(!away(target, &net), "{target}");
            }
        }
    }

    /// A link that leads to another computer is refused by the walk and by `check`,
    /// and nothing on that computer is opened: the target does not exist, and the
    /// refusal still names it and does not say "not found". Windows (links to a
    /// share are Windows').
    #[cfg(windows)]
    #[test]
    fn a_link_to_another_computer_is_refused_and_nothing_is_opened() {
        let s = Scratch::new("walk-leaves");
        for (i, target) in [
            r"\\127.0.0.1\sfs-no-such-share\x",
            r"\\localhost\sfs-no-such-share\x",
        ]
        .into_iter()
        .enumerate()
        {
            let link = s.0.join(format!("remote{i}"));
            if !make_link_to_text(target, &link) {
                note("this system will not make a link to a share here");
                return;
            }
            match walk(&link.join("deeper")) {
                Walk::Leaves { target: got } => assert_eq!(got, target),
                other => panic!("{other:?}"),
            }
            let why = check_list(&[t(&link)], &[]).unwrap_err();
            assert!(
                why.0.contains("link to another computer") && why.0.contains(target),
                "{}",
                why.0
            );
            assert!(!why.0.contains("not found"), "it was opened: {}", why.0);
            assert!(why.0.contains("add it by its own path"), "{}", why.0);
            // The same with a local link in front: front -> remote.
            let front = s.0.join(format!("front{i}"));
            if make_link(&link, &front) {
                assert!(matches!(walk(&front), Walk::Leaves { .. }), "{target}");
            } else {
                note("no junction to a link here; the chain was not tried");
            }
            // A list with it is refused as a whole.
            let ok = s.dir("ok");
            let why = check_list(&[t(&ok), t(&link)], &[]).unwrap_err();
            assert!(why.0.contains("link to another computer"), "{}", why.0);
            // The listing: the link is shown with its target and `leaves`, and a path
            // through it is refused.
            let l = list(Some(&t(&s.0))).unwrap();
            let shown = l
                .folders
                .iter()
                .find(|f| f.name == format!("remote{i}"))
                .unwrap();
            assert!(shown.link && shown.leaves, "{shown:?}");
            assert!(
                !shown.can_add,
                "a link to another computer is not added from here"
            );
            assert_eq!(shown.target.as_deref(), Some(target));
            assert!(list(Some(&t(&link.join("deeper")))).is_err());
            fs::remove_dir(&link).unwrap();
            let _ = fs::remove_dir(&front);
        }
    }

    // ── 3, 5. check: the link warning, the system and the profile ──

    /// A path that goes through a link is followed and warned about: the text given
    /// and the real path; a chain too; a plain spelling (case, a closing separator,
    /// the other slash) is no link.
    #[test]
    fn a_path_through_links_is_warned_as_link_and_a_spelling_is_not() {
        let s = Scratch::new("check-link");
        let real = s.dir("real");
        let (l1, l2) = (s.0.join("l1"), s.0.join("l2"));
        if !make_link(&real, &l1) || !make_link(&l1, &l2) {
            note("this system will not make a link or junction here");
            return;
        }
        for link in [&l1, &l2] {
            let r = check(&[t(link)]).unwrap();
            assert_eq!(r.folders, [t(&real)]);
            assert_eq!(
                r.warnings,
                [Warning {
                    path: t(&real),
                    kind: "link",
                    from: Some(t(link))
                }]
            );
            assert_eq!(
                r.to_json()["warnings"],
                json!([{"path": t(&real), "kind": "link", "from": t(link)}])
            );
        }
        // Another spelling of a real path is no link.
        let mut spellings = vec![format!("{}{}", t(&real), sep())];
        if cfg!(windows) {
            spellings.push(t(&real).to_uppercase());
            spellings.push(t(&real).replace('\\', "/"));
        }
        for spelled in spellings {
            let r = check(std::slice::from_ref(&spelled)).unwrap();
            assert_eq!(r.folders, [t(&real)], "{spelled}");
            assert!(r.warnings.is_empty(), "{spelled}: {:?}", r.warnings);
        }
    }

    /// `system`: the entry is, holds, or lies inside a folder of the operating
    /// system or of installed programs; a folder beside them is none.
    #[test]
    fn a_folder_of_the_system_gets_the_system_warning() {
        let s = Scratch::new("check-system");
        let programs = s.dir("programs");
        let inner = s.dir("programs/vendor/app");
        let above = s.dir("above/a/b");
        let beside = s.dir("beside");
        let places = Places {
            system: vec![programs.clone(), s.0.join("above").join("a").join("b")],
            ..Places::default()
        };
        assert!(system_by_places(&programs, &places.system), "is");
        assert!(system_by_places(&inner, &places.system), "lies inside");
        assert!(
            system_by_places(&s.0.join("above"), &places.system),
            "holds"
        );
        assert!(system_by_places(&above, &places.system), "is (second)");
        assert!(!system_by_places(&beside, &places.system), "beside");
        assert!(
            !system_by_places(&s.0.join("programs2"), &places.system),
            "a name that only starts the same"
        );
        for entry in [&programs, &inner, &s.0.join("above")] {
            let r = check_list_with(&[t(entry)], &[], &places).unwrap();
            assert_eq!(
                r.warnings,
                [Warning::new(t(entry), "system")],
                "{}",
                t(entry)
            );
        }
        let r = check_list_with(&[t(&beside)], &[], &places).unwrap();
        assert!(r.warnings.is_empty());
        // The top of a drive keeps `drive` only, though it holds everything.
        let root = s.0.ancestors().last().unwrap().to_path_buf();
        let root_places = Places {
            system: vec![programs.clone()],
            home: Some(s.0.clone()),
            by_appdata: true,
            ..Places::default()
        };
        let r = check_list_with(&[t(&root)], &[], &root_places).unwrap();
        assert_eq!(r.warnings, [Warning::new(t(&root), "drive")]);
    }

    /// The real places of this computer: its own system folder is one (read only).
    #[test]
    fn this_computers_own_system_folders_are_known() {
        let places = Places::this_computer();
        if cfg!(windows) {
            let root = std::env::var_os("SystemRoot").map(|r| dunce::canonicalize(r).unwrap());
            let root = root.expect("SystemRoot is set");
            assert!(places.system.contains(&root), "{:?}", places.system);
            let r = check_list(&[t(&root.join("System32"))], &[]).unwrap();
            assert!(
                r.warnings.iter().any(|w| w.kind == "system"),
                "{:?}",
                r.warnings
            );
            if let Some(data) = std::env::var_os("ProgramData") {
                // Only named, never written to.
                let r = check_list(&[t(Path::new(&data))], &[]).unwrap();
                assert!(r.warnings.iter().any(|w| w.kind == "system"));
            }
        } else {
            for place in ["/etc", "/usr", "/bin"] {
                if let Ok(real) = dunce::canonicalize(place) {
                    assert!(
                        places.system.contains(&real),
                        "{place}: {:?}",
                        places.system
                    );
                }
            }
        }
    }

    /// `profile`, as Windows tells it: the entry has a child folder named `AppData`,
    /// holds a folder that has one (one level, a limited number of children looked
    /// at), or has a part of its own named `AppData`. (The scratch folders of a test
    /// may lie inside a profile's `AppData` themselves, so the two rules are tried
    /// apart: the children by what is on the disk, the parts by text.)
    #[test]
    fn a_whole_profile_folder_is_found_by_its_appdata() {
        let s = Scratch::new("check-profile");
        let alice = s.dir("users/alice");
        s.dir("users/alice/AppData/Local");
        s.dir("users/alice/Documents");
        s.dir("users/bob/Documents");
        s.dir("elsewhere/project");
        s.dir("two/mid/leaf/AppData");
        assert!(
            holds_a_profile(&alice, MAX_PROFILE_CHILDREN),
            "is a profile"
        );
        assert!(
            holds_a_profile(&s.0.join("users"), MAX_PROFILE_CHILDREN),
            "holds one"
        );
        assert!(!holds_a_profile(
            &s.0.join("users/alice/Documents"),
            MAX_PROFILE_CHILDREN
        ));
        assert!(!holds_a_profile(
            &s.0.join("users/bob"),
            MAX_PROFILE_CHILDREN
        ));
        assert!(!holds_a_profile(
            &s.0.join("elsewhere"),
            MAX_PROFILE_CHILDREN
        ));
        // One level only: `two/mid` holds a folder that has an AppData, `two` is two
        // levels above.
        assert!(holds_a_profile(&s.0.join("two/mid"), MAX_PROFILE_CHILDREN));
        assert!(!holds_a_profile(&s.0.join("two"), MAX_PROFILE_CHILDREN));
        // The number of children looked at is a limit: with none looked at, only the
        // entry itself is.
        assert_eq!(MAX_PROFILE_CHILDREN, 200);
        assert!(!holds_a_profile(&s.0.join("users"), 0));
        assert!(
            holds_a_profile(&alice, 0),
            "the entry's own child needs no looking at children"
        );
        // The parts of the path itself, in any case, and no part that only starts so.
        assert!(has_a_part_named_appdata(Path::new(&format!(
            "{0}x{0}AppData{0}y",
            sep()
        ))));
        assert!(has_a_part_named_appdata(Path::new(&format!(
            "{0}x{0}appdata",
            sep()
        ))));
        assert!(!has_a_part_named_appdata(Path::new(&format!(
            "{0}x{0}AppData2{0}y",
            sep()
        ))));
        assert!(!has_a_part_named_appdata(Path::new(&format!(
            "{0}x{0}MyAppData",
            sep()
        ))));
        // The two together, and through the check: the warning, once.
        assert!(profile_by_appdata(&alice));
        let appdata = Places {
            by_appdata: true,
            ..Places::default()
        };
        let r = check_list_with(&[t(&alice)], &[], &appdata).unwrap();
        assert_eq!(
            r.warnings.iter().filter(|w| w.kind == "profile").count(),
            1,
            "{:?}",
            r.warnings
        );
        // A place with no such rule gives none.
        let r = check(&[t(&alice)]).unwrap();
        assert!(r.warnings.iter().all(|w| w.kind != "profile"));
    }

    /// `profile`, as other systems tell it: the entry is or holds the home folder of
    /// the server's account.
    #[test]
    fn a_home_folder_is_found_by_its_place() {
        let s = Scratch::new("check-home");
        let home = s.dir("home/ana");
        let other = s.dir("home/bob");
        assert!(profile_by_home(&home, Some(&home)), "is");
        assert!(profile_by_home(&s.0.join("home"), Some(&home)), "holds");
        assert!(profile_by_home(&s.0, Some(&home)), "holds, higher up");
        assert!(!profile_by_home(&other, Some(&home)), "beside");
        assert!(
            !profile_by_home(&home.join("projects"), Some(&home)),
            "inside it"
        );
        assert!(!profile_by_home(&home, None));
        let places = Places {
            home: Some(home.clone()),
            homes: vec![s.0.join("home")],
            ..Places::default()
        };
        // Through the check: the home folder, and the folder that holds the homes.
        for entry in [&home, &s.0.join("home")] {
            let r = check_list_with(&[t(entry)], &[], &places).unwrap();
            assert_eq!(
                r.warnings.iter().filter(|w| w.kind == "profile").count(),
                1,
                "{:?}",
                r.warnings
            );
        }
        let r = check_list_with(&[t(&other)], &[], &places).unwrap();
        assert!(r.warnings.iter().all(|w| w.kind != "profile"));
    }

    /// At most one warning of each kind per entry.
    #[test]
    fn at_most_one_warning_of_each_kind_per_entry() {
        let s = Scratch::new("check-once");
        let x = s.dir("x/AppData");
        let places = Places {
            system: vec![s.0.join("x"), s.0.join("x").join("AppData")],
            home: Some(s.0.join("x")),
            by_appdata: true,
            ..Places::default()
        };
        let r = check_list_with(&[t(&x)], &[], &places).unwrap();
        let mut kinds: Vec<&str> = r.warnings.iter().map(|w| w.kind).collect();
        let before = kinds.len();
        kinds.sort_unstable();
        kinds.dedup();
        assert_eq!(before, kinds.len(), "{:?}", r.warnings);
        assert!(r.warnings.iter().any(|w| w.kind == "system"));
    }

    // ── a typed network drive letter, and a real path that names no drive ──

    /// A typed path on a network drive letter, or on a share, is "on another
    /// computer" by its text; one on a local letter is not. (Letters are given: this
    /// test makes no network drive.)
    #[test]
    fn a_typed_path_on_a_network_drive_or_a_share_is_on_another_computer() {
        let net = |c: char| c.eq_ignore_ascii_case(&'z');
        if cfg!(windows) {
            for typed in [r"Z:\x", r"z:\x\y", r"\\srv\share\x", "//srv/share/x"] {
                assert!(on_another_computer(Path::new(typed), &net), "{typed}");
            }
            for typed in [r"C:\x", r"c:\", r"x\y", "relative"] {
                assert!(!on_another_computer(Path::new(typed), &net), "{typed}");
            }
        } else {
            assert!(!on_another_computer(Path::new("/x/y"), &net));
        }
    }

    /// A real path that has no drive letter (a volume) is refused with words that
    /// say so; the text rule finds it.
    #[cfg(windows)]
    #[test]
    fn a_real_path_without_a_drive_letter_cannot_be_allowed() {
        let volume = r"\\?\Volume{12345678-1234-1234-1234-123456789012}\x";
        let problem = text_problem(volume).expect("a volume path is a problem");
        assert_eq!(problem, TextProblem::Device);
        let words = real_path_words(problem);
        assert!(
            words.contains("drive letter") && words.contains("cannot be allowed"),
            "{words}"
        );
        assert!(text_problem(r"C:\x\y").is_none());
        assert!(text_problem(r"\\srv\share\x").is_none());
    }

    // ── 4. save writes only what was checked ──

    /// `save` refuses, and writes nothing, when its own check does not give back the
    /// entries it was given, in the same order and the same text: another order, a
    /// spelling that is not the real path, an entry that would be dropped.
    #[test]
    fn save_writes_only_what_check_answered() {
        let s = Scratch::new("save-exact");
        let file = list_file(&s);
        let (a, b, inner) = (s.dir("a"), s.dir("b"), s.dir("a/inner"));
        let right = vec![t(&a), t(&b)];
        for bad in [
            vec![t(&b), t(&a)],
            vec![format!("{}{}", t(&a), sep()), t(&b)],
            vec![t(&a), t(&b), t(&inner)],
            vec![t(&a), t(&a), t(&b)],
        ] {
            assert_eq!(
                save(&file, &bad, &[]).unwrap_err(),
                SaveError::NotAsChecked,
                "{bad:?}"
            );
            assert!(!file.exists(), "nothing was written for {bad:?}");
        }
        if cfg!(windows) {
            let upper = vec![t(&a).to_uppercase(), t(&b)];
            if upper != right {
                assert_eq!(
                    save(&file, &upper, &[]).unwrap_err(),
                    SaveError::NotAsChecked
                );
                assert!(!file.exists());
            }
        }
        // The answer of check is exactly what save takes, and the empty list too.
        let checked = check_list(&[t(&b), t(&a)], &[]).unwrap();
        assert_eq!(checked.folders, right);
        save(&file, &checked.folders, &[]).unwrap();
        assert!(matches!(read_file_state(&file), FileState::List(l) if l == right));
        save(&file, &[], &[]).unwrap();
        assert!(matches!(read_file_state(&file), FileState::List(l) if l.is_empty()));
    }

    /// A folder swapped for a link (or a junction) between the check and the save is
    /// not written: the save's own check no longer gives what was confirmed. The old
    /// file stays as it was.
    #[test]
    fn a_folder_swapped_for_a_link_between_check_and_save_is_not_written() {
        let s = Scratch::new("save-swap");
        let file = list_file(&s);
        let data = s.dir("data");
        let other = s.dir("other");
        let keep = s.dir("keep");
        save(&file, &[t(&keep)], &[]).unwrap();
        let before = fs::read(&file).unwrap();
        let confirmed = check_list(&[t(&data)], &[]).unwrap();
        assert_eq!(confirmed.folders, [t(&data)]);
        fs::remove_dir(&data).unwrap();
        if !make_link(&other, &data) {
            note("this system will not make a link or junction here");
            return;
        }
        assert_eq!(
            save(&file, &confirmed.folders, &[]).unwrap_err(),
            SaveError::NotAsChecked
        );
        assert_eq!(fs::read(&file).unwrap(), before, "the file is as it was");
        assert_eq!(
            NOT_AS_CHECKED,
            "The folders are not as they were checked. Check the list again."
        );
    }

    // ── 6. a start whose list holds one of the server's own places says so ──

    /// Each running folder that is or holds a protected place gets a warning line
    /// that names the folder and what it holds, and says what to do; the status marks
    /// it (`holds`).
    #[test]
    fn a_running_folder_that_holds_a_protected_place_is_named() {
        let s = Scratch::new("holds");
        let (protected, prog_dir, cfg_dir) = protected_set(&s);
        let beside = s.dir("beside");
        let facts = StartFacts {
            source: Source::Dashboard,
            config_list: vec![],
            file_at_start: FileState::Missing,
            running: vec![t(&prog_dir), t(&cfg_dir), t(&beside), t(&s.0)],
            left_out: vec![],
        };
        let lines = facts.holds_warnings(&protected);
        assert_eq!(lines.len(), 3, "{lines:#?}");
        assert!(lines[0].contains("program"), "{}", lines[0]);
        assert!(lines[1].contains("config"), "{}", lines[1]);
        assert!(
            lines[2].contains("program"),
            "the whole folder holds the program first: {}",
            lines[2]
        );
        for line in &lines {
            assert!(line.contains("Take it out of the list"), "{line}");
            assert!(line.contains("starts all the same"), "{line}");
        }
        assert!(!lines
            .iter()
            .any(|l| l.contains(&format!("{:?}", t(&beside)))));
        // A folder name with a line break cannot make a line of its own.
        let odd = StartFacts {
            running: vec![t(&cfg_dir).replace("cfg", "c\nfg")],
            ..facts.clone()
        };
        assert!(odd
            .holds_warnings(&protected)
            .iter()
            .all(|l| !l.contains('\n')));
    }

    /// `GET /admin/folders` marks each running entry: `holds` is null, `program`,
    /// `config` or `settings`.
    #[test]
    fn the_status_marks_a_running_folder_that_holds_a_protected_place() {
        let s = Scratch::new("holds-status");
        let a = s.dir("a");
        let cfg = s.file("surgicalfs.toml", &config_text(&[&a]));
        let exe = dunce::canonicalize(std::env::current_exe().unwrap()).unwrap();
        let facts = StartFacts {
            source: Source::Dashboard,
            config_list: vec![],
            file_at_start: FileState::Missing,
            running: vec![t(&a), t(&s.0), t(exe.parent().unwrap())],
            left_out: vec![],
        };
        let v = status_json(&facts, Some(&list_file(&s)), Some(&cfg));
        let holds: Vec<&Value> = v["running"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| &r["holds"])
            .collect();
        assert_eq!(holds, [&Value::Null, &json!("config"), &json!("program")]);
    }

    // ── 7. smaller ──

    /// The listing reads exactly the path it judged, and refuses a part that holds a
    /// colon (a hidden stream, or a drive-relative name) where Windows reads it so.
    #[test]
    fn a_listing_path_with_a_colon_in_a_part_is_refused() {
        let s = Scratch::new("list-colon");
        let here = t(&s.0);
        if cfg!(windows) {
            for p in [
                format!(r"{here}\x:stream"),
                format!(r"{here}\d:rel"),
                format!(r"{here}\x\y:stream"),
                format!(r"{here}\x:"),
            ] {
                let why = list(Some(&p)).unwrap_err();
                assert!(why.contains("colon"), "{p}: {why}");
            }
        } else {
            // Elsewhere a colon is an ordinary character in a name.
            fs::create_dir_all(s.0.join("a:b")).unwrap();
            assert!(list(Some(&t(&s.0.join("a:b")))).is_ok());
        }
        // The listed path is the text that was judged, as it is.
        let l = list(Some(&here)).unwrap();
        assert_eq!(l.path, Some(here));
    }

    /// A path on a network drive letter is refused as a path on another computer is.
    #[test]
    fn a_listing_path_on_a_network_drive_is_refused() {
        let net = |c: char| c.eq_ignore_ascii_case(&'z');
        if cfg!(windows) {
            let why = listable_with(r"Z:\x", &net).unwrap_err();
            assert!(why.contains("another computer"), "{why}");
            assert!(listable_with(r"z:\", &net).is_err());
            assert!(listable_with(r"C:\x", &net).is_ok());
        } else {
            assert!(listable_with("/x", &net).is_ok());
        }
    }

    /// Only an ordinary file is read: a folder, a link or anything else at the file's
    /// name is "cannot be read" at once (no tries), and the config's list is not used.
    #[test]
    fn only_an_ordinary_file_is_read() {
        let s = Scratch::new("kind");
        let file = s.file("list.json", r#"{"version":1,"allowed_directories":[]}"#);
        assert!(not_an_ordinary_file(&file).is_none());
        assert!(
            not_an_ordinary_file(&s.0.join("nowhere.json")).is_none(),
            "missing is no kind"
        );
        let folder = s.dir("a-folder");
        let why = not_an_ordinary_file(&folder).unwrap();
        assert!(why.contains("ordinary file"), "{why}");
        let started = std::time::Instant::now();
        assert!(is_unreadable(&read_file_state(&folder)));
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "no tries for a kind that will not change: {:?}",
            started.elapsed()
        );
        // A link at the file's name.
        let link = s.0.join("linked.json");
        if make_link(&folder, &link) {
            assert!(not_an_ordinary_file(&link).is_some());
            assert!(is_unreadable(&read_file_state(&link)));
        }
        // And through settle: the config's list is not used.
        let f = settle(false, &[t(&s.dir("c"))], Some(&folder));
        assert!(f.started_unreadable());
        assert!(f.running.is_empty());
    }

    /// A start with a damaged file says how to get out without a dashboard: over
    /// stdio there is none.
    #[test]
    fn the_log_of_a_damaged_file_names_the_way_out_without_a_dashboard() {
        let facts = StartFacts {
            source: Source::Dashboard,
            config_list: vec![],
            file_at_start: FileState::Unreadable("x".to_string()),
            running: vec![],
            left_out: vec![],
        };
        let file = Path::new("cfg").join("surgicalfs.toml.folders.json");
        let stdio = facts.unreadable_words(Some(&file), true);
        assert!(
            stdio.contains("no dashboard")
                && stdio.contains("over HTTP")
                && stdio.contains("delete"),
            "{stdio}"
        );
        assert!(stdio.contains("surgicalfs.toml.folders.json"), "{stdio}");
        let http = facts.unreadable_words(Some(&file), false);
        assert!(
            http.contains("delete") && http.contains("surgicalfs.toml.folders.json"),
            "{http}"
        );
        assert!(http.contains("NO allowed folder"), "{http}");
    }

    // ═══ 0.7.3, part B, the last round ═════════════════════════════════════════

    /// `%SystemRoot%\System32\<name>` (Windows): a tool is never run by bare name.
    #[cfg(windows)]
    fn system_tool(name: &str) -> Option<PathBuf> {
        std::env::var_os("SystemRoot").map(|root| PathBuf::from(root).join("System32").join(name))
    }

    /// A link to a FILE at `link`: false where the system will not make one.
    fn make_file_link(target: &Path, link: &Path) -> bool {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, link).is_ok()
        }
        #[cfg(windows)]
        {
            std::os::windows::fs::symlink_file(target, link).is_ok()
        }
    }

    /// An absolute path that need not exist, for a walk whose look at the parts is a
    /// stand-in.
    fn stand_in_path(parts: &[&str]) -> PathBuf {
        let mut path = PathBuf::from(if cfg!(windows) { r"C:\" } else { "/" });
        for part in parts {
            path.push(part);
        }
        path
    }

    /// The last name of a path, as text.
    fn last_name(p: &Path) -> String {
        p.file_name().unwrap().to_string_lossy().into_owned()
    }

    // ── 1. a part that cannot be looked at stops the walk ──

    /// The look at one part answers "access refused" (a stand-in; every system): the
    /// walk stops there and looks at nothing after it. "Nothing is there" is no such
    /// stop, and a link read before the part is followed first.
    #[test]
    fn a_part_that_cannot_be_looked_at_stops_the_walk() {
        let path = stand_in_path(&["one", "two", "three", "four"]);
        let looked = std::cell::RefCell::new(Vec::<String>::new());
        let blind_at_two = |p: &Path| {
            let name = last_name(p);
            looked.borrow_mut().push(name.clone());
            if name == "two" {
                Seen::Blind
            } else {
                Seen::Plain
            }
        };
        assert_eq!(
            walk_looking(&path, &|_| false, &blind_at_two),
            Walk::CannotLook
        );
        assert_eq!(
            *looked.borrow(),
            ["one", "two"],
            "nothing after that part is looked at"
        );

        // "Not found" lets the walk go on, as before: the caller says "not found".
        looked.borrow_mut().clear();
        let missing_at_two = |p: &Path| {
            let name = last_name(p);
            looked.borrow_mut().push(name.clone());
            if name == "two" {
                Seen::Missing
            } else {
                Seen::Plain
            }
        };
        assert_eq!(
            walk_looking(&path, &|_| false, &missing_at_two),
            Walk::Path {
                path: path.clone(),
                links: 0
            }
        );
        assert_eq!(*looked.borrow(), ["one", "two", "three", "four"]);

        // A link on the way is followed first; the part that cannot be looked at
        // under its target still stops the walk.
        let real = stand_in_path(&["real"]);
        let link_then_blind = |p: &Path| match last_name(p).as_str() {
            "one" => Seen::Link(real.clone()),
            "two" => Seen::Blind,
            _ => Seen::Plain,
        };
        assert_eq!(
            walk_looking(&path, &|_| false, &link_then_blind),
            Walk::CannotLook
        );
        // A link that cannot be read stays what it was.
        let unreadable = |p: &Path| {
            if last_name(p) == "two" {
                Seen::LinkUnreadable
            } else {
                Seen::Plain
            }
        };
        assert!(matches!(
            walk_looking(&path, &|_| false, &unreadable),
            Walk::CannotFollow(why) if why.contains("cannot be read")
        ));
    }

    /// The real look: a part that is not there, and one under a file, are "nothing is
    /// there" (the system's own "not found" answers); a file is plain; and a path
    /// through a file is still told "not found" by `check`, as before.
    #[test]
    fn the_real_look_tells_nothing_there_from_what_cannot_be_seen() {
        let s = Scratch::new("look");
        let file = s.file("f.txt", "x");
        assert!(matches!(look_at_part(&file), Seen::Plain));
        assert!(matches!(look_at_part(&s.0.join("nowhere")), Seen::Missing));
        assert!(matches!(look_at_part(&file.join("under")), Seen::Missing));
        assert_eq!(
            walk(&file.join("under")),
            Walk::Path {
                path: file.join("under"),
                links: 0
            }
        );
        let why = check(&[t(&file.join("under"))]).unwrap_err();
        assert!(why.0.contains("not found"), "{}", why.0);
        assert_eq!(
            LeftOutReason::CannotBeLookedAt.as_str(),
            "cannot be looked at"
        );
    }

    /// Gives back, when it is dropped, the rights a test took away (Windows): the
    /// last change first. Every change is written down BEFORE it is made, so that a
    /// half-made change is given back too, also when the test fails.
    #[cfg(windows)]
    struct RightsBack {
        sid: String,
        /// The path, and whether it is a link (`/L`: the link itself).
        changes: Vec<(PathBuf, bool)>,
    }

    #[cfg(windows)]
    impl RightsBack {
        /// `icacls <path> /deny *<own SID>:(<right>)`; false when it could not be done.
        fn deny(&mut self, path: &Path, right: &str, link: bool) -> bool {
            self.changes.push((path.to_path_buf(), link));
            let Some(icacls) = system_tool("icacls.exe") else {
                return false;
            };
            let mut command = std::process::Command::new(icacls);
            command
                .arg(path)
                .arg("/deny")
                .arg(format!("*{}:({right})", self.sid));
            if link {
                command.arg("/L");
            }
            command.output().is_ok_and(|o| o.status.success())
        }
    }

    #[cfg(windows)]
    impl Drop for RightsBack {
        fn drop(&mut self) {
            let Some(icacls) = system_tool("icacls.exe") else {
                return;
            };
            for (path, link) in self.changes.iter().rev() {
                let mut command = std::process::Command::new(&icacls);
                command
                    .arg(path)
                    .arg("/remove:d")
                    .arg(format!("*{}", self.sid));
                if *link {
                    command.arg("/L");
                }
                let _ = command.output();
            }
        }
    }

    /// Windows, the real thing: a link that the server's account is not allowed to look
    /// at (its own right to read the link's attributes taken away, and the folder's
    /// right to list) is not seen by a look at the part, and the next step used to follow
    /// whatever was there. Now `check`, the listing and the start-up look all refuse, and
    /// nothing is followed. The rights are given back in every case. Skipped (with a
    /// note) where `icacls` cannot be run or the system does not take the right away.
    #[cfg(windows)]
    #[test]
    fn a_link_the_server_cannot_look_at_is_refused_and_nothing_is_followed() {
        let s = Scratch::new("blind");
        let folder = s.dir("p");
        let real = s.dir("real");
        s.dir("real/inner");
        let Some(sid) = crate::state::current_user_sid() else {
            note("this account's SID could not be found: the right was not taken away");
            return;
        };
        let mut links = Vec::new();
        // One that leads to a share of this very computer that does not exist (what a
        // walk that followed it would open), and one that leads to a local folder.
        let remote = folder.join("remote");
        if make_link_to_text(r"\\127.0.0.1\sfs-no-such-share\x", &remote) {
            links.push(remote);
        }
        let local = folder.join("local");
        if make_link(&real, &local) {
            links.push(local);
        }
        if links.is_empty() {
            note("this system will not make a link or junction here");
            return;
        }
        // Declared AFTER the scratch folder, so that the rights are back before it is
        // removed.
        let mut back = RightsBack {
            sid,
            changes: Vec::new(),
        };
        let all_denied =
            links.iter().all(|l| back.deny(l, "RA", true)) && back.deny(&folder, "RD", false);
        let looked_at_still = links.iter().any(|l| {
            fs::symlink_metadata(l)
                .err()
                .is_none_or(|e| e.kind() != io::ErrorKind::PermissionDenied)
        });
        if !all_denied || looked_at_still {
            note("icacls could not take the right away here (or the system does not hold the account to it)");
            return;
        }
        let sentence = "A part of this path cannot be looked at by the server.";
        for link in &links {
            for through in [link.clone(), link.join("deeper")] {
                assert_eq!(walk(&through), Walk::CannotLook, "{through:?}");
                let why = check_list(&[t(&through)], &[]).unwrap_err();
                assert_eq!(why.0, format!("{}: {sentence}", t(&through)));
                // Not "not found": nothing was opened through it. Not "another
                // computer" either: where it leads was not read.
                assert!(
                    !why.0.contains("not found") && !why.0.contains("another computer"),
                    "{}",
                    why.0
                );
                // A list with it is refused as a whole.
                let ok = s.dir("ok");
                let why = check_list(&[t(&ok), t(&through)], &[]).unwrap_err();
                assert!(why.0.contains(sentence), "{}", why.0);
                // The listing says the same, and lists nothing.
                assert_eq!(list(Some(&t(&through))).unwrap_err(), sentence);
            }
            // The start-up look leaves the entry out for that reason, never "not found".
            assert_eq!(
                look_again(&t(link)),
                Err(LeftOutReason::CannotBeLookedAt),
                "{link:?}"
            );
        }
        // Given back: the links can be looked at again and the folder can be removed.
        drop(back);
        for link in &links {
            assert!(fs::symlink_metadata(link).is_ok(), "{link:?}");
            assert!(matches!(
                walk(link),
                Walk::Leaves { .. } | Walk::Path { .. }
            ));
        }
    }

    /// Unix, the real thing: a folder the account may not search stops the walk
    /// (skipped where the account can search it anyway, as a superuser can).
    #[cfg(unix)]
    #[test]
    fn a_folder_that_cannot_be_searched_stops_the_walk() {
        use std::os::unix::fs::PermissionsExt as _;
        struct Reopened(PathBuf);
        impl Drop for Reopened {
            fn drop(&mut self) {
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
            }
        }
        let s = Scratch::new("blind-unix");
        let shut = s.dir("shut");
        let inner = s.dir("shut/inner");
        let _reopened = Reopened(shut.clone());
        fs::set_permissions(&shut, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::symlink_metadata(&inner).is_ok() {
            note("this account can search a folder with no rights (a superuser)");
            return;
        }
        assert_eq!(walk(&inner), Walk::CannotLook);
        let why = check_list(&[t(&inner)], &[]).unwrap_err();
        assert!(why.0.contains("cannot be looked at"), "{}", why.0);
        assert_eq!(list(Some(&t(&inner))).unwrap_err(), CANNOT_LOOK);
        assert_eq!(look_again(&t(&inner)), Err(LeftOutReason::CannotBeLookedAt));
    }

    // ── 2. the folder the settings files are really kept in ──

    /// A config file reached through a link in another folder: the settings files lie
    /// beside the LINK, and that folder is protected as well as the real file's own.
    /// `GET /admin/folders` names both under `protected`. Skipped where the system will
    /// not make a file link.
    #[test]
    fn the_folder_the_settings_files_lie_in_is_protected_for_a_config_reached_by_a_link() {
        let s = Scratch::new("cfg-by-link");
        let real_dir = s.dir("cfgreal");
        let link_dir = s.dir("cfglink");
        let beside = s.dir("beside");
        let real_cfg = s.file("cfgreal/surgicalfs.toml", &config_text(&[&beside]));
        let link_cfg = link_dir.join("link.toml");
        if !make_file_link(&real_cfg, &link_cfg) {
            note("this system will not make a link to a file here");
            return;
        }
        let places = protected_places(Some(&link_cfg));
        let settings: Vec<&PathBuf> = places
            .iter()
            .filter(|p| p.what == What::Settings)
            .map(|p| &p.path)
            .collect();
        assert_eq!(settings, [&real_dir, &link_dir]);
        assert_eq!(
            places.len(),
            4,
            "the program, the config, two settings places"
        );
        assert_eq!(
            places.iter().find(|p| p.what == What::Config).unwrap().path,
            real_cfg,
            "the config is the real file"
        );
        // Both folders are refused: the real file's own folder, which holds the config
        // file, and the folder the settings files lie in, which is the link's (the
        // protected places are named in this order); one beside them is not.
        let why = check_list(&[t(&real_dir)], &places).unwrap_err();
        assert!(why.0.contains("config file"), "{}", why.0);
        let why = check_list(&[t(&link_dir)], &places).unwrap_err();
        assert!(why.0.contains("settings files"), "{}", why.0);
        assert!(
            check_list(&[t(&link_dir)], &places[..3]).is_ok(),
            "without the settings place of the link's folder it was allowed"
        );
        assert!(check_list(&[t(&beside)], &places).is_ok());
        // What `GET /admin/folders` says.
        let facts = StartFacts::config_only(&[t(&beside)]);
        let v = status_json(&facts, None, Some(&link_cfg));
        let named: Vec<(&str, &str)> = v["protected"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| (p["what"].as_str().unwrap(), p["path"].as_str().unwrap()))
            .collect();
        assert!(
            named.contains(&("settings", t(&link_dir).as_str())),
            "{named:?}"
        );
        assert!(
            named.contains(&("settings", t(&real_dir).as_str())),
            "{named:?}"
        );
        // A config path that is no link keeps one settings place, as before.
        let plain = s.file("beside/plain.toml", "");
        let one: Vec<_> = protected_places(Some(&plain))
            .into_iter()
            .filter(|p| p.what == What::Settings)
            .collect();
        assert_eq!(one.len(), 1);
        // The same folder named twice is one place, however it is spelled.
        let twice = protected_from(
            None,
            None,
            &[s.0.clone(), PathBuf::from(t(&s.0).to_uppercase())],
        );
        assert_eq!(twice.len(), if cfg!(windows) { 1 } else { 2 });
    }

    /// A config path with no folder part has its settings files in the current folder:
    /// that folder is the place, not a path that cannot be looked up.
    #[test]
    fn a_config_path_with_no_folder_part_is_protected_in_the_current_folder() {
        let here = dunce::canonicalize(".").unwrap();
        let places = protected_places(Some(Path::new("sfs-no-folder-part.toml")));
        let settings: Vec<&PathBuf> = places
            .iter()
            .filter(|p| p.what == What::Settings)
            .map(|p| &p.path)
            .collect();
        assert_eq!(settings, [&here]);
    }

    // ── 4. link targets in Windows' own forms ──

    /// The pure rule, on every system (the Windows forms as text): what a target is.
    #[test]
    fn a_link_target_is_told_by_its_text() {
        let volume = r"Volume{ffe9945d-1be2-488d-9cd8-f17dee17ebf7}\";
        // A disk mounted in a folder, in either spelling, any case, under either root.
        for text in [
            format!(r"\??\{volume}"),
            format!(r"\\?\{volume}"),
            format!(r"\??\{}", volume.to_uppercase()),
            format!(r"\\?\{}x\y", volume.to_lowercase()),
            format!(r"\GLOBAL??\{volume}"),
            format!(r"\global??\{volume}"),
            format!(r"\DosDevices\{volume}"),
        ] {
            assert_eq!(target_form(&text), TargetForm::MountedDisk, "{text}");
        }
        // A drive: the path it names.
        for (text, path) in [
            (r"\??\C:\x", r"C:\x"),
            (r"\GLOBAL??\c:\data\y", r"c:\data\y"),
            (r"\DosDevices\D:\a\b", r"D:\a\b"),
            (r"\dosdevices\d:\a", r"d:\a"),
            (r"\??\C:", "C:"),
        ] {
            assert_eq!(
                target_form(text),
                TargetForm::Ordinary(path.to_string()),
                "{text}"
            );
        }
        // The network, in the system's own forms.
        for (text, shown) in [
            (r"\??\UNC\h\s\x", r"\\h\s\x"),
            (r"\GLOBAL??\unc\h\s", r"\\h\s"),
            (r"\DosDevices\UNC\h\s", r"\\h\s"),
            (r"\Device\Mup\h\s\x", r"\Device\Mup\h\s\x"),
            (r"\device\mup\h\s", r"\device\mup\h\s"),
            (
                r"\Device\LanmanRedirector\;Z:0\h\s",
                r"\Device\LanmanRedirector\;Z:0\h\s",
            ),
        ] {
            assert_eq!(
                target_form(text),
                TargetForm::Network(shown.to_string()),
                "{text}"
            );
        }
        // A root with no drive, and another form of the system's own: not followed.
        for text in [
            r"\Users\x",
            r"\",
            "/x",
            r"\Device\HarddiskVolume3\x",
            r"\Device\Mup",
            r"\??\GLOBALROOT\Device\Null",
            r"\??\pipe\x",
        ] {
            assert_eq!(target_form(text), TargetForm::Unfollowed, "{text}");
        }
        // Everything else is an ordinary path, left to the text rule.
        for text in [
            r"C:\x\y",
            r"..\x",
            "sub",
            "",
            "C:x",
            r"\\host\share\x",
            "//host/share",
            r"\\?\C:\x",
            r"\\?\UNC\h\s",
            r"\\.\pipe\x",
            "\u{e9}\u{301}",
        ] {
            assert_eq!(
                target_form(text),
                TargetForm::Ordinary(text.to_string()),
                "{text}"
            );
        }
    }

    /// The walk over each form (a stand-in for the look at the part; on Windows the
    /// forms are Windows', elsewhere every target is an ordinary path).
    #[test]
    fn the_walk_sorts_link_targets_by_their_form() {
        let at = stand_in_path(&["lnk", "rest"]);
        let net = |c: char| c.eq_ignore_ascii_case(&'z');
        let walk_link = |target: &str| {
            let look = |p: &Path| {
                if last_name(p) == "lnk" {
                    Seen::Link(PathBuf::from(target))
                } else {
                    Seen::Plain
                }
            };
            walk_looking(&at, &net, &look)
        };
        if cfg!(windows) {
            // A disk mounted in a folder is a folder: passed through under its own name
            // and not counted as a link.
            let volume = r"Volume{ffe9945d-1be2-488d-9cd8-f17dee17ebf7}\";
            for target in [
                format!(r"\??\{volume}"),
                format!(r"\\?\{volume}"),
                format!(r"\GLOBAL??\{volume}"),
            ] {
                assert_eq!(
                    walk_link(&target),
                    Walk::Path {
                        path: at.clone(),
                        links: 0
                    },
                    "{target}"
                );
            }
            // A drive is followed, as that drive's path.
            for target in [r"\??\D:\data", r"\GLOBAL??\D:\data", r"\DosDevices\d:\data"] {
                assert_eq!(
                    walk_link(target),
                    Walk::Path {
                        path: PathBuf::from(r"D:\data\rest"),
                        links: 1
                    },
                    "{target}"
                );
            }
            // The network leaves the computer; so does a network drive letter.
            assert_eq!(
                walk_link(r"\??\UNC\host\share\x"),
                Walk::Leaves {
                    target: r"\\host\share\x".to_string()
                }
            );
            for target in [
                r"\GLOBAL??\UNC\host\share",
                r"\DosDevices\UNC\host\share",
                r"\Device\Mup\host\share",
                r"\Device\LanmanRedirector\;Z:0\host\share",
                r"\\host\share\x",
                r"\??\Z:\x",
                r"Z:\x",
                r"\??\GLOBALROOT\Device\Null",
            ] {
                assert!(matches!(walk_link(target), Walk::Leaves { .. }), "{target}");
            }
            // A root with no drive and another system form are not followed, and say so,
            // with the target (cleaned) and what to do.
            for target in [r"\Users\x", r"\Device\HarddiskVolume3\x", "/x", r"\", "C:x"] {
                match walk_link(target) {
                    Walk::CannotFollow(why) => assert_eq!(
                        why,
                        format!(
                            "This link is written in a form the server does not follow \
                             ({target}). If you mean the folder it leads to, add that folder \
                             by its own path."
                        )
                    ),
                    other => panic!("{target}: {other:?}"),
                }
            }
        } else {
            // Elsewhere a backslash is part of a name and nothing is told by its form.
            assert!(matches!(
                walk_link(r"\Users\x"),
                Walk::Path { links: 1, .. }
            ));
            assert!(matches!(walk_link("C:x"), Walk::Path { links: 1, .. }));
        }
    }

    /// Windows: a disk mounted in a folder (a junction to a volume's own name, made
    /// here to the test's own folder, written by the name of its disk) is a folder of this
    /// computer: `check` accepts a folder reached through it (with the warning that says
    /// where it really is), the listing shows it as a folder, and lists through it. Skipped
    /// where the junction cannot be made.
    #[cfg(windows)]
    #[test]
    fn a_disk_mounted_in_a_folder_is_a_folder_of_this_computer() {
        /// Removes the junction (only the junction: `remove_dir` never goes into what a
        /// junction leads to) when it is dropped.
        struct JunctionGone(PathBuf);
        impl Drop for JunctionGone {
            fn drop(&mut self) {
                let _ = fs::remove_dir(&self.0);
            }
        }
        let s = Scratch::new("mounted");
        let inner = s.dir("inner/deep");
        let text = t(&dunce::canonicalize(&s.0).unwrap());
        if text.as_bytes().get(1) != Some(&b':') || text.as_bytes().get(2) != Some(&b'\\') {
            note("the test's folder has no drive letter");
            return;
        }
        let (drive, rest) = text.split_at(3);
        let (Some(mountvol), Some(cmd)) = (system_tool("mountvol.exe"), system_tool("cmd.exe"))
        else {
            note("SystemRoot is not set");
            return;
        };
        let volume = std::process::Command::new(mountvol)
            .arg(drive)
            .arg("/L")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|v| v.to_ascii_lowercase().starts_with(r"\\?\volume{"));
        let Some(volume) = volume else {
            note("no volume name was given for the disk");
            return;
        };
        // The junction leads to THIS TEST'S OWN folder, written by the disk's own name,
        // and never to the top of the disk. A junction that is left behind (the test
        // killed half-way) then leads only into the test's own files. Some tools take a
        // junction with a volume's name for an ordinary folder: told to delete the
        // folder it lies in, they would go through everything it leads to.
        let own = format!("{volume}{rest}\\inner");
        let junction = s.0.join("disk");
        let _gone = JunctionGone(junction.clone());
        let made = std::process::Command::new(cmd)
            .args(["/C", "mklink", "/J"])
            .arg(&junction)
            .arg(&own)
            .output()
            .is_ok_and(|o| o.status.success());
        if !made {
            note("this system will not make a junction to a volume here");
            return;
        }
        let target = fs::read_link(&junction).unwrap();
        assert!(
            matches!(
                where_it_leads(&target.to_string_lossy(), &|_| false),
                Leads::MountedDisk
            ),
            "{target:?}"
        );
        let through = junction.join("deep");
        // The walk passes through it as through a folder.
        assert_eq!(
            walk(&through),
            Walk::Path {
                path: through.clone(),
                links: 0
            }
        );
        // `check` accepts the folder; its real path is where it really is.
        let r = check(&[t(&through)]).unwrap();
        assert_eq!(r.folders, [t(&inner)]);
        assert!(
            r.warnings
                .iter()
                .any(|w| w.kind == "link" && w.from.as_deref() == Some(t(&through).as_str())),
            "{:?}",
            r.warnings
        );
        // The listing shows the junction as a folder, and lists through it.
        let l = list(Some(&t(&s.0))).unwrap();
        let shown = l.folders.iter().find(|f| f.name == "disk").unwrap();
        assert!(!shown.link && !shown.leaves && !shown.can_add, "{shown:?}");
        assert_eq!(shown.target, None);
        let l = list(Some(&t(&junction))).unwrap();
        assert_eq!(names(&l), ["deep"]);
        assert_eq!(l.unreadable, None);
        // A link that does lead somewhere else is still a link.
        let lnk = s.0.join("lnk");
        if make_link(&inner, &lnk) {
            let l = list(Some(&t(&s.0))).unwrap();
            let shown = l.folders.iter().find(|f| f.name == "lnk").unwrap();
            assert!(shown.link && shown.can_add && !shown.leaves, "{shown:?}");
            fs::remove_dir(&lnk).unwrap();
        }
    }

    /// Windows: the listing says, link by link, whether "Add the folder this leads to" is
    /// offered: only for a link the walk follows on this computer. A link to another
    /// computer (a share of this computer's own) says it leaves, and one written in a form
    /// that is not followed says neither and is refused by `check` with words that name
    /// the way out. Skipped where the system will not make such a link.
    #[cfg(windows)]
    #[test]
    fn the_listing_offers_only_the_link_the_walk_follows() {
        let s = Scratch::new("can-add");
        let real = s.dir("real");
        let (stays, away, unfollowed) =
            (s.0.join("stays"), s.0.join("away"), s.0.join("unfollowed"));
        if !make_link(&real, &stays)
            || !make_link_to_text(r"\\127.0.0.1\sfs-no-such-share\x", &away)
            || !make_link_to_text(r"\Users\x", &unfollowed)
        {
            note("this system will not make these links here");
            return;
        }
        let l = list(Some(&t(&s.0))).unwrap();
        let by = |name: &str| l.folders.iter().find(|f| f.name == name).unwrap().clone();
        let (a, b, c, d) = (by("stays"), by("away"), by("unfollowed"), by("real"));
        assert_eq!((a.link, a.leaves, a.can_add), (true, false, true), "{a:?}");
        assert_eq!((b.link, b.leaves, b.can_add), (true, true, false), "{b:?}");
        assert_eq!((c.link, c.leaves, c.can_add), (true, false, false), "{c:?}");
        assert_eq!(c.target.as_deref(), Some(r"\Users\x"));
        assert_eq!((d.link, d.leaves, d.can_add), (false, false, false));
        let v = l.to_json();
        let json_of = |name: &str| {
            v["folders"]
                .as_array()
                .unwrap()
                .iter()
                .find(|f| f["name"] == name)
                .unwrap()
                .clone()
        };
        assert_eq!(json_of("stays")["can_add"], true);
        assert_eq!(json_of("away")["can_add"], false);
        assert_eq!(json_of("unfollowed")["can_add"], false);
        assert_eq!(json_of("real")["can_add"], false);
        let why = check_list(&[t(&unfollowed)], &[]).unwrap_err();
        assert!(
            why.0.contains("does not follow")
                && why.0.contains(r"\Users\x")
                && why.0.contains("add that folder by its own path"),
            "{}",
            why.0
        );
        let why = list(Some(&t(&unfollowed.join("deeper")))).unwrap_err();
        assert!(why.contains("link"), "{why}");
    }

    // ── 5. `check` refuses `.` and `..` parts ──

    /// An entry with a `.` or `..` part is refused from its text, with its own words;
    /// names that only look like them are not.
    #[test]
    fn check_refuses_dot_and_dot_dot_parts() {
        let s = Scratch::new("dots");
        let a = s.dir("a");
        s.dir("a..b");
        s.dir(".hidden");
        let mut refused = vec![
            format!("{}{}.", t(&a), sep()),
            format!("{}{}..{}a", t(&a), sep(), sep()),
            format!("{}{}.{}x", t(&s.0), sep(), sep()),
            format!("{}{}..", t(&a), sep()),
        ];
        if cfg!(windows) {
            refused.push(format!("{}/../a", t(&s.0)));
            refused.push(format!("{}\\.\\a", t(&s.0)));
        }
        for entry in &refused {
            let why = check(std::slice::from_ref(entry)).unwrap_err();
            assert_eq!(
                why.0,
                format!("{entry}: Write the path without \".\" and \"..\" parts."),
                "{entry}"
            );
        }
        // A list with one is refused as a whole.
        assert!(check(&[t(&a), refused[0].clone()]).is_err());
        // Names that only look like them are names.
        for name in ["a..b", ".hidden"] {
            let ok = s.0.join(name);
            assert_eq!(check(&[t(&ok)]).unwrap().folders, [t(&ok)], "{name}");
        }
        // The rule is one function, which the listing's refusal asks too.
        assert!(has_dot_part(&refused[1]) && !has_dot_part(&t(&a)));
    }

    // ── 6. the config file's size ──

    /// A config file over 1 MiB is "cannot be read now", with fixed words, without being
    /// read; one of exactly 1 MiB is read.
    #[test]
    fn a_config_file_over_one_mebibyte_is_not_read() {
        let s = Scratch::new("config-big");
        let a = s.dir("a");
        let limit = usize::try_from(MAX_CONFIG_BYTES).unwrap();
        let mut at_limit = config_text(&[&a]);
        let fill = limit - at_limit.len() - 1;
        at_limit.push_str(&"#".repeat(fill));
        at_limit.push('\n');
        assert_eq!(at_limit.len(), limit);
        let fits = s.file("fits.toml", &at_limit);
        let c = config_now(Some(&fits)).unwrap();
        assert!(c.readable && c.problem.is_none(), "{c:?}");
        assert_eq!(c.folders, [(t(&a), true)]);
        // One byte more: too large, with the fixed words, and no folders read.
        let too_big = s.file("big.toml", &format!("{at_limit}#"));
        let c = config_now(Some(&too_big)).unwrap();
        assert!(!c.readable && c.folders.is_empty());
        assert_eq!(c.problem.as_deref(), Some("the config file is too large"));
        let why = c.refusal().unwrap();
        assert!(why.contains("the config file is too large"), "{why}");
        assert!(why.contains("would not start"), "{why}");
        assert_eq!(c.to_json()["readable"], false);
    }
}
