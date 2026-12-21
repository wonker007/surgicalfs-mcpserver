//! The allowed folders in the dashboard (0.7.3, part B), with the real server: the
//! dashboard's list (`<config file name>.folders.json` next to the config file) takes
//! the place of that config file's list at the start, in either transport; a second
//! config file in the same folder has a list of its own; a list whose folders are all
//! gone, or that cannot be read, starts a server with NO folder, which serves its
//! control port and refuses every path (and never falls back to the config's list); a
//! saved list applies at the next start, and "back to the config file" brings the
//! config's list back, but only while the server would start from that config file.
//!
//! Each test starts the built program on spare ports with a throwaway config in a
//! folder of its own, and ends it (by its process id) when it is done. The
//! per-user settings folder is moved into the test's folder, so nothing is written
//! to the account's own.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn exe() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_surgicalfs-mcp"))
}

/// The config file of most tests, and the dashboard's list that belongs to it.
const CONFIG: &str = "surgicalfs.toml";
const FILE: &str = "surgicalfs.toml.folders.json";

/// A folder of the test's own (its real path), removed with the test.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "sfs-folders-it-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dunce::canonicalize(&dir).unwrap())
    }

    /// A folder inside this one.
    fn dir(&self, name: &str) -> PathBuf {
        let p = self.0.join(name);
        std::fs::create_dir_all(&p).unwrap();
        dunce::canonicalize(&p).unwrap()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn t(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

/// A path as the config file below spells it (forward slashes), which is how the
/// server reports the config's own list: untouched.
fn slashed(p: &Path) -> String {
    t(p).replace('\\', "/")
}

/// Two ports that are free now.
fn spare_ports() -> (u16, u16) {
    let a = TcpListener::bind("127.0.0.1:0").unwrap();
    let b = TcpListener::bind("127.0.0.1:0").unwrap();
    (
        a.local_addr().unwrap().port(),
        b.local_addr().unwrap().port(),
    )
}

/// A running server (ended when dropped, by its process id).
struct Server {
    child: Child,
    control: u16,
    mcp: u16,
    log: PathBuf,
    token: String,
}

impl Server {
    /// Start the built program with a config in `dir` that allows `config_folder`,
    /// and wait until its control port answers.
    fn start(dir: &Path, config_folder: &Path, tag: &str) -> Self {
        Self::start_with(dir, CONFIG, config_folder, tag)
    }

    /// The same with a config file of this name (more than one may lie in `dir`).
    fn start_with(dir: &Path, config_name: &str, config_folder: &Path, tag: &str) -> Self {
        let (control, mcp) = spare_ports();
        let allowed = t(config_folder).replace('\\', "/");
        std::fs::write(
            dir.join(config_name),
            format!(
                "[server]\ntransport = \"http\"\ncontrol_bind = \"127.0.0.1:{control}\"\n\
                 bind = \"127.0.0.1:{mcp}\"\n[security]\nallowed_directories = ['{allowed}']\n"
            ),
        )
        .unwrap();
        // The per-user settings folder is not used with a config file, but the
        // account's own is kept out of it all the same.
        let home = dir.join("home");
        std::fs::create_dir_all(&home).unwrap();
        let log = dir.join(format!("server-{tag}.log"));
        let mut child = Command::new(exe())
            .arg("--config")
            .arg(dir.join(config_name))
            .current_dir(dir)
            .env("LOCALAPPDATA", &home)
            .env("XDG_STATE_HOME", &home)
            .env("HOME", &home)
            .env_remove("RUST_LOG")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(std::fs::File::create(&log).unwrap()))
            .spawn()
            .unwrap();
        let started = Instant::now();
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                panic!(
                    "the server ended at once ({status}): {}",
                    std::fs::read_to_string(&log).unwrap_or_default()
                );
            }
            if TcpStream::connect(("127.0.0.1", control)).is_ok() {
                break;
            }
            if started.elapsed() > Duration::from_secs(40) {
                let _ = child.kill();
                let _ = child.wait();
                panic!(
                    "the server did not listen in 40 s: {}",
                    std::fs::read_to_string(&log).unwrap_or_default()
                );
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let token = std::fs::read_to_string(dir.join("surgicalfs-ctl.token"))
            .unwrap()
            .trim()
            .to_string();
        Self {
            child,
            control,
            mcp,
            log,
            token,
        }
    }

    /// A call to the control port, with the bearer.
    fn ctl(&self, method: &str, target: &str, body: Option<&str>) -> (u16, String) {
        http(self.control, method, target, Some(&self.token), body)
    }

    fn ctl_json(&self, method: &str, target: &str, body: Option<&str>) -> serde_json::Value {
        let (status, text) = self.ctl(method, target, body);
        assert_eq!(status, 200, "{method} {target}: {text}");
        serde_json::from_str(&text).unwrap()
    }

    /// A tool call on the data port; the answer's text.
    fn tool(&self, name: &str, arguments: serde_json::Value) -> String {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": name, "arguments": arguments },
        })
        .to_string();
        let (status, text) = http(self.mcp, "POST", "/mcp", None, Some(&body));
        assert_eq!(status, 200, "{name}: {text}");
        text
    }

    fn log(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    /// End the server (a restart: the next start reads the files again).
    fn stop(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// One HTTP/1.1 call, answered when the server closes the connection.
fn http(
    port: u16,
    method: &str,
    target: &str,
    bearer: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let body = body.unwrap_or("");
    let mut request = format!(
        "{method} {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(token) = bearer {
        request.push_str(&format!(
            "Authorization: Bearer {token}\r\nX-SurgicalFS-Ctl: 1\r\n"
        ));
    }
    request.push_str("\r\n");
    request.push_str(body);
    stream.write_all(request.as_bytes()).unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("no status line in {text:?}"));
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body)
}

/// What a tool says when the path is outside every allowed folder.
const DENIED: &str = "not within any allowed directory";

/// B.5 / acceptance 2: a server whose folders file names only folders that are
/// gone starts, serves the dashboard's control port, names what it left out, and
/// refuses every path, the config's own folder included.
#[test]
fn a_server_whose_folders_file_names_only_gone_folders_starts_and_refuses_every_path() {
    let s = Scratch::new("gone");
    let config_folder = s.dir("config-folder");
    std::fs::write(config_folder.join("inside.txt"), "hello").unwrap();
    let (gone1, gone2) = (s.0.join("gone-one"), s.0.join("gone-two"));
    std::fs::write(
        s.0.join(FILE),
        serde_json::json!({"version": 1, "allowed_directories": [t(&gone1), t(&gone2)]})
            .to_string(),
    )
    .unwrap();

    let server = Server::start(&s.0, &config_folder, "gone");
    let v = server.ctl_json("GET", "/admin/folders", None);
    assert_eq!(v["source"], "dashboard");
    assert_eq!(v["running"], serde_json::json!([]));
    assert_eq!(v["config"], serde_json::json!([slashed(&config_folder)]));
    assert_eq!(
        v["left_out"],
        serde_json::json!([
            {"path": t(&gone1), "reason": "not found"},
            {"path": t(&gone2), "reason": "not found"},
        ])
    );
    assert_eq!(v["started_unreadable"], false);
    assert_eq!(v["saved_unreadable"], false);
    assert_eq!(v["restart_required"], false);
    assert_eq!(v["can_change"], true);

    // The control port still works as a whole: `/ready` shows no folder, and the
    // dashboard page is served.
    let ready = server.ctl_json("GET", "/ready", None);
    assert_eq!(ready["allowed_directories"], serde_json::json!([]));
    let (status, page) = http(server.control, "GET", "/dashboard", None, None);
    assert_eq!(status, 200);
    assert!(
        page.contains("<html") || page.contains("<!DOCTYPE"),
        "no page"
    );

    // Every path is refused, the config's own folder too (its list is not used).
    let denied = server.tool(
        "file_info",
        serde_json::json!({"path": t(&config_folder.join("inside.txt"))}),
    );
    assert!(denied.contains(DENIED), "{denied}");
    let denied = server.tool(
        "directory_list",
        serde_json::json!({"path": t(&config_folder)}),
    );
    assert!(denied.contains(DENIED), "{denied}");

    let log = server.log();
    assert!(log.contains("Allowed folder left out"), "{log}");
    assert!(log.contains("not found"), "{log}");
    assert!(log.contains("No allowed folder is left"), "{log}");
}

/// B.5 "the damaged file starts the server with no folder and never with the
/// config's list"; saving the list again repairs it, and the saved list applies at
/// the next start; "back to the config file" brings the config's list back.
#[test]
fn a_damaged_file_means_no_folder_and_a_saved_list_applies_at_the_next_start() {
    let s = Scratch::new("damaged");
    let config_folder = s.dir("config-folder");
    std::fs::write(config_folder.join("inside.txt"), "from the config").unwrap();
    let project = s.dir("project");
    std::fs::write(project.join("mine.txt"), "from the dashboard").unwrap();
    std::fs::write(s.0.join(FILE), "{ this is not json").unwrap();

    // 1. The damaged file: no folder, an error in the log, the dashboard says so.
    let server = Server::start(&s.0, &config_folder, "one");
    let v = server.ctl_json("GET", "/admin/folders", None);
    assert_eq!(v["source"], "dashboard");
    assert_eq!(v["started_unreadable"], true);
    assert_eq!(v["saved_unreadable"], true);
    assert_eq!(v["saved"], serde_json::Value::Null);
    assert_eq!(v["running"], serde_json::json!([]));
    assert_eq!(v["restart_required"], false);
    let denied = server.tool(
        "file_info",
        serde_json::json!({"path": t(&config_folder.join("inside.txt"))}),
    );
    assert!(
        denied.contains(DENIED),
        "the config's list must not be used: {denied}"
    );
    let log = server.log();
    assert!(log.contains("cannot be read"), "{log}");
    assert!(log.contains("NO allowed folder"), "{log}");

    // Save the list again: the file is good now, and a restart is required.
    let saved = server.ctl_json(
        "POST",
        "/admin/folders",
        Some(&serde_json::json!({"action": "save", "folders": [t(&project)]}).to_string()),
    );
    assert_eq!(saved["saved"], serde_json::json!([t(&project)]));
    assert_eq!(saved["saved_unreadable"], false);
    assert_eq!(saved["restart_required"], true);
    assert_eq!(
        saved["running"],
        serde_json::json!([]),
        "nothing applies before the restart"
    );
    let denied = server.tool(
        "file_info",
        serde_json::json!({"path": t(&project.join("mine.txt"))}),
    );
    assert!(denied.contains(DENIED), "{denied}");
    server.stop();

    // 2. The next start runs with the saved list, and not with the config's.
    let server = Server::start(&s.0, &config_folder, "two");
    let v = server.ctl_json("GET", "/admin/folders", None);
    assert_eq!(v["source"], "dashboard");
    assert_eq!(
        v["running"],
        serde_json::json!([{"path": t(&project), "found": true, "holds": null}])
    );
    assert_eq!(v["left_out"], serde_json::json!([]));
    assert_eq!(v["started_unreadable"], false);
    assert_eq!(v["restart_required"], false);
    let ok = server.tool(
        "file_info",
        serde_json::json!({"path": t(&project.join("mine.txt"))}),
    );
    assert!(ok.contains("size_bytes") && !ok.contains(DENIED), "{ok}");
    let denied = server.tool(
        "file_info",
        serde_json::json!({"path": t(&config_folder.join("inside.txt"))}),
    );
    assert!(denied.contains(DENIED), "{denied}");

    // 3. Back to the config file: the file goes, a restart is required, and the
    // next start runs with the config's list again.
    let back = server.ctl_json(
        "POST",
        "/admin/folders",
        Some(&serde_json::json!({"action": "config"}).to_string()),
    );
    assert_eq!(back["saved"], serde_json::Value::Null);
    assert_eq!(back["restart_required"], true);
    assert!(!s.0.join(FILE).exists());
    server.stop();

    let server = Server::start(&s.0, &config_folder, "three");
    let v = server.ctl_json("GET", "/admin/folders", None);
    assert_eq!(v["source"], "config");
    assert_eq!(
        v["running"],
        serde_json::json!([{"path": slashed(&config_folder), "found": true, "holds": null}])
    );
    assert_eq!(v["restart_required"], false);
    let ok = server.tool(
        "file_info",
        serde_json::json!({"path": t(&config_folder.join("inside.txt"))}),
    );
    assert!(ok.contains("size_bytes") && !ok.contains(DENIED), "{ok}");
    let denied = server.tool(
        "file_info",
        serde_json::json!({"path": t(&project.join("mine.txt"))}),
    );
    assert!(denied.contains(DENIED), "{denied}");
}

/// B.1: a server with no folders file runs with the config's list, as it did
/// before 0.7.3, and the three routes need the bearer on the real listener too.
#[test]
fn without_the_file_the_config_list_runs_and_the_routes_need_the_bearer() {
    let s = Scratch::new("config");
    let config_folder = s.dir("config-folder");
    std::fs::write(config_folder.join("inside.txt"), "hello").unwrap();
    let server = Server::start(&s.0, &config_folder, "config");
    let v = server.ctl_json("GET", "/admin/folders", None);
    assert_eq!(v["source"], "config");
    assert_eq!(
        v["running"],
        serde_json::json!([{"path": slashed(&config_folder), "found": true, "holds": null}])
    );
    assert_eq!(v["saved"], serde_json::Value::Null);
    let ok = server.tool(
        "file_info",
        serde_json::json!({"path": t(&config_folder.join("inside.txt"))}),
    );
    assert!(ok.contains("size_bytes") && !ok.contains(DENIED), "{ok}");
    for (method, target, body) in [
        ("GET", "/admin/folders", None),
        (
            "POST",
            "/admin/folders",
            Some(r#"{"action":"check","folders":[]}"#),
        ),
        ("GET", "/admin/folders/list", None),
    ] {
        let (status, text) = http(server.control, method, target, None, body);
        assert_eq!(status, 401, "{method} {target}: {text}");
        let (status, _) = http(server.control, method, target, Some("not-the-token"), body);
        assert_eq!(status, 401, "{method} {target}");
    }
    // The list route, as the page will use it.
    let listed = server.ctl_json(
        "GET",
        &format!("/admin/folders/list?path={}", percent(&t(&s.0))),
        None,
    );
    let names: Vec<&str> = listed["folders"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"config-folder"), "{names:?}");
    assert!(
        !names.iter().any(|n| n.ends_with(".toml")),
        "files are never listed: {names:?}"
    );
}

/// Start the built program over stdio with this config file (no ports, no dashboard),
/// wait until it has logged the folders it runs with, end it by its process id, and
/// give back what it logged.
fn stdio_log(dir: &Path, config_name: &str, tag: &str) -> String {
    let home = dir.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let log = dir.join(format!("stdio-{tag}.log"));
    let mut child = Command::new(exe())
        .arg("--config")
        .arg(dir.join(config_name))
        .arg("--transport")
        .arg("stdio")
        .current_dir(dir)
        .env("LOCALAPPDATA", &home)
        .env("XDG_STATE_HOME", &home)
        .env("HOME", &home)
        .env_remove("RUST_LOG")
        // Kept open: a closed input would end the server at once.
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::from(std::fs::File::create(&log).unwrap()))
        .spawn()
        .unwrap();
    let started = Instant::now();
    loop {
        let text = std::fs::read_to_string(&log).unwrap_or_default();
        if text.contains("Allowed directories:") {
            break;
        }
        if child.try_wait().unwrap().is_some() || started.elapsed() > Duration::from_secs(40) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = child.kill();
    let _ = child.wait();
    std::fs::read_to_string(&log).unwrap_or_default()
}

/// A config file of its own in `dir`, for the stdio starts (nothing in it but the folder).
fn write_plain_config(dir: &Path, name: &str, folder: &Path) {
    std::fs::write(
        dir.join(name),
        format!("[security]\nallowed_directories = ['{}']\n", t(folder)),
    )
    .unwrap();
}

/// 0.7.3 part B, after the review: the list belongs to ONE config file. Two config
/// files in one folder have a list each: what is saved for the first is not seen by a
/// start with the second, over HTTP or over stdio, and a start with the first config
/// file sees it again, over either.
#[test]
fn two_config_files_in_one_folder_have_their_own_lists() {
    let s = Scratch::new("two-configs");
    let config_folder = s.dir("config-folder");
    let other_folder = s.dir("other-folder");
    let project = s.dir("project");
    let first_list = s.0.join("surgicalfs.toml.folders.json");
    let second_list = s.0.join("second.toml.folders.json");

    // The first config file's server saves a list.
    let server = Server::start(&s.0, &config_folder, "first");
    let saved = server.ctl_json(
        "POST",
        "/admin/folders",
        Some(&serde_json::json!({"action": "save", "folders": [t(&project)]}).to_string()),
    );
    assert_eq!(saved["saved"], serde_json::json!([t(&project)]));
    assert!(
        first_list.exists(),
        "the list is named after its config file"
    );
    assert!(
        !s.0.join("surgicalfs-folders.json").exists(),
        "the old name is not written"
    );
    server.stop();

    // The second config file, in the same folder, over HTTP: its own list (none).
    let server = Server::start_with(&s.0, "second.toml", &other_folder, "second");
    let v = server.ctl_json("GET", "/admin/folders", None);
    assert_eq!(v["source"], "config", "the first file's list is not seen");
    assert_eq!(v["saved"], serde_json::Value::Null);
    assert_eq!(
        v["running"],
        serde_json::json!([{"path": slashed(&other_folder), "found": true, "holds": null}])
    );
    assert_eq!(v["restart_required"], false);
    // It saves a list of its own; that does not touch the first.
    let before = std::fs::read(&first_list).unwrap();
    let saved = server.ctl_json(
        "POST",
        "/admin/folders",
        Some(&serde_json::json!({"action": "save", "folders": [t(&config_folder)]}).to_string()),
    );
    assert_eq!(saved["saved"], serde_json::json!([t(&config_folder)]));
    assert!(second_list.exists());
    assert_eq!(std::fs::read(&first_list).unwrap(), before);
    server.stop();

    // Over stdio, the same config file sees its own list and the other does not see it.
    write_plain_config(&s.0, "stdio-other.toml", &other_folder);
    let log = stdio_log(&s.0, "stdio-other.toml", "other");
    assert!(log.contains("from the config file"), "{log}");
    assert!(!log.contains("from the dashboard's list"), "{log}");
    write_plain_config(&s.0, "surgicalfs.toml", &config_folder);
    let log = stdio_log(&s.0, "surgicalfs.toml", "first");
    assert!(log.contains("from the dashboard's list"), "{log}");
    assert!(
        log.contains(&format!("{:?}", t(&project))),
        "the running list is the saved one: {log}"
    );
    let log = stdio_log(&s.0, "second.toml", "second");
    assert!(log.contains("from the dashboard's list"), "{log}");
    assert!(log.contains("second.toml.folders.json"), "{log}");

    // And over HTTP again, with the first config file: its list is in force.
    let server = Server::start(&s.0, &config_folder, "again");
    let v = server.ctl_json("GET", "/admin/folders", None);
    assert_eq!(v["source"], "dashboard");
    assert_eq!(
        v["running"],
        serde_json::json!([{"path": t(&project), "found": true, "holds": null}])
    );
}

/// 0.7.3 part B, after the review: "Back to the config file" is refused (409), and
/// removes nothing, while the server would not start from the config file as it is on
/// disk now; the server with the dashboard's list in force still starts, and starts
/// again.
#[test]
fn back_to_the_config_file_is_refused_while_its_folder_is_gone_and_the_server_still_starts() {
    let s = Scratch::new("config-gone");
    let config_folder = s.dir("config-folder");
    let project = s.dir("project");
    std::fs::write(project.join("mine.txt"), "from the dashboard").unwrap();
    let list = s.0.join(FILE);

    let server = Server::start(&s.0, &config_folder, "one");
    server.ctl_json(
        "POST",
        "/admin/folders",
        Some(&serde_json::json!({"action": "save", "folders": [t(&project)]}).to_string()),
    );
    server.stop();

    // The config file's folder is gone. The server starts all the same: the
    // dashboard's list is in force, and the config's list is not looked at.
    std::fs::remove_dir_all(&config_folder).unwrap();
    let server = Server::start(&s.0, &config_folder, "two");
    let v = server.ctl_json("GET", "/admin/folders", None);
    assert_eq!(v["source"], "dashboard");
    assert_eq!(
        v["running"],
        serde_json::json!([{"path": t(&project), "found": true, "holds": null}])
    );
    assert_eq!(
        v["config_now"],
        serde_json::json!({"readable": true, "problem": null,
                           "folders": [{"path": slashed(&config_folder), "found": false}]})
    );
    let before = std::fs::read(&list).unwrap();
    let (status, text) = server.ctl(
        "POST",
        "/admin/folders",
        Some(&serde_json::json!({"action": "config"}).to_string()),
    );
    assert_eq!(status, 409, "{text}");
    assert!(
        text.contains(&slashed(&config_folder)),
        "names the folder: {text}"
    );
    assert!(text.contains("would not start"), "{text}");
    assert_eq!(std::fs::read(&list).unwrap(), before, "nothing was removed");
    // The server still works with the dashboard's list.
    let ok = server.tool(
        "file_info",
        serde_json::json!({"path": t(&project.join("mine.txt"))}),
    );
    assert!(ok.contains("size_bytes") && !ok.contains(DENIED), "{ok}");

    // The config file cannot be read now: refused too, and its text is not repeated.
    std::fs::write(
        s.0.join(CONFIG),
        "[security\nclient_secret = \"hunter2-SECRET\" oops\n",
    )
    .unwrap();
    let v = server.ctl_json("GET", "/admin/folders", None);
    assert_eq!(v["config_now"]["readable"], false);
    let (status, text) = server.ctl(
        "POST",
        "/admin/folders",
        Some(&serde_json::json!({"action": "config"}).to_string()),
    );
    assert_eq!(status, 409, "{text}");
    assert!(!text.contains("hunter2"), "{text}");
    assert_eq!(std::fs::read(&list).unwrap(), before);
    server.stop();

    // A restart still starts, with the dashboard's list.
    let server = Server::start(&s.0, &config_folder, "three");
    let v = server.ctl_json("GET", "/admin/folders", None);
    assert_eq!(v["source"], "dashboard");
    assert_eq!(v["running"][0]["found"], true);
    // The config file is good again (its folder is made again): the way back is open.
    std::fs::create_dir_all(&config_folder).unwrap();
    let back = server.ctl_json(
        "POST",
        "/admin/folders",
        Some(&serde_json::json!({"action": "config"}).to_string()),
    );
    assert_eq!(back["saved"], serde_json::Value::Null);
    assert!(!list.exists());
}

/// 0.7.3 part B, after the review: a start whose list holds one of the server's own
/// places starts all the same, says so in its log (the folder, what it holds, what to
/// do), and marks it in `GET /admin/folders` (`holds`).
#[test]
fn a_list_that_holds_the_servers_own_places_starts_and_says_so() {
    let s = Scratch::new("holds");
    let config_folder = s.dir("config-folder");
    let beside = s.dir("beside");
    // A list written by hand names the config's own folder (which holds the config
    // file and the settings files), and one beside it.
    std::fs::write(
        s.0.join(FILE),
        serde_json::json!({"version": 1, "allowed_directories": [t(&s.0), t(&beside)]}).to_string(),
    )
    .unwrap();
    let server = Server::start(&s.0, &config_folder, "holds");
    let v = server.ctl_json("GET", "/admin/folders", None);
    assert_eq!(v["source"], "dashboard");
    let running = v["running"].as_array().unwrap();
    assert_eq!(running.len(), 2, "the server starts with both: {v}");
    let holds: Vec<(&str, &serde_json::Value)> = running
        .iter()
        .map(|r| (r["path"].as_str().unwrap(), &r["holds"]))
        .collect();
    assert!(
        holds
            .iter()
            .any(|(p, h)| *p == t(&s.0) && (*h == "config" || *h == "settings")),
        "{holds:?}"
    );
    assert!(
        holds.iter().any(|(p, h)| *p == t(&beside) && h.is_null()),
        "{holds:?}"
    );
    let log = server.log();
    assert!(log.contains("is, or holds"), "{log}");
    assert!(log.contains("Take it out of the list"), "{log}");
    assert!(log.contains("starts all the same"), "{log}");
    assert_eq!(
        log.matches("is, or holds").count(),
        1,
        "one line for the one folder that holds a place: {log}"
    );
}

/// 0.7.3 part B, after the review: a start over stdio with a damaged list has no
/// dashboard, and the log says how to get out: start it over HTTP and save the list in
/// its dashboard, or delete the file (named).
#[test]
fn a_stdio_start_with_a_damaged_list_names_the_way_out() {
    let s = Scratch::new("stdio-damaged");
    let config_folder = s.dir("config-folder");
    write_plain_config(&s.0, CONFIG, &config_folder);
    std::fs::write(s.0.join(FILE), "{ this is not json").unwrap();
    let log = stdio_log(&s.0, CONFIG, "damaged");
    assert!(log.contains("NO allowed folder"), "{log}");
    assert!(log.contains("no dashboard"), "{log}");
    assert!(log.contains("over HTTP"), "{log}");
    assert!(log.contains("delete the file"), "{log}");
    assert!(log.contains("surgicalfs.toml.folders.json"), "{log}");
    assert!(log.contains("Allowed directories: []"), "{log}");
}

fn percent(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}
