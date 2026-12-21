//! `surgicalfs-mcp --dashboard-link` (0.7.3), run as the built program: it prints
//! the dashboard's address and the key, each on a line of its own and labelled, and
//! ends, or says what is wrong and ends with a status that is not 0. Either way it
//! starts no server: it writes nothing (a server's first act is to write
//! `surgicalfs-ctl.token`), listens on nothing, and ends by itself. The key is
//! never part of an address.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const KEY_FILE: &str = "surgicalfs-dashboard.key";

fn exe() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_surgicalfs-mcp"))
}

/// A folder of its own, with a config whose dashboard would listen on `port`.
fn config_in(tag: &str, port: u16) -> (PathBuf, PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "sfs-link-it-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = dir.join("surgicalfs.toml");
    let allowed = dir.to_string_lossy().replace('\\', "/");
    std::fs::write(
        &cfg,
        format!(
            "[server]\ntransport = \"http\"\ncontrol_bind = \"127.0.0.1:{port}\"\nbind = \"127.0.0.1:{}\"\n[security]\nallowed_directories = ['{allowed}']\n",
            port + 1
        ),
    )
    .unwrap();
    (dir, cfg)
}

fn listing(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    v.sort();
    v
}

/// Run the program and wait at most 20 s; a program still running then has
/// started a server, which is a failure (it is killed first).
fn run(args: &[&str], cwd: &Path) -> (i32, String, String) {
    let mut child = Command::new(exe())
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            let out = child.wait_with_output().unwrap();
            return (
                status.code().unwrap_or(-1),
                String::from_utf8_lossy(&out.stdout).to_string(),
                String::from_utf8_lossy(&out.stderr).to_string(),
            );
        }
        if start.elapsed() > Duration::from_secs(20) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("--dashboard-link {args:?} did not end: it started something");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn it_prints_the_address_and_the_key_and_starts_nothing() {
    let (dir, cfg) = config_in("ok", 19_871);
    let key = "Abcdefghijklmnopqrstuvwxyz0123456789-_ABCDE";
    assert_eq!(key.len(), 43);
    std::fs::write(dir.join(KEY_FILE), key).unwrap();
    let before = listing(&dir);
    let cfg_text = cfg.to_string_lossy().to_string();
    let (code, out, err) = run(&["--dashboard-link", "--config", &cfg_text], &dir);
    assert_eq!(code, 0, "stdout: {out}\nstderr: {err}");
    // Two lines, each labelled; the key is not in the address.
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(
        lines,
        vec![
            "Dashboard address: http://127.0.0.1:19871/dashboard".to_string(),
            format!("Key to paste: {key}"),
        ]
    );
    assert!(!lines[0].contains(key), "the address holds no key");
    assert!(!out.contains("#key="), "no key in an address");
    assert!(!err.trim().is_empty(), "one line of explanation");
    assert!(
        !err.contains(key),
        "the explanation does not repeat the key"
    );
    assert_eq!(listing(&dir), before, "nothing was written: no server ran");
    // Nothing listens on the dashboard's port.
    assert!(std::net::TcpStream::connect(("127.0.0.1", 19_871)).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn without_a_key_file_it_says_what_to_do_and_starts_nothing() {
    let (dir, cfg) = config_in("nokey", 19_873);
    let before = listing(&dir);
    let cfg_text = cfg.to_string_lossy().to_string();
    let (code, out, err) = run(&["--dashboard-link", "--config", &cfg_text], &dir);
    assert_ne!(code, 0, "stdout: {out}\nstderr: {err}");
    assert!(out.trim().is_empty(), "{out}");
    assert!(err.contains(KEY_FILE), "{err}");
    assert!(err.contains("Start the server"), "{err}");
    // Both causes are named: no server was started yet, or it could not save its key.
    assert!(err.contains("could not save its key"), "{err}");
    assert_eq!(listing(&dir), before, "nothing was written: no server ran");
    let _ = std::fs::remove_dir_all(&dir);
}

/// After a folder argument, clap would read the flag as one more folder; the
/// program still prints the link (or says what is wrong) and starts nothing.
#[test]
fn the_flag_after_a_folder_starts_nothing_either() {
    let (dir, _cfg) = config_in("after", 19_875);
    let folder = dir.to_string_lossy().to_string();
    let (code, out, err) = run(&[&folder, "--dashboard-link"], &dir);
    // No config file: the key is looked for in this account's per-user settings
    // folder, which may or may not hold one on a test machine. Either way the
    // answer is about the dashboard key, and the program ended by itself.
    if code == 0 {
        assert!(
            out.starts_with("Dashboard address: http://127.0.0.1:9787/dashboard\n"),
            "{out}"
        );
        assert!(
            out.lines()
                .nth(1)
                .is_some_and(|l| l.starts_with("Key to paste: ")),
            "{out}"
        );
        assert!(!out.contains("#key="), "{out}");
    } else {
        assert!(err.contains("dashboard key"), "{err}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
