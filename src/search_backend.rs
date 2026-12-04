use regex::Regex;
use serde::Serialize;
use std::path::Path;
use std::process::Command;
use walkdir::WalkDir;

#[derive(Debug, Serialize)]
pub struct SearchMatch {
    pub file: String,
    pub line_number: u32,
    pub content: String,
    pub context_before: Vec<String>,
    pub context_after: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct SearchResult {
    pub matches: Vec<SearchMatch>,
    pub total_matches: u32,
    pub truncated: bool,
}

pub enum SearchBackend {
    Ripgrep(String), // path to rg binary
    Native,
}

impl std::fmt::Display for SearchBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SearchBackend::Ripgrep(path) => write!(f, "ripgrep ({})", path),
            SearchBackend::Native => write!(f, "native"),
        }
    }
}

impl SearchBackend {
    /// Detect the best available search backend.
    pub fn detect(ripgrep_path: &str) -> Self {
        if ripgrep_path != "auto" {
            if Path::new(ripgrep_path).exists() {
                tracing::info!(
                    "Search backend: ripgrep (configured path: {})",
                    ripgrep_path
                );
                return SearchBackend::Ripgrep(ripgrep_path.to_string());
            }
            tracing::warn!(
                "Configured ripgrep path '{}' does not exist, trying auto-detect",
                ripgrep_path
            );
        }

        // Check PATH
        if let Ok(output) = Command::new("rg").arg("--version").output() {
            if output.status.success() {
                let version = String::from_utf8_lossy(&output.stdout);
                tracing::info!("Search backend: ripgrep on PATH ({})", version.trim());
                return SearchBackend::Ripgrep("rg".to_string());
            }
        }

        // Check next to exe
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let rg_path = dir.join("rg.exe");
                if rg_path.exists() {
                    tracing::info!("Search backend: ripgrep beside exe ({})", rg_path.display());
                    return SearchBackend::Ripgrep(rg_path.to_string_lossy().to_string());
                }
            }
        }

        tracing::info!("Search backend: native (ripgrep not found)");
        SearchBackend::Native
    }

    /// Execute a search and return structured results.
    pub fn search(&self, q: &SearchQuery) -> Result<SearchResult, String> {
        match self {
            SearchBackend::Ripgrep(rg) => match self.search_ripgrep(rg, q) {
                Ok(result) => Ok(result),
                Err(e) => {
                    tracing::warn!(
                        "Ripgrep search failed: {}. Falling back to native search.",
                        e
                    );
                    search_native(q)
                }
            },
            SearchBackend::Native => search_native(q),
        }
    }

    fn search_ripgrep(&self, rg_path: &str, q: &SearchQuery) -> Result<SearchResult, String> {
        let max_results = q.max_results;
        let mut cmd = Command::new(rg_path);
        cmd.args(ripgrep_args(q));

        let output = cmd
            .output()
            .map_err(|e| format!("Failed to execute ripgrep: {}", e))?;

        // Log stderr if present
        if !output.stderr.is_empty() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            tracing::warn!("ripgrep stderr: {}", stderr.trim());
        }

        // Exit code: 0 = matches found, 1 = no matches, 2+ = error
        if output.status.code().unwrap_or(2) >= 2 {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "ripgrep error (exit {}): {}",
                output.status.code().unwrap_or(-1),
                stderr.trim()
            ));
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        parse_ripgrep_json(&stdout, max_results)
    }
}

// ─── Native Rust search backend ──────────────────────────────────────────────

/// How much match text the built-in search gathers at most. Every match is held
/// with its lines of context, and a line can be as long as a file, so a count of
/// matches alone does not bound memory. The reply is cut to the response budget
/// afterwards, which is far smaller than this.
const MAX_GATHERED_BYTES: usize = 4 * 1024 * 1024;

/// The arguments for one ripgrep run.
///
/// Every value that comes from the caller sits where ripgrep expects a value and
/// can never be read as a flag: the search text after `--regexp`, each glob
/// inside `--glob=...`, and the path after `--`, which ends the flags. Left as a
/// bare argument, search text such as `--pre=<program>` was a flag, and ripgrep
/// ran that program for every file it looked at.
///
/// `--no-config` keeps a ripgrep settings file named in the environment from
/// adding flags of its own.
fn ripgrep_args(q: &SearchQuery) -> Vec<std::ffi::OsString> {
    let mut args: Vec<std::ffi::OsString> = vec![
        "--no-config".into(),
        "--json".into(),
        "--max-count".into(),
        q.max_results.to_string().into(),
        "--context".into(),
        q.context_lines.to_string().into(),
    ];
    if q.respect_gitignore {
        // Ignore files in the tree only: not git's own exclude list or the
        // global ignore file, which are reached through a `.git` pointer a
        // caller may have written (see `collect_search_files`). A ripgrep too
        // old to know these two flags stops with an error, and the built-in
        // search answers instead.
        args.push("--no-ignore-exclude".into());
        args.push("--no-ignore-global".into());
    } else {
        args.push("--no-ignore".into());
    }
    if !q.case_sensitive {
        args.push("--ignore-case".into());
    }
    if !q.is_regex {
        args.push("--fixed-strings".into());
    }
    for glob in q.file_globs {
        args.push(format!("--glob={glob}").into());
    }
    args.push("--regexp".into());
    args.push(q.pattern.into());
    args.push("--".into());
    args.push(q.path.into());
    args
}

/// Bundled search parameters shared by the search backends.
#[derive(Clone, Copy)]
pub struct SearchQuery<'a> {
    pub pattern: &'a str,
    pub path: &'a str,
    pub is_regex: bool,
    pub case_sensitive: bool,
    pub file_globs: &'a [String],
    pub context_lines: u32,
    pub max_results: u32,
    pub respect_gitignore: bool,
}

/// Pure Rust search implementation — no external dependencies required.
/// Used as the primary backend when ripgrep is not available, or as a
/// fallback when ripgrep fails.
fn search_native(q: &SearchQuery) -> Result<SearchResult, String> {
    let SearchQuery {
        pattern,
        path,
        is_regex,
        case_sensitive,
        file_globs,
        context_lines,
        max_results,
        respect_gitignore,
    } = *q;
    let target = Path::new(path);

    // Build the matcher
    let matcher: Box<dyn Fn(&str) -> bool + Send> = if is_regex {
        let re_pattern = if case_sensitive {
            pattern.to_string()
        } else {
            format!("(?i){}", pattern)
        };
        let re = Regex::new(&re_pattern).map_err(|e| format!("Invalid regex: {}", e))?;
        Box::new(move |line: &str| re.is_match(line))
    } else if case_sensitive {
        let pat = pattern.to_string();
        Box::new(move |line: &str| line.contains(pat.as_str()))
    } else {
        let pat = pattern.to_lowercase();
        Box::new(move |line: &str| line.to_lowercase().contains(pat.as_str()))
    };

    // Collect files to search
    let files: Vec<std::path::PathBuf> = if target.is_file() {
        vec![target.to_path_buf()]
    } else if target.is_dir() {
        collect_search_files(target, file_globs, respect_gitignore)
    } else {
        return Err(format!("Path '{}' is neither a file nor a directory", path));
    };

    let mut all_matches = Vec::new();
    let mut gathered_bytes = 0usize;
    let mut cut_by_size = false;
    let ctx = context_lines as usize;

    'outer: for file_path in &files {
        // Read file
        let bytes = match std::fs::read(file_path) {
            Ok(b) => b,
            Err(_) => continue,
        };

        // Skip binary files (the same test every text tool uses)
        if crate::encoding::is_binary(&bytes) {
            continue;
        }

        // Decode as UTF-8 (lossy — replacement chars won't match patterns)
        let text = String::from_utf8_lossy(&bytes);
        let lines: Vec<&str> = text.lines().collect();
        let file_str = file_path.display().to_string();

        for (idx, line) in lines.iter().enumerate() {
            if matcher(line) {
                let ctx_start = idx.saturating_sub(ctx);
                let ctx_end = (idx + 1 + ctx).min(lines.len());

                gathered_bytes += lines[ctx_start..ctx_end]
                    .iter()
                    .map(|l| l.len())
                    .sum::<usize>();
                all_matches.push(SearchMatch {
                    file: file_str.clone(),
                    line_number: (idx + 1) as u32,
                    content: line.to_string(),
                    context_before: (ctx_start..idx).map(|i| lines[i].to_string()).collect(),
                    context_after: ((idx + 1)..ctx_end).map(|i| lines[i].to_string()).collect(),
                });

                if all_matches.len() >= max_results as usize {
                    break 'outer;
                }
                if gathered_bytes >= MAX_GATHERED_BYTES {
                    cut_by_size = true;
                    break 'outer;
                }
            }
        }
    }

    let total = all_matches.len() as u32;
    Ok(SearchResult {
        matches: all_matches,
        total_matches: total,
        truncated: total >= max_results || cut_by_size,
    })
}

/// Collect files for directory search, respecting glob filters.
/// When `respect_gitignore` is true, uses the `ignore` crate which respects
/// `.gitignore`, `.ignore`, and global gitignore files.
fn collect_search_files(
    dir: &Path,
    file_globs: &[String],
    respect_gitignore: bool,
) -> Vec<std::path::PathBuf> {
    let glob_patterns: Vec<glob::Pattern> = file_globs
        .iter()
        .filter_map(|g| glob::Pattern::new(g).ok())
        .collect();

    let mut files = Vec::new();

    if respect_gitignore {
        // Use the `ignore` crate which respects .gitignore
        // `.gitignore` and `.ignore` files in the tree only. Git's own exclude
        // list (`.git/info/exclude`) and the account's global ignore file are
        // found through pointers: `.git` can be a FILE holding `gitdir: <path>`,
        // and whoever can write a file into the tree could point it at another
        // computer. Neither is read.
        let walker = ignore::WalkBuilder::new(dir)
            .hidden(true) // skip hidden files/dirs
            .git_ignore(true) // respect .gitignore
            .git_global(false)
            .git_exclude(false)
            .build();

        for entry in walker.filter_map(|e| e.ok()) {
            if !entry.file_type().map(|ft| ft.is_file()).unwrap_or(false) {
                continue;
            }

            if !glob_patterns.is_empty() {
                let name = entry.file_name().to_string_lossy();
                if !glob_patterns.iter().any(|g| g.matches(&name)) {
                    continue;
                }
            }

            if let Ok(meta) = entry.metadata() {
                if meta.len() > 10_485_760 {
                    continue;
                }
            }

            files.push(entry.into_path());
            if files.len() >= 10_000 {
                tracing::warn!("Native search hit 10,000 file limit in {}", dir.display());
                break;
            }
        }
    } else {
        // Original walkdir-based walker (no gitignore)
        for entry in WalkDir::new(dir)
            .into_iter()
            .filter_entry(|e| {
                if e.file_type().is_dir() {
                    let name = e.file_name().to_string_lossy();
                    !name.starts_with('.')
                        && name != "node_modules"
                        && name != "target"
                        && name != "__pycache__"
                        && name != ".git"
                } else {
                    true
                }
            })
            .filter_map(|e| e.ok())
        {
            if !entry.file_type().is_file() {
                continue;
            }

            if !glob_patterns.is_empty() {
                let name = entry.file_name().to_string_lossy();
                if !glob_patterns.iter().any(|g| g.matches(&name)) {
                    continue;
                }
            }

            if let Ok(meta) = entry.metadata() {
                if meta.len() > 10_485_760 {
                    continue;
                }
            }

            files.push(entry.into_path());
            if files.len() >= 10_000 {
                tracing::warn!("Native search hit 10,000 file limit in {}", dir.display());
                break;
            }
        }
    }

    files
}

// ─── Ripgrep JSON parser ─────────────────────────────────────────────────────

fn parse_ripgrep_json(output: &str, max_results: u32) -> Result<SearchResult, String> {
    let mut matches = Vec::new();
    let mut context_before: Vec<String> = Vec::new();
    let mut pending_match: Option<SearchMatch> = None;
    let mut collecting_after = 0u32;
    let mut max_after = 0u32;

    let limit = max_results as usize;
    for line in output.lines() {
        // ripgrep's own limit counts per file; ours counts the whole search.
        if matches.len() >= limit {
            pending_match = None;
            break;
        }
        let parsed: serde_json::Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => continue,
        };

        let msg_type = parsed["type"].as_str().unwrap_or("");

        match msg_type {
            "context" => {
                let text = parsed["data"]["lines"]["text"]
                    .as_str()
                    .unwrap_or("")
                    .trim_end()
                    .to_string();
                if let Some(ref mut m) = pending_match {
                    m.context_after.push(text);
                    collecting_after += 1;
                    if collecting_after >= max_after {
                        if let Some(m) = pending_match.take() {
                            matches.push(m);
                        }
                        context_before.clear();
                        collecting_after = 0;
                    }
                } else {
                    context_before.push(text);
                }
            }
            "match" => {
                // Finalize previous match if still pending
                if let Some(m) = pending_match.take() {
                    matches.push(m);
                }

                let line_number = parsed["data"]["line_number"].as_u64().unwrap_or(0) as u32;
                let text = parsed["data"]["lines"]["text"]
                    .as_str()
                    .unwrap_or("")
                    .trim_end()
                    .to_string();
                let file = parsed["data"]["path"]["text"]
                    .as_str()
                    .unwrap_or("")
                    .to_string();

                // Determine expected context_after lines from submatches or global setting
                max_after = parsed["data"]["context_lines_after"].as_u64().unwrap_or(0) as u32;

                pending_match = Some(SearchMatch {
                    file,
                    line_number,
                    content: text,
                    context_before: context_before.clone(),
                    context_after: Vec::new(),
                });
                context_before.clear();
                collecting_after = 0;
            }
            "begin" => {
                // New file, finalize any pending match
                if let Some(m) = pending_match.take() {
                    matches.push(m);
                }
                context_before.clear();
            }
            "end" => {
                if let Some(m) = pending_match.take() {
                    matches.push(m);
                }
                context_before.clear();
            }
            _ => {}
        }
    }

    // Finalize any remaining match
    if let Some(m) = pending_match.take() {
        matches.push(m);
    }

    let total = matches.len() as u32;
    let truncated = total >= max_results;

    Ok(SearchResult {
        matches,
        total_matches: total,
        truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_backend() {
        let backend = SearchBackend::detect("auto");
        match backend {
            SearchBackend::Ripgrep(_) => {}
            SearchBackend::Native => {}
        }
    }

    /// Search text, a glob or a path that looks like a flag is still only a
    /// value: nothing the caller sends can switch a ripgrep option on.
    #[test]
    fn a_pattern_glob_or_path_that_looks_like_a_flag_is_never_a_flag() {
        let globs = vec!["--pre=g.bat".to_string(), "*.rs".to_string()];
        let q = SearchQuery {
            pattern: "--pre=C:/allowed/x.bat",
            path: "--files",
            is_regex: false,
            case_sensitive: false,
            file_globs: &globs,
            context_lines: 2,
            max_results: 5,
            respect_gitignore: false,
        };
        let args: Vec<String> = ripgrep_args(&q)
            .into_iter()
            .map(|a| a.into_string().unwrap())
            .collect();

        // The search text is the value of --regexp.
        let pattern_at = args
            .iter()
            .position(|a| a == "--pre=C:/allowed/x.bat")
            .unwrap();
        assert_eq!(args[pattern_at - 1], "--regexp", "{args:?}");
        // A glob travels inside its own flag.
        assert!(args.contains(&"--glob=--pre=g.bat".to_string()), "{args:?}");
        assert!(args.contains(&"--glob=*.rs".to_string()), "{args:?}");
        // The path is the one and only argument after the end-of-flags mark.
        let end_of_flags = args.iter().position(|a| a == "--").unwrap();
        assert!(pattern_at < end_of_flags);
        assert_eq!(&args[end_of_flags + 1..], ["--files"]);
        // Before the mark, every argument that starts with a dash is one of ours
        // or the value that follows --regexp.
        let ours = [
            "--no-config",
            "--json",
            "--max-count",
            "--context",
            "--no-ignore",
            "--no-ignore-exclude",
            "--no-ignore-global",
            "--ignore-case",
            "--fixed-strings",
            "--regexp",
        ];
        for (i, arg) in args[..end_of_flags].iter().enumerate() {
            if arg.starts_with('-') {
                let is_value = i > 0 && args[i - 1] == "--regexp";
                assert!(
                    is_value || ours.contains(&arg.as_str()) || arg.starts_with("--glob="),
                    "unexpected flag {arg:?} in {args:?}"
                );
            }
        }
        // No settings file from the environment.
        assert_eq!(args[0], "--no-config");

        // With ignore files honoured, git's pointer-found lists are still off.
        let args: Vec<String> = ripgrep_args(&SearchQuery {
            respect_gitignore: true,
            ..q
        })
        .into_iter()
        .map(|a| a.into_string().unwrap())
        .collect();
        assert!(
            args.contains(&"--no-ignore-exclude".to_string()),
            "{args:?}"
        );
        assert!(args.contains(&"--no-ignore-global".to_string()), "{args:?}");
        assert!(!args.contains(&"--no-ignore".to_string()), "{args:?}");
    }

    /// A `.git` FILE holds a pointer, `gitdir: <path>`, and git's own exclude
    /// list is read from wherever it points. Anyone who can write a file into a
    /// searched folder could point it at another computer. The search must not
    /// follow it: here the pointer leads to a folder whose exclude list would
    /// hide `hidden.txt`.
    #[test]
    fn a_dot_git_pointer_file_is_never_followed() {
        let base = std::env::temp_dir().join(format!("sfs-gitptr-{}", std::process::id()));
        let (tree, elsewhere) = (base.join("tree"), base.join("elsewhere"));
        std::fs::create_dir_all(&tree).unwrap();
        std::fs::create_dir_all(elsewhere.join("info")).unwrap();
        std::fs::write(elsewhere.join("commondir"), ".").unwrap();
        std::fs::write(elsewhere.join("info").join("exclude"), "hidden.txt\n").unwrap();
        std::fs::write(
            tree.join(".git"),
            format!("gitdir: {}", elsewhere.display()),
        )
        .unwrap();
        std::fs::write(tree.join("hidden.txt"), "needle").unwrap();
        let path = tree.to_string_lossy().to_string();
        let found = search_native(&SearchQuery {
            pattern: "needle",
            path: &path,
            is_regex: false,
            case_sensitive: true,
            file_globs: &[],
            context_lines: 0,
            max_results: 10,
            respect_gitignore: true,
        })
        .unwrap();
        let _ = std::fs::remove_dir_all(&base);
        assert_eq!(
            found.total_matches, 1,
            "the search followed the .git pointer"
        );
    }

    /// ripgrep stops after N matches per FILE. Across files the parser keeps no
    /// more than the search's own limit.
    #[test]
    fn ripgrep_output_is_cut_at_the_limit_across_files() {
        let mut out = String::new();
        for f in ["a.txt", "b.txt", "c.txt"] {
            out.push_str(&format!(
                "{{\"type\":\"begin\",\"data\":{{\"path\":{{\"text\":\"{f}\"}}}}}}\n"
            ));
            for n in 1..=5 {
                out.push_str(&format!(
                    "{{\"type\":\"match\",\"data\":{{\"path\":{{\"text\":\"{f}\"}},\"lines\":{{\"text\":\"needle\\n\"}},\"line_number\":{n}}}}}\n"
                ));
            }
            out.push_str(&format!(
                "{{\"type\":\"end\",\"data\":{{\"path\":{{\"text\":\"{f}\"}}}}}}\n"
            ));
        }
        let all = parse_ripgrep_json(&out, 100).unwrap();
        assert_eq!(all.matches.len(), 15);
        assert!(!all.truncated);
        let cut = parse_ripgrep_json(&out, 5).unwrap();
        assert_eq!(cut.matches.len(), 5);
        assert!(cut.truncated);
        assert!(cut.matches.iter().all(|m| m.file == "a.txt"));
    }

    #[test]
    fn test_parse_ripgrep_json_empty() {
        let result = parse_ripgrep_json("", 100).unwrap();
        assert_eq!(result.matches.len(), 0);
        assert!(!result.truncated);
    }

    #[test]
    fn test_parse_ripgrep_json_match() {
        let json_line = r#"{"type":"match","data":{"path":{"text":"test.txt"},"lines":{"text":"hello world"},"line_number":5,"submatches":[]}}"#;
        let result = parse_ripgrep_json(json_line, 100).unwrap();
        assert_eq!(result.matches.len(), 1);
        assert_eq!(result.matches[0].line_number, 5);
        assert_eq!(result.matches[0].content, "hello world");
    }

    #[test]
    fn test_native_search_literal() {
        let dir = std::env::temp_dir().join("surgicalfs_native_search");
        std::fs::create_dir_all(&dir).ok();
        let file = dir.join("test.txt");
        std::fs::write(&file, "hello world\ngoodbye world\nhello again\nfoo bar").unwrap();

        let result = search_native(&SearchQuery {
            pattern: "hello",
            path: &file.to_string_lossy(),
            is_regex: false,
            case_sensitive: true,
            file_globs: &[],
            context_lines: 0,
            max_results: 100,
            respect_gitignore: false,
        })
        .unwrap();

        assert_eq!(result.total_matches, 2);
        assert_eq!(result.matches[0].line_number, 1);
        assert_eq!(result.matches[1].line_number, 3);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn test_native_search_regex() {
        let dir = std::env::temp_dir().join("surgicalfs_native_regex");
        std::fs::create_dir_all(&dir).ok();
        let file = dir.join("test.rs");
        std::fs::write(&file, "pub fn foo() {}\nfn bar() {}\npub fn baz() {}").unwrap();

        let result = search_native(&SearchQuery {
            pattern: r"^pub fn",
            path: &file.to_string_lossy(),
            is_regex: true,
            case_sensitive: true,
            file_globs: &[],
            context_lines: 0,
            max_results: 100,
            respect_gitignore: false,
        })
        .unwrap();

        assert_eq!(result.total_matches, 2);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn test_native_search_case_insensitive() {
        let dir = std::env::temp_dir().join("surgicalfs_native_ci");
        std::fs::create_dir_all(&dir).ok();
        let file = dir.join("test.txt");
        std::fs::write(&file, "Hello World\nhello world\nHELLO WORLD").unwrap();

        let result = search_native(&SearchQuery {
            pattern: "hello",
            path: &file.to_string_lossy(),
            is_regex: false,
            case_sensitive: false,
            file_globs: &[],
            context_lines: 0,
            max_results: 100,
            respect_gitignore: false,
        })
        .unwrap();

        assert_eq!(result.total_matches, 3);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn test_native_search_context_lines() {
        let dir = std::env::temp_dir().join("surgicalfs_native_ctx");
        std::fs::create_dir_all(&dir).ok();
        let file = dir.join("test.txt");
        std::fs::write(&file, "line1\nline2\nMATCH\nline4\nline5").unwrap();

        let result = search_native(&SearchQuery {
            pattern: "MATCH",
            path: &file.to_string_lossy(),
            is_regex: false,
            case_sensitive: true,
            file_globs: &[],
            context_lines: 1,
            max_results: 100,
            respect_gitignore: false,
        })
        .unwrap();

        assert_eq!(result.total_matches, 1);
        assert_eq!(result.matches[0].context_before, vec!["line2"]);
        assert_eq!(result.matches[0].context_after, vec!["line4"]);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn test_native_search_directory() {
        let dir = std::env::temp_dir().join("surgicalfs_native_dir");
        std::fs::create_dir_all(dir.join("sub")).ok();
        std::fs::write(dir.join("a.txt"), "findme here").unwrap();
        std::fs::write(dir.join("sub").join("b.txt"), "also findme").unwrap();
        std::fs::write(dir.join("c.rs"), "no match here").unwrap();

        // Search all files
        let result = search_native(&SearchQuery {
            pattern: "findme",
            path: &dir.to_string_lossy(),
            is_regex: false,
            case_sensitive: true,
            file_globs: &[],
            context_lines: 0,
            max_results: 100,
            respect_gitignore: false,
        })
        .unwrap();
        assert_eq!(result.total_matches, 2);

        // Search with glob filter
        let result_filtered = search_native(&SearchQuery {
            pattern: "findme",
            path: &dir.to_string_lossy(),
            is_regex: false,
            case_sensitive: true,
            file_globs: &["*.txt".to_string()],
            context_lines: 0,
            max_results: 100,
            respect_gitignore: false,
        })
        .unwrap();
        assert_eq!(result_filtered.total_matches, 2);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn test_native_search_max_results() {
        let dir = std::env::temp_dir().join("surgicalfs_native_max");
        std::fs::create_dir_all(&dir).ok();
        let content = (0..20)
            .map(|i| format!("match line {}", i))
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(dir.join("test.txt"), &content).unwrap();

        let result = search_native(&SearchQuery {
            pattern: "match",
            path: &dir.join("test.txt").to_string_lossy(),
            is_regex: false,
            case_sensitive: true,
            file_globs: &[],
            context_lines: 0,
            max_results: 5,
            respect_gitignore: false,
        })
        .unwrap();

        assert_eq!(result.total_matches, 5);
        assert!(result.truncated);

        std::fs::remove_dir_all(&dir).ok();
    }
}
