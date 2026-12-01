//! Round 69b: the operations tester's findings.
//!
//! - M1: the regex builtins compiled their pattern on every call, so a regex
//!   over each row of a log cost about half a millisecond per row; compiled
//!   regexes are now cached.
//! - M3: `--explain -b` called `set` and `command -v` exec/approve and `test`
//!   unknown, though the run does all three in-process with no approval; and a
//!   prefix assignment (`X=1 ls`), which makes the run use the program, was
//!   explained as the in-process utility.
//! - M4: in agent mode `zcat` and `gunzip` (shell scripts on PATH in Git for
//!   Windows) were E_OUTSIDE_WORKSPACE with no token; they now go through the
//!   approval gate as `gzip` does.
//! - M6: a YAML quoted scalar over several lines was refused as "not closed";
//!   it is now folded as PyYAML folds it (140 cases checked against PyYAML 6).
//! - M2: in agent mode a String too large to send whole is a handle too.
//! - M5 (part): `date_parse` reads a syslog stamp, which has no year, in the
//!   current year (UTC).
//!
//! Every directory is a temp directory.
#![cfg(feature = "native")]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Instant;

struct Dirs {
    root: PathBuf,
    ws: PathBuf,
    session: PathBuf,
}

impl Dirs {
    fn new(tag: &str) -> Dirs {
        let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join("round69b_ops")
            .join(format!("{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let d = Dirs {
            ws: root.join("ws"),
            session: root.join("session"),
            root,
        };
        std::fs::create_dir_all(&d.ws).unwrap();
        std::fs::create_dir_all(&d.session).unwrap();
        d
    }

    fn cmd(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_ish"));
        c.current_dir(&self.ws)
            .env("NO_COLOR", "1")
            .env("IRONSHELL_SESSION_DIR", &self.session)
            .env_remove("IRONSHELL_MODE")
            .env_remove("IRONSHELL_WORKSPACE")
            .env_remove("IRONSHELL_APPROVE")
            .env_remove("IRONSHELL_ALLOW_SH")
            .env_remove("IRONSHELL_HANDLE_BYTES")
            .env_remove("IRONSHELL_DETERMINISTIC");
        c
    }

    fn run(&self, args: &[&str]) -> Output {
        self.cmd().args(args).output().expect("run ish")
    }

    fn agent(&self, args: &[&str]) -> Output {
        let ws = self.ws.to_string_lossy().into_owned();
        let mut all = vec!["--agent", "--workspace", ws.as_str()];
        all.extend_from_slice(args);
        self.run(&all)
    }
}

impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).trim_end().to_string()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).trim_end().to_string()
}

fn eval(d: &Dirs, code: &str) -> String {
    let o = d.run(&["--timeout", "120", "-c", code]);
    assert!(o.status.success(), "{code}: {}", stderr(&o));
    stdout(&o)
}

// ── M1: regex caching ────────────────────────────────────────────────────

#[test]
fn m1_the_reproducer_runs_and_answers_as_before() {
    let d = Dirs::new("m1");
    // The tester's reproducer.
    assert_eq!(
        eval(
            &d,
            r#"arr.range(20000) | map(fn(i) => regex_replace("a${i}b", "([0-9]+)", "<$1>")) | len"#
        ),
        "20000"
    );
    assert_eq!(
        eval(
            &d,
            r#"arr.range(3) | map(fn(i) => regex_replace("a${i}b", "([0-9]+)", "<$1>"))"#
        )
        .split_whitespace()
        .collect::<String>(),
        r#"["a<0>b","a<1>b","a<2>b"]"#
    );
    assert_eq!(
        eval(
            &d,
            r#"regex_find("10.0.2.111 ... rt=0.017 rid=r2-005486", "rt=([0-9.]+)").groups[0]"#
        ),
        "0.017"
    );
}

#[test]
fn m1_cached_patterns_keep_their_own_meaning() {
    let d = Dirs::new("m1b");
    // 300 distinct patterns, more than the cache holds, each used twice: every
    // answer is the one its own pattern gives.
    let out = eval(
        &d,
        r#"arr.range(300) | map(fn(i) => [regex_match("x${i}y", "^x${i}y$"), regex_match("x${i}y", "^x${i}y$"), regex_match("x${i}z", "^x${i}y$")]) | flatten | where(fn(b) => b) | len"#,
    );
    assert_eq!(out, "600");
    // A bad pattern is still refused after good ones were cached, every time.
    let o = d.run(&[
        "-c",
        r#"regex_match("a", "a"); try { regex_match("a", "(") } catch e { e.code }"#,
    ]);
    assert_eq!(stdout(&o), "E_BAD_ARG", "{}", stderr(&o));
    // grep() with and without ignore_case: one pattern, two compiled forms.
    assert_eq!(
        eval(&d, r#""Ab\nab\nAB" | grep("ab") | len"#),
        "1",
        "case-sensitive grep"
    );
    assert_eq!(
        eval(
            &d,
            r#""Ab\nab\nAB" | grep("ab", {ignore_case: true}) | len"#
        ),
        "3"
    );
    assert_eq!(eval(&d, r#""Ab\nab\nAB" | grep("ab") | len"#), "1");
    // sed_replace and sd_replace through the cache.
    assert_eq!(
        eval(
            &d,
            r##"["a1", "b2"] | map(fn(s) => sd_replace("[0-9]", "#", s))"##
        )
        .split_whitespace()
        .collect::<String>(),
        r#"["a#","b#"]"#
    );
}

/// The regex loop is no longer orders of magnitude slower than the same loop
/// with `replace`: before the cache it was about 40 times slower (11.9 s
/// against 0.3 s of CPU in a debug build), after it about twice.
#[test]
fn m1_a_regex_per_row_costs_about_what_replace_costs() {
    let d = Dirs::new("m1c");
    let time = |code: &str| {
        (0..2)
            .map(|_| {
                let start = Instant::now();
                eval(&d, code);
                start.elapsed().as_secs_f64()
            })
            .fold(f64::MAX, f64::min)
    };
    let plain = time(r#"arr.range(20000) | map(fn(i) => replace("a${i}b", "1", "<$1>")) | len"#);
    let regex = time(
        r#"arr.range(20000) | map(fn(i) => regex_replace("a${i}b", "([0-9]+)", "<$1>")) | len"#,
    );
    assert!(
        regex < plain * 4.0 + 3.0,
        "20,000 regex_replace calls took {regex:.2} s, the same loop with replace {plain:.2} s"
    );
}

// ── M3: --explain -b judges in-process builtins as the run does ──────────

/// The decision an agent-mode run gets for `script`: approve when it stops
/// for approval (exit 75), deny when refused (77, or E_OUTSIDE_WORKSPACE),
/// allow otherwise.
fn run_decision(d: &Dirs, script: &str) -> &'static str {
    let o = d.agent(&["--timeout", "60", "-b", "-c", script]);
    let err = stderr(&o);
    match o.status.code() {
        Some(75) => "approve",
        Some(77) => "deny",
        _ if err.contains("E_NEEDS_APPROVAL") => "approve",
        _ if err.contains("E_POLICY_DENY") || err.contains("E_OUTSIDE_WORKSPACE") => "deny",
        _ => "allow",
    }
}

fn explain_report(d: &Dirs, script: &str) -> serde_json::Value {
    let o = d.agent(&["--explain", "-b", "-c", script]);
    assert!(o.status.success(), "{script}: {}", stderr(&o));
    serde_json::from_slice(&o.stdout).unwrap_or_else(|e| panic!("{script}: {e}: {}", stdout(&o)))
}

#[test]
fn m3_the_reproducers() {
    let d = Dirs::new("m3a");
    std::fs::write(d.ws.join("Makefile"), "all:\n").unwrap();
    let r = explain_report(&d, "set -e; echo hi");
    assert_eq!(r["decision"], "allow", "{r}");
    assert_eq!(r["calls"][0]["call"], "set");
    assert_eq!(r["calls"][0]["effect"], "pure", "{r}");
    let r = explain_report(&d, "command -v ls");
    assert_eq!(r["decision"], "allow", "{r}");
    let r = explain_report(&d, "test -f Makefile && echo yes");
    assert_eq!(r["decision"], "allow", "{r}");
    // `mkdir x` is listed once, as the write of `x`.
    let r = explain_report(&d, "mkdir x");
    let calls = r["calls"].as_array().unwrap();
    assert_eq!(calls.len(), 1, "{r}");
    assert_eq!(calls[0]["call"], "mkdir x");
    // The runs agree.
    let o = d.agent(&["-b", "-c", "set -e; echo hi"]);
    assert_eq!(stdout(&o), "hi");
    assert_eq!(o.status.code(), Some(0));
    let o = d.agent(&["-b", "-c", "test -f Makefile && echo yes"]);
    assert_eq!(stdout(&o), "yes");
}

#[test]
fn m3_each_in_process_name_is_explained_as_the_run_judges_it() {
    let d = Dirs::new("m3b");
    std::fs::write(d.ws.join("f.txt"), "a\nb\nb\n").unwrap();
    std::fs::create_dir_all(d.ws.join("emptydir")).unwrap();
    // One script per shell builtin and in-process utility of the subset, and
    // the prefix-assignment forms, which run the program instead.
    let scripts = [
        "true",
        ":",
        "false",
        "exit 0",
        "for i in 1; do break; done",
        "for i in 1; do continue; done",
        "export A=1",
        "unset A",
        "set -e",
        "set -o pipefail",
        "set +e",
        "shift",
        "cd .",
        "echo x | { read v; }",
        "read -r v < f.txt",
        "test -f f.txt",
        "[ -f f.txt ]",
        "test -d /",
        "[ -d / ]",
        "test f.txt -nt /",
        "[ -n x -a -f / ]",
        "[ ! -e f.txt ]",
        "test -n /",
        "printf x",
        "printf -v v x",
        "command -v ls",
        "command -v nosuchcommandxyz",
        "timeout 5 true",
        "timeout 5 echo hi",
        "mktemp",
        "pwd",
        "echo hi",
        "basename a/b",
        "dirname a/b",
        "cat f.txt",
        "cut -c1 f.txt",
        "date +%Y",
        "find . -name f.txt",
        "grep a f.txt",
        "head -1 f.txt",
        "tail -1 f.txt",
        "ls",
        "mkdir d1",
        "mkdir -p d2/e",
        "touch t1",
        "rmdir emptydir",
        "sed -n 1p f.txt",
        "seq 3",
        "sort f.txt",
        "tee t.out < f.txt",
        "tr a b < f.txt",
        "uniq f.txt",
        "wc -l f.txt",
        "yes | head -1",
        "X=1 true",
        "X=1 export Y=2",
        "X=1 cd .",
        "X=1 pwd",
        "X=1 ls",
        "X=1 echo hi",
        "X=1 cat f.txt",
    ];
    let mut wrong = Vec::new();
    for s in scripts {
        let explained = explain_report(&d, s)["decision"]
            .as_str()
            .unwrap_or("")
            .to_string();
        let ran = run_decision(&d, s);
        if explained != ran {
            wrong.push(format!("{s:?}: explain {explained}, run {ran}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

// ── M4: a shell script on PATH goes through the approval gate ────────────

/// Git for Windows' `usr\bin`, where `zcat` and `gunzip` are shell scripts.
fn git_usr_bin() -> Option<PathBuf> {
    let p = PathBuf::from(r"C:\Program Files\Git\usr\bin");
    (cfg!(windows) && p.join("zcat").is_file() && p.join("gzip.exe").is_file()).then_some(p)
}

#[test]
fn m4_zcat_and_gunzip_get_an_approval_token_and_run_with_it() {
    let Some(bin) = git_usr_bin() else {
        eprintln!("skipped: no Git for Windows zcat on this machine");
        return;
    };
    let d = Dirs::new("m4");
    // A gzip file of "hello\n", made by the shell itself.
    let o = d.run(&[
        "-c",
        r#"file.write("f.txt", "hello\n"); gzip_compress("f.txt")"#,
    ]);
    assert!(o.status.success(), "{}", stderr(&o));
    let gz = std::fs::read_dir(&d.ws)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .find(|n| n.ends_with(".gz"))
        .expect("gzip_compress wrote a .gz");
    let path = format!(
        "{};{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let ws = d.ws.to_string_lossy().into_owned();
    for script in [format!("zcat {gz}"), format!("gunzip -c {gz}")] {
        let first = d
            .cmd()
            .env("PATH", &path)
            .args(["--agent", "--workspace", &ws, "-b", "-c", &script])
            .output()
            .unwrap();
        let err = stderr(&first);
        assert_eq!(first.status.code(), Some(75), "{script}: {err}");
        assert!(err.contains("E_NEEDS_APPROVAL"), "{script}: {err}");
        assert!(!err.contains("E_OUTSIDE_WORKSPACE"), "{script}: {err}");
        let token = err
            .split("\"token\":\"")
            .nth(1)
            .and_then(|t| t.split('"').next())
            .unwrap_or_else(|| panic!("{script}: no token in {err}"))
            .to_string();
        let second = d
            .cmd()
            .env("PATH", &path)
            .env("IRONSHELL_APPROVE", &token)
            .args(["--agent", "--workspace", &ws, "-b", "-c", &script])
            .output()
            .unwrap();
        assert_eq!(stdout(&second), "hello", "{script}: {}", stderr(&second));
        assert_eq!(second.status.code(), Some(0), "{script}");
        // --explain says the same as the first run: approve.
        let r = explain_report(&d, &script);
        assert_eq!(r["decision"], "approve", "{r}");
    }
}

// ── M6: multi-line quoted YAML scalars ───────────────────────────────────

#[test]
fn m6_the_reproducer_and_a_truly_unclosed_scalar() {
    let d = Dirs::new("m6a");
    std::fs::write(
        d.ws.join("a.yaml"),
        "m: \"line1\n  line2\"\nn: 'x\n\n  y'\n",
    )
    .unwrap();
    assert_eq!(
        eval(&d, r#"open("a.yaml") | to_json"#),
        r#"{"m":"line1 line2","n":"x\ny"}"#
    );
    // Unclosed: the error says so and names the key, not the text that follows.
    std::fs::write(
        d.ws.join("b.yaml"),
        "first: 1\nsecret_note: \"abc def\n  more text here\nlast: 2\n",
    )
    .unwrap();
    let o = d.run(&["-c", r#"open("b.yaml")"#]);
    let err = stderr(&o);
    assert!(!o.status.success());
    assert!(
        err.contains("double-quoted scalar of `secret_note` is not closed"),
        "{err}"
    );
    assert!(!err.contains("abc def"), "the error quotes the text: {err}");
    // Text after a closing quote is named as such.
    let o = d.run(&["-c", r#"from_yaml("a: \"x\" y")"#]);
    assert!(
        stderr(&o).contains("text after its closing quote"),
        "{}",
        stderr(&o)
    );
}

#[test]
fn m6_multi_line_quoted_scalars_read_as_pyyaml_reads_them() {
    // 140 cases (23 written by hand, 117 generated: both quote styles, keys,
    // sequence items, nested mappings, anchors, empty lines, escaped line
    // breaks, escapes, trailing comments), each with what PyYAML 6.0.2's
    // safe_load gave, or that it raised an error.
    let cases: serde_json::Value =
        serde_json::from_str(include_str!("round69b_yaml_cases.json")).unwrap();
    let cases = cases.as_array().unwrap();
    assert!(cases.len() >= 100);
    let d = Dirs::new("m6b");
    let texts: Vec<&str> = cases.iter().map(|c| c["yaml"].as_str().unwrap()).collect();
    std::fs::write(
        d.ws.join("cases.json"),
        serde_json::to_string(&texts).unwrap(),
    )
    .unwrap();
    let o = d.run(&[
        "--deterministic",
        "-c",
        r#"open("cases.json") | map(fn(t) => try { {v: from_yaml(t), e: false} } catch err { {v: null, e: true} })"#,
    ]);
    assert!(o.status.success(), "{}", stderr(&o));
    let got: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    let got = got.as_array().unwrap();
    assert_eq!(got.len(), cases.len());
    let mut wrong = Vec::new();
    for (c, g) in cases.iter().zip(got) {
        let error = c["error"].as_bool().unwrap();
        if error != g["e"].as_bool().unwrap() || (!error && c["expect"] != g["v"]) {
            wrong.push(format!(
                "{:?}: PyYAML {} {}, ish {}",
                c["yaml"].as_str().unwrap(),
                c["expect"],
                if error { "(error)" } else { "" },
                g
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

// ── M2: a large String is a handle in agent mode ─────────────────────────

fn big_log(d: &Dirs) -> usize {
    let mut text = String::new();
    for i in 0..20000 {
        text.push_str(&format!(
            "10.0.0.{} - - [20/Nov/2026:10:00:{:02} +0000] \"GET /p/{i} HTTP/1.1\" 200 12\n",
            i % 250,
            i % 60
        ));
    }
    std::fs::write(d.ws.join("big.log"), &text).unwrap();
    text.len()
}

#[test]
fn m2_a_large_string_is_a_handle_and_can_be_narrowed() {
    let d = Dirs::new("m2");
    let bytes = big_log(&d);
    std::fs::write(d.ws.join("small.txt"), "a\nb\n").unwrap();
    let o = d.agent(&["-c", r#"cat("big.log")"#]);
    let text = stdout(&o);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(text.len() < 2000, "{} bytes printed", text.len());
    assert!(text.starts_with("@handle h"), "{text}");
    assert!(text.contains("@shape str"), "{text}");
    assert!(text.contains(&format!("@bytes {bytes}")), "{text}");
    assert!(text.contains("@lines 20000"), "{text}");
    assert!(text.contains("@omitted 19995 lines"), "{text}");
    assert!(text.contains("| lines |"), "{text}");
    let id = text
        .lines()
        .next()
        .unwrap()
        .trim_start_matches("@handle ")
        .to_string();
    // Narrowed from a later process of the same session.
    let o = d.agent(&[
        "-c",
        &format!(r#"handle("{id}") | lines | where(fn(l) => l | contains("/p/1999 ")) | len"#),
    ]);
    assert_eq!(stdout(&o), "1", "{}", stderr(&o));
    // handle(id) alone shows it whole.
    let o = d.agent(&["-c", &format!(r#"handle("{id}")"#)]);
    assert_eq!(stdout(&o).len() + 1, bytes);
    // Never a handle: --deterministic, ish -b, a small String, human mode.
    let o = d.agent(&["--deterministic", "-c", r#"cat("big.log")"#]);
    assert!(stdout(&o).len() > bytes, "deterministic");
    let o = d.agent(&["-b", "-c", "cat big.log"]);
    assert_eq!(o.stdout.len(), bytes, "ish -b");
    let o = d.agent(&["-c", r#"cat("small.txt")"#]);
    assert_eq!(stdout(&o), "a\nb");
    let o = d.run(&["-c", r#"cat("big.log")"#]);
    assert!(stdout(&o).len() + 1 >= bytes, "human mode");
    // IRONSHELL_HANDLE_BYTES=0 turns handles off for Strings too.
    let o = d
        .cmd()
        .env("IRONSHELL_HANDLE_BYTES", "0")
        .args(["--agent", "--workspace"])
        .arg(&d.ws)
        .args(["-c", r#"cat("big.log")"#])
        .output()
        .unwrap();
    assert_eq!(stdout(&o).len() + 1, bytes);
}

#[test]
fn m2_redaction_applies_before_the_string_is_kept() {
    let d = Dirs::new("m2r");
    let mut text = String::new();
    let secret = ["hunter2", "pw", "Zq9"].concat();
    text.push_str(&format!("password={secret}\n"));
    for i in 0..5000 {
        text.push_str(&format!(
            "line {i} of filler text that is long enough to matter\n"
        ));
    }
    std::fs::write(d.ws.join("s.log"), &text).unwrap();
    let o = d.agent(&["-c", r#"cat("s.log")"#]);
    let out = stdout(&o);
    assert!(out.starts_with("@handle"), "{out}");
    assert!(!out.contains(&secret), "{out}");
    let id = out
        .lines()
        .next()
        .unwrap()
        .trim_start_matches("@handle ")
        .to_string();
    let o = d.agent(&["-c", &format!(r#"handle("{id}") | lines | take(1)"#)]);
    assert!(!stdout(&o).contains(&secret), "{}", stdout(&o));
}

// ── M5: syslog stamps ────────────────────────────────────────────────────

#[test]
fn m5_a_syslog_stamp_is_read_in_the_current_year() {
    let d = Dirs::new("m5");
    let year = eval(&d, r#"slice(now_iso(), 0, 4)"#);
    assert_eq!(
        eval(&d, r#"date_parse("Nov 30 13:55:36")"#),
        format!("{year}-11-30T13:55:36Z")
    );
    assert_eq!(
        eval(&d, r#"date_parse("Nov  1 03:05:06")"#),
        format!("{year}-11-01T03:05:06Z")
    );
    // The tester's call, with a format that names no year.
    assert_eq!(
        eval(&d, r#"date_parse("Nov 20 10:00:06", "%b %d %H:%M:%S")"#),
        format!("{year}-11-20T10:00:06Z")
    );
    // A format that names the year is not given one.
    let o = d.run(&["-c", r#"date_parse("Nov 20 10:00:06", "%Y %b %d")"#]);
    assert!(!o.status.success());
    let o = d.run(&["-c", r#"date_parse("Foo 20 10:00:06")"#]);
    assert!(!o.status.success());
}

// ── M7: aggregates no longer copy their input ────────────────────────────

#[test]
fn m7_aggregates_answer_as_before() {
    let d = Dirs::new("m7");
    assert_eq!(
        eval(
            &d,
            r#"rows = arr.range(1000) | map(fn(i) => {n: i}); [len(rows), sum(rows | map(.n)), avg([1, 2, 3]), product([2, 3]), len(keys({a: 1, b: 2})), len(values({a: 1}))]"#
        )
        .split_whitespace()
        .collect::<String>(),
        "[1000,499500,2.0,6,2,1]"
    );
    // A piped value reaches the stage, and the next statement sees none.
    assert_eq!(
        eval(&d, r#"[3, 1, 2] | sort_by(fn(x) => x) | take(2)"#)
            .split_whitespace()
            .collect::<String>(),
        "[1,2]"
    );
    assert_eq!(eval(&d, r#""hello" | slice(1, len("hello"))"#), "ello");
}
