//! Private secret entry (`secret_read`, `input.secret`, `input_read_password`,
//! `ish -b`'s `read -s`) and the registry that keeps what was typed out of
//! every output and persistence path (src/secret_input.rs).
//!
//! No test has a terminal: the answers come from a piped stdin, which is the
//! no-terminal path, and every path registers what it read. The terminal path
//! (echo off, the guard that restores the mode, line editing) is unit-tested in
//! the module through its `Tty` seam. Every child has a hard deadline.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const SECRET: &str = "hunter2-Tok3n";
const DEADLINE: Duration = Duration::from_secs(30);

struct Out {
    stdout: String,
    stderr: String,
    code: Option<i32>,
}

impl Out {
    fn all(&self) -> String {
        format!("{}\n{}", self.stdout, self.stderr)
    }
    fn hides(&self, secret: &str) {
        assert!(
            !self.all().contains(secret),
            "the secret leaked:\nstdout: {}\nstderr: {}",
            self.stdout,
            self.stderr
        );
    }
}

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "ish_secret_input_{}_{tag}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Runs `ish args...` in `dir` with `stdin` piped, then closed.
fn ish(dir: &Path, args: &[&str], stdin: &str, envs: &[(&str, &str)]) -> Out {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ish"));
    cmd.args(args)
        .current_dir(dir)
        .env("IRONSHELL_SESSION_DIR", dir.join("session"))
        .env("IRONSHELL_DATA_HOME", dir.join("data"))
        .env("IRONSHELL_CONFIG_HOME", dir.join("config"))
        .env("NO_COLOR", "1")
        .env_remove("IRONSHELL_MODE")
        .env_remove("IRONSHELL_REDACT")
        .env_remove("IRONSHELL_DETERMINISTIC")
        .env_remove("IRONSHELL_AI")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn ish");
    {
        let mut si = child.stdin.take().unwrap();
        let _ = si.write_all(stdin.as_bytes());
    }
    let mut so = child.stdout.take().unwrap();
    let mut se = child.stderr.take().unwrap();
    let to = std::thread::spawn(move || {
        let mut s = Vec::new();
        let _ = so.read_to_end(&mut s);
        s
    });
    let te = std::thread::spawn(move || {
        let mut s = Vec::new();
        let _ = se.read_to_end(&mut s);
        s
    });
    let started = Instant::now();
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        if started.elapsed() > DEADLINE {
            let _ = child.kill();
            let _ = child.wait();
            panic!("ish {args:?} ran past {DEADLINE:?}");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    Out {
        stdout: String::from_utf8_lossy(&to.join().unwrap()).into_owned(),
        stderr: String::from_utf8_lossy(&te.join().unwrap()).into_owned(),
        code: status.code(),
    }
}

fn c(dir: &Path, code: &str, stdin: &str, envs: &[(&str, &str)]) -> Out {
    ish(dir, &["-c", code], stdin, envs)
}

fn files_under(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(files_under(&p));
        } else if let Ok(bytes) = std::fs::read(&p) {
            out.push((p, bytes));
        }
    }
    out
}

fn no_file_holds(dir: &Path, secret: &str) {
    for (p, bytes) in files_under(dir) {
        assert!(
            !String::from_utf8_lossy(&bytes).contains(secret),
            "{} holds the secret",
            p.display()
        );
    }
}

#[test]
fn a_secret_read_from_a_pipe_is_hidden_in_every_human_output() {
    let dir = scratch("human");
    let code = r#"t = secret_read("Token: ")
print(t)
print("Authorization: Bearer ${t}")
dbg({tok: t, n: len(t)})
[t, "x${t}y", len(t)]"#;
    for redact in ["on", "off"] {
        let out = c(
            &dir,
            code,
            &format!("{SECRET}\n"),
            &[("IRONSHELL_REDACT", redact)],
        );
        assert_eq!(out.code, Some(0), "{}", out.all());
        out.hides(SECRET);
        assert!(out.stdout.contains("[REDACTED]"), "{}", out.stdout);
        assert!(out.stdout.contains("x[REDACTED]y"), "{}", out.stdout);
        assert!(
            out.all().contains(&SECRET.len().to_string()),
            "{}",
            out.all()
        );
        assert!(
            out.stderr.contains("Token: "),
            "the prompt goes to stderr: {}",
            out.stderr
        );
    }
}

#[test]
fn the_value_works_as_a_string() {
    let dir = scratch("string");
    let out = c(
        &dir,
        &format!(
            r#"t = secret_read(); [t == "{SECRET}", len(t), upper(t) == "{}"]"#,
            SECRET.to_uppercase()
        ),
        &format!("{SECRET}\n"),
        &[],
    );
    assert_eq!(out.code, Some(0), "{}", out.all());
    assert_eq!(out.stdout.trim(), format!("[true, {}, true]", SECRET.len()));
}

#[test]
fn input_secret_and_input_read_password_use_the_same_registry() {
    let dir = scratch("module");
    let out = c(&dir, "t = input.secret(); t", &format!("{SECRET}\n"), &[]);
    assert_eq!(out.stdout.trim(), "[REDACTED]", "{}", out.all());
    let out = c(
        &dir,
        "p = input_read_password(); [p]",
        &format!("{SECRET}\n"),
        &[],
    );
    out.hides(SECRET);
    assert_eq!(out.stdout.trim(), r#"["[REDACTED]"]"#, "{}", out.all());
}

#[test]
fn deterministic_json_aecon_and_budget_pages_hide_it() {
    let dir = scratch("forms");
    let stdin = format!("{SECRET}\n");
    let out = ish(
        &dir,
        &[
            "--deterministic",
            "-c",
            r#"t = secret_read(); {k: t, list: [t, 1]}"#,
        ],
        &stdin,
        &[],
    );
    out.hides(SECRET);
    assert_eq!(
        out.stdout.trim(),
        r#"{"k":"[REDACTED]","list":["[REDACTED]",1]}"#
    );
    let out = c(
        &dir,
        r#"t = secret_read(); aecon([{a: t, b: 1}, {a: "z", b: 2}])"#,
        &stdin,
        &[],
    );
    out.hides(SECRET);
    assert!(out.stdout.contains("[REDACTED]"), "{}", out.stdout);
    let out = ish(
        &dir,
        &[
            "--budget",
            "40",
            "-c",
            r#"t = secret_read(); range(0, 50) | map(fn(i) => {i: i, t: t})"#,
        ],
        &stdin,
        &[],
    );
    out.hides(SECRET);
}

#[test]
fn error_messages_and_hints_hide_it() {
    let dir = scratch("errors");
    let stdin = format!("{SECRET}\n");
    let code = r#"t = secret_read(); error("could not log in with ${t}", {token: t})"#;
    for args in [vec!["-c", code], vec!["--deterministic", "-c", code]] {
        let out = ish(&dir, &args, &stdin, &[("IRONSHELL_REDACT", "off")]);
        assert_ne!(out.code, Some(0));
        out.hides(SECRET);
        assert!(out.stderr.contains("[REDACTED]"), "{}", out.stderr);
    }
    // A builtin's own refusal that echoes the value.
    let out = c(&dir, "t = secret_read(); int(t)", &stdin, &[]);
    out.hides(SECRET);
    // A caught error shown as a value.
    let out = c(
        &dir,
        r#"t = secret_read(); try { int(t) } catch e { e }"#,
        &stdin,
        &[],
    );
    out.hides(SECRET);
}

#[test]
fn a_short_secret_is_hidden_as_a_value_and_a_word_only() {
    let dir = scratch("short");
    let out = c(
        &dir,
        r#"p = secret_read(); [p, "pin ${p}.", "x${p}y"]"#,
        "4321\n",
        &[],
    );
    assert_eq!(
        out.stdout.trim(),
        r#"["[REDACTED]", "pin [REDACTED].", "x4321y"]"#,
        "{}",
        out.all()
    );
    // A number whose text is the secret is hidden too.
    let out = c(&dir, "p = secret_read(); int(p) + 0", "4321\n", &[]);
    assert_eq!(out.stdout.trim(), "[REDACTED]", "{}", out.all());
}

#[test]
fn a_secret_of_one_to_three_characters_is_hidden_only_as_a_whole_value_or_line() {
    let dir = scratch("tiny");
    // A one-character `read -s` answer: its own line is hidden, an unrelated
    // standalone `1` in later output is not.
    let out = ish(
        &dir,
        &[
            "-b",
            "-c",
            r#"read -s C; echo "$C"; echo "step 1 of 2"; echo "x 1""#,
        ],
        "1\n",
        &[],
    );
    assert_eq!(out.code, Some(0), "{}", out.all());
    assert_eq!(
        out.stdout.replace("\r\n", "\n"),
        "[REDACTED]\nstep 1 of 2\nx 1\n",
        "{}",
        out.all()
    );
    // The same in IronShell: a whole value is hidden, a word inside text is not.
    let out = c(
        &dir,
        r#"p = secret_read(); [p, "step ${p} of 2"]"#,
        "1\n",
        &[],
    );
    assert_eq!(
        out.stdout.trim(),
        r#"["[REDACTED]", "step 1 of 2"]"#,
        "{}",
        out.all()
    );
    // A 4-digit PIN is still hidden as a word and as its own line.
    let out = ish(
        &dir,
        &[
            "-b",
            "-c",
            r#"read -s PIN; echo "$PIN"; echo "pin $PIN."; echo "x${PIN}y""#,
        ],
        "4321\n",
        &[],
    );
    assert_eq!(out.code, Some(0), "{}", out.all());
    assert_eq!(
        out.stdout.replace("\r\n", "\n"),
        "[REDACTED]\npin [REDACTED].\nx4321y\n",
        "{}",
        out.all()
    );
}

#[test]
fn forget_and_clear_answer_the_count_removed() {
    let dir = scratch("forget");
    let out = c(
        &dir,
        r#"t = secret_read(); n = secret_forget(t); [n, secret_forget(t), t == "hunter2-Tok3n"]"#,
        &format!("{SECRET}\n"),
        &[],
    );
    assert_eq!(out.stdout.trim(), "[1, 0, true]", "{}", out.all());
    let out = c(
        &dir,
        r#"a = secret_read(); b = secret_read(); n = secret_clear(); [n, secret_clear(), a]"#,
        &format!("{SECRET}\nsecond-secret\n"),
        &[],
    );
    assert_eq!(
        out.stdout.trim(),
        format!(r#"[2, 0, "{SECRET}"]"#),
        "{}",
        out.all()
    );
}

#[test]
fn confirm_empty_and_closed_stdin() {
    let dir = scratch("confirm");
    let out = c(
        &dir,
        r#"t = secret_read("T: ", {confirm: true}); len(t)"#,
        &format!("{SECRET}\n{SECRET}\n"),
        &[],
    );
    assert_eq!(out.stdout.trim(), SECRET.len().to_string(), "{}", out.all());
    assert!(out.stderr.contains("Again: "), "{}", out.stderr);
    let out = c(
        &dir,
        r#"(try { secret_read("T: ", {confirm: true}) } catch e { e.error.code })"#,
        &format!("{SECRET}\nother-answer\n"),
        &[],
    );
    assert_eq!(out.stdout.trim(), "E_BAD_ARG", "{}", out.all());
    out.hides(SECRET);
    let out = c(
        &dir,
        r#"(try { secret_read() } catch e { e.error.code })"#,
        "\n",
        &[],
    );
    assert_eq!(out.stdout.trim(), "E_NO_UI", "{}", out.all());
    let out = c(
        &dir,
        r#"len(secret_read("", {allow_empty: true}))"#,
        "\n",
        &[],
    );
    assert_eq!(out.stdout.trim(), "0", "{}", out.all());
    let out = c(
        &dir,
        r#"(try { secret_read() } catch e { e.error.code })"#,
        "",
        &[],
    );
    assert_eq!(out.stdout.trim(), "E_NO_UI", "{}", out.all());
    let out = c(
        &dir,
        r#"(try { secret_read("T", {mask: "**"}) } catch e { e.error.code })"#,
        "",
        &[],
    );
    assert_eq!(out.stdout.trim(), "E_BAD_ARG", "{}", out.all());
}

#[test]
fn agent_mode_is_no_ui_before_anything_is_read() {
    let dir = scratch("agent");
    for code in ["secret_read()", "input.secret()", "input_read_password()"] {
        let out = ish(&dir, &["--agent", "-c", code], &format!("{SECRET}\n"), &[]);
        assert_ne!(out.code, Some(0));
        assert!(
            out.stderr.contains("E_NO_UI") || out.stderr.contains("E_NEEDS_APPROVAL"),
            "{code}: {}",
            out.all()
        );
    }
    let out = ish(
        &dir,
        &["--agent", "-c", "secret_read()"],
        &format!("{SECRET}\n"),
        &[],
    );
    assert!(out.stderr.contains("E_NO_UI"), "{}", out.all());
}

#[test]
fn ish_b_read_s_registers_what_it_reads() {
    let dir = scratch("posix");
    let script = r#"read -s T; echo "tok=$T"; echo "err $T" >&2; printf '%s\n' "$T" | tr a-z A-Z; echo "${#T}""#;
    for redact in ["on", "off"] {
        let out = ish(
            &dir,
            &["-b", "-c", script],
            &format!("{SECRET}\n"),
            &[("IRONSHELL_REDACT", redact)],
        );
        assert_eq!(out.code, Some(0), "{}", out.all());
        out.hides(SECRET);
        assert!(out.stdout.contains("tok=[REDACTED]"), "{}", out.stdout);
        assert!(out.stderr.contains("err [REDACTED]"), "{}", out.stderr);
        assert!(
            out.stdout.contains(&SECRET.len().to_string()),
            "{}",
            out.stdout
        );
        // An upper-cased copy is a transformed copy: it is not recognised.
        assert!(
            out.stdout.contains(&SECRET.to_uppercase()),
            "{}",
            out.stdout
        );
    }
    // -r, -p and two names: each field is registered.
    let out = ish(
        &dir,
        &["-b", "-c", r#"read -rs -p 'P: ' U P; echo "$U:$P""#],
        &format!("alice-account {SECRET}\n"),
        &[],
    );
    out.hides(SECRET);
    assert!(
        out.stdout.contains("[REDACTED]:[REDACTED]"),
        "{}",
        out.stdout
    );
    // Without -s nothing is registered.
    let out = ish(
        &dir,
        &["-b", "-c", r#"read T; echo "$T""#],
        &format!("{SECRET}\n"),
        &[],
    );
    assert!(out.stdout.contains(SECRET), "{}", out.stdout);
}

#[test]
fn the_audit_log_and_the_record_never_hold_it() {
    let dir = scratch("audit");
    let log = dir.join("audit.log");
    let out = c(
        &dir,
        &format!(
            r#"t = secret_read(); audit_log("login", "with ${{t}}", "token ${{t}}").status; x = "{SECRET}"; 1"#
        ),
        &format!("{SECRET}\n"),
        &[
            ("IRONSHELL_AUDIT_LOG", log.to_str().unwrap()),
            ("IRONSHELL_RECORD", "full"),
        ],
    );
    assert_eq!(out.code, Some(0), "{}", out.all());
    let text = std::fs::read_to_string(&log).expect("the audit log was written");
    assert!(text.contains("[REDACTED]"), "{text}");
    assert!(!text.contains(SECRET), "{text}");
    no_file_holds(&dir.join("session"), SECRET);
}

#[test]
fn the_journal_on_disk_never_holds_it() {
    let dir = scratch("journal");
    let out = c(
        &dir,
        r#"t = secret_read(); file.write("f.txt", "token=${t}"); file.write("f.txt", "other"); file.write("f.txt", "third"); journal().steps"#,
        &format!("{SECRET}\n"),
        &[("IRONSHELL_JOURNAL", "on")],
    );
    assert_eq!(out.code, Some(0), "{}", out.all());
    out.hides(SECRET);
    let journal = files_under(&dir.join("session"));
    assert!(!journal.is_empty(), "the journal wrote nothing");
    no_file_holds(&dir.join("session"), SECRET);
    assert!(
        journal
            .iter()
            .any(|(_, b)| String::from_utf8_lossy(b).contains("entered privately")),
        "the withheld step says why"
    );
}

#[test]
fn history_saves_a_typed_secret_replaced_and_skips_a_leading_space() {
    let dir = scratch("history");
    let stdin = format!(
        "t = secret_read()\n{SECRET}\nx = \"{SECRET}\"\n y = \"private-line\"\nlen(t)\nexit\n"
    );
    let out = ish(&dir, &[], &stdin, &[]);
    out.hides(SECRET);
    let history = std::fs::read_to_string(dir.join("data").join("history")).unwrap_or_default();
    assert!(
        history.contains("t = secret_read()"),
        "history: {history:?}\n{}",
        out.all()
    );
    assert!(
        history.contains(r#"x = "[REDACTED]""#),
        "history: {history:?}"
    );
    assert!(!history.contains(SECRET), "history: {history:?}");
    assert!(!history.contains("private-line"), "history: {history:?}");
}

#[test]
fn explain_effects_output_hides_it() {
    let dir = scratch("explain");
    let out = c(
        &dir,
        r#"t = secret_read(); explain_effects("web_get(\"https://example.com/" + t + "\")")"#,
        &format!("{SECRET}\n"),
        &[],
    );
    out.hides(SECRET);
}

/// A model provider on loopback that answers once and hands back the body of
/// the request it got.
fn one_shot_provider() -> (String, std::sync::mpsc::Receiver<String>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let Ok((mut s, _)) = listener.accept() else {
            return;
        };
        s.set_read_timeout(Some(Duration::from_secs(10))).ok();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let body = loop {
            let n = s.read(&mut chunk).unwrap_or(0);
            if n == 0 {
                break String::from_utf8_lossy(&buf).into_owned();
            }
            buf.extend_from_slice(&chunk[..n]);
            let text = String::from_utf8_lossy(&buf).into_owned();
            if let Some(end) = text.find("\r\n\r\n") {
                let len = text[..end]
                    .lines()
                    .find_map(|l| {
                        let l = l.to_ascii_lowercase();
                        l.strip_prefix("content-length:")
                            .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                    })
                    .unwrap_or(0);
                if buf.len() >= end + 4 + len {
                    break text;
                }
            }
        };
        let reply = r#"{"choices":[{"message":{"content":"ok"}}]}"#;
        let _ = write!(
            s,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
            reply.len()
        );
        let _ = tx.send(body);
    });
    (format!("http://127.0.0.1:{port}/v1"), rx)
}

#[test]
fn a_prompt_sent_to_an_ai_provider_never_carries_it() {
    let dir = scratch("ai");
    let (base, rx) = one_shot_provider();
    let out = c(
        &dir,
        r#"t = secret_read(); ai("Log in with the token ${t} please")"#,
        &format!("{SECRET}\n"),
        &[("IRONSHELL_AI", "compat"), ("IRONSHELL_COMPAT_BASE", &base)],
    );
    let request = rx
        .recv_timeout(Duration::from_secs(20))
        .unwrap_or_else(|_| panic!("the provider got no request: {}", out.all()));
    assert!(
        !request.contains(SECRET),
        "the model received the secret: {request}"
    );
    assert!(request.contains("[REDACTED]"), "{request}");
    out.hides(SECRET);
}

/// In-process: handle files written to the session directory, and the AECON
/// renderer's handle preview, through the library API.
#[test]
fn handle_files_on_disk_never_hold_it() {
    let dir = scratch("handles");
    std::env::set_var("IRONSHELL_SESSION_DIR", dir.join("session"));
    let secret = "handle-secret-Zq9";
    assert!(ironshell::secret_input::register(secret));
    let rows: Vec<ironshell::value::Value> = (0..400)
        .map(|i| {
            let mut m = std::collections::BTreeMap::new();
            m.insert("i".to_string(), ironshell::value::Value::Int(i));
            m.insert(
                "t".to_string(),
                ironshell::value::Value::Str(format!("Bearer {secret}")),
            );
            ironshell::value::Value::Record(m)
        })
        .collect();
    let h = ironshell::handles::put(ironshell::value::Value::Array(rows), 100_000).expect("put");
    let files = files_under(&dir.join("session"));
    assert!(!files.is_empty(), "no handle file was written for {}", h.id);
    no_file_holds(&dir.join("session"), secret);
    assert_eq!(ironshell::secret_input::forget(secret), 1);
}
