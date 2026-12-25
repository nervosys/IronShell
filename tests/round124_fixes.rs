//! Round 124: the last LOW notes of round 119's and round 120's reviews.
//!
//! 1. `ish -b`: an operand `/dev/stdin` of a command whose input is an endless
//!    device (`head -c 2 /dev/stdin /dev/stdin < /dev/zero`) was rewritten to
//!    the device's name (round 119), so `head`'s headers and `grep -H` named
//!    `/dev/zero` where bash names `/dev/stdin`. The rewritten operand keeps
//!    the name it was written as.
//! 2. YAML: a `?` before `,`, `]`, `}` or the end of a flow collection is the
//!    explicit-key indicator, as YAML 1.2 and PyYAML read it: `[?]` and `[?, a]`
//!    are an entry with an empty (null) key, which a Record cannot hold, so they
//!    are refused by name as the block form `? ` then `: v` is (they were the
//!    text `?`), and `{k: ?}`, which PyYAML refuses, is refused (it was the text
//!    `?`). `[? ]`, `{? }` and `{? : 1}` get the same refusal instead of a JSON
//!    parse error. `[-]` stays the text `-`, as in PyYAML.

use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

struct Dirs {
    root: PathBuf,
    ws: PathBuf,
    session: PathBuf,
}

impl Dirs {
    fn new(tag: &str) -> Self {
        let id = uuid::Uuid::new_v4();
        let root = std::env::temp_dir().join(format!("ish-r124-{tag}-{id}"));
        let ws = root.join("ws");
        let session = root.join("session");
        for d in [&ws, &session] {
            std::fs::create_dir_all(d).unwrap();
        }
        Self { root, ws, session }
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_ish"))
            .args(["--timeout", "60"])
            .args(args)
            .current_dir(&self.ws)
            .env("IRONSHELL_SESSION_DIR", &self.session)
            .env("IRONSHELL_MEMORY_LIMIT_MB", "1024")
            .env("NO_COLOR", "1")
            .env_remove("IRONSHELL_MODE")
            .env_remove("IRONSHELL_WORKSPACE")
            .env_remove("IRONSHELL_TIMEOUT")
            .env_remove("IRONSHELL_DETERMINISTIC")
            .env_remove("IRONSHELL_ALLOW_SH")
            .stdin(Stdio::null())
            .output()
            .expect("run ish")
    }

    /// `open` of a YAML file holding `text`: the value as canonical JSON, or
    /// the error JSON on stderr.
    fn yaml(&self, text: &str) -> (bool, String) {
        std::fs::write(self.ws.join("y.yaml"), text).unwrap();
        let out = self.run(&["--deterministic", "-c", r#"open("y.yaml")"#]);
        let ok = out.status.success();
        let text = if ok { &out.stdout } else { &out.stderr };
        (ok, String::from_utf8_lossy(text).trim().to_string())
    }

    fn sh(&self, script: &str) -> (Option<i32>, String, String) {
        let out = self.run(&["-b", "-c", script]);
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }
}

impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[test]
fn r124_posix_stdin_operand_keeps_its_name_over_a_device() {
    let d = Dirs::new("devname");
    for (script, want) in [
        (
            r#"head -c 3 /dev/stdin /dev/stdin < /dev/zero | tr '\0' z"#,
            "==> /dev/stdin <==\nzzz\n==> /dev/stdin <==\nzzz",
        ),
        (
            r#"head -c 1 /dev/fd/0 /dev/null < /dev/zero | tr '\0' z"#,
            "==> /dev/fd/0 <==\nz\n==> /dev/null <==\n",
        ),
        (
            r#"head -c 1 /dev/zero /dev/stdin < /dev/zero | tr '\0' z"#,
            "==> /dev/zero <==\nz\n==> /dev/stdin <==\nz",
        ),
        (
            "grep -c -m1 x /dev/stdin /dev/null < /dev/urandom",
            "/dev/stdin:1\n/dev/null:0\n",
        ),
    ] {
        let (code, out, err) = d.sh(script);
        assert_eq!(out, want, "{script}: stderr {err}");
        assert_eq!(code, Some(0), "{script}: stderr {err}");
    }
}

#[test]
fn r124_posix_head_of_a_device_beside_a_file() {
    let d = Dirs::new("devfile");
    std::fs::write(d.ws.join("f"), "x\n").unwrap();
    // Bounded: bash finishes these, and so does ish, with the same bytes.
    for (script, want) in [
        (
            "head -c 1 /dev/zero /dev/null | tr '\\0' z",
            "==> /dev/zero <==\nz\n==> /dev/null <==\n",
        ),
        (
            "head -c 2 f /dev/zero | tr '\\0' z",
            "==> f <==\nx\n\n==> /dev/zero <==\nzz",
        ),
        ("head -c 100000 f /dev/zero | wc -c", "100031\n"),
        ("head -c 2000000 /dev/zero f | wc -c", "2000031\n"),
        // A program after it: no second try on a longer prefix (it was 65568).
        ("head -c 2000000 /dev/zero f | env wc -c", "2000031\n"),
        ("head -n 3 /dev/urandom f | wc -l", "7\n"),
    ] {
        let (code, out, err) = d.sh(script);
        assert_eq!(out.trim_start(), want, "{script}: stderr {err}");
        assert_eq!(code, Some(0), "{script}: stderr {err}");
    }
    // Endless in bash (`/dev/zero` has no line break): refused, never cut short.
    for script in [
        "head -n1 /dev/zero f | wc -c",
        "head -n1 f /dev/zero | wc -c",
    ] {
        let (code, out, err) = d.sh(script);
        assert_eq!(out, "", "{script}: stderr {err}");
        assert_eq!(code, Some(1), "{script}");
        assert!(err.contains("an endless input"), "{script}: {err}");
    }
    let (code, out, err) = d.sh("set -o pipefail; head -n1 /dev/zero f | env wc -c; echo st=$?");
    assert!(err.contains("an endless input"), "{err}");
    assert!(out.ends_with("st=1\n"), "{out}");
    assert_eq!(code, Some(0));
}

#[test]
fn r124_yaml_question_mark_before_a_flow_indicator() {
    let d = Dirs::new("yamlq");
    // Refused, naming the empty key.
    for text in ["[?]", "[?, a]", "[? ]", "{? }", "{? : 1}", "{k: [?]}"] {
        let (ok, out) = d.yaml(text);
        assert!(!ok, "{text} should be refused: {out}");
        assert!(out.contains("with no key is a null key"), "{text}: {out}");
    }
    // Refused as PyYAML refuses them: an indicator where a value goes.
    for text in ["{k: ?}", "{k: ? x}"] {
        let (ok, out) = d.yaml(text);
        assert!(!ok, "{text} should be refused: {out}");
        assert!(out.contains("is not allowed here"), "{text}: {out}");
    }
    // Read as PyYAML reads them.
    for (text, want) in [
        ("[? a]", r#"[{"a":null}]"#),
        ("[? a: 1]", r#"[{"a":1}]"#),
        ("[-]", r#"["-"]"#),
        ("{k: -}", r#"{"k":"-"}"#),
        ("[a?]", r#"["a?"]"#),
        ("{k: a?}", r#"{"k":"a?"}"#),
        (r#"["?"]"#, r#"["?"]"#),
        ("[?a]", r#"["?a"]"#),
        ("{?a: 1}", r#"{"?a":1}"#),
    ] {
        let (ok, out) = d.yaml(text);
        assert!(ok, "{text}: {out}");
        assert_eq!(out, want, "{text}");
    }
}
