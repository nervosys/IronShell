//! Round 120: a test pass over the round 119 fixes, and what it found.
//!
//! 1. `ish -b`: `grep` named an endless device as an operand (`grep -m1 x
//!    /dev/urandom`, and so `grep x /dev/stdin < /dev/urandom` after round
//!    119's rewrite) as `No such file or directory`, exit 2; a `grep` that
//!    prints no lines but stops (`-m1 -c`, `-l`, `-L`) on a device was
//!    refused as an endless input, while `cat /dev/urandom | grep -m1 -c x`
//!    ran. `tr a b /dev/stdin < /dev/zero` named `/dev/zero` in GNU's
//!    `extra operand` error.
//! 2. `ish -b`: `read -n N` took a newline that follows the N-th character
//!    with it, so `while read -r -n1 c` saw four characters of `ab\ncd\n`
//!    where bash sees six reads (`a b '' c d ''`); a byte that starts no
//!    UTF-8 character was no character of the count, so `read -r -n 3 x <
//!    /dev/urandom` took 5 or more; and under the script's own C locale the
//!    count is in bytes, as bash's.
//! 3. `from_yaml`: a flow item, key or value that starts with `- ` or a
//!    value that starts with `? ` (`[- a]`, `{k: - b}`) was read as the text
//!    `- a`, which PyYAML refuses; and a flow mapping key with no value
//!    (`{x}`, `{x, y: 1}`) was refused as "not valid JSON" where it is null.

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
        let root = std::env::temp_dir().join(format!("ish-r120-{tag}-{id}"));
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

    fn json(&self, expr: &str) -> Result<serde_json::Value, String> {
        let out = self.run(&["--deterministic", "-c", expr]);
        if out.status.success() {
            Ok(serde_json::from_slice(&out.stdout).expect("deterministic json"))
        } else {
            Err(String::from_utf8_lossy(&out.stderr).into_owned())
        }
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
fn r120_posix_grep_reads_an_endless_device_operand() {
    let d = Dirs::new("grep");
    for (script, want) in [
        ("grep -m1 -a -c x /dev/urandom", "1\n"),
        ("grep -m1 -a -c x < /dev/urandom", "1\n"),
        ("grep -m3 -a -c x /dev/stdin < /dev/urandom", "3\n"),
        ("grep -a -l x < /dev/urandom", "(standard input)\n"),
        ("grep -l x /dev/urandom", "/dev/urandom\n"),
        (
            "grep -m1 -a -H -c x /dev/urandom /dev/null",
            "/dev/urandom:1\n/dev/null:0\n",
        ),
        ("grep -q -a x /dev/urandom; echo $?", "0\n"),
        ("grep -m1 -a x /dev/urandom | wc -l", "1\n"),
    ] {
        let (code, out, err) = d.sh(script);
        assert_eq!((code, out.as_str()), (Some(0), want), "{script}: {err}");
    }
    // A grep that never stops is refused, as before (bash never ends).
    for script in ["grep -a -c x < /dev/urandom", "grep -m1 -c . < /dev/zero"] {
        let (code, _, err) = d.sh(script);
        assert_eq!(code, Some(1), "{script}: {err}");
        assert!(err.contains("endless input"), "{script}: {err}");
    }
    // `tr` takes no file: GNU names the operand as written.
    let (code, _, err) = d.sh("tr a b /dev/stdin < /dev/zero");
    assert_eq!(code, Some(1), "{err}");
    assert!(
        err.contains("extra operand \u{2018}/dev/stdin\u{2019}"),
        "{err}"
    );
}

#[test]
fn r120_posix_read_n_counts_as_bash_does() {
    let d = Dirs::new("readn");
    for (script, want) in [
        (
            r#"printf 'ab\ncd\n' | { n=0; while read -r -n1 c; do n=$((n+1)); printf '[%s]' "$c"; done; echo " $n"; }"#,
            "[a][b][][c][d][] 6\n",
        ),
        (
            r#"printf 'ab\ncd\n' | { read -r -n 2 x; read -r y; echo "[$x][$y]"; }"#,
            "[ab][]\n",
        ),
        (
            r#"printf 'a\n' | { read -r -n 2 x; echo "[$x] $?"; read -r y; echo "[$y] $?"; }"#,
            "[a] 0\n[] 1\n",
        ),
        // A byte that starts no character is one; an incomplete sequence
        // takes the byte that makes it invalid. Shown with `%q`, not `od`,
        // whose columns differ between GNU and BSD (macOS).
        (
            r#"printf '\200\200\200ab' | { read -r -n 2 x; printf '%q\n' "$x"; }"#,
            "$'\\200\\200'\n",
        ),
        (
            r#"printf '\303ab' | { read -r -n 2 x; printf '%q\n' "$x"; }"#,
            "$'\\303ab'\n",
        ),
        (
            r#"printf 'a\342\202b' | { read -r -n 2 x; printf '%q\n' "$x"; }"#,
            "$'a\\342\\202b'\n",
        ),
        (
            r#"printf '\303\251\200' | { read -r -n 2 x; printf '%q\n' "$x"; }"#,
            "$'é\\200'\n",
        ),
        (
            r#"printf 'é\0é' | { read -r -n 2 x; echo "[$x] ${#x}"; }"#,
            "[éé] 2\n",
        ),
        (
            r#"printf 'éé' | { LC_ALL=C; read -r -n 2 x; echo "[$x]"; }"#,
            "[é]\n",
        ),
        ("read -r -n 3 x < /dev/urandom; echo $?", "0\n"),
    ] {
        let (code, out, err) = d.sh(script);
        assert_eq!((code, out.as_str()), (Some(0), want), "{script}: {err}");
    }
}

#[test]
fn r120_yaml_flow_block_indicators_and_keys_without_values() {
    let d = Dirs::new("yaml");
    for src in [
        "a: [- a]",
        "a: [a, - ]",
        "a: {k: - b}",
        "a: {- k: b}",
        "a: [- k: b]",
        "a: [x: - y]",
    ] {
        let err = d
            .json(&format!("from_yaml({src:?})"))
            .expect_err(&format!("{src} must be refused"));
        assert!(
            err.contains("a sequence entry is not allowed here"),
            "{src}: {err}"
        );
    }
    for src in ["a: {k: ? b}", "a: [x: ? y]"] {
        let err = d
            .json(&format!("from_yaml({src:?})"))
            .expect_err(&format!("{src} must be refused"));
        assert!(err.contains("explicit key"), "{src}: {err}");
    }
    for (src, want) in [
        ("a: {x}", serde_json::json!({"a": {"x": null}})),
        (
            "a: {x, y: 1}",
            serde_json::json!({"a": {"x": null, "y": 1}}),
        ),
        ("a: {\"x\"}", serde_json::json!({"a": {"x": null}})),
        ("a: {x y}", serde_json::json!({"a": {"x y": null}})),
        ("a: [a, -]", serde_json::json!({"a": ["a", "-"]})),
        ("a: [a, -b, -1]", serde_json::json!({"a": ["a", "-b", -1]})),
        ("a: {k: -}", serde_json::json!({"a": {"k": "-"}})),
        ("a: [? x: 1]", serde_json::json!({"a": [{"x": 1}]})),
    ] {
        let got = d
            .json(&format!("from_yaml({src:?})"))
            .unwrap_or_else(|e| panic!("{src}: {e}"));
        assert_eq!(got, want, "{src}");
    }
}
