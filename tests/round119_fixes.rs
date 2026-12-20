//! Round 119: a test pass over the round 115 fixes, and what it found.
//!
//! 1. `date_parse` with an IANA `%Z` read a clock time in a spring-forward
//!    gap with the offset after the change (`02:30` New York on 2024-03-10
//!    was 06:30Z, which is 01:30 EST); it is now read as Python's zoneinfo
//!    and Temporal's "compatible" read it (07:30Z).
//! 2. `from_yaml`: a line that opens a flow collection but does not parse as
//!    one (`[: x]`, `[&a k: v, *a]`, `[a, b]: c`) was read as a block
//!    mapping whose key starts with `[`; it is refused now. An anchor or
//!    alias on a flow key (`{&a k: v}`) and an empty flow key (`{: x}`) are
//!    refused, as the block reader refuses them, and an explicit key in a
//!    flow collection (`[? k : v]`, `{? k}`) is read as YAML reads it.
//! 3. `ish -b`: an operand naming standard input (`/dev/stdin`) of an
//!    in-process tool whose `<` is an endless device was refused as an
//!    endless input (or held 512 MB before a program stage), where bash reads
//!    the device; `read -r -n N < /dev/urandom` was refused too; and
//!    `read -n N` counted NUL bytes, which bash drops, as characters.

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
        let root = std::env::temp_dir().join(format!("ish-r119-{tag}-{id}"));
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
fn r119_iana_zone_reads_a_gap_time_with_the_offset_before_the_change() {
    let d = Dirs::new("tz");
    for (text, want) in [
        // Spring forward: 02:30 does not exist; read as 03:30 EDT.
        ("2024-03-10 02:30 America/New_York", "2024-03-10T07:30:00Z"),
        // Fall back: 01:30 happens twice; the first (EDT) is taken.
        ("2024-11-03 01:30 America/New_York", "2024-11-03T05:30:00Z"),
        ("2024-03-31 02:30 Europe/Berlin", "2024-03-31T01:30:00Z"),
        ("2024-07-01 12:00 Europe/Berlin", "2024-07-01T10:00:00Z"),
    ] {
        let got = d
            .json(&format!("date_parse(\"{text}\", \"%Y-%m-%d %H:%M %Z\")"))
            .unwrap_or_else(|e| panic!("{text}: {e}"));
        assert_eq!(got, serde_json::json!(want), "{text}");
    }
}

#[test]
fn r119_yaml_flow_collections_that_do_not_parse_are_refused() {
    let d = Dirs::new("yaml-refuse");
    for (src, says) in [
        ("[: x]", "flow collection"),
        ("[&x a: b, *x]", "anchor or alias on a mapping key"),
        ("{&x a: b}", "anchor or alias on a mapping key"),
        ("{: x}", "flow collection"),
        ("[a, b]: c", "complex mapping key"),
        ("[? [a]: b]", "complex mapping key"),
    ] {
        let err = d
            .json(&format!("from_yaml(\"{src}\")"))
            .expect_err(&format!("{src} must be refused"));
        assert!(err.contains("E_BAD_VALUE"), "{src}: {err}");
        assert!(err.contains(says), "{src}: {err}");
    }
}

#[test]
fn r119_yaml_explicit_keys_in_flow_collections() {
    let d = Dirs::new("yaml-explicit");
    for (src, want) in [
        ("[? x : y]", serde_json::json!([{"x": "y"}])),
        ("{? x : y}", serde_json::json!({"x": "y"})),
        ("[? a]", serde_json::json!([{"a": null}])),
        ("{? a, b: 1}", serde_json::json!({"a": null, "b": 1})),
        ("k: [? x : y]", serde_json::json!({"k": [{"x": "y"}]})),
        // Still as before: an anchor on a value, a plain `?a` scalar.
        ("[&x a, *x]", serde_json::json!(["a", "a"])),
        ("[a: &y b, *y]", serde_json::json!([{"a": "b"}, "b"])),
        ("[?a]", serde_json::json!(["?a"])),
        ("[a, b: c]", serde_json::json!(["a", {"b": "c"}])),
    ] {
        let got = d
            .json(&format!("from_yaml(\"{src}\")"))
            .unwrap_or_else(|e| panic!("{src}: {e}"));
        assert_eq!(got, want, "{src}");
    }
}

#[test]
fn r119_posix_dev_stdin_operand_of_an_endless_device_is_the_device() {
    let d = Dirs::new("devstdin");
    for (script, want) in [
        ("head -c 2 /dev/stdin < /dev/zero | wc -c", "2\n"),
        ("head -c 5 /dev/fd/0 < /dev/urandom | wc -c", "5\n"),
        ("cat /dev/stdin < /dev/zero | head -c 3 | wc -c", "3\n"),
        ("head -c 2 /dev/stdin < /dev/zero > o; wc -c < o", "2\n"),
        ("sed 1q /dev/stdin < /dev/urandom | wc -l", "1\n"),
    ] {
        let (code, out, err) = d.sh(script);
        assert_eq!(code, Some(0), "{script}: {err}");
        assert_eq!(out.trim_start(), want, "{script}: {err}");
    }
    // A reader of all of it is still refused, by either name.
    for script in ["cat /dev/stdin < /dev/zero", "wc -c /dev/stdin < /dev/zero"] {
        let (code, _, err) = d.sh(script);
        assert_eq!(code, Some(1), "{script}: {err}");
        assert!(err.contains("endless input"), "{script}: {err}");
    }
}

#[test]
fn r119_posix_read_n_of_an_endless_device_and_nul_bytes() {
    let d = Dirs::new("readn");
    let (code, out, err) = d.sh("read -r -n 3 x < /dev/urandom; echo $?");
    assert_eq!((code, out.as_str()), (Some(0), "0\n"), "{err}");
    let (code, out, err) = d.sh("{ read -r -n 2 a; read -r -n 2 b; echo ok; } < /dev/urandom");
    assert_eq!((code, out.as_str()), (Some(0), "ok\n"), "{err}");
    let (code, out, err) = d.sh("read -r l < /dev/urandom; echo $?");
    assert_eq!((code, out.as_str()), (Some(0), "0\n"), "{err}");
    // A read that never gets what it wants never ends in bash: refused, as
    // before (the loop's own status is its last body's, as before).
    let (code, _, err) = d.sh("read -r -n 2 x < /dev/zero");
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("endless input"), "{err}");
    let (_, _, err) = d.sh("while read -r l; do :; done < /dev/urandom");
    assert!(err.contains("endless input"), "{err}");
    // NUL bytes are dropped and not counted, as in bash.
    let (code, out, err) = d.sh(r#"printf 'a\0b\0cd' | { read -r -n 2 x; echo "$x"; }"#);
    assert_eq!((code, out.as_str()), (Some(0), "ab\n"), "{err}");
    let (code, out, err) = d.sh(r#"printf '\0\0\0' | { read -r -n 2 x; echo "[$x] $?"; }"#);
    assert_eq!((code, out.as_str()), (Some(0), "[] 1\n"), "{err}");
}
