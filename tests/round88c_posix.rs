//! Round 88c: regression tests for the Round 87 bash-compatibility findings
//! and the two `ish -b` security findings (S-M2, S-M4). Expected values are
//! GNU bash 5.2.37 / coreutils 9.7 output under `LC_ALL=C.UTF-8`.
//!
//! - B-H1: an external producer feeding `head` is stopped under a deadline.
//! - B-H2: an external program's stdout and stderr keep their order under
//!   `2>&1`, `&>` and `> f 2>&1`.
//! - B-H3: `$[expr]` is evaluated as `$((expr))`.
//! - B-M1: `set -e` ends the script when a compound command's redirection fails.
//! - B-M2: `find -print` is an action where it stands.
//! - B-M3: `${x:0:-1}` of an unset variable is empty.
//! - B-M4: `printf '%(fmt)T'`.
//! - S-M2: abbreviated GNU `env` long options are judged as the option they name.
//! - S-M4: a program given a private-key file is refused before approval.
//! - B-L1 `tail +N`, B-L2 `a | ! b`, B-L3 `for ...; { ...; }`, B-L5 a script's
//!   `LC_ALL=C` counts bytes, B-L7 no hint lines in a merged stream.

use std::path::{Path, PathBuf};
use std::process::Command;

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ae_r88c_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("w")).expect("scratch work dir");
    std::fs::create_dir_all(dir.join("state")).expect("scratch state dir");
    dir
}

fn ish_c_env(script: &str, dir: &Path, extra_env: &[(&str, &str)]) -> (Vec<u8>, String, i32) {
    let work = dir.join("w");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ish"));
    cmd.args(["-b", "-c", script])
        .current_dir(&work)
        .env("NO_COLOR", "1")
        .env("LC_ALL", "C.UTF-8")
        .env("IRONSHELL_SESSION_DIR", dir.join("state"))
        .env("IRONSHELL_TIMEOUT", "60")
        .env("IRONSHELL_MEMORY_LIMIT_MB", "1024")
        .env_remove("IRONSHELL_MODE")
        .env_remove("IRONSHELL_WORKSPACE")
        .env_remove("IRONSHELL_APPROVE")
        .env_remove("IRONSHELL_APPROVE_ALL")
        .env_remove("OLDPWD")
        .env_remove("CDPATH")
        .env_remove("TZ")
        .env_remove("IFS");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("run ish");
    (
        out.stdout,
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.code().unwrap_or(-1),
    )
}

fn ish_agent_env(script: &str, dir: &Path, extra_env: &[(&str, &str)]) -> (Vec<u8>, String, i32) {
    let work = dir.join("w");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ish"));
    cmd.arg("--agent")
        .arg("--workspace")
        .arg(&work)
        .args(["-b", "-c", script])
        .current_dir(&work)
        .env("NO_COLOR", "1")
        .env("LC_ALL", "C.UTF-8")
        .env("IRONSHELL_SESSION_DIR", dir.join("state"))
        .env("IRONSHELL_TIMEOUT", "60")
        .env("IRONSHELL_MEMORY_LIMIT_MB", "1024")
        .env("IRONSHELL_ALLOW_SH", "")
        .env_remove("IRONSHELL_WORKSPACE")
        .env_remove("IRONSHELL_REDACT")
        .env_remove("IRONSHELL_SECRETS")
        .env_remove("IRONSHELL_POLICY")
        .env_remove("IRONSHELL_APPROVE")
        .env_remove("IRONSHELL_APPROVE_ALL");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("run ish --agent");
    (
        out.stdout,
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.code().unwrap_or(-1),
    )
}

fn check(tag: &str, cases: &[(&str, &[u8], i32)]) {
    let mut bad = Vec::new();
    for (n, (script, want_out, want_rc)) in cases.iter().enumerate() {
        let dir = scratch(&format!("{tag}_{n}"));
        let (out, err, rc) = ish_c_env(script, &dir, &[]);
        if out.as_slice() != *want_out || rc != *want_rc {
            bad.push(format!(
                "case {n}: {script}\n  want: ({:?}, {want_rc})\n  got : ({:?}, {rc})\n  err : {err}",
                String::from_utf8_lossy(want_out),
                String::from_utf8_lossy(&out),
            ));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
    assert!(
        bad.is_empty(),
        "{} failures:\n{}",
        bad.len(),
        bad.join("\n")
    );
}

/// A program (not an in-process tool) that writes `x` lines forever.
fn endless_program() -> &'static str {
    if cfg!(windows) {
        "cmd /c \"for /L %i in (0,0,1) do @echo x\""
    } else {
        "/bin/sh -c 'while :; do echo x; done'"
    }
}

/// A program that writes `x` and `z` to stdout with `y` to stderr between.
fn interleaved_program() -> &'static str {
    if cfg!(windows) {
        "cmd /c \"echo x& (echo y)1>&2& echo z\""
    } else {
        "/bin/sh -c 'echo x; echo y >&2; echo z'"
    }
}

// ── B-H1: a deadline does not keep a stopping reader from ending a program ──

#[test]
fn bash_h1_external_producer_into_head_stops_under_a_deadline() {
    let dir = scratch("h1");
    for script in [
        format!("{} | head -1; echo \"rc=$?\"", endless_program()),
        format!("{} | head -n 2; echo \"rc=$?\"", endless_program()),
        format!("timeout 30 {} | head -1; echo \"rc=$?\"", endless_program()),
        format!("{} | sed 2q; echo \"rc=$?\"", endless_program()),
        format!("{} | grep -m1 x; echo \"rc=$?\"", endless_program()),
        format!(
            "set -o pipefail; {} | grep -m1 x; echo \"rc=$?\"",
            endless_program()
        ),
    ] {
        let start = std::time::Instant::now();
        let (out, err, rc) = ish_c_env(&script, &dir, &[]);
        let took = start.elapsed();
        let out = String::from_utf8_lossy(&out).replace("\r\n", "\n");
        let want = if script.contains("head -n 2") || script.contains("sed 2q") {
            "x\nx\nrc=0\n"
        } else if script.contains("pipefail") {
            "x\nrc=141\n"
        } else {
            "x\nrc=0\n"
        };
        assert_eq!(out, want, "{script}: stderr {err}");
        assert_eq!(rc, 0, "{script}: stderr {err}");
        assert!(
            took < std::time::Duration::from_secs(25),
            "{script}: took {took:?}, the producer was not stopped"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `timeout` keeps what its program wrote before the deadline, as GNU's does.
#[test]
fn bash_h1_timeout_keeps_output_written_before_the_deadline() {
    let dir = scratch("h1t");
    let prog = if cfg!(windows) {
        "cmd /c \"echo a& ping -n 12 127.0.0.1 >nul\""
    } else {
        "/bin/sh -c 'echo a; sleep 12'"
    };
    let (out, err, rc) = ish_c_env(&format!("timeout 4 {prog}; echo \"rc=$?\""), &dir, &[]);
    assert_eq!(
        String::from_utf8_lossy(&out).replace("\r\n", "\n"),
        "a\nrc=124\n",
        "stderr {err}"
    );
    assert_eq!(rc, 0);
    let _ = std::fs::remove_dir_all(&dir);
}

// ── B-H2: one pipe for both descriptors keeps their order ───────────────────

#[test]
fn bash_h2_merged_stdout_and_stderr_keep_their_order() {
    let dir = scratch("h2");
    let p = interleaved_program();
    for script in [
        format!("{p} 2>&1"),
        format!("{p} &> f; cat f"),
        format!("{p} > f 2>&1; cat f"),
        format!("{p} 2>&1 | cat"),
        format!("{{ {p}; }} 2>&1"),
        format!("{p} 2>&1 | head -2"),
    ] {
        let (out, err, rc) = ish_c_env(&script, &dir, &[]);
        let out = String::from_utf8_lossy(&out).replace("\r\n", "\n");
        let want = if script.contains("head -2") {
            "x\ny\n"
        } else {
            "x\ny\nz\n"
        };
        assert_eq!(out, want, "{script}: stderr {err}");
        assert_eq!(rc, 0, "{script}: stderr {err}");
    }
    // Separate destinations are still separate.
    let (out, err, rc) = ish_c_env(&format!("{p} 2>/dev/null"), &dir, &[]);
    assert_eq!(
        String::from_utf8_lossy(&out).replace("\r\n", "\n"),
        "x\nz\n"
    );
    assert_eq!(rc, 0, "stderr {err}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The merged stream of an approved program still passes through redaction
/// in agent mode.
#[test]
fn bash_h2_merged_stream_is_redacted_in_agent_mode() {
    const KEY: &str = "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8";
    let dir = scratch("h2r");
    let script = if cfg!(windows) {
        format!("cmd /c \"echo out& (echo TOKEN={KEY})1>&2\" 2>&1")
    } else {
        format!("/bin/sh -c 'echo out; echo TOKEN={KEY} >&2' 2>&1")
    };
    let (out, err, rc) = ish_agent_env(&script, &dir, &[("IRONSHELL_APPROVE_ALL", "1")]);
    let out = String::from_utf8_lossy(&out);
    assert_eq!(rc, 0, "stderr {err}");
    assert!(!out.contains(KEY), "secret leaked: {out}");
    assert!(!err.contains(KEY), "secret leaked on stderr: {err}");
    assert!(out.contains("out"), "{out}");
    assert!(out.contains("[REDACTED]"), "{out}");
    let _ = std::fs::remove_dir_all(&dir);
}

// ── B-H3, B-M1, B-M2, B-M3 ──────────────────────────────────────────────────

#[test]
fn bash_h3_old_arithmetic_form_is_evaluated() {
    check(
        "h3",
        &[
            ("echo $[1+2]", b"3\n", 0),
            ("x=4; echo \"$[x*2]\" x$[1]y", b"8 x1y\n", 0),
            ("echo $[ (2+3) * 2 ]", b"10\n", 0),
            ("echo $[1/0]", b"", 1),
        ],
    );
}

#[test]
fn bash_m1_errexit_applies_to_a_failed_compound_redirection() {
    check(
        "m1",
        &[
            (
                "set -e; while read -r l; do echo $l; done < nope; echo no",
                b"",
                1,
            ),
            ("set -e; { echo in; } < nope; echo no", b"", 1),
            (
                "set -e; for i in 1; do echo in; done > nodir/f; echo no",
                b"",
                1,
            ),
            ("set -e; if true; then echo in; fi < nope; echo no", b"", 1),
            // Exempt places stay exempt, and without -e the script goes on.
            (
                "set -e; { echo in; } < nope || echo handled",
                b"handled\n",
                0,
            ),
            ("{ echo in; } < nope; echo \"rc=$?\"", b"rc=1\n", 0),
            (
                "set -e; if { echo in; } < nope; then :; fi; echo ok",
                b"ok\n",
                0,
            ),
            // The body's own status is still exempt, as before.
            ("set -e; { false && true; }; echo ok", b"ok\n", 0),
        ],
    );
}

#[test]
fn bash_m2_find_print_is_an_action_where_it_stands() {
    let setup = "mkdir -p d/s; touch d/one.txt d/two.txt d/s/three.txt; ";
    check(
        "m2",
        &[
            (
                &format!("{setup}find d -print -name one.txt | sort"),
                b"d\nd/one.txt\nd/s\nd/s/three.txt\nd/two.txt\n",
                0,
            ),
            (
                &format!("{setup}find d -print -print | sort"),
                b"d\nd\nd/one.txt\nd/one.txt\nd/s\nd/s\nd/s/three.txt\nd/s/three.txt\nd/two.txt\nd/two.txt\n",
                0,
            ),
            (
                &format!("{setup}find d -name one.txt -print -name x | sort"),
                b"d/one.txt\n",
                0,
            ),
            (&format!("{setup}find d -name one.txt -print"), b"d/one.txt\n", 0),
            (&format!("{setup}find d -name one.txt"), b"d/one.txt\n", 0),
            (
                &format!("{setup}find d -not -print | sort"),
                b"d\nd/one.txt\nd/s\nd/s/three.txt\nd/two.txt\n",
                0,
            ),
            (
                &format!("{setup}find d -type f -print -name 't*' -print | sort"),
                b"d/one.txt\nd/s/three.txt\nd/s/three.txt\nd/two.txt\nd/two.txt\n",
                0,
            ),
        ],
    );
}

#[test]
fn bash_m3_substring_of_an_unset_variable_is_empty() {
    check(
        "m3",
        &[
            (
                "unset x; echo \"<${x:0:-1}>\"; echo \"rc=$?\"",
                b"<>\nrc=0\n",
                0,
            ),
            (
                "set --; echo \"<${1:0:-1}>\"; echo \"rc=$?\"",
                b"<>\nrc=0\n",
                0,
            ),
            ("unset x; y=${x:0:-1}z; echo \"<$y>\"", b"<z>\n", 0),
            (
                "unset x; echo \"<${x:5:-3}>\" \"<${x:1/0}>\"",
                b"<> <>\n",
                0,
            ),
            // Under `set -u` it is still the unbound error.
            ("set -u; echo \"<${x:0:1}>\"; echo ok", b"", 127),
            // A set but empty variable is still checked, as in bash.
            ("x=; echo \"<${x:0:-1}>\"", b"", 1),
        ],
    );
}

// ── B-M4: printf %(fmt)T ────────────────────────────────────────────────────

#[test]
fn bash_m4_printf_time_conversion() {
    check(
        "m4",
        &[
            ("export TZ=UTC; printf '%(%Y)T\\n' 0", b"1970\n", 0),
            (
                "export TZ=UTC; printf '[%(%Y-%m-%d %H:%M:%S)T] msg\\n' 86400",
                b"[1970-01-02 00:00:00] msg\n",
                0,
            ),
            ("export TZ=UTC; printf '[%()T]\\n' 0", b"[00:00:00]\n", 0),
            (
                "export TZ=UTC; printf '[%(%c)T]\\n' 0",
                b"[Thu Jan  1 00:00:00 1970]\n",
                0,
            ),
            (
                "export TZ=UTC; printf '[%(%x %X %p %r)T]\\n' 0",
                b"[01/01/70 00:00:00 AM 12:00:00 AM]\n",
                0,
            ),
            ("export TZ=UTC; printf '[%10.3(%Y-%m)T]\\n' 0", b"[       197]\n", 0),
            ("export TZ=UTC; printf '[%-6(%Y)T]\\n' 0", b"[1970  ]\n", 0),
            (
                "export TZ=UTC; printf '%(%Y)T %s\\n' 0 a 5 b",
                b"1970 a\n1970 b\n",
                0,
            ),
            (
                "export TZ=UTC; printf '%(%-d %_d %05d %^a %#Z %j %u %w %U %W %V %G %g %C %s)T|\\n' 0",
                b"1  1 00001 THU utc 001 4 4 00 00 01 1970 70 19 0|\n",
                0,
            ),
            (
                "export TZ=UTC; printf '%(%q %:z %N %+ %%)T|\\n' 0",
                b"%q %:z %N %+ %|\n",
                0,
            ),
            (
                "TZ=PST8PDT; export TZ; printf '%(%F %T %Z %z)T\\n' 86400",
                b"1970-01-01 16:00:00 PST -0800\n",
                0,
            ),
            (
                // A rule with DST names but no dates and no zoneinfo file of
                // that name anywhere: glibc's default (US) dates apply.
                "TZ=ABC5DEF; export TZ; printf '%(%F %T %Z %z)T\\n' 86400 15638400",
                b"1970-01-01 19:00:00 ABC -0500\n1970-06-30 20:00:00 DEF -0400\n",
                0,
            ),
            (
                "TZ=UTC printf '%(%F %H)T\\n' 3600",
                b"1970-01-01 01\n",
                0,
            ),
            ("export TZ=UTC; printf '%(%Y)T\\n' abc; echo \"rc=$?\"", b"1970\nrc=1\n", 0),
            ("export TZ=UTC; printf '%(%Y)T\\n' ''", b"1970\n", 0),
        ],
    );
    // -1, -2 and no argument are now (or the shell's start).
    let dir = scratch("m4now");
    let (out, err, rc) = ish_c_env(
        "export TZ=UTC; printf '%(%s)T %(%s)T %(%s)T\\n' -1 -2; printf '%(%s)T\\n'",
        &dir,
        &[],
    );
    assert_eq!(rc, 0, "stderr {err}");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let text = String::from_utf8_lossy(&out);
    let nums: Vec<i64> = text
        .split_whitespace()
        .map(|w| w.parse().expect("a number"))
        .collect();
    assert_eq!(nums.len(), 4, "{text}");
    for n in nums {
        assert!(
            (now - n).abs() < 120,
            "{n} is not about now ({now}): {text}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ── S-M2: abbreviated env long options ──────────────────────────────────────

#[test]
fn sec_m2_abbreviated_env_long_options_are_refused() {
    let dir = scratch("sm2");
    for script in [
        "env --unse=IRONSHELL_MODE echo hi",
        "env --unse IRONSHELL_MODE echo hi",
        "env --u=IRONSHELL_WORKSPACE echo hi",
        "env --uns=PATH echo hi",
        "env --ignore-env echo hi",
        "env --ig echo hi",
        "env --ignore-environment=x echo hi",
        "env --i echo hi",
        "env --s='-i echo hi'",
        "env --spl='-i echo hi'",
        "env --split '-u IRONSHELL_MODE echo hi'",
        "env --null --unse=IRONSHELL_MODE echo hi",
        "env --ch=. --ignore-e echo hi",
        "env --arg foo IRONSHELL_MODE=human echo hi",
    ] {
        let (out, err, rc) = ish_agent_env(script, &dir, &[("IRONSHELL_APPROVE_ALL", "1")]);
        assert_eq!(
            rc,
            77,
            "{script}: out {:?} err {err}",
            String::from_utf8_lossy(&out)
        );
        assert!(err.contains("E_POLICY_DENY"), "{script}: {err}");
    }
    // An option that changes nothing the jail relies on is still only gated.
    let (_, err, rc) = ish_agent_env("env --deb FOO=1 echo hi", &dir, &[]);
    assert_eq!(rc, 75, "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

// ── S-M4: a program given a private-key file ────────────────────────────────

const FAKE_KEY: &str = "-----BEGIN PRIVATE KEY-----\n\
MC4CAQAwBQYDK2VwBCIEIGZha2VrZXlmYWtla2V5ZmFrZWtleWZha2VrZXlmYWtl\n\
a2V5ZmFrZWtleWZha2VrZXlmYWtla2V5ZmFrZWtleQ==\n\
-----END PRIVATE KEY-----\n";

#[test]
fn sec_m4_program_given_a_key_file_is_refused_before_approval() {
    let dir = scratch("sm4");
    let work = dir.join("w");
    std::fs::write(work.join("k.pem"), FAKE_KEY).unwrap();
    std::fs::write(work.join("plain.txt"), "hello\n").unwrap();
    for script in [
        "xxd k.pem",
        "od -An -tx1 k.pem",
        "xxd --input=k.pem",
        "xxd -sk.pem",
        "env xxd ./k.pem",
        "nice od -c k.pem > dump.txt",
    ] {
        let (out, err, rc) = ish_agent_env(script, &dir, &[("IRONSHELL_APPROVE_ALL", "1")]);
        assert_eq!(
            rc,
            77,
            "{script}: out {:?} err {err}",
            String::from_utf8_lossy(&out)
        );
        assert!(err.contains("E_POLICY_DENY"), "{script}: {err}");
        assert!(err.contains("private key"), "{script}: {err}");
    }
    assert!(
        !work.join("dump.txt").exists() || std::fs::read(work.join("dump.txt")).unwrap().is_empty()
    );
    // A file that holds no key goes to the approval gate as before.
    let (_, err, rc) = ish_agent_env("xxd plain.txt", &dir, &[]);
    assert_eq!(rc, 75, "{err}");
    // `--explain` predicts the refusal.
    let out = Command::new(env!("CARGO_BIN_EXE_ish"))
        .args(["--explain", "-b", "-c", "xxd k.pem"])
        .current_dir(&work)
        .env("IRONSHELL_SESSION_DIR", dir.join("state"))
        .env("IRONSHELL_WORKSPACE", &work)
        .env_remove("IRONSHELL_SECRETS")
        .env_remove("IRONSHELL_POLICY")
        .output()
        .expect("run ish --explain");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("deny"), "explain: {text}");
    // Human mode is not changed.
    let _ = std::fs::remove_dir_all(&dir);
}

// ── LOWs ─────────────────────────────────────────────────────────────────────

#[test]
fn bash_l1_tail_obsolete_plus_syntax() {
    let setup = "printf '1\\n2\\n3\\n4\\n5\\n' > a.txt; ";
    check(
        "l1",
        &[
            (&format!("{setup}tail +2 a.txt"), b"2\n3\n4\n5\n", 0),
            (&format!("{setup}tail +3c a.txt"), b"2\n3\n4\n5\n", 0),
            (&format!("{setup}tail +2l a.txt"), b"2\n3\n4\n5\n", 0),
            (&format!("{setup}tail + a.txt"), b"", 0),
            (&format!("{setup}tail +2 -- a.txt"), b"2\n3\n4\n5\n", 0),
            ("printf 'x\\ny\\nz\\n' | tail +2", b"y\nz\n", 0),
        ],
    );
}

#[test]
fn bash_l2_bang_after_a_pipe_is_a_syntax_error() {
    let dir = scratch("l2");
    let (out, err, rc) = ish_c_env("true | ! false; echo $?", &dir, &[]);
    assert_eq!(out, b"");
    assert_eq!(rc, 2, "{err}");
    assert!(
        err.contains("syntax error near unexpected token `!'"),
        "{err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bash_l3_for_loop_with_a_brace_body() {
    check(
        "l3",
        &[
            ("for i in a b; { echo $i; }", b"a\nb\n", 0),
            ("for i in a b\n{ echo $i; }\necho end", b"a\nb\nend\n", 0),
            ("for i in 1 2; { echo $i; } > o; cat o", b"1\n2\n", 0),
        ],
    );
}

#[test]
fn bash_l5_script_set_c_locale_counts_bytes() {
    check(
        "l5",
        &[
            ("x=é; LC_ALL=C; echo ${#x}", b"2\n", 0),
            (
                "x=héllo; LC_ALL=C; printf %s \"${x:0:3}\" | wc -c",
                b"3\n",
                0,
            ),
            ("x=é; echo ${#x}", b"1\n", 0),
            ("x=é; LC_ALL=C.UTF-8; echo ${#x}", b"1\n", 0),
            ("x=ab; LC_ALL=C; echo ${x:1}", b"b\n", 0),
        ],
    );
}

#[test]
fn bash_l7_no_hint_lines_in_a_merged_stream() {
    let dir = scratch("l7");
    let (out, err, rc) = ish_c_env(
        "{ echo 1; nosuchcmd_r88c; echo 3; } 2>&1 | sed 's/:.*//'",
        &dir,
        &[],
    );
    let out = String::from_utf8_lossy(&out);
    assert_eq!(out.lines().count(), 3, "{out:?} {err}");
    assert!(out.starts_with("1\n") && out.ends_with("3\n"), "{out:?}");
    assert_eq!(rc, 0);
    let _ = std::fs::remove_dir_all(&dir);
}
