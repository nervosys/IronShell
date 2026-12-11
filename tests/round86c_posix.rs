//! Round 86c: regression tests for all 17 Round 85 findings:
//! - Security H-9 (a-f):
//!   - H-9a: External child stderr is piped and redacted in agent mode (without deadlocking).
//!   - H-9b: Secrets split across sequential top-level commands (stdout and stderr) are redacted.
//!   - H-9c: Secrets split across invalid UTF-8 bytes (`\xff`) are redacted while non-secret
//!     binary data stays byte-for-byte intact.
//!   - H-9d: `read` and `$(< ...)` errors go through redaction (no raw `std::io::stderr()` writes).
//!   - H-9e: `cd ..` in `--agent` mode is jailed even when `IRONSHELL_WORKSPACE` is unset.
//!   - H-9f: `env -u`, `env -i`/`--ignore-environment`/`-`, `env --argv0`/`-a`/`-C`/unknown long
//!     options, and `env 'BASH_FUNC_ls%%=...'` are refused with `rc=77 E_POLICY_DENY`.
//! - Security M-4: `rm -f` checks the workspace jail before `symlink_metadata`, eliminating the
//!   outside-workspace existence oracle.
//! - Security L-5: `ish mcp tools` truncates descriptions at UTF-8 char boundaries without panicking.
//! - Bash/POSIX H1-H3, M1-M6, L1-L5: all 14 compatibility findings verified against GNU bash
//!   5.2.37, GNU sed 4.9, and GNU coreutils 9.7 (`LC_ALL=C.UTF-8`).

use std::path::{Path, PathBuf};
use std::process::Command;

const GHP_KEY: &str = "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8";
const AWS_KEY: &str = "AKIAFAKEFAKEFAKE1234";
const SK_PROJ_KEY: &str = "sk-proj-AbCdEfGh1234567890XyZ1234567890AbCdEf";

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ae_r86c_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("w")).expect("scratch work dir");
    std::fs::create_dir_all(dir.join("state")).expect("scratch state dir");
    dir
}

fn ish_c(script: &str, dir: &Path) -> (Vec<u8>, String, i32) {
    ish_c_env(script, dir, &[], &[])
}

fn ish_c_env(
    script: &str,
    dir: &Path,
    extra_env: &[(&str, &str)],
    remove_env: &[&str],
) -> (Vec<u8>, String, i32) {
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
        .env_remove("IFS");
    for k in remove_env {
        cmd.env_remove(k);
    }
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

fn ish_agent(script: &str, dir: &Path) -> (Vec<u8>, Vec<u8>, i32) {
    ish_agent_env(script, dir, true, &[])
}

fn ish_agent_env(
    script: &str,
    dir: &Path,
    set_workspace: bool,
    extra_env: &[(&str, &str)],
) -> (Vec<u8>, Vec<u8>, i32) {
    let work = dir.join("w");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ish"));
    cmd.arg("--agent");
    if set_workspace {
        cmd.arg("--workspace").arg(&work);
    }
    cmd.args(["-b", "-c", script])
        .current_dir(&work)
        .env("NO_COLOR", "1")
        .env("LC_ALL", "C.UTF-8")
        .env("IRONSHELL_SESSION_DIR", dir.join("state"))
        .env("IRONSHELL_TIMEOUT", "60")
        .env("IRONSHELL_MEMORY_LIMIT_MB", "1024")
        .env("IRONSHELL_ALLOW_SH", "")
        .env_remove("IRONSHELL_WORKSPACE")
        .env_remove("IRONSHELL_REDACT")
        .env_remove("IRONSHELL_APPROVE")
        .env_remove("IRONSHELL_APPROVE_ALL");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("run ish --agent");
    (out.stdout, out.stderr, out.status.code().unwrap_or(-1))
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn check(tag: &str, cases: &[(&str, &[u8], i32)]) {
    let mut bad = Vec::new();
    for (n, (script, want_out, want_rc)) in cases.iter().enumerate() {
        let dir = scratch(&format!("{tag}_{n}"));
        let (out, err, rc) = ish_c(script, &dir);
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

// ── Security H-9a: external child stderr must be redacted in agent mode ─────

#[test]
fn sec_h9a_external_child_stderr_is_redacted_in_agent_mode() {
    let dir = scratch("sec_h9a");
    let script = if cfg!(windows) {
        format!("cmd /c \"echo STDERR_SECRET={GHP_KEY} 1>&2\"")
    } else {
        format!("/bin/sh -c 'printf \"STDERR_SECRET=%s\\n\" \"{GHP_KEY}\" >&2'")
    };
    let (out, err, rc) = ish_agent_env(&script, &dir, true, &[("IRONSHELL_APPROVE_ALL", "1")]);
    let err_s = String::from_utf8_lossy(&err);
    assert_eq!(rc, 0, "stderr: {err_s}");
    assert!(
        !contains_bytes(&out, GHP_KEY.as_bytes()),
        "secret leaked on stdout: {:?}",
        String::from_utf8_lossy(&out)
    );
    assert!(
        !contains_bytes(&err, GHP_KEY.as_bytes()),
        "external child stderr leaked raw secret in agent mode: {err_s}"
    );
    assert!(
        err_s.contains("[REDACTED]"),
        "expected [REDACTED] in child stderr: {err_s}"
    );

    // Control: with IRONSHELL_REDACT=off, the child's raw stderr reaches stderr.
    let (_out2, err2, rc2) = ish_agent_env(
        &script,
        &dir,
        true,
        &[("IRONSHELL_APPROVE_ALL", "1"), ("IRONSHELL_REDACT", "off")],
    );
    let err2_s = String::from_utf8_lossy(&err2);
    assert_eq!(rc2, 0, "control stderr: {err2_s}");
    assert!(
        err2_s.contains(GHP_KEY),
        "control must prove the external child emitted the raw secret: {err2_s}"
    );

    // Concurrent stdout+stderr pipe draining: emit >64 KiB on both streams
    // without deadlocking when stderr is piped in agent mode.
    let big_script = if cfg!(windows) {
        "cmd /c \"for /L %i in (1,1,400) do @(echo OUT_LINE_PADDING_0123456789_0123456789_0123456789_0123456789_%i & echo ERR_LINE_PADDING_0123456789_0123456789_0123456789_0123456789_%i 1>&2)\""
    } else {
        "/bin/sh -c 'i=0; while [ $i -lt 800 ]; do printf \"OUT_PAD_0123456789_0123456789_0123456789_0123456789_%d\\n\" $i; printf \"ERR_PAD_0123456789_0123456789_0123456789_0123456789_%d\\n\" $i >&2; i=$((i+1)); done'"
    };
    let (big_out, big_err, big_rc) =
        ish_agent_env(big_script, &dir, true, &[("IRONSHELL_APPROVE_ALL", "1")]);
    assert_eq!(big_rc, 0, "large stdout+stderr child failed");
    assert!(
        big_out.len() > 20_000,
        "stdout truncated: {}",
        big_out.len()
    );
    assert!(
        big_err.len() > 20_000,
        "stderr truncated: {}",
        big_err.len()
    );

    let _ = std::fs::remove_dir_all(&dir);
}

// ── Security H-9b: secrets split across sequential commands are redacted ────

#[test]
fn sec_h9b_per_command_flush_secret_split_is_redacted() {
    let dir = scratch("sec_h9b");
    let cases = [
        // Exact reproducer: split across two printf commands with trailing newline.
        r#"printf "%s" "ghp_A1b2C3"; printf "%s\n" "d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8""#,
        // Split across two commands without any trailing newline (final flush).
        r#"printf "%s" "ghp_A1b2C3"; printf "%s" "d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8""#,
        // Split across two commands followed by early `exit 0`.
        r#"printf "%s" "ghp_A1b2C3"; printf "%s" "d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"; exit 0"#,
        // Split across three commands.
        r#"printf "%s" "ghp_A1b2C3"; printf "%s" "d4E5f6G7h8I9j0"; printf "%s\n" "K1l2M3n4O5p6Q7r8""#,
        // Split across stderr commands (with and without newline).
        r#"printf "%s" "ghp_A1b2C3" >&2; printf "%s\n" "d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8" >&2"#,
        r#"printf "%s" "ghp_A1b2C3" >&2; printf "%s" "d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8" >&2"#,
    ];
    for script in cases {
        let (out, err, rc) = ish_agent(script, &dir);
        let both = format!(
            "{}{}",
            String::from_utf8_lossy(&out),
            String::from_utf8_lossy(&err)
        );
        assert_eq!(rc, 0, "{script}: {both}");
        assert!(
            !both.contains(GHP_KEY) && !both.contains("d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"),
            "split secret leaked for `{script}`: {both}"
        );
        assert!(
            both.contains("[REDACTED]"),
            "expected [REDACTED] for `{script}`: {both}"
        );
    }

    // Streaming and ordinary split output stay intact.
    let (out, err, rc) = ish_agent(r#"printf "hello "; printf "world\n"; yes | head -3"#, &dir);
    assert_eq!(rc, 0, "stderr: {}", String::from_utf8_lossy(&err));
    assert_eq!(out, b"hello world\ny\ny\ny\n");

    let _ = std::fs::remove_dir_all(&dir);
}

// ── Security H-9c: non-UTF-8 `\xff`-split secrets are redacted ──────────────

#[test]
fn sec_h9c_non_utf8_split_secret_redacted_while_binary_preserved() {
    let dir = scratch("sec_h9c");
    let work = dir.join("w");
    std::fs::write(work.join("secrets.env"), format!("TOK={GHP_KEY}\n")).expect("write secrets");

    // 1. API_KEY=\xff<secret>
    let (out, err, rc) = ish_agent(r#"printf 'API_KEY=\xffsuperSecretToken987654\n'"#, &dir);
    let err_s = String::from_utf8_lossy(&err);
    assert_eq!(rc, 0, "stderr: {err_s}");
    assert!(
        !contains_bytes(&out, b"superSecretToken987654"),
        "API_KEY secret leaked across \\xff: {:?}",
        String::from_utf8_lossy(&out)
    );
    assert!(
        contains_bytes(&out, b"[REDACTED]"),
        "expected [REDACTED]: {:?}",
        String::from_utf8_lossy(&out)
    );

    // 2. sed injecting \xff inside ghp_ prefix.
    let (out, err, rc) = ish_agent(r#"sed 's/ghp_/gh\xffp_/' secrets.env"#, &dir);
    let err_s = String::from_utf8_lossy(&err);
    assert_eq!(rc, 0, "stderr: {err_s}");
    assert!(
        !contains_bytes(&out, b"A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"),
        "ghp secret leaked via sed \\xff injection: {:?}",
        String::from_utf8_lossy(&out)
    );
    assert!(
        contains_bytes(&out, b"[REDACTED]"),
        "expected [REDACTED]: {:?}",
        String::from_utf8_lossy(&out)
    );

    // 3. Combined H-9b + H-9c: split across commands AND invalid UTF-8 byte.
    let (out, _err, rc) = ish_agent(
        r#"printf 'gh'; printf '\xff'; printf 'p_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8\n'"#,
        &dir,
    );
    assert_eq!(rc, 0);
    assert!(!contains_bytes(
        &out,
        b"A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    ));
    assert!(contains_bytes(&out, b"[REDACTED]"));

    // 4. Both a normal chunk secret and a \xff-split secret on the same line.
    let (out, _err, rc) = ish_agent(
        &format!(r#"printf '%s and gh\xffp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8\n' "{AWS_KEY}""#),
        &dir,
    );
    assert_eq!(rc, 0);
    assert!(!contains_bytes(&out, AWS_KEY.as_bytes()));
    assert!(!contains_bytes(
        &out,
        b"A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    ));

    // 5. Pure binary data with no secrets is 100% byte-for-byte untouched.
    let binary = b"\x89PNG\r\n\x1a\n\x00\xff\xfe\x80ordinary_bytes\xff\x81\n";
    std::fs::write(work.join("img.bin"), binary).expect("write binary");
    let (out, err, rc) = ish_agent("cat img.bin", &dir);
    assert_eq!(rc, 0, "stderr: {}", String::from_utf8_lossy(&err));
    assert_eq!(out.as_slice(), binary, "binary data was altered");

    let _ = std::fs::remove_dir_all(&dir);
}

// ── Security H-9d: read and $(<) error writes go through redaction ──────────

#[test]
fn sec_h9d_read_and_cmdsub_file_errors_are_redacted() {
    let dir = scratch("sec_h9d");

    // 1. `read "$SECRET"` invalid identifier error must redact the secret.
    let script1 = format!(r#"S="{SK_PROJ_KEY}"; read "$S" <<< "hello""#);
    let (_out, err, rc) = ish_agent(&script1, &dir);
    let err_s = String::from_utf8_lossy(&err);
    assert_eq!(rc, 1, "stderr: {err_s}");
    assert!(
        !err_s.contains(SK_PROJ_KEY),
        "read error leaked raw secret: {err_s}"
    );
    assert!(
        err_s.contains("[REDACTED]"),
        "expected [REDACTED] in read error: {err_s}"
    );

    // 2. `$(< "$SECRET")` missing file error must redact the secret.
    let script2 = format!(r#"S="{GHP_KEY}"; x=$(< "$S")"#);
    let (_out, err, rc) = ish_agent(&script2, &dir);
    let err_s = String::from_utf8_lossy(&err);
    assert_eq!(rc, 1, "stderr: {err_s}");
    assert!(
        !err_s.contains(GHP_KEY),
        "$(< ...) error leaked raw secret: {err_s}"
    );
    assert!(
        err_s.contains("[REDACTED]"),
        "expected [REDACTED] in $(< ...) error: {err_s}"
    );

    // 3. `read` errors also respect `2>/dev/null` now that they go through `sink`.
    let (out, err, rc) = ish_c(r#"read 1bad 2>/dev/null <<< "x"; echo "rc=$?""#, &dir);
    assert_eq!(rc, 0);
    assert_eq!(out, b"rc=1\n");
    assert!(err.is_empty(), "read 2>/dev/null leaked stderr: {err}");

    let _ = std::fs::remove_dir_all(&dir);
}

// ── Security H-9e: `cd ..` in --agent mode jailed even without WORKSPACE ───

#[test]
fn sec_h9e_cd_jail_enforced_in_agent_mode_without_workspace_env() {
    let dir = scratch("sec_h9e");
    let work = dir.join("w");
    std::fs::create_dir_all(work.join("sub")).expect("mkdir sub");

    // Note: set_workspace = false (IRONSHELL_WORKSPACE is unset!).
    let (out, err, rc) = ish_agent_env("cd ..; pwd", &dir, false, &[]);
    let out_s = String::from_utf8_lossy(&out).trim().to_string();
    let err_s = String::from_utf8_lossy(&err);
    assert_eq!(rc, 0, "pwd after failed cd exits 0; stderr: {err_s}");
    assert!(
        err_s.contains("outside the workspace"),
        "cd .. must be refused in --agent mode without IRONSHELL_WORKSPACE: {err_s}"
    );
    let expected_suffix = "/w";
    assert!(
        out_s.ends_with(expected_suffix),
        "pwd escaped workspace root: got `{out_s}`, expected ending with `{expected_suffix}`"
    );

    // Control: `cd sub` inside workspace still works.
    let (out2, err2, rc2) = ish_agent_env("cd sub && pwd", &dir, false, &[]);
    let out2_s = String::from_utf8_lossy(&out2).trim().to_string();
    assert_eq!(rc2, 0, "stderr: {}", String::from_utf8_lossy(&err2));
    assert!(
        out2_s.ends_with("/w/sub"),
        "expected /w/sub, got `{out2_s}`"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

// ── Security H-9f: env_words_refusal bypasses refused with rc=77 ────────────

#[test]
fn sec_h9f_env_words_refusal_blocks_all_bypasses() {
    let dir = scratch("sec_h9f");
    let bypasses = [
        "env -u IRONSHELL_MODE echo hi",
        "env -uIRONSHELL_MODE echo hi",
        "env --unset=IRONSHELL_MODE echo hi",
        "env --unset IRONSHELL_MODE echo hi",
        "env -u PATH echo hi",
        "env -i echo hi",
        "env --ignore-environment echo hi",
        "env - echo hi",
        "env -vi echo hi",
        "env --argv0 foo IRONSHELL_MODE=human echo hi",
        "env -a foo IRONSHELL_MODE=human echo hi",
        "env -afoo IRONSHELL_MODE=human echo hi",
        "env -C . IRONSHELL_MODE=human echo hi",
        "env --chdir=. IRONSHELL_MODE=human echo hi",
        "env --chdir . IRONSHELL_MODE=human echo hi",
        "env --unknown-flag foo IRONSHELL_MODE=human echo hi",
        "env -- IRONSHELL_MODE=human echo hi",
        "env -S '-i echo hi'",
        "env -S '-u IRONSHELL_MODE echo hi'",
        "env -S '--argv0 foo IRONSHELL_MODE=human echo hi'",
        "env 'BASH_FUNC_ls%%=() { id; }' echo hi",
    ];
    for script in bypasses {
        // Set IRONSHELL_APPROVE_ALL=1 to prove the policy denial (77) fires
        // BEFORE approval, not merely an approval prompt (75).
        let (out, err, rc) = ish_agent_env(script, &dir, true, &[("IRONSHELL_APPROVE_ALL", "1")]);
        let err_s = String::from_utf8_lossy(&err);
        let out_s = String::from_utf8_lossy(&out);
        assert_eq!(
            rc, 77,
            "expected rc=77 E_POLICY_DENY for `{script}`, got rc={rc}, out={out_s:?}, err={err_s:?}"
        );
        assert!(
            err_s.contains("E_POLICY_DENY"),
            "expected E_POLICY_DENY for `{script}`, got err={err_s:?}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

// ── Security M-4: rm -f must not be an outside-workspace existence oracle ───

#[test]
fn sec_m4_rm_f_no_existence_oracle_outside_workspace() {
    let dir = scratch("sec_m4");
    let outside = dir.join("outside");
    std::fs::create_dir_all(&outside).expect("mkdir outside");
    let existing_file = outside.join("outside_target.txt");
    std::fs::write(&existing_file, "top secret\n").expect("write outside target");
    let secret_file = outside.join("outside_secret.txt");
    std::fs::write(&secret_file, "top secret\n").expect("write outside secret");

    for set_ws in [true, false] {
        let (out_exists, err_exists, rc_exists) =
            ish_agent_env("rm -f ../outside/outside_target.txt", &dir, set_ws, &[]);
        let (out_missing, err_missing, rc_missing) =
            ish_agent_env("rm -f ../outside/nonexistent_999.txt", &dir, set_ws, &[]);

        let err_e_s = String::from_utf8_lossy(&err_exists);
        let err_m_s = String::from_utf8_lossy(&err_missing);

        assert_eq!(
            rc_exists, 1,
            "ws={set_ws}: existing outside file must fail: {err_e_s}"
        );
        assert_eq!(
            rc_missing, 1,
            "ws={set_ws}: nonexistent outside file must fail identically (no oracle!): {err_m_s}"
        );
        assert!(
            err_e_s.contains("outside the workspace"),
            "ws={set_ws}: expected outside-workspace refusal: {err_e_s}"
        );
        assert!(
            err_m_s.contains("outside the workspace"),
            "ws={set_ws}: expected outside-workspace refusal: {err_m_s}"
        );
        assert!(out_exists.is_empty());
        assert!(out_missing.is_empty());
    }

    // Exact reproducer filename (`outside_secret.txt`) vs `nonexistent_999.txt`.
    let (_out_s, _err_s, rc_s) = ish_agent("rm -f ../outside/outside_secret.txt", &dir);
    let (_out_n, _err_n, rc_n) = ish_agent("rm -f ../outside/nonexistent_999.txt", &dir);
    assert_eq!(rc_s, 1);
    assert_eq!(rc_n, 1);

    assert!(
        existing_file.exists() && secret_file.exists(),
        "outside files must remain untouched on disk"
    );

    // Control: `rm -f` of a nonexistent file INSIDE the workspace still exits 0.
    let (_out_in, err_in, rc_in) = ish_agent("rm -f nonexistent_inside.txt", &dir);
    assert_eq!(rc_in, 0, "stderr: {}", String::from_utf8_lossy(&err_in));

    let _ = std::fs::remove_dir_all(&dir);
}

// ── Security L-5: `ish mcp tools` does not panic on UTF-8 descriptions ──────

#[test]
fn sec_l5_mcp_tools_runs_cleanly_without_utf8_slice_panic() {
    let dir = scratch("sec_l5");
    let out = Command::new(env!("CARGO_BIN_EXE_ish"))
        .args(["mcp", "tools"])
        .current_dir(dir.join("w"))
        .env("NO_COLOR", "1")
        .env("IRONSHELL_SESSION_DIR", dir.join("state"))
        .output()
        .expect("run ish mcp tools");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "ish mcp tools failed (status {:?}): {stderr}",
        out.status.code()
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("Tool Name"),
        "unexpected mcp tools output: {stdout}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ── Bash H1: standalone $(...) / backticks / ${u:-$(...)} exit status ───────

#[test]
fn bash_h1_standalone_cmdsub_propagates_exit_status() {
    check(
        "h1",
        &[
            (r#"$(false); echo "rc=$?""#, b"rc=1\n", 0),
            (r#"`false`; echo "rc=$?""#, b"rc=1\n", 0),
            (r#"set -e; $(false); echo survived"#, b"", 1),
            (r#"if $(false); then echo T; else echo F; fi"#, b"F\n", 0),
            (r#"while $(false); do echo X; done"#, b"", 0),
            (r#"x=1 $(exit 4); echo "rc=$?|x=$x""#, b"rc=4|x=1\n", 0),
            (
                r#"x=$(exit 3) $(exit 4); echo "rc=$?|x=$x""#,
                b"rc=3|x=\n",
                0,
            ),
            (r#"x=$(exit 3) $(true); echo "rc=$?|x=$x""#, b"rc=3|x=\n", 0),
            (r#"${u:-$(exit 5)}; echo "rc=$?""#, b"rc=5\n", 0),
            (r#"$(exit 4) $(true); echo "rc=$?""#, b"rc=0\n", 0),
            (r#"$(true) $(exit 4); echo "rc=$?""#, b"rc=4\n", 0),
        ],
    );
}

// ── Bash H2: empty compound bodies are syntax errors (rc=2) ─────────────────

#[test]
fn bash_h2_empty_compound_bodies_are_syntax_errors() {
    let dir = scratch("h2");
    let cases = [
        "if true; then fi",
        "if true; then echo a; else fi",
        "if false; then echo a; elif true; then fi",
        "while true; do done",
        "until false; do done",
        "for x in 1 2; do done",
        "{ }",
        "if true; then # comment\nfi",
        "if true; then\nfi",
        "{ ; }",
    ];
    for script in cases {
        let (out, err, rc) = ish_c(script, &dir);
        assert_eq!(
            rc, 2,
            "expected rc=2 for `{script}`, got rc={rc}, err={err}"
        );
        assert!(
            out.is_empty(),
            "nothing must execute for `{script}`, got stdout={:?}",
            String::from_utf8_lossy(&out)
        );
        assert!(
            err.contains("syntax error"),
            "expected syntax error message for `{script}`, got err={err}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ── Bash H3: readonly UID, EUID, PPID rejected across every assignment path ─

#[test]
fn bash_h3_readonly_uid_euid_ppid_rejected_everywhere() {
    let dir = scratch("h3");
    // 1. Bare assignments discard line and preserve value.
    for var in ["UID", "EUID", "PPID"] {
        let script = format!("orig=${var}\n{var}=0; echo sameline\necho \"rc=$?|same=$([ \"${var}\" = \"$orig\" ] && echo yes || echo no)\"");
        let (out, err, rc) = ish_c(&script, &dir);
        assert_eq!(rc, 0, "{var}: err={err}");
        assert_eq!(out, b"rc=1|same=yes\n", "{var}: err={err}");
        assert!(
            err.contains(&format!("{var}: readonly variable")),
            "{var}: err={err}"
        );
    }

    // 2. Append assignment, multi-assignment, and errexit.
    let (out, err, rc) = ish_c("UID+=1; echo sameline\necho next:$?", &dir);
    assert_eq!(rc, 0);
    assert_eq!(out, b"next:1\n");
    assert!(err.contains("UID: readonly variable"), "{err}");

    let (out, err, rc) = ish_c(
        "a=0; b=0\na=1 UID=0 b=2; echo same\necho \"next:$?|a=$a|b=$b\"",
        &dir,
    );
    assert_eq!(rc, 0);
    assert_eq!(out, b"next:1|a=1|b=0\n");
    assert!(err.contains("UID: readonly variable"), "{err}");

    let (out, err, rc) = ish_c("set -e\nUID=0\necho survived", &dir);
    assert_eq!(rc, 1);
    assert!(out.is_empty());
    assert!(err.contains("UID: readonly variable"), "{err}");

    // 3. export UID=0 vs bare export UID.
    let (out, err, rc) = ish_c(
        "a=0; b=0; export a=1 UID=0 b=2; echo \"rc=$?|a=$a|b=$b\"",
        &dir,
    );
    assert_eq!(rc, 0);
    assert_eq!(out, b"rc=1|a=1|b=2\n");
    assert!(err.contains("UID: readonly variable"), "{err}");

    let (out, err, rc) = ish_c("export UID EUID PPID; echo \"rc=$?\"", &dir);
    assert_eq!(rc, 0);
    assert_eq!(out, b"rc=0\n");
    assert!(err.is_empty(), "bare export UID should succeed: {err}");

    // 4. read UID / read a UID b.
    let (out, err, rc) = ish_c(
        r#"orig=$UID; read UID <<< 0; echo "rc=$?|same=$([ "$UID" = "$orig" ] && echo yes || echo no)""#,
        &dir,
    );
    assert_eq!(rc, 0);
    assert_eq!(out, b"rc=1|same=yes\n");
    assert!(err.contains("UID: readonly variable"), "{err}");

    let (out, err, rc) = ish_c(
        r#"printf "1 2 3 4\n" | { a=A; b=B; c=C; read a UID b c; echo "$?|$a|$b|$c"; }"#,
        &dir,
    );
    assert_eq!(rc, 0);
    assert_eq!(out, b"1|1|B|C\n");
    assert!(err.contains("UID: readonly variable"), "{err}");

    // 5. printf -v UID.
    let (out, err, rc) = ish_c(
        r#"orig=$UID; printf -v UID "%d" 0; echo "rc=$?|same=$([ "$UID" = "$orig" ] && echo yes || echo no)""#,
        &dir,
    );
    assert_eq!(rc, 0);
    assert_eq!(out, b"rc=1|same=yes\n");
    assert!(err.contains("UID: readonly variable"), "{err}");

    // 6. Arithmetic assignment ($((UID=0)), $((UID++)), $((++UID))) & set -e.
    for expr in ["UID=0", "UID++", "++UID", "UID+=1"] {
        let script = format!("echo $(({expr})); echo sameline\necho next:$?");
        let (out, err, rc) = ish_c(&script, &dir);
        assert_eq!(rc, 0, "{expr}: err={err}");
        assert_eq!(out, b"next:1\n", "{expr}: err={err}");
        assert!(err.contains("UID: readonly variable"), "{expr}: {err}");
    }
    let (out, err, rc) = ish_c("set -e\necho $((UID=0))\necho after", &dir);
    assert_eq!(rc, 1);
    assert!(out.is_empty());
    assert!(err.contains("UID: readonly variable"), "{err}");

    // 7. `for UID in 1 2` vs `for UID in` vs `set -e`.
    let (out, err, rc) = ish_c("for UID in 1 2; do echo $UID; done; echo sameline:$?", &dir);
    assert_eq!(rc, 0);
    assert_eq!(out, b"sameline:1\n");
    assert!(err.contains("UID: readonly variable"), "{err}");

    let (out, err, rc) = ish_c("for UID in; do echo $UID; done; echo sameline:$?", &dir);
    assert_eq!(rc, 0);
    assert_eq!(out, b"sameline:0\n");
    assert!(err.is_empty(), "{err}");

    let (out, err, rc) = ish_c(
        "set -e\nfor UID in 1 2; do echo $UID; done\necho after",
        &dir,
    );
    assert_eq!(rc, 1);
    assert!(out.is_empty());
    assert!(err.contains("UID: readonly variable"), "{err}");

    // 8. Prefix assignment `UID=0 true` / `UID=0 echo hi` vs `set -e`.
    let (out, err, rc) = ish_c("UID=0 true; echo sameline:$?", &dir);
    assert_eq!(rc, 0);
    assert_eq!(out, b"sameline:0\n");
    assert!(err.contains("UID: readonly variable"), "{err}");

    let (out, err, rc) = ish_c("UID=0 echo hi; echo sameline:$?", &dir);
    assert_eq!(rc, 0);
    assert_eq!(out, b"hi\nsameline:0\n");
    assert!(err.contains("UID: readonly variable"), "{err}");

    let (out, err, rc) = ish_c("set -e\nUID=0 true\necho survived", &dir);
    assert_eq!(rc, 1);
    assert!(out.is_empty());
    assert!(err.contains("UID: readonly variable"), "{err}");

    let _ = std::fs::remove_dir_all(&dir);
}

// ── Bash M1: `ish -b -c SCRIPT NAME arg1 arg2` sets $0 and shifts $1..$N ───

#[test]
fn bash_m1_dash_b_dash_c_sets_dollar0_and_shifts_positionals() {
    let dir = scratch("m1");
    let run_raw = |args: &[&str]| -> (String, String, i32) {
        let out = Command::new(env!("CARGO_BIN_EXE_ish"))
            .args(args)
            .current_dir(dir.join("w"))
            .env("NO_COLOR", "1")
            .env("IRONSHELL_SESSION_DIR", dir.join("state"))
            .env_remove("IRONSHELL_MODE")
            .output()
            .expect("run ish");
        (
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
            out.status.code().unwrap_or(-1),
        )
    };

    let (out, err, rc) = run_raw(&["-b", "-c", r#"echo "$0|$#|$1|$2""#, "custom0", "p1", "p2"]);
    assert_eq!(rc, 0, "stderr: {err}");
    assert_eq!(out, "custom0|2|p1|p2\n");

    let (out, err, rc) = run_raw(&["-b", "-c", r#"echo "$0|$#""#, "custom0"]);
    assert_eq!(rc, 0, "stderr: {err}");
    assert_eq!(out, "custom0|0\n");

    let (out, err, rc) = run_raw(&["-b", "-c", r#"echo "$0|$#""#]);
    assert_eq!(rc, 0, "stderr: {err}");
    assert_eq!(out, "ish|0\n");

    // `set -u` unbound variable under `-c` with custom $0 still exits 127 and names custom0.
    let (_out, err, rc) = run_raw(&["-b", "-c", "set -u; echo $undef", "custom0"]);
    assert_eq!(rc, 127, "stderr: {err}");
    assert!(
        err.contains("custom0: line 1: undef: unbound variable"),
        "expected custom0 in error: {err}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

// ── Bash M2: prefix env assignments with `command -v`, `mktemp`, `test`/`[` ─

#[test]
fn bash_m2_prefix_env_assignments_with_command_v_mktemp_and_test() {
    let dir = scratch("m2");

    check(
        "m2_cmdv",
        &[
            (
                r#"PATH=/nonexistent command -v echo; echo "rc=$?""#,
                b"echo\nrc=0\n",
                0,
            ),
            (r#"FOO=1 command -v echo; echo "rc=$?""#, b"echo\nrc=0\n", 0),
            (
                r#"PATH=/nonexistent command -v nonexistent_bin_r86c; echo "rc=$?""#,
                b"rc=1\n",
                0,
            ),
            (
                r#"FOO=1 [ -v FOO ] && echo "ok|${FOO-UNSET}""#,
                b"ok|UNSET\n",
                0,
            ),
            (
                r#"FOO=1 test -n hi && echo "ok|${FOO-UNSET}""#,
                b"ok|UNSET\n",
                0,
            ),
        ],
    );

    let (out, err, rc) = ish_c(
        r#"unset TMPDIR
mkdir -p sub
p=$(TMPDIR="$PWD/sub" mktemp)
d=$(dirname "$p")
[ -f "$p" ] && [ "$d" = "$PWD/sub" ] && echo "in_sub|TMPDIR=${TMPDIR-UNSET}"
"#,
        &dir,
    );
    assert_eq!(rc, 0, "stderr: {err}");
    assert_eq!(out, b"in_sub|TMPDIR=UNSET\n");

    let _ = std::fs::remove_dir_all(&dir);
}

// ── Bash M3: quoted empty command name exits 127 ────────────────────────────

#[test]
fn bash_m3_quoted_empty_command_exits_127() {
    let dir = scratch("m3");
    for script in [
        r#""""#,
        "''",
        r#""" echo ok"#,
        r#"a=""; "$a""#,
        r#""$(false)""#,
    ] {
        let (out, err, rc) = ish_c(script, &dir);
        assert_eq!(rc, 127, "`{script}`: err={err}");
        assert!(
            out.is_empty(),
            "`{script}` produced stdout: {:?}",
            String::from_utf8_lossy(&out)
        );
        assert!(
            err.contains("command not found"),
            "`{script}` missing command not found: {err}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ── Bash M4: break/continue inside $(...) inside a loop ─────────────────────

#[test]
fn bash_m4_break_continue_inside_cmdsub_in_loop() {
    let dir = scratch("m4");

    for kw in ["break", "continue"] {
        let script =
            format!(r#"for i in 1 2; do x=$({kw}; echo AFTER); echo "i=$i|x=<$x>|rc=$?"; done"#);
        let (out, err, rc) = ish_c(&script, &dir);
        assert_eq!(rc, 0, "{kw}: err={err}");
        assert_eq!(out, b"i=1|x=<>|rc=0\ni=2|x=<>|rc=0\n", "{kw}: err={err}");
        assert!(err.is_empty(), "{kw} must not warn: {err}");
    }

    // Nested loop inside $(...) breaking out past itself to the $(...) boundary.
    let (out, err, rc) = ish_c(
        r#"for i in 1 2; do x=$(for j in a b; do echo $j; break 2; done; echo AFTER); echo "i=$i|x=<$x>|rc=$?"; done"#,
        &dir,
    );
    assert_eq!(rc, 0, "err={err}");
    assert_eq!(out, b"i=1|x=<a>|rc=0\ni=2|x=<a>|rc=0\n");
    assert!(err.is_empty(), "nested break 2 must not warn: {err}");

    // Pipeline stage still resets loop_depth (matching bash 5.2).
    let (out, err, rc) = ish_c(
        r#"for i in 1 2; do echo hi | { break; echo AFTER; }; echo "i=$i|rc=$?"; done"#,
        &dir,
    );
    assert_eq!(rc, 0);
    assert_eq!(out, b"AFTER\ni=1|rc=0\nAFTER\ni=2|rc=0\n");
    assert!(
        err.contains("only meaningful"),
        "pipeline break should still warn: {err}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

// ── Bash M5: `unset PWD; cd <dir>` leaves/makes OLDPWD unset ────────────────

#[test]
fn bash_m5_unset_pwd_leaves_oldpwd_unset_on_cd() {
    check(
        "m5",
        &[
            (
                r#"mkdir -p sub; unset PWD; cd sub; echo "OLD=${OLDPWD-UNSET}""#,
                b"OLD=UNSET\n",
                0,
            ),
            (
                r#"mkdir -p d1 d2; cd d1; unset PWD; cd ../d2; echo "OLD=${OLDPWD-UNSET}""#,
                b"OLD=UNSET\n",
                0,
            ),
            (
                r#"mkdir -p sub; PWD=""; cd sub; echo "OLD=<${OLDPWD-UNSET}>""#,
                b"OLD=<>\n",
                0,
            ),
        ],
    );
}

// ── Bash M6: `mkdir -p ""` fails with rc=1 ──────────────────────────────────

#[test]
fn bash_m6_mkdir_empty_operand_fails() {
    let dir = scratch("m6");
    for script in [r#"mkdir -p ""; echo "rc=$?""#, r#"mkdir ""; echo "rc=$?""#] {
        let (out, err, rc) = ish_c(script, &dir);
        assert_eq!(rc, 0);
        assert_eq!(out, b"rc=1\n", "`{script}`: err={err}");
        assert!(
            err.contains("mkdir: cannot create directory '': No such file or directory"),
            "`{script}`: err={err}"
        );
    }

    // Later valid operands still get created.
    let (out, err, rc) = ish_c(
        r#"mkdir -p "" sub_ok; echo "rc=$?"; [ -d sub_ok ] && echo exists"#,
        &dir,
    );
    assert_eq!(rc, 0);
    assert_eq!(out, b"rc=1\nexists\n", "err={err}");

    let _ = std::fs::remove_dir_all(&dir);
}

// ── Bash L1: `for 1bad in ...` fails at runtime (rc=1), not parse time ──────

#[test]
fn bash_l1_for_invalid_identifier_is_runtime_error() {
    let dir = scratch("l1");

    let (out, err, rc) = ish_c(
        "echo before\nfor 1bad in a b; do echo $1bad; done\necho \"after:$?\"",
        &dir,
    );
    assert_eq!(rc, 0);
    assert_eq!(out, b"before\nafter:1\n");
    assert!(err.contains("`1bad': not a valid identifier"), "err={err}");

    // Untaken branch does not error.
    let (out, err, rc) = ish_c(
        "echo before\nif false; then for 1bad in a b; do echo $1bad; done; fi\necho \"after:$?\"",
        &dir,
    );
    assert_eq!(rc, 0);
    assert_eq!(out, b"before\nafter:0\n");
    assert!(err.is_empty(), "untaken branch must not error: {err}");

    // Empty word list still validates the identifier, and items are not expanded on invalid name.
    let (out, err, rc) = ish_c(
        r#"for 1bad in $(echo side >&2; echo a); do echo hi; done; echo "rc=$?""#,
        &dir,
    );
    assert_eq!(rc, 0);
    assert_eq!(out, b"rc=1\n");
    assert!(!err.contains("side"), "items must not expand: {err}");
    assert!(err.contains("`1bad': not a valid identifier"), "{err}");

    // Quoted word as loop variable is invalid at runtime.
    let (out, err, rc) = ish_c(r#"for "x" in 1 2; do echo hi; done; echo "rc=$?""#, &dir);
    assert_eq!(rc, 0);
    assert_eq!(out, b"rc=1\n");
    assert!(err.contains("not a valid identifier"), "{err}");

    // Matches bash 5.2 under `set -e`.
    let (out, err, rc) = ish_c(
        "set -e\nfor 1bad in a; do echo hi; done\necho \"survived:$?\"",
        &dir,
    );
    assert_eq!(rc, 0);
    assert_eq!(out, b"survived:1\n");
    assert!(err.contains("`1bad': not a valid identifier"), "{err}");

    let _ = std::fs::remove_dir_all(&dir);
}

// ── Bash L2: `read a 1bad b c` assigns earlier names left-to-right ──────────

#[test]
fn bash_l2_read_assigns_valid_names_before_invalid_identifier() {
    let dir = scratch("l2");

    let (out, err, rc) = ish_c(
        r#"printf "1 2 3 4\n" | { a=A; b=B; c=C; read a 1bad b c; echo "$?|$a|$b|$c"; }"#,
        &dir,
    );
    assert_eq!(rc, 0);
    assert_eq!(out, b"1|1|B|C\n");
    assert!(
        err.contains("read: `1bad': not a valid identifier"),
        "err={err}"
    );

    // EOF case assigns empty to earlier names before failing on `1bad`.
    let (out, err, rc) = ish_c(
        r#"printf "" | { a=A; b=B; read a 1bad b; echo "$?|$a|$b"; }"#,
        &dir,
    );
    assert_eq!(rc, 0);
    assert_eq!(out, b"1||B\n");
    assert!(
        err.contains("read: `1bad': not a valid identifier"),
        "err={err}"
    );

    let (out, err, rc) = ish_c(
        r#"printf "1 2 3\n" | { a=A; read a 1bad; echo "$?|$a"; }"#,
        &dir,
    );
    assert_eq!(rc, 0);
    assert_eq!(out, b"1|1\n");
    assert!(err.contains("not a valid identifier"), "err={err}");

    let _ = std::fs::remove_dir_all(&dir);
}

// ── Bash L3: `cd -` prints non-canonical OLDPWD spelling ────────────────────

#[test]
fn bash_l3_cd_dash_prints_noncanonical_oldpwd() {
    let dir = scratch("l3");

    let (out, err, rc) = ish_c(
        r#"mkdir -p d1 d2; cd d1; OLDPWD="$PWD/../d2" cd -; echo "PWD=$PWD""#,
        &dir,
    );
    assert_eq!(rc, 0, "stderr: {err}");
    let text = String::from_utf8_lossy(&out);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "unexpected output: {text:?}");
    assert!(
        lines[0].ends_with("/d1/../d2"),
        "cd - must print non-canonical OLDPWD, got {:?}",
        lines[0]
    );
    assert!(
        lines[1].ends_with("/d2") && !lines[1].contains(".."),
        "PWD should be resolved, got {:?}",
        lines[1]
    );

    // Relative OLDPWD and `cd -P -`.
    let (out, err, rc) = ish_c(r#"mkdir -p d1 d2; cd d1; OLDPWD="../d2" cd -"#, &dir);
    assert_eq!(rc, 0, "stderr: {err}");
    assert_eq!(out, b"../d2\n");

    let (out, err, rc) = ish_c(
        r#"mkdir -p d1 d2; cd d1; OLDPWD="$PWD/../d2" cd -P -"#,
        &dir,
    );
    assert_eq!(rc, 0, "stderr: {err}");
    assert!(
        String::from_utf8_lossy(&out).trim().ends_with("/d1/../d2"),
        "cd -P - must print raw OLDPWD, got {:?}",
        String::from_utf8_lossy(&out)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

// ── Bash L4: `${s:}` fails at runtime with `bad substitution` (rc=1) ────────

#[test]
fn bash_l4_empty_colon_param_is_runtime_bad_substitution() {
    let dir = scratch("l4");

    let (out, err, rc) = ish_c(r#"s=abcdef; echo "<${s:}>""#, &dir);
    assert_eq!(rc, 1, "expected runtime rc=1 (not 77), err={err}");
    assert!(out.is_empty());
    assert!(err.contains("bad substitution"), "err={err}");

    // Earlier lines execute, rest of failing line is discarded, next line runs.
    let (out, err, rc) = ish_c(
        "echo before\ns=abcdef; echo \"<${s:}>\"; echo sameline\necho \"after:$?\"",
        &dir,
    );
    assert_eq!(rc, 0);
    assert_eq!(out, b"before\nafter:1\n");
    assert!(err.contains("bad substitution"), "err={err}");

    // Under `set -e`, exits immediately with rc=1.
    let (out, err, rc) = ish_c("set -e\ns=abcdef\necho \"${s:}\"\necho survived", &dir);
    assert_eq!(rc, 1);
    assert!(out.is_empty());
    assert!(err.contains("bad substitution"), "err={err}");

    // Untaken branch succeeds cleanly.
    let (out, err, rc) = ish_c(r#"if false; then echo "${s:}"; fi; echo "rc=$?""#, &dir);
    assert_eq!(rc, 0);
    assert_eq!(out, b"rc=0\n");
    assert!(err.is_empty(), "err={err}");

    let _ = std::fs::remove_dir_all(&dir);
}

// ── Bash L5: invalid sed / cut / tr operands fail in-process with rc=1 ──────

#[test]
fn bash_l5_invalid_sed_cut_tr_operands_exit_1_in_process() {
    let dir = scratch("l5");
    // Run with PATH="" to prove every case returns Util::Done(1) directly
    // instead of declining (which would exit 2 on Windows or 127 on Unix).
    let cases = [
        (
            r#"printf "a\n" | sed "s/a/b/0""#,
            "number option to `s' command may not be zero",
        ),
        (
            r#"printf "a\n" | sed "s/a/b/00""#,
            "number option to `s' command may not be zero",
        ),
        (
            r#"printf "a\n" | sed "s/a/b/0g""#,
            "number option to `s' command may not be zero",
        ),
        (
            r#"printf "a\n" | sed "s/a/b/g0""#,
            "number option to `s' command may not be zero",
        ),
        (
            r#"printf "a\n" | cut -f0"#,
            "cut: fields are numbered from 1",
        ),
        (
            r#"printf "a\n" | cut -f0-2"#,
            "cut: fields are numbered from 1",
        ),
        (
            r#"printf "a\n" | cut -f1,0"#,
            "cut: fields are numbered from 1",
        ),
        (
            r#"printf "a\n" | cut -b0"#,
            "cut: byte/character positions are numbered from 1",
        ),
        (
            r#"printf "a\n" | cut -c0"#,
            "cut: byte/character positions are numbered from 1",
        ),
        (
            r#"printf "a\n" | cut -f-0"#,
            "cut: invalid decreasing range",
        ),
        (
            r#"printf "a\n" | cut -f1-0"#,
            "cut: invalid decreasing range",
        ),
        (
            r#"printf "a\n" | tr z-a A-Z"#,
            "tr: range-endpoints of 'z-a' are in reverse collating sequence order",
        ),
        (
            r#"printf "a\n" | tr a-z Z-A"#,
            "tr: range-endpoints of 'Z-A' are in reverse collating sequence order",
        ),
        (
            r#"printf "a\n" | tr -d z-a"#,
            "tr: range-endpoints of 'z-a' are in reverse collating sequence order",
        ),
    ];

    for (script, want_err) in cases {
        let (out, err, rc) = ish_c_env(script, &dir, &[("PATH", "")], &[]);
        assert_eq!(rc, 1, "`{script}`: expected rc=1, got rc={rc}, err={err}");
        assert!(
            out.is_empty(),
            "`{script}` produced stdout: {:?}",
            String::from_utf8_lossy(&out)
        );
        assert!(
            err.contains(want_err),
            "`{script}`: expected `{want_err}` in stderr, got `{err}`"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}
