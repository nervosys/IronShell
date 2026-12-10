//! Round 84c: regression tests for Security HIGH-2 (non-UTF-8 redaction bypass)
//! and all 12 Round 83 Bash/POSIX findings (H1-H4, M1-M6, L1-L2).
//!
//! - Security HIGH-2: non-UTF-8 bytes (`\xff`, `\x80`, `\xfe`) do not disable
//!   secret redaction on stdout, stderr, or pipes in `--agent` mode, while
//!   preserving raw non-UTF-8 bytes verbatim.
//! - H1: `unset` genuinely unsets `HOME` (even when absent from host env on
//!   Windows) and all synthesized shell variables (`PWD`, `USER`, `SHELL`,
//!   `HOSTNAME`, `OSTYPE`, `BASH_VERSION`, `HOSTTYPE`, `MACHTYPE`, `OPTIND`,
//!   `SECONDS`, `RANDOM`, `LINENO`, `BASHPID`).
//! - H2: Bare variable assignments propagate exit status from command
//!   substitutions nested inside `${...}` or `$((...))` while leaving dead
//!   unexecuted branches at status 0.
//! - H3: Prefix environment assignments (`HOME=... cd`, `OLDPWD=... cd -`,
//!   `CDPATH=... cd target`) apply to `cd` without overwriting shell variables.
//! - H4: `unset` option parsing (`-f`, `-v`, `-n`, `--`, `-fv`/`-vf`, invalid
//!   options), identifier validation, and readonly protection (`UID`, `EUID`,
//!   `PPID`).
//! - M1: `break` and `continue` invalid counts (`0`, `-1`, non-numeric, too
//!   many arguments), `--` / whitespace counts, and outside-loop warnings.
//! - M2: Repeated pipeline negation (`! ! false`, `! ! ! true`, `! ! true`)
//!   and bare `!` / `! !` / `! ! !` (including `set -e` interaction).
//! - M3: `$"..."` locale-translation quoting (including inside `${...}`).
//! - M4: `${x:offset:length}` full arithmetic evaluator (including `*`, `/`,
//!   `?:`, `+=`, `base#num`, `!`, `~`, empty offset/length like `${x:2:}` /
//!   `${x: :2}` / `${x::2}`), preserving UTF-8 indexing and `< 0` errors.
//! - M5: Arithmetic `$((...))` ternary middle branch supports comma operator.
//! - M6: `exit -- [N]`, `shift -- [N]`, `shift " 1 "`, and `shift -1`.
//! - L1: `OLDPWD=""; cd -` stays in cwd, prints a blank line, and exits 0.
//! - L2: Unbalanced quote expanded from `$'...'` inside `"${...}"` is deferred
//!   to runtime as `bad substitution` (status 1) so earlier commands run.
//!
//! All Bash/POSIX cases were verified byte-for-byte against GNU bash 5.2.37
//! (`LC_ALL=C.UTF-8`).

use std::path::{Path, PathBuf};
use std::process::Command;

const AWS_KEY: &str = "AKIAFAKEFAKEFAKE1234";
const ANT_KEY: &str = "sk-ant-api03-FAKEFAKEFAKEFAKEFAKEFAKE1234";

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ae_r84c_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("w")).expect("scratch dir");
    std::fs::create_dir_all(dir.join("state")).expect("state dir");
    dir
}

/// Runs `ish -b -c <script>` in `dir/w` with clean environment isolation.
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
    let work = dir.join("w");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ish"));
    cmd.args(["--agent", "--workspace"])
        .arg(&work)
        .args(["-b", "-c", script])
        .current_dir(&work)
        .env("NO_COLOR", "1")
        .env("LC_ALL", "C.UTF-8")
        .env("IRONSHELL_SESSION_DIR", dir.join("state"))
        .env("IRONSHELL_TIMEOUT", "60")
        .env("IRONSHELL_MEMORY_LIMIT_MB", "1024")
        .env("IRONSHELL_ALLOW_SH", "")
        .env_remove("IRONSHELL_REDACT")
        .env_remove("IRONSHELL_APPROVE")
        .env_remove("IRONSHELL_APPROVE_ALL");
    let out = cmd.output().expect("run ish --agent");
    (out.stdout, out.stderr, out.status.code().unwrap_or(-1))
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

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

// ── Security HIGH-2: non-UTF-8 bytes must not bypass secret redaction ────────

#[test]
fn sec_h2_non_utf8_bytes_do_not_bypass_redaction_and_binary_is_preserved() {
    let dir = scratch("sec_h2");
    let work = dir.join("w");
    std::fs::write(
        work.join(".env"),
        format!("AWS_ACCESS_KEY_ID={AWS_KEY}\nANTHROPIC={ANT_KEY}\nplain line\n"),
    )
    .expect("write .env");

    // 1. Stdout with leading \xff before $(cat .env).
    let (out, err, rc) = ish_agent(r#"printf "\xff%s\n" "$(cat .env)""#, &dir);
    let err_s = String::from_utf8_lossy(&err);
    assert_eq!(rc, 0, "stderr: {err_s}");
    assert_eq!(out.first(), Some(&0xff), "leading 0xff lost: {out:?}");
    assert!(
        !contains_bytes(&out, AWS_KEY.as_bytes()),
        "AWS key leaked on stdout: {:?}",
        String::from_utf8_lossy(&out)
    );
    assert!(
        !contains_bytes(&out, ANT_KEY.as_bytes()),
        "Anthropic key leaked on stdout: {:?}",
        String::from_utf8_lossy(&out)
    );
    assert!(
        contains_bytes(&out, b"[REDACTED]"),
        "missing redaction marker: {:?}",
        String::from_utf8_lossy(&out)
    );
    assert!(
        contains_bytes(&out, b"plain line"),
        "ordinary text lost: {:?}",
        String::from_utf8_lossy(&out)
    );
    assert!(
        err_s.contains("2 secrets redacted"),
        "expected accurate redaction count on stderr, got: {err_s}"
    );

    // 2. Stderr with leading \xff before $(cat .env).
    let (out, err, rc) = ish_agent(r#"printf "\xff%s\n" "$(cat .env)" >&2"#, &dir);
    let err_s = String::from_utf8_lossy(&err);
    assert_eq!(rc, 0, "stderr: {err_s}");
    assert!(out.is_empty(), "expected empty stdout: {out:?}");
    assert!(err.contains(&0xff), "raw 0xff byte lost on stderr: {err:?}");
    assert!(
        !contains_bytes(&err, AWS_KEY.as_bytes()),
        "AWS key leaked on stderr: {err_s}"
    );
    assert!(
        !contains_bytes(&err, ANT_KEY.as_bytes()),
        "Anthropic key leaked on stderr: {err_s}"
    );
    assert!(
        contains_bytes(&err, b"[REDACTED]"),
        "missing redaction marker on stderr: {err_s}"
    );
    assert!(
        err_s.contains("2 secrets redacted"),
        "expected accurate redaction count on stderr, got: {err_s}"
    );

    // 3. Pipeline combining raw \xff and cat .env.
    let (out, err, rc) = ish_agent(r#"{ printf "\xff"; cat .env; } | cat"#, &dir);
    let err_s = String::from_utf8_lossy(&err);
    assert_eq!(rc, 0, "stderr: {err_s}");
    assert_eq!(
        out.first(),
        Some(&0xff),
        "leading 0xff lost in pipe: {out:?}"
    );
    assert!(
        !contains_bytes(&out, AWS_KEY.as_bytes()),
        "AWS key leaked in pipe"
    );
    assert!(
        !contains_bytes(&out, ANT_KEY.as_bytes()),
        "ANT key leaked in pipe"
    );
    assert!(
        contains_bytes(&out, b"[REDACTED]"),
        "missing marker in pipe"
    );
    assert!(
        err_s.contains("2 secrets redacted"),
        "expected 2 secrets redacted in pipe, got: {err_s}"
    );

    // 4. Secrets before, between, and after raw non-UTF-8 bytes (\x80, \xff, \xfe).
    let script = format!(r#"printf "\x80%s\xff%s\xfe\n" "{AWS_KEY}" "{ANT_KEY}""#);
    let (out, err, rc) = ish_agent(&script, &dir);
    let err_s = String::from_utf8_lossy(&err);
    assert_eq!(rc, 0, "stderr: {err_s}");
    assert_eq!(out, b"\x80[REDACTED]\xff[REDACTED]\xfe\n");
    assert!(
        err_s.contains("2 secrets redacted"),
        "expected 2 secrets redacted across chunks, got: {err_s}"
    );

    // 5. File itself containing raw \xff before a secret.
    let mut bin_env = vec![0xff, b'\n'];
    bin_env.extend_from_slice(format!("AWS_ACCESS_KEY_ID={AWS_KEY}\n").as_bytes());
    std::fs::write(work.join("bin.env"), &bin_env).expect("write bin.env");
    let (out, err, rc) = ish_agent("cat bin.env", &dir);
    let err_s = String::from_utf8_lossy(&err);
    assert_eq!(rc, 0, "stderr: {err_s}");
    assert_eq!(out.first(), Some(&0xff));
    assert!(!contains_bytes(&out, AWS_KEY.as_bytes()));
    assert!(contains_bytes(&out, b"[REDACTED]"));
    assert!(err_s.contains("1 secret redacted"), "got: {err_s}");

    // 6. Non-secret raw binary output is preserved byte-for-byte with no redaction note.
    let (out, err, rc) = ish_agent(r#"printf '\xff\x80\xfehello\x01\xff'"#, &dir);
    assert_eq!(rc, 0);
    assert_eq!(out, b"\xff\x80\xfehello\x01\xff");
    assert!(
        err.is_empty(),
        "unexpected stderr for non-secret binary output: {}",
        String::from_utf8_lossy(&err)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

// ── H1: unset HOME (even when absent from host env) and synthesized vars ─────

#[test]
fn h1_unset_home_and_all_synthesized_shell_variables() {
    let dir = scratch("h1");
    let stripped = ["HOME", "PWD", "USER", "SHELL", "HOSTNAME"];

    // `unset HOME; cd` must fail even when HOME was absent from process env (Windows).
    let (out, err, rc) = ish_c_env("unset HOME; cd", &dir, &[], &stripped);
    assert_eq!((out.as_slice(), rc), (&b""[..], 1), "stderr: {err}");
    assert!(err.contains("HOME not set"), "stderr: {err}");

    // `unset HOME; set -u; echo "$HOME"` must fail unbound.
    let (out, err, rc) = ish_c_env(r#"unset HOME; set -u; echo "$HOME""#, &dir, &[], &stripped);
    assert_eq!((out.as_slice(), rc), (&b""[..], 127), "stderr: {err}");
    assert!(err.contains("HOME: unbound variable"), "stderr: {err}");

    // Re-assigning HOME after unset restores it cleanly.
    let (out, err, rc) = ish_c_env(
        r#"unset HOME; [ -v HOME ]; echo "a=$? ${HOME-UNSET}"; HOME=/tmp/custom; [ -v HOME ]; echo "b=$? $HOME""#,
        &dir,
        &[],
        &stripped,
    );
    assert_eq!(
        (out.as_slice(), rc),
        (&b"a=1 UNSET\nb=0 /tmp/custom\n"[..], 0),
        "stderr: {err}"
    );

    // Every synthesized shell variable must genuinely unset (`[ -v VAR ]`,
    // `${VAR-UNSET}`, and `set -u`).
    let synth_vars = [
        "HOME",
        "PWD",
        "USER",
        "SHELL",
        "HOSTNAME",
        "OSTYPE",
        "BASH_VERSION",
        "HOSTTYPE",
        "MACHTYPE",
        "OPTIND",
        "SECONDS",
        "RANDOM",
        "LINENO",
        "BASHPID",
    ];
    for var in synth_vars {
        let script = format!(r#"unset {var}; [ -v {var} ]; echo "v=$? def=${{{var}-UNSET}}""#);
        let (out, err, rc) = ish_c_env(&script, &dir, &[], &stripped);
        assert_eq!(
            (out.as_slice(), rc),
            (&b"v=1 def=UNSET\n"[..], 0),
            "unset {var} failed: stderr={err}"
        );

        let script_u = format!(r#"unset {var}; set -u; echo "${var}""#);
        // Disable output redaction when checking the exact stderr text so
        // `PWD: unbound` is not redacted as a `PWD: <secret>` pattern.
        let (out, err, rc) = ish_c_env(&script_u, &dir, &[("IRONSHELL_REDACT", "off")], &stripped);
        assert_eq!(
            (out.as_slice(), rc),
            (&b""[..], 127),
            "unset {var} under set -u failed: stderr={err}"
        );
        assert!(
            err.contains(&format!("{var}: unbound variable")),
            "unset {var} under set -u stderr: {err}"
        );
    }

    // Re-assigning RANDOM, SECONDS, LINENO after unset makes them plain vars.
    let (out, err, rc) = ish_c_env(
        r#"unset RANDOM SECONDS LINENO; RANDOM=5; SECONDS=3; echo "r=$RANDOM s=$SECONDS l=<$LINENO>"; LINENO=99; echo "l2=$LINENO""#,
        &dir,
        &[],
        &stripped,
    );
    assert_eq!(
        (out.as_slice(), rc),
        (&b"r=5 s=3 l=<>\nl2=99\n"[..], 0),
        "stderr: {err}"
    );

    // Unsetting lowercase `home` must not hide `HOME`.
    let (out, err, rc) = ish_c_env(
        r#"unset home; [ -v HOME ]; echo "rc=$?""#,
        &dir,
        &[],
        &stripped,
    );
    assert_eq!((out.as_slice(), rc), (&b"rc=0\n"[..], 0), "stderr: {err}");

    let _ = std::fs::remove_dir_all(&dir);
}

// ── H2: bare assignment nested command substitution exit status ──────────────

#[test]
fn h2_bare_assignment_nested_cmdsub_propagates_exit_status() {
    check(
        "h2",
        &[
            (r#"set -e; x=${u:-$(false)}; echo "SURVIVED:$?""#, b"", 1),
            (r#"set -e; x="${u:-$(false)}"; echo "SURVIVED:$?""#, b"", 1),
            (
                r#"set -e; x=$(( $(false) + 1 )); echo "SURVIVED:$?""#,
                b"",
                1,
            ),
            (
                r#"unset u; x="${u:-$(exit 7)}"; echo "rc=$?""#,
                b"rc=7\n",
                0,
            ),
            // Positive control: dead branch must not run and exit status is 0.
            (r#"u=set; x="${u:-$(false)}"; echo "rc=$?""#, b"rc=0\n", 0),
            (r#"x=$(exit 3) y=plain; echo "rc=$?""#, b"rc=3\n", 0),
            (r#"x=$(exit 3) y=$(exit 5); echo "rc=$?""#, b"rc=5\n", 0),
            (r#"x=${u:-$(exit 3)} y=plain; echo "rc=$?""#, b"rc=3\n", 0),
            (r#"false; x=plain; echo "rc=$?""#, b"rc=0\n", 0),
            (r#"false; x=${u:-plain}; echo "rc=$?""#, b"rc=0\n", 0),
            (
                r#"set -e; x=abcdef; y=${x:1:$(false)}; echo "SURVIVED:$?""#,
                b"",
                1,
            ),
        ],
    );
}

// ── H3: prefix environment assignments on cd ─────────────────────────────────

#[test]
fn h3_prefix_env_assignments_apply_to_cd_and_stay_scoped() {
    let dir = scratch("h3");
    let work = dir.join("w");
    std::fs::create_dir_all(work.join("sub")).unwrap();
    std::fs::create_dir_all(work.join("d1/target")).unwrap();

    // HOME=sub cd moves to sub and leaves shell HOME untouched.
    let (out, err, rc) = ish_c(
        r#"orig="$HOME"; HOME=sub cd; base=$(basename "$PWD"); same=$([ "$HOME" = "$orig" ] && echo yes || echo no); echo "base=$base same=$same""#,
        &dir,
    );
    assert_eq!(
        (out.as_slice(), rc),
        (&b"base=sub same=yes\n"[..], 0),
        "stderr: {err}"
    );

    // Even when HOME is unset, HOME=sub cd works and HOME remains unset after.
    let (out, err, rc) = ish_c_env(
        r#"unset HOME; HOME=sub cd; echo "base=$(basename "$PWD") home=${HOME-UNSET}""#,
        &dir,
        &[],
        &["HOME"],
    );
    assert_eq!(
        (out.as_slice(), rc),
        (&b"base=sub home=UNSET\n"[..], 0),
        "stderr: {err}"
    );

    // Last prefix override wins (`HOME=nope HOME=sub cd`).
    let (out, err, rc) = ish_c(
        r#"HOME=nope HOME=sub cd; echo "base=$(basename "$PWD")""#,
        &dir,
    );
    assert_eq!(
        (out.as_slice(), rc),
        (&b"base=sub\n"[..], 0),
        "stderr: {err}"
    );

    // OLDPWD=sub cd - switches to sub and updates OLDPWD to the previous directory.
    let (out, err, rc) = ish_c(
        r#"orig="$PWD"; OLDPWD=sub cd - >/dev/null; echo "base=$(basename "$PWD") old_ok=$([ "$OLDPWD" = "$orig" ] && echo yes || echo no)""#,
        &dir,
    );
    assert_eq!(
        (out.as_slice(), rc),
        (&b"base=sub old_ok=yes\n"[..], 0),
        "stderr: {err}"
    );

    // CDPATH=d1 cd target resolves d1/target, prints it, and leaves CDPATH unset.
    let (out, err, rc) = ish_c(
        r#"printed=$(CDPATH=d1 cd target); echo "tail=$(basename "$(dirname "$printed")")/$(basename "$printed") cdpath=${CDPATH-UNSET}""#,
        &dir,
    );
    assert_eq!(
        (out.as_slice(), rc),
        (&b"tail=d1/target cdpath=UNSET\n"[..], 0),
        "stderr: {err}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

// ── H4: unset option parsing, identifier validation, readonly protection ─────

#[test]
fn h4_unset_options_identifier_validation_and_readonly_protection() {
    check(
        "h4_basic",
        &[
            (r#"x=1; unset -f x; echo "<$x>|rc=$?""#, b"<1>|rc=0\n", 0),
            (
                r#"x=1; unset -v x; echo "<${x-U}>|rc=$?""#,
                b"<U>|rc=0\n",
                0,
            ),
            (
                r#"x=1; unset -- x; echo "rc=$? x=${x-U}""#,
                b"rc=0 x=U\n",
                0,
            ),
            (r#"x=1; unset -n x; echo "<$x>|rc=$?""#, b"<1>|rc=0\n", 0),
            (r#"x=1; unset -fn x; echo "<$x>|rc=$?""#, b"<1>|rc=0\n", 0),
            (r#"x=1; unset -vn x; echo "<$x>|rc=$?""#, b"<1>|rc=0\n", 0),
            // Without -v, bash falls back to trying a function name and exits 0.
            (r#"unset 1bad"#, b"", 0),
            (r#"unset """#, b"", 0),
            (r#"unset a=b"#, b"", 0),
            (r#"unset -"#, b"", 0),
            (
                r#"y=2; unset 1bad y; echo "rc=$? y=${y-U}""#,
                b"rc=0 y=U\n",
                0,
            ),
            (
                r#"unset -f UID; echo "rc=$? uid=${UID:+set}""#,
                b"rc=0 uid=set\n",
                0,
            ),
        ],
    );

    let dir = scratch("h4_err");

    // Combined -f and -v fails with status 1 and preserves x.
    for flags in ["-fv", "-vf", "-f -v"] {
        let script = format!(r#"x=1; unset {flags} x; echo "<$x>|rc=$?""#);
        let (out, err, rc) = ish_c(&script, &dir);
        assert_eq!(
            (out.as_slice(), rc),
            (&b"<1>|rc=1\n"[..], 0),
            "{flags}: {err}"
        );
        assert!(
            err.contains("cannot simultaneously unset a function and a variable"),
            "{flags}: {err}"
        );
    }

    // Explicit -v rejects invalid identifiers with status 1.
    for bad_arg in ["1bad", r#""""#, "a=b", "-- -z"] {
        let script = format!("unset -v {bad_arg}");
        let (out, err, rc) = ish_c(&script, &dir);
        assert_eq!((out.as_slice(), rc), (&b""[..], 1), "{bad_arg}: {err}");
        assert!(err.contains("not a valid identifier"), "{bad_arg}: {err}");
    }

    // Invalid identifier with -v still processes later valid names.
    let (out, err, rc) = ish_c(r#"y=2; unset -v 1bad y; echo "rc=$? y=${y-U}""#, &dir);
    assert_eq!((out.as_slice(), rc), (&b"rc=1 y=U\n"[..], 0), "{err}");
    assert!(err.contains("not a valid identifier"), "{err}");

    // Invalid options fail with status 2.
    for script in ["unset -z x", "unset -vz x"] {
        let (out, err, rc) = ish_c(script, &dir);
        assert_eq!((out.as_slice(), rc), (&b""[..], 2), "{script}: {err}");
        assert!(err.contains("invalid option"), "{script}: {err}");
    }

    // Readonly UID, EUID, PPID cannot be unset and remain intact.
    for var in ["UID", "EUID", "PPID"] {
        for flag in ["", "-v "] {
            let script = format!(r#"unset {flag}{var}; echo "rc=$? set=${{{var}:+yes}}""#);
            let (out, err, rc) = ish_c(&script, &dir);
            assert_eq!(
                (out.as_slice(), rc),
                (&b"rc=1 set=yes\n"[..], 0),
                "{script}: {err}"
            );
            assert!(
                err.contains("cannot unset: readonly variable"),
                "{script}: {err}"
            );
        }
    }

    // Readonly error still unsets subsequent valid variables.
    let (out, err, rc) = ish_c(r#"y=2; unset UID y; echo "rc=$? y=${y-U}""#, &dir);
    assert_eq!((out.as_slice(), rc), (&b"rc=1 y=U\n"[..], 0), "{err}");
    assert!(err.contains("cannot unset: readonly variable"), "{err}");

    let _ = std::fs::remove_dir_all(&dir);
}

// ── M1: break and continue validation and outside-loop warnings ──────────────

#[test]
fn m1_break_and_continue_validation_and_outside_loop() {
    let dir = scratch("m1");

    // 0 and negative loop counts fail with rc=1, break all enclosing loops, and trigger set -e.
    for (script, want_out, want_rc) in [
        (
            r#"for i in 1 2; do echo "a:$i"; break 0; echo "b:$i"; done; echo "done:$?""#,
            &b"a:1\ndone:1\n"[..],
            0,
        ),
        (
            r#"for i in 1 2; do echo "a:$i"; continue 0; echo "b:$i"; done; echo "done:$?""#,
            &b"a:1\ndone:1\n"[..],
            0,
        ),
        (
            r#"for i in 1 2; do echo "a:$i"; break -1; echo "b:$i"; done; echo "done:$?""#,
            &b"a:1\ndone:1\n"[..],
            0,
        ),
        (
            r#"for i in 1 2; do echo "a:$i"; continue -1; echo "b:$i"; done; echo "done:$?""#,
            &b"a:1\ndone:1\n"[..],
            0,
        ),
        (
            r#"for i in 1 2; do for j in a b; do echo "$i$j"; break 0; done; echo "outer:$i"; done; echo "end:$?""#,
            &b"1a\nend:1\n"[..],
            0,
        ),
        (
            r#"set -e; for i in 1 2; do echo "a:$i"; break 0; echo "b:$i"; done; echo "done:$?""#,
            &b"a:1\n"[..],
            1,
        ),
        (
            r#"set -e; for i in 1 2; do break -1; done; echo "done:$?""#,
            &b""[..],
            1,
        ),
    ] {
        let (out, err, rc) = ish_c(script, &dir);
        assert_eq!((out.as_slice(), rc), (want_out, want_rc), "{script}: {err}");
        assert!(err.contains("loop count out of range"), "{script}: {err}");
    }

    // Non-numeric count exits 128.
    for kw in ["break", "continue"] {
        let script =
            format!(r#"for i in 1 2; do echo "a:$i"; {kw} abc; echo "b:$i"; done; echo "done:$?""#);
        let (out, err, rc) = ish_c(&script, &dir);
        assert_eq!(
            (out.as_slice(), rc),
            (&b"a:1\n"[..], 128),
            "{script}: {err}"
        );
        assert!(err.contains("numeric argument required"), "{script}: {err}");
    }

    // Too many arguments exits 1.
    for kw in ["break", "continue"] {
        let script =
            format!(r#"for i in 1 2; do echo "a:$i"; {kw} 1 2; echo "b:$i"; done; echo "done:$?""#);
        let (out, err, rc) = ish_c(&script, &dir);
        assert_eq!((out.as_slice(), rc), (&b"a:1\n"[..], 1), "{script}: {err}");
        assert!(err.contains("too many arguments"), "{script}: {err}");
    }

    // Valid `--` and whitespace-padded counts.
    check(
        "m1_valid",
        &[
            (
                r#"for i in 1 2; do echo "a:$i"; break -- 1; echo "b:$i"; done; echo "done:$?""#,
                b"a:1\ndone:0\n",
                0,
            ),
            (
                r#"for i in 1 2; do echo "a:$i"; break --; echo "b:$i"; done; echo "done:$?""#,
                b"a:1\ndone:0\n",
                0,
            ),
            (
                r#"for i in 1 2; do echo "a:$i"; break " 1 "; echo "b:$i"; done; echo "done:$?""#,
                b"a:1\ndone:0\n",
                0,
            ),
            (
                r#"{ for i in 1 2; do echo "$i"; break 99; done; echo "after:$?"; }"#,
                b"1\nafter:0\n",
                0,
            ),
        ],
    );

    // Outside any loop (including inside a pipeline subshell): warn on stderr and exit 0.
    for script in [
        r#"break; echo "after:$?""#,
        r#"continue; echo "after:$?""#,
        r#"break 0; echo "after:$?""#,
        r#"break abc; echo "after:$?""#,
        r#"break 1 2; echo "after:$?""#,
        r#"set -e; break; echo "after:$?""#,
    ] {
        let (out, err, rc) = ish_c(script, &dir);
        assert_eq!(
            (out.as_slice(), rc),
            (&b"after:0\n"[..], 0),
            "{script}: {err}"
        );
        assert!(
            err.contains("only meaningful in a `for', `while', or `until' loop"),
            "{script}: {err}"
        );
    }

    let (out, err, rc) = ish_c(
        r#"for i in 1; do echo "$i" | { read x; break; echo "inpipe:$?"; }; done"#,
        &dir,
    );
    assert_eq!((out.as_slice(), rc), (&b"inpipe:0\n"[..], 0), "{err}");
    assert!(
        err.contains("only meaningful in a `for', `while', or `until' loop"),
        "{err}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

// ── M2: repeated pipeline negation and bare `!` ──────────────────────────────

#[test]
fn m2_repeated_pipeline_negation_and_bare_bang() {
    check(
        "m2",
        &[
            ("! ! false; echo rc=$?", b"rc=1\n", 0),
            ("! ! ! true; echo rc=$?", b"rc=1\n", 0),
            ("! ! true; echo rc=$?", b"rc=0\n", 0),
            ("!; echo rc=$?", b"rc=1\n", 0),
            ("! !; echo rc=$?", b"rc=0\n", 0),
            ("! ! !; echo rc=$?", b"rc=1\n", 0),
            ("!\necho rc=$?", b"rc=1\n", 0),
            ("set -e; !; echo survived=$?", b"survived=1\n", 0),
            ("set -e; ! ! ! true; echo survived=$?", b"survived=1\n", 0),
            ("set -e; ! ! false; echo survived=$?", b"", 1),
            ("if !; then echo yes; else echo no; fi", b"no\n", 0),
            ("{ !; }; echo $?", b"1\n", 0),
            ("{ ! !; }; echo $?", b"0\n", 0),
            ("while !; do echo never; done; echo $?", b"0\n", 0),
            ("! >/dev/null; echo $?", b"1\n", 0),
            // Operators immediately after `!` remain syntax errors.
            ("! && echo yes", b"", 2),
            ("! || echo yes", b"", 2),
            ("! | cat", b"", 2),
        ],
    );
}

// ── M3: $"..." locale-translation quoting ────────────────────────────────────

#[test]
fn m3_locale_translation_double_quoting() {
    check(
        "m3",
        &[
            (r#"echo $"hello world""#, b"hello world\n", 0),
            (r#"x=42; echo $"val=$x""#, b"val=42\n", 0),
            (r#"printf "<%s>\n" $"""#, b"<>\n", 0),
            (r#"printf "<%s>\n" $"\t:""#, b"<\\t:>\n", 0),
            (
                r#"IFS=$":,"; a="x:y,z"; printf "<%s>\n" $a"#,
                b"<x>\n<y>\n<z>\n",
                0,
            ),
            (r#"echo $"a\"b\$c\\d""#, b"a\"b$c\\d\n", 0),
            (r#"echo "$"foo"""#, b"$foo\n", 0),
            (
                r#"a=WRONG; x=42; echo "${u:-$"a  b"}" "${u:-$"val=$x"}" "${u:-$""}""#,
                b"a  b val=42 \n",
                0,
            ),
            (
                r#"a=WRONG; x=42; printf "<%s>\n" ${u:-$"a  b"} ${u:-$"val=$x"}"#,
                b"<a  b>\n<val=42>\n",
                0,
            ),
            (r#"echo "${u:-$"a}b"}""#, b"a}b\n", 0),
        ],
    );
}

// ── M4: ${x:offset:length} full arithmetic & empty offset/length ─────────────

#[test]
fn m4_substring_full_arithmetic_and_empty_offset_or_length() {
    check(
        "m4_ok",
        &[
            (r#"x=abcdef; echo "${x:1+1:2*2}""#, b"cdef\n", 0),
            (r#"x=abcdef; echo "<${x:2:}>""#, b"<>\n", 0),
            (r#"x=abcdef; echo "<${x: :2}>""#, b"<ab>\n", 0),
            (r#"x=abcdef; echo "<${x::2}>""#, b"<ab>\n", 0),
            (r#"x=abcdef; echo "<${x::-2}>""#, b"<abcd>\n", 0),
            (r#"x=abcdef; echo "<${x::}>""#, b"<>\n", 0),
            (r#"x=abcdef; echo "<${x: }>""#, b"<abcdef>\n", 0),
            (
                r#"x=abcdef; a=1; echo "<${x:a+=1:2}> a=$a""#,
                b"<cd> a=2\n",
                0,
            ),
            (
                r#"x=abcdef; a=1; echo "<${x:a+=1:$a}> a=$a""#,
                b"<cd> a=2\n",
                0,
            ),
            (r#"x=abcdef; echo "<${x:1:1?2:3}>""#, b"<bc>\n", 0),
            (r#"x=abcdef; echo "<${x:1?2:3:2}>""#, b"<cd>\n", 0),
            (r#"x=abcdef; echo "<${x:0?1:2}>""#, b"<cdef>\n", 0),
            (r#"x=abcdef; echo "<${x:!0:2}>""#, b"<bc>\n", 0),
            (r#"x=abcdef; echo "<${x:~(-2):2}>""#, b"<bc>\n", 0),
            (r#"x=0123456789abcdef; echo "<${x:16#a:2}>""#, b"<ab>\n", 0),
            (
                "x='h\u{e9}llo\u{1f30d}'; echo \"<${x:1:4}>\"",
                "<\u{e9}llo>\n".as_bytes(),
                0,
            ),
        ],
    );

    let dir = scratch("m4_err");

    // Negative length < 0 error fails line with status 1 and continues next line.
    let (out, err, rc) = ish_c("x=abcdef\necho \"${x:3:-4}\"\necho next=$?", &dir);
    assert_eq!((out.as_slice(), rc), (&b"next=1\n"[..], 0), "{err}");
    assert!(err.contains("-4: substring expression < 0"), "{err}");

    // Division by zero in offset does not evaluate length and continues next line.
    let (out, err, rc) = ish_c(
        "x=abcdef\necho \"${x:1/0:$(echo RAN >&2)}\"\necho next=$?",
        &dir,
    );
    assert_eq!((out.as_slice(), rc), (&b"next=1\n"[..], 0), "{err}");
    assert!(err.contains("division by 0"), "{err}");
    assert!(
        !err.contains("RAN"),
        "length should not expand after offset error: {err}"
    );

    // `set -u` unbound variable inside substring offset fails with 127.
    let (out, err, rc) = ish_c(r#"set -u; unset u; x=abcdef; echo "<${x:u:2}>""#, &dir);
    assert_eq!((out.as_slice(), rc), (&b""[..], 127), "{err}");
    assert!(err.contains("u: unbound variable"), "{err}");

    let _ = std::fs::remove_dir_all(&dir);
}

// ── M5: arithmetic ternary middle branch comma operator ──────────────────────

#[test]
fn m5_arithmetic_ternary_middle_branch_allows_comma() {
    check(
        "m5",
        &[
            (r#"echo $((1 ? 2, 3 : 4))"#, b"3\n", 0),
            (r#"echo $((0 ? 2, 3 : 4))"#, b"4\n", 0),
            (
                r#"a=0 b=0; echo $((1 ? a = 2, b = 3 : 4)) "$a $b""#,
                b"3 2 3\n",
                0,
            ),
            (r#"a=0; echo $((0 ? a=1, a=2 : 3)) "$a""#, b"3 0\n", 0),
            (r#"echo $((1 ? 2 : 3, 4))"#, b"4\n", 0),
        ],
    );
}

// ── M6: exit --, shift --, and whitespace counts ─────────────────────────────

#[test]
fn m6_exit_and_shift_dashdash_and_whitespace() {
    check(
        "m6",
        &[
            ("exit -- 5", b"", 5),
            ("false; exit --", b"", 1),
            ("true; exit --", b"", 0),
            (r#"exit " 5 ""#, b"", 5),
            (r#"exit -- " 5 ""#, b"", 5),
            ("exit -- -1", b"", 255),
            ("exit -- +5", b"", 5),
            (r#"set -- a b c; shift -- 1; echo "$@""#, b"b c\n", 0),
            (r#"set -- a b c; shift --; echo "$@""#, b"b c\n", 0),
            (r#"set -- a b c; shift " 1 "; echo "$@""#, b"b c\n", 0),
            (r#"set -- a b c; shift -- " 1 "; echo "$@""#, b"b c\n", 0),
            (r#"set -- a b c; shift -- 0; echo "$@""#, b"a b c\n", 0),
            (r#"set -- a b c; shift +1; echo "$@""#, b"b c\n", 0),
        ],
    );

    let dir = scratch("m6_err");

    let (out, err, rc) = ish_c("exit -- 1 2", &dir);
    assert_eq!((out.as_slice(), rc), (&b""[..], 1), "{err}");
    assert!(err.contains("too many arguments"), "{err}");

    for script in ["exit -- abc", "exit -- --"] {
        let (out, err, rc) = ish_c(script, &dir);
        assert_eq!((out.as_slice(), rc), (&b""[..], 2), "{script}: {err}");
        assert!(err.contains("numeric argument required"), "{script}: {err}");
    }

    let (out, err, rc) = ish_c(r#"set -- a b c; shift -- 1 2; echo "after:$?""#, &dir);
    assert_eq!((out.as_slice(), rc), (&b""[..], 1), "{err}");
    assert!(err.contains("too many arguments"), "{err}");

    let (out, err, rc) = ish_c(r#"set -- a b c; shift -1; echo "after:$? $@""#, &dir);
    assert_eq!((out.as_slice(), rc), (&b"after:1 a b c\n"[..], 0), "{err}");
    assert!(err.contains("shift count out of range"), "{err}");

    let (out, err, rc) = ish_c(r#"set -- a b c; shift -- abc; echo "after:$? $@""#, &dir);
    assert_eq!((out.as_slice(), rc), (&b"after:1 a b c\n"[..], 0), "{err}");
    assert!(err.contains("numeric argument required"), "{err}");

    let _ = std::fs::remove_dir_all(&dir);
}

// ── L1: OLDPWD=""; cd - ──────────────────────────────────────────────────────

#[test]
fn l1_empty_oldpwd_cd_dash_stays_in_cwd_and_prints_blank_line() {
    let dir = scratch("l1");

    let (out, err, rc) = ish_c(r#"OLDPWD=""; cd -"#, &dir);
    assert_eq!((out.as_slice(), rc), (&b"\n"[..], 0), "{err}");
    assert!(err.is_empty(), "{err}");

    let (out, err, rc) = ish_c(
        r#"orig="$PWD"; OLDPWD=""; cd - >/dev/null; echo "same_pwd=$([ "$PWD" = "$orig" ] && echo yes || echo no) old_set=$([ "$OLDPWD" = "$orig" ] && echo yes || echo no)""#,
        &dir,
    );
    assert_eq!(
        (out.as_slice(), rc),
        (&b"same_pwd=yes old_set=yes\n"[..], 0),
        "{err}"
    );

    let (out, err, rc) = ish_c(r#"OLDPWD="" cd -"#, &dir);
    assert_eq!((out.as_slice(), rc), (&b"\n"[..], 0), "{err}");
    assert!(err.is_empty(), "{err}");

    let (out, err, rc) = ish_c("unset OLDPWD; cd -", &dir);
    assert_eq!((out.as_slice(), rc), (&b""[..], 1), "{err}");
    assert!(err.contains("OLDPWD not set"), "{err}");

    let _ = std::fs::remove_dir_all(&dir);
}

// ── L2: malformed unbalanced quote in $'...' inside "${...}" ─────────────────

#[test]
fn l2_unbalanced_quote_from_ansi_c_in_dq_param_defers_to_runtime() {
    let dir = scratch("l2");

    // Same line: earlier command runs, bad substitution fails with status 1,
    // rest of line is discarded.
    let (out, err, rc) = ish_c(r#"echo before; echo "${u:-$'a\'b'}"; echo after"#, &dir);
    assert_eq!((out.as_slice(), rc), (&b"before\n"[..], 1), "{err}");
    assert!(
        err.contains(r#"bad substitution: no closing `}' in "${u:-a'b}""#),
        "{err}"
    );

    // Multi-line without set -e: earlier line runs, bad line errors, later line runs.
    let (out, err, rc) = ish_c("echo before\necho \"${u:-$'a\\'b'}\"\necho after", &dir);
    assert_eq!((out.as_slice(), rc), (&b"before\nafter\n"[..], 0), "{err}");
    assert!(err.contains("line 2: bad substitution"), "{err}");

    // Even when `u` is set, bash rejects the bad substitution at expansion time.
    let (out, err, rc) = ish_c(
        r#"u=ok; echo before; echo "${u:-$'a\'b'}"; echo after"#,
        &dir,
    );
    assert_eq!((out.as_slice(), rc), (&b"before\n"[..], 1), "{err}");
    assert!(err.contains("bad substitution"), "{err}");

    // Under set -e, bad substitution exits immediately with status 1.
    let (out, err, rc) = ish_c(
        "set -e\necho before\necho \"${u:-$'a\\'b'}\"\necho after",
        &dir,
    );
    assert_eq!((out.as_slice(), rc), (&b"before\n"[..], 1), "{err}");
    assert!(err.contains("bad substitution"), "{err}");

    // Unbalanced double quote from $'a\"b' behaves the same way.
    let (out, err, rc) = ish_c(r#"echo before; echo "${u:-$'a\"b'}"; echo after"#, &dir);
    assert_eq!((out.as_slice(), rc), (&b"before\n"[..], 1), "{err}");
    assert!(err.contains("bad substitution"), "{err}");

    // Positive controls: valid H5 cases stay intact.
    check(
        "l2_valid",
        &[
            (
                r#"echo before; echo "${u:-$'a}b'}"; echo after"#,
                b"before\nab}\nafter\n",
                0,
            ),
            (
                r#"echo before; echo "${u:-$'a\}b'}"; echo after"#,
                b"before\na}b\nafter\n",
                0,
            ),
        ],
    );

    let _ = std::fs::remove_dir_all(&dir);
}
