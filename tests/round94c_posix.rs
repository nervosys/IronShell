//! Round 94c: regression tests for the Round 93 bash-compatibility findings
//! and the `ish -b` security findings of Round 93. Expected values are GNU
//! bash 5.2 / coreutils 9 output under `LC_ALL=C.UTF-8`.
//!
//! - B-H1/S-H1, B-H2, B-H5: a pipeline whose later stages run a program runs
//!   its stages at the same time over pipes, each once: a program stage is
//!   never run again on a longer prefix, a compound stage's own `>>` is
//!   written once, and `--timeout` ends every stage.
//! - B-H4: an endless producer (in-process `yes`, an in-process loop, a
//!   program) stops when its reader is done, through in-process and program
//!   filters alike.
//! - B-H3: a program inside a `while read` loop over a pipe reads from the
//!   loop's input where `read` left it.
//! - B-M1: two readers in a group share the pipe.
//! - S-M3: MSYS-only spellings (`/proc/self/cwd/...`, `/proc/cygdrive/...`,
//!   a junction followed by `..`) are judged by the key check and bound by
//!   content in the approval (Windows).
//! - S-L4 (R93): `start`, `runas`, `chroot`, `parallel` and `flock` are read
//!   past their options to the command they run.
//! - LOWs: `test -v PIPESTATUS` before any command, `%.Nq`, the error token
//!   of an arithmetic error.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ae_r94c_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("w")).expect("scratch work dir");
    std::fs::create_dir_all(dir.join("state")).expect("scratch state dir");
    dir
}

fn base_cmd(dir: &Path) -> Command {
    let work = dir.join("w");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ish"));
    cmd.current_dir(&work)
        .env("NO_COLOR", "1")
        .env("LC_ALL", "C.UTF-8")
        .env("ISH", env!("CARGO_BIN_EXE_ish"))
        .env("IRONSHELL_SESSION_DIR", dir.join("state"))
        .env("IRONSHELL_MEMORY_LIMIT_MB", "1024")
        .env_remove("IRONSHELL_MODE")
        .env_remove("IRONSHELL_WORKSPACE")
        .env_remove("IRONSHELL_APPROVE")
        .env_remove("IRONSHELL_APPROVE_ALL")
        .env_remove("IRONSHELL_TIMEOUT")
        .env_remove("OLDPWD")
        .env_remove("CDPATH")
        .env_remove("TZ")
        .env_remove("IFS");
    cmd
}

/// `ish -b --timeout SECS -c script`: (stdout, stderr, status).
fn ish_t(script: &str, dir: &Path, secs: u32) -> (Vec<u8>, String, i32) {
    let out = base_cmd(dir)
        .args(["-b", "--timeout", &secs.to_string(), "-c", script])
        .output()
        .expect("run ish");
    (
        out.stdout,
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.code().unwrap_or(-1),
    )
}

fn ish(script: &str, dir: &Path) -> (Vec<u8>, String, i32) {
    ish_t(script, dir, 30)
}

fn ish_agent(script: &str, dir: &Path, approve: &str) -> (Vec<u8>, String, i32) {
    let work = dir.join("w");
    let mut cmd = base_cmd(dir);
    cmd.arg("--agent")
        .arg("--workspace")
        .arg(&work)
        .args(["-b", "--timeout", "30", "-c", script])
        .env("IRONSHELL_ALLOW_SH", "")
        .env_remove("IRONSHELL_REDACT")
        .env_remove("IRONSHELL_SECRETS")
        .env_remove("IRONSHELL_POLICY");
    if !approve.is_empty() {
        cmd.env("IRONSHELL_APPROVE", approve);
    }
    let out = cmd.output().expect("run ish --agent");
    (
        out.stdout,
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.code().unwrap_or(-1),
    )
}

/// Whether `program` is on PATH, as the shell finds it.
fn have(program: &str) -> bool {
    let dir = scratch(&format!("have_{program}"));
    let (out, _, _) = ish(&format!("command -v {program}"), &dir);
    let _ = std::fs::remove_dir_all(&dir);
    !out.is_empty()
}

/// Each script gives bash's output and status 0, well within its timeout.
fn check(tag: &str, cases: &[(String, Vec<u8>)]) {
    let mut bad = Vec::new();
    for (n, (script, want)) in cases.iter().enumerate() {
        let dir = scratch(&format!("{tag}_{n}"));
        let start = Instant::now();
        let (out, err, rc) = ish(script, &dir);
        let took = start.elapsed();
        // 45 s: an endless `cmd /c` loop through `awk` takes 20 to 30 s on a
        // loaded Windows machine; a reader that never stops it runs to --timeout.
        if &out != want || rc != 0 || took > Duration::from_secs(45) {
            bad.push(format!(
                "case {n}: {script}\n  want: {:?}\n  got : {:?} rc={rc} in {took:?}\n  err : {err}",
                String::from_utf8_lossy(want),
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

/// A program (not an in-process tool) that writes `y` lines forever.
fn endless_program() -> &'static str {
    if cfg!(windows) {
        "cmd /c \"for /L %i in (0,0,1) do @echo y\""
    } else {
        "/bin/sh -c 'while :; do echo y; done'"
    }
}

// ── B-H4: any producer, any filter (in-process or program), any reader ──────

fn grid_cases() -> Vec<(String, Vec<u8>)> {
    let mut producers = vec!["yes", "while :; do echo y; done"];
    producers.push(endless_program());
    let mut filters: Vec<(&str, &str)> = vec![("", "y"), ("sed 1d |", "y"), ("grep -n . |", "1:y")];
    if have("env") {
        filters.push(("env cat |", "y"));
    }
    if have("awk") {
        filters.push(("awk 1 |", "y"));
        filters.push(("awk '{print NR \":\" $0}' |", "1:y"));
    }
    let readers = |f: &str| -> Vec<(String, String)> {
        vec![
            ("head -1".into(), format!("{f}\n")),
            ("sed -n '1{p;q}'".into(), format!("{f}\n")),
            ("grep -m1 .".into(), format!("{f}\n")),
            ("{ head -1; }".into(), format!("{f}\n")),
            (
                "while read l; do echo \"$l\"; break; done".into(),
                format!("{f}\n"),
            ),
        ]
    };
    let mut cases = Vec::new();
    for p in producers {
        for (filter, first) in &filters {
            for (reader, want) in readers(first) {
                cases.push((
                    format!("{p} | {filter} {reader}; echo \"rc=$?\""),
                    format!("{want}rc=0\n").into_bytes(),
                ));
            }
        }
    }
    cases
}

#[test]
fn bh4_endless_producers_through_any_filter_into_any_reader_stop() {
    check("grid", &grid_cases());
}

#[test]
fn bh4_endless_producer_through_tee_and_xargs_stops() {
    let mut cases: Vec<(String, Vec<u8>)> = vec![(
        "yes | tee f | head -1; [ -s f ] && echo kept".into(),
        b"y\nkept\n".to_vec(),
    )];
    if have("env") {
        cases.push((
            format!("{} | tee f | env cat | head -2", endless_program()),
            b"y\ny\n".to_vec(),
        ));
    }
    if have("nl") {
        cases.push(("yes | nl | sed -n '2{p;q}'".into(), b"     2\ty\n".to_vec()));
    }
    check("tee", &cases);
}

// ── B-H1 / S-H1: a program stage runs once ───────────────────────────────────

#[test]
fn bh1_a_program_stage_runs_once() {
    // A child shell is the program: it appends to a counter file once per
    // run, then reads its input.
    let cases: Vec<(String, Vec<u8>)> = vec![
        (
            "yes | \"$ISH\" -b -c 'echo run >> log; head -1'; cat log".into(),
            b"y\nrun\n".to_vec(),
        ),
        (
            "while :; do echo y; done | \"$ISH\" -b -c 'echo run >> log; head -2'; cat log".into(),
            b"y\ny\nrun\n".to_vec(),
        ),
        (
            "seq 1 3000 | \"$ISH\" -b -c 'echo run >> log; wc -l'; cat log".into(),
            b"3000\nrun\n".to_vec(),
        ),
        (
            "\"$ISH\" -b -c 'seq 1 200000' | \"$ISH\" -b -c 'echo run >> log; tail -n1'; cat log"
                .into(),
            b"200000\nrun\n".to_vec(),
        ),
        (
            "yes | \"$ISH\" -b -c 'echo run >> log; head -1' | sed 1q; cat log".into(),
            b"y\nrun\n".to_vec(),
        ),
    ];
    check("once", &cases);
}

#[test]
fn bh1_a_large_program_to_program_pipe_is_fast() {
    let dir = scratch("fast");
    let start = Instant::now();
    let (out, err, rc) = ish(
        "\"$ISH\" -b -c 'seq 1 2000000' | \"$ISH\" -b -c 'wc -l'",
        &dir,
    );
    assert_eq!((out.as_slice(), rc), (&b"2000000\n"[..], 0), "{err}");
    // 45 s: a loaded Windows CI runner took 20.5 s (2 to 8 s locally);
    // buffering the whole pipe, which this guards against, takes minutes.
    assert!(
        start.elapsed() < Duration::from_secs(45),
        "took {:?}",
        start.elapsed()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sh1_agent_mode_asks_one_approval_per_program() {
    if !have("env") {
        return;
    }
    let dir = scratch("sh1");
    let script = "yes | env head -1; echo done";
    let (_, err, _) = ish_agent(script, &dir, "");
    assert_eq!(err.matches("E_NEEDS_APPROVAL").count(), 1, "{err}");
    let at = err.find("apv_").expect("a token");
    let token = err[at..at + 20].to_string();
    let (out, err, rc) = ish_agent(script, &dir, &token);
    assert_eq!((out.as_slice(), rc), (&b"y\ndone\n"[..], 0), "{err}");
    assert!(!err.contains("E_NEEDS_APPROVAL"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

// ── B-H2: a compound stage's own `>>` is written once ────────────────────────

#[test]
fn bh2_a_compound_stage_redirection_is_written_once() {
    let cases: Vec<(String, Vec<u8>)> = vec![
        (
            "\"$ISH\" -b -c 'echo a; i=0; while [ $i -lt 30000 ]; do i=$((i+1)); done; echo b' | { head -1; } >> out; cat out"
                .into(),
            b"a\n".to_vec(),
        ),
        (
            "\"$ISH\" -b -c 'echo a; echo b' | while read l; do echo \"$l\" >> out; done; cat out"
                .into(),
            b"a\nb\n".to_vec(),
        ),
    ];
    check("redir", &cases);
}

// ── B-H5 and --timeout: every stage ends ─────────────────────────────────────

#[test]
fn bh5_timeout_ends_a_streaming_pipeline() {
    let p = endless_program();
    let mut scripts = vec![format!("{p} | sort; echo after")];
    if have("env") {
        scripts.push(format!("{p} | env cat | sort; echo after"));
        scripts.push("while :; do echo y; done | env cat > /dev/null; echo after".to_string());
    }
    for script in scripts {
        let dir = scratch("timeout");
        let start = Instant::now();
        let (out, err, rc) = ish_t(&script, &dir, 3);
        assert_eq!(rc, 69, "{script}: {err}");
        assert!(!String::from_utf8_lossy(&out).contains("after"), "{script}");
        assert!(
            start.elapsed() < Duration::from_secs(15),
            "{script}: took {:?}",
            start.elapsed()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn bh5_an_endless_program_through_a_program_filter_ends() {
    if !have("env") {
        return;
    }
    let cases: Vec<(String, Vec<u8>)> = vec![(
        format!("{} | env cat | head -1; echo \"rc=$?\"", endless_program()),
        b"y\nrc=0\n".to_vec(),
    )];
    check("h5", &cases);
}

#[test]
fn pipefail_status_of_a_stage_whose_reader_stopped() {
    let mut cases: Vec<(String, Vec<u8>)> = vec![(
        format!(
            "set -o pipefail; {} | head -1; echo \"rc=$?\"",
            endless_program()
        ),
        b"y\nrc=141\n".to_vec(),
    )];
    if have("awk") {
        cases.push((
            "set -o pipefail; yes | awk 1 | head -1; echo \"rc=$?\"".into(),
            b"y\nrc=141\n".to_vec(),
        ));
    }
    check("pf", &cases);
}

// ── B-H3: a program in a `while read` loop reads where `read` left off ───────

#[test]
fn bh3_a_program_inside_a_read_loop_shares_the_input() {
    let mut cases: Vec<(String, Vec<u8>)> = vec![
        (
            "printf 'a\\nb\\nc\\n' | while read f; do \"$ISH\" -b -c true; echo $f; done".into(),
            b"a\nb\nc\n".to_vec(),
        ),
        (
            "printf 'a\\nb\\nc\\n' | while read f; do \"$ISH\" -b -c 'head -n1'; echo \"<$f>\"; done"
                .into(),
            b"b\n<a>\n".to_vec(),
        ),
        (
            "printf 'a\\nb\\nc\\n' | while read f; do head -n1 > /dev/null; echo $f; done".into(),
            b"a\n".to_vec(),
        ),
        (
            "printf 'a\\nb\\nc\\n' | while read f; do cat; echo $f; done".into(),
            b"b\nc\na\n".to_vec(),
        ),
    ];
    if have("env") {
        cases.push((
            "printf 'a\\nb\\nc\\n' | while read f; do env true; echo $f; done".into(),
            b"a\nb\nc\n".to_vec(),
        ));
    }
    check("h3", &cases);
}

#[test]
fn bh3_cp_inside_a_read_loop_copies_every_file() {
    if !have("cp") {
        return;
    }
    let dir = scratch("h3cp");
    let work = dir.join("w");
    std::fs::create_dir_all(work.join("d")).unwrap();
    for f in ["a1", "a2", "a3"] {
        std::fs::write(work.join(f), f).unwrap();
    }
    let (out, err, rc) = ish("ls a* | while read f; do cp \"$f\" d/; done; ls d", &dir);
    assert_eq!(
        (String::from_utf8_lossy(&out).as_ref(), rc),
        ("a1\na2\na3\n", 0),
        "{err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ── B-M1: readers in a group share the pipe ──────────────────────────────────

#[test]
fn bm1_readers_in_a_group_share_the_pipe() {
    let cases: Vec<(String, Vec<u8>)> = vec![
        ("yes | { head -1; head -1; }".into(), b"y\ny\n".to_vec()),
        (
            format!("{} | {{ head -1; echo mid; head -1; }}", endless_program()),
            b"y\nmid\ny\n".to_vec(),
        ),
    ];
    check("m1", &cases);
}

// ── S-L4 (R93): more wrappers are read to the command they run ───────────────

fn refused(script: &str, needle: &str) {
    // One folder per call: the tests that call this run at the same time,
    // and each removes its folder when done.
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let dir = scratch(&format!("sec{n}"));
    let (out, err, rc) = ish_agent(script, &dir, "");
    assert_eq!(
        rc,
        77,
        "{script}: out {:?} err {err}",
        String::from_utf8_lossy(&out)
    );
    assert!(err.contains("E_POLICY_DENY"), "{script}: {err}");
    assert!(err.contains(needle), "{script}: {err}");
    assert!(
        !err.contains("apv_"),
        "{script}: refused before approval: {err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sl4_start_runs_its_command_with_the_environment() {
    refused("start env PATH=/x prog", "PATH");
    refused(
        "start /B /D sub env NODE_OPTIONS=--require=x node",
        "NODE_OPTIONS",
    );
}

#[test]
fn sl4_runas_runs_its_command_with_the_environment() {
    refused("runas /user:admin env PATH=/x prog", "PATH");
}

#[test]
fn sl4_chroot_runs_its_command_with_the_environment() {
    refused("chroot / env PATH=/x prog", "PATH");
    refused(
        "chroot --userspec=a:b / env LD_PRELOAD=/x.so prog",
        "LD_PRELOAD",
    );
}

#[test]
fn sl4_parallel_runs_its_command_with_the_environment() {
    refused("parallel -j 2 env PATH=/x prog ::: a", "PATH");
}

#[test]
fn sl4_flock_runs_its_command_with_the_environment() {
    refused("flock lockfile env PATH=/x prog", "PATH");
    refused(
        "flock -w 5 lockfile env NODE_OPTIONS=x node",
        "NODE_OPTIONS",
    );
}

// ── S-M3: MSYS-only spellings of a key file (Windows) ────────────────────────

const PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj\n-----END PRIVATE KEY-----\n";

#[test]
fn sm3_msys_spellings_of_a_key_file_are_refused() {
    if !cfg!(windows) || !have("od") {
        return;
    }
    let dir = scratch("sm3");
    let work = dir.join("w");
    std::fs::write(work.join("k.pem"), PEM).unwrap();
    let here = work.to_string_lossy().replace('\\', "/");
    let drive = here.chars().next().unwrap().to_ascii_lowercase();
    let cygdrive = format!("/proc/cygdrive/{drive}{}", &here[2..]);
    for p in [
        "k.pem".to_string(),
        "/proc/self/cwd/k.pem".to_string(),
        format!("{cygdrive}/k.pem"),
    ] {
        refused_in(&dir, &format!("od -c -N 4 {p}"), "private key");
    }
    // Another process's folder cannot be judged.
    refused_in(&dir, "od -c /proc/12/cwd/k.pem", "/proc");
    let _ = std::fs::remove_dir_all(&dir);
}

fn refused_in(dir: &Path, script: &str, needle: &str) {
    let (out, err, rc) = ish_agent(script, dir, "");
    assert_eq!(
        rc,
        77,
        "{script}: out {:?} err {err}",
        String::from_utf8_lossy(&out)
    );
    assert!(err.contains(needle), "{script}: {err}");
}

#[test]
fn sm3_a_junction_followed_by_dotdot_is_resolved() {
    if !cfg!(windows) || !have("od") {
        return;
    }
    let dir = scratch("sm3j");
    let work = dir.join("w");
    let outside = dir.join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::create_dir_all(work.join("sub")).unwrap();
    std::fs::write(work.join("k.pem"), PEM).unwrap();
    let made = Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(work.join("sub").join("jo"))
        .arg(&outside)
        .output()
        .is_ok_and(|o| o.status.success());
    if made {
        // `sub/jo/..` is `dir`, so `sub/jo/../w/k.pem` is the key.
        refused_in(&dir, "od -c -N 4 sub/jo/../w/k.pem", "private key");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sm3_the_approval_binds_a_file_named_through_proc_self_cwd() {
    if !cfg!(windows) || !have("od") {
        return;
    }
    let dir = scratch("sm3b");
    let work = dir.join("w");
    let token = |text: &str| {
        std::fs::write(work.join("p.txt"), text).unwrap();
        let (_, err, rc) = ish_agent("od -c /proc/self/cwd/p.txt", &dir, "");
        assert_eq!(rc, 75, "{err}");
        let at = err.find("apv_").expect("a token");
        err[at..at + 20].to_string()
    };
    let one = token("one\n");
    let two = token("two\n");
    assert_ne!(one, two, "the token binds the file's content");
    let _ = std::fs::remove_dir_all(&dir);
}

// ── LOWs ─────────────────────────────────────────────────────────────────────

#[test]
fn low_pipestatus_is_unset_before_the_first_command() {
    let cases: Vec<(String, Vec<u8>)> = vec![
        ("test -v PIPESTATUS; echo $?".into(), b"1\n".to_vec()),
        ("x=1; test -v PIPESTATUS; echo $?".into(), b"0\n".to_vec()),
        (
            "true | true; [ -v PIPESTATUS ]; echo $?".into(),
            b"0\n".to_vec(),
        ),
    ];
    check("l1", &cases);
}

#[test]
fn low_printf_q_with_a_precision() {
    let cases: Vec<(String, Vec<u8>)> = vec![(
        "printf '%.3q|\\n' 'a b c'; printf '%.1q|%q\\n' ab 'x y'".into(),
        b"a\\ |\na|x\\ y\n".to_vec(),
    )];
    check("l2", &cases);
}

#[test]
fn low_arithmetic_error_tokens() {
    let dir = scratch("l3");
    for (script, want) in [
        (
            "a='1+'; echo $((a))",
            "1+: syntax error: operand expected (error token is \"+\")",
        ),
        (
            "echo $((3**-1))",
            "3**-1: exponent less than 0 (error token is \"1\")",
        ),
        (
            "echo $((2**-1+3))",
            "2**-1+3: exponent less than 0 (error token is \"+3\")",
        ),
        (
            "echo $((2**(0-1)))",
            "2**(0-1): exponent less than 0 (error token is \")\")",
        ),
        (
            "echo $((1 + * 2))",
            "1 + * 2: syntax error: operand expected (error token is \"* 2\")",
        ),
        (
            "echo $((1**))",
            "1**: syntax error: operand expected (error token is \"**\")",
        ),
        (
            "echo $((a=))",
            "a=: syntax error: operand expected (error token is \"=\")",
        ),
        (
            "echo $((1?2 ))",
            "1?2 : `:' expected for conditional expression (error token is \"2 \")",
        ),
        (
            "echo $((4/0 ))",
            "4/0 : division by 0 (error token is \"0 \")",
        ),
        (
            "b='2*'; echo $((b+1))",
            "2*: syntax error: operand expected (error token is \"*\")",
        ),
    ] {
        let (out, err, rc) = ish(script, &dir);
        assert_eq!((out.as_slice(), rc), (&b""[..], 1), "{script}: {err}");
        assert_eq!(err.trim_end(), format!("ish: line 1: {want}"), "{script}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
