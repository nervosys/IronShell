//! Round 92c: regression tests for the Round 91 bash-compatibility findings
//! and the `ish -b` security findings of Round 91. Expected values are GNU
//! bash 5.2.37 / coreutils 9.7 / sed 4.9 / grep 3.11 output under
//! `LC_ALL=C.UTF-8`.
//!
//! - B-H1, B-H2, B-M3: an endless producer (an in-process `yes`, a huge `seq`,
//!   an in-process loop, a program) is stopped when the last stage that reads
//!   it is done, whatever the filters between and whatever the reader's form:
//!   the later stages are run on a prefix of its output and seen to stop.
//! - B-M1: a program stopped under `--timeout` is not held by `taskkill`.
//! - B-M2: a word with a `[` and no `]` (the `[` command) is no glob.
//! - B-M4: a program reads `/dev/stdin` on Windows.
//! - S-M2: a device-namespace path is refused as a program word in agent mode.
//! - S-M4: `find -exec`, `env -S '${X}'` and `xargs env` are judged.
//! - S-L2: a program word naming the metadata host is refused before approval.
//! - LOWs: `[ -v PIPESTATUS ]`, `wc -w`/`wc -L` in the C locale, `printf %Q`.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ae_r92c_{tag}_{}", std::process::id()));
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

/// `ish -b --timeout 30 -c script`: (stdout, stderr, status).
fn ish(script: &str, dir: &Path) -> (Vec<u8>, String, i32) {
    let out = base_cmd(dir)
        .args(["-b", "--timeout", "30", "-c", script])
        .output()
        .expect("run ish");
    (
        out.stdout,
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.code().unwrap_or(-1),
    )
}

fn ish_agent(script: &str, dir: &Path) -> (Vec<u8>, String, i32) {
    let work = dir.join("w");
    let out = base_cmd(dir)
        .arg("--agent")
        .arg("--workspace")
        .arg(&work)
        .args(["-b", "--timeout", "30", "-c", script])
        .env("IRONSHELL_ALLOW_SH", "")
        .env_remove("IRONSHELL_REDACT")
        .env_remove("IRONSHELL_SECRETS")
        .env_remove("IRONSHELL_POLICY")
        .output()
        .expect("run ish --agent");
    (
        out.stdout,
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.code().unwrap_or(-1),
    )
}

/// Each script gives bash's output and status, well within its timeout.
fn check(tag: &str, cases: &[(String, Vec<u8>)]) {
    let mut bad = Vec::new();
    for (n, (script, want)) in cases.iter().enumerate() {
        let dir = scratch(&format!("{tag}_{n}"));
        let start = Instant::now();
        let (out, err, rc) = ish(script, &dir);
        let took = start.elapsed();
        // 45 s: a Windows CI runner takes 20 to 23 s for the slowest case
        // (an endless `cmd /c` loop through a filter); a hang runs to the
        // script's own --timeout, and the streaming this guards cut minutes.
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

// ── B-H1 / B-H2 / B-M3: any filter, any reader ──────────────────────────────

/// The readers of the grid: each with what bash prints after `y` lines come
/// through a filter that leaves `y` lines (`first` is the first such line).
fn readers(first: &str) -> Vec<(String, String)> {
    let f = first;
    vec![
        ("head -1".into(), format!("{f}\n")),
        ("head --lines=1".into(), format!("{f}\n")),
        ("head -q -n1".into(), format!("{f}\n")),
        ("sed -n '1{p;q}'".into(), format!("{f}\n")),
        ("sed -e 1q".into(), format!("{f}\n")),
        ("grep -m1 -n .".into(), format!("1:{f}\n")),
        (
            "grep -o -m1 .".into(),
            f.chars().map(|c| format!("{c}\n")).collect(),
        ),
        ("{ grep -qs .; echo \"q=$?\"; }".into(), "q=0\n".into()),
        ("{ head -1; }".into(), format!("{f}\n")),
        (
            "while read l; do echo \"$l\"; [ -n \"$l\" ] && break; done".into(),
            format!("{f}\n"),
        ),
        (
            "while read l; do if [ -n \"$l\" ]; then echo \"$l\"; break; fi; done".into(),
            format!("{f}\n"),
        ),
    ]
}

/// The filters of the grid, each with the first line it passes on when it is
/// given `y` lines.
fn filters() -> Vec<(&'static str, &'static str)> {
    vec![
        ("", "y"),
        ("sed 1d |", "y"),
        ("sed -n p |", "y"),
        ("sed 's/y/Y/;s/Y/Z/' |", "Z"),
        ("sed -e 's/y/Y/' -e 's/Y/Z/' |", "Z"),
        ("sed 'n;d' |", "y"),
        ("tail -n +2 |", "y"),
        ("grep -n . |", "1:y"),
        ("tr -s y |", "y"),
        ("cat -n | cut -f2 |", "y"),
    ]
}

fn grid(producer: &str, tag: &str) {
    let mut cases = Vec::new();
    for (filter, first) in filters() {
        for (reader, want) in readers(first) {
            cases.push((
                format!("{producer} | {filter} {reader}; echo \"rc=$?\""),
                format!("{want}rc=0\n").into_bytes(),
            ));
        }
    }
    check(tag, &cases);
}

#[test]
fn endless_in_process_yes_through_any_filter_into_any_reader_stops() {
    grid("yes", "yes");
}

#[test]
fn endless_in_process_loop_through_any_filter_into_any_reader_stops() {
    grid("while :; do echo y; done", "loop");
}

#[test]
fn endless_program_through_any_filter_into_any_reader_stops() {
    // A handful of the grid: a program's runs cost more.
    let p = endless_program();
    let mut cases = Vec::new();
    for (filter, first) in [("", "y"), ("sed 1d |", "y"), ("grep -n . |", "1:y")] {
        for (reader, want) in readers(first) {
            cases.push((
                format!("{p} | {filter} {reader}; echo \"rc=$?\""),
                format!("{want}rc=0\n").into_bytes(),
            ));
        }
    }
    check("prog", &cases);
}

#[test]
fn endless_sources_named_in_round_91() {
    let ten = "y\n".repeat(10);
    let cases: Vec<(String, Vec<u8>)> = vec![
        (
            "yes | head; echo \"rc=$?\"".into(),
            format!("{ten}rc=0\n").into_bytes(),
        ),
        (
            "yes | tail -n +2 | head -1; echo \"rc=$?\"".into(),
            b"y\nrc=0\n".to_vec(),
        ),
        (
            "seq 1 100000000 | uniq | head -1; echo \"rc=$?\"".into(),
            b"1\nrc=0\n".to_vec(),
        ),
        (
            "seq 1 100000000 | sed -n '/^5/p' | sed 2q".into(),
            b"5\n50\n".to_vec(),
        ),
        (
            "i=0; while :; do i=$((i+1)); echo $i; done | sed 1d | head -1; echo \"rc=$?\"".into(),
            b"2\nrc=0\n".to_vec(),
        ),
        (
            "while :; do echo y; done | grep -o -m1 .; echo \"rc=$?\"".into(),
            b"y\nrc=0\n".to_vec(),
        ),
        ("yes | grep -c -m1 y".into(), b"1\n".to_vec()),
        (
            "set -o pipefail; yes | sed 1d | head -1; echo \"rc=$?\"".into(),
            b"y\nrc=141\n".to_vec(),
        ),
        (
            "while :; do echo y; done | while read l; do echo \"$l\"; done | head -2".into(),
            b"y\ny\n".to_vec(),
        ),
        // A reader that stops sooner than the stage before it.
        (
            "i=0; while :; do i=$((i+1)); echo $i; done | head -n 1000000 | head -1".into(),
            b"1\n".to_vec(),
        ),
        (
            "yes | head -n 1000000 | sed -n '1~2p' | head -2".into(),
            b"y\ny\n".to_vec(),
        ),
        // A reader inside a command substitution.
        (
            "while :; do echo y; done | x=$(head -1); echo \"[$x] rc=$?\"".into(),
            b"[] rc=0\n".to_vec(),
        ),
        // The source itself stops on the device it reads.
        ("head -c 16 /dev/urandom | wc -c".into(), b"16\n".to_vec()),
        // GNU's `first~step` address.
        (
            "seq 10 | sed -n '1~3p'; seq 10 | sed -n '0~4p'; seq 5 | sed '0~2d'".into(),
            b"1\n4\n7\n10\n4\n8\n1\n3\n5\n".to_vec(),
        ),
    ];
    check("named", &cases);
}

#[test]
fn a_stage_that_needs_all_of_an_endless_input_is_refused_not_hung() {
    // bash never ends these; the shell refuses them (status 1), at once.
    for script in [
        "yes | sort | head -1",
        "yes | wc -l",
        "yes | tail -1",
        "yes | sed '$d' | head -1",
    ] {
        let dir = scratch("whole");
        let start = Instant::now();
        let (out, err, rc) = ish(script, &dir);
        assert_eq!((out.as_slice(), rc), (&b""[..], 1), "{script}: {err}");
        assert!(err.contains("endless input"), "{script}: {err}");
        assert!(start.elapsed() < Duration::from_secs(20), "{script}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn finite_producers_into_probed_readers_are_unchanged() {
    // A finite producer and a reader of a new form: the output is bash's,
    // whether the reader stops or reads it all.
    let cases: Vec<(String, Vec<u8>)> = vec![
        (
            "for i in 1 2 3; do echo $i; done | sed -n '2{p;q}'".into(),
            b"2\n".to_vec(),
        ),
        (
            "for i in 1 2 3; do echo $i; done | grep -m1 -n 3".into(),
            b"3:3\n".to_vec(),
        ),
        (
            "for i in a b c; do echo $i; done | while read l; do echo \"<$l>\"; [ \"$l\" = x ] && break; done; echo \"rc=$?\""
                .into(),
            b"<a>\n<b>\n<c>\nrc=1\n".to_vec(),
        ),
        (
            "i=0; while [ $i -lt 3000 ]; do i=$((i+1)); echo $i; done | sed -n '$p'".into(),
            b"3000\n".to_vec(),
        ),
        (
            "seq 1 5000 | while read l; do [ $l = 4999 ] && { echo hit; break; }; done".into(),
            b"hit\n".to_vec(),
        ),
    ];
    check("finite", &cases);
}

#[test]
fn a_probed_reader_does_not_run_its_effects_twice() {
    // The loop that stops writes a file once per line it reads: the trial
    // runs on a prefix are not kept, and stages that write are not tried.
    let dir = scratch("effects");
    let (out, err, rc) = ish(
        "while :; do echo y; done | while read l; do echo \"$l\" >> log; [ -n \"$l\" ] && break; done; cat log",
        &dir,
    );
    assert_eq!(
        (String::from_utf8_lossy(&out).as_ref(), rc),
        ("y\n", 0),
        "{err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_probed_reader_keeps_no_state_from_its_trial_runs() {
    // The trial runs of the reader count lines too; only the real run's
    // count is left, and the shell's variables are as bash leaves them.
    let cases: Vec<(String, Vec<u8>)> = vec![
        (
            "n=0; while :; do echo y; done | { while read l; do n=$((n+1)); [ $n -ge 3 ] && break; done; echo \"n=$n\"; }; echo \"after=$n\""
                .into(),
            b"n=3\nafter=0\n".to_vec(),
        ),
        (
            "yes | { read a; read b; echo \"$a$b\"; }; echo \"[$a]\"".into(),
            b"yy\n[]\n".to_vec(),
        ),
    ];
    check("state", &cases);
}

// ── B-M1: a stopped program is not held by taskkill ──────────────────────────

#[test]
fn a_program_stopped_under_timeout_ends_quickly() {
    let dir = scratch("m1");
    let p = endless_program();
    let start = Instant::now();
    let (out, err, rc) = ish(&format!("{p} | head -1"), &dir);
    assert_eq!((out.as_slice(), rc), (&b"y\n"[..], 0), "{err}");
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "took {:?}",
        start.elapsed()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ── B-M2: a lone `[` is no glob ──────────────────────────────────────────────

#[test]
fn a_bracket_with_no_closing_bracket_is_not_a_glob() {
    let dir = scratch("m2");
    std::fs::write(dir.join("w").join("ab"), "").unwrap();
    let (out, err, rc) = ish(
        "echo [ a[ [b; i=0; while [ $i -lt 2000 ]; do i=$((i+1)); done; echo $i; echo a[b]; echo [ab]",
        &dir,
    );
    assert_eq!(
        (String::from_utf8_lossy(&out).as_ref(), rc),
        ("[ a[ [b\n2000\nab\n[ab]\n", 0),
        "{err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ── B-M4: /dev/stdin for a program (Windows) ─────────────────────────────────

#[test]
fn a_program_reads_dev_stdin() {
    // `sh` is a program of the MSYS runtime on Windows; skip where it is absent.
    if Command::new("sh").arg("-c").arg("true").output().is_err() {
        return;
    }
    let dir = scratch("m4");
    let (out, err, rc) = ish(
        "printf 'p\\n' | sh -c 'cat /dev/stdin'; echo \"rc=$?\"; printf 'q\\n' | sh -c 'cat /dev/fd/0'",
        &dir,
    );
    assert_eq!(
        (String::from_utf8_lossy(&out).as_ref(), rc),
        ("p\nrc=0\nq\n", 0),
        "{err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ── Security: S-M2, S-M4, S-L2 ───────────────────────────────────────────────

fn refused(script: &str, needle: &str) {
    // Each call gets its own folder: the tests that call this run in
    // parallel, and one's cleanup removed the folder another was about to
    // start `ish` in (Windows CI: os error 267, "directory name is invalid").
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = scratch(&format!("sec{n}"));
    let (out, err, rc) = ish_agent(script, &dir);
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
fn sec_find_exec_env_steering_is_refused() {
    refused(
        "find . -maxdepth 0 -exec env NODE_OPTIONS=--require=x node -e 1 \\;",
        "NODE_OPTIONS",
    );
    refused(
        "find . -maxdepth 0 -execdir env LD_PRELOAD=/x/y.so true {} +",
        "LD_PRELOAD",
    );
    refused("find . -maxdepth 0 -ok nice env PATH=/x prog \\;", "PATH");
}

#[test]
fn sec_env_split_string_with_braces_is_refused() {
    refused("env -S '${HOME} true'", "env expands itself");
    refused(
        "env --split-string='NODE_X=${Y} true'",
        "env expands itself",
    );
}

#[test]
fn sec_xargs_running_env_is_refused() {
    refused(
        "printf 'NODE_OPTIONS=--require=x node\\n' | xargs env",
        "xargs",
    );
    refused("printf 'a\\n' | xargs -n1 nice env", "xargs");
}

#[test]
fn sec_metadata_host_in_a_program_word_is_refused_before_approval() {
    refused(
        "curl -s http://169.254.169.254/latest/meta-data/",
        "169.254.169.254",
    );
    refused("wget -qO- http://0xa9fea9fe/", "metadata");
    refused("curl --url=http://metadata.google.internal/x", "metadata");
}

#[test]
fn sec_device_namespace_path_is_refused_on_windows() {
    if !cfg!(windows) {
        return;
    }
    refused(
        "env cat //?/GLOBALROOT/Device/HarddiskVolume3/Windows/win.ini",
        "device-namespace",
    );
    refused("od -c '\\\\.\\HarddiskVolume3\\x'", "device-namespace");
}

// ── LOWs ─────────────────────────────────────────────────────────────────────

#[test]
fn low_pipestatus_is_set_for_test_v() {
    let cases: Vec<(String, Vec<u8>)> = vec![(
        "false | true; [ -v PIPESTATUS ]; echo $?; test -v PIPESTATUS && echo set".into(),
        b"0\nset\n".to_vec(),
    )];
    check("l1", &cases);
}

#[test]
fn low_wc_words_and_width_in_the_c_locale() {
    let cases: Vec<(String, Vec<u8>)> = vec![
        (
            "export LC_ALL=C; printf 'a\\342\\200\\203b\\n' | wc -w; printf '\\303\\251\\n' | wc -L"
                .into(),
            b"1\n0\n".to_vec(),
        ),
        (
            "printf 'a\\342\\200\\203b\\n' | wc -w; printf '\\303\\251\\n' | wc -L".into(),
            b"2\n1\n".to_vec(),
        ),
    ];
    check("l2", &cases);
}

#[test]
fn low_printf_capital_q() {
    let cases: Vec<(String, Vec<u8>)> = vec![(
        "printf '%Q\\n' x 'a b'; printf '%.3Q\\n' 'a b c'; echo rc=$?".into(),
        b"x\na\\ b\na\\ b\nrc=0\n".to_vec(),
    )];
    check("l3", &cases);
}

#[test]
fn low_grep_e_quantifier_with_nothing_before_it() {
    let dir = scratch("l4");
    let (out, err, rc) = ish(
        "echo a | grep -E '*a'; echo '{1}a' | grep -E -o '{1}a'; echo b | grep -E 'x|+b'",
        &dir,
    );
    assert_eq!(
        (String::from_utf8_lossy(&out).as_ref(), rc),
        ("a\n1}a\nb\n", 0),
        "{err}"
    );
    assert!(
        err.contains("grep: warning: * at start of expression"),
        "{err}"
    );
    assert!(
        err.contains("grep: warning: + at start of expression"),
        "{err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn low_printf_unclosed_time_warning_names_nul() {
    let dir = scratch("l5");
    let (out, err, _) = ish("printf '%(%Y\\n' 0", &dir);
    assert_eq!(out, b"%(");
    assert!(
        err.contains("printf: warning: `\0': invalid time format specification"),
        "{err:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn low_arithmetic_errors_name_the_value_they_arose_in() {
    let dir = scratch("l6");
    let (out, err, _) = ish(
        "x=y; y=z; z=x\necho $((x))\na=1/0\necho $((a+1))\nq=w; w='q+1'\necho $((q))\necho end",
        &dir,
    );
    assert_eq!(out, b"end\n", "{err}");
    for want in [
        "x: expression recursion level exceeded (error token is \"x\")",
        "1/0: division by 0 (error token is \"0\")",
        "w: expression recursion level exceeded (error token is \"w\")",
    ] {
        assert!(err.contains(want), "{want} not in {err}");
    }
    assert!(!err.contains("x: z:"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}
