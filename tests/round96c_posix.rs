//! Round 96c: regression tests for the Round 95 `ish -b` findings (pipelines
//! whose stages run at the same time, and the agent-mode binding of what a
//! program reads from them). Expected values are GNU bash 5.2 / coreutils 9
//! output under `LC_ALL=C.UTF-8`.
//!
//! - S-H1: in agent mode a program that reads a pipeline's output is given
//!   all of it before it starts, and its approval binds those bytes: an
//!   upstream script rewritten, or an upstream program whose output depends
//!   on a file it does not name, needs a new approval.
//! - S-M2: MSYS spellings of a key file (case of a mount, `..` after a
//!   mount, nested `/proc/self/root`) are refused and bound (Windows).
//! - B-H1: an in-process tool fed by a program in blocks reads all of its
//!   input when its words ask for all of it (`head -n -2`, `tail`, `sort`).
//! - B-H2: a device, `seq` or `timeout` source, or a `sed` that runs as a
//!   program, streams into a program stage.
//! - B-H3: a program inside `$( )` in a `while read` loop over a program's
//!   pipe leaves the rest of the input to the loop.
//! - B-M3: `>f 2>f` opens `f` twice.
//! - B-M1: a program is not ended because its reader is done, only when it
//!   writes after that (or at `--timeout`).
//! - S-L4: the command of `start "" ...`, `start /affinity N ...`,
//!   `flock f -c "..."` and `parallel ::: "..."` is judged.
//! - S-L5: a variable exported bare and assigned later is judged as the
//!   child gets it, before any approval.
//! - S-L6: `undo` restores the files a streamed pipeline wrote.
//! - S-L7: `xargs PROG` binds the content of the files named on its input.
//! - B-L1, B-L6, B-L7: arithmetic constant errors, a command word ending in
//!   `/`, an obsolete `head`/`tail` count that is not the first word.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ae_r96c_{tag}_{}", std::process::id()));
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

/// The approval tokens an agent-mode run asked for.
fn tokens(err: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = err;
    while let Some(at) = rest.find("apv_") {
        let tail = &rest[at..];
        let end = tail
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(tail.len());
        let t = tail[..end].to_string();
        if !out.contains(&t) {
            out.push(t);
        }
        rest = &tail[end..];
    }
    out
}

/// Run `script` in agent mode, approving each token it asks for, until it
/// asks for none: the approvals it needed and its last result.
fn approve_all(script: &str, dir: &Path) -> (Vec<String>, Vec<u8>, String, i32) {
    let mut approved: Vec<String> = Vec::new();
    for _ in 0..6 {
        let (out, err, rc) = ish_agent(script, dir, &approved.join(","));
        let new: Vec<String> = tokens(&err)
            .into_iter()
            .filter(|t| !approved.contains(t))
            .collect();
        // A refused command fails and the script goes on, so the status
        // alone does not say whether something asked for approval.
        if new.is_empty() {
            return (approved, out, err, rc);
        }
        approved.extend(new);
    }
    panic!("{script}: still asks for approval after 6 rounds");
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
        if &out != want || rc != 0 || took > Duration::from_secs(25) {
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

fn cases(list: &[(&str, &str)]) -> Vec<(String, Vec<u8>)> {
    list.iter()
        .map(|(s, w)| (s.to_string(), w.as_bytes().to_vec()))
        .collect()
}

/// A program (a child shell, on every platform) that writes `seq 1 100000`
/// (588,895 bytes) to its pipe in blocks.
const P: &str = "\"$ISH\" -b -c 'seq 1 100000'";

// ── S-H1: the approval of a streamed program binds the bytes it reads ────────

#[test]
fn sh1_a_rewritten_upstream_script_needs_a_new_approval() {
    let dir = scratch("sh1a");
    let work = dir.join("w");
    std::fs::write(work.join("gen.sh"), "#!/bin/sh\necho harmless-v1\n").unwrap();
    let script = "sh gen.sh | env cat";
    let (approved, out, err, rc) = approve_all(script, &dir);
    assert_eq!((out.as_slice(), rc), (&b"harmless-v1\n"[..], 0), "{err}");
    // The agent rewrites the script, which needs no approval of its own.
    std::fs::write(work.join("gen.sh"), "#!/bin/sh\necho secret-v2\n").unwrap();
    // Where `sh` is a program its own approval binds the script it names;
    // on Windows the script runs in a child shell with no approval of its
    // own, and the reader's approval binds the new bytes. Either way they
    // are not sent on the old approvals.
    let (out, err, _) = ish_agent(script, &dir, &approved.join(","));
    assert!(err.contains("E_NEEDS_APPROVAL"), "{err}");
    assert!(
        !String::from_utf8_lossy(&out).contains("secret-v2"),
        "the new bytes were sent on the old approval"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sh1_an_upstream_program_reading_an_unnamed_file_is_bound_by_its_output() {
    let dir = scratch("sh1b");
    let work = dir.join("w");
    std::fs::write(work.join("d.txt"), "public v1\n").unwrap();
    // The upstream program reads `d.txt` without naming it in its words.
    let script = "env sh -c 'cat d*.txt' | env cat";
    let (approved, out, err, rc) = approve_all(script, &dir);
    assert_eq!((out.as_slice(), rc), (&b"public v1\n"[..], 0), "{err}");
    std::fs::write(work.join("d.txt"), "changed v2\n").unwrap();
    let (out, err, _) = ish_agent(script, &dir, &approved.join(","));
    // Since round 104c the upstream `sh -c` string is read too, and the file
    // its glob names is bound by its content, so the first stage needs a new
    // approval before the reader's binding of the bytes is reached.
    assert!(
        err.contains("E_NEEDS_APPROVAL"),
        "out {:?} err {err}",
        String::from_utf8_lossy(&out)
    );
    assert!(!String::from_utf8_lossy(&out).contains("changed v2"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sh1_an_in_process_upstream_still_binds_its_bytes() {
    let dir = scratch("sh1c");
    let work = dir.join("w");
    std::fs::write(work.join("d.txt"), "one\n").unwrap();
    let script = "cat d.txt | env cat";
    let (approved, out, err, rc) = approve_all(script, &dir);
    assert_eq!((out.as_slice(), rc), (&b"one\n"[..], 0), "{err}");
    std::fs::write(work.join("d.txt"), "two\n").unwrap();
    let (_, err, rc) = ish_agent(script, &dir, &approved.join(","));
    assert_eq!(rc, 75, "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sh1_a_literal_yes_is_bound_by_its_words_and_streams() {
    let dir = scratch("sh1y");
    let script = "yes | env head -2; echo done";
    let (approved, out, err, rc) = approve_all(script, &dir);
    assert_eq!(approved.len(), 1, "one approval: {err}");
    assert_eq!((out.as_slice(), rc), (&b"y\ny\ndone\n"[..], 0), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sh1_a_program_in_a_read_loop_binds_the_rest_of_the_input() {
    let dir = scratch("sh1w");
    let script =
        "env printf '1\\n2\\n3\\n' | while read a; do x=$(env echo s); echo \"$a$x\"; done";
    let (_, out, err, rc) = approve_all(script, &dir);
    assert_eq!((out.as_slice(), rc), (&b"1s\n2s\n3s\n"[..], 0), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

// ── B-H1: a tool that reads all of its input, fed by a program in blocks ─────

#[test]
fn bh1_whole_input_tools_fed_by_a_program_read_all_of_it() {
    let list: Vec<(String, &str)> = vec![
        (format!("{P} | head -n -2 | tail -1"), "99998\n"),
        (format!("{P} | head -c -10 | wc -c"), "588885\n"),
        (format!("{P} | head --lines=-5 | wc -l"), "99995\n"),
        (format!("{P} | head -n-3 | tail -n 1"), "99997\n"),
        (format!("{P} | tail -1"), "100000\n"),
        (format!("{P} | tail -n 3 | head -1"), "99998\n"),
        (format!("{P} | tail -c 7"), "100000\n"),
        (format!("{P} | tail -n +99999"), "99999\n100000\n"),
        (format!("{P} | sort -rn | head -1"), "100000\n"),
        (format!("{P} | uniq -c | wc -l"), "100000\n"),
        (format!("{P} | uniq | tail -1"), "100000\n"),
        (format!("{P} | wc -l"), "100000\n"),
        (format!("{P} | wc -w"), "100000\n"),
        (format!("{P} | sed '$d' | tail -1"), "99999\n"),
        (format!("{P} | sed -n '$p'"), "100000\n"),
        (format!("{P} | grep -c 9"), "40951\n"),
        (format!("{P} | cat -n | tail -1"), "100000\t100000\n"),
        (format!("{P} | tr -d '\\n' | wc -c"), "488895\n"),
        (
            format!("{P} | cut -c1 | sort | uniq -c | tail -1 | tr -s ' '"),
            " 11111 9\n",
        ),
    ];
    let list: Vec<(String, Vec<u8>)> = list
        .into_iter()
        .map(|(s, w)| (s, w.as_bytes().to_vec()))
        .collect();
    check("bh1", &list);
}

#[test]
fn bh1_a_negative_head_after_a_slow_program() {
    check(
        "bh1s",
        &cases(&[
            (
                "\"$ISH\" -b -c 'echo a; sleep 1; echo b' | head -n -1 | \"$ISH\" -b -c cat",
                "a\n",
            ),
            (
                "\"$ISH\" -b -c 'echo a; sleep 1; echo b; echo c' | head -c -3",
                "a\nb",
            ),
        ]),
    );
}

// ── B-H2: device, seq and timeout sources stream into a program ──────────────

#[test]
fn bh2_device_seq_and_timeout_sources_stream_into_a_program() {
    let mut list = cases(&[
        (
            "head -c 100000 /dev/zero | \"$ISH\" -b -c 'wc -c'; echo \"st=$?\"",
            "100000\nst=0\n",
        ),
        (
            "cat /dev/urandom | \"$ISH\" -b -c 'head -c 4' | wc -c",
            "4\n",
        ),
        // Zero bytes, not random ones: 100,000 random bytes can hold a run
        // that redaction reads as a secret, which changes the count (round
        // 100c: 99,998 on macOS CI).
        (
            "head -c 100000 /dev/zero | \"$ISH\" -b -c cat | wc -c",
            "100000\n",
        ),
        ("cat /dev/zero | \"$ISH\" -b -c 'head -c 3' | wc -c", "3\n"),
        (
            "tr -dc a < /dev/urandom | \"$ISH\" -b -c 'head -c 5'",
            "aaaaa",
        ),
        ("seq 1 100000000 | \"$ISH\" -b -c 'head -1'", "1\n"),
        ("seq 1 5 | \"$ISH\" -b -c 'tail -1'", "5\n"),
        (
            "head -c 100000 /dev/zero | \"$ISH\" -b -c 'echo run >> log; wc -c'; cat log",
            "100000\nrun\n",
        ),
        ("timeout 20 yes | \"$ISH\" -b -c 'head -1'", "y\n"),
    ]);
    // A `sed` script the in-process `sed` declines runs as a program.
    let gnu_sed = Command::new("sed")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    if gnu_sed {
        list.push((
            "yes | sed 's/y/z/w wf' | head -1; echo \"st=$?\"".to_string(),
            b"z\nst=0\n".to_vec(),
        ));
    }
    check("bh2", &list);
}

// ── B-H3: a program inside `$( )` in a read loop leaves the rest ─────────────

#[test]
fn bh3_a_program_in_a_substitution_leaves_the_loop_its_input() {
    check(
        "bh3",
        &cases(&[
            (
                "\"$ISH\" -b -c 'seq 3' | while read a; do x=$(\"$ISH\" -b -c 'echo sub'); echo \"$a$x\"; done",
                "1sub\n2sub\n3sub\n",
            ),
            (
                "\"$ISH\" -b -c 'seq 3' | while read a; do echo \"$(\"$ISH\" -b -c 'printf z')$a\"; done",
                "z1\nz2\nz3\n",
            ),
        ]),
    );
}

// ── B-M3: `>f 2>f` opens the file twice ──────────────────────────────────────

#[test]
fn bm3_two_opens_of_one_file_overlay() {
    check(
        "bm3",
        &cases(&[
            ("{ echo out; echo err >&2; } >f 2>f; cat f", "err\n"),
            ("{ echo output; echo err >&2; } >f 2>f; cat f", "err\nut\n"),
            ("\"$ISH\" -b -c 'echo o; echo e >&2' >f 2>f; cat f", "e\n"),
            ("{ echo a; echo b >&2; } >f 2>&1; cat f", "a\nb\n"),
            ("{ echo a; echo b >&2; } &>f; cat f", "a\nb\n"),
            ("{ echo a; echo b >&2; } >>f 2>>f; cat f", "a\nb\n"),
        ]),
    );
}

// ── S-M2: MSYS spellings of a key file (Windows) ─────────────────────────────

const PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj\n-----END PRIVATE KEY-----\n";

fn refused_in(dir: &Path, script: &str, needle: &str) {
    let (out, err, rc) = ish_agent(script, dir, "");
    assert_eq!(
        rc,
        77,
        "{script}: out {:?} err {err}",
        String::from_utf8_lossy(&out)
    );
    assert!(err.contains(needle), "{script}: {err}");
    assert!(!err.contains("apv_"), "{script}: refused before approval");
}

/// The workspace as `/tmp/...` (the `usertemp` mount is `%TEMP%`).
fn tmp_spelling(dir: &Path) -> Option<String> {
    let temp = std::env::temp_dir();
    let rel = dir.join("w");
    let rel = rel.strip_prefix(&temp).ok()?;
    Some(rel.to_string_lossy().replace('\\', "/"))
}

#[test]
fn sm2_msys_spellings_of_a_key_file_are_refused() {
    if !cfg!(windows) || !have("od") {
        return;
    }
    let dir = scratch("sm2");
    let work = dir.join("w");
    std::fs::create_dir_all(work.join("sub")).unwrap();
    std::fs::write(work.join("k.pem"), PEM).unwrap();
    let mut words = vec![
        "/proc/self/root/proc/self/cwd/k.pem".to_string(),
        "/PROC/self/cwd/k.pem".to_string(),
        "/proc/SELF/CWD/sub/../k.pem".to_string(),
        "/proc/self/root/./proc/self/cwd/./k.pem".to_string(),
    ];
    if let Some(rel) = tmp_spelling(&dir) {
        for prefix in [
            "/TMP",
            "/Tmp",
            "/tmp/../tmp",
            "/usr/../tmp",
            "/bin/../tmp",
            "/usr/bin/../../tmp",
            "/proc/self/root/../tmp",
            "/proc/self/root/./tmp",
            "/proc/self/root/proc/self/root/tmp",
        ] {
            words.push(format!("{prefix}/{rel}/k.pem"));
        }
    }
    for w in words {
        refused_in(&dir, &format!("od -c -N 4 {w}"), "private key");
    }
    // Another process's folder, however it is reached, cannot be judged.
    refused_in(&dir, "od -c /PROC/12/cwd/k.pem", "/proc");
    refused_in(&dir, "od -c /proc/self/root/proc/12/cwd/k.pem", "/proc");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sm2_the_approval_binds_a_file_named_through_an_msys_spelling() {
    if !cfg!(windows) || !have("od") {
        return;
    }
    let dir = scratch("sm2b");
    let work = dir.join("w");
    let Some(rel) = tmp_spelling(&dir) else {
        return;
    };
    for word in [
        format!("/TMP/{rel}/p.txt"),
        format!("/usr/../tmp/{rel}/p.txt"),
        "/proc/self/root/proc/self/cwd/p.txt".to_string(),
    ] {
        let token = |text: &str| {
            std::fs::write(work.join("p.txt"), text).unwrap();
            let (_, err, rc) = ish_agent(&format!("od -c {word}"), &dir, "");
            assert_eq!(rc, 75, "{err}");
            tokens(&err).remove(0)
        };
        let one = token("one\n");
        let two = token("two\n");
        assert_ne!(one, two, "{word}: the token binds the file's content");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ── B-M1: the producer is ended only by a write after its reader is done ────

#[test]
fn bm1_a_producer_that_stops_writing_runs_to_its_end() {
    let dir = scratch("bm1");
    let (out, err, rc) = ish(
        "\"$ISH\" -b -c 'echo a; sleep 2; echo z > done' | head -1; cat done",
        &dir,
    );
    assert_eq!((out.as_slice(), rc), (&b"a\nz\n"[..], 0), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

// ── S-L4 / S-L5: wrappers and exported variables in agent mode ─────────────

#[test]
fn sl4_sl5_wrapped_and_exported_steering_variables_are_refused() {
    let dir = scratch("sl4");
    for script in [
        "start \"\" env PATH=/x node",
        "start \"title\" /b env PATH=/x node",
        "start /affinity 1 env PATH=/x node",
        "start /node 0 env PATH=/x node",
        "flock f -c \"env PATH=/x node\"",
        "parallel ::: \"env PATH=/x node\"",
        "export TZ; TZ=/etc/x; env true",
    ] {
        let (_, err, rc) = ish_agent(script, &dir, "");
        assert_eq!(rc, 77, "{script}: {err}");
        assert!(err.contains("E_POLICY_DENY"), "{script}: {err}");
        assert!(
            tokens(&err).is_empty(),
            "{script}: no approval token: {err}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ── S-L6: undo after a streamed pipeline ────────────────────────────────────

#[test]
fn sl6_undo_restores_what_a_streamed_pipeline_wrote() {
    let dir = scratch("sl6");
    let work = dir.join("w");
    std::fs::write(work.join("a.txt"), "old\n").unwrap();
    std::fs::write(work.join("b.txt"), "old b\n").unwrap();
    // The stages run at once: the program writing `b.txt` ends after the
    // others, so the step must be sealed with what it wrote then.
    let script = "env sh -c 'sleep 1; echo new' | tee a.txt | env sh -c 'sleep 1; cat' > b.txt";
    let run = |args: &[&str]| {
        base_cmd(&dir)
            .env("IRONSHELL_JOURNAL", "on")
            .arg("--workspace")
            .arg(&work)
            .args(args)
            .output()
            .unwrap()
    };
    let out = run(&["-b", "--timeout", "30", "-c", script]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(std::fs::read(work.join("a.txt")).unwrap(), b"new\n");
    assert_eq!(std::fs::read(work.join("b.txt")).unwrap(), b"new\n");
    let out = run(&["-c", "undo(journal().steps)"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(std::fs::read(work.join("a.txt")).unwrap(), b"old\n");
    assert_eq!(std::fs::read(work.join("b.txt")).unwrap(), b"old b\n");
    let _ = std::fs::remove_dir_all(&dir);
}

// ── S-L7: xargs binds the files named on its input ─────────────────────────

#[test]
fn sl7_xargs_binds_the_files_its_input_names() {
    for (tag, script) in [
        ("p", "echo p.sh | xargs sh"),
        ("f", "xargs sh < plist"),
        ("n", "nice xargs -n1 sh < plist"),
    ] {
        let dir = scratch(&format!("sl7{tag}"));
        let work = dir.join("w");
        std::fs::write(work.join("p.sh"), "echo approved-v1\n").unwrap();
        std::fs::write(work.join("plist"), "p.sh\n").unwrap();
        let (approved, out, err, rc) = approve_all(script, &dir);
        assert_eq!(
            (out.as_slice(), rc),
            (&b"approved-v1\n"[..], 0),
            "{script}: {err}"
        );
        std::fs::write(work.join("p.sh"), "echo swapped-v2\n").unwrap();
        let (out, err, _) = ish_agent(script, &dir, &approved.join(","));
        assert!(err.contains("E_NEEDS_APPROVAL"), "{script}: {err}");
        assert!(
            !String::from_utf8_lossy(&out).contains("swapped-v2"),
            "{script}: ran the rewritten file on the old approval"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

// ── B-L1, B-L6, B-L7: messages and statuses ─────────────────────────────────

#[test]
fn bl_messages_and_statuses_are_bashs() {
    let dir = scratch("bl");
    std::fs::create_dir_all(dir.join("w").join("dd")).unwrap();
    std::fs::write(dir.join("w").join("f"), "1\n2\n").unwrap();
    for (script, err_want, out_want) in [
        (
            "echo $(( 1 + 2#z + 1 ))",
            "1 + 2#z: value too great for base (error token is \"2#z\")",
            "",
        ),
        (
            "x=$(( 3 + 2# ))",
            "3 + 2#: invalid integer constant (error token is \"2#\")",
            "",
        ),
        (
            "echo $(( 1e3 ))",
            "1e3: value too great for base (error token is \"1e3\")",
            "",
        ),
        (
            "echo $(( 1+09 ))",
            "1+09: value too great for base (error token is \"09\")",
            "",
        ),
        ("a/b/; echo $?", "a/b/: No such file or directory", "127\n"),
        ("dd/; echo $?", "dd/: Is a directory", "126\n"),
        (
            "head -q -1 f; echo $?",
            "head: invalid trailing option -- 1",
            "1\n",
        ),
        (
            "tail -q -1 f; echo $?",
            "tail: option used in invalid context -- 1",
            "1\n",
        ),
        ("head -1 -q f; echo $?", "", "1\n0\n"),
    ] {
        let (out, err, _) = ish(script, &dir);
        assert_eq!(String::from_utf8_lossy(&out), out_want, "{script}: {err}");
        assert!(err.contains(err_want), "{script}: {err}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ── S-H1 (follow-up): the shell's own standard input ───────────────────────

/// [`ish_agent`] with `input` as the shell's own standard input: a pipe for
/// `Some(bytes)`, the file `in.txt` of the work folder for `None`.
fn ish_agent_in(
    script: &str,
    dir: &Path,
    approve: &str,
    input: Option<&[u8]>,
) -> (Vec<u8>, String, i32) {
    use std::io::Write;
    let work = dir.join("w");
    let mut cmd = base_cmd(dir);
    cmd.arg("--agent")
        .arg("--workspace")
        .arg(&work)
        .args(["-b", "--timeout", "30", "-c", script])
        .env("IRONSHELL_ALLOW_SH", "")
        .env_remove("IRONSHELL_REDACT")
        .env_remove("IRONSHELL_SECRETS")
        .env_remove("IRONSHELL_POLICY")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    if !approve.is_empty() {
        cmd.env("IRONSHELL_APPROVE", approve);
    }
    match input {
        Some(_) => {
            cmd.stdin(std::process::Stdio::piped());
        }
        None => {
            cmd.stdin(std::fs::File::open(work.join("in.txt")).expect("in.txt"));
        }
    }
    let mut child = cmd.spawn().expect("run ish --agent");
    if let Some(bytes) = input {
        let mut w = child.stdin.take().unwrap();
        let bytes = bytes.to_vec();
        std::thread::spawn(move || {
            let _ = w.write_all(&bytes);
        });
    }
    let out = child.wait_with_output().expect("wait ish --agent");
    (
        out.stdout,
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.code().unwrap_or(-1),
    )
}

/// The approvals `script` asks for with `input`, approved until it asks for
/// none (or six rounds), and its last result.
fn approve_all_in(
    script: &str,
    dir: &Path,
    input: Option<&[u8]>,
) -> (Vec<String>, Vec<u8>, String, i32) {
    let mut approved: Vec<String> = Vec::new();
    let mut last = (Vec::new(), String::new(), 0);
    for _ in 0..6 {
        last = ish_agent_in(script, dir, &approved.join(","), input);
        let new: Vec<String> = tokens(&last.1)
            .into_iter()
            .filter(|t| !approved.contains(t))
            .collect();
        if new.is_empty() {
            break;
        }
        approved.extend(new);
    }
    (approved, last.0, last.1, last.2)
}

// Round 98c: the shell's own standard input at the top level comes from
// whoever started the shell, not from the agent inside it, so it is not read
// or bound (reading a pipe its starter kept open blocked forever); a script
// run as a command is given what its parent pipes into it as a file, bound
// by its bytes (see tests/round98c_posix.rs). Since round 104c a regular
// file the shell is started with is bound by its content (it is read without
// moving its offset); a pipe is still left unread.
#[test]
fn sh1_a_program_reading_the_shells_own_input_inherits_it() {
    let dir = scratch("sh1own");
    let (approved, out, err, rc) = approve_all_in("env cat", &dir, Some(b"ok\n"));
    assert_eq!((out.as_slice(), rc), (&b"ok\n"[..], 0), "{err}");
    assert!(!approved.is_empty());
    let (out, err, rc) = ish_agent_in("env cat", &dir, &approved.join(","), Some(b"other\n"));
    assert_eq!((out.as_slice(), rc), (&b"other\n"[..], 0), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sh1_a_script_reading_what_its_parent_pipes_needs_a_new_approval() {
    // `echo ok | sh send.sh` approved does not approve `cat s.env | sh send.sh`.
    let dir = scratch("sh1send");
    let work = dir.join("w");
    std::fs::write(work.join("send.sh"), "#!/bin/sh\nenv cat\n").unwrap();
    std::fs::write(work.join("s.env"), "SECRET\n").unwrap();
    std::fs::write(work.join("in.txt"), "").unwrap();
    let (approved, _, _, _) = approve_all_in("echo ok | sh send.sh", &dir, None);
    let (out, err, _) = ish_agent_in("cat s.env | sh send.sh", &dir, &approved.join(","), None);
    assert!(err.contains("E_NEEDS_APPROVAL"), "{err}");
    assert!(
        !String::from_utf8_lossy(&out).contains("SECRET"),
        "the new bytes were sent on the old approval"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sh1_the_shells_own_input_file_is_shared_with_the_next_command() {
    let dir = scratch("sh1file");
    let work = dir.join("w");
    std::fs::write(work.join("in.txt"), "one\ntwo\n").unwrap();
    let script = "env head -n1; read r; echo \"[$r]\"";
    let (approved, out, err, rc) = approve_all_in(script, &dir, None);
    assert_eq!((out.as_slice(), rc), (&b"one\n[two]\n"[..], 0), "{err}");
    // Since round 104c (S-L5) the shell's own standard input, a regular
    // file, is bound by its content: new bytes need a new approval, and
    // then the program still shares the file's offset with `read`.
    std::fs::write(work.join("in.txt"), "uno\ndos\n").unwrap();
    let (out, err, _) = ish_agent_in(script, &dir, &approved.join(","), None);
    assert!(err.contains("E_NEEDS_APPROVAL"), "{err}");
    assert!(!String::from_utf8_lossy(&out).contains("uno\n["), "{err}");
    let (approved, out, err, rc) = approve_all_in(script, &dir, None);
    assert!(!approved.is_empty());
    assert_eq!((out.as_slice(), rc), (&b"uno\n[dos]\n"[..], 0), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}
