//! Round 100c: `ish -b` fixes from the round 99 security and bash reports.
//!
//! - S-M2: the per-program rules (the `xargs` input binding, the key check
//!   of the words, the walk of a directory given to a program that reads it
//!   whole) apply to the program a chain of wrappers runs (`env xargs`,
//!   `nice env -- xargs`, `env tar cf - kd`, `env -S "od k.pem"`).
//! - S-L4: `IRONSHELL_PARENT_STDIN` is honoured only in the form a parent
//!   shell writes; the operator's approvals reach a child script's shell.
//! - B-M1 / B-L3: `head`, `sed q` and `grep -m` leave the shell's own
//!   standard input as GNU's do: a file just after what they used, a pipe
//!   after the blocks they read.
//! - B-M2: `mktemp -p ""` and `--tmpdir=` use `$TMPDIR`, not the drive root.
//! - `x=$(cat)` reads the shell's own standard input.
//! - LOWs: an operand's text split by IFS, prefix assignments in a later
//!   value's `$( )` environment, GNU's quotes in messages.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ae_r100c_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("w")).expect("scratch work dir");
    std::fs::create_dir_all(dir.join("state")).expect("scratch state dir");
    std::fs::create_dir_all(dir.join("t")).expect("scratch temp dir");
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
        .env_remove("IRONSHELL_PARENT_STDIN")
        .env_remove("OLDPWD")
        .env_remove("CDPATH")
        .env_remove("TZ")
        .env_remove("IFS");
    cmd
}

fn agent_args(cmd: &mut Command, dir: &Path, timeout: &str) {
    cmd.arg("--agent")
        .arg("--workspace")
        .arg(dir.join("w"))
        .args(["--timeout", timeout])
        .env("IRONSHELL_ALLOW_SH", "")
        .env_remove("IRONSHELL_REDACT")
        .env_remove("IRONSHELL_SECRETS")
        .env_remove("IRONSHELL_POLICY");
}

fn finish(out: std::process::Output) -> (Vec<u8>, String, i32) {
    (
        out.stdout,
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.code().unwrap_or(-1),
    )
}

/// `ish -b -c script`, standard input the null device.
fn ish(script: &str, dir: &Path) -> (Vec<u8>, String, i32) {
    finish(
        base_cmd(dir)
            .args(["-b", "--timeout", "30", "-c", script])
            .stdin(Stdio::null())
            .output()
            .expect("run ish"),
    )
}

/// `ish -b -c script` with `input` written to its standard input pipe,
/// which is then closed.
fn ish_piped(script: &str, dir: &Path, input: &[u8]) -> (Vec<u8>, String, i32) {
    let mut cmd = base_cmd(dir);
    cmd.args(["-b", "--timeout", "30", "-c", script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn ish");
    let mut w = child.stdin.take().unwrap();
    let data = input.to_vec();
    let feeder = std::thread::spawn(move || {
        let _ = w.write_all(&data);
    });
    let out = child.wait_with_output().expect("wait ish");
    let _ = feeder.join();
    finish(out)
}

/// `ish -b -c script` with the file `input` (in the work directory) as its
/// standard input, and what is left of that open file after it exits, read
/// through the same handle (the offset it shares with the shell).
fn ish_file(script: &str, dir: &Path, input: &str) -> (Vec<u8>, String, i32, Vec<u8>) {
    let mut f = std::fs::File::open(dir.join("w").join(input)).expect("open input");
    let (out, err, rc) = finish(
        base_cmd(dir)
            .args(["-b", "--timeout", "30", "-c", script])
            .stdin(f.try_clone().expect("clone input"))
            .output()
            .expect("run ish"),
    );
    let mut rest = Vec::new();
    let _ = f.read_to_end(&mut rest);
    (out, err, rc, rest)
}

/// `ish --agent -b -c script`, standard input the null device.
fn agent(script: &str, dir: &Path, approve: &str) -> (Vec<u8>, String, i32) {
    let mut cmd = base_cmd(dir);
    agent_args(&mut cmd, dir, "30");
    cmd.args(["-b", "-c", script]).stdin(Stdio::null());
    if !approve.is_empty() {
        cmd.env("IRONSHELL_APPROVE", approve);
    }
    finish(cmd.output().expect("run ish --agent"))
}

/// The approval tokens a run asked for, in order.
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

/// Whether `program` is on PATH, as the shell finds it.
fn have(program: &str) -> bool {
    let dir = scratch(&format!("have_{program}"));
    let (out, _, _) = ish(&format!("command -v {program}"), &dir);
    let _ = std::fs::remove_dir_all(&dir);
    !out.is_empty()
}

/// Each script gives the output wanted, with status 0.
fn check(tag: &str, cases: &[(&str, &str)]) {
    let mut bad = Vec::new();
    for (n, (script, want)) in cases.iter().enumerate() {
        let dir = scratch(&format!("{tag}_{n}"));
        let (out, err, rc) = ish(script, &dir);
        if out != want.as_bytes() || rc != 0 {
            bad.push(format!(
                "case {n}: {script}\n  want: {want:?}\n  got : {:?} rc={rc}\n  err : {err}",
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

/// A PEM private key with a body, which agent mode never lets a program read.
const KEY: &str = concat!(
    "-----BEGIN PRIV",
    "ATE KEY-----\n\
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj\n\
MzEfYyjiWA4R4/M2bS1GB4t7NXp98C3SC6dVMvDuictGeurT8jNbvJZHtCSuYEvu\n\
-----END PRIV",
    "ATE KEY-----\n"
);

// ── S-M2: the per-program rules apply behind every wrapper ──────────────────

#[test]
fn sm2_xargs_behind_env_and_nested_wrappers_binds_each_file() {
    if !have("xargs") || !have("env") || !have("cat") {
        return;
    }
    let dir = scratch("sm2x");
    let work = dir.join("w");
    std::fs::write(work.join("names"), "p.py\n").unwrap();
    let mut scripts = vec![
        "echo p.py | env xargs cat".to_string(),
        "echo p.py | env -- xargs cat".to_string(),
        "echo p.py | env A=1 xargs cat".to_string(),
        "echo p.py | env -u NOPE_X xargs cat".to_string(),
        "echo p.py | env -S 'xargs cat'".to_string(),
        "env xargs -a names cat".to_string(),
        "printf 'p.py\\0' | env xargs -0 cat".to_string(),
        "printf 'p.py\\0' | env -- A=1 xargs --null cat".to_string(),
        "echo p.py | timeout 5 env A=1 xargs cat".to_string(),
        "echo p.py | env timeout 5 xargs cat".to_string(),
    ];
    for w in ["nice", "nohup", "stdbuf -o0", "setsid"] {
        let program = w.split(' ').next().unwrap();
        if !have(program) {
            continue;
        }
        // The wrapper alone, before `env`, after it, and two levels deep.
        scripts.push(format!("echo p.py | {w} xargs cat"));
        scripts.push(format!("echo p.py | {w} env xargs cat"));
        scripts.push(format!("echo p.py | env {w} xargs cat"));
        scripts.push(format!("echo p.py | {w} env -- timeout 5 xargs cat"));
        scripts.push(format!("echo p.py | env A=1 {w} env B=2 xargs cat"));
    }
    for script in &scripts {
        std::fs::write(work.join("p.py"), "print('approved-v1')\n").unwrap();
        let (_, before, _) = agent(script, &dir, "");
        std::fs::write(work.join("p.py"), "print('SWAPPED-v2')\n").unwrap();
        let (_, after, _) = agent(script, &dir, "");
        assert!(before.contains("E_NEEDS_APPROVAL"), "{script}: {before}");
        assert_ne!(tokens(&before), tokens(&after), "{script}: p.py is bound");
        // The old approval does not run the new file.
        let (out, err, _) = agent(script, &dir, &tokens(&before).join(","));
        assert!(
            !String::from_utf8_lossy(&out).contains("SWAPPED"),
            "{script}: the rewritten file ran on the old token: {err}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sm2_a_key_reached_through_wrappers_is_refused() {
    let dir = scratch("sm2k");
    let work = dir.join("w");
    std::fs::write(work.join("k.pem"), KEY).unwrap();
    std::fs::create_dir_all(work.join("kd")).unwrap();
    std::fs::write(work.join("kd").join("k.pem"), KEY).unwrap();
    let mut scripts = vec![
        "env od -c k.pem",
        "env -S 'od -c k.pem'",
        "env -S 'A=1 od -c k.pem'",
        "env tar cf - kd",
        "env -- tar cf - kd",
        "env A=1 zip -r o.zip kd",
        "env timeout 5 tar cf - kd",
        "echo k.pem | env xargs od -c",
        "echo k.pem | xargs od -c",
        "printf 'k.pem\\0' | env -- xargs -0 od",
        "echo kd | env xargs tar cf -",
        "echo kd | xargs tar cf -",
    ];
    if have("nice") {
        scripts.extend([
            "nice env tar cf - kd",
            "env nice tar cf - kd",
            "echo k.pem | nice env A=1 xargs od",
            "nice env -- timeout 5 tar cf - kd",
        ]);
    }
    for script in scripts {
        let (out, err, rc) = agent(script, &dir, "");
        assert_eq!(rc, 77, "{script}: {err}");
        assert!(err.contains("E_POLICY_DENY"), "{script}: {err}");
        assert!(
            !String::from_utf8_lossy(&out).contains("PRIVATE"),
            "{script}"
        );
    }
    // `--explain -b` gives the run's answer through the same walk.
    for script in ["env tar cf - kd", "env -S 'od -c k.pem'"] {
        let mut cmd = base_cmd(&dir);
        agent_args(&mut cmd, &dir, "30");
        let (out, err, _) = finish(
            cmd.args(["--explain", "-b", "-c", script])
                .stdin(Stdio::null())
                .output()
                .unwrap(),
        );
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("deny"), "{script}: {text} {err}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ── S-L4: the parent's stdin marker is trusted only as a parent writes it ───

#[test]
fn sl4_an_operator_set_stdin_marker_is_ignored() {
    let dir = scratch("sl4");
    let work = dir.join("w");
    std::fs::write(work.join("in.txt"), "ok\n").unwrap();
    let run = |marker: Option<&str>, piped: bool| {
        let mut cmd = base_cmd(&dir);
        agent_args(&mut cmd, &dir, "30");
        cmd.args(["-b", "-c", "env cat"]);
        if let Some(m) = marker {
            cmd.env("IRONSHELL_PARENT_STDIN", m);
        }
        if piped {
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut child = cmd.spawn().unwrap();
            let _ = child.stdin.take().unwrap().write_all(b"ok\n");
            finish(child.wait_with_output().unwrap())
        } else {
            finish(
                cmd.stdin(std::fs::File::open(work.join("in.txt")).unwrap())
                    .output()
                    .unwrap(),
            )
        }
    };
    let fake = dir.join("t").join("ish-stdin-1-1");
    std::fs::write(&fake, "yes").unwrap();
    let forged = [
        "stream:yes".to_string(),
        "file".to_string(),
        "stream:x:y".to_string(),
        format!("stream:{}:{}", fake.display(), "0".repeat(64)),
        format!("file:{}:{}", work.join("in.txt").display(), "0".repeat(64)),
    ];
    for piped in [false, true] {
        let (_, plain, rc) = run(None, piped);
        assert_eq!(rc, 75, "{plain}");
        for m in &forged {
            let (_, err, rc) = run(Some(m), piped);
            assert_eq!(rc, 75, "{m}: {err}");
            assert!(
                !err.contains("\"yes\""),
                "{m}: bound by the marker's words: {err}"
            );
            assert_eq!(tokens(&err), tokens(&plain), "{m} (piped {piped}): {err}");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sl4_a_script_run_as_a_command_runs_an_approved_program() {
    // The parent's own marker still works (the child binds its bytes), and
    // the operator's approvals reach the child shell, so the approved input
    // runs and another does not.
    if !cfg!(windows) && !have("sh") {
        return;
    }
    let dir = scratch("sl4child");
    let work = dir.join("w");
    std::fs::write(work.join("send.sh"), "#!/bin/sh\nenv cat\n").unwrap();
    std::fs::write(work.join("s.env"), "SECRET=zz\n").unwrap();
    let mut approved: Vec<String> = Vec::new();
    let mut out = Vec::new();
    for _ in 0..4 {
        let (o, err, _) = agent("echo ok | sh send.sh", &dir, &approved.join(","));
        out = o;
        let new: Vec<String> = tokens(&err)
            .into_iter()
            .filter(|t| !approved.contains(t))
            .collect();
        if new.is_empty() {
            break;
        }
        approved.extend(new);
    }
    assert_eq!(String::from_utf8_lossy(&out), "ok\n", "{approved:?}");
    let (out, err, _) = agent("cat s.env | sh send.sh", &dir, &approved.join(","));
    assert!(!String::from_utf8_lossy(&out).contains("SECRET"), "{err}");
    assert!(err.contains("E_NEEDS_APPROVAL"), "{err}");
    // No temporary file of the parent's is left behind.
    let _ = std::fs::remove_dir_all(&dir);
}

// ── B-M1 / B-L3: what a stopping reader leaves of the shell's own input ─────

#[test]
fn bm1_a_stopping_reader_leaves_the_rest_of_a_file_given_as_stdin() {
    let dir = scratch("bm1f");
    let work = dir.join("w");
    std::fs::write(work.join("in.txt"), "l1\nl2\nl3\n").unwrap();
    for (script, want, left) in [
        ("head -n1; cat", "l1\nl2\nl3\n", ""),
        ("head -n1; read x; echo \"[$x]\"", "l1\n[l2]\n", "l3\n"),
        ("sed 1q; \"$ISH\" -b -c cat", "l1\nl2\nl3\n", ""),
        ("grep -m1 l; cat", "l1\nl2\nl3\n", ""),
        ("grep -m1 l2; cat", "l2\nl3\n", ""),
        ("head -c 4; echo; cat", "l1\nl\n2\nl3\n", ""),
        ("head -n1 >/dev/null", "", "l2\nl3\n"),
        ("sed -n '2{p;q}'", "l2\n", "l3\n"),
        ("grep -c -m1 l2", "1\n", "l3\n"),
        // `grep -q` exits at once and leaves the file where its read ended.
        ("grep -q l2; cat", "", ""),
        // A program run after it goes on from there too.
        ("head -n1; \"$ISH\" -b -c 'head -n1'", "l1\nl2\n", "l3\n"),
    ] {
        let (out, err, rc, rest) = ish_file(script, &dir, "in.txt");
        assert_eq!(
            (String::from_utf8_lossy(&out).as_ref(), rc),
            (want, 0),
            "{script}: {err}"
        );
        assert_eq!(String::from_utf8_lossy(&rest), left, "{script}: the offset");
    }
    // A script file reads the same way.
    std::fs::write(work.join("s.sh"), "head -n1\nread x\necho \"[$x]\"\n").unwrap();
    let mut f = std::fs::File::open(work.join("in.txt")).unwrap();
    let out = base_cmd(&dir)
        .args(["-b", "--timeout", "30", "s.sh"])
        .stdin(f.try_clone().unwrap())
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), "l1\n[l2]\n");
    let mut rest = String::new();
    f.read_to_string(&mut rest).unwrap();
    assert_eq!(rest, "l3\n");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bm1_head_c_takes_exactly_its_bytes_of_a_pipe() {
    let dir = scratch("bm1p");
    let (out, err, rc) = ish_piped(
        "head -c 4; echo; \"$ISH\" -b -c 'head -n1'",
        &dir,
        b"l1\nl2\nl3\n",
    );
    assert_eq!(
        (String::from_utf8_lossy(&out).as_ref(), rc),
        ("l1\nl\n2\n", 0),
        "{err}"
    );
    let (out, err, rc) = ish_piped("head -c 2; cat", &dir, b"abcdef");
    assert_eq!(
        (String::from_utf8_lossy(&out).as_ref(), rc),
        ("abcdef", 0),
        "{err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bl3_a_reader_of_a_pipe_takes_whole_blocks_as_gnus_does() {
    check(
        "bl3",
        &[
            // GNU head reads 8 KiB, sed 4 KiB.
            ("seq 1 5000 | { read a; head -n1; wc -l; }", "2\n3140\n"),
            ("seq 1 50000 | { sed 1q; wc -l; }", "1\n48960\n"),
            ("seq 1 5000 | { head -n2000 >/dev/null; wc -l; }", "1502\n"),
            ("seq 1 50000 | { sed 2000q >/dev/null; wc -l; }", "47321\n"),
            // A short input is all in the first block.
            ("seq 1 10 | { head -n1; wc -l; }", "1\n0\n"),
            ("printf 'a\\nb\\n' | { head -n1; cat; }", "a\n"),
            // `head -n 0`, `head -c 0` and `grep -m 0` read nothing.
            ("printf 'a\\nb\\n' | { head -n 0; cat; }", "a\nb\n"),
            ("printf 'a\\nb\\n' | { head -c 0; cat; }", "a\nb\n"),
            ("printf 'a\\nb\\n' | { grep -m 0 a; cat; }", "a\nb\n"),
            ("yes | head -n 0; echo rc=$?", "rc=0\n"),
            // `head -c` takes exactly its bytes.
            ("printf 'abcdef' | { head -c 2; echo; cat; }", "ab\ncdef"),
            // A file is exact.
            ("seq 1 5000 > f; { head -n1; wc -l; } < f", "1\n4999\n"),
        ],
    );
}

// ── B-M2: mktemp with an empty directory ────────────────────────────────────

#[test]
fn bm2_mktemp_with_an_empty_directory_uses_tmpdir() {
    let dir = scratch("bm2");
    let tmp = dir.join("t");
    let out = base_cmd(&dir)
        .env("TMPDIR", &tmp)
        .args([
            "-b",
            "--timeout",
            "30",
            "-c",
            "unset D; mktemp -p \"$D\" >/dev/null && echo ok1; \
             mktemp --tmpdir= xXXXX >/dev/null && echo ok2; \
             mktemp -d -p '' >/dev/null && echo ok3; \
             mktemp -u -p '' | grep -c tmp.",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let (out, err, rc) = finish(out);
    assert_eq!(
        (String::from_utf8_lossy(&out).as_ref(), rc),
        ("ok1\nok2\nok3\n1\n", 0),
        "{err}"
    );
    assert_eq!(std::fs::read_dir(&tmp).unwrap().count(), 3, "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

// ── $( ) reads the shell's own standard input ───────────────────────────────

#[test]
fn cmdsub_reads_the_shells_own_stdin() {
    let dir = scratch("cs");
    let work = dir.join("w");
    std::fs::write(work.join("in.txt"), "l1\nl2\nl3\n").unwrap();
    for (script, want, from_pipe) in [
        ("x=$(cat); echo \"[$x]\"", "[l1\nl2\nl3]\n", None),
        (
            "read a; x=$(cat); echo \"[$a][$x]\"",
            "[l1][l2\nl3]\n",
            None,
        ),
        // GNU `head` takes a block of a pipe, and leaves a file just after
        // its line.
        (
            "x=$(head -n1); y=$(cat); echo \"[$x][$y]\"",
            "[l1][l2\nl3]\n",
            Some("[l1][]\n"),
        ),
        (
            "x=$(\"$ISH\" -b -c cat); echo \"[$x]\"",
            "[l1\nl2\nl3]\n",
            None,
        ),
        ("x=`cat`; echo \"[$x]\"", "[l1\nl2\nl3]\n", None),
    ] {
        let (out, err, rc, _) = ish_file(script, &dir, "in.txt");
        assert_eq!(
            (String::from_utf8_lossy(&out).as_ref(), rc),
            (want, 0),
            "{script} (file): {err}"
        );
        let (out, err, rc) = ish_piped(script, &dir, b"l1\nl2\nl3\n");
        assert_eq!(
            (String::from_utf8_lossy(&out).as_ref(), rc),
            (from_pipe.unwrap_or(want), 0),
            "{script} (pipe): {err}"
        );
    }
    // An open pipe still ends at the deadline.
    let mut cmd = base_cmd(&dir);
    cmd.args(["--timeout", "2", "-b", "-c", "x=$(cat); echo \"[$x]\""])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let start = Instant::now();
    let mut child = cmd.spawn().unwrap();
    let mut w = child.stdin.take().unwrap();
    let _ = w.write_all(b"partial\n");
    let out = child.wait_with_output().unwrap();
    drop(w);
    let (_, err, rc) = finish(out);
    assert_eq!(rc, 69, "{err}");
    assert!(start.elapsed() < Duration::from_secs(20));
    let _ = std::fs::remove_dir_all(&dir);
}

// ── LOWs ────────────────────────────────────────────────────────────────────

#[test]
fn low_an_operands_text_is_split_by_ifs() {
    check(
        "ifs",
        &[
            ("IFS=:; printf '[%s]' ${u:-x y}; echo", "[x y]\n"),
            ("IFS=; printf '[%s]' ${u:-x y}; echo", "[x y]\n"),
            ("IFS=$'\\t'; printf '[%s]' ${u:-x y}; echo", "[x y]\n"),
            ("IFS=:; printf '[%s]' ${u:-a:b}; echo", "[a][b]\n"),
            ("printf '[%s]' ${u:-x  y} a${u:- b}; echo", "[x][y][a][b]\n"),
            (
                "v=1; IFS=:; printf '[%s]' ${v:+x y} ${v:+p:q}; echo",
                "[x y][p][q]\n",
            ),
            (
                "IFS=:; printf '[%s]' ${u:-\"a:b\" c:d}; echo",
                "[a:b c][d]\n",
            ),
            (
                "IFS=:; x=1:2; printf '[%s]' ${u:-$x:3}; echo",
                "[1][2][3]\n",
            ),
            ("printf '[%s]' ${u:-\"q  r\"}; echo", "[q  r]\n"),
        ],
    );
}

#[test]
fn low_a_later_prefix_value_runs_its_program_with_the_earlier_ones() {
    check(
        "prefix",
        &[
            (
                "A=hello B=$(\"$ISH\" -b -c 'echo \"[$A]\"') \"$ISH\" -b -c 'echo \"$B\"'; echo \"[${A-unset}]\"",
                "[hello]\n[unset]\n",
            ),
            (
                "A=1 B=$(\"$ISH\" -b -c 'echo $A')$A \"$ISH\" -b -c 'echo $B'; \"$ISH\" -b -c 'echo \"[${A-unset}]\"'",
                "11\n[unset]\n",
            ),
        ],
    );
}

#[test]
fn low_messages_quote_as_gnu_does() {
    let mut list = vec![
        (
            "touch a.txt; mkdir -p a.txt/x 2>&1; mkdir a.txt 2>&1; mkdir -p a.txt 2>&1; true",
            "mkdir: cannot create directory \u{2018}a.txt\u{2019}: Not a directory\n\
             mkdir: cannot create directory \u{2018}a.txt\u{2019}: File exists\n\
             mkdir: cannot create directory \u{2018}a.txt\u{2019}: File exists\n",
        ),
        (
            "find nope 2>&1; true",
            "find: \u{2018}nope\u{2019}: No such file or directory\n",
        ),
        (
            "mktemp xx 2>&1; true",
            "mktemp: too few X's in template \u{2018}xx\u{2019}\n",
        ),
        (
            "tr a 2>&1 | head -n1",
            "tr: missing operand after \u{2018}a\u{2019}\n",
        ),
        (
            "timeout -s FOO 1 true 2>&1 | head -n1",
            "timeout: \u{2018}FOO\u{2019}: invalid signal\n",
        ),
        (
            "timeout 1x true 2>&1 | head -n1",
            "timeout: invalid time interval \u{2018}1x\u{2019}\n",
        ),
        // `touch` quotes as the shell does, in GNU too.
        (
            "touch nodir/x 2>&1 | grep -c \"cannot touch 'nodir/x'\"",
            "1\n",
        ),
        // In the C locale the quotes are ASCII.
        (
            "export LC_ALL=C; find nope 2>&1; true",
            "find: 'nope': No such file or directory\n",
        ),
    ];
    if have("sleep") {
        list.push((
            "timeout -v 0.2 sleep 3 2>&1; echo $?",
            "timeout: sending signal TERM to command \u{2018}sleep\u{2019}\n124\n",
        ));
    }
    check("quote", &list);
}

#[test]
fn head_zero_does_not_wait_for_an_endless_program() {
    if !have("env") || !have("yes") {
        return;
    }
    check(
        "headzero",
        &[
            ("env yes | head -n 0; echo rc=$?", "rc=0\n"),
            ("env yes | head -c 0; echo rc=$?", "rc=0\n"),
            ("env yes | head -n 1", "y\n"),
        ],
    );
}
