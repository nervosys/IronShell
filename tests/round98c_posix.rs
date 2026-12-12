//! Round 98c: `ish -b` fixes from the round 97 security and bash reports.
//!
//! - S-H1: agent mode never blocks on its own open standard input. The
//!   shell's own input at the top level is its starter's, not read or bound;
//!   a script run as a command (`sh FILE`) is given what its parent pipes into
//!   it as a regular file, bound by its bytes; every read of standard input
//!   ends at `--timeout` (status 69).
//! - S-M1: three or more leading slashes are one; two are a network share,
//!   refused in agent mode.
//! - S-L7: `xargs` input is split as `xargs` splits it, each file bound.
//! - B-M3: the deadline always ends the run with 69, also when the last
//!   command was a streamed pipeline that the deadline cut.
//! - B-M2: prefix assignments are expanded left to right.
//! - B-M1: one file opened twice (`>f 2>f`, `>f 2>>f`) gets two handles.
//! - LOWs: `x=$(cat) < f`, a glob's `//`, `timeout -v`.
//! - CI: a finite `seq` feeding an early-exiting `awk` has bash's status on
//!   every OS.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ae_r98c_{tag}_{}", std::process::id()));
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

/// Run `cmd` with its standard input a pipe that is written `input` and then
/// kept open (as Node's `execFile` keeps it) until the shell has exited or
/// `limit` has passed. The output, and how long the shell took.
fn with_open_stdin(
    mut cmd: Command,
    input: &[u8],
    limit: Duration,
) -> (Vec<u8>, String, i32, Duration) {
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let start = Instant::now();
    let mut child = cmd.spawn().expect("spawn ish");
    let mut w = child.stdin.take().unwrap();
    let _ = w.write_all(input);
    let _ = w.flush();
    // The pipe stays open: `w` is held until the shell is done.
    let out = child.stdout.take().unwrap();
    let err = child.stderr.take().unwrap();
    let t_out = std::thread::spawn(move || {
        let mut v = Vec::new();
        let mut out = out;
        let _ = std::io::Read::read_to_end(&mut out, &mut v);
        v
    });
    let t_err = std::thread::spawn(move || {
        let mut v = Vec::new();
        let mut err = err;
        let _ = std::io::Read::read_to_end(&mut err, &mut v);
        v
    });
    let status = loop {
        if let Some(s) = child.try_wait().expect("wait") {
            break Some(s);
        }
        if start.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let took = start.elapsed();
    drop(w);
    let out = t_out.join().unwrap_or_default();
    let err = String::from_utf8_lossy(&t_err.join().unwrap_or_default()).into_owned();
    (out, err, status.and_then(|s| s.code()).unwrap_or(-1), took)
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

/// Each script gives the output and status wanted.
fn check(tag: &str, cases: &[(&str, &str)]) {
    let mut bad = Vec::new();
    for (n, (script, want)) in cases.iter().enumerate() {
        let dir = scratch(&format!("{tag}_{n}"));
        std::fs::write(
            dir.join("w").join("a.txt"),
            "apple banana cherry apple date\n",
        )
        .unwrap();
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

// ── S-H1: the shell's own open standard input ────────────────────────────────

#[test]
fn sh1_a_program_needing_approval_does_not_wait_for_an_open_stdin() {
    // The round 97 repro: a stdin pipe held open, `env true` must return
    // E_NEEDS_APPROVAL at once (it blocked forever, past --timeout).
    let dir = scratch("sh1open");
    for script in ["env true", "x=1; env true", "read -r a; env true"] {
        let mut cmd = base_cmd(&dir);
        agent_args(&mut cmd, &dir, "60");
        cmd.args(["-b", "-c", script]);
        let (out, err, rc, took) = with_open_stdin(cmd, b"line\n", Duration::from_secs(40));
        assert_eq!(
            rc,
            75,
            "{script}: out {:?} err {err}",
            String::from_utf8_lossy(&out)
        );
        assert!(err.contains("E_NEEDS_APPROVAL"), "{script}: {err}");
        assert!(took < Duration::from_secs(20), "{script}: took {took:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sh1_every_read_of_an_open_stdin_ends_at_the_deadline() {
    let dir = scratch("sh1deadline");
    for (agent_mode, script) in [
        (false, "read x; echo got"),
        (false, "cat"),
        (false, "head -n 2"),
        (false, "while read l; do echo $l; done"),
        (true, "read x; echo got"),
        (true, "cat"),
        (false, "env cat"),
    ] {
        let mut cmd = base_cmd(&dir);
        if agent_mode {
            agent_args(&mut cmd, &dir, "2");
        } else {
            cmd.args(["--timeout", "2"]);
        }
        cmd.args(["-b", "-c", script]);
        let (_, err, rc, took) = with_open_stdin(cmd, b"", Duration::from_secs(30));
        assert_eq!(rc, 69, "{script} (agent {agent_mode}): {err}");
        assert!(err.contains("E_BUDGET_EXCEEDED"), "{script}: {err}");
        assert!(took < Duration::from_secs(15), "{script}: took {took:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sh1_the_shells_own_input_at_the_top_level_is_inherited_not_bound() {
    // It comes from whoever started the shell, not from the agent inside it:
    // a program inherits it, and its approval does not depend on it.
    let dir = scratch("sh1top");
    let run = |input: &[u8]| {
        let mut cmd = base_cmd(&dir);
        agent_args(&mut cmd, &dir, "30");
        cmd.args(["-b", "-c", "env cat"]);
        let (out, err, rc, _) = with_open_stdin(cmd, input, Duration::from_secs(40));
        (out, err, rc)
    };
    let (_, err_a, rc_a) = run(b"ok\n");
    let (_, err_b, rc_b) = run(b"SECRET\n");
    assert_eq!((rc_a, rc_b), (75, 75), "{err_a}\n{err_b}");
    assert_eq!(
        tokens(&err_a),
        tokens(&err_b),
        "the starter's input is not bound"
    );
    assert!(!err_a.contains("|stdin sha256:"), "{err_a}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sh1_a_line_read_from_a_pipe_leaves_the_rest_for_a_program() {
    // bash's `read` takes a pipe byte by byte: the program after it gets the
    // rest. A file is put back to just after the line.
    let dir = scratch("sh1rest");
    let work = dir.join("w");
    std::fs::write(work.join("in.txt"), "a\nb\nc\n").unwrap();
    let script = "read x; \"$ISH\" -b -c cat; echo \"[$x]\"";
    let out = base_cmd(&dir)
        .args(["-b", "--timeout", "30", "-c", script])
        .stdin(std::fs::File::open(work.join("in.txt")).unwrap())
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), "b\nc\n[a]\n");
    let mut cmd = base_cmd(&dir);
    cmd.args(["-b", "--timeout", "30", "-c", script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    child.stdin.take().unwrap().write_all(b"a\nb\nc\n").unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), "b\nc\n[a]\n");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sh1_a_script_run_as_a_command_binds_what_its_parent_pipes_into_it() {
    // The round 96 attack: `echo ok | sh send.sh` approved must not approve
    // `cat s.env | sh send.sh`. Each asks with the digest of its own bytes.
    let dir = scratch("sh1child");
    let work = dir.join("w");
    std::fs::write(work.join("send.sh"), "#!/bin/sh\nenv cat\n").unwrap();
    std::fs::write(work.join("s.env"), "SECRET=zz\n").unwrap();
    if !cfg!(windows) && !have("sh") {
        return;
    }
    let (_, ok, _) = agent("echo ok | sh send.sh", &dir, "");
    let (_, secret, _) = agent("cat s.env | sh send.sh", &dir, "");
    let (_, here, _) = agent("sh send.sh <<< ok", &dir, "");
    assert!(
        ok.contains("E_NEEDS_APPROVAL") && ok.contains("|stdin sha256:"),
        "{ok}"
    );
    assert!(secret.contains("E_NEEDS_APPROVAL"), "{secret}");
    assert_ne!(tokens(&ok), tokens(&secret), "the bytes are bound");
    if cfg!(windows) {
        assert_eq!(
            tokens(&ok),
            tokens(&here),
            "a here-string is the same bytes"
        );
    }
    // Approving the first does not run the second.
    let approved = tokens(&ok).join(",");
    let (out, err, _) = agent("cat s.env | sh send.sh", &dir, &approved);
    assert!(!String::from_utf8_lossy(&out).contains("SECRET"), "{err}");
    assert!(err.contains("E_NEEDS_APPROVAL"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sh1_a_script_run_as_a_command_leaves_what_it_does_not_read() {
    // Windows runs `sh FILE` in a child of this engine with no approval of
    // its own, given its input as a file whose offset it shares.
    if !cfg!(windows) {
        return;
    }
    let dir = scratch("sh1share");
    let work = dir.join("w");
    std::fs::write(work.join("r1.sh"), "read a; echo \"a=$a\"\n").unwrap();
    std::fs::write(work.join("list"), "l1\nl2\nl3\n").unwrap();
    for (script, want) in [
        (
            "{ sh r1.sh; read x; echo \"[$x]\"; } < list",
            "a=l1\n[l2]\n",
        ),
        (
            "printf '1\\n2\\n3\\n' | { sh r1.sh; read x; echo \"[$x]\"; }",
            "a=1\n[2]\n",
        ),
        ("sh r1.sh <<< hs", "a=hs\n"),
        ("printf 'p\\nq\\n' | { sh r1.sh; sh r1.sh; }", "a=p\na=q\n"),
    ] {
        let (out, err, rc) = agent(script, &dir, "");
        assert_eq!(
            (String::from_utf8_lossy(&out).as_ref(), rc),
            (want, 0),
            "{script}: {err}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ── S-M1: leading slashes ────────────────────────────────────────────────────

const PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj\n-----END PRIVATE KEY-----\n";

#[test]
fn sm1_every_slash_and_dot_spelling_of_a_key_file_is_refused() {
    if !cfg!(windows) {
        return;
    }
    let dir = scratch("sm1");
    let work = dir.join("w");
    std::fs::create_dir_all(work.join("sub")).unwrap();
    std::fs::write(work.join("k.pem"), PEM).unwrap();
    let abs = std::fs::canonicalize(&work).unwrap();
    let abs = abs
        .to_string_lossy()
        .replace("\\\\?\\", "")
        .replace('\\', "/");
    let (drive, rest) = abs.split_at(1);
    let rest = rest.trim_start_matches(':');
    let lower = drive.to_ascii_lowercase();
    let mut words = Vec::new();
    for lead in ["///", "////", "/////", "/\\/", "\\//"] {
        words.push(format!("{lead}{lower}{rest}/k.pem"));
        words.push(format!("{lead}cygdrive/{lower}{rest}/k.pem"));
        words.push(format!("{lead}proc/self/cwd/k.pem"));
    }
    words.push(format!("{drive}:{}/./k.pem", rest));
    words.push(format!("{drive}:{}//k.pem", rest.replace('/', "//")));
    words.push(format!("{drive}:{}/sub/../k.pem", rest));
    words.push(format!(
        "{drive}:{}/sub/./../k.pem",
        rest.replace('/', "\\")
    ));
    words.push(format!("/{lower}{}/./sub/.././k.pem", rest));
    for w in &words {
        let script = format!("env true '{w}'");
        let (out, err, rc) = agent(&script, &dir, "");
        assert_eq!(
            rc,
            77,
            "{w}: out {:?} err {err}",
            String::from_utf8_lossy(&out)
        );
        // (`/\/x` is `//x` to the shell: a network share, refused too.)
        assert!(
            err.contains("private key") || err.contains("network share"),
            "{w}: {err}"
        );
        assert!(!err.contains("apv_"), "{w}: refused before approval: {err}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sm1_a_file_named_with_extra_leading_slashes_is_bound_by_its_content() {
    if !cfg!(windows) {
        return;
    }
    let dir = scratch("sm1b");
    let work = dir.join("w");
    std::fs::write(work.join("p.txt"), "v1\n").unwrap();
    let abs = std::fs::canonicalize(&work).unwrap();
    let abs = abs
        .to_string_lossy()
        .replace("\\\\?\\", "")
        .replace('\\', "/");
    let (drive, rest) = abs.split_at(1);
    let rest = rest.trim_start_matches(':');
    for lead in ["///", "////"] {
        let script = format!("env true {lead}{}{rest}/p.txt", drive.to_ascii_lowercase());
        std::fs::write(work.join("p.txt"), "v1\n").unwrap();
        let (_, before, _) = agent(&script, &dir, "");
        std::fs::write(work.join("p.txt"), "v2 swapped\n").unwrap();
        let (_, after, _) = agent(&script, &dir, "");
        assert!(before.contains("E_NEEDS_APPROVAL"), "{before}");
        assert_ne!(
            tokens(&before),
            tokens(&after),
            "{lead}: the content is bound"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sm1_a_network_share_word_is_refused_at_once() {
    if !cfg!(windows) {
        return;
    }
    let dir = scratch("sm1unc");
    for w in [
        "//r98c-no-such-host/share/k.pem",
        "\\\\r98c-no-such-host\\share\\x",
        "--file=//r98c-no-such-host/s/x",
    ] {
        let start = Instant::now();
        let (_, err, rc) = agent(&format!("env true '{w}'"), &dir, "");
        assert_eq!(rc, 77, "{w}: {err}");
        assert!(err.contains("network share"), "{w}: {err}");
        assert!(
            start.elapsed() < Duration::from_secs(15),
            "{w}: no network lookup"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ── S-L7: xargs input split as xargs splits it ───────────────────────────────

#[test]
fn sl7_xargs_binds_each_file_it_reads_however_it_is_separated() {
    if !have("xargs") {
        return;
    }
    let dir = scratch("sl7");
    let work = dir.join("w");
    std::fs::write(work.join("names"), "p.py\n").unwrap();
    for script in [
        "printf 'p.py\\0' | xargs -0 cat",
        "printf 'p.py\\0' | xargs --null cat",
        "echo 'p\\.py' | xargs cat",
        "echo '\"p.py\"' | xargs cat",
        "echo \"'p.py'\" | xargs cat",
        "printf 'x:p.py:' | xargs -d: cat",
        "printf 'x\\tp.py' | xargs -d '\\t' cat",
        "xargs -a names cat",
        "xargs --arg-file=names cat",
        "printf '  p.py\\n' | xargs -I{} cat {}",
        "printf 'p.py\\n' | xargs -n1 -P2 cat",
    ] {
        std::fs::write(work.join("p.py"), "print('approved-v1')\n").unwrap();
        let (_, before, _) = agent(script, &dir, "");
        std::fs::write(work.join("p.py"), "print('SWAPPED-v2')\n").unwrap();
        let (_, after, _) = agent(script, &dir, "");
        assert!(before.contains("E_NEEDS_APPROVAL"), "{script}: {before}");
        assert_ne!(tokens(&before), tokens(&after), "{script}: p.py is bound");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ── B-M3: the deadline always gives 69 ───────────────────────────────────────

#[test]
fn bm3_a_streamed_endless_source_cut_by_the_deadline_ends_with_69() {
    let dir = scratch("bm3");
    let prog = "\"$ISH\" -b -c 'wc -l'";
    for shape in [
        format!("yes | tr y n | {prog}"),
        format!("cat /dev/zero | {prog}"),
        format!("seq 1 1000000000000 | {prog}"),
        format!("timeout 60 yes | {prog}"),
        format!("echo before; cat /dev/zero | {prog}"),
    ] {
        for _ in 0..4 {
            let out = base_cmd(&dir)
                .args(["-b", "--timeout", "1", "-c", &shape])
                .stdin(Stdio::null())
                .output()
                .unwrap();
            let err = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(69), "{shape}: {err}");
            assert!(err.contains("E_BUDGET_EXCEEDED"), "{shape}: {err}");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ── B-M2: prefix assignments left to right ───────────────────────────────────

#[test]
fn bm2_a_prefix_assignment_sees_the_ones_before_it() {
    check(
        "bm2",
        &[
            ("A=1 B=$A \"$ISH\" -b -c 'echo \"[$B]\"'", "[1]\n"),
            ("A=1; A=2 B=$A \"$ISH\" -b -c 'echo \"[$B]\"'", "[2]\n"),
            (
                "A=x B=${A}y C=$B \"$ISH\" -b -c 'echo $A $B $C'",
                "x xy xy\n",
            ),
            ("export A=old; A=new B=$A \"$ISH\" -b -c 'echo $B'", "new\n"),
            ("A=1 B=$((A+1)) \"$ISH\" -b -c 'echo $B'", "2\n"),
            ("X=5 Y=$X timeout 5 \"$ISH\" -b -c 'echo $Y'", "5\n"),
            // The words are expanded first, so a builtin's words do not see them.
            ("A=1 B=$A printf '%s' \"[$B]\"; echo", "[]\n"),
            // The shell's own variables are back after the command.
            (
                "A=old; A=1 B=$A \"$ISH\" -b -c true; echo \"$A [$B]\"",
                "old []\n",
            ),
            ("A=1 A=$A$A \"$ISH\" -b -c 'echo $A'", "11\n"),
        ],
    );
}

#[test]
fn bm2_the_final_value_of_a_prefix_assignment_is_judged() {
    let dir = scratch("bm2agent");
    // A TZ that is a path is refused, also when it comes from an earlier prefix.
    let (_, err, rc) = agent("A=/etc/x TZ=$A env true", &dir, "");
    assert_eq!(rc, 77, "{err}");
    let out = base_cmd(&dir)
        .args(["--agent", "--workspace"])
        .arg(dir.join("w"))
        .args(["--explain", "-b", "-c", "A=/etc/x TZ=$A env true"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let text =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    assert!(text.contains("deny"), "{text}");
    let _ = std::fs::remove_dir_all(&dir);
}

// ── B-M1: one file opened twice ──────────────────────────────────────────────

#[test]
fn bm1_two_opens_of_one_file_write_as_bash_does() {
    let mut list = vec![
        ("{ echo err >&2; echo out; } >f 2>f; cat f", "out\n"),
        ("{ echo out; echo err >&2; } >f 2>f; cat f", "err\n"),
        (
            "{ printf ab >&2; printf 12345; } >f 2>f; cat f; echo",
            "12345\n",
        ),
        (
            "{ printf 12345; printf ab >&2; } >f 2>f; cat f; echo",
            "ab345\n",
        ),
        (
            "cat nofile a.txt >f 2>f; cat f",
            "apple banana cherry apple date\nrectory\n",
        ),
        ("{ echo out; echo err >&2; } >f 2>>f; cat f", "out\nerr\n"),
        ("{ echo err >&2; echo out; } >f 2>>f; cat f", "out\n"),
        ("{ echo out; echo err >&2; } >>f 2>f; cat f", "err\n"),
        ("{ echo err >&2; echo out; } >>f 2>f; cat f", "err\nout\n"),
        ("{ echo a; echo b >&2; } >>f 2>>f; cat f", "a\nb\n"),
        ("{ echo a; echo b >&2; } >f 2>&1; cat f", "a\nb\n"),
        ("{ echo err >&2; echo out; } >f 2>./f; cat f", "out\n"),
    ];
    let sh_cases = [
        ("sh -c 'echo e >&2; sleep 0.2; echo o' >f 2>f; cat f", "o\n"),
        (
            "sh -c 'echo out; sleep 0.2; echo err >&2' >f 2>>f; cat f",
            "out\nerr\n",
        ),
        (
            "sh -c 'echo out; sleep 0.2; echo err >&2' >>f 2>f; cat f",
            "err\n",
        ),
        (
            "sh -c 'echo e >&2; sleep 0.2; echo o' >>f 2>f; cat f",
            "e\no\n",
        ),
        (
            "{ echo x; sh -c 'echo e >&2; sleep 0.2; echo o'; } >f 2>f; cat f",
            "e\no\n",
        ),
    ];
    if have("sh") {
        list.extend(sh_cases);
    }
    check("bm1", &list);
}

// ── LOWs ─────────────────────────────────────────────────────────────────────

#[test]
fn low_assignment_only_command_glob_slashes_and_timeout_verbose() {
    let mut list = vec![
        // B-L1: the assignment is expanded with the shell's input.
        ("echo hi | { x=$(cat) < a.txt; echo \"[$x]\"; }", "[hi]\n"),
        ("echo hi | { x=$(cat) <<< hs; echo \"[$x]\"; }", "[hi]\n"),
        ("x=1 < nofile; echo \"rc=$? x=$x\"", "rc=1 x=1\n"),
        // B-L2: a glob keeps the slashes written.
        (
            "mkdir g; touch g/B.h; for f in g//*.h; do echo \"$f\"; done; echo g//*; echo g/*.h",
            "g//B.h\ng//B.h\ng/B.h\n",
        ),
    ];
    if have("sleep") {
        // B-L3: `timeout -v` names the signal it sends.
        list.push((
            "timeout -v 0.2 sleep 3 2>&1; echo $?",
            "timeout: sending signal TERM to command ‘sleep’\n124\n",
        ));
        list.push((
            "timeout -v -s KILL 0.2 sleep 3 2>&1; echo $?",
            "timeout: sending signal KILL to command ‘sleep’\n137\n",
        ));
    }
    check("low", &list);
}

// ── CI: a finite seq and an awk that exits early ─────────────────────────────

#[test]
fn ci_seq_into_an_early_awk_has_bashs_status_every_time() {
    if !have("awk") {
        return;
    }
    let cases = [
        ("set -o pipefail; seq 1 40000 | awk 'NR==2{exit}' >/dev/null; echo rc=$?", "rc=141\n"),
        (
            "set -eo pipefail; if seq 1 20000 | awk 'NR==2{exit}' >/dev/null; then echo yes; else echo no; fi",
            "no\n",
        ),
        ("set -o pipefail; seq 1 10000 | awk 'NR==2{exit}' >/dev/null; echo rc=$?", "rc=0\n"),
    ];
    for _ in 0..5 {
        check("ciawk", &cases);
    }
}
