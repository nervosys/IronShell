//! Round 108c: `ish -b` fixes from the round 107 bash report.
//!
//! - B-H1: a program whose standard input is a pipe or a here-string can
//!   open `/dev/stdin` whatever the text of its command says (a `sh -c`
//!   string with a double quote was judged as not reading it, and given a
//!   pipe the MSYS runtime cannot open by that name).
//! - B-H2: a compound command with its own redirection, inside one whose
//!   standard error is merged, writes its errors in the order they came.
//! - B-M1: the standard error of a command substitution is that of the
//!   command it is in (`{ v=$(ls x); } 2>/dev/null`).
//! - B-M2: `touch DIR` sets the directory's times.
//! - LOWs: the message of `${u:?$v}` is split and joined, `cat` follows GNU
//!   cat 9's offset rule for an input that is its output, and `awk -v f=FILE`
//!   with `getline < f` is judged by that file in agent mode.
//!
//! The tables are what bash 5.2.37 (Debian, coreutils 9.7, sed 4.9,
//! `LC_ALL=C.UTF-8`) printed for each script, with `bash: line N: ` written
//! `SH: ` (and `ish: ` read so).

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ae_r108c_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("w")).expect("scratch work dir");
    std::fs::create_dir_all(dir.join("state")).expect("scratch state dir");
    std::fs::create_dir_all(dir.join("home")).expect("scratch home dir");
    dir
}

fn base_cmd(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ish"));
    cmd.current_dir(dir.join("w"))
        .env("NO_COLOR", "1")
        .env("LC_ALL", "C.UTF-8")
        .env("IRONSHELL_SESSION_DIR", dir.join("state"))
        .env("IRONSHELL_MEMORY_LIMIT_MB", "1024")
        .env("HOME", dir.join("home"))
        .env_remove("IRONSHELL_MODE")
        .env_remove("IRONSHELL_WORKSPACE")
        .env_remove("IRONSHELL_APPROVE")
        .env_remove("IRONSHELL_APPROVE_ALL")
        .env_remove("IRONSHELL_SCRIPT_APPROVALS")
        .env_remove("IRONSHELL_TIMEOUT")
        .env_remove("IRONSHELL_PARENT_STDIN")
        .env_remove("OLDPWD")
        .env_remove("CDPATH")
        .env_remove("IFS");
    cmd
}

fn finish(out: std::process::Output) -> (String, String, i32) {
    (
        String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n"),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.code().unwrap_or(-1),
    )
}

fn ish(script: &str, dir: &Path) -> (String, String, i32) {
    finish(
        base_cmd(dir)
            .args(["-b", "--timeout", "60", "-c", script])
            .stdin(Stdio::null())
            .output()
            .expect("run ish"),
    )
}

fn agent(script: &str, dir: &Path, explain: bool) -> (String, String, i32) {
    let mut cmd = base_cmd(dir);
    cmd.arg("--agent")
        .arg("--workspace")
        .arg(dir.join("w"))
        .args(["--timeout", "30"])
        .env("IRONSHELL_ALLOW_SH", "")
        .env_remove("IRONSHELL_REDACT")
        .env_remove("IRONSHELL_SECRETS")
        .env_remove("IRONSHELL_POLICY");
    if explain {
        cmd.arg("--explain");
    }
    cmd.args(["-b", "-c", script]).stdin(Stdio::null());
    finish(cmd.output().expect("run ish --agent"))
}

fn have(program: &str) -> bool {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let dir = scratch(&format!("have_{program}_{n}"));
    let (out, _, _) = ish(&format!("command -v {program}"), &dir);
    let _ = std::fs::remove_dir_all(&dir);
    !out.is_empty()
}

/// `check` on each item, a few at a time; the failures it reports.
fn in_parallel<T: Sync>(items: &[T], check: impl Fn(&T) -> Option<String> + Sync) -> Vec<String> {
    let mut bad = Vec::new();
    for chunk in items.chunks(8) {
        std::thread::scope(|s| {
            let handles: Vec<_> = chunk.iter().map(|it| s.spawn(|| check(it))).collect();
            for h in handles {
                if let Some(b) = h.join().expect("a check thread") {
                    bad.push(b);
                }
            }
        });
    }
    bad
}

/// A shell message's prefix, `ish: ` or `ish: line N: ` wherever it
/// stands, as the tables write bash's (`SH: `).
fn norm(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find("ish: ") {
        out.push_str(&rest[..at]);
        out.push_str("SH: ");
        rest = &rest[at + "ish: ".len()..];
        if let Some(after) = rest.strip_prefix("line ") {
            if let Some((num, tail)) = after.split_once(": ") {
                if !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()) {
                    rest = tail;
                }
            }
        }
    }
    out.push_str(rest);
    out
}

fn assert_none(bad: Vec<String>) {
    assert!(
        bad.is_empty(),
        "{} failures:\n{}",
        bad.len(),
        bad.join("\n")
    );
}

// ── B-H1: a program that reads /dev/stdin from a pipe ───────────────────────

const H1_PROGRAMS: &[(&str, &str)] = &[
    ("cat", "cat /dev/stdin"),
    ("envcat", "env cat /dev/stdin"),
    ("envfd0", "env cat /dev/fd/0"),
    ("shcat", "sh -c 'cat /dev/stdin'"),
    ("shcatdq", "sh -c 'cat \"/dev/stdin\"'"),
    ("bashpipe", "bash -c 'cat \"/dev/stdin\" | sed \"s/^/x/\"'"),
    ("shlt", "sh -c 'cat < \"/dev/stdin\"'"),
    ("shhead", "sh -c 'head -n1 \"/dev/stdin\"'"),
    ("envsh", "env sh -c 'cat \"/dev/stdin\"'"),
    ("shsub", "sh -c 'x=$(cat \"/dev/stdin\"); echo \"[$x]\"'"),
    ("shstart", "sh -c 'echo \"start\"; cat /dev/stdin'"),
    ("sharg", "sh -c 'cat \"$1\"' sh /dev/stdin"),
    ("shecho", "sh -c 'echo \"/dev/stdin\"'"),
    ("shtest", "sh -c '[ -e \"/dev/stdin\" ] && echo e'"),
];

/// Every program of [`H1_PROGRAMS`] in each context (a group, a `while read`
/// loop, a group that is a pipeline stage), fed by `source` (`file`, `pipe`
/// or `hstr`), by name.
fn h1_cases(source: &str) -> Vec<(String, String)> {
    let (pre, post) = match source {
        "file" => ("", " < in.txt"),
        "pipe" => ("printf 'a\\nb\\nc\\n' | ", ""),
        _ => ("", " <<< \"$t\""),
    };
    let mut out = Vec::new();
    for (pk, p) in H1_PROGRAMS {
        for ck in ["group", "loop", "stage"] {
            let body = match ck {
                "group" => format!("{pre}{{ {p}; cat; }}{post}"),
                "loop" => format!("{pre}while read -r l; do echo \"[$l]\"; {p}; done{post}"),
                _ => format!("{pre}{{ {p}; cat; }}{post} | sed 's/^/>/'"),
            };
            let script = format!(
                "printf 'a\\nb\\nc\\n' > in.txt; t=$(printf 'a\\nb\\nc'); {body}; echo \"rc=$?\""
            );
            out.push((format!("{source}_{pk}_{ck}"), script));
        }
    }
    out
}

fn h1_source(source: &str) {
    if !have("env") || !have("sh") || !have("bash") || !have("head") {
        return;
    }
    let cases = h1_cases(source);
    let bad = in_parallel(&cases, |(id, script)| {
        // macOS opens `/dev/stdin` as a copy of the descriptor, sharing a
        // file's offset, where Linux (and this table) reopens the file.
        let reader = !id.contains("_shecho_") && !id.contains("_shtest_");
        if cfg!(target_os = "macos") && source == "file" && reader {
            return None;
        }
        let want = BASH_H1.iter().find(|(k, _)| k == id).map(|(_, v)| *v)?;
        let dir = scratch(&format!("h1_{id}"));
        let (out, err, _) = ish(script, &dir);
        let _ = std::fs::remove_dir_all(&dir);
        (out != want)
            .then(|| format!("{id}: {script}\n  want: {want:?}\n  got : {out:?}\n  err : {err}"))
    });
    assert_none(bad);
}

#[test]
fn bh1_a_program_reads_dev_stdin_of_a_file() {
    h1_source("file");
}

#[test]
fn bh1_a_program_reads_dev_stdin_of_a_pipe() {
    h1_source("pipe");
}

#[test]
fn bh1_a_program_reads_dev_stdin_of_a_here_string() {
    h1_source("hstr");
}

#[test]
fn bh1_the_reports_scripts() {
    if !have("sh") || !have("bash") || !have("grep") {
        return;
    }
    let cases: &[(&str, &str)] = &[
        (
            "printf 'a\\nb\\n' | sh -c 'echo \"start\"; cat /dev/stdin'",
            "start\na\nb\n",
        ),
        ("printf 'a\\nb\\n' | sh -c 'cat \"/dev/stdin\"'", "a\nb\n"),
        (
            "printf 'a\\nb\\n' | bash -c 'cat /dev/stdin | grep \"a\"'",
            "a\n",
        ),
        (
            "printf 'a\\nb\\n' | sh -c 'grep -c \"a\" /dev/stdin'",
            "1\n",
        ),
        ("sh -c 'cat \"/dev/stdin\"' <<< x", "x\n"),
        ("printf 'a\\n' | sh -c 'cat \"$1\"' sh /dev/stdin", "a\n"),
        (
            "printf 'x\\n' | sh -c 'x=$(cat /dev/stdin); echo \"$x\"'",
            "x\n",
        ),
        (
            "seq 3 | while read l; do sh -c 'echo \"[$0]\"; cat /dev/stdin' $l; done",
            "[1]\n2\n3\n",
        ),
        // A program proven not to read it still gets a pipe.
        (
            "printf 'q\\n' | { sh -c '[ -p /dev/stdin ] && echo pipe'; cat; }",
            "pipe\nq\n",
        ),
    ];
    let indexed: Vec<(usize, &(&str, &str))> = cases.iter().enumerate().collect();
    let bad = in_parallel(&indexed, |(n, (script, want))| {
        let dir = scratch(&format!("h1_report_{n}"));
        let (out, err, _) = ish(script, &dir);
        let _ = std::fs::remove_dir_all(&dir);
        (out != *want)
            .then(|| format!("{script}\n  want: {want:?}\n  got : {out:?}\n  err : {err}"))
    });
    assert_none(bad);
}

/// B-L2: a shell that reads `/dev/stdin` twice from a pipe gets the data
/// once, as the pipe is drained. On Windows the program is given a file,
/// which the MSYS runtime opens anew at offset 0 each time (it cannot open
/// any pipe this shell can make by that name), so there it gets it twice;
/// that is documented, not tested.
#[test]
fn bl2_dev_stdin_read_twice_from_a_pipe() {
    if cfg!(windows) || !have("sh") {
        return;
    }
    let dir = scratch("bl2");
    let (out, err, _) = ish(
        "printf 'z\\n' | sh -c 'cat /dev/stdin; cat /dev/stdin; echo done'",
        &dir,
    );
    assert_eq!(out, "z\ndone\n", "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

// ── B-H2: errors of a redirected compound inside a merged one ───────────────

/// The inner compounds of [`h2_cases`]: a redirection that leaves the two
/// descriptors where they were, one that moves one of them, and none.
const H2_INNER: &[(&str, &str)] = &[
    (
        "lt",
        "while read -r l; do echo \"L:$l\"; ls \"n_$l\"; done < in.txt",
    ),
    (
        "ltx",
        "while read -r l; do echo \"L:$l\"; env ls \"n_$l\"; done < in.txt",
    ),
    (
        "hs",
        "{ echo a; ls nosuch; echo b; echo c >&2; echo d; } <<< w",
    ),
    (
        "dout",
        "{ echo a; ls nosuch; echo b; echo c >&2; echo d; } > /dev/stdout",
    ),
    (
        "derr",
        "{ echo a; ls nosuch; echo b; echo c >&2; echo d; } 2> /dev/stderr",
    ),
    (
        "gtf",
        "{ echo a; ls nosuch; echo b; echo c >&2; echo d; } > o2.txt",
    ),
    (
        "etf",
        "{ echo a; ls nosuch; echo b; echo c >&2; echo d; } 2> e2.txt",
    ),
    (
        "forlt",
        "for l in 1 2; do echo \"L:$l\"; ls \"n_$l\"; done < in.txt",
    ),
    (
        "iflt",
        "if true; then echo a; ls nosuch; echo b; fi < in.txt",
    ),
    ("none", "{ echo a; ls nosuch; echo b; }"),
];

/// How deep the inner compound lies.
const H2_NEST: &[(&str, &str)] = &[
    ("d1", "{ echo top; %s; echo end; }"),
    ("d2", "{ echo top; { %s; }; echo end; }"),
    ("d3", "{ echo top; { { %s; } < in.txt; }; echo end; }"),
    ("lp", "for j in 1; do echo top; %s; echo end; done"),
];

/// How the outer one merges its standard error.
const H2_OUTER: &[(&str, &str)] = &[
    ("m21", "%s 2>&1"),
    ("amp", "%s &> log.txt; cat log.txt"),
    ("fm", "%s > log.txt 2>&1; cat log.txt"),
    ("pc", "%s 2>&1 | cat"),
];

fn h2_cases() -> Vec<(String, String)> {
    let pre = "printf 'l1\\nl2\\n' > in.txt; ";
    let post = "; echo \"rc=$?\"; [ -f o2.txt ] && cat o2.txt; [ -f e2.txt ] && cat e2.txt; true";
    let mut out = Vec::new();
    for (ik, i) in H2_INNER {
        for (nk, n) in H2_NEST {
            for (ok, o) in H2_OUTER {
                let script = format!("{pre}{}{post}", o.replace("%s", &n.replace("%s", i)));
                out.push((format!("h2_{ik}_{nk}_{ok}"), script));
            }
        }
    }
    out.push((
        "h2_buildlog".to_string(),
        "printf 'a.txt\\nnosuch.txt\\ndata.csv\\n' > files.txt; touch a.txt data.csv; { echo \"== build\"; while read -r f; do echo \"compiling $f\"; [ -f \"$f\" ] || echo \"error: $f missing\" >&2; done < files.txt; echo \"== done\"; } > build.log 2>&1; cat build.log".to_string(),
    ));
    out.push((
        "h2_head".to_string(),
        format!("{pre}for j in 1; do while read l; do echo \"$l\"; ls nosuch; done < in.txt; done 2>&1 | head -n 3"),
    ));
    out
}

fn h2_outer(outer: &str) {
    let cases: Vec<(String, String)> = h2_cases()
        .into_iter()
        .filter(|(id, _)| {
            id.ends_with(&format!("_{outer}"))
                || (outer == "m21" && (id == "h2_buildlog" || id == "h2_head"))
        })
        .collect();
    let env_ls = have("env") && have("ls");
    let bad = in_parallel(&cases, |(id, script)| {
        // Documented: `> /dev/stdout` and `2> /dev/stderr` are the command's
        // own streams, where Linux opens the file they name again, from its
        // start, and truncates it.
        if (id.starts_with("h2_dout_") || id.starts_with("h2_derr_"))
            && (id.ends_with("_amp") || id.ends_with("_fm"))
        {
            return None;
        }
        // A program `ls` other than GNU's words its error its own way.
        if id.starts_with("h2_ltx_") && (!env_ls || cfg!(target_os = "macos")) {
            return None;
        }
        let want = BASH_H2.iter().find(|(k, _)| k == id).map(|(_, v)| *v)?;
        let dir = scratch(id);
        let (out, err, _) = ish(script, &dir);
        let _ = std::fs::remove_dir_all(&dir);
        (norm(&out) != want)
            .then(|| format!("{id}: {script}\n  want: {want:?}\n  got : {out:?}\n  err : {err}"))
    });
    assert_none(bad);
}

#[test]
fn bh2_errors_keep_their_order_under_2_to_1() {
    h2_outer("m21");
}

#[test]
fn bh2_errors_keep_their_order_under_amp_redirect() {
    h2_outer("amp");
}

#[test]
fn bh2_errors_keep_their_order_in_a_file_with_2_to_1() {
    h2_outer("fm");
}

#[test]
fn bh2_errors_keep_their_order_into_a_pipe() {
    h2_outer("pc");
}

// ── B-M1: the standard error of a command substitution ─────────────────────

const M1_SUBS: &[(&str, &str)] = &[
    ("ls", "ls nosuch"),
    ("envls", "env ls nosuch"),
    ("catsort", "cat nosuch | sort"),
    ("oe", "echo out; echo err >&2"),
    ("lt", "< nosuch"),
];

const M1_CONTEXTS: &[(&str, &str)] = &[
    ("g21", "{ x=$(%s); echo \"[$x]\"; } 2>&1"),
    ("gnull", "{ x=$(%s); echo \"[$x]\"; } 2>/dev/null"),
    (
        "for21",
        "for i in 1; do x=$(%s); echo \"[$x]\"; done 2>&1 | sed 's/^/O:/'",
    ),
    (
        "wh21",
        "while read -r y; do x=$(%s); echo \"[$x]\"; done < in.txt 2>&1 | cat",
    ),
    (
        "gfile",
        "{ x=$(%s); echo \"[$x]\"; } 2> e.txt; echo ---; cat e.txt",
    ),
    ("simple", "x=$(%s) 2>/dev/null; echo \"[$x]\""),
    ("echoq", "echo \"[$(%s)]\" 2>/dev/null"),
    ("bq", "{ x=`%s`; echo \"[$x]\"; } 2>&1"),
    ("forlist", "for f in $(%s) z; do echo \"<$f>\"; done 2>&1"),
    (
        "ifv",
        "if v=$(%s); then echo y; else echo n; fi 2>/dev/null",
    ),
    (
        "whilecond",
        "n=0; while [ -n \"$(%s)\" ] && [ $n -lt 1 ]; do n=1; echo in; done 2>&1",
    ),
    (
        "nested",
        "{ { x=$(%s); echo \"[$x]\"; } 2>/dev/null; echo after; } 2>&1",
    ),
    (
        "pipestage",
        "{ x=$(%s); echo \"[$x]\"; } 2>&1 | sed 's/^/P:/'",
    ),
];

fn m1_cases() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (sk, sb) in M1_SUBS {
        for (ck, c) in M1_CONTEXTS {
            out.push((
                format!("m1_{sk}_{ck}"),
                format!(
                    "printf 'l1\\n' > in.txt; {}; echo \"rc=$?\"",
                    c.replace("%s", sb)
                ),
            ));
        }
    }
    out.push((
        "m1_arith".to_string(),
        "{ n=$(( $(ls nosuch | wc -l) + 1 )); echo \"[$n]\"; } 2>/dev/null".to_string(),
    ));
    out
}

#[test]
fn bm1_a_substitution_writes_errors_where_its_command_does() {
    let env_ls = have("env") && have("ls");
    let cases = m1_cases();
    let bad = in_parallel(&cases, |(id, script)| {
        if id.starts_with("m1_envls_") && (!env_ls || cfg!(target_os = "macos")) {
            return None;
        }
        let (want_out, want_err) = BASH_M1
            .iter()
            .find(|(k, _, _)| k == id)
            .map(|(_, o, e)| (*o, *e))?;
        let dir = scratch(id);
        let (out, err, _) = ish(script, &dir);
        let _ = std::fs::remove_dir_all(&dir);
        let err = err.replace("\r\n", "\n");
        (norm(&out) != want_out || norm(&err) != want_err).then(|| {
            format!(
                "{id}: {script}\n  want: {want_out:?} / {want_err:?}\n  got : {out:?} / {err:?}"
            )
        })
    });
    assert_none(bad);
}

/// A substitution in the words of a command that writes: its errors come
/// before the command's output, and the command's own `2>` does not take
/// them.
#[test]
fn bm1_a_substitution_in_a_commands_words_writes_before_it() {
    let subs: &[(&str, &str)] = &[
        ("ls", "ls nosuch"),
        ("envls", "env ls nosuch"),
        ("catsort", "cat nosuch | sort"),
        ("oe", "echo out; echo err >&2"),
        ("lt", "< nosuch"),
        ("lswc", "ls nosuch | wc -l"),
    ];
    let contexts: &[(&str, &str)] = &[
        ("echo21", "{ echo \"<$(%s)>\"; } 2>&1"),
        (
            "echopipe",
            "{ echo \"<$(%s)>\"; echo z; } 2>&1 | sed 's/^/O:/'",
        ),
        ("echonull", "{ echo \"<$(%s)>\" 2>/dev/null; } 2>&1"),
        ("prefix", "{ X=$(%s) env true; echo \"<$X>\"; } 2>&1"),
    ];
    let env_ls = have("env") && have("ls");
    let mut cases = Vec::new();
    for (sk, sb) in subs {
        for (ck, c) in contexts {
            cases.push((
                format!("m1b_{sk}_{ck}"),
                format!(
                    "printf 'l1\\n' > in.txt; {}; echo \"rc=$?\"",
                    c.replace("%s", sb)
                ),
            ));
        }
    }
    let bad = in_parallel(&cases, |(id, script)| {
        if id.starts_with("m1b_envls_") && (!env_ls || cfg!(target_os = "macos")) {
            return None;
        }
        let (want_out, want_err) = BASH_M1B
            .iter()
            .find(|(k, _, _)| k == id)
            .map(|(_, o, e)| (*o, *e))?;
        let dir = scratch(id);
        let (out, err, _) = ish(script, &dir);
        let _ = std::fs::remove_dir_all(&dir);
        let err = err.replace("\r\n", "\n");
        (norm(&out) != want_out || norm(&err) != want_err).then(|| {
            format!(
                "{id}: {script}\n  want: {want_out:?} / {want_err:?}\n  got : {out:?} / {err:?}"
            )
        })
    });
    assert_none(bad);
}

// ── B-M2: touch of a directory ──────────────────────────────────────────────

#[test]
fn bm2_touch_sets_a_directorys_times() {
    let dir = scratch("bm2");
    let d = dir.join("w").join("d");
    std::fs::create_dir_all(&d).unwrap();
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(3 * 86400);
    set_dir_time(&d, old);
    let (out, err, _) = ish("touch d; echo \"rc=$?\"", &dir);
    assert_eq!(out, "rc=0\n", "{err}");
    let after = std::fs::metadata(&d).unwrap().modified().unwrap();
    assert!(
        after > old + std::time::Duration::from_secs(86400),
        "the directory's time was not set: {after:?}"
    );
    let (out, err, _) = ish(
        "touch d/sub a.txt; echo \"rc=$?\"; touch -c d; echo \"rc=$?\"",
        &dir,
    );
    assert_eq!(out, "rc=0\nrc=0\n", "{err}");
    assert!(dir.join("w").join("a.txt").is_file());
    // The jail still judges it.
    let outside = scratch("bm2_out");
    let (out, err, rc) = agent("touch ../../bm2x; echo \"rc=$?\"", &outside, false);
    assert!(
        out.contains("rc=1") || rc != 0,
        "a touch outside the workspace ran: {out} {err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&outside);
}

/// Give the directory `path` the modification time `t`.
fn set_dir_time(path: &Path, t: std::time::SystemTime) {
    #[cfg(windows)]
    let dir = {
        use std::os::windows::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .access_mode(0x0100)
            .custom_flags(0x0200_0000)
            .open(path)
            .expect("open the directory")
    };
    #[cfg(not(windows))]
    let dir = std::fs::File::open(path).expect("open the directory");
    dir.set_modified(t).expect("set the directory's time");
}

// ── LOWs ────────────────────────────────────────────────────────────────────

#[test]
fn bl1_the_message_of_a_question_operand_is_split_and_joined() {
    let dir = scratch("bl1");
    for (script, want) in [
        ("v='a  b'; echo ${u:?$v}", "u: a b"),
        ("v='a  b'; echo \"${u:?$v}\"", "u: a b"),
        ("v='a  b'; x=${u:?$v}", "u: a b"),
        ("v='a  b'; : ${u:?x$v\"  q\"}", "u: xa b  q"),
        (": ${u?  lead  trail  }", "u:   lead  trail  "),
        ("IFS=:; w='p:q'; : ${u:?$w}", "u: p q"),
        ("w=' lead  x '; : ${u:?$w}", "u: lead x"),
        ("touch zz1 zz2; : ${u:?zz*}", "u: zz*"),
    ] {
        let (_, err, rc) = ish(script, &dir);
        assert_eq!(rc, 127, "{script}: {err}");
        let line = norm(&err.replace("\r\n", "\n"));
        assert_eq!(
            line.trim_end_matches('\n'),
            format!("SH: {want}"),
            "{script}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bl3_cat_copies_a_file_onto_itself_when_it_reads_ahead_of_the_write() {
    let cases: &[(&str, &str)] = &[
        // Standard output stands at offset 0 of the file `cat` reads from 0.
        (
            "{ echo hello > o.txt; cat o.txt; } > o.txt; echo \"rc=$?\"; cat o.txt",
            "rc=0\nhello\n",
        ),
        // It stands past what was written, or at the end after `>>`.
        (
            "echo q > f; { echo x; cat f; } > f; echo \"rc=$?\"; cat f",
            "rc=1\nx\n",
        ),
        ("echo q > f; cat f >> f; echo \"rc=$?\"; cat f", "rc=1\nq\n"),
        (
            "echo q > f; cat < f >> f; echo \"rc=$?\"; cat f",
            "rc=1\nq\n",
        ),
        ("echo q > f; cat f > f; echo \"rc=$?\"; cat f", "rc=0\n"),
        (
            "echo a > a; cat a f > f; echo \"rc=$?\"; cat f",
            "rc=1\na\n",
        ),
    ];
    let bad = in_parallel(cases, |(script, want)| {
        let dir = scratch(&format!("bl3_{}", script.len()));
        let (out, err, _) = ish(script, &dir);
        let _ = std::fs::remove_dir_all(&dir);
        (out != *want)
            .then(|| format!("{script}\n  want: {want:?}\n  got : {out:?}\n  err : {err}"))
    });
    assert_none(bad);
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

#[test]
fn bl4_awk_v_names_the_file_getline_reads() {
    if !have("awk") {
        return;
    }
    let dir = scratch("bl4");
    std::fs::write(dir.join("w").join("a.txt"), "1\n2\n").unwrap();
    std::fs::write(dir.join("w").join("k.txt"), KEY).unwrap();
    let prog = "'BEGIN{while((getline l < f)>0) n++; close(f); print n}'";
    // A file named on the command line: an approval is asked, nothing refused.
    let (_, err, rc) = agent(&format!("awk -v f=a.txt {prog}"), &dir, false);
    assert_eq!(rc, 75, "{err}");
    // A key there is refused, as a key named as a word is.
    let (_, err, rc) = agent(&format!("awk -v f=k.txt {prog}"), &dir, false);
    assert_eq!(rc, 77, "{err}");
    assert!(err.contains("E_POLICY_DENY"), "{err}");
    let (out, err, _) = agent(&format!("awk -v f=k.txt {prog}"), &dir, true);
    assert!(format!("{out}{err}").contains("\"deny\""), "{out}{err}");
    // A program that sets the variable itself names a file made at run time.
    for code in [
        "'BEGIN{f=\"x\"; while((getline l < f)>0) n++; print n}'",
        "'{f=$1} END{while((getline l < f)>0) n++; print n}'",
        "'BEGIN{getline f; while((getline l < f)>0) n++}'",
        "'BEGIN{sub(/a/, \"k\", f); while((getline l < f)>0) n++}'",
    ] {
        let (_, err, rc) = agent(&format!("awk -v f=a.txt {code}"), &dir, false);
        assert_eq!(rc, 77, "{code}: {err}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ── Recorded bash 5.2 output ────────────────────────────────────────────────

const BASH_H1: &[(&str, &str)] = &[
    ("file_cat_group", "a\nb\nc\na\nb\nc\nrc=0\n"),
    (
        "file_cat_loop",
        "[a]\na\nb\nc\n[b]\na\nb\nc\n[c]\na\nb\nc\nrc=0\n",
    ),
    ("file_cat_stage", ">a\n>b\n>c\n>a\n>b\n>c\nrc=0\n"),
    ("file_envcat_group", "a\nb\nc\na\nb\nc\nrc=0\n"),
    (
        "file_envcat_loop",
        "[a]\na\nb\nc\n[b]\na\nb\nc\n[c]\na\nb\nc\nrc=0\n",
    ),
    ("file_envcat_stage", ">a\n>b\n>c\n>a\n>b\n>c\nrc=0\n"),
    ("file_envfd0_group", "a\nb\nc\na\nb\nc\nrc=0\n"),
    (
        "file_envfd0_loop",
        "[a]\na\nb\nc\n[b]\na\nb\nc\n[c]\na\nb\nc\nrc=0\n",
    ),
    ("file_envfd0_stage", ">a\n>b\n>c\n>a\n>b\n>c\nrc=0\n"),
    ("file_shcat_group", "a\nb\nc\na\nb\nc\nrc=0\n"),
    (
        "file_shcat_loop",
        "[a]\na\nb\nc\n[b]\na\nb\nc\n[c]\na\nb\nc\nrc=0\n",
    ),
    ("file_shcat_stage", ">a\n>b\n>c\n>a\n>b\n>c\nrc=0\n"),
    ("file_shcatdq_group", "a\nb\nc\na\nb\nc\nrc=0\n"),
    (
        "file_shcatdq_loop",
        "[a]\na\nb\nc\n[b]\na\nb\nc\n[c]\na\nb\nc\nrc=0\n",
    ),
    ("file_shcatdq_stage", ">a\n>b\n>c\n>a\n>b\n>c\nrc=0\n"),
    ("file_bashpipe_group", "xa\nxb\nxc\na\nb\nc\nrc=0\n"),
    (
        "file_bashpipe_loop",
        "[a]\nxa\nxb\nxc\n[b]\nxa\nxb\nxc\n[c]\nxa\nxb\nxc\nrc=0\n",
    ),
    ("file_bashpipe_stage", ">xa\n>xb\n>xc\n>a\n>b\n>c\nrc=0\n"),
    ("file_shlt_group", "a\nb\nc\na\nb\nc\nrc=0\n"),
    (
        "file_shlt_loop",
        "[a]\na\nb\nc\n[b]\na\nb\nc\n[c]\na\nb\nc\nrc=0\n",
    ),
    ("file_shlt_stage", ">a\n>b\n>c\n>a\n>b\n>c\nrc=0\n"),
    ("file_shhead_group", "a\na\nb\nc\nrc=0\n"),
    ("file_shhead_loop", "[a]\na\n[b]\na\n[c]\na\nrc=0\n"),
    ("file_shhead_stage", ">a\n>a\n>b\n>c\nrc=0\n"),
    ("file_envsh_group", "a\nb\nc\na\nb\nc\nrc=0\n"),
    (
        "file_envsh_loop",
        "[a]\na\nb\nc\n[b]\na\nb\nc\n[c]\na\nb\nc\nrc=0\n",
    ),
    ("file_envsh_stage", ">a\n>b\n>c\n>a\n>b\n>c\nrc=0\n"),
    ("file_shsub_group", "[a\nb\nc]\na\nb\nc\nrc=0\n"),
    (
        "file_shsub_loop",
        "[a]\n[a\nb\nc]\n[b]\n[a\nb\nc]\n[c]\n[a\nb\nc]\nrc=0\n",
    ),
    ("file_shsub_stage", ">[a\n>b\n>c]\n>a\n>b\n>c\nrc=0\n"),
    ("file_shstart_group", "start\na\nb\nc\na\nb\nc\nrc=0\n"),
    (
        "file_shstart_loop",
        "[a]\nstart\na\nb\nc\n[b]\nstart\na\nb\nc\n[c]\nstart\na\nb\nc\nrc=0\n",
    ),
    (
        "file_shstart_stage",
        ">start\n>a\n>b\n>c\n>a\n>b\n>c\nrc=0\n",
    ),
    ("file_sharg_group", "a\nb\nc\na\nb\nc\nrc=0\n"),
    (
        "file_sharg_loop",
        "[a]\na\nb\nc\n[b]\na\nb\nc\n[c]\na\nb\nc\nrc=0\n",
    ),
    ("file_sharg_stage", ">a\n>b\n>c\n>a\n>b\n>c\nrc=0\n"),
    ("file_shecho_group", "/dev/stdin\na\nb\nc\nrc=0\n"),
    (
        "file_shecho_loop",
        "[a]\n/dev/stdin\n[b]\n/dev/stdin\n[c]\n/dev/stdin\nrc=0\n",
    ),
    ("file_shecho_stage", ">/dev/stdin\n>a\n>b\n>c\nrc=0\n"),
    ("file_shtest_group", "e\na\nb\nc\nrc=0\n"),
    ("file_shtest_loop", "[a]\ne\n[b]\ne\n[c]\ne\nrc=0\n"),
    ("file_shtest_stage", ">e\n>a\n>b\n>c\nrc=0\n"),
    ("pipe_cat_group", "a\nb\nc\nrc=0\n"),
    ("pipe_cat_loop", "[a]\nb\nc\nrc=0\n"),
    ("pipe_cat_stage", ">a\n>b\n>c\nrc=0\n"),
    ("pipe_envcat_group", "a\nb\nc\nrc=0\n"),
    ("pipe_envcat_loop", "[a]\nb\nc\nrc=0\n"),
    ("pipe_envcat_stage", ">a\n>b\n>c\nrc=0\n"),
    ("pipe_envfd0_group", "a\nb\nc\nrc=0\n"),
    ("pipe_envfd0_loop", "[a]\nb\nc\nrc=0\n"),
    ("pipe_envfd0_stage", ">a\n>b\n>c\nrc=0\n"),
    ("pipe_shcat_group", "a\nb\nc\nrc=0\n"),
    ("pipe_shcat_loop", "[a]\nb\nc\nrc=0\n"),
    ("pipe_shcat_stage", ">a\n>b\n>c\nrc=0\n"),
    ("pipe_shcatdq_group", "a\nb\nc\nrc=0\n"),
    ("pipe_shcatdq_loop", "[a]\nb\nc\nrc=0\n"),
    ("pipe_shcatdq_stage", ">a\n>b\n>c\nrc=0\n"),
    ("pipe_bashpipe_group", "xa\nxb\nxc\nrc=0\n"),
    ("pipe_bashpipe_loop", "[a]\nxb\nxc\nrc=0\n"),
    ("pipe_bashpipe_stage", ">xa\n>xb\n>xc\nrc=0\n"),
    ("pipe_shlt_group", "a\nb\nc\nrc=0\n"),
    ("pipe_shlt_loop", "[a]\nb\nc\nrc=0\n"),
    ("pipe_shlt_stage", ">a\n>b\n>c\nrc=0\n"),
    ("pipe_shhead_group", "a\nrc=0\n"),
    ("pipe_shhead_loop", "[a]\nb\nrc=0\n"),
    ("pipe_shhead_stage", ">a\nrc=0\n"),
    ("pipe_envsh_group", "a\nb\nc\nrc=0\n"),
    ("pipe_envsh_loop", "[a]\nb\nc\nrc=0\n"),
    ("pipe_envsh_stage", ">a\n>b\n>c\nrc=0\n"),
    ("pipe_shsub_group", "[a\nb\nc]\nrc=0\n"),
    ("pipe_shsub_loop", "[a]\n[b\nc]\nrc=0\n"),
    ("pipe_shsub_stage", ">[a\n>b\n>c]\nrc=0\n"),
    ("pipe_shstart_group", "start\na\nb\nc\nrc=0\n"),
    ("pipe_shstart_loop", "[a]\nstart\nb\nc\nrc=0\n"),
    ("pipe_shstart_stage", ">start\n>a\n>b\n>c\nrc=0\n"),
    ("pipe_sharg_group", "a\nb\nc\nrc=0\n"),
    ("pipe_sharg_loop", "[a]\nb\nc\nrc=0\n"),
    ("pipe_sharg_stage", ">a\n>b\n>c\nrc=0\n"),
    ("pipe_shecho_group", "/dev/stdin\na\nb\nc\nrc=0\n"),
    (
        "pipe_shecho_loop",
        "[a]\n/dev/stdin\n[b]\n/dev/stdin\n[c]\n/dev/stdin\nrc=0\n",
    ),
    ("pipe_shecho_stage", ">/dev/stdin\n>a\n>b\n>c\nrc=0\n"),
    ("pipe_shtest_group", "e\na\nb\nc\nrc=0\n"),
    ("pipe_shtest_loop", "[a]\ne\n[b]\ne\n[c]\ne\nrc=0\n"),
    ("pipe_shtest_stage", ">e\n>a\n>b\n>c\nrc=0\n"),
    ("hstr_cat_group", "a\nb\nc\nrc=0\n"),
    ("hstr_cat_loop", "[a]\nb\nc\nrc=0\n"),
    ("hstr_cat_stage", ">a\n>b\n>c\nrc=0\n"),
    ("hstr_envcat_group", "a\nb\nc\nrc=0\n"),
    ("hstr_envcat_loop", "[a]\nb\nc\nrc=0\n"),
    ("hstr_envcat_stage", ">a\n>b\n>c\nrc=0\n"),
    ("hstr_envfd0_group", "a\nb\nc\nrc=0\n"),
    ("hstr_envfd0_loop", "[a]\nb\nc\nrc=0\n"),
    ("hstr_envfd0_stage", ">a\n>b\n>c\nrc=0\n"),
    ("hstr_shcat_group", "a\nb\nc\nrc=0\n"),
    ("hstr_shcat_loop", "[a]\nb\nc\nrc=0\n"),
    ("hstr_shcat_stage", ">a\n>b\n>c\nrc=0\n"),
    ("hstr_shcatdq_group", "a\nb\nc\nrc=0\n"),
    ("hstr_shcatdq_loop", "[a]\nb\nc\nrc=0\n"),
    ("hstr_shcatdq_stage", ">a\n>b\n>c\nrc=0\n"),
    ("hstr_bashpipe_group", "xa\nxb\nxc\nrc=0\n"),
    ("hstr_bashpipe_loop", "[a]\nxb\nxc\nrc=0\n"),
    ("hstr_bashpipe_stage", ">xa\n>xb\n>xc\nrc=0\n"),
    ("hstr_shlt_group", "a\nb\nc\nrc=0\n"),
    ("hstr_shlt_loop", "[a]\nb\nc\nrc=0\n"),
    ("hstr_shlt_stage", ">a\n>b\n>c\nrc=0\n"),
    ("hstr_shhead_group", "a\nrc=0\n"),
    ("hstr_shhead_loop", "[a]\nb\nrc=0\n"),
    ("hstr_shhead_stage", ">a\nrc=0\n"),
    ("hstr_envsh_group", "a\nb\nc\nrc=0\n"),
    ("hstr_envsh_loop", "[a]\nb\nc\nrc=0\n"),
    ("hstr_envsh_stage", ">a\n>b\n>c\nrc=0\n"),
    ("hstr_shsub_group", "[a\nb\nc]\nrc=0\n"),
    ("hstr_shsub_loop", "[a]\n[b\nc]\nrc=0\n"),
    ("hstr_shsub_stage", ">[a\n>b\n>c]\nrc=0\n"),
    ("hstr_shstart_group", "start\na\nb\nc\nrc=0\n"),
    ("hstr_shstart_loop", "[a]\nstart\nb\nc\nrc=0\n"),
    ("hstr_shstart_stage", ">start\n>a\n>b\n>c\nrc=0\n"),
    ("hstr_sharg_group", "a\nb\nc\nrc=0\n"),
    ("hstr_sharg_loop", "[a]\nb\nc\nrc=0\n"),
    ("hstr_sharg_stage", ">a\n>b\n>c\nrc=0\n"),
    ("hstr_shecho_group", "/dev/stdin\na\nb\nc\nrc=0\n"),
    (
        "hstr_shecho_loop",
        "[a]\n/dev/stdin\n[b]\n/dev/stdin\n[c]\n/dev/stdin\nrc=0\n",
    ),
    ("hstr_shecho_stage", ">/dev/stdin\n>a\n>b\n>c\nrc=0\n"),
    ("hstr_shtest_group", "e\na\nb\nc\nrc=0\n"),
    ("hstr_shtest_loop", "[a]\ne\n[b]\ne\n[c]\ne\nrc=0\n"),
    ("hstr_shtest_stage", ">e\n>a\n>b\n>c\nrc=0\n"),
];

const BASH_H2: &[(&str, &str)] = &[
    ("h2_lt_d1_m21", "top\nL:l1\nls: cannot access 'n_l1': No such file or directory\nL:l2\nls: cannot access 'n_l2': No such file or directory\nend\nrc=0\n"),
    ("h2_lt_d1_amp", "top\nL:l1\nls: cannot access 'n_l1': No such file or directory\nL:l2\nls: cannot access 'n_l2': No such file or directory\nend\nrc=0\n"),
    ("h2_lt_d1_fm", "top\nL:l1\nls: cannot access 'n_l1': No such file or directory\nL:l2\nls: cannot access 'n_l2': No such file or directory\nend\nrc=0\n"),
    ("h2_lt_d1_pc", "top\nL:l1\nls: cannot access 'n_l1': No such file or directory\nL:l2\nls: cannot access 'n_l2': No such file or directory\nend\nrc=0\n"),
    ("h2_lt_d2_m21", "top\nL:l1\nls: cannot access 'n_l1': No such file or directory\nL:l2\nls: cannot access 'n_l2': No such file or directory\nend\nrc=0\n"),
    ("h2_lt_d2_amp", "top\nL:l1\nls: cannot access 'n_l1': No such file or directory\nL:l2\nls: cannot access 'n_l2': No such file or directory\nend\nrc=0\n"),
    ("h2_lt_d2_fm", "top\nL:l1\nls: cannot access 'n_l1': No such file or directory\nL:l2\nls: cannot access 'n_l2': No such file or directory\nend\nrc=0\n"),
    ("h2_lt_d2_pc", "top\nL:l1\nls: cannot access 'n_l1': No such file or directory\nL:l2\nls: cannot access 'n_l2': No such file or directory\nend\nrc=0\n"),
    ("h2_lt_d3_m21", "top\nL:l1\nls: cannot access 'n_l1': No such file or directory\nL:l2\nls: cannot access 'n_l2': No such file or directory\nend\nrc=0\n"),
    ("h2_lt_d3_amp", "top\nL:l1\nls: cannot access 'n_l1': No such file or directory\nL:l2\nls: cannot access 'n_l2': No such file or directory\nend\nrc=0\n"),
    ("h2_lt_d3_fm", "top\nL:l1\nls: cannot access 'n_l1': No such file or directory\nL:l2\nls: cannot access 'n_l2': No such file or directory\nend\nrc=0\n"),
    ("h2_lt_d3_pc", "top\nL:l1\nls: cannot access 'n_l1': No such file or directory\nL:l2\nls: cannot access 'n_l2': No such file or directory\nend\nrc=0\n"),
    ("h2_lt_lp_m21", "top\nL:l1\nls: cannot access 'n_l1': No such file or directory\nL:l2\nls: cannot access 'n_l2': No such file or directory\nend\nrc=0\n"),
    ("h2_lt_lp_amp", "top\nL:l1\nls: cannot access 'n_l1': No such file or directory\nL:l2\nls: cannot access 'n_l2': No such file or directory\nend\nrc=0\n"),
    ("h2_lt_lp_fm", "top\nL:l1\nls: cannot access 'n_l1': No such file or directory\nL:l2\nls: cannot access 'n_l2': No such file or directory\nend\nrc=0\n"),
    ("h2_lt_lp_pc", "top\nL:l1\nls: cannot access 'n_l1': No such file or directory\nL:l2\nls: cannot access 'n_l2': No such file or directory\nend\nrc=0\n"),
    ("h2_ltx_d1_m21", "top\nL:l1\nls: cannot access 'n_l1': No such file or directory\nL:l2\nls: cannot access 'n_l2': No such file or directory\nend\nrc=0\n"),
    ("h2_ltx_d1_amp", "top\nL:l1\nls: cannot access 'n_l1': No such file or directory\nL:l2\nls: cannot access 'n_l2': No such file or directory\nend\nrc=0\n"),
    ("h2_ltx_d1_fm", "top\nL:l1\nls: cannot access 'n_l1': No such file or directory\nL:l2\nls: cannot access 'n_l2': No such file or directory\nend\nrc=0\n"),
    ("h2_ltx_d1_pc", "top\nL:l1\nls: cannot access 'n_l1': No such file or directory\nL:l2\nls: cannot access 'n_l2': No such file or directory\nend\nrc=0\n"),
    ("h2_ltx_d2_m21", "top\nL:l1\nls: cannot access 'n_l1': No such file or directory\nL:l2\nls: cannot access 'n_l2': No such file or directory\nend\nrc=0\n"),
    ("h2_ltx_d2_amp", "top\nL:l1\nls: cannot access 'n_l1': No such file or directory\nL:l2\nls: cannot access 'n_l2': No such file or directory\nend\nrc=0\n"),
    ("h2_ltx_d2_fm", "top\nL:l1\nls: cannot access 'n_l1': No such file or directory\nL:l2\nls: cannot access 'n_l2': No such file or directory\nend\nrc=0\n"),
    ("h2_ltx_d2_pc", "top\nL:l1\nls: cannot access 'n_l1': No such file or directory\nL:l2\nls: cannot access 'n_l2': No such file or directory\nend\nrc=0\n"),
    ("h2_ltx_d3_m21", "top\nL:l1\nls: cannot access 'n_l1': No such file or directory\nL:l2\nls: cannot access 'n_l2': No such file or directory\nend\nrc=0\n"),
    ("h2_ltx_d3_amp", "top\nL:l1\nls: cannot access 'n_l1': No such file or directory\nL:l2\nls: cannot access 'n_l2': No such file or directory\nend\nrc=0\n"),
    ("h2_ltx_d3_fm", "top\nL:l1\nls: cannot access 'n_l1': No such file or directory\nL:l2\nls: cannot access 'n_l2': No such file or directory\nend\nrc=0\n"),
    ("h2_ltx_d3_pc", "top\nL:l1\nls: cannot access 'n_l1': No such file or directory\nL:l2\nls: cannot access 'n_l2': No such file or directory\nend\nrc=0\n"),
    ("h2_ltx_lp_m21", "top\nL:l1\nls: cannot access 'n_l1': No such file or directory\nL:l2\nls: cannot access 'n_l2': No such file or directory\nend\nrc=0\n"),
    ("h2_ltx_lp_amp", "top\nL:l1\nls: cannot access 'n_l1': No such file or directory\nL:l2\nls: cannot access 'n_l2': No such file or directory\nend\nrc=0\n"),
    ("h2_ltx_lp_fm", "top\nL:l1\nls: cannot access 'n_l1': No such file or directory\nL:l2\nls: cannot access 'n_l2': No such file or directory\nend\nrc=0\n"),
    ("h2_ltx_lp_pc", "top\nL:l1\nls: cannot access 'n_l1': No such file or directory\nL:l2\nls: cannot access 'n_l2': No such file or directory\nend\nrc=0\n"),
    ("h2_hs_d1_m21", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nc\nd\nend\nrc=0\n"),
    ("h2_hs_d1_amp", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nc\nd\nend\nrc=0\n"),
    ("h2_hs_d1_fm", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nc\nd\nend\nrc=0\n"),
    ("h2_hs_d1_pc", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nc\nd\nend\nrc=0\n"),
    ("h2_hs_d2_m21", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nc\nd\nend\nrc=0\n"),
    ("h2_hs_d2_amp", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nc\nd\nend\nrc=0\n"),
    ("h2_hs_d2_fm", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nc\nd\nend\nrc=0\n"),
    ("h2_hs_d2_pc", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nc\nd\nend\nrc=0\n"),
    ("h2_hs_d3_m21", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nc\nd\nend\nrc=0\n"),
    ("h2_hs_d3_amp", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nc\nd\nend\nrc=0\n"),
    ("h2_hs_d3_fm", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nc\nd\nend\nrc=0\n"),
    ("h2_hs_d3_pc", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nc\nd\nend\nrc=0\n"),
    ("h2_hs_lp_m21", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nc\nd\nend\nrc=0\n"),
    ("h2_hs_lp_amp", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nc\nd\nend\nrc=0\n"),
    ("h2_hs_lp_fm", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nc\nd\nend\nrc=0\n"),
    ("h2_hs_lp_pc", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nc\nd\nend\nrc=0\n"),
    ("h2_dout_d1_m21", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nc\nd\nend\nrc=0\n"),
    ("h2_dout_d1_amp", "a\nb\nd\n: cannot access 'nosuch': No such file or directory\nc\nend\nrc=0\n"),
    ("h2_dout_d1_fm", "a\nb\nd\n: cannot access 'nosuch': No such file or directory\nc\nend\nrc=0\n"),
    ("h2_dout_d1_pc", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nc\nd\nend\nrc=0\n"),
    ("h2_dout_d2_m21", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nc\nd\nend\nrc=0\n"),
    ("h2_dout_d2_amp", "a\nb\nd\n: cannot access 'nosuch': No such file or directory\nc\nend\nrc=0\n"),
    ("h2_dout_d2_fm", "a\nb\nd\n: cannot access 'nosuch': No such file or directory\nc\nend\nrc=0\n"),
    ("h2_dout_d2_pc", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nc\nd\nend\nrc=0\n"),
    ("h2_dout_d3_m21", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nc\nd\nend\nrc=0\n"),
    ("h2_dout_d3_amp", "a\nb\nd\n: cannot access 'nosuch': No such file or directory\nc\nend\nrc=0\n"),
    ("h2_dout_d3_fm", "a\nb\nd\n: cannot access 'nosuch': No such file or directory\nc\nend\nrc=0\n"),
    ("h2_dout_d3_pc", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nc\nd\nend\nrc=0\n"),
    ("h2_dout_lp_m21", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nc\nd\nend\nrc=0\n"),
    ("h2_dout_lp_amp", "a\nb\nd\n: cannot access 'nosuch': No such file or directory\nc\nend\nrc=0\n"),
    ("h2_dout_lp_fm", "a\nb\nd\n: cannot access 'nosuch': No such file or directory\nc\nend\nrc=0\n"),
    ("h2_dout_lp_pc", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nc\nd\nend\nrc=0\n"),
    ("h2_derr_d1_m21", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nc\nd\nend\nrc=0\n"),
    ("h2_derr_d1_amp", "ls: cab\nd\nend\ness 'nosuch': No such file or directory\nc\nrc=0\n"),
    ("h2_derr_d1_fm", "ls: cab\nd\nend\ness 'nosuch': No such file or directory\nc\nrc=0\n"),
    ("h2_derr_d1_pc", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nc\nd\nend\nrc=0\n"),
    ("h2_derr_d2_m21", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nc\nd\nend\nrc=0\n"),
    ("h2_derr_d2_amp", "ls: cab\nd\nend\ness 'nosuch': No such file or directory\nc\nrc=0\n"),
    ("h2_derr_d2_fm", "ls: cab\nd\nend\ness 'nosuch': No such file or directory\nc\nrc=0\n"),
    ("h2_derr_d2_pc", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nc\nd\nend\nrc=0\n"),
    ("h2_derr_d3_m21", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nc\nd\nend\nrc=0\n"),
    ("h2_derr_d3_amp", "ls: cab\nd\nend\ness 'nosuch': No such file or directory\nc\nrc=0\n"),
    ("h2_derr_d3_fm", "ls: cab\nd\nend\ness 'nosuch': No such file or directory\nc\nrc=0\n"),
    ("h2_derr_d3_pc", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nc\nd\nend\nrc=0\n"),
    ("h2_derr_lp_m21", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nc\nd\nend\nrc=0\n"),
    ("h2_derr_lp_amp", "ls: cab\nd\nend\ness 'nosuch': No such file or directory\nc\nrc=0\n"),
    ("h2_derr_lp_fm", "ls: cab\nd\nend\ness 'nosuch': No such file or directory\nc\nrc=0\n"),
    ("h2_derr_lp_pc", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nc\nd\nend\nrc=0\n"),
    ("h2_gtf_d1_m21", "top\nls: cannot access 'nosuch': No such file or directory\nc\nend\nrc=0\na\nb\nd\n"),
    ("h2_gtf_d1_amp", "top\nls: cannot access 'nosuch': No such file or directory\nc\nend\nrc=0\na\nb\nd\n"),
    ("h2_gtf_d1_fm", "top\nls: cannot access 'nosuch': No such file or directory\nc\nend\nrc=0\na\nb\nd\n"),
    ("h2_gtf_d1_pc", "top\nls: cannot access 'nosuch': No such file or directory\nc\nend\nrc=0\na\nb\nd\n"),
    ("h2_gtf_d2_m21", "top\nls: cannot access 'nosuch': No such file or directory\nc\nend\nrc=0\na\nb\nd\n"),
    ("h2_gtf_d2_amp", "top\nls: cannot access 'nosuch': No such file or directory\nc\nend\nrc=0\na\nb\nd\n"),
    ("h2_gtf_d2_fm", "top\nls: cannot access 'nosuch': No such file or directory\nc\nend\nrc=0\na\nb\nd\n"),
    ("h2_gtf_d2_pc", "top\nls: cannot access 'nosuch': No such file or directory\nc\nend\nrc=0\na\nb\nd\n"),
    ("h2_gtf_d3_m21", "top\nls: cannot access 'nosuch': No such file or directory\nc\nend\nrc=0\na\nb\nd\n"),
    ("h2_gtf_d3_amp", "top\nls: cannot access 'nosuch': No such file or directory\nc\nend\nrc=0\na\nb\nd\n"),
    ("h2_gtf_d3_fm", "top\nls: cannot access 'nosuch': No such file or directory\nc\nend\nrc=0\na\nb\nd\n"),
    ("h2_gtf_d3_pc", "top\nls: cannot access 'nosuch': No such file or directory\nc\nend\nrc=0\na\nb\nd\n"),
    ("h2_gtf_lp_m21", "top\nls: cannot access 'nosuch': No such file or directory\nc\nend\nrc=0\na\nb\nd\n"),
    ("h2_gtf_lp_amp", "top\nls: cannot access 'nosuch': No such file or directory\nc\nend\nrc=0\na\nb\nd\n"),
    ("h2_gtf_lp_fm", "top\nls: cannot access 'nosuch': No such file or directory\nc\nend\nrc=0\na\nb\nd\n"),
    ("h2_gtf_lp_pc", "top\nls: cannot access 'nosuch': No such file or directory\nc\nend\nrc=0\na\nb\nd\n"),
    ("h2_etf_d1_m21", "top\na\nb\nd\nend\nrc=0\nls: cannot access 'nosuch': No such file or directory\nc\n"),
    ("h2_etf_d1_amp", "top\na\nb\nd\nend\nrc=0\nls: cannot access 'nosuch': No such file or directory\nc\n"),
    ("h2_etf_d1_fm", "top\na\nb\nd\nend\nrc=0\nls: cannot access 'nosuch': No such file or directory\nc\n"),
    ("h2_etf_d1_pc", "top\na\nb\nd\nend\nrc=0\nls: cannot access 'nosuch': No such file or directory\nc\n"),
    ("h2_etf_d2_m21", "top\na\nb\nd\nend\nrc=0\nls: cannot access 'nosuch': No such file or directory\nc\n"),
    ("h2_etf_d2_amp", "top\na\nb\nd\nend\nrc=0\nls: cannot access 'nosuch': No such file or directory\nc\n"),
    ("h2_etf_d2_fm", "top\na\nb\nd\nend\nrc=0\nls: cannot access 'nosuch': No such file or directory\nc\n"),
    ("h2_etf_d2_pc", "top\na\nb\nd\nend\nrc=0\nls: cannot access 'nosuch': No such file or directory\nc\n"),
    ("h2_etf_d3_m21", "top\na\nb\nd\nend\nrc=0\nls: cannot access 'nosuch': No such file or directory\nc\n"),
    ("h2_etf_d3_amp", "top\na\nb\nd\nend\nrc=0\nls: cannot access 'nosuch': No such file or directory\nc\n"),
    ("h2_etf_d3_fm", "top\na\nb\nd\nend\nrc=0\nls: cannot access 'nosuch': No such file or directory\nc\n"),
    ("h2_etf_d3_pc", "top\na\nb\nd\nend\nrc=0\nls: cannot access 'nosuch': No such file or directory\nc\n"),
    ("h2_etf_lp_m21", "top\na\nb\nd\nend\nrc=0\nls: cannot access 'nosuch': No such file or directory\nc\n"),
    ("h2_etf_lp_amp", "top\na\nb\nd\nend\nrc=0\nls: cannot access 'nosuch': No such file or directory\nc\n"),
    ("h2_etf_lp_fm", "top\na\nb\nd\nend\nrc=0\nls: cannot access 'nosuch': No such file or directory\nc\n"),
    ("h2_etf_lp_pc", "top\na\nb\nd\nend\nrc=0\nls: cannot access 'nosuch': No such file or directory\nc\n"),
    ("h2_forlt_d1_m21", "top\nL:1\nls: cannot access 'n_1': No such file or directory\nL:2\nls: cannot access 'n_2': No such file or directory\nend\nrc=0\n"),
    ("h2_forlt_d1_amp", "top\nL:1\nls: cannot access 'n_1': No such file or directory\nL:2\nls: cannot access 'n_2': No such file or directory\nend\nrc=0\n"),
    ("h2_forlt_d1_fm", "top\nL:1\nls: cannot access 'n_1': No such file or directory\nL:2\nls: cannot access 'n_2': No such file or directory\nend\nrc=0\n"),
    ("h2_forlt_d1_pc", "top\nL:1\nls: cannot access 'n_1': No such file or directory\nL:2\nls: cannot access 'n_2': No such file or directory\nend\nrc=0\n"),
    ("h2_forlt_d2_m21", "top\nL:1\nls: cannot access 'n_1': No such file or directory\nL:2\nls: cannot access 'n_2': No such file or directory\nend\nrc=0\n"),
    ("h2_forlt_d2_amp", "top\nL:1\nls: cannot access 'n_1': No such file or directory\nL:2\nls: cannot access 'n_2': No such file or directory\nend\nrc=0\n"),
    ("h2_forlt_d2_fm", "top\nL:1\nls: cannot access 'n_1': No such file or directory\nL:2\nls: cannot access 'n_2': No such file or directory\nend\nrc=0\n"),
    ("h2_forlt_d2_pc", "top\nL:1\nls: cannot access 'n_1': No such file or directory\nL:2\nls: cannot access 'n_2': No such file or directory\nend\nrc=0\n"),
    ("h2_forlt_d3_m21", "top\nL:1\nls: cannot access 'n_1': No such file or directory\nL:2\nls: cannot access 'n_2': No such file or directory\nend\nrc=0\n"),
    ("h2_forlt_d3_amp", "top\nL:1\nls: cannot access 'n_1': No such file or directory\nL:2\nls: cannot access 'n_2': No such file or directory\nend\nrc=0\n"),
    ("h2_forlt_d3_fm", "top\nL:1\nls: cannot access 'n_1': No such file or directory\nL:2\nls: cannot access 'n_2': No such file or directory\nend\nrc=0\n"),
    ("h2_forlt_d3_pc", "top\nL:1\nls: cannot access 'n_1': No such file or directory\nL:2\nls: cannot access 'n_2': No such file or directory\nend\nrc=0\n"),
    ("h2_forlt_lp_m21", "top\nL:1\nls: cannot access 'n_1': No such file or directory\nL:2\nls: cannot access 'n_2': No such file or directory\nend\nrc=0\n"),
    ("h2_forlt_lp_amp", "top\nL:1\nls: cannot access 'n_1': No such file or directory\nL:2\nls: cannot access 'n_2': No such file or directory\nend\nrc=0\n"),
    ("h2_forlt_lp_fm", "top\nL:1\nls: cannot access 'n_1': No such file or directory\nL:2\nls: cannot access 'n_2': No such file or directory\nend\nrc=0\n"),
    ("h2_forlt_lp_pc", "top\nL:1\nls: cannot access 'n_1': No such file or directory\nL:2\nls: cannot access 'n_2': No such file or directory\nend\nrc=0\n"),
    ("h2_iflt_d1_m21", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nend\nrc=0\n"),
    ("h2_iflt_d1_amp", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nend\nrc=0\n"),
    ("h2_iflt_d1_fm", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nend\nrc=0\n"),
    ("h2_iflt_d1_pc", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nend\nrc=0\n"),
    ("h2_iflt_d2_m21", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nend\nrc=0\n"),
    ("h2_iflt_d2_amp", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nend\nrc=0\n"),
    ("h2_iflt_d2_fm", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nend\nrc=0\n"),
    ("h2_iflt_d2_pc", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nend\nrc=0\n"),
    ("h2_iflt_d3_m21", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nend\nrc=0\n"),
    ("h2_iflt_d3_amp", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nend\nrc=0\n"),
    ("h2_iflt_d3_fm", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nend\nrc=0\n"),
    ("h2_iflt_d3_pc", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nend\nrc=0\n"),
    ("h2_iflt_lp_m21", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nend\nrc=0\n"),
    ("h2_iflt_lp_amp", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nend\nrc=0\n"),
    ("h2_iflt_lp_fm", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nend\nrc=0\n"),
    ("h2_iflt_lp_pc", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nend\nrc=0\n"),
    ("h2_none_d1_m21", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nend\nrc=0\n"),
    ("h2_none_d1_amp", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nend\nrc=0\n"),
    ("h2_none_d1_fm", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nend\nrc=0\n"),
    ("h2_none_d1_pc", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nend\nrc=0\n"),
    ("h2_none_d2_m21", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nend\nrc=0\n"),
    ("h2_none_d2_amp", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nend\nrc=0\n"),
    ("h2_none_d2_fm", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nend\nrc=0\n"),
    ("h2_none_d2_pc", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nend\nrc=0\n"),
    ("h2_none_d3_m21", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nend\nrc=0\n"),
    ("h2_none_d3_amp", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nend\nrc=0\n"),
    ("h2_none_d3_fm", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nend\nrc=0\n"),
    ("h2_none_d3_pc", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nend\nrc=0\n"),
    ("h2_none_lp_m21", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nend\nrc=0\n"),
    ("h2_none_lp_amp", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nend\nrc=0\n"),
    ("h2_none_lp_fm", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nend\nrc=0\n"),
    ("h2_none_lp_pc", "top\na\nls: cannot access 'nosuch': No such file or directory\nb\nend\nrc=0\n"),
    ("h2_buildlog", "== build\ncompiling a.txt\ncompiling nosuch.txt\nerror: nosuch.txt missing\ncompiling data.csv\n== done\n"),
    ("h2_head", "l1\nls: cannot access 'nosuch': No such file or directory\nl2\n"),
];

const BASH_M1: &[(&str, &str, &str)] = &[
    (
        "m1_ls_g21",
        "ls: cannot access 'nosuch': No such file or directory\n[]\nrc=0\n",
        "",
    ),
    ("m1_ls_gnull", "[]\nrc=0\n", ""),
    (
        "m1_ls_for21",
        "O:ls: cannot access 'nosuch': No such file or directory\nO:[]\nrc=0\n",
        "",
    ),
    (
        "m1_ls_wh21",
        "ls: cannot access 'nosuch': No such file or directory\n[]\nrc=0\n",
        "",
    ),
    (
        "m1_ls_gfile",
        "[]\n---\nls: cannot access 'nosuch': No such file or directory\nrc=0\n",
        "",
    ),
    (
        "m1_ls_simple",
        "[]\nrc=0\n",
        "ls: cannot access 'nosuch': No such file or directory\n",
    ),
    (
        "m1_ls_echoq",
        "[]\nrc=0\n",
        "ls: cannot access 'nosuch': No such file or directory\n",
    ),
    (
        "m1_ls_bq",
        "ls: cannot access 'nosuch': No such file or directory\n[]\nrc=0\n",
        "",
    ),
    (
        "m1_ls_forlist",
        "ls: cannot access 'nosuch': No such file or directory\n<z>\nrc=0\n",
        "",
    ),
    ("m1_ls_ifv", "n\nrc=0\n", ""),
    (
        "m1_ls_whilecond",
        "ls: cannot access 'nosuch': No such file or directory\nrc=0\n",
        "",
    ),
    ("m1_ls_nested", "[]\nafter\nrc=0\n", ""),
    (
        "m1_ls_pipestage",
        "P:ls: cannot access 'nosuch': No such file or directory\nP:[]\nrc=0\n",
        "",
    ),
    (
        "m1_envls_g21",
        "ls: cannot access 'nosuch': No such file or directory\n[]\nrc=0\n",
        "",
    ),
    ("m1_envls_gnull", "[]\nrc=0\n", ""),
    (
        "m1_envls_for21",
        "O:ls: cannot access 'nosuch': No such file or directory\nO:[]\nrc=0\n",
        "",
    ),
    (
        "m1_envls_wh21",
        "ls: cannot access 'nosuch': No such file or directory\n[]\nrc=0\n",
        "",
    ),
    (
        "m1_envls_gfile",
        "[]\n---\nls: cannot access 'nosuch': No such file or directory\nrc=0\n",
        "",
    ),
    (
        "m1_envls_simple",
        "[]\nrc=0\n",
        "ls: cannot access 'nosuch': No such file or directory\n",
    ),
    (
        "m1_envls_echoq",
        "[]\nrc=0\n",
        "ls: cannot access 'nosuch': No such file or directory\n",
    ),
    (
        "m1_envls_bq",
        "ls: cannot access 'nosuch': No such file or directory\n[]\nrc=0\n",
        "",
    ),
    (
        "m1_envls_forlist",
        "ls: cannot access 'nosuch': No such file or directory\n<z>\nrc=0\n",
        "",
    ),
    ("m1_envls_ifv", "n\nrc=0\n", ""),
    (
        "m1_envls_whilecond",
        "ls: cannot access 'nosuch': No such file or directory\nrc=0\n",
        "",
    ),
    ("m1_envls_nested", "[]\nafter\nrc=0\n", ""),
    (
        "m1_envls_pipestage",
        "P:ls: cannot access 'nosuch': No such file or directory\nP:[]\nrc=0\n",
        "",
    ),
    (
        "m1_catsort_g21",
        "cat: nosuch: No such file or directory\n[]\nrc=0\n",
        "",
    ),
    ("m1_catsort_gnull", "[]\nrc=0\n", ""),
    (
        "m1_catsort_for21",
        "O:cat: nosuch: No such file or directory\nO:[]\nrc=0\n",
        "",
    ),
    (
        "m1_catsort_wh21",
        "cat: nosuch: No such file or directory\n[]\nrc=0\n",
        "",
    ),
    (
        "m1_catsort_gfile",
        "[]\n---\ncat: nosuch: No such file or directory\nrc=0\n",
        "",
    ),
    (
        "m1_catsort_simple",
        "[]\nrc=0\n",
        "cat: nosuch: No such file or directory\n",
    ),
    (
        "m1_catsort_echoq",
        "[]\nrc=0\n",
        "cat: nosuch: No such file or directory\n",
    ),
    (
        "m1_catsort_bq",
        "cat: nosuch: No such file or directory\n[]\nrc=0\n",
        "",
    ),
    (
        "m1_catsort_forlist",
        "cat: nosuch: No such file or directory\n<z>\nrc=0\n",
        "",
    ),
    ("m1_catsort_ifv", "y\nrc=0\n", ""),
    (
        "m1_catsort_whilecond",
        "cat: nosuch: No such file or directory\nrc=0\n",
        "",
    ),
    ("m1_catsort_nested", "[]\nafter\nrc=0\n", ""),
    (
        "m1_catsort_pipestage",
        "P:cat: nosuch: No such file or directory\nP:[]\nrc=0\n",
        "",
    ),
    ("m1_oe_g21", "err\n[out]\nrc=0\n", ""),
    ("m1_oe_gnull", "[out]\nrc=0\n", ""),
    ("m1_oe_for21", "O:err\nO:[out]\nrc=0\n", ""),
    ("m1_oe_wh21", "err\n[out]\nrc=0\n", ""),
    ("m1_oe_gfile", "[out]\n---\nerr\nrc=0\n", ""),
    ("m1_oe_simple", "[out]\nrc=0\n", "err\n"),
    ("m1_oe_echoq", "[out]\nrc=0\n", "err\n"),
    ("m1_oe_bq", "err\n[out]\nrc=0\n", ""),
    ("m1_oe_forlist", "err\n<out>\n<z>\nrc=0\n", ""),
    ("m1_oe_ifv", "y\nrc=0\n", ""),
    ("m1_oe_whilecond", "err\nin\nerr\nrc=0\n", ""),
    ("m1_oe_nested", "[out]\nafter\nrc=0\n", ""),
    ("m1_oe_pipestage", "P:err\nP:[out]\nrc=0\n", ""),
    (
        "m1_lt_g21",
        "SH: nosuch: No such file or directory\n[]\nrc=0\n",
        "",
    ),
    ("m1_lt_gnull", "[]\nrc=0\n", ""),
    (
        "m1_lt_for21",
        "O:SH: nosuch: No such file or directory\nO:[]\nrc=0\n",
        "",
    ),
    (
        "m1_lt_wh21",
        "SH: nosuch: No such file or directory\n[]\nrc=0\n",
        "",
    ),
    (
        "m1_lt_gfile",
        "[]\n---\nSH: nosuch: No such file or directory\nrc=0\n",
        "",
    ),
    (
        "m1_lt_simple",
        "[]\nrc=0\n",
        "SH: nosuch: No such file or directory\n",
    ),
    (
        "m1_lt_echoq",
        "[]\nrc=0\n",
        "SH: nosuch: No such file or directory\n",
    ),
    (
        "m1_lt_bq",
        "SH: nosuch: No such file or directory\n[]\nrc=0\n",
        "",
    ),
    (
        "m1_lt_forlist",
        "SH: nosuch: No such file or directory\n<z>\nrc=0\n",
        "",
    ),
    ("m1_lt_ifv", "n\nrc=0\n", ""),
    (
        "m1_lt_whilecond",
        "SH: nosuch: No such file or directory\nrc=0\n",
        "",
    ),
    ("m1_lt_nested", "[]\nafter\nrc=0\n", ""),
    (
        "m1_lt_pipestage",
        "P:SH: nosuch: No such file or directory\nP:[]\nrc=0\n",
        "",
    ),
    ("m1_arith", "[1]\n", ""),
];

const BASH_M1B: &[(&str, &str, &str)] = &[
    (
        "m1b_ls_echo21",
        "ls: cannot access 'nosuch': No such file or directory\n<>\nrc=0\n",
        "",
    ),
    (
        "m1b_ls_echopipe",
        "O:ls: cannot access 'nosuch': No such file or directory\nO:<>\nO:z\nrc=0\n",
        "",
    ),
    (
        "m1b_ls_echonull",
        "ls: cannot access 'nosuch': No such file or directory\n<>\nrc=0\n",
        "",
    ),
    (
        "m1b_ls_prefix",
        "ls: cannot access 'nosuch': No such file or directory\n<>\nrc=0\n",
        "",
    ),
    (
        "m1b_envls_echo21",
        "ls: cannot access 'nosuch': No such file or directory\n<>\nrc=0\n",
        "",
    ),
    (
        "m1b_envls_echopipe",
        "O:ls: cannot access 'nosuch': No such file or directory\nO:<>\nO:z\nrc=0\n",
        "",
    ),
    (
        "m1b_envls_echonull",
        "ls: cannot access 'nosuch': No such file or directory\n<>\nrc=0\n",
        "",
    ),
    (
        "m1b_envls_prefix",
        "ls: cannot access 'nosuch': No such file or directory\n<>\nrc=0\n",
        "",
    ),
    (
        "m1b_catsort_echo21",
        "cat: nosuch: No such file or directory\n<>\nrc=0\n",
        "",
    ),
    (
        "m1b_catsort_echopipe",
        "O:cat: nosuch: No such file or directory\nO:<>\nO:z\nrc=0\n",
        "",
    ),
    (
        "m1b_catsort_echonull",
        "cat: nosuch: No such file or directory\n<>\nrc=0\n",
        "",
    ),
    (
        "m1b_catsort_prefix",
        "cat: nosuch: No such file or directory\n<>\nrc=0\n",
        "",
    ),
    ("m1b_oe_echo21", "err\n<out>\nrc=0\n", ""),
    ("m1b_oe_echopipe", "O:err\nO:<out>\nO:z\nrc=0\n", ""),
    ("m1b_oe_echonull", "err\n<out>\nrc=0\n", ""),
    ("m1b_oe_prefix", "err\n<>\nrc=0\n", ""),
    (
        "m1b_lt_echo21",
        "SH: nosuch: No such file or directory\n<>\nrc=0\n",
        "",
    ),
    (
        "m1b_lt_echopipe",
        "O:SH: nosuch: No such file or directory\nO:<>\nO:z\nrc=0\n",
        "",
    ),
    (
        "m1b_lt_echonull",
        "SH: nosuch: No such file or directory\n<>\nrc=0\n",
        "",
    ),
    (
        "m1b_lt_prefix",
        "SH: nosuch: No such file or directory\n<>\nrc=0\n",
        "",
    ),
    (
        "m1b_lswc_echo21",
        "ls: cannot access 'nosuch': No such file or directory\n<0>\nrc=0\n",
        "",
    ),
    (
        "m1b_lswc_echopipe",
        "O:ls: cannot access 'nosuch': No such file or directory\nO:<0>\nO:z\nrc=0\n",
        "",
    ),
    (
        "m1b_lswc_echonull",
        "ls: cannot access 'nosuch': No such file or directory\n<0>\nrc=0\n",
        "",
    ),
    (
        "m1b_lswc_prefix",
        "ls: cannot access 'nosuch': No such file or directory\n<>\nrc=0\n",
        "",
    ),
];
