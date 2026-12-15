//! Round 110c: `ish -b` fixes from the round 109 bash and security reports.
//!
//! - S-M1 (security, agent mode): awk processes the escapes of a `-v` value
//!   (`kk\056der` opens `kk.der`), so the value is judged in every reading a
//!   known awk makes of it; a `NAME=VALUE` operand among the files too.
//!   The command of `eval` and the action of `trap` in a `sh -c` string are
//!   judged as commands of the string.
//! - The `/dev/stdin` family (B-M1..B-M6): a compound redirected from a
//!   quoted `"/dev/stdin"` in a `sh -c` string, `xargs -a /dev/stdin`, a
//!   `trap` action, the shell's own standard input a pipe, `grep` and `sort`
//!   operands, `test` file operators, and `< /dev/stdin` inside a loop fed
//!   by a file, each against bash 5.2 on {pipe, here-string, `<` file, a
//!   script whose own input is a pipe} x {in-process tools, test operators,
//!   programs} x {direct, a group with a second reader, a `while read` loop}.
//! - LOWs: `wc` pads a `/dev/stdin` operand as a pipe's, and `${u:?$v}` with
//!   an empty `$v` says `u: ` as bash 5.2 does.
//!
//! The table is what bash 5.2.37 (Debian, coreutils 9.7, sed 4.9, findutils
//! 4.10, `LC_ALL=C.UTF-8`, `sh` = dash) printed for each script.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ae_r110c_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("w")).expect("scratch work dir");
    std::fs::create_dir_all(dir.join("state")).expect("scratch state dir");
    std::fs::create_dir_all(dir.join("home")).expect("scratch home dir");
    std::fs::write(dir.join("w").join("in.txt"), "l1\nl2\nl3\n").expect("in.txt");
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

/// `ish -b -c script` with `input` on a pipe as its own standard input, as
/// a shell or an agent framework that pipes to it gives it.
fn ish_piped(script: &str, input: &[u8], dir: &Path) -> (String, String, i32) {
    let mut child = base_cmd(dir)
        .args(["-b", "--timeout", "60", "-c", script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run ish");
    let mut w = child.stdin.take().expect("stdin pipe");
    let data = input.to_vec();
    let feeder = std::thread::spawn(move || {
        let _ = w.write_all(&data);
    });
    let out = child.wait_with_output().expect("wait ish");
    let _ = feeder.join();
    finish(out)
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

fn assert_none(bad: Vec<String>) {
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

// ── S-M1: awk's escapes in a `-v` value ─────────────────────────────────────

#[test]
fn sm1_awk_v_value_is_judged_after_awks_escapes() {
    if !have("awk") {
        return;
    }
    let dir = scratch("sm1");
    std::fs::write(dir.join("w").join("a.txt"), "1\n2\n").unwrap();
    std::fs::write(dir.join("w").join("kk.der"), KEY).unwrap();
    let prog = "'BEGIN{while((getline l < f)>0) print l}'";
    let main = "'{while((getline l < f)>0) print l}'";
    // Each names `kk.der` once awk has read its escapes (gawk; mawk and
    // BusyBox keep the backslash of `\.`, a reading judged as well).
    let refused = [
        format!("awk -v f=kk.der {prog}"),
        format!(r"awk -v 'f=kk\056der' {prog}"),
        format!(r"awk -v 'f=kk\x2eder' {prog}"),
        format!(r"awk -v 'f=kk\.der' {prog}"),
        format!(r"awk -v 'f=kk.de\162' {prog}"),
        format!(r"awk -v 'f=kk.der\000x' {prog}"),
        format!(r"awk -vf='kk\56der' {prog}"),
        format!(r"awk --assign='f=kk\056der' {prog}"),
        format!(r"awk --assign 'f=kk\056der' {prog}"),
        // An operand that sets it among the files, also over a `-v`.
        format!(r"awk {main} 'f=kk\056der' a.txt"),
        format!(r"awk -v f=a.txt {main} 'f=kk\056der' a.txt"),
        format!("awk -v f=a.txt {main} f=kk.der a.txt"),
        // ENVIRON is a name made at run time.
        r#"F=kk.der awk 'BEGIN{while((getline l < ENVIRON["F"])>0) print l}'"#.to_string(),
        format!(r#"sh -c "awk -v 'f=kk\\056der' {prog}""#),
    ];
    let bad = in_parallel(&refused, |script| {
        let (_, err, rc) = agent(script, &dir, false);
        if rc != 77 || !err.contains("E_POLICY_DENY") {
            return Some(format!("{script}: rc={rc} {err}"));
        }
        let (out, err, _) = agent(script, &dir, true);
        (!format!("{out}{err}").contains("\"deny\""))
            .then(|| format!("--explain {script}: {out}{err}"))
    });
    assert_none(bad);
    // Another file, escaped or not, asks for approval.
    for script in [
        format!("awk -v f=a.txt {prog}"),
        format!(r"awk -v 'f=a\056txt' {prog}"),
        format!(r"awk -v 'f=a\x2etxt' {prog}"),
    ] {
        let (_, err, rc) = agent(&script, &dir, false);
        assert_eq!(rc, 75, "{script}: {err}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The command `eval` runs and the action of `trap` are commands of a `sh -c`
/// string: a key named there is refused, read with the string's variables
/// (`trap`'s as they are when it runs, at the end).
#[test]
fn sm1_eval_and_trap_commands_are_judged() {
    if !have("sh") || !have("od") {
        return;
    }
    let dir = scratch("sm1t");
    std::fs::write(dir.join("w").join("a.txt"), "1\n").unwrap();
    std::fs::write(dir.join("w").join("kk.der"), KEY).unwrap();
    let refused = [
        r#"sh -c 'trap "od kk.der" EXIT; echo hi'"#,
        r#"sh -c 'f=kk.der; trap '\''od $f'\'' EXIT; echo hi'"#,
        r#"sh -c 'trap '\''od $f'\'' EXIT; f=kk.der'"#,
        r#"sh -c 'f=kk.der; eval '\''od $f'\'''"#,
        r#"sh -c 'eval "od kk.der"'"#,
        r#"sh -c 'trap -- "od kk.der" INT TERM'"#,
    ];
    let bad = in_parallel(&refused, |script| {
        let (_, err, rc) = agent(script, &dir, false);
        (rc != 77 || !err.contains("E_POLICY_DENY")).then(|| format!("{script}: rc={rc} {err}"))
    });
    assert_none(bad);
    for script in [
        r#"sh -c 'tmp=a.txt; trap '\''rm -f "$tmp"'\'' EXIT; echo hi'"#,
        r#"sh -c 'trap - EXIT; echo hi'"#,
        r#"sh -c 'eval "echo hi"'"#,
    ] {
        let (_, err, rc) = agent(script, &dir, false);
        assert_eq!(rc, 75, "{script}: {err}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A list of names read from standard input by one of its names (`xargs -a
/// /dev/stdin`, `tar -T /dev/stdin`, `--files0-from=/dev/stdin`) is the
/// standard input the command line gives, and a command substitution that
/// reads standard input, or a file not there yet, is not known (round 110c:
/// on Windows a program given its input as a file opens it by that name).
#[test]
fn stdin_named_lists_are_judged() {
    if !have("sh") || !have("od") {
        return;
    }
    let dir = scratch("lists");
    std::fs::write(dir.join("w").join("a.txt"), "1\n").unwrap();
    std::fs::write(dir.join("w").join("kk.der"), KEY).unwrap();
    let refused = [
        r#"printf 'kk.der\n' | xargs -a /dev/stdin od"#,
        r#"printf 'kk.der\n' | xargs --arg-file=/dev/fd/0 -I{} od {}"#,
        r#"printf 'kk.der\n' | sh -c 'xargs -a /dev/stdin od'"#,
        r#"printf 'kk.der\n' | tar cf - -T /dev/stdin | od"#,
        r#"printf 'kk.der\n' | tar -cf - --files-from=/dev/fd/0 | od"#,
        r#"printf 'kk.der\0' | env sort --files0-from=- | od"#,
        r#"printf 'kk.der\0' | env sort --files0-from=/dev/stdin | od"#,
    ];
    // The stage that reads the list is refused; the pipeline's status is
    // its last stage's.
    let bad = in_parallel(&refused, |script| {
        let (_, err, rc) = agent(script, &dir, false);
        (!err.contains("E_POLICY_DENY") || !err.contains("private key"))
            .then(|| format!("{script}: rc={rc} {err}"))
    });
    assert_none(bad);
    // Not known: asked for approval (or refused), never allowed unasked.
    for script in [
        r#"printf 'kk.der\n' | sh -c 'f=$(cat /dev/stdin); od $f'"#,
        r#"sh -c 'echo kk.der > l1; od $(cat l1)'"#,
    ] {
        let (_, err, rc) = agent(script, &dir, false);
        assert!(rc == 75 || rc == 77, "{script}: rc={rc} {err}");
    }
    let script = r#"printf 'a.txt\n' | xargs -a /dev/stdin od"#;
    let (_, err, rc) = agent(script, &dir, false);
    assert_eq!(rc, 75, "{script}: {err}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// tar's combined option letters name a list file too: the traditional first
/// word without a dash (`tar cfT - list`) gives each letter that takes an
/// argument the next word in order, and a dash cluster (`-cfT`) is read as GNU
/// tar and bsdtar read it (round 111 S-M1: both reached the approval gate,
/// and approving archived the key the list named).
#[test]
fn tar_combined_letters_name_a_list() {
    if !have("tar") {
        return;
    }
    let dir = scratch("tarT");
    std::fs::write(dir.join("w").join("a.txt"), "1\n").unwrap();
    std::fs::write(dir.join("w").join("kk.der"), KEY).unwrap();
    std::fs::write(dir.join("w").join("list.txt"), "kk.der\n").unwrap();
    std::fs::write(dir.join("w").join("ok.txt"), "a.txt\n").unwrap();
    let refused = [
        "tar cfT - list.txt",
        "tar cTf list.txt -",
        "tar -cfT - list.txt",
        "tar -cTf list.txt -",
        "tar -cTlist.txt -f -",
        "tar -cf - -Tlist.txt",
        "tar cvfT - list.txt",
        "tar -cvf - -T list.txt",
    ];
    let bad = in_parallel(&refused, |script| {
        let (_, err, rc) = agent(script, &dir, false);
        (rc != 77 || !err.contains("E_POLICY_DENY") || !err.contains("private key"))
            .then(|| format!("{script}: rc={rc} {err}"))
    });
    assert_none(bad);
    // A list that names no key goes to the approval gate as before.
    for script in ["tar cfT - ok.txt", "tar -cfT - ok.txt", "tar cf - a.txt"] {
        let (_, err, rc) = agent(script, &dir, false);
        assert_eq!(rc, 75, "{script}: {err}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A `<` file that `/dev/stdin` reopens is the one the redirection opened,
/// after a `cd` too, and one removed since is still read (round 111 B-H1:
/// the path was kept as written and read against the new directory).
#[test]
fn stdin_reopen_survives_cd_and_rm() {
    if cfg!(target_os = "macos") {
        return;
    }
    let dir = scratch("reopen");
    let w = dir.join("w");
    std::fs::create_dir_all(w.join("d").join("sub")).unwrap();
    std::fs::write(w.join("d").join("in.txt"), "other\n").unwrap();
    for (script, want) in [
        ("{ cd d; cat < /dev/stdin; } < in.txt", "l1\nl2\nl3\n"),
        (
            "{ cd d; cat < /dev/stdin; grep -c . /dev/stdin; } < in.txt",
            "l1\nl2\nl3\n3\n",
        ),
        ("{ cd d/sub; wc -l < /dev/stdin; } < in.txt", "3\n"),
        (
            "{ cd d; read x < /dev/stdin; echo \"[$x]\"; } < in.txt",
            "[l1]\n",
        ),
        (
            "while read l; do cd d; tr a-z A-Z < /dev/stdin; cd ..; done < in.txt",
            "L1\nL2\nL3\nL1\nL2\nL3\nL1\nL2\nL3\n",
        ),
    ] {
        let (out, err, rc) = ish(script, &dir);
        assert_eq!((out.as_str(), rc), (want, 0), "{script}: {err}");
    }
    std::fs::write(w.join("gone.txt"), "g1\ng2\n").unwrap();
    let (out, err, rc) = ish("{ rm gone.txt; cat < /dev/stdin; } < gone.txt", &dir);
    assert_eq!((out.as_str(), rc), ("g1\ng2\n", 0), "rm: {err}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A `<` of a device is a character device to `test`, not a pipe (round 111
/// B-H2: `[ -p /dev/stdin ] < /dev/null` was true).
#[test]
fn stdin_from_a_device_is_no_pipe() {
    let dir = scratch("devstdin");
    for (script, want) in [
        ("[ -p /dev/stdin ] < /dev/null && echo p || echo np", "np\n"),
        (
            "{ [ -p /dev/stdin ] && echo p || echo np; } < /dev/null",
            "np\n",
        ),
        ("[ -c /dev/stdin ] < /dev/null && echo c || echo nc", "c\n"),
        ("[ -c /dev/fd/0 ] < /dev/null && echo c || echo nc", "c\n"),
        (
            "echo x | { [ -p /dev/stdin ] && echo p || echo np; }",
            "p\n",
        ),
        ("[ -p /dev/stdin ] < in.txt && echo p || echo np", "np\n"),
        // Round 111 B-M1: the names of standard output and error exist.
        (
            "[ -e /dev/stdout ] && [ -w /dev/stderr ] && [ -e /dev/fd/1 ] && [ -e /dev/fd/2 ] && echo y || echo n",
            "y\n",
        ),
        ("[ -f /dev/stdout ] && echo f || echo nf", "nf\n"),
    ] {
        let (out, err, rc) = ish(script, &dir);
        assert_eq!((out.as_str(), rc), (want, 0), "{script}: {err}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ── The /dev/stdin family against bash 5.2 ──────────────────────────────────

/// The readers of the grid: in-process tools and tests (`i*`, `t*`) and
/// programs (`p*`).
const READERS: &[(&str, &str)] = &[
    ("icat", "cat /dev/stdin"),
    ("ifd", "cat /dev/fd/0"),
    ("igrep", "grep . /dev/stdin"),
    ("igrepH", "grep -H a /dev/stdin in.txt"),
    ("isort", "sort -r /dev/stdin"),
    ("iwc", "wc -l /dev/stdin"),
    ("ihead", "head -n1 /dev/fd/0"),
    ("iredir", "cat < /dev/stdin"),
    ("iredir2", "wc -l < /dev/fd/0"),
    ("tp", "[ -p /dev/stdin ] && echo p || echo np"),
    ("tf", "[ -f /dev/stdin ] && echo f || echo nf"),
    ("ts", "test -s /dev/stdin && echo s || echo ns"),
    (
        "te",
        "[ -e /dev/fd/0 ] && [ -r /dev/stdin ] && echo er || echo no",
    ),
    ("penv", "env cat /dev/stdin"),
    ("psh", "sh -c 'cat /dev/stdin'"),
    ("pshq", r#"sh -c 'cat "/dev/stdin"'"#),
    ("pbashdq", r#"bash -c "cat \"/dev/fd/0\"""#),
    (
        "pwhile",
        r#"sh -c 'while read -r l; do echo "<$l>"; done < "/dev/stdin"'"#,
    ),
    (
        "pgroup",
        r#"bash -c '{ read a; read b; } < "/dev/fd/0"; echo "$a$b"'"#,
    ),
    (
        "pifsq",
        r#"sh -c "if read a; then echo \"\$a\"; fi < '/dev/stdin'""#,
    ),
    ("pxargs", "xargs -a /dev/stdin echo"),
    ("pxargs2", "xargs --arg-file=/dev/fd/0 -n1 echo"),
    ("ptrap", r#"sh -c 'trap "cat /dev/stdin" EXIT; echo t'"#),
    ("peval", r#"sh -c 'eval "cat /dev/stdin"'"#),
    ("ptp", "sh -c '[ -p /dev/stdin ] && echo p || echo np'"),
    ("ptest", "env test -e /dev/stdin && echo e"),
    ("ptimeout", "timeout 5 cat /dev/stdin"),
    ("pawk", r#"awk '{print "<" $0 ">"}' /dev/stdin"#),
    ("psed", "env sed -n p /dev/stdin"),
    ("pnone", "sh -c 'echo /dev/stdin'"),
];

/// The contexts: the reader alone, in a group with a second reader after
/// it, and in a `while read` loop.
const CONTEXTS: &[(&str, &str)] = &[
    ("d", "{R}"),
    ("g", "{ {R}; echo --; cat; }"),
    ("l", r#"while read x; do echo "x=$x"; {R}; done"#),
];

/// A word quoted for `sh`, as Python's `shlex.quote` writes it.
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r#"'"'"'"#))
}

/// The script of one grid case, as the recorded run had it.
fn grid_script(source: &str, reader: &str, context: &str) -> String {
    let body = context.replace("{R}", reader);
    let s = match source {
        "pipe" => format!(r"printf 'a\nb\n' | {body}"),
        "here" => format!("{body} <<< 'a'"),
        "file" => format!("{body} < in.txt"),
        _ => format!(
            r"printf '%s\n' {} > h.sh; printf 'a\nb\n' | sh h.sh",
            sh_quote(&body)
        ),
    };
    format!(
        r#"{{ {s}; echo "rc=$?"; }} 2>&1 | sed -E 's/^(script\.sh: line [0-9]+: |ish: |sh: [0-9]+: |sh: line [0-9]+: |bash: line [0-9]+: |\/usr\/bin\/)//'"#
    )
}

fn grid(source: &str, programs: bool) {
    if !have("sed") {
        return;
    }
    // macOS opens `/dev/stdin` as a copy of the descriptor, sharing a file's
    // offset, where Linux (and this table) reopens the file; its `xargs` has
    // no `-a`, and it has no `timeout`. The `own` rows run `sh h.sh`, which
    // off Windows is the system `sh` with the host's tools: macOS's BSD `wc`
    // pads its count and its `test -s` is true on a pipe that holds data.
    if cfg!(target_os = "macos") && (source == "file" || source == "own" || programs) {
        return;
    }
    let needs: &[&str] = if programs {
        &["env", "sh", "bash", "xargs", "timeout", "awk"]
    } else if source == "own" {
        &["sh"]
    } else {
        &[]
    };
    if needs.iter().any(|p| !have(p)) {
        return;
    }
    let mut cases = Vec::new();
    for (rk, r) in READERS {
        if rk.starts_with('p') != programs {
            continue;
        }
        for (ck, c) in CONTEXTS {
            let id = format!("g_{source}_{rk}_{ck}");
            // The two the table leaves out: a program that reads a line of a
            // pipe by the name `/dev/stdin` takes all of it (documented).
            let Some(want) = BASH_GRID.iter().find(|(k, _)| *k == id).map(|(_, v)| *v) else {
                continue;
            };
            cases.push((id, grid_script(source, r, c), want));
        }
    }
    assert!(!cases.is_empty());
    let bad = in_parallel(&cases, |(id, script, want)| {
        let dir = scratch(id);
        let (out, err, _) = ish(script, &dir);
        let _ = std::fs::remove_dir_all(&dir);
        (out != *want)
            .then(|| format!("{id}: {script}\n  want: {want:?}\n  got : {out:?}\n  err : {err}"))
    });
    assert_none(bad);
}

#[test]
fn grid_pipe_in_process() {
    grid("pipe", false);
}

#[test]
fn grid_pipe_programs() {
    grid("pipe", true);
}

#[test]
fn grid_here_string_in_process() {
    grid("here", false);
}

#[test]
fn grid_here_string_programs() {
    grid("here", true);
}

#[test]
fn grid_file_in_process() {
    grid("file", false);
}

#[test]
fn grid_file_programs() {
    grid("file", true);
}

#[test]
fn grid_own_pipe_in_process() {
    grid("own", false);
}

#[test]
fn grid_own_pipe_programs() {
    grid("own", true);
}

/// B-M6: the shell's own standard input is a pipe (a shell or an agent
/// framework pipes to `ish`): a program that reads it by name gets it, and
/// one that only tests it still sees a pipe.
#[test]
fn bm6_own_stdin_a_pipe() {
    if !have("sh") || !have("env") {
        return;
    }
    let cases: &[(&str, &str)] = &[
        ("sh -c 'cat /dev/stdin'", "a\nb\n"),
        ("env cat /dev/stdin", "a\nb\n"),
        (r#"read x; env cat /dev/fd/0; echo "x=$x""#, "b\nx=a\n"),
        (
            r#"sh -c 'while read -r l; do echo "<$l>"; done < "/dev/stdin"'"#,
            "<a>\n<b>\n",
        ),
        ("sh -c '[ -p /dev/stdin ] && echo p'; cat", "p\na\nb\n"),
        (
            "[ -p /dev/stdin ] && echo p; [ -f /dev/stdin ] || echo nf; cat",
            "p\nnf\na\nb\n",
        ),
        ("grep b /dev/stdin", "b\n"),
    ];
    let indexed: Vec<(usize, &(&str, &str))> = cases.iter().enumerate().collect();
    let bad = in_parallel(&indexed, |(n, (script, want))| {
        let dir = scratch(&format!("bm6_{n}"));
        let (out, err, _) = ish_piped(script, b"a\nb\n", &dir);
        let _ = std::fs::remove_dir_all(&dir);
        (out != *want)
            .then(|| format!("{script}\n  want: {want:?}\n  got : {out:?}\n  err : {err}"))
    });
    assert_none(bad);
}

// ── LOWs ────────────────────────────────────────────────────────────────────

/// A shell message's `ish: ` or `ish: line N: ` prefix, written `SH: ` as
/// the table writes bash's `bash: line N: `.
fn norm(text: &str) -> String {
    match text.find("ish: ") {
        Some(at) => {
            let rest = &text[at + 5..];
            let rest = match rest.strip_prefix("line ").and_then(|r| r.split_once(": ")) {
                Some((n, tail)) if n.chars().all(|c| c.is_ascii_digit()) => tail,
                _ => rest,
            };
            format!("{}SH: {rest}", &text[..at])
        }
        None => text.to_string(),
    }
}

#[test]
fn lows_wc_padding_and_empty_question_message() {
    let cases: &[(&str, &str)] = &[
        (
            r"printf 'b\n' | wc -l /dev/stdin in.txt",
            "      1 /dev/stdin\n      3 in.txt\n      4 total\n",
        ),
        (
            "wc -l /dev/stdin in.txt < in.txt",
            " 3 /dev/stdin\n 3 in.txt\n 6 total\n",
        ),
        (
            r"printf 'b\n' | wc /dev/fd/0 -",
            "      1       1       2 /dev/fd/0\n      0       0       0 -\n      1       1       2 total\n",
        ),
        (r#"v=""; { echo ${u:?$v}; } 2>&1"#, "SH: u: \n"),
        (r#"{ echo ${u:?""}; } 2>&1"#, "SH: u: \n"),
        ("{ echo ${u:?}; } 2>&1", "SH: u: parameter null or not set\n"),
        ("{ echo ${u?}; } 2>&1", "SH: u: parameter not set\n"),
        ("u=; { echo ${u:?''}; } 2>&1", "SH: u: \n"),
        ("cat <<< hs < /dev/stdin", "hs\n"),
        ("cat < in.txt < /dev/stdin", "l1\nl2\nl3\n"),
    ];
    let indexed: Vec<(usize, &(&str, &str))> = cases.iter().enumerate().collect();
    let bad = in_parallel(&indexed, |(n, (script, want))| {
        if cfg!(target_os = "macos") && script.contains("< in.txt") {
            return None;
        }
        let dir = scratch(&format!("lows_{n}"));
        let (out, err, _) = ish(script, &dir);
        let _ = std::fs::remove_dir_all(&dir);
        let got = norm(&format!("{out}{err}"));
        (got != *want).then(|| format!("{script}\n  want: {want:?}\n  got : {got:?}"))
    });
    assert_none(bad);
}

// ── Recorded bash 5.2 output ────────────────────────────────────────────────

/// What bash 5.2 printed for each case of [`grid_script`] (358 of the 360:
/// see [`grid`]).
const BASH_GRID: &[(&str, &str)] = &[
    ("g_pipe_icat_d", "a\nb\nrc=0\n"),
    ("g_pipe_icat_g", "a\nb\n--\nrc=0\n"),
    ("g_pipe_icat_l", "x=a\nb\nrc=0\n"),
    ("g_pipe_ifd_d", "a\nb\nrc=0\n"),
    ("g_pipe_ifd_g", "a\nb\n--\nrc=0\n"),
    ("g_pipe_ifd_l", "x=a\nb\nrc=0\n"),
    ("g_pipe_igrep_d", "a\nb\nrc=0\n"),
    ("g_pipe_igrep_g", "a\nb\n--\nrc=0\n"),
    ("g_pipe_igrep_l", "x=a\nb\nrc=0\n"),
    ("g_pipe_igrepH_d", "/dev/stdin:a\nrc=0\n"),
    ("g_pipe_igrepH_g", "/dev/stdin:a\n--\nrc=0\n"),
    ("g_pipe_igrepH_l", "x=a\nrc=1\n"),
    ("g_pipe_isort_d", "b\na\nrc=0\n"),
    ("g_pipe_isort_g", "b\na\n--\nrc=0\n"),
    ("g_pipe_isort_l", "x=a\nb\nrc=0\n"),
    ("g_pipe_iwc_d", "2 /dev/stdin\nrc=0\n"),
    ("g_pipe_iwc_g", "2 /dev/stdin\n--\nrc=0\n"),
    ("g_pipe_iwc_l", "x=a\n1 /dev/stdin\nrc=0\n"),
    ("g_pipe_ihead_d", "a\nrc=0\n"),
    ("g_pipe_ihead_g", "a\n--\nrc=0\n"),
    ("g_pipe_ihead_l", "x=a\nb\nrc=0\n"),
    ("g_pipe_iredir_d", "a\nb\nrc=0\n"),
    ("g_pipe_iredir_g", "a\nb\n--\nrc=0\n"),
    ("g_pipe_iredir_l", "x=a\nb\nrc=0\n"),
    ("g_pipe_iredir2_d", "2\nrc=0\n"),
    ("g_pipe_iredir2_g", "2\n--\nrc=0\n"),
    ("g_pipe_iredir2_l", "x=a\n1\nrc=0\n"),
    ("g_pipe_tp_d", "p\nrc=0\n"),
    ("g_pipe_tp_g", "p\n--\na\nb\nrc=0\n"),
    ("g_pipe_tp_l", "x=a\np\nx=b\np\nrc=0\n"),
    ("g_pipe_tf_d", "nf\nrc=0\n"),
    ("g_pipe_tf_g", "nf\n--\na\nb\nrc=0\n"),
    ("g_pipe_tf_l", "x=a\nnf\nx=b\nnf\nrc=0\n"),
    ("g_pipe_ts_d", "ns\nrc=0\n"),
    ("g_pipe_ts_g", "ns\n--\na\nb\nrc=0\n"),
    ("g_pipe_ts_l", "x=a\nns\nx=b\nns\nrc=0\n"),
    ("g_pipe_te_d", "er\nrc=0\n"),
    ("g_pipe_te_g", "er\n--\na\nb\nrc=0\n"),
    ("g_pipe_te_l", "x=a\ner\nx=b\ner\nrc=0\n"),
    ("g_pipe_penv_d", "a\nb\nrc=0\n"),
    ("g_pipe_penv_g", "a\nb\n--\nrc=0\n"),
    ("g_pipe_penv_l", "x=a\nb\nrc=0\n"),
    ("g_pipe_psh_d", "a\nb\nrc=0\n"),
    ("g_pipe_psh_g", "a\nb\n--\nrc=0\n"),
    ("g_pipe_psh_l", "x=a\nb\nrc=0\n"),
    ("g_pipe_pshq_d", "a\nb\nrc=0\n"),
    ("g_pipe_pshq_g", "a\nb\n--\nrc=0\n"),
    ("g_pipe_pshq_l", "x=a\nb\nrc=0\n"),
    ("g_pipe_pbashdq_d", "a\nb\nrc=0\n"),
    ("g_pipe_pbashdq_g", "a\nb\n--\nrc=0\n"),
    ("g_pipe_pbashdq_l", "x=a\nb\nrc=0\n"),
    ("g_pipe_pwhile_d", "<a>\n<b>\nrc=0\n"),
    ("g_pipe_pwhile_g", "<a>\n<b>\n--\nrc=0\n"),
    ("g_pipe_pwhile_l", "x=a\n<b>\nrc=0\n"),
    ("g_pipe_pgroup_d", "ab\nrc=0\n"),
    ("g_pipe_pgroup_g", "ab\n--\nrc=0\n"),
    ("g_pipe_pgroup_l", "x=a\nb\nrc=0\n"),
    ("g_pipe_pifsq_d", "a\nrc=0\n"),
    ("g_pipe_pifsq_l", "x=a\nb\nrc=0\n"),
    ("g_pipe_pxargs_d", "a b\nrc=0\n"),
    ("g_pipe_pxargs_g", "a b\n--\nrc=0\n"),
    ("g_pipe_pxargs_l", "x=a\nb\nrc=0\n"),
    ("g_pipe_pxargs2_d", "a\nb\nrc=0\n"),
    ("g_pipe_pxargs2_g", "a\nb\n--\nrc=0\n"),
    ("g_pipe_pxargs2_l", "x=a\nb\nrc=0\n"),
    ("g_pipe_ptrap_d", "t\na\nb\nrc=0\n"),
    ("g_pipe_ptrap_g", "t\na\nb\n--\nrc=0\n"),
    ("g_pipe_ptrap_l", "x=a\nt\nb\nrc=0\n"),
    ("g_pipe_peval_d", "a\nb\nrc=0\n"),
    ("g_pipe_peval_g", "a\nb\n--\nrc=0\n"),
    ("g_pipe_peval_l", "x=a\nb\nrc=0\n"),
    ("g_pipe_ptp_d", "p\nrc=0\n"),
    ("g_pipe_ptp_g", "p\n--\na\nb\nrc=0\n"),
    ("g_pipe_ptp_l", "x=a\np\nx=b\np\nrc=0\n"),
    ("g_pipe_ptest_d", "e\nrc=0\n"),
    ("g_pipe_ptest_g", "e\n--\na\nb\nrc=0\n"),
    ("g_pipe_ptest_l", "x=a\ne\nx=b\ne\nrc=0\n"),
    ("g_pipe_ptimeout_d", "a\nb\nrc=0\n"),
    ("g_pipe_ptimeout_g", "a\nb\n--\nrc=0\n"),
    ("g_pipe_ptimeout_l", "x=a\nb\nrc=0\n"),
    ("g_pipe_pawk_d", "<a>\n<b>\nrc=0\n"),
    ("g_pipe_pawk_g", "<a>\n<b>\n--\nrc=0\n"),
    ("g_pipe_pawk_l", "x=a\n<b>\nrc=0\n"),
    ("g_pipe_psed_d", "a\nb\nrc=0\n"),
    ("g_pipe_psed_g", "a\nb\n--\nrc=0\n"),
    ("g_pipe_psed_l", "x=a\nb\nrc=0\n"),
    ("g_pipe_pnone_d", "/dev/stdin\nrc=0\n"),
    ("g_pipe_pnone_g", "/dev/stdin\n--\na\nb\nrc=0\n"),
    ("g_pipe_pnone_l", "x=a\n/dev/stdin\nx=b\n/dev/stdin\nrc=0\n"),
    ("g_here_icat_d", "a\nrc=0\n"),
    ("g_here_icat_g", "a\n--\nrc=0\n"),
    ("g_here_icat_l", "x=a\nrc=0\n"),
    ("g_here_ifd_d", "a\nrc=0\n"),
    ("g_here_ifd_g", "a\n--\nrc=0\n"),
    ("g_here_ifd_l", "x=a\nrc=0\n"),
    ("g_here_igrep_d", "a\nrc=0\n"),
    ("g_here_igrep_g", "a\n--\nrc=0\n"),
    ("g_here_igrep_l", "x=a\nrc=1\n"),
    ("g_here_igrepH_d", "/dev/stdin:a\nrc=0\n"),
    ("g_here_igrepH_g", "/dev/stdin:a\n--\nrc=0\n"),
    ("g_here_igrepH_l", "x=a\nrc=1\n"),
    ("g_here_isort_d", "a\nrc=0\n"),
    ("g_here_isort_g", "a\n--\nrc=0\n"),
    ("g_here_isort_l", "x=a\nrc=0\n"),
    ("g_here_iwc_d", "1 /dev/stdin\nrc=0\n"),
    ("g_here_iwc_g", "1 /dev/stdin\n--\nrc=0\n"),
    ("g_here_iwc_l", "x=a\n0 /dev/stdin\nrc=0\n"),
    ("g_here_ihead_d", "a\nrc=0\n"),
    ("g_here_ihead_g", "a\n--\nrc=0\n"),
    ("g_here_ihead_l", "x=a\nrc=0\n"),
    ("g_here_iredir_d", "a\nrc=0\n"),
    ("g_here_iredir_g", "a\n--\nrc=0\n"),
    ("g_here_iredir_l", "x=a\nrc=0\n"),
    ("g_here_iredir2_d", "1\nrc=0\n"),
    ("g_here_iredir2_g", "1\n--\nrc=0\n"),
    ("g_here_iredir2_l", "x=a\n0\nrc=0\n"),
    ("g_here_tp_d", "np\nrc=0\n"),
    ("g_here_tp_g", "p\n--\na\nrc=0\n"),
    ("g_here_tp_l", "x=a\np\nrc=0\n"),
    ("g_here_tf_d", "nf\nrc=0\n"),
    ("g_here_tf_g", "nf\n--\na\nrc=0\n"),
    ("g_here_tf_l", "x=a\nnf\nrc=0\n"),
    ("g_here_ts_d", "ns\nrc=0\n"),
    ("g_here_ts_g", "ns\n--\na\nrc=0\n"),
    ("g_here_ts_l", "x=a\nns\nrc=0\n"),
    ("g_here_te_d", "er\nrc=0\n"),
    ("g_here_te_g", "er\n--\na\nrc=0\n"),
    ("g_here_te_l", "x=a\ner\nrc=0\n"),
    ("g_here_penv_d", "a\nrc=0\n"),
    ("g_here_penv_g", "a\n--\nrc=0\n"),
    ("g_here_penv_l", "x=a\nrc=0\n"),
    ("g_here_psh_d", "a\nrc=0\n"),
    ("g_here_psh_g", "a\n--\nrc=0\n"),
    ("g_here_psh_l", "x=a\nrc=0\n"),
    ("g_here_pshq_d", "a\nrc=0\n"),
    ("g_here_pshq_g", "a\n--\nrc=0\n"),
    ("g_here_pshq_l", "x=a\nrc=0\n"),
    ("g_here_pbashdq_d", "a\nrc=0\n"),
    ("g_here_pbashdq_g", "a\n--\nrc=0\n"),
    ("g_here_pbashdq_l", "x=a\nrc=0\n"),
    ("g_here_pwhile_d", "<a>\nrc=0\n"),
    ("g_here_pwhile_g", "<a>\n--\nrc=0\n"),
    ("g_here_pwhile_l", "x=a\nrc=0\n"),
    ("g_here_pgroup_d", "a\nrc=0\n"),
    ("g_here_pgroup_g", "a\n--\nrc=0\n"),
    ("g_here_pgroup_l", "x=a\n\nrc=0\n"),
    ("g_here_pifsq_d", "a\nrc=0\n"),
    ("g_here_pifsq_g", "a\n--\nrc=0\n"),
    ("g_here_pifsq_l", "x=a\nrc=0\n"),
    ("g_here_pxargs_d", "a\nrc=0\n"),
    ("g_here_pxargs_g", "a\n--\nrc=0\n"),
    ("g_here_pxargs_l", "x=a\n\nrc=0\n"),
    ("g_here_pxargs2_d", "a\nrc=0\n"),
    ("g_here_pxargs2_g", "a\n--\nrc=0\n"),
    ("g_here_pxargs2_l", "x=a\n\nrc=0\n"),
    ("g_here_ptrap_d", "t\na\nrc=0\n"),
    ("g_here_ptrap_g", "t\na\n--\nrc=0\n"),
    ("g_here_ptrap_l", "x=a\nt\nrc=0\n"),
    ("g_here_peval_d", "a\nrc=0\n"),
    ("g_here_peval_g", "a\n--\nrc=0\n"),
    ("g_here_peval_l", "x=a\nrc=0\n"),
    ("g_here_ptp_d", "p\nrc=0\n"),
    ("g_here_ptp_g", "p\n--\na\nrc=0\n"),
    ("g_here_ptp_l", "x=a\np\nrc=0\n"),
    ("g_here_ptest_d", "e\nrc=0\n"),
    ("g_here_ptest_g", "e\n--\na\nrc=0\n"),
    ("g_here_ptest_l", "x=a\ne\nrc=0\n"),
    ("g_here_ptimeout_d", "a\nrc=0\n"),
    ("g_here_ptimeout_g", "a\n--\nrc=0\n"),
    ("g_here_ptimeout_l", "x=a\nrc=0\n"),
    ("g_here_pawk_d", "<a>\nrc=0\n"),
    ("g_here_pawk_g", "<a>\n--\nrc=0\n"),
    ("g_here_pawk_l", "x=a\nrc=0\n"),
    ("g_here_psed_d", "a\nrc=0\n"),
    ("g_here_psed_g", "a\n--\nrc=0\n"),
    ("g_here_psed_l", "x=a\nrc=0\n"),
    ("g_here_pnone_d", "/dev/stdin\nrc=0\n"),
    ("g_here_pnone_g", "/dev/stdin\n--\na\nrc=0\n"),
    ("g_here_pnone_l", "x=a\n/dev/stdin\nrc=0\n"),
    ("g_file_icat_d", "l1\nl2\nl3\nrc=0\n"),
    ("g_file_icat_g", "l1\nl2\nl3\n--\nl1\nl2\nl3\nrc=0\n"),
    (
        "g_file_icat_l",
        "x=l1\nl1\nl2\nl3\nx=l2\nl1\nl2\nl3\nx=l3\nl1\nl2\nl3\nrc=0\n",
    ),
    ("g_file_ifd_d", "l1\nl2\nl3\nrc=0\n"),
    ("g_file_ifd_g", "l1\nl2\nl3\n--\nl1\nl2\nl3\nrc=0\n"),
    (
        "g_file_ifd_l",
        "x=l1\nl1\nl2\nl3\nx=l2\nl1\nl2\nl3\nx=l3\nl1\nl2\nl3\nrc=0\n",
    ),
    ("g_file_igrep_d", "l1\nl2\nl3\nrc=0\n"),
    ("g_file_igrep_g", "l1\nl2\nl3\n--\nl1\nl2\nl3\nrc=0\n"),
    (
        "g_file_igrep_l",
        "x=l1\nl1\nl2\nl3\nx=l2\nl1\nl2\nl3\nx=l3\nl1\nl2\nl3\nrc=0\n",
    ),
    ("g_file_igrepH_d", "rc=1\n"),
    ("g_file_igrepH_g", "--\nl1\nl2\nl3\nrc=0\n"),
    ("g_file_igrepH_l", "x=l1\nx=l2\nx=l3\nrc=1\n"),
    ("g_file_isort_d", "l3\nl2\nl1\nrc=0\n"),
    ("g_file_isort_g", "l3\nl2\nl1\n--\nl1\nl2\nl3\nrc=0\n"),
    (
        "g_file_isort_l",
        "x=l1\nl3\nl2\nl1\nx=l2\nl3\nl2\nl1\nx=l3\nl3\nl2\nl1\nrc=0\n",
    ),
    ("g_file_iwc_d", "3 /dev/stdin\nrc=0\n"),
    ("g_file_iwc_g", "3 /dev/stdin\n--\nl1\nl2\nl3\nrc=0\n"),
    (
        "g_file_iwc_l",
        "x=l1\n3 /dev/stdin\nx=l2\n3 /dev/stdin\nx=l3\n3 /dev/stdin\nrc=0\n",
    ),
    ("g_file_ihead_d", "l1\nrc=0\n"),
    ("g_file_ihead_g", "l1\n--\nl1\nl2\nl3\nrc=0\n"),
    ("g_file_ihead_l", "x=l1\nl1\nx=l2\nl1\nx=l3\nl1\nrc=0\n"),
    ("g_file_iredir_d", "l1\nl2\nl3\nrc=0\n"),
    ("g_file_iredir_g", "l1\nl2\nl3\n--\nl1\nl2\nl3\nrc=0\n"),
    (
        "g_file_iredir_l",
        "x=l1\nl1\nl2\nl3\nx=l2\nl1\nl2\nl3\nx=l3\nl1\nl2\nl3\nrc=0\n",
    ),
    ("g_file_iredir2_d", "3\nrc=0\n"),
    ("g_file_iredir2_g", "3\n--\nl1\nl2\nl3\nrc=0\n"),
    ("g_file_iredir2_l", "x=l1\n3\nx=l2\n3\nx=l3\n3\nrc=0\n"),
    ("g_file_tp_d", "np\nrc=0\n"),
    ("g_file_tp_g", "np\n--\nl1\nl2\nl3\nrc=0\n"),
    ("g_file_tp_l", "x=l1\nnp\nx=l2\nnp\nx=l3\nnp\nrc=0\n"),
    ("g_file_tf_d", "nf\nrc=0\n"),
    ("g_file_tf_g", "f\n--\nl1\nl2\nl3\nrc=0\n"),
    ("g_file_tf_l", "x=l1\nf\nx=l2\nf\nx=l3\nf\nrc=0\n"),
    ("g_file_ts_d", "ns\nrc=0\n"),
    ("g_file_ts_g", "s\n--\nl1\nl2\nl3\nrc=0\n"),
    ("g_file_ts_l", "x=l1\ns\nx=l2\ns\nx=l3\ns\nrc=0\n"),
    ("g_file_te_d", "er\nrc=0\n"),
    ("g_file_te_g", "er\n--\nl1\nl2\nl3\nrc=0\n"),
    ("g_file_te_l", "x=l1\ner\nx=l2\ner\nx=l3\ner\nrc=0\n"),
    ("g_file_penv_d", "l1\nl2\nl3\nrc=0\n"),
    ("g_file_penv_g", "l1\nl2\nl3\n--\nl1\nl2\nl3\nrc=0\n"),
    (
        "g_file_penv_l",
        "x=l1\nl1\nl2\nl3\nx=l2\nl1\nl2\nl3\nx=l3\nl1\nl2\nl3\nrc=0\n",
    ),
    ("g_file_psh_d", "l1\nl2\nl3\nrc=0\n"),
    ("g_file_psh_g", "l1\nl2\nl3\n--\nl1\nl2\nl3\nrc=0\n"),
    (
        "g_file_psh_l",
        "x=l1\nl1\nl2\nl3\nx=l2\nl1\nl2\nl3\nx=l3\nl1\nl2\nl3\nrc=0\n",
    ),
    ("g_file_pshq_d", "l1\nl2\nl3\nrc=0\n"),
    ("g_file_pshq_g", "l1\nl2\nl3\n--\nl1\nl2\nl3\nrc=0\n"),
    (
        "g_file_pshq_l",
        "x=l1\nl1\nl2\nl3\nx=l2\nl1\nl2\nl3\nx=l3\nl1\nl2\nl3\nrc=0\n",
    ),
    ("g_file_pbashdq_d", "l1\nl2\nl3\nrc=0\n"),
    ("g_file_pbashdq_g", "l1\nl2\nl3\n--\nl1\nl2\nl3\nrc=0\n"),
    (
        "g_file_pbashdq_l",
        "x=l1\nl1\nl2\nl3\nx=l2\nl1\nl2\nl3\nx=l3\nl1\nl2\nl3\nrc=0\n",
    ),
    ("g_file_pwhile_d", "<l1>\n<l2>\n<l3>\nrc=0\n"),
    (
        "g_file_pwhile_g",
        "<l1>\n<l2>\n<l3>\n--\nl1\nl2\nl3\nrc=0\n",
    ),
    (
        "g_file_pwhile_l",
        "x=l1\n<l1>\n<l2>\n<l3>\nx=l2\n<l1>\n<l2>\n<l3>\nx=l3\n<l1>\n<l2>\n<l3>\nrc=0\n",
    ),
    ("g_file_pgroup_d", "l1l2\nrc=0\n"),
    ("g_file_pgroup_g", "l1l2\n--\nl1\nl2\nl3\nrc=0\n"),
    (
        "g_file_pgroup_l",
        "x=l1\nl1l2\nx=l2\nl1l2\nx=l3\nl1l2\nrc=0\n",
    ),
    ("g_file_pifsq_d", "l1\nrc=0\n"),
    ("g_file_pifsq_g", "l1\n--\nl1\nl2\nl3\nrc=0\n"),
    ("g_file_pifsq_l", "x=l1\nl1\nx=l2\nl1\nx=l3\nl1\nrc=0\n"),
    ("g_file_pxargs_d", "l1 l2 l3\nrc=0\n"),
    ("g_file_pxargs_g", "l1 l2 l3\n--\nl1\nl2\nl3\nrc=0\n"),
    (
        "g_file_pxargs_l",
        "x=l1\nl1 l2 l3\nx=l2\nl1 l2 l3\nx=l3\nl1 l2 l3\nrc=0\n",
    ),
    ("g_file_pxargs2_d", "l1\nl2\nl3\nrc=0\n"),
    ("g_file_pxargs2_g", "l1\nl2\nl3\n--\nl1\nl2\nl3\nrc=0\n"),
    (
        "g_file_pxargs2_l",
        "x=l1\nl1\nl2\nl3\nx=l2\nl1\nl2\nl3\nx=l3\nl1\nl2\nl3\nrc=0\n",
    ),
    ("g_file_ptrap_d", "t\nl1\nl2\nl3\nrc=0\n"),
    ("g_file_ptrap_g", "t\nl1\nl2\nl3\n--\nl1\nl2\nl3\nrc=0\n"),
    (
        "g_file_ptrap_l",
        "x=l1\nt\nl1\nl2\nl3\nx=l2\nt\nl1\nl2\nl3\nx=l3\nt\nl1\nl2\nl3\nrc=0\n",
    ),
    ("g_file_peval_d", "l1\nl2\nl3\nrc=0\n"),
    ("g_file_peval_g", "l1\nl2\nl3\n--\nl1\nl2\nl3\nrc=0\n"),
    (
        "g_file_peval_l",
        "x=l1\nl1\nl2\nl3\nx=l2\nl1\nl2\nl3\nx=l3\nl1\nl2\nl3\nrc=0\n",
    ),
    ("g_file_ptp_d", "np\nrc=0\n"),
    ("g_file_ptp_g", "np\n--\nl1\nl2\nl3\nrc=0\n"),
    ("g_file_ptp_l", "x=l1\nnp\nx=l2\nnp\nx=l3\nnp\nrc=0\n"),
    ("g_file_ptest_d", "e\nrc=0\n"),
    ("g_file_ptest_g", "e\n--\nl1\nl2\nl3\nrc=0\n"),
    ("g_file_ptest_l", "x=l1\ne\nx=l2\ne\nx=l3\ne\nrc=0\n"),
    ("g_file_ptimeout_d", "l1\nl2\nl3\nrc=0\n"),
    ("g_file_ptimeout_g", "l1\nl2\nl3\n--\nl1\nl2\nl3\nrc=0\n"),
    (
        "g_file_ptimeout_l",
        "x=l1\nl1\nl2\nl3\nx=l2\nl1\nl2\nl3\nx=l3\nl1\nl2\nl3\nrc=0\n",
    ),
    ("g_file_pawk_d", "<l1>\n<l2>\n<l3>\nrc=0\n"),
    ("g_file_pawk_g", "<l1>\n<l2>\n<l3>\n--\nrc=0\n"),
    ("g_file_pawk_l", "x=l1\n<l2>\n<l3>\nrc=0\n"),
    ("g_file_psed_d", "l1\nl2\nl3\nrc=0\n"),
    ("g_file_psed_g", "l1\nl2\nl3\n--\nl1\nl2\nl3\nrc=0\n"),
    (
        "g_file_psed_l",
        "x=l1\nl1\nl2\nl3\nx=l2\nl1\nl2\nl3\nx=l3\nl1\nl2\nl3\nrc=0\n",
    ),
    ("g_file_pnone_d", "/dev/stdin\nrc=0\n"),
    ("g_file_pnone_g", "/dev/stdin\n--\nl1\nl2\nl3\nrc=0\n"),
    (
        "g_file_pnone_l",
        "x=l1\n/dev/stdin\nx=l2\n/dev/stdin\nx=l3\n/dev/stdin\nrc=0\n",
    ),
    ("g_own_icat_d", "a\nb\nrc=0\n"),
    ("g_own_icat_g", "a\nb\n--\nrc=0\n"),
    ("g_own_icat_l", "x=a\nb\nrc=0\n"),
    ("g_own_ifd_d", "a\nb\nrc=0\n"),
    ("g_own_ifd_g", "a\nb\n--\nrc=0\n"),
    ("g_own_ifd_l", "x=a\nb\nrc=0\n"),
    ("g_own_igrep_d", "a\nb\nrc=0\n"),
    ("g_own_igrep_g", "a\nb\n--\nrc=0\n"),
    ("g_own_igrep_l", "x=a\nb\nrc=0\n"),
    ("g_own_igrepH_d", "/dev/stdin:a\nrc=0\n"),
    ("g_own_igrepH_g", "/dev/stdin:a\n--\nrc=0\n"),
    ("g_own_igrepH_l", "x=a\nrc=1\n"),
    ("g_own_isort_d", "b\na\nrc=0\n"),
    ("g_own_isort_g", "b\na\n--\nrc=0\n"),
    ("g_own_isort_l", "x=a\nb\nrc=0\n"),
    ("g_own_iwc_d", "2 /dev/stdin\nrc=0\n"),
    ("g_own_iwc_g", "2 /dev/stdin\n--\nrc=0\n"),
    ("g_own_iwc_l", "x=a\n1 /dev/stdin\nrc=0\n"),
    ("g_own_ihead_d", "a\nrc=0\n"),
    ("g_own_ihead_g", "a\n--\nrc=0\n"),
    ("g_own_ihead_l", "x=a\nb\nrc=0\n"),
    ("g_own_iredir_d", "a\nb\nrc=0\n"),
    ("g_own_iredir_g", "a\nb\n--\nrc=0\n"),
    ("g_own_iredir_l", "x=a\nb\nrc=0\n"),
    ("g_own_iredir2_d", "2\nrc=0\n"),
    ("g_own_iredir2_g", "2\n--\nrc=0\n"),
    ("g_own_iredir2_l", "x=a\n1\nrc=0\n"),
    ("g_own_tp_d", "p\nrc=0\n"),
    ("g_own_tp_g", "p\n--\na\nb\nrc=0\n"),
    ("g_own_tp_l", "x=a\np\nx=b\np\nrc=0\n"),
    ("g_own_tf_d", "nf\nrc=0\n"),
    ("g_own_tf_g", "nf\n--\na\nb\nrc=0\n"),
    ("g_own_tf_l", "x=a\nnf\nx=b\nnf\nrc=0\n"),
    ("g_own_ts_d", "ns\nrc=0\n"),
    ("g_own_ts_g", "ns\n--\na\nb\nrc=0\n"),
    ("g_own_ts_l", "x=a\nns\nx=b\nns\nrc=0\n"),
    ("g_own_te_d", "er\nrc=0\n"),
    ("g_own_te_g", "er\n--\na\nb\nrc=0\n"),
    ("g_own_te_l", "x=a\ner\nx=b\ner\nrc=0\n"),
    ("g_own_penv_d", "a\nb\nrc=0\n"),
    ("g_own_penv_g", "a\nb\n--\nrc=0\n"),
    ("g_own_penv_l", "x=a\nb\nrc=0\n"),
    ("g_own_psh_d", "a\nb\nrc=0\n"),
    ("g_own_psh_g", "a\nb\n--\nrc=0\n"),
    ("g_own_psh_l", "x=a\nb\nrc=0\n"),
    ("g_own_pshq_d", "a\nb\nrc=0\n"),
    ("g_own_pshq_g", "a\nb\n--\nrc=0\n"),
    ("g_own_pshq_l", "x=a\nb\nrc=0\n"),
    ("g_own_pbashdq_d", "a\nb\nrc=0\n"),
    ("g_own_pbashdq_g", "a\nb\n--\nrc=0\n"),
    ("g_own_pbashdq_l", "x=a\nb\nrc=0\n"),
    ("g_own_pwhile_d", "<a>\n<b>\nrc=0\n"),
    ("g_own_pwhile_g", "<a>\n<b>\n--\nrc=0\n"),
    ("g_own_pwhile_l", "x=a\n<b>\nrc=0\n"),
    ("g_own_pgroup_d", "ab\nrc=0\n"),
    ("g_own_pgroup_g", "ab\n--\nrc=0\n"),
    ("g_own_pgroup_l", "x=a\nb\nrc=0\n"),
    ("g_own_pifsq_d", "a\nrc=0\n"),
    ("g_own_pifsq_l", "x=a\nb\nrc=0\n"),
    ("g_own_pxargs_d", "a b\nrc=0\n"),
    ("g_own_pxargs_g", "a b\n--\nrc=0\n"),
    ("g_own_pxargs_l", "x=a\nb\nrc=0\n"),
    ("g_own_pxargs2_d", "a\nb\nrc=0\n"),
    ("g_own_pxargs2_g", "a\nb\n--\nrc=0\n"),
    ("g_own_pxargs2_l", "x=a\nb\nrc=0\n"),
    ("g_own_ptrap_d", "t\na\nb\nrc=0\n"),
    ("g_own_ptrap_g", "t\na\nb\n--\nrc=0\n"),
    ("g_own_ptrap_l", "x=a\nt\nb\nrc=0\n"),
    ("g_own_peval_d", "a\nb\nrc=0\n"),
    ("g_own_peval_g", "a\nb\n--\nrc=0\n"),
    ("g_own_peval_l", "x=a\nb\nrc=0\n"),
    ("g_own_ptp_d", "p\nrc=0\n"),
    ("g_own_ptp_g", "p\n--\na\nb\nrc=0\n"),
    ("g_own_ptp_l", "x=a\np\nx=b\np\nrc=0\n"),
    ("g_own_ptest_d", "e\nrc=0\n"),
    ("g_own_ptest_g", "e\n--\na\nb\nrc=0\n"),
    ("g_own_ptest_l", "x=a\ne\nx=b\ne\nrc=0\n"),
    ("g_own_ptimeout_d", "a\nb\nrc=0\n"),
    ("g_own_ptimeout_g", "a\nb\n--\nrc=0\n"),
    ("g_own_ptimeout_l", "x=a\nb\nrc=0\n"),
    ("g_own_pawk_d", "<a>\n<b>\nrc=0\n"),
    ("g_own_pawk_g", "<a>\n<b>\n--\nrc=0\n"),
    ("g_own_pawk_l", "x=a\n<b>\nrc=0\n"),
    ("g_own_psed_d", "a\nb\nrc=0\n"),
    ("g_own_psed_g", "a\nb\n--\nrc=0\n"),
    ("g_own_psed_l", "x=a\nb\nrc=0\n"),
    ("g_own_pnone_d", "/dev/stdin\nrc=0\n"),
    ("g_own_pnone_g", "/dev/stdin\n--\na\nb\nrc=0\n"),
    ("g_own_pnone_l", "x=a\n/dev/stdin\nx=b\n/dev/stdin\nrc=0\n"),
];
