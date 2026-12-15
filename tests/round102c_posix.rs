//! Round 102c: `ish -b` fixes from the round 101 security and bash reports.
//!
//! - S-M4: the file names a command line composes are judged and bound as
//!   the words the program gets: from the directory a wrapper runs it in
//!   (`env -C sub od ../k`), with `xargs -I` filled from its known input,
//!   through `sh -c` with its variables expanded, from list files (`tar
//!   -T`), and `file:` URLs as local paths.
//! - S-L5: `--explain -b` says `deny` for those forms and for a variable or
//!   an `xargs` input it can see.
//! - S-L6: a child script cannot read the operator's approvals.
//! - B-M1: a `< file` given to a program is a file in human mode too.
//! - B-M2: `prog >f 2>>f` writes as bash does, every time.
//! - LOWs: `grep -m N >/dev/null`, GNU's quoting of names in messages,
//!   `printf`'s complaints in order, an empty `*` width.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ae_r102c_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("w").join("sub")).expect("scratch work dir");
    std::fs::create_dir_all(dir.join("state")).expect("scratch state dir");
    dir
}

fn base_cmd(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ish"));
    cmd.current_dir(dir.join("w"))
        .env("NO_COLOR", "1")
        .env("LC_ALL", "C.UTF-8")
        .env("IRONSHELL_SESSION_DIR", dir.join("state"))
        .env("IRONSHELL_MEMORY_LIMIT_MB", "1024")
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

fn agent_args(cmd: &mut Command, dir: &Path) {
    cmd.arg("--agent")
        .arg("--workspace")
        .arg(dir.join("w"))
        .args(["--timeout", "30"])
        .env("IRONSHELL_ALLOW_SH", "")
        .env_remove("IRONSHELL_REDACT")
        .env_remove("IRONSHELL_SECRETS")
        .env_remove("IRONSHELL_POLICY");
}

fn finish(out: std::process::Output) -> (String, String, i32) {
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.code().unwrap_or(-1),
    )
}

fn ish(script: &str, dir: &Path) -> (String, String, i32) {
    finish(
        base_cmd(dir)
            .args(["-b", "--timeout", "30", "-c", script])
            .stdin(Stdio::null())
            .output()
            .expect("run ish"),
    )
}

fn agent(script: &str, dir: &Path, approve: &str) -> (String, String, i32) {
    let mut cmd = base_cmd(dir);
    agent_args(&mut cmd, dir);
    cmd.args(["-b", "-c", script]).stdin(Stdio::null());
    if !approve.is_empty() {
        cmd.env("IRONSHELL_APPROVE", approve);
    }
    finish(cmd.output().expect("run ish --agent"))
}

fn explain(script: &str, dir: &Path) -> String {
    let mut cmd = base_cmd(dir);
    agent_args(&mut cmd, dir);
    let (out, err, _) = finish(
        cmd.args(["--explain", "-b", "-c", script])
            .stdin(Stdio::null())
            .output()
            .expect("run ish --explain"),
    );
    format!("{out}{err}")
}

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

fn have(program: &str) -> bool {
    let dir = scratch(&format!("have_{program}"));
    let (out, _, _) = ish(&format!("command -v {program}"), &dir);
    let _ = std::fs::remove_dir_all(&dir);
    !out.is_empty()
}

/// Each script prints what is wanted (any status).
fn check(tag: &str, cases: &[(&str, &str)]) {
    let mut bad = Vec::new();
    for (n, (script, want)) in cases.iter().enumerate() {
        let dir = scratch(&format!("{tag}_{n}"));
        let (out, err, rc) = ish(script, &dir);
        if out != *want {
            bad.push(format!(
                "case {n}: {script}\n  want: {want:?}\n  got : {out:?} rc={rc}\n  err : {err}"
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

/// `check` on each item, a few at a time; the failures it reports.
fn in_parallel<T: Sync>(items: &[T], check: impl Fn(&T) -> Option<String> + Sync) -> Vec<String> {
    let mut bad = Vec::new();
    for chunk in items.chunks(6) {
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

/// A PEM private key with a body, which agent mode never lets a program read.
const KEY: &str = concat!(
    "-----BEGIN PRIV",
    "ATE KEY-----\n\
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj\n\
MzEfYyjiWA4R4/M2bS1GB4t7NXp98C3SC6dVMvDuictGeurT8jNbvJZHtCSuYEvu\n\
-----END PRIV",
    "ATE KEY-----\n"
);

/// `file:///...` of a path in the work directory, with `/` separators.
fn file_url(dir: &Path, name: &str) -> String {
    let p = dir
        .join("w")
        .join(name)
        .to_string_lossy()
        .replace('\\', "/");
    if p.starts_with('/') {
        format!("file://{p}")
    } else {
        format!("file:///{p}")
    }
}

// ── S-M4: composed file names are judged and bound ──────────────────────────

#[test]
fn sm4_a_key_named_by_a_composed_word_is_refused() {
    let dir = scratch("sm4k");
    let work = dir.join("w");
    std::fs::write(work.join("kk.pem"), KEY).unwrap();
    std::fs::write(work.join("list"), "kk.pem\n").unwrap();
    let mut scripts: Vec<String> = Vec::new();
    if have("od") && have("env") {
        scripts.extend(
            [
                "env -C sub od -c ../kk.pem",
                "env --chdir=sub od -c ../kk.pem",
                "env -C sub -- od -c ../kk.pem",
                "env -C sub env od -c ../kk.pem",
                "env -S '-C sub od -c ../kk.pem'",
                "od -c \"$PWD/kk.pem\"",
                "x=kk.pem; od -c $x",
                "x=kk; od -c \"$x.pem\"",
            ]
            .map(String::from),
        );
        let url = file_url(&dir, "kk.pem");
        scripts.push(format!("od -c {url}"));
        scripts.push(format!("od -c {}", url.replacen("file:", "FILE:", 1)));
        scripts.push(format!("od -c {}", url.replace("kk.pem", "k%6B.pem")));
        if have("xargs") {
            scripts.extend(
                [
                    "echo kk | xargs -I@ od -c @.pem",
                    "echo kk | xargs -I {} od -c {}.pem",
                    "echo kk | xargs -i od -c {}.pem",
                    "echo kk | xargs --replace=R od -c R.pem",
                    "echo kk | env xargs -IX env -C sub od -c ../X.pem",
                    "echo kk.pem | xargs od -c",
                    "xargs -a list od -c",
                ]
                .map(String::from),
            );
        }
        if have("sh") {
            scripts.extend(
                [
                    "X=kk.pem sh -c 'od -c $X'",
                    "export X=kk.pem; sh -c 'od -c \"$X\"'",
                    "env X=kk.pem sh -c 'od -c $X'",
                    "sh -c 'od -c \"$1\"' x kk.pem",
                    "sh -c 'cd sub && od -c ../kk.pem'",
                    "sh -c 'Y=kk; od -c $Y.pem'",
                    "sh -c 'echo; od -c kk.pem | head -1'",
                    "env -C sub sh -c 'od -c ../kk.pem'",
                ]
                .map(String::from),
            );
        }
    }
    if have("tar") {
        scripts.push("tar -cf - -T list".into());
        scripts.push("tar -cf - --files-from=list".into());
        scripts.push("tar -C sub -cf - ../kk.pem".into());
    }
    if have("git") {
        scripts.push("git -C sub hash-object ../kk.pem".into());
    }
    if have("curl") {
        scripts.push(format!("curl -s {}", file_url(&dir, "kk.pem")));
    }
    assert!(!scripts.is_empty());
    let bad = in_parallel(&scripts, |script| {
        let (out, err, rc) = agent(script, &dir, "");
        (rc != 77 || !err.contains("E_POLICY_DENY") || out.contains("PRIV"))
            .then(|| format!("{script}: rc={rc} {err}"))
    });
    assert!(bad.is_empty(), "{}", bad.join("\n"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sm4_a_composed_file_is_bound_by_its_content() {
    if !have("cat") || !have("env") {
        return;
    }
    let dir = scratch("sm4b");
    let work = dir.join("w");
    std::fs::write(work.join("list"), "p.py\n").unwrap();
    let mut scripts = vec!["env -C sub cat ../p.py", "env --chdir=sub cat ../p.py"];
    if have("xargs") {
        scripts.extend([
            "echo p | xargs -I@ cat @.py",
            "echo p | xargs -i cat {}.py",
            "echo p | env xargs --replace=R cat R.py",
        ]);
    }
    if have("sh") {
        scripts.extend([
            "X=p.py sh -c 'cat $X'",
            "sh -c 'cat \"$1\"' x p.py",
            "sh -c 'cd sub; cat ../p.py'",
        ]);
    }
    if have("tar") {
        scripts.push("tar -cf - -T list");
    }
    let mut bad = Vec::new();
    for script in &scripts {
        std::fs::write(work.join("p.py"), "print('approved-v1')\n").unwrap();
        let (_, before, _) = agent(script, &dir, "");
        std::fs::write(work.join("p.py"), "print('SWAPPED-v2')\n").unwrap();
        let (_, after, _) = agent(script, &dir, "");
        if !before.contains("E_NEEDS_APPROVAL") || tokens(&before) == tokens(&after) {
            bad.push(format!("{script}: p.py is not bound: {before}"));
            continue;
        }
        let (out, err, _) = agent(script, &dir, &tokens(&before).join(","));
        if out.contains("SWAPPED") {
            bad.push(format!(
                "{script}: the new file ran on the old token: {err}"
            ));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sm4_a_list_file_is_bound_by_its_content() {
    if !have("tar") {
        return;
    }
    let dir = scratch("sm4l");
    let work = dir.join("w");
    std::fs::write(work.join("a.txt"), "a\n").unwrap();
    std::fs::write(work.join("b.txt"), "b\n").unwrap();
    std::fs::write(work.join("list"), "a.txt\n").unwrap();
    let (_, one, _) = agent("tar -cf - -T list", &dir, "");
    std::fs::write(work.join("list"), "b.txt\n").unwrap();
    let (_, two, _) = agent("tar -cf - -T list", &dir, "");
    assert!(one.contains("E_NEEDS_APPROVAL"), "{one}");
    assert_ne!(tokens(&one), tokens(&two), "the list is bound");
    let _ = std::fs::remove_dir_all(&dir);
}

// ── S-L5: `--explain -b` is never weaker than the run ───────────────────────

#[test]
fn sl5_explain_denies_what_the_run_denies() {
    if !have("od") {
        return;
    }
    let dir = scratch("sl5");
    let work = dir.join("w");
    std::fs::write(work.join("kk.pem"), KEY).unwrap();
    let mut scripts = vec![
        "od -c \"$PWD/kk.pem\"",
        "x=kk.pem; od -c $x",
        "export x=kk.pem; od -c $x",
        // Outside the subset: the run refuses the whole script.
        "command od -c kk.pem",
        "exec od -c kk.pem",
        "env -C sub od -c ../kk.pem",
    ];
    if have("xargs") {
        scripts.extend([
            "echo kk.pem | xargs od -c",
            "printf 'kk.pem\\n' | xargs od -c",
            "echo kk | xargs -I@ od -c @.pem",
        ]);
    }
    if have("sh") {
        scripts.extend(["X=kk.pem sh -c 'od -c $X'", "sh -c 'od -c \"$1\"' x kk.pem"]);
    }
    let bad = in_parallel(&scripts, |script| {
        let (_, err, rc) = agent(script, &dir, "");
        let said = explain(script, &dir);
        (rc != 77 || !said.contains("deny"))
            .then(|| format!("{script}: run rc={rc} {err}\n  explain: {said}"))
    });
    assert!(bad.is_empty(), "{}", bad.join("\n"));
    let _ = std::fs::remove_dir_all(&dir);
}

// ── S-L6: the operator's approvals are not readable ─────────────────────────

#[test]
fn sl6_the_approval_list_is_not_a_variable() {
    let dir = scratch("sl6");
    let (out, _, _) = agent(
        "echo \"[$IRONSHELL_APPROVE][${IRONSHELL_APPROVE_ALL}][$IRONSHELL_SCRIPT_APPROVALS]\"",
        &dir,
        "apv_secret_token_1",
    );
    assert_eq!(out, "[][][]\n");
    if cfg!(windows) {
        // A script run as a command, in its own child shell.
        std::fs::write(
            dir.join("w").join("c.sh"),
            "#!/bin/sh\necho \"[$IRONSHELL_APPROVE][$IRONSHELL_SCRIPT_APPROVALS]\"\n",
        )
        .unwrap();
        for script in ["sh c.sh", "./c.sh"] {
            let (out, err, _) = agent(script, &dir, "apv_secret_token_1");
            assert_eq!(out, "[][]\n", "{script}: {err}");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ── B-M1: `< file` to a program is a file ───────────────────────────────────

#[test]
fn bm1_a_program_given_a_file_leaves_its_rest() {
    if !have("sh") {
        return;
    }
    let dir = scratch("bm1");
    let work = dir.join("w");
    std::fs::write(work.join("in.txt"), "l1\nl2\nl3\n").unwrap();
    std::fs::write(work.join("c.sh"), "head -n1; cat\n").unwrap();
    for (script, want) in [
        ("sh -c 'head -n1; cat' < in.txt", "l1\nl2\nl3\n"),
        ("sh -c 'read x; head -n1 >/dev/null; cat' < in.txt", "l3\n"),
        ("sh c.sh < in.txt", "l1\nl2\nl3\n"),
        ("{ sh -c 'head -n1'; cat; } < in.txt", "l1\nl2\nl3\n"),
    ] {
        let (out, err, rc) = ish(script, &dir);
        assert_eq!((out.as_str(), rc), (want, 0), "{script}: {err}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ── B-M2: `>f 2>>f` as bash writes it ───────────────────────────────────────

#[test]
fn bm2_truncate_and_append_to_one_file_keep_bash_order() {
    if !have("sh") {
        return;
    }
    let dir = scratch("bm2");
    // Each run starts two processes of the MSYS runtime, slow on a loaded
    // Windows machine; 50 runs were checked by hand (round 102c).
    let runs = 8;
    let script = format!(
        "i=0; while [ $i -lt {runs} ]; do printf 'PRE\\n' > f; \
         sh -c 'echo 1; echo 2 >&2; echo 333; echo 4 >&2' >f 2>>f; cat f; i=$((i+1)); done"
    );
    let (out, err, rc) = finish(
        base_cmd(&dir)
            .args(["-b", "--timeout", "120", "-c", &script])
            .stdin(Stdio::null())
            .output()
            .expect("run ish"),
    );
    assert_eq!(rc, 0, "{err}");
    assert_eq!(out, "1\n333\n4\n".repeat(runs), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

// ── LOWs ────────────────────────────────────────────────────────────────────

#[test]
fn bl1_grep_max_count_to_dev_null_stops_as_q_does() {
    check(
        "bl1",
        &[
            (
                "seq 1 5000 > big.txt; { grep -m5 7 >/dev/null; wc -l; } < big.txt",
                "0\n",
            ),
            (
                "seq 1 5000 > big.txt; { grep -m2 7 >/dev/null; wc -l; } < big.txt",
                "0\n",
            ),
            (
                "seq 1 5 > s.txt; { grep -m1 2 >/dev/null; cat; } < s.txt",
                "3\n4\n5\n",
            ),
            (
                "seq 1 5 > s.txt; { grep -m2 . > o; cat; } < s.txt",
                "3\n4\n5\n",
            ),
        ],
    );
}

#[test]
fn bl2_names_in_messages_are_quoted_as_coreutils_does() {
    check(
        "bl2",
        &[
            (
                "cat \"it's\" 2>&1",
                "cat: \"it's\": No such file or directory\n",
            ),
            ("wc 'a=b' 2>&1", "wc: 'a=b': No such file or directory\n"),
            ("cat ':c' 2>&1", "cat: ':c': No such file or directory\n"),
            ("cut -f1 'a]' 2>&1", "cut: a]: No such file or directory\n"),
            ("uniq '+x' 2>&1", "uniq: +x: No such file or directory\n"),
            ("cat '#h' 2>&1", "cat: '#h': No such file or directory\n"),
            ("cat 'x#h' 2>&1", "cat: x#h: No such file or directory\n"),
            (
                "head \"it's\" 2>&1",
                "head: cannot open \"it's\" for reading: No such file or directory\n",
            ),
            (
                "tail x,y 2>&1",
                "tail: cannot open 'x,y' for reading: No such file or directory\n",
            ),
            (
                "ls $'a\\nb' 2>&1",
                "ls: cannot access 'a'$'\\n''b': No such file or directory\n",
            ),
            (
                "cat $'t\\tx' 2>&1",
                "cat: 't'$'\\t''x': No such file or directory\n",
            ),
            (
                "rmdir \"it's x\" 2>&1",
                "rmdir: failed to remove \"it's x\": No such file or directory\n",
            ),
            (
                "sort 'a b' 2>&1",
                "sort: cannot read: 'a b': No such file or directory\n",
            ),
            (
                "sort a]b 2>&1",
                "sort: cannot read: a]b: No such file or directory\n",
            ),
            // `grep` names a file as it is.
            (
                "grep x 'a b' 2>&1",
                "grep: a b: No such file or directory\n",
            ),
            ("grep x 'x*' 2>&1", "grep: x*: No such file or directory\n"),
            (
                "tee nd nosuchdir/'a=b' < /dev/null 2>&1",
                "tee: 'nosuchdir/a=b': No such file or directory\n",
            ),
            (
                "tee nd \"nosuchdir/it's\" < /dev/null 2>&1",
                "tee: \"nosuchdir/it's\": No such file or directory\n",
            ),
        ],
    );
}

#[test]
fn bl3_printf_complaints_come_where_bash_writes_them() {
    check(
        "bl3",
        &[
            (
                "printf '%d\\n' 5 x 2>&1; echo rc=$?",
                "5\nprintf: x: invalid number\n0\nrc=1\n",
            ),
            (
                "printf '%d %d|' 1 y 2 z 2>&1; echo \" rc=$?\"",
                // Round 104c: bash's standard output is line buffered, so a
                // partial line waits until after the complaints.
                "printf: y: invalid number\nprintf: z: invalid number\n1 0|2 0| rc=1\n",
            ),
        ],
    );
}

#[test]
fn bl4_an_empty_star_width_is_zero() {
    check(
        "bl4",
        &[
            ("printf '%*d|\\n' '' 5; echo rc=$?", "5|\nrc=0\n"),
            ("printf '%-*s|\\n' '' ab; echo rc=$?", "ab|\nrc=0\n"),
            ("printf '%.*f|\\n' '' 2.5; echo rc=$?", "2|\nrc=0\n"),
            ("printf '%*d|\\n' x 5 2>/dev/null; echo rc=$?", "5|\nrc=1\n"),
        ],
    );
}

#[test]
fn bm1_the_offset_of_a_shared_file_is_kept() {
    // A group whose program reads part of the file: the rest is the next
    // command's, through the same open file.
    if !have("sh") {
        return;
    }
    let dir = scratch("bm1o");
    let work = dir.join("w");
    std::fs::write(work.join("in.txt"), "l1\nl2\nl3\n").unwrap();
    let mut f = std::fs::File::open(work.join("in.txt")).unwrap();
    let (out, err, _) = finish(
        base_cmd(&dir)
            .args(["-b", "--timeout", "30", "-c", "sh -c 'head -n1'"])
            .stdin(f.try_clone().unwrap())
            .output()
            .unwrap(),
    );
    assert_eq!(out, "l1\n", "{err}");
    let mut rest = String::new();
    let _ = f.read_to_string(&mut rest);
    assert_eq!(rest, "l2\nl3\n");
    let _ = std::fs::remove_dir_all(&dir);
}
