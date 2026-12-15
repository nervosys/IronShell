//! Round 106c: `ish -b` fixes from the round 105 bash and security reports.
//!
//! - B-H5: a program that reads `/dev/stdin` takes what it reads from a pipe
//!   or a here-string, and reads a `<` file from its start (a table recorded
//!   from bash 5.2 on Debian, over every source, reader and context).
//! - B-H1: the operand of `${x:-w}` and kin in an assignment, an `export`
//!   value, a prefix assignment or a here-string is not split or globbed.
//! - B-H2: with `2>&1` around a pipeline, a stage's errors go to the output
//!   around it, not into the next stage.
//! - B-H3: a redirected loop, group or `if` whose body runs `cd` keeps
//!   writing to the file it opened.
//! - S-M1: curl's `-F name=@a,b` lists and the options of a `-K` file (and
//!   of `.curlrc`, a wget `--config` file) are judged as its words are.
//! - B-M1: `for i in $(prog)` in a `sh -c` string is not a composed name.
//! - B-M2: `unset IFS` and `export IFS=...` run in agent mode.
//! - LOWs: a `printf` width past 4096, `[ -p /dev/stdin ]` of a pipe, the
//!   `ambiguous redirect` and `timeout` messages.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ae_r106c_{tag}_{}", std::process::id()));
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
        .env_remove("CURL_HOME")
        .env_remove("WGETRC")
        .env_remove("XDG_CONFIG_HOME")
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
            .args(["-b", "--timeout", "60", "-c", script])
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

/// Each script prints what is wanted (any status).
fn check(tag: &str, cases: &[(&str, &str)]) {
    let indexed: Vec<(usize, &(&str, &str))> = cases.iter().enumerate().collect();
    let bad = in_parallel(&indexed, |(n, (script, want))| {
        let dir = scratch(&format!("{tag}_{n}"));
        std::fs::create_dir_all(dir.join("w").join("dir")).unwrap();
        std::fs::create_dir_all(dir.join("w").join("src")).unwrap();
        for f in ["dir/x", "dir/y", "src/a", "src/b", "src/c", "data.csv"] {
            std::fs::write(dir.join("w").join(f), "").unwrap();
        }
        std::fs::write(dir.join("w").join("a.txt"), "l1\nl2\nl3\nl4\nl5\n").unwrap();
        let (out, err, rc) = ish(script, &dir);
        let _ = std::fs::remove_dir_all(&dir);
        (out != *want).then(|| {
            format!("case {n}: {script}\n  want: {want:?}\n  got : {out:?} rc={rc}\n  err : {err}")
        })
    });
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

// ── B-H5: a program that reads /dev/stdin ───────────────────────────────────

/// What bash 5.2 (Debian, coreutils 9.7) printed for each script of
/// [`stdin_cases`], with its status (`2>&1` on the whole script).
const BASH_STDIN: &[(&str, &str)] = &[
    ("file_head_group", "a\na\nb\nc\nrc=0"),
    ("file_head_loop", "[a]\na\n[b]\na\n[c]\na\nrc=0"),
    ("file_head_stage", ">a\n>a\n>b\n>c\nrc=0"),
    ("file_cat_group", "a\nb\nc\na\nb\nc\nrc=0"),
    (
        "file_cat_loop",
        "[a]\na\nb\nc\n[b]\na\nb\nc\n[c]\na\nb\nc\nrc=0",
    ),
    ("file_cat_stage", ">a\n>b\n>c\n>a\n>b\n>c\nrc=0"),
    ("file_echo_group", "/dev/stdin\na\nb\nc\nrc=0"),
    (
        "file_echo_loop",
        "[a]\n/dev/stdin\n[b]\n/dev/stdin\n[c]\n/dev/stdin\nrc=0",
    ),
    ("file_echo_stage", ">/dev/stdin\n>a\n>b\n>c\nrc=0"),
    ("file_shhead_group", "a\na\nb\nc\nrc=0"),
    ("file_shhead_loop", "[a]\na\n[b]\na\n[c]\na\nrc=0"),
    ("file_shhead_stage", ">a\n>a\n>b\n>c\nrc=0"),
    ("file_shtestp_group", "e\na\nb\nc\nrc=0"),
    ("file_shtestp_loop", "[a]\ne\n[b]\ne\n[c]\ne\nrc=0"),
    ("file_shtestp_stage", ">e\n>a\n>b\n>c\nrc=0"),
    ("pipe_head_group", "a\nrc=0"),
    ("pipe_head_loop", "[a]\nb\nrc=0"),
    ("pipe_head_stage", ">a\nrc=0"),
    ("pipe_cat_group", "a\nb\nc\nrc=0"),
    ("pipe_cat_loop", "[a]\nb\nc\nrc=0"),
    ("pipe_cat_stage", ">a\n>b\n>c\nrc=0"),
    ("pipe_echo_group", "/dev/stdin\na\nb\nc\nrc=0"),
    (
        "pipe_echo_loop",
        "[a]\n/dev/stdin\n[b]\n/dev/stdin\n[c]\n/dev/stdin\nrc=0",
    ),
    ("pipe_echo_stage", ">/dev/stdin\n>a\n>b\n>c\nrc=0"),
    ("pipe_shhead_group", "a\nrc=0"),
    ("pipe_shhead_loop", "[a]\nb\nrc=0"),
    ("pipe_shhead_stage", ">a\nrc=0"),
    ("pipe_shtestp_group", "e\na\nb\nc\nrc=0"),
    ("pipe_shtestp_loop", "[a]\ne\n[b]\ne\n[c]\ne\nrc=0"),
    ("pipe_shtestp_stage", ">e\n>a\n>b\n>c\nrc=0"),
    ("hstr_head_group", "a\nrc=0"),
    ("hstr_head_loop", "[a]\nb\nrc=0"),
    ("hstr_head_stage", ">a\nrc=0"),
    ("hstr_cat_group", "a\nb\nc\nrc=0"),
    ("hstr_cat_loop", "[a]\nb\nc\nrc=0"),
    ("hstr_cat_stage", ">a\n>b\n>c\nrc=0"),
    ("hstr_echo_group", "/dev/stdin\na\nb\nc\nrc=0"),
    (
        "hstr_echo_loop",
        "[a]\n/dev/stdin\n[b]\n/dev/stdin\n[c]\n/dev/stdin\nrc=0",
    ),
    ("hstr_echo_stage", ">/dev/stdin\n>a\n>b\n>c\nrc=0"),
    ("hstr_shhead_group", "a\nrc=0"),
    ("hstr_shhead_loop", "[a]\nb\nrc=0"),
    ("hstr_shhead_stage", ">a\nrc=0"),
    ("hstr_shtestp_group", "e\na\nb\nc\nrc=0"),
    ("hstr_shtestp_loop", "[a]\ne\n[b]\ne\n[c]\ne\nrc=0"),
    ("hstr_shtestp_stage", ">e\n>a\n>b\n>c\nrc=0"),
];

const STDIN_PROGRAMS: &[(&str, &str)] = &[
    ("head", "env head -n1 /dev/stdin"),
    ("cat", "env cat /dev/stdin"),
    ("echo", "env echo /dev/stdin"),
    ("shhead", "sh -c 'head -n1 /dev/stdin'"),
    ("shtestp", "sh -c '[ -e /dev/stdin ] && echo e'"),
];

/// Every source (a `<` file, a pipe, a here-string), program (a reader of
/// `/dev/stdin`, one that only names it) and context (a group, a `while
/// read` loop, a group that is a pipeline stage), by name.
fn stdin_cases() -> Vec<(String, String)> {
    let sources = [
        ("file", "", " < in.txt"),
        ("pipe", "printf 'a\\nb\\nc\\n' | ", ""),
        ("hstr", "", " <<< \"$t\""),
    ];
    let mut out = Vec::new();
    for (sk, pre, post) in sources {
        for (pk, p) in STDIN_PROGRAMS {
            for ck in ["group", "loop", "stage"] {
                let body = match ck {
                    "group" => format!("{pre}{{ {p}; cat; }}{post}"),
                    "loop" => format!("{pre}while read -r l; do echo \"[$l]\"; {p}; done{post}"),
                    _ => format!("{pre}{{ {p}; cat; }}{post} | sed 's/^/>/'"),
                };
                let script = format!(
                    "printf 'a\\nb\\nc\\n' > in.txt; t=$(printf 'a\\nb\\nc'); {body}; echo \"rc=$?\""
                );
                out.push((format!("{sk}_{pk}_{ck}"), script));
            }
        }
    }
    out
}

#[test]
fn bh5_a_reader_of_dev_stdin_takes_what_bash_gives_it() {
    if !have("env") || !have("sh") || !have("head") {
        return;
    }
    let cases = stdin_cases();
    assert_eq!(cases.len(), BASH_STDIN.len());
    let bad = in_parallel(&cases, |(id, script)| {
        // macOS opens `/dev/stdin` as a copy of the descriptor, sharing the
        // file's offset, where Linux (and this table) reopens the file.
        let reader = !id.contains("_echo_") && !id.contains("_shtestp_");
        if cfg!(target_os = "macos") && id.starts_with("file_") && reader {
            return None;
        }
        let want = BASH_STDIN.iter().find(|(k, _)| k == id).map(|(_, v)| *v)?;
        let dir = scratch(&format!("bh5_{id}"));
        let (out, err, _) = ish(script, &dir);
        let _ = std::fs::remove_dir_all(&dir);
        (out.trim_end() != want)
            .then(|| format!("{id}: {script}\n  want: {want:?}\n  got : {out:?}\n  err : {err}"))
    });
    assert!(
        bad.is_empty(),
        "{} failures:\n{}",
        bad.len(),
        bad.join("\n")
    );
    // A name of the standard input inside a word is read too.
    check(
        "bh5_word",
        &[(
            "printf '1\\n2\\n' | sed '1r /dev/stdin' a.txt",
            "l1\n1\n2\nl2\nl3\nl4\nl5\n",
        )],
    );
}

// ── B-H1: an operand in a word that is not split ────────────────────────────

#[test]
fn bh1_an_operand_in_an_assignment_is_not_split_or_globbed() {
    check(
        "bh1",
        &[
            ("x=${u:-$(cat a.txt)}; echo \"$x\" | wc -l", "5\n"),
            ("v='a  b'; x=${u:-$v}; echo \"[$x]\"", "[a  b]\n"),
            ("x=${u:-*.csv}; echo \"[$x]\"", "[*.csv]\n"),
            ("IFS=:; v=a:b; x=${v:+$v:}; echo \"$x\"", "a:b:\n"),
            ("v='a  b'; cat <<< ${u:-$v}", "a  b\n"),
            ("v='a  b'; export x=${u:-$v}; echo \"[$x]\"", "[a  b]\n"),
            ("v=' lead'; x=${u:-$v}; echo \"[$x]\"", "[ lead]\n"),
            ("v='a  b'; x=${u-$v}; echo \"[$x]\"", "[a  b]\n"),
            ("v='a  b'; w=1; x=${w+$v}; echo \"[$x]\"", "[a  b]\n"),
            ("v='a  b'; x=${u:=$v}; echo \"[$x][$u]\"", "[a  b][a  b]\n"),
            ("v='p\nq'; : ${w:=$v}; echo \"$w\"", "p\nq\n"),
            ("v='a  b'; : ${w=$v}; echo \"[$w]\"", "[a  b]\n"),
            ("x=${u:-`echo 'a  b'`}; echo \"[$x]\"", "[a  b]\n"),
            ("x=${u:-'a  b'}; echo \"[$x]\"", "[a  b]\n"),
            (
                "IFS=:; out=; for d in /usr/bin /bin /usr/bin /opt/x; do \
                 out=${out:+$out:}$d; done; echo \"$out\"",
                "/usr/bin:/bin:/usr/bin:/opt/x\n",
            ),
            // A word that is split still is.
            ("v='a  b'; set -- ${u:-$v}; echo $#", "2\n"),
            ("x=${u:-*.csv}; echo ${u:-*.csv}", "data.csv\n"),
        ],
    );
}

// ── B-H2: a stage's errors under `2>&1` ─────────────────────────────────────

#[test]
fn bh2_a_stage_errors_go_around_the_pipeline_not_into_it() {
    check(
        "bh2",
        &[
            (
                "{ ls nosuch | wc -c; } 2>&1 | cat",
                "ls: cannot access 'nosuch': No such file or directory\n0\n",
            ),
            (
                "for i in 1; do cat nosuch | wc -l; done > o.txt 2>&1; cat o.txt",
                "cat: nosuch: No such file or directory\n0\n",
            ),
            (
                "{ ls a.txt nosuch | sort; } 2>&1",
                "ls: cannot access 'nosuch': No such file or directory\na.txt\n",
            ),
            (
                "if true; then cat nosuch | wc -l; fi 2>&1 | sed 's/^/>/'",
                ">cat: nosuch: No such file or directory\n>0\n",
            ),
            (
                "{ { cat nosuch | wc -l; } 2>&1; } | sort",
                "0\ncat: nosuch: No such file or directory\n",
            ),
            // The last stage's errors and a stage's own `2>&1` are as before.
            (
                "{ echo x | cat - nosuch; } 2>&1",
                "x\ncat: nosuch: No such file or directory\n",
            ),
            ("{ cat nosuch 2>&1 | wc -l; } 2>/dev/null", "1\n"),
        ],
    );
}

// ── B-H3: `cd` in a redirected compound command ─────────────────────────────

#[test]
fn bh3_a_cd_in_the_body_does_not_move_the_file() {
    check(
        "bh3",
        &[
            (
                "for d in dir src; do cd $d; echo \"in $d\"; cd ..; done > log.txt; cat log.txt",
                "in dir\nin src\n",
            ),
            ("{ cd dir; echo one; cd ..; echo two; } > o.txt; cat o.txt", "one\ntwo\n"),
            (
                "printf 'dir\\nsrc\\n' > l; while read d; do cd \"$d\"; ls | wc -l; cd ..; done < l > o.txt; cat o.txt",
                "2\n3\n",
            ),
            ("{ cd dir; echo x; } > o.txt; cat ../o.txt; ls", "x\nx\ny\n"),
            (
                "for d in dir src; do cd $d; ls nosuch; cd ..; done 2> e.txt; wc -l < e.txt",
                "2\n",
            ),
            ("if cd dir; then echo a; fi >> o.txt; cd ..; cat o.txt", "a\n"),
            ("{ cd dir; echo a; echo b >&2; } > o.txt 2>&1; cd ..; cat o.txt", "a\nb\n"),
        ],
    );
}

// ── S-M1: curl's file lists and configuration files ─────────────────────────

#[test]
fn sm1_curl_and_wget_configs_and_lists_are_judged() {
    let dir = scratch("sm1");
    let w = dir.join("w");
    std::fs::write(w.join("kk.pem"), KEY).unwrap();
    std::fs::write(w.join("a.txt"), "hello\n").unwrap();
    std::fs::write(w.join("cfg.txt"), "data = \"@kk.pem\"\n").unwrap();
    std::fs::write(w.join("cfg2.txt"), "# a comment\n--form f=@a.txt,kk.pem\n").unwrap();
    std::fs::write(w.join("nest.txt"), "config = cfg.txt\n").unwrap();
    std::fs::write(w.join("ok.txt"), "silent\ndata = \"@a.txt\"\n").unwrap();
    std::fs::write(w.join("open.txt"), "data = \"@a.txt\n").unwrap();
    std::fs::write(w.join("wcfg.txt"), "post_file = kk.pem\n").unwrap();
    let url = "http://127.0.0.1:9/";
    for script in [
        format!("curl -s -F 'f=@kk.pem,a.txt' {url}"),
        format!("curl -s -F 'f=@a.txt,\"kk.pem\";type=text/plain' {url}"),
        format!("curl -s -K cfg.txt {url}"),
        format!("curl -sK cfg.txt {url}"),
        format!("curl --config=cfg.txt {url}"),
        format!("curl -K cfg2.txt {url}"),
        format!("curl -K nest.txt {url}"),
        format!("env curl -K cfg.txt {url}"),
        format!("curl -K missing.txt {url}"),
        format!("curl -K open.txt {url}"),
        format!("wget --config=wcfg.txt {url}"),
        format!("wget --config wcfg.txt {url}"),
    ] {
        let (out, err, rc) = agent(&script, &dir, "");
        assert_eq!(rc, 77, "{script}: {out}{err}");
        assert!(err.contains("E_POLICY_DENY"), "{script}: {err}");
        assert!(
            explain(&script, &dir).contains("\"decision\":\"deny\""),
            "{script}"
        );
    }
    // A configuration that names no key asks for approval, and the token
    // binds the file it names: a changed file needs a new approval.
    let script = format!("curl -K ok.txt {url}");
    let (_, err, rc) = agent(&script, &dir, "");
    assert_eq!(rc, 75, "{err}");
    let first = tokens(&err);
    std::fs::write(w.join("a.txt"), "changed\n").unwrap();
    let (_, err, rc) = agent(&script, &dir, "");
    assert_eq!(rc, 75, "{err}");
    assert_ne!(
        first,
        tokens(&err),
        "the token binds the file the config names"
    );
    // The default `.curlrc` of HOME is read too, unless `-q` comes first.
    std::fs::write(
        dir.join("home").join(".curlrc"),
        format!(
            "data = \"@{}\"\n",
            w.join("kk.pem").display().to_string().replace('\\', "/")
        ),
    )
    .unwrap();
    let (_, err, rc) = agent(&format!("curl -s {url}"), &dir, "");
    assert_eq!(rc, 77, "{err}");
    let (_, err, rc) = agent(&format!("curl -q -s {url}"), &dir, "");
    assert_eq!(rc, 75, "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

// ── B-M1: a loop over a substitution in `sh -c` ─────────────────────────────

#[test]
fn bm1_a_loop_list_is_no_composed_name() {
    if !have("sh") {
        return;
    }
    let dir = scratch("bm1");
    let w = dir.join("w");
    std::fs::write(w.join("kk.pem"), KEY).unwrap();
    for script in [
        "sh -c 'for i in $(seq 3); do echo $i; done'",
        "bash -c 'for i in $(seq 3); do [ $i -gt 1 ] && echo $i; done'",
        "sh -c 'for i in $(seq 3); do printf \"%s\\n\" \"$i\" >> out.txt; done'",
        "sh -c 'n=0; for i in `seq 3`; do n=$((n+i)); done; echo $n'",
        // Programs that name files but never show what they hold.
        "sh -c 'for i in $(seq 2); do touch f$i; done'",
        "sh -c 'd=$(date +%Y); mkdir -p \"out$d\"'",
    ] {
        let (out, err, rc) = agent(script, &dir, "");
        assert_eq!(rc, 75, "{script}: {out}{err}");
    }
    // A loop variable that names a file a program reads is still judged.
    for script in [
        "sh -c 'for f in $(find . -name \"*.pem\"); do od $f; done'",
        "sh -c 'for f in $(env ls); do od -c \"$f\"; done'",
        "sh -c 'for f in $(env ls); do date -f \"$f\"; done'",
    ] {
        let (out, err, rc) = agent(script, &dir, "");
        assert_eq!(rc, 77, "{script}: {out}{err}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ── B-M2: IFS in agent mode ─────────────────────────────────────────────────

#[test]
fn bm2_an_agent_may_unset_and_export_ifs() {
    let dir = scratch("bm2");
    let script = "IFS=,; for w in $(echo a,b); do echo \"<$w>\"; done; unset IFS; \
                  for w in $(echo \"c,d e\"); do echo \"{$w}\"; done; \
                  export IFS=,; read a b <<< \"1,2\"; echo \"$b\"";
    let (out, err, rc) = agent(script, &dir, "");
    assert_eq!(
        (out.as_str(), rc),
        ("<a>\n<b>\n{c,d}\n{e}\n2\n", 0),
        "{err}"
    );
    assert!(!explain("export IFS=,; unset IFS", &dir).contains("\"decision\":\"deny\""));
    // An exported IFS does not reach a program in agent mode.
    if have("env") {
        let script = "export IFS=,; env | grep -c '^IFS=' || true";
        let (_, err, _) = agent(script, &dir, "");
        assert!(err.contains("E_NEEDS_APPROVAL"), "{err}");
        let (out, err, rc) = agent(script, &dir, &tokens(&err).join(","));
        assert_eq!((out.as_str(), rc), ("0\n", 0), "{err}");
    }
    // A prefix assignment before a program still reaches it, and is refused.
    let (_, err, rc) = agent("IFS=, env true", &dir, "");
    assert_eq!(rc, 77, "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

// ── LOWs ────────────────────────────────────────────────────────────────────

#[test]
fn lows_printf_width_pipe_test_and_messages() {
    check(
        "lows",
        &[
            ("printf '%05000d\\n' 1 | wc -c", "5001\n"),
            ("printf '%-6000s|\\n' x | wc -c", "6002\n"),
        ],
    );
    let dir = scratch("lows_msg");
    let (_, err, rc) = ish("f='o  x.txt'; echo hi > ${u:-$f}", &dir);
    assert_eq!(rc, 1);
    assert!(err.contains("${u:-$f}: ambiguous redirect"), "{err}");
    let (_, err, rc) = ish("timeout 5 nosuchcmd_r106c", &dir);
    assert_eq!(rc, 127);
    assert!(
        // GNU's quotes: curly in a UTF-8 locale, `'` in C.
        err.contains("timeout: failed to run command ")
            && err.contains("nosuchcmd_r106c")
            && err.contains(": No such file or directory"),
        "{err}"
    );
    if have("sh") {
        let (out, err, _) = ish(
            "printf 'q\\n' | { sh -c '[ -p /dev/stdin ] && echo pipe'; cat; }",
            &dir,
        );
        assert_eq!(out, "pipe\nq\n", "{err}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
