//! Round 69c: the status a writer gets under `pipefail` when its reader stops
//! early (SIGPIPE, 141), the files a later pipeline stage has opened when the
//! first stage substitutes a command after a glob, and programs outside the
//! subset that feed a reader that stops.
//!
//! Every expected stdout and status was produced by GNU bash 5.2.37 and GNU
//! coreutils 9.7 on Debian with the same script, as the majority of 30 runs
//! (bash decides SIGPIPE by a race). The cases sit where bash gives one answer
//! in at least 26 of 30 runs; the rule they test is `bash_time` and
//! `pipe_sigpipe` in `src/posix.rs`.

use std::path::{Path, PathBuf};
use std::process::Command;

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ae_r69c_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("w")).expect("scratch dir");
    dir
}

/// Runs `ish -b -c <script>` in `dir/w`, which is the workspace. A run limit
/// (unless `env` sets one) and a memory limit bound a case that fails by not
/// ending.
fn ish_raw_env(script: &str, dir: &Path, env: &[(&str, &str)]) -> (Vec<u8>, String, i32) {
    let work = dir.join("w");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ish"));
    cmd.args(["-b", "-c", script])
        .current_dir(&work)
        .env("NO_COLOR", "1")
        .env("IRONSHELL_SESSION_DIR", dir.join("state"))
        .env("IRONSHELL_WORKSPACE", &work)
        .env("IRONSHELL_TIMEOUT", "60")
        .env("IRONSHELL_MEMORY_LIMIT_MB", "1024")
        .env_remove("IRONSHELL_MODE")
        .env_remove("OLDPWD")
        .env_remove("CDPATH")
        .env_remove("IFS");
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("run ish");
    (
        out.stdout,
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.code().unwrap_or(-1),
    )
}

/// Each case runs in a fresh directory. The output is compared byte for byte.
fn check_env(tag: &str, env: &[(&str, &str)], cases: &[(&str, &[u8], i32)]) {
    for (n, (script, want, want_code)) in cases.iter().enumerate() {
        let dir = scratch(&format!("{tag}{n}"));
        let (out, err, code) = ish_raw_env(script, &dir, env);
        assert_eq!(
            (String::from_utf8_lossy(&out).into_owned(), code),
            (String::from_utf8_lossy(want).into_owned(), *want_code),
            "{script}: stderr {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

fn check(tag: &str, cases: &[(&str, &[u8], i32)]) {
    check_env(tag, &[], cases);
}

/// Whether a program is on PATH, as the shell finds it.
fn have(program: &str) -> bool {
    let dir = scratch(&format!("have_{program}"));
    let (out, _, _) = ish_raw_env(&format!("command -v {program}"), &dir, &[]);
    let _ = std::fs::remove_dir_all(&dir);
    !out.is_empty()
}

// H1: a `for` loop over a short list finishes before `sed` has exited, how
// ever its list was written. (For a `head` reader bash itself differs by the
// form: `$(seq 1 64)` costs a fork, so `head` is ready and gone before the
// loop's second line, 29 of 30 runs; `L=$(seq 1 64)` first is 0, 30 of 30.)
#[test]
fn h1_a_short_for_loop_finishes_before_its_reader_exits() {
    check(
        "h1",
        &[
            (
                r#"set -o pipefail; for i in $(seq 1 3); do echo x$i; done | sed 1q; echo rc=$?"#,
                b"x1\nrc=0\n",
                0,
            ),
            (
                r#"set -o pipefail; for i in 1 2 3; do echo x$i; done | sed 1q; echo rc=$?"#,
                b"x1\nrc=0\n",
                0,
            ),
            (
                r#"set -o pipefail; L=$(seq 1 3); for i in $L; do echo x$i; done | sed 1q; echo rc=$?"#,
                b"x1\nrc=0\n",
                0,
            ),
            (
                r#"set -o pipefail; for i in $(seq 1 3); do echo x$i; done | grep -q x; echo rc=$?"#,
                b"rc=0\n",
                0,
            ),
            (
                r#"set -o pipefail; for i in $(seq 1 3); do echo x$i; done | { read a; echo $a; }; echo rc=$?"#,
                b"x1\nrc=0\n",
                0,
            ),
            (
                r#"set -o pipefail; for i in $(seq 1 64); do echo x$i; done | head -n1; echo rc=$?"#,
                b"x1\nrc=141\n",
                0,
            ),
            (
                r#"set -o pipefail; L=$(seq 1 64); for i in $L; do echo x$i; done | head -n1; echo rc=$?"#,
                b"x1\nrc=0\n",
                0,
            ),
            (
                r#"set -o pipefail; for i in $(seq 1 3000); do echo x$i; done | head -n1; echo rc=$?"#,
                b"x1\nrc=141\n",
                0,
            ),
        ],
    );
}

// H2: `sort` writes all it has in one burst once it has read its input; a
// short output reaches `sed` before `sed` has exited.
#[test]
fn h2_sort_feeding_sed_finishes_first() {
    check(
        "h2",
        &[
            (
                r#"set -o pipefail; seq 1 3000 | sort -rn | sed 1q; echo rc=$?"#,
                b"3000\nrc=0\n",
                0,
            ),
            (
                r#"set -o pipefail; seq 1 3000 | sort -rn | head -n1; echo rc=$?"#,
                b"3000\nrc=141\n",
                0,
            ),
        ],
    );
}

// H3: `seq` and `grep` readers: up to a pipe's worth beyond what the reader
// takes at once, the writer finishes first.
#[test]
fn h3_seq_into_sed_and_grep_follows_the_pipe() {
    check(
        "h3",
        &[
            (
                r#"set -o pipefail; seq 1 12000 | sed 1q; echo rc=$?"#,
                b"1\nrc=0\n",
                0,
            ),
            (
                r#"set -o pipefail; if seq 1 20000 | grep -q 1; then echo yes; else echo no; fi"#,
                b"yes\n",
                0,
            ),
            (
                r#"set -o pipefail; seq 1 100000 | grep -q 1; echo rc=$?"#,
                b"rc=141\n",
                0,
            ),
            (
                r#"set -o pipefail; seq 1 100000 | sed 1q; echo rc=$?"#,
                b"1\nrc=141\n",
                0,
            ),
            (
                r#"set -o pipefail; seq 1 20000 | sed s/1/x/ | head -n1; echo rc=$?"#,
                b"x\nrc=141\n",
                0,
            ),
            (
                r#"set -o pipefail; seq 1 1000 | sed s/1/x/ | head -n1; echo rc=$?"#,
                b"x\nrc=0\n",
                0,
            ),
        ],
    );
}

// Any stage that left output unread stopped early, whatever its form; a
// tool that passes on its input writes a short output once, at the end.
#[test]
fn readers_of_any_form_and_short_filter_outputs() {
    check(
        "rf",
        &[
            (
                r#"set -o pipefail; seq 1 100000 | sed -n '1p;1q' | cat; echo rc=$?"#,
                b"1\nrc=141\n",
                0,
            ),
            (
                r#"set -o pipefail; seq 1 100000 | while read x; do echo $x; [ $x -ge 3 ] && break; done; echo rc=$?"#,
                b"1\n2\n3\nrc=141\n",
                0,
            ),
            (
                r#"set -o pipefail; seq 1 100000 | cut -c1-2 | uniq | head -3; echo rc=$?"#,
                b"1\n2\n3\nrc=0\n",
                0,
            ),
        ],
    );
}

// M3 and the loops: a loop of builtins is timed by its commands.
#[test]
fn loops_are_timed_by_their_commands() {
    check(
        "lp",
        &[
            (
                r#"set -o pipefail; i=0; while [ $i -lt 100 ]; do echo $i; i=$((i+1)); done | head -n1; echo rc=$?"#,
                b"0\nrc=0\n",
                0,
            ),
            (
                r#"set -o pipefail; i=0; while [ $i -lt 2000 ]; do echo $i; i=$((i+1)); done | head -n1; echo rc=$?"#,
                b"0\nrc=141\n",
                0,
            ),
            (
                r#"set -o pipefail; i=0; while [ $i -lt 2000 ]; do echo $i; i=$((i+1)); done | sed 1q; echo rc=$?"#,
                b"0\nrc=141\n",
                0,
            ),
            (
                r#"set -o pipefail; i=0; while [ $i -lt 500 ]; do echo $i; i=$((i+1)); done | { read a; echo $a; }; echo rc=$?"#,
                b"0\nrc=141\n",
                0,
            ),
            (
                r#"set -o pipefail; { echo a; echo b; ls . > /dev/null; echo c; } | head -1; echo rc=$?"#,
                b"a\nrc=141\n",
                0,
            ),
            (
                r#"i=0; while true; do touch f$i; echo $i; i=$((i+1)); done | head -2; ls | wc -l"#,
                b"0\n1\n3\n",
                0,
            ),
        ],
    );
}

// M1: a command substitution after a glob in the first stage: the glob does
// not see the later stage's file, the substitution's fork does.
#[test]
fn m1_a_substitution_after_a_glob_opens_the_files_after_the_glob() {
    check(
        "m1",
        &[
            (
                r#"echo x > a; echo y > b; { echo *; echo $(echo z); } | cat > o; cat o"#,
                b"a b\nz\n",
                0,
            ),
            (
                r#"echo x > a; echo y > b; { echo *; echo $(pwd) >/dev/null; } | cat > o; cat o"#,
                b"a b\n",
                0,
            ),
            (
                r#"echo x > a; { x=$(echo q); echo *; } | cat > o; cat o"#,
                b"a o\n",
                0,
            ),
        ],
    );
}

// M2: a program outside the subset that feeds a reader that stops: 141 when
// it had more than a pipe holds left, with and without a run limit.
#[test]
fn m2_a_program_cut_off_by_its_reader_is_141() {
    if !have("tac") || !have("base64") {
        eprintln!("skipped: tac or base64 is not on PATH");
        return;
    }
    let cases: &[(&str, &[u8], i32)] = &[
        (
            r#"seq 1 50000 > f; set -o pipefail; tac f | head -n1; echo rc=$?"#,
            b"50000\nrc=141\n",
            0,
        ),
        (
            r#"seq 1 1000 > f; set -o pipefail; tac f | head -n1; echo rc=$?"#,
            b"1000\nrc=0\n",
            0,
        ),
        (
            r#"seq 1 50000 > f; set -o pipefail; tac f | sed 1q; echo rc=$?"#,
            b"50000\nrc=141\n",
            0,
        ),
        (
            r#"seq 1 50000 > f; set -o pipefail; base64 f | head -n1 >/dev/null; echo rc=$?"#,
            b"rc=141\n",
            0,
        ),
        (
            r#"seq 1 300 > f; set -o pipefail; base64 f | head -n1 >/dev/null; echo rc=$?"#,
            b"rc=0\n",
            0,
        ),
    ];
    check("m2t", cases);
    check_env("m2n", &[("IRONSHELL_TIMEOUT", "0")], cases);
}
