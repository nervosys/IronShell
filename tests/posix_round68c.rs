//! Round 68c: differences between the in-process POSIX engine (`ish -b`) and
//! bash 5.2 and GNU coreutils found in round 68: the status a writer gets when
//! its reader stops (SIGPIPE, 141 under `pipefail`), `read` and a closing
//! field separator, producers that stop at their reader through filters and
//! through a `read` group, the effects such a producer leaves, which files the
//! later stages of a pipeline have opened when a group is the first stage, the
//! standard error of a redirected loop, and usage errors that ran silently.
//!
//! Every expected stdout and exit status in the `check` tables was produced by
//! GNU bash 5.2 and GNU coreutils on Debian with the same script, and where
//! bash's own result varies from run to run (a race), it is the majority of at
//! least 30 runs. The size at which a stopped writer gets 141 is the rule in
//! `pipe_sigpipe`; the cases here sit well on either side of it.

use std::path::{Path, PathBuf};
use std::process::Command;

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ae_r68c_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("w")).expect("scratch dir");
    dir
}

/// Runs `ish -b -c <script>` in `dir/w`, which is the workspace. A run limit
/// and a memory limit bound a case that fails by not ending.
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

/// Each case runs in a fresh directory, so files one case makes do not reach
/// the next. The output is compared byte for byte.
fn check(tag: &str, cases: &[(&str, &[u8], i32)]) {
    for (n, (script, want, want_code)) in cases.iter().enumerate() {
        let dir = scratch(&format!("{tag}{n}"));
        let (out, err, code) = ish_raw_env(script, &dir, &[]);
        assert_eq!(
            (String::from_utf8_lossy(&out).into_owned(), code),
            (String::from_utf8_lossy(want).into_owned(), *want_code),
            "{script}: stderr {err}"
        );
        assert_eq!(out.as_slice(), *want, "{script}: bytes");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn a_writer_cut_off_by_its_reader_is_141_under_pipefail() {
    check(
        "pf",
        &[
            (
                r#"seq 1 300000 > big; set -o pipefail; seq 1 100000 | head -1; echo rc=$?"#,
                b"1\nrc=141\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; seq 1 100000 | grep -q 5; echo rc=$?"#,
                b"rc=141\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; seq 1 100000 | head -5 | head -4 | head -3; echo rc=$?"#,
                b"1\n2\n3\nrc=141\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; seq 1 100000 | sort | head -1; echo rc=$?"#,
                b"1\nrc=141\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; cat big | grep -m1 1; echo rc=$?"#,
                b"1\nrc=141\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; cat big | head -c 3; echo rc=$?"#,
                b"1\n2rc=141\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; cat big | cut -c1-2 | head -1; echo rc=$?"#,
                b"1\nrc=141\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; sort big | sed 1q; echo rc=$?"#,
                b"1\nrc=141\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; sort big | { read x; echo $x; }; echo rc=$?"#,
                b"1\nrc=141\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; sort big | tr 1 2 | head -1; echo rc=$?"#,
                b"2\nrc=141\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; tr 1 2 < big | head -1; echo rc=$?"#,
                b"2\nrc=141\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; tr 1 2 < big | grep -q 5; echo rc=$?"#,
                b"rc=141\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; tr 1 2 < big | head -5 | head -4 | head -3; echo rc=$?"#,
                b"2\n2\n3\nrc=141\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; tr 1 2 < big | sort | head -1; echo rc=$?"#,
                b"2\nrc=141\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; seq 1 100000 | tr 1 2 | grep -m1 1; echo rc=$?"#,
                b"rc=1\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; seq 1 100000 | tr 1 2 | head -c 3; echo rc=$?"#,
                b"2\n2rc=141\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; seq 1 100000 | tr 1 2 | cut -c1-2 | head -1; echo rc=$?"#,
                b"2\nrc=141\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; seq 1 100000 | tee /dev/null | sed 1q; echo rc=$?"#,
                b"1\nrc=141\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; seq 1 100000 | tee /dev/null | { read x; echo $x; }; echo rc=$?"#,
                b"1\nrc=141\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; seq 1 100000 | tee /dev/null | tr 1 2 | head -1; echo rc=$?"#,
                b"2\nrc=141\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; cat big | cat | head -1; echo rc=$?"#,
                b"1\nrc=141\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; cat big | cat | grep -q 5; echo rc=$?"#,
                b"rc=141\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; cat big | cat | head -5 | head -4 | head -3; echo rc=$?"#,
                b"1\n2\n3\nrc=141\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; cat big | cat | sort | head -1; echo rc=$?"#,
                b"1\nrc=141\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; yes | head -c 200000 | grep -m1 1; echo rc=$?"#,
                b"rc=1\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; yes | head -c 200000 | head -c 3; echo rc=$?"#,
                b"y\nyrc=141\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; yes | head -c 200000 | cut -c1-2 | head -1; echo rc=$?"#,
                b"y\nrc=141\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; seq 1 2000 > small; seq 1 100 | sed 1q; echo rc=$?"#,
                b"1\nrc=0\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; seq 1 2000 > small; seq 1 2000 | sed 1q; echo rc=$?"#,
                b"1\nrc=0\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; seq 1 2000 > small; cat small | sed 1q; echo rc=$?"#,
                b"1\nrc=0\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; seq 1 2000 > small; echo hi | sed 1q; echo rc=$?"#,
                b"hi\nrc=0\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; seq 1 100000 | head -99999 | tail -1; echo rc=$?"#,
                b"99999\nrc=0\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; set -e; cat big | head -1; echo after"#,
                b"1\n",
                141,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; if seq 1 100000 | grep -q 3; then echo yes; else echo no; fi"#,
                b"no\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; ! seq 1 100000 | head -1; echo rc=$?"#,
                b"1\nrc=0\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; seq 1 100000 | head -1 || echo failed"#,
                b"1\nfailed\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; seq 1 100000 | head -99999 | tail -1; echo rc=$?"#,
                b"99999\nrc=0\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; cat big | head -299999 | tail -1; echo rc=$?"#,
                b"299999\nrc=0\n",
                0,
            ),
        ],
    );
}

#[test]
fn loops_are_141_by_the_number_of_lines_the_reader_left() {
    check(
        "lp",
        &[
            (
                r#"seq 1 300000 > big; set -o pipefail; i=0; while [ $i -lt 100 ]; do echo $i; i=$((i+1)); done | head -1; echo rc=$?"#,
                b"0\nrc=0\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; i=0; while [ $i -lt 5000 ]; do echo $i; i=$((i+1)); done | head -1; echo rc=$?"#,
                b"0\nrc=141\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; i=0; while [ $i -lt 20000 ]; do echo $i; i=$((i+1)); done | head -1; echo rc=$?"#,
                b"0\nrc=141\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; for i in $(seq 1 3000); do echo $i; done | head -1; echo rc=$?"#,
                b"1\nrc=141\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; { seq 1 100000; } | head -1; echo rc=$?"#,
                b"1\nrc=141\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; if true; then seq 1 100000; fi | head -1; echo rc=$?"#,
                b"1\nrc=141\n",
                0,
            ),
        ],
    );
}

#[test]
fn a_writer_that_finished_first_keeps_its_own_status() {
    check(
        "sm",
        &[
            (
                r#"seq 1 300000 > big; set -o pipefail; seq 1 2000 > small; seq 1 100 | head -1; echo rc=$?"#,
                b"1\nrc=0\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; seq 1 2000 > small; seq 1 100 | sed 1q; echo rc=$?"#,
                b"1\nrc=0\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; seq 1 2000 > small; seq 1 100 | { read x; echo $x; }; echo rc=$?"#,
                b"1\nrc=0\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; seq 1 2000 > small; seq 1 2000 | head -1; echo rc=$?"#,
                b"1\nrc=0\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; seq 1 2000 > small; seq 1 2000 | sed 1q; echo rc=$?"#,
                b"1\nrc=0\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; seq 1 2000 > small; seq 1 2000 | { read x; echo $x; }; echo rc=$?"#,
                b"1\nrc=0\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; seq 1 2000 > small; cat small | head -1; echo rc=$?"#,
                b"1\nrc=0\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; seq 1 2000 > small; cat small | sed 1q; echo rc=$?"#,
                b"1\nrc=0\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; seq 1 2000 > small; cat small | { read x; echo $x; }; echo rc=$?"#,
                b"1\nrc=0\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; seq 1 2000 > small; echo hi | head -1; echo rc=$?"#,
                b"hi\nrc=0\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; seq 1 2000 > small; echo hi | sed 1q; echo rc=$?"#,
                b"hi\nrc=0\n",
                0,
            ),
            (
                r#"seq 1 300000 > big; set -o pipefail; seq 1 2000 > small; echo hi | { read x; echo $x; }; echo rc=$?"#,
                b"hi\nrc=0\n",
                0,
            ),
        ],
    );
}

#[test]
fn read_drops_one_closing_separator_from_the_last_name() {
    check(
        "rd",
        &[
            (
                r#"printf '%s\n' 'a:b:c:' | { IFS=: read a b c; echo "[$a][$b][$c]"; }"#,
                b"[a][b][c]\n",
                0,
            ),
            (
                r#"printf '%s\n' 'a:b:c:' | { IFS=, read a b c; echo "[$a][$b][$c]"; }"#,
                b"[a:b:c:][][]\n",
                0,
            ),
            (
                r#"printf '%s\n' 'a:b:c:' | { IFS=: read a; echo "[$a]"; }"#,
                b"[a:b:c:]\n",
                0,
            ),
            (
                r#"printf '%s\n' 'a:b:c::' | { IFS=: read a b c; echo "[$a][$b][$c]"; }"#,
                b"[a][b][c::]\n",
                0,
            ),
            (
                r#"printf '%s\n' 'a:b:c::' | { IFS=, read a b c; echo "[$a][$b][$c]"; }"#,
                b"[a:b:c::][][]\n",
                0,
            ),
            (
                r#"printf '%s\n' 'a:b:c::' | { IFS=: read a; echo "[$a]"; }"#,
                b"[a:b:c::]\n",
                0,
            ),
            (
                r#"printf '%s\n' 'a:b:c: ' | { IFS=: read a b c; echo "[$a][$b][$c]"; }"#,
                b"[a][b][c: ]\n",
                0,
            ),
            (
                r#"printf '%s\n' 'a:b:c: ' | { IFS=, read a b c; echo "[$a][$b][$c]"; }"#,
                b"[a:b:c: ][][]\n",
                0,
            ),
            (
                r#"printf '%s\n' 'a:b:c: ' | { IFS=: read a; echo "[$a]"; }"#,
                b"[a:b:c: ]\n",
                0,
            ),
            (
                r#"printf '%s\n' 'a:b' | { IFS=: read a b c; echo "[$a][$b][$c]"; }"#,
                b"[a][b][]\n",
                0,
            ),
            (
                r#"printf '%s\n' 'a:b' | { IFS=, read a b c; echo "[$a][$b][$c]"; }"#,
                b"[a:b][][]\n",
                0,
            ),
            (
                r#"printf '%s\n' 'a:b' | { IFS=: read a; echo "[$a]"; }"#,
                b"[a:b]\n",
                0,
            ),
            (
                r#"printf '%s\n' '::' | { IFS=: read a b c; echo "[$a][$b][$c]"; }"#,
                b"[][][]\n",
                0,
            ),
            (
                r#"printf '%s\n' '::' | { IFS=, read a b c; echo "[$a][$b][$c]"; }"#,
                b"[::][][]\n",
                0,
            ),
            (
                r#"printf '%s\n' '::' | { IFS=: read a; echo "[$a]"; }"#,
                b"[::]\n",
                0,
            ),
            (
                r#"printf '%s\n' ':::' | { IFS=: read a b c; echo "[$a][$b][$c]"; }"#,
                b"[][][]\n",
                0,
            ),
            (
                r#"printf '%s\n' ':::' | { IFS=, read a b c; echo "[$a][$b][$c]"; }"#,
                b"[:::][][]\n",
                0,
            ),
            (
                r#"printf '%s\n' ':::' | { IFS=: read a; echo "[$a]"; }"#,
                b"[:::]\n",
                0,
            ),
            (
                r#"printf '%s\n' 'a:b::' | { IFS=: read a b c; echo "[$a][$b][$c]"; }"#,
                b"[a][b][]\n",
                0,
            ),
            (
                r#"printf '%s\n' 'a:b::' | { IFS=, read a b c; echo "[$a][$b][$c]"; }"#,
                b"[a:b::][][]\n",
                0,
            ),
            (
                r#"printf '%s\n' 'a:b::' | { IFS=: read a; echo "[$a]"; }"#,
                b"[a:b::]\n",
                0,
            ),
            (
                r#"printf '%s\n' 'a:b:c:d:' | { IFS=: read a b c; echo "[$a][$b][$c]"; }"#,
                b"[a][b][c:d:]\n",
                0,
            ),
            (
                r#"printf '%s\n' 'a:b:c:d:' | { IFS=, read a b c; echo "[$a][$b][$c]"; }"#,
                b"[a:b:c:d:][][]\n",
                0,
            ),
            (
                r#"printf '%s\n' 'a:b:c:d:' | { IFS=: read a; echo "[$a]"; }"#,
                b"[a:b:c:d:]\n",
                0,
            ),
            (
                r#"printf '%s\n' 'a:' | { IFS=: read a b c; echo "[$a][$b][$c]"; }"#,
                b"[a][][]\n",
                0,
            ),
            (
                r#"printf '%s\n' 'a:' | { IFS=, read a b c; echo "[$a][$b][$c]"; }"#,
                b"[a:][][]\n",
                0,
            ),
            (
                r#"printf '%s\n' 'a:' | { IFS=: read a; echo "[$a]"; }"#,
                b"[a]\n",
                0,
            ),
            (
                r#"printf '%s\n' 'a::' | { IFS=: read a b c; echo "[$a][$b][$c]"; }"#,
                b"[a][][]\n",
                0,
            ),
            (
                r#"printf '%s\n' 'a::' | { IFS=, read a b c; echo "[$a][$b][$c]"; }"#,
                b"[a::][][]\n",
                0,
            ),
            (
                r#"printf '%s\n' 'a::' | { IFS=: read a; echo "[$a]"; }"#,
                b"[a::]\n",
                0,
            ),
            (
                r#"printf '%s\n' ':' | { IFS=: read a b c; echo "[$a][$b][$c]"; }"#,
                b"[][][]\n",
                0,
            ),
            (
                r#"printf '%s\n' ':' | { IFS=, read a b c; echo "[$a][$b][$c]"; }"#,
                b"[:][][]\n",
                0,
            ),
            (
                r#"printf '%s\n' ':' | { IFS=: read a; echo "[$a]"; }"#,
                b"[]\n",
                0,
            ),
            (
                r#"printf '%s\n' '1,2,3,' | { IFS=: read a b c; echo "[$a][$b][$c]"; }"#,
                b"[1,2,3,][][]\n",
                0,
            ),
            (
                r#"printf '%s\n' '1,2,3,' | { IFS=, read a b c; echo "[$a][$b][$c]"; }"#,
                b"[1][2][3]\n",
                0,
            ),
            (
                r#"printf '%s\n' '1,2,3,' | { IFS=: read a; echo "[$a]"; }"#,
                b"[1,2,3,]\n",
                0,
            ),
            (
                r#"printf '%s\n' 'a b c ' | { IFS=': ' read a b c; echo "[$a][$b][$c]"; }"#,
                b"[a][b][c]\n",
                0,
            ),
            (
                r#"printf '%s\n' 'a b c ' | { IFS=', ' read a b c; echo "[$a][$b][$c]"; }"#,
                b"[a][b][c]\n",
                0,
            ),
            (
                r#"printf '%s\n' 'a b c:' | { IFS=': ' read a b c; echo "[$a][$b][$c]"; }"#,
                b"[a][b][c]\n",
                0,
            ),
            (
                r#"printf '%s\n' 'a b c:' | { IFS=', ' read a b c; echo "[$a][$b][$c]"; }"#,
                b"[a][b][c:]\n",
                0,
            ),
            (
                r#"printf '%s\n' 'a b c : ' | { IFS=': ' read a b c; echo "[$a][$b][$c]"; }"#,
                b"[a][b][c]\n",
                0,
            ),
            (
                r#"printf '%s\n' 'a b c : ' | { IFS=', ' read a b c; echo "[$a][$b][$c]"; }"#,
                b"[a][b][c :]\n",
                0,
            ),
            (
                r#"printf '%s\n' 'a b c::' | { IFS=': ' read a b c; echo "[$a][$b][$c]"; }"#,
                b"[a][b][c::]\n",
                0,
            ),
            (
                r#"printf '%s\n' 'a b c::' | { IFS=', ' read a b c; echo "[$a][$b][$c]"; }"#,
                b"[a][b][c::]\n",
                0,
            ),
            (
                r#"printf '%s\n' 'a : b ::' | { IFS=': ' read a b c; echo "[$a][$b][$c]"; }"#,
                b"[a][b][]\n",
                0,
            ),
            (
                r#"printf '%s\n' 'a : b ::' | { IFS=', ' read a b c; echo "[$a][$b][$c]"; }"#,
                b"[a][:][b ::]\n",
                0,
            ),
            (
                r#"printf '%s\n' ' a : b : c : ' | { IFS=': ' read a b c; echo "[$a][$b][$c]"; }"#,
                b"[a][b][c]\n",
                0,
            ),
            (
                r#"printf '%s\n' ' a : b : c : ' | { IFS=', ' read a b c; echo "[$a][$b][$c]"; }"#,
                b"[a][:][b : c :]\n",
                0,
            ),
            (
                r#"printf '%s\n' 'a b c:d:' | { IFS=': ' read a b c; echo "[$a][$b][$c]"; }"#,
                b"[a][b][c:d:]\n",
                0,
            ),
            (
                r#"printf '%s\n' 'a b c:d:' | { IFS=', ' read a b c; echo "[$a][$b][$c]"; }"#,
                b"[a][b][c:d:]\n",
                0,
            ),
            (
                r#"printf '%s\n' 'a ,b,c ,' | { IFS=': ' read a b c; echo "[$a][$b][$c]"; }"#,
                b"[a][,b,c][,]\n",
                0,
            ),
            (
                r#"printf '%s\n' 'a ,b,c ,' | { IFS=', ' read a b c; echo "[$a][$b][$c]"; }"#,
                b"[a][b][c]\n",
                0,
            ),
            (
                r#"printf '%s\n' 'a b c d:' | { IFS=': ' read a b c; echo "[$a][$b][$c]"; }"#,
                b"[a][b][c d:]\n",
                0,
            ),
            (
                r#"printf '%s\n' 'a b c d:' | { IFS=', ' read a b c; echo "[$a][$b][$c]"; }"#,
                b"[a][b][c d:]\n",
                0,
            ),
            (
                r#"while true; do echo y; done | { read a; echo $a; }"#,
                b"y\n",
                0,
            ),
            (
                r#"while true; do echo y; done 2>/dev/null | { read a; echo $a; }"#,
                b"y\n",
                0,
            ),
            (
                r#"i=0; while true; do touch f$i; echo $i; i=$((i+1)); done | { read a; echo $a; }; ls | wc -l"#,
                b"0\n2\n",
                0,
            ),
        ],
    );
}

#[test]
fn a_producer_stops_through_filters_and_readers() {
    check(
        "st",
        &[
            (r#"while true; do echo y; done | head -2"#, b"y\ny\n", 0),
            (
                r#"while true; do echo y; done | cut -c1-2 | head -2"#,
                b"y\ny\n",
                0,
            ),
            (
                r#"while true; do echo y; done | tr y z | sed s/z/w/ | head -2"#,
                b"w\nw\n",
                0,
            ),
            (
                r#"while true; do echo y; done 2>/dev/null | { read a; echo $a; }"#,
                b"y\n",
                0,
            ),
            (
                r#"while true; do echo y; done | while read a; do echo $a; break; done"#,
                b"y\n",
                0,
            ),
            (
                r#"while true; do echo y; done 2>/dev/null | head -2 2>/dev/null"#,
                b"y\ny\n",
                0,
            ),
            (r#"while true; do echo y; done | grep -m2 y"#, b"y\ny\n", 0),
            (
                r#"while true; do echo y; done 2>/dev/null | grep -q y; echo rc=$?"#,
                b"rc=0\n",
                0,
            ),
            (
                r#"n=0; while true; do n=$((n+1)); echo $((n/2)); done | uniq | head -2"#,
                b"0\n1\n",
                0,
            ),
        ],
    );
}

#[test]
fn a_producer_that_forks_stops_at_its_first_write_after_the_reader_is_done() {
    check(
        "ef",
        &[
            (
                r#"i=0; while true; do touch f$i; echo $i; i=$((i+1)); done | head -2; ls | wc -l"#,
                b"0\n1\n3\n",
                0,
            ),
            (
                r#"i=0; while true; do touch f$i; echo $i; i=$((i+1)); done | head -1; ls | wc -l"#,
                b"0\n2\n",
                0,
            ),
            (
                r#"i=0; while true; do touch f$i; echo $i; i=$((i+1)); done | sed 2q; ls | wc -l"#,
                b"0\n1\n3\n",
                0,
            ),
            (
                r#"i=0; while true; do touch f$i; echo $i; i=$((i+1)); done | grep -m1 1; ls | wc -l"#,
                b"1\n3\n",
                0,
            ),
            (
                r#"i=0; while true; do touch f$i; echo $i; i=$((i+1)); done | { read a; echo $a; }; ls | wc -l"#,
                b"0\n2\n",
                0,
            ),
            (
                r#"i=0; while true; do touch f$i; echo $i; i=$((i+1)); done | while read a; do echo $a; break; done; ls | wc -l"#,
                b"0\n2\n",
                0,
            ),
            (
                r#"i=0; while true; do touch f$i; echo $i; i=$((i+1)); done 2>/dev/null | head -2; ls | wc -l"#,
                b"0\n1\n3\n",
                0,
            ),
            (
                r#"i=0; for x in 1 2 3 4 5 6 7 8; do touch f$i; echo $i; i=$((i+1)); done | head -2; ls | wc -l"#,
                b"0\n1\n3\n",
                0,
            ),
            (
                r#"i=0; while true; do touch f$i; echo $i; i=$((i+1)); done | head -2; echo rc=$?"#,
                b"0\n1\nrc=0\n",
                0,
            ),
        ],
    );
}

#[test]
fn a_group_as_first_stage_expands_before_later_stages_open_their_files() {
    check(
        "m2",
        &[
            (
                r#"echo x > a; touch q; { echo *; } | cat > o; cat o"#,
                b"a q\n",
                0,
            ),
            (
                r#"echo x > a; touch q; { echo *; } | sort > o; cat o"#,
                b"a q\n",
                0,
            ),
            (
                r#"echo x > a; touch q; { echo *; } | cat >> o; cat o"#,
                b"a q\n",
                0,
            ),
            (
                r#"echo x > a; touch q; { echo *; } | cat 2> o; cat o"#,
                b"a q\n",
                0,
            ),
            (
                r#"echo x > a; touch q; if true; then echo *; fi | sort > o; cat o"#,
                b"a q\n",
                0,
            ),
            (
                r#"echo x > a; touch q; { echo *; } | cat | sort | tee o; cat o"#,
                b"a q\na q\n",
                0,
            ),
            (
                r#"echo x > a; touch q; { ls; } | cat > o; cat o"#,
                b"a\no\nq\n",
                0,
            ),
            (
                r#"echo x > a; touch q; { touch z; echo *; } | cat > o; cat o"#,
                b"a o q z\n",
                0,
            ),
            (
                r#"echo x > a; touch q; { cat *; } | cat > o; cat o"#,
                b"x\n",
                0,
            ),
            (
                r#"echo x > a; touch q; { echo $(echo *); } | cat > o; cat o"#,
                b"a o q\n",
                0,
            ),
            (
                r#"echo x > a; touch q; { echo a; echo *; } | cat > o; cat o"#,
                b"a\na q\n",
                0,
            ),
            (
                r#"echo x > a; touch q; { wc -l *; } | cat > o; cat o"#,
                b"1 a\n0 q\n1 total\n",
                0,
            ),
            (
                r#"echo x > a; touch q; for f in *; do echo $f; done | cat > o; cat o"#,
                b"a\nq\n",
                0,
            ),
            (
                r#"echo x > a; touch q; echo * | cat > o; cat o"#,
                b"a q\n",
                0,
            ),
            (
                r#"echo x > a; touch q; ls | sort > o; cat o"#,
                b"a\no\nq\n",
                0,
            ),
        ],
    );
}

#[test]
fn a_redirected_loop_writes_its_stderr_as_each_command_ends() {
    check(
        "m3",
        &[
            (
                r#"echo x > a; for i in 1 2; do echo $i >&2; cat a; done 2> a; echo ---; cat a"#,
                b"1\n1\n2\n---\n1\n2\n",
                0,
            ),
            (
                r#"echo x > a; { echo 1 >&2; cat a; echo 2 >&2; cat a; } 2> a; echo ---; cat a"#,
                b"1\n1\n2\n---\n1\n2\n",
                0,
            ),
            (
                r#"echo x > a; for i in 1 2; do echo $i >&2; cat a; done 2>> a; echo ---; cat a"#,
                b"x\n1\nx\n1\n2\n---\nx\n1\n2\n",
                0,
            ),
            (
                r#"for i in 1 2; do echo $i; echo e$i >&2; done > o 2> p; cat o; cat p"#,
                b"1\n2\ne1\ne2\n",
                0,
            ),
        ],
    );
}

#[test]
fn usage_errors_bash_and_gnu_report_do_not_run_silently() {
    check(
        "m4",
        &[
            (
                r#"printf 'one two\nthree four\nfive\n' > f; set -- a b c; shift 1 2; echo "$# $*"; echo rc=$?"#,
                b"",
                1,
            ),
            (
                r#"printf 'one two\nthree four\nfive\n' > f; set -- a b c; shift 3; echo "$#"; echo rc=$?"#,
                b"0\nrc=0\n",
                0,
            ),
            (
                r#"printf 'one two\nthree four\nfive\n' > f; sed "2,3q" f; echo rc=$?"#,
                b"rc=1\n",
                0,
            ),
            (
                r#"printf 'one two\nthree four\nfive\n' > f; sed "2,4q" f; echo rc=$?"#,
                b"rc=1\n",
                0,
            ),
            (
                r#"printf 'one two\nthree four\nfive\n' > f; sed -n "2,3q" f; echo rc=$?"#,
                b"rc=1\n",
                0,
            ),
            (
                r#"printf 'one two\nthree four\nfive\n' > f; sed "1,2Q" f; echo rc=$?"#,
                b"rc=1\n",
                0,
            ),
            (
                r#"printf 'one two\nthree four\nfive\n' > f; sed "2,3{p;q}" f; echo rc=$?"#,
                b"one two\nthree four\nthree four\nrc=0\n",
                0,
            ),
            (
                r#"printf 'one two\nthree four\nfive\n' > f; sed "s/o/0/gg" f; echo rc=$?"#,
                b"rc=1\n",
                0,
            ),
            (
                r#"printf 'one two\nthree four\nfive\n' > f; sed "s/o/0/pp" f; echo rc=$?"#,
                b"rc=1\n",
                0,
            ),
            (
                r#"printf 'one two\nthree four\nfive\n' > f; sed "s/o/0/gp" f; echo rc=$?"#,
                b"0ne tw0\n0ne tw0\nthree f0ur\nthree f0ur\nfive\nrc=0\n",
                0,
            ),
            (
                r#"printf 'one two\nthree four\nfive\n' > f; sed "s/o/0/2g" f; echo rc=$?"#,
                b"one tw0\nthree four\nfive\nrc=0\n",
                0,
            ),
            (
                r#"printf 'one two\nthree four\nfive\n' > f; sed "s/o/0/2p3" f; echo rc=$?"#,
                b"rc=1\n",
                0,
            ),
            (
                r#"printf 'one two\nthree four\nfive\n' > f; sed "s/o/0/22" f; echo rc=$?"#,
                b"one two\nthree four\nfive\nrc=0\n",
                0,
            ),
            (
                r#"printf 'one two\nthree four\nfive\n' > f; cut -f- f; echo rc=$?"#,
                b"rc=1\n",
                0,
            ),
            (
                r#"printf 'one two\nthree four\nfive\n' > f; cut -d" " -f- f; echo rc=$?"#,
                b"rc=1\n",
                0,
            ),
            (
                r#"printf 'one two\nthree four\nfive\n' > f; cut -c- f; echo rc=$?"#,
                b"rc=1\n",
                0,
            ),
            (
                r#"printf 'one two\nthree four\nfive\n' > f; cut -f-2 f; echo rc=$?"#,
                b"one two\nthree four\nfive\nrc=0\n",
                0,
            ),
            (
                r#"printf 'one two\nthree four\nfive\n' > f; cut -f1- f; echo rc=$?"#,
                b"one two\nthree four\nfive\nrc=0\n",
                0,
            ),
            (
                r#"printf 'one two\nthree four\nfive\n' > f; cut -f1,- f; echo rc=$?"#,
                b"rc=1\n",
                0,
            ),
            (
                r#"printf 'one two\nthree four\nfive\n' > f; cut -c-3,5- f; echo rc=$?"#,
                b"onetwo\nthre four\nfiv\nrc=0\n",
                0,
            ),
            (
                r#"printf 'one two\nthree four\nfive\n' > f; printf "a%"; echo rc=$?"#,
                b"arc=1\n",
                0,
            ),
            (
                r#"printf 'one two\nthree four\nfive\n' > f; printf "%"; echo rc=$?"#,
                b"rc=1\n",
                0,
            ),
            (
                r#"printf 'one two\nthree four\nfive\n' > f; printf "%5"; echo rc=$?"#,
                b"rc=1\n",
                0,
            ),
            (
                r#"printf 'one two\nthree four\nfive\n' > f; printf "a%5.2"; echo rc=$?"#,
                b"arc=1\n",
                0,
            ),
            (
                r#"printf 'one two\nthree four\nfive\n' > f; printf "%s%" x; echo rc=$?"#,
                b"xrc=1\n",
                0,
            ),
            (
                r#"printf 'one two\nthree four\nfive\n' > f; printf "%d%" 3; echo rc=$?"#,
                b"3rc=1\n",
                0,
            ),
            (
                r#"printf 'one two\nthree four\nfive\n' > f; printf "%l"; echo rc=$?"#,
                b"rc=1\n",
                0,
            ),
            (
                r#"printf 'one two\nthree four\nfive\n' > f; printf "%ld\n" 5; echo rc=$?"#,
                b"5\nrc=0\n",
                0,
            ),
            (
                r#"printf 'one two\nthree four\nfive\n' > f; printf "%%\n"; echo rc=$?"#,
                b"%\nrc=0\n",
                0,
            ),
            (
                r#"printf 'one two\nthree four\nfive\n' > f; printf "a%%"; echo rc=$?"#,
                b"a%rc=0\n",
                0,
            ),
            (
                r#"printf 'one two\nthree four\nfive\n' > f; printf "%5%\n"; echo rc=$?"#,
                b"rc=1\n",
                0,
            ),
        ],
    );
}

#[test]
fn an_arithmetic_constant_past_64_bits_wraps() {
    check(
        "ar",
        &[
            (
                "echo $(( 999999999999999999999 )) $(( 0x10000000000000000 )) $(( 18446744073709551616 )) $(( 18446744073709551615 ))",
                b"3875820019684212735 0 0 -1\n",
                0,
            ),
            ("echo $(( 0777 )) $(( 0xff ))", b"511 255\n", 0),
        ],
    );
}
