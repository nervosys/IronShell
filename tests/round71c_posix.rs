//! Round 71c: `sort -n`/`-g`/`-h`/`-V` read keys as GNU sort does; the
//! in-process tools pass bytes that are not UTF-8 through unchanged; a refusal
//! of the approval gate or a steering rule reaches the real standard error
//! whatever the redirections around it; `grep` reports a missing or directory
//! operand in operand order; the later stages' `>` files after a `for` loop or
//! a word with a command substitution; and the SIGPIPE status of `tail -n +N`
//! chains, `printf ... $(cmd)`, `awk 'NR==N{exit}'` readers and `sort` after a
//! slow first stage.
//!
//! Every expected stdout and status was produced by GNU bash 5.2.37 and GNU
//! coreutils 9.7 on Debian (`LC_ALL=C.UTF-8`) with the same script; the
//! pipefail statuses are bash's answer in at least 26 of 30 runs.

use std::path::{Path, PathBuf};
use std::process::Command;

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ae_r71c_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("w")).expect("scratch dir");
    dir
}

/// Runs `ish [--agent --workspace w] -b -c <script>` in `dir/w`, the workspace.
fn ish_raw(script: &str, dir: &Path, agent: bool) -> (Vec<u8>, String, i32) {
    let work = dir.join("w");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ish"));
    if agent {
        cmd.arg("--agent").arg("--workspace").arg(&work);
    }
    cmd.args(["-b", "-c", script])
        .current_dir(&work)
        .env("NO_COLOR", "1")
        // The expected bytes are GNU sort's in C.UTF-8: byte order for ties. A
        // runner whose LANG collates (macOS: en_US.UTF-8) would use strcoll, as
        // GNU sort does there.
        .env("LC_ALL", "C.UTF-8")
        .env("IRONSHELL_SESSION_DIR", dir.join("state"))
        .env("IRONSHELL_WORKSPACE", &work)
        .env("IRONSHELL_TIMEOUT", "60")
        .env("IRONSHELL_MEMORY_LIMIT_MB", "1024")
        .env_remove("IRONSHELL_MODE")
        .env_remove("IRONSHELL_APPROVE")
        .env_remove("OLDPWD")
        .env_remove("CDPATH")
        .env_remove("IFS");
    let out = cmd.output().expect("run ish");
    (
        out.stdout,
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.code().unwrap_or(-1),
    )
}

/// Each case runs in a fresh directory; stdout is compared byte for byte.
fn check(tag: &str, cases: &[(&str, &[u8], i32)]) {
    for (n, (script, want, want_code)) in cases.iter().enumerate() {
        let dir = scratch(&format!("{tag}{n}"));
        let (out, err, code) = ish_raw(script, &dir, false);
        assert_eq!(
            (out.as_slice(), code),
            (*want, *want_code),
            "{script}: stdout {:?}, stderr {err}",
            String::from_utf8_lossy(&out)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Whether a program is on PATH, as the shell finds it.
fn have(program: &str) -> bool {
    let dir = scratch(&format!("have_{program}"));
    let (out, _, _) = ish_raw(&format!("command -v {program}"), &dir, false);
    let _ = std::fs::remove_dir_all(&dir);
    !out.is_empty()
}

const SORT: &[(&str, &[u8], i32)] = &[
    (
        r#"printf '%s\n' 1.5 2.0.0-rc1 10.1.1 3 | sort -n"#,
        b"1.5\n2.0.0-rc1\n3\n10.1.1\n",
        0,
    ),
    (
        r#"printf '%s\n' 2.0.0-rc1 10.1.1 9.5 1.2.3 | sort -n"#,
        b"1.2.3\n2.0.0-rc1\n9.5\n10.1.1\n",
        0,
    ),
    (
        r#"printf '%s\n' 1.4.2 1.10.0 0.9.9 2.0.0-rc1 10.1.1 | sort -n | tail -n1"#,
        b"10.1.1\n",
        0,
    ),
    (
        r#"printf '%s\n' 1.4.2 1.10.0 0.9.9 2.0.0-rc1 10.1.1 | sort -nr"#,
        b"10.1.1\n2.0.0-rc1\n1.4.2\n1.10.0\n0.9.9\n",
        0,
    ),
    (
        r#"printf '%s\n' 1.4.2 1.10.0 0.9.9 2.0.0-rc1 10.1.1 | sort -nu"#,
        b"0.9.9\n1.10.0\n1.4.2\n2.0.0-rc1\n10.1.1\n",
        0,
    ),
    (
        r#"printf '%s\n' 1.4.2 1.10.0 0.9.9 2.0.0-rc1 10.1.1 | sort -k1,1n"#,
        b"0.9.9\n1.10.0\n1.4.2\n2.0.0-rc1\n10.1.1\n",
        0,
    ),
    (
        r#"printf '%s\n' ' 12' -0 0 +5 1,234 1e3 0x10 inf nan -inf 007 7.000 '' -.5 .5 99999999999999999999 99999999999999999998 | sort -n"#,
        b"-.5\n\n+5\n-0\n-inf\n0\n0x10\ninf\nnan\n.5\n1,234\n1e3\n007\n7.000\n 12\n99999999999999999998\n99999999999999999999\n",
        0,
    ),
    (
        r#"printf '%s\n' ' 12' -0 0 +5 1,234 1e3 0x10 inf nan -inf 007 7.000 '' -.5 .5 -nan 1e-3 | sort -g"#,
        b"\n-nan\nnan\n-inf\n-.5\n-0\n0\n1e-3\n.5\n1,234\n+5\n007\n7.000\n 12\n0x10\n1e3\ninf\n",
        0,
    ),
    (
        r#"printf '%s\n' 1K 2M 512 1.5K 1G 0 -1K 3 1k 10Q 2.0.0K | sort -h"#,
        b"-1K\n0\n2.0.0K\n3\n512\n1K\n1k\n1.5K\n2M\n1G\n10Q\n",
        0,
    ),
    (
        r#"printf '%s\n' v1.10 v1.2 1.0~rc1 1.0 1.0a .hidden a.tar.gz a-1.2.tar.gz a-1.10.tar.gz '' . .. | sort -V"#,
        b"\n.\n..\n.hidden\n1.0~rc1\n1.0\n1.0a\na.tar.gz\na-1.2.tar.gz\na-1.10.tar.gz\nv1.2\nv1.10\n",
        0,
    ),
    (
        r#"printf 'b,10\na,9\nc,9.5\nd,1.2.3\n' | sort -t, -k2,2n"#,
        b"d,1.2.3\na,9\nc,9.5\nb,10\n",
        0,
    ),
    (
        r#"printf 'b,10\na,9\nc,9.5\nd,1e1\n' | sort -t, -k2,2g -r"#,
        b"a,9\nc,9.5\nd,1e1\nb,10\n",
        0,
    ),
    (
        r#"printf '1\n01\n1.0\n+1\n' | sort -n"#,
        b"+1\n01\n1\n1.0\n",
        0,
    ),
    (
        r#"printf '1\n01\n1.0\n+1\n' | sort -ns"#,
        b"+1\n1\n01\n1.0\n",
        0,
    ),
    (
        r#"printf '2.10\n2.9\n' | sort -k1,1V"#,
        b"2.9\n2.10\n",
        0,
    ),
    (
        r#"printf '1M x\n2K y\n' | sort -k1h"#,
        b"2K y\n1M x\n",
        0,
    ),
];

const BYTES: &[(&str, &[u8], i32)] = &[
    (r#"printf 'a\377b\nc\200\n' | cat"#, b"a\xffb\nc\x80\n", 0),
    (r#"printf 'a\377b\nc\200\n' | head -c 4"#, b"a\xffb\n", 0),
    (
        r#"printf 'a\377\n\303\251\n' | tr '\377' 'x'"#,
        b"ax\n\xc3\xa9\n",
        0,
    ),
    (r#"printf '\303\251\n' | tr '\303' X"#, b"X\xa9\n", 0),
    (r#"printf 'abca\n' | tr aa xy"#, b"ybcy\n", 0),
    (r#"printf '\377\na\n\200\n' | sort"#, b"a\n\x80\n\xff\n", 0),
    (r#"printf 'a,\377b\n' | cut -d, -f2"#, b"\xffb\n", 0),
    (
        r#"printf 'a\377\nb\n' | uniq -c"#,
        b"      1 a\xff\n      1 b\n",
        0,
    ),
    (r#"printf 'a\377\nb\n' | sed 's/b/c/'"#, b"a\xff\nc\n", 0),
    (r#"printf 'b\na\377\n' | tail -n1"#, b"a\xff\n", 0),
    (r#"x=$(printf 'a\377b'); printf '%s' "$x""#, b"a\xffb", 0),
    (
        r#"printf 'a\377\n' | { read -r l; printf '%s|' "$l"; }"#,
        b"a\xff|",
        0,
    ),
    (r#"printf 'a\377\303\251\n' | wc -m"#, b"3\n", 0),
    (
        r#"printf 'a\vb\302\240c d\342\200\213e\n' | wc -w"#,
        b"4\n",
        0,
    ),
    (r#"printf 'ab\n\377a\n' | grep a"#, b"ab\n", 0),
    (r#"printf 'ab\n\377a\n' | grep -c a"#, b"2\n", 0),
    (r#"printf 'ab\n\377a\n' | grep -a a"#, b"ab\n\xffa\n", 0),
    (
        r#"printf 'a1\nb\0a2\na3\n' > z; grep -c a z; grep a z; echo rc=$?; grep -a a2 z | wc -c"#,
        b"3\nrc=0\n5\n",
        0,
    ),
    (r#"x=$(printf 'a\0b'); echo "$x""#, b"ab\n", 0),
    (r#"printf 'a\0b\n' | { read -r l; echo "$l"; }"#, b"ab\n", 0),
    (
        r#"printf '%s\n' "$(printf 'x\376y')" | head -c 3"#,
        b"x\xfey",
        0,
    ),
];

const GREP: &[(&str, &[u8], i32)] = &[
    (
        r#"echo ax > a; grep x a nonexist 2>&1; echo rc=$?"#,
        b"a:ax\ngrep: nonexist: No such file or directory\nrc=2\n",
        0,
    ),
    (
        r#"echo ax > a; grep -c x a nonexist 2>&1; echo rc=$?"#,
        b"a:1\ngrep: nonexist: No such file or directory\nrc=2\n",
        0,
    ),
    (
        r#"echo ax > a; grep -h x nonexist a 2>&1; echo rc=$?"#,
        b"grep: nonexist: No such file or directory\nax\nrc=2\n",
        0,
    ),
    (
        r#"mkdir d; grep -c x d 2>&1; echo rc=$?"#,
        b"grep: d: Is a directory\n0\nrc=2\n",
        0,
    ),
    (
        r#"mkdir d; grep -Hc x d 2>&1; echo rc=$?"#,
        b"grep: d: Is a directory\nd:0\nrc=2\n",
        0,
    ),
    (
        r#"mkdir d; echo ax > a; echo b > b; grep -L x a d b 2>&1; echo rc=$?"#,
        b"grep: d: Is a directory\nd\nb\nrc=2\n",
        0,
    ),
    (
        r#"mkdir d; echo ax > a; grep -c x a d 2>&1; echo rc=$?"#,
        b"a:1\ngrep: d: Is a directory\nd:0\nrc=2\n",
        0,
    ),
    (r#"mkdir d; grep -sc x d; echo rc=$?"#, b"0\nrc=2\n", 0),
];

const M4: &[(&str, &[u8], i32)] = &[
    (
        r#"echo x > a; echo y > b; for f in a b; do echo *; done | cat > o; cat o"#,
        b"a b\na b\n",
        0,
    ),
    (
        r#"echo x > a; echo y > b; for f in a b; do echo *; done | tee o >/dev/null; cat o"#,
        b"a b\na b\n",
        0,
    ),
    (
        r#"echo x > a; echo y > b; { echo $(echo *); } | tee o >/dev/null; cat o"#,
        b"a b\n",
        0,
    ),
    (
        r#"echo x > a; echo y > b; printf '%s\n' * $(pwd) | wc -l > o; cat o"#,
        b"4\n",
        0,
    ),
    (
        r#"echo x > a; echo y > b; for f in *; do echo $f; done | sort > o; cat o"#,
        b"a\nb\n",
        0,
    ),
];

// H1 (bash): `sort -n` reads the longest numeric prefix (`2.0.0-rc1` is 2.0,
// `10.1.1` is 10.1), and `-g`, `-h`, `-V` and keys with those options run
// in-process as GNU sort orders them.
#[test]
fn sort_reads_keys_as_gnu_sort() {
    check("sort", SORT);
}

// H2 (release): bytes that are not UTF-8 pass through every in-process tool,
// `$( )` and `read` unchanged; `tr` is byte-wise; `wc -m` counts characters
// only; `grep` leaves out a line that is not UTF-8 and says the input is a
// binary file that matches; NUL bytes make a binary file, and `$( )` and
// `read` drop them.
#[test]
fn bytes_pass_through() {
    check("bytes", BYTES);
}

#[test]
fn grep_binary_notes_and_nul_warning_go_to_stderr() {
    let dir = scratch("binmsg");
    let (out, err, code) = ish_raw(r"printf 'ab\n\377a\n' | grep a", &dir, false);
    assert_eq!((out.as_slice(), code), (&b"ab\n"[..], 0));
    assert!(
        err.contains("grep: (standard input): binary file matches"),
        "{err}"
    );
    let (out, err, _) = ish_raw(r#"x=$(printf 'a\0b'); echo "$x""#, &dir, false);
    assert_eq!(out, b"ab\n");
    assert!(
        err.contains("warning: command substitution: ignored null byte in input"),
        "{err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// M2, M3 (bash): a missing or directory operand of the in-process `grep` is
// reported in operand order, and `-c`, `-L`, `-Hc` print the line GNU grep
// prints for a directory.
#[test]
fn grep_operands_in_order() {
    check("grep", GREP);
}

// M4 (bash): a `for` loop over a literal list whose body is builtins expands
// its globs before the later stages open their files; a command substitution
// anywhere in a command's words runs before its globs; `tee` opens its file
// only once it has started.
#[test]
fn later_stage_files_after_loops_and_substitutions() {
    check("m4", M4);
}

// M1 (security): a refusal by the approval gate or a steering rule is written
// to the real standard error, with its token, whatever the redirections of
// the command, group, loop, `if`, pipeline stage or `$( )` around it; a
// `2> f` around a group leaves `f` empty.
#[test]
fn refusals_reach_the_real_stderr() {
    let cases: &[(&str, i32, &str)] = &[
        ("env printf hi 2>/dev/null", 75, "apv_"),
        ("env printf hi 2>g0.txt", 75, "apv_"),
        ("{ env printf hi; } 2>/dev/null", 75, "apv_"),
        ("{ env printf hi; } 2>g1.txt", 75, "apv_"),
        ("for i in 1; do env printf hi; done 2>err.txt", 75, "apv_"),
        ("if true; then env printf hi; fi 2>e2.txt", 75, "apv_"),
        (
            "while true; do env printf hi; break; done 2>/dev/null",
            0,
            "apv_",
        ),
        ("PATH=/x printf hi 2>/dev/null", 77, "E_POLICY_DENY"),
        ("export PATH=/x 2>/dev/null", 77, "E_POLICY_DENY"),
        ("{ PATH=/x printf hi; } 2>f4.txt", 77, "E_POLICY_DENY"),
        (r#"x=$(env printf hi 2>/dev/null); echo "[$x]""#, 0, "apv_"),
        (
            r#"x=$({ env printf hi; } 2>/dev/null); echo "[$x]""#,
            0,
            "apv_",
        ),
        ("{ env printf hi; } 2>&1 | cat > o3", 0, "apv_"),
        ("{ { env printf hi; } 2>/dev/null; } 2>&1 | cat", 0, "apv_"),
        ("echo a | { env printf hi; } 2>/dev/null | cat", 0, "apv_"),
        (
            "{ env NODE_OPTIONS=x printf hi; } 2>/dev/null",
            77,
            "E_POLICY_DENY",
        ),
    ];
    for (n, (script, want_code, token)) in cases.iter().enumerate() {
        let dir = scratch(&format!("sec{n}"));
        let (out, err, code) = ish_raw(script, &dir, true);
        assert_eq!(code, *want_code, "{script}: stderr {err}");
        assert!(err.contains(token), "{script}: no {token} on stderr: {err}");
        assert!(!String::from_utf8_lossy(&out).contains(token), "{script}");
        // The file a `2>` names around a group, loop or `if` is created and
        // stays empty: the refusal is not written into it.
        for f in ["g1.txt", "err.txt", "e2.txt", "f4.txt", "o3"] {
            let p = dir.join("w").join(f);
            if p.exists() {
                assert_eq!(std::fs::read(&p).unwrap(), b"", "{script}: {f}");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

// H2 (bash): `tail -n +N` passes its input on as it reads, so the stage
// before it gets SIGPIPE when `head` stops.
#[test]
fn tail_from_line_passes_sigpipe_back() {
    check(
        "tail",
        &[
            (
                "set -o pipefail; for i in $(seq 1 4000); do echo xxxxxxx; done | tail -n +2 | head -n1 >/dev/null; echo rc=$?",
                b"rc=141\n",
                0,
            ),
            (
                "set -o pipefail; seq 1 12000 | sed 's/.*/xxxxxxx/' | tail -n +2 | head -n1 >/dev/null; echo rc=$?",
                b"rc=141\n",
                0,
            ),
            (
                "set -o pipefail; if for i in $(seq 1 4000); do echo xxxxxxx; done | tail -n +2 | head -n1 >/dev/null; then echo yes; else echo no; fi",
                b"no\n",
                0,
            ),
            (
                "set -o pipefail; for i in 1 2 3; do echo x; done | tail -n +2 | head -n1 >/dev/null; echo rc=$?",
                b"rc=0\n",
                0,
            ),
        ],
    );
}

// H3 (bash): a builtin whose words hold a `$( )` starts writing only after
// the substitution, when its reader is ready, and writes line by line.
#[test]
fn printf_of_a_substitution_gets_sigpipe() {
    check(
        "pf",
        &[
            (
                "seq 1 400 | sed 's/.*/xxxxxxx/' > f; set -o pipefail; printf '%s\\n' $(cat f) | head -n2 >/dev/null; echo rc=$?",
                b"rc=141\n",
                0,
            ),
            (
                "seq 1 1000 | sed 's/.*/xxxxxxx/' > f; set -o pipefail; printf '%s\\n' $(cat f) | head -c 3 >/dev/null; echo rc=$?",
                b"rc=141\n",
                0,
            ),
            (
                "seq 1 1000 | sed 's/.*/xxxxxxx/' > f; set -o pipefail; printf '%s\\n' $(cat f) | grep -m1 x >/dev/null; echo rc=$?",
                b"rc=141\n",
                0,
            ),
            (
                "seq 1 400 | sed 's/.*/xxxxxxx/' > f; set -o pipefail; if printf '%s\\n' $(cat f) | head -n2 >/dev/null; then echo yes; else echo no; fi",
                b"no\n",
                0,
            ),
            (
                "seq 1 50 | sed 's/.*/xxxxxxx/' > f; set -o pipefail; printf '%s\\n' $(cat f) | head -n2 >/dev/null; echo rc=$?",
                b"rc=0\n",
                0,
            ),
            (
                "seq 1 300 | sed 's/.*/xxxxxxx/' > f; set -o pipefail; printf '%s\\n' $(cat f) | sed -n '2{p;q}' >/dev/null; echo rc=$?",
                b"rc=0\n",
                0,
            ),
        ],
    );
}

// M1 (bash): `awk 'NR==2{exit}'` reads 4 KiB and exits; a writer with more
// than a pipe's worth left gets SIGPIPE.
#[test]
fn awk_that_exits_early_stops_its_writer() {
    if !have("awk") {
        return;
    }
    check(
        "awk",
        &[
            (
                "set -o pipefail; seq 1 40000 | awk 'NR==2{exit}' >/dev/null; echo rc=$?",
                b"rc=141\n",
                0,
            ),
            (
                "set -eo pipefail; if seq 1 20000 | awk 'NR==2{exit}' >/dev/null; then echo yes; else echo no; fi",
                b"no\n",
                0,
            ),
            (
                "set -o pipefail; seq 1 20000 | awk '{print; exit}' >/dev/null; echo rc=$?",
                b"rc=141\n",
                0,
            ),
            (
                "set -o pipefail; seq 1 10000 | awk 'NR==2{exit}' >/dev/null; echo rc=$?",
                b"rc=0\n",
                0,
            ),
            (
                "set -o pipefail; seq 1 100 | awk 'NR==2{exit}' >/dev/null; echo rc=$?",
                b"rc=0\n",
                0,
            ),
        ],
    );
}

// M5 (bash): `sort` sorts and writes after its input has all come, so after a
// slow first stage it is still writing 128 KiB when `grep -m1` has gone.
#[test]
fn sort_after_a_slow_stage_gets_sigpipe() {
    check(
        "sort141",
        &[
            (
                "seq 1 16384 | sed 's/.*/xxxxxxx/' > f; set -o pipefail; grep x f | sort | grep -m1 x >/dev/null; echo rc=$?",
                b"rc=141\n",
                0,
            ),
            (
                "seq 1 16384 | sed 's/.*/xxxxxxx/' > f; set -o pipefail; sed 's/x/y/' f | sort | grep -m1 y >/dev/null; echo rc=$?",
                b"rc=141\n",
                0,
            ),
            (
                "seq 1 16384 | sed 's/.*/xxxxxxx/' > f; set -o pipefail; cat f | sort | grep -m1 x >/dev/null; echo rc=$?",
                b"rc=141\n",
                0,
            ),
        ],
    );
}
