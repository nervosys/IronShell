//! Round 67c: differences between the in-process POSIX engine (`ish -b`) and
//! bash 5.2 and GNU coreutils found in round 67: tilde expansion in
//! assignments and operand words, `~+` and `~-`; which files a pipeline's later
//! stages have opened when the first stage expands its words; `<` and `>` on
//! one file in the order they are written; GNU grep's refusal of its own output
//! file; a redirected group that writes its file as each command ends; a loop
//! that feeds `head`, `sed Nq` or `grep -m` stopping with its reader; printf
//! widths in bytes; `head -c` on a pipe; `grep -H -h`.
//!
//! Every expected stdout and exit status in the `check` tables was produced by
//! GNU bash 5.2 and GNU coreutils on Debian with the same script. Cases that
//! cannot be run under bash (this shell's own decisions, `--timeout`) are
//! written by hand.

use std::path::{Path, PathBuf};
use std::process::Command;

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ae_r67c_{tag}_{}", std::process::id()));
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

/// A tilde prefix expands in an assignment value, after a colon, in a word that looks like an assignment, in the operand of `${x:-w}`, and as `~+` and `~-`.
#[test]
fn tilde_prefixes_expand_as_bash_expands_them() {
    check(
        "tilde",
        &[
            (
                "HOME=/foo; export P=~/b; echo $P",
                b"/foo/b\n",
                0,
            ),
            (
                "HOME=/foo; export P=~; echo $P",
                b"/foo\n",
                0,
            ),
            (
                "HOME=/foo; export P=~/b:~/c; echo $P",
                b"/foo/b:/foo/c\n",
                0,
            ),
            (
                "HOME=/foo; export PATH=~/bin:$PATH; echo ${PATH%%:*}",
                b"/foo/bin\n",
                0,
            ),
            (
                "HOME=/foo; export P=a:~/b; echo $P",
                b"a:/foo/b\n",
                0,
            ),
            (
                "HOME=/foo; export S=a=~; echo $S",
                b"a=~\n",
                0,
            ),
            (
                "HOME=/foo; export P=\"~/b\"; echo $P",
                b"~/b\n",
                0,
            ),
            (
                "HOME=/foo; a=~; echo $a",
                b"/foo\n",
                0,
            ),
            (
                "HOME=/foo; a=~/x:~; echo $a",
                b"/foo/x:/foo\n",
                0,
            ),
            (
                "HOME=/foo; echo a=~ a=~/b:~ x:~ --a=~ 1=~ a+=~",
                b"a=/foo a=/foo/b:/foo x:~ --a=~ 1=~ a+=/foo\n",
                0,
            ),
            (
                "HOME=/foo; echo ~ ~/x ~: ~:b \"~\" '~' \\~ ~\"\" ~'x'",
                b"/foo /foo/x /foo: /foo:b ~ ~ ~ ~ ~x\n",
                0,
            ),
            (
                "HOME=/foo; echo ${y:-~}; echo ${y:-~/z}; echo \"${y:-~}\"; echo a${y:-~}",
                b"/foo\n/foo/z\n~\na/foo\n",
                0,
            ),
            (
                "HOME=/foo; y=1; echo ${y:+~}; echo ${y:+~/a}",
                b"/foo\n/foo/a\n",
                0,
            ),
            (
                "HOME=/foo; echo ${y:=~}; echo $y",
                b"/foo\n/foo\n",
                0,
            ),
            (
                "mkdir sub; cd sub; [ ~+ = \"$PWD\" ] && echo plus; cd ..; [ ~- = \"$OLDPWD\" ] && echo minus; echo ~+/x | grep -c sub",
                b"plus\nminus\n0\n",
                1,
            ),
            (
                "HOME=/foo; echo ~nosuchuser_zz ~nosuchuser_zz/x a=~nosuchuser_zz",
                b"~nosuchuser_zz ~nosuchuser_zz/x a=~nosuchuser_zz\n",
                0,
            ),
            (
                "HOME=/foo; z=1; z+=~; echo $z; echo x=~ | tr = ' '",
                b"1/foo\nx /foo\n",
                0,
            ),
            (
                "HOME=/foo; unset OLDPWD; echo ~- ~-/x",
                b"~- ~-/x\n",
                0,
            ),
        ],
    );
}

/// Which files a pipeline's later stages have opened when the first stage expands its words: bash lists them for a program as first stage, and not for a builtin or a loop.
#[test]
fn the_first_stages_words_are_expanded_before_later_stages_open_their_files() {
    check(
        "opens",
        &[
            ("touch q a f; echo * | cat > o; cat o", b"a f q\n", 0),
            (
                "touch q a f; for x in *; do echo $x; done | sort > o; cat o",
                b"a\nf\nq\n",
                0,
            ),
            ("touch q a f; ls | cat > o; cat o", b"a\nf\no\nq\n", 0),
            ("touch q a f; ls | sort > o; cat o", b"a\nf\no\nq\n", 0),
            (
                "touch q a f; printf '%s\\n' * | cat > o; cat o",
                b"a\nf\nq\n",
                0,
            ),
            ("touch q a f; echo * | tee o | wc -w", b"3\n", 0),
            ("touch q a f; echo * | sort | cat > o; cat o", b"a f q\n", 0),
            (
                "touch q a f; echo $(echo *) | cat > o; cat o | wc -w",
                b"4\n",
                0,
            ),
            ("touch q a; { ls; } | cat > o; cat o", b"a\no\nq\n", 0),
            (
                "printf 'b\\na\\n' > f; sort f | cat > f; wc -c < f",
                b"0\n",
                0,
            ),
            (
                "printf 'b\\na\\n' > f; cat f | sort > f; wc -c < f",
                b"0\n",
                0,
            ),
            (
                "printf 'b\\na\\n' > f; cat f | cat > f; wc -c < f",
                b"0\n",
                0,
            ),
            ("touch q a f; echo * | cat > o 2>&1; cat o", b"a f q\n", 0),
            (
                "touch q; for x in *; do echo $x; done | sort >> o; cat o",
                b"q\n",
                0,
            ),
        ],
    );
}

/// `<` and `>` on one file, and a `<` that fails, take effect in the order they are written.
#[test]
fn redirections_are_performed_left_to_right() {
    check(
        "order",
        &[
            ("printf 'b\\na\\n' > f; sort < f > f; wc -c < f", b"0\n", 0),
            (
                "printf 'b\\na\\n' > f; tr a b < f > f; wc -c < f",
                b"0\n",
                0,
            ),
            ("printf 'b\\na\\n' > f; cat < f > f; wc -c < f", b"0\n", 0),
            ("printf 'b\\na\\n' > f; wc -c < f > f; cat f", b"0\n", 0),
            (
                "printf 'b\\na\\n' > f; x=$(cat < f > f); echo \"[$x]\"; wc -c < f",
                b"[]\n0\n",
                0,
            ),
            (
                "printf 'b\\na\\n' > f; tee f < f; echo rc=$?; wc -c < f",
                b"rc=0\n0\n",
                0,
            ),
            (
                "printf 'b\\na\\n' > f; cat < f >> f; echo rc=$?; wc -c < f",
                b"rc=1\n4\n",
                0,
            ),
            (
                "printf 'b\\na\\n' > f; cat - < f >> f; echo rc=$?; wc -c < f",
                b"rc=1\n4\n",
                0,
            ),
            (
                "printf 'b\\na\\n' > f; cat < f > f 2>&1; echo rc=$?; wc -c < f",
                b"rc=0\n0\n",
                0,
            ),
            (
                "echo x > a; cat > a < nonexist; echo rc=$?; wc -c < a",
                b"rc=1\n0\n",
                0,
            ),
            ("cat < nonexist > a; echo rc=$?; ls a", b"rc=1\n", 2),
            (
                "echo x > a; cat < a > b < nonexist; echo rc=$?; ls b",
                b"rc=1\nb\n",
                0,
            ),
            (
                "printf 'b\\na\\n' > f; head -c2 < f >> f; wc -c < f",
                b"6\n",
                0,
            ),
            (
                "printf 'b\\na\\n' > f; sort < f >> f; cat f",
                b"b\na\na\nb\n",
                0,
            ),
            (
                "printf 'b\\na\\n' > f; cat <<< hi < f > g; cat g",
                b"b\na\n",
                0,
            ),
            (
                "printf 'b\\na\\n' > f; cat < f <<< hi > g; cat g",
                b"hi\n",
                0,
            ),
        ],
    );
}

/// GNU grep refuses an input that is also its output; so does cat. Other tools read an emptied file.
#[test]
fn grep_refuses_its_own_output_file() {
    check(
        "same",
        &[
            (
                "printf 'b\\na\\n' > f; grep a f > f; echo rc=$?; wc -c < f",
                b"rc=2\n0\n",
                0,
            ),
            (
                "printf 'b\\na\\n' > f; grep a f >> f; echo rc=$?; wc -c < f",
                b"rc=2\n4\n",
                0,
            ),
            (
                "printf 'b\\na\\n' > f; grep a f > f 2> e; echo rc=$?; wc -c < f; cat e",
                b"rc=2\n0\ngrep: f: input file is also the output\n",
                0,
            ),
            (
                "printf 'b\\na\\n' > f; grep a < f > f 2> e; echo rc=$?; cat e",
                b"rc=2\ngrep: (standard input): input file is also the output\n",
                0,
            ),
            (
                "printf 'b\\na\\n' > f; grep a < f >> f 2> e; echo rc=$?; cat e",
                b"rc=2\ngrep: (standard input): input file is also the output\n",
                0,
            ),
            (
                "printf 'b\\na\\n' > f; grep -c a f > f; echo rc=$?; cat f",
                b"rc=1\n0\n",
                0,
            ),
            (
                "printf 'b\\na\\n' > f; grep -q a f > f; echo rc=$?; wc -c < f",
                b"rc=1\n0\n",
                0,
            ),
            (
                "printf 'b\\na\\n' > f; grep -l a f > f; echo rc=$?; wc -c < f",
                b"rc=1\n0\n",
                0,
            ),
            (
                "printf 'b\\na\\n' > f; grep -m1 a f > f; echo rc=$?; wc -c < f",
                b"rc=1\n0\n",
                0,
            ),
            (
                "printf 'b\\na\\n' > f; grep -m2 a f > f 2> e; echo rc=$?; cat e",
                b"rc=2\ngrep: f: input file is also the output\n",
                0,
            ),
            (
                "printf 'b\\na\\n' > f; grep -s a f > f; echo rc=$?; wc -c < f",
                b"rc=2\n0\n",
                0,
            ),
            (
                "printf 'b\\na\\n' > f; : > e; grep a f e > f 2> g; echo rc=$?; cat g",
                b"rc=2\ngrep: f: input file is also the output\n",
                0,
            ),
            (
                "printf 'b\\na\\n' > f; : > e; grep -h a e f > f 2> g; echo rc=$?; cat g",
                b"rc=2\ngrep: f: input file is also the output\n",
                0,
            ),
            (
                "printf 'b\\na\\n' > f; grep -v zz f > f 2> g; echo rc=$?; cat g",
                b"rc=2\ngrep: f: input file is also the output\n",
                0,
            ),
            (
                "printf 'b\\na\\n' > f; head f > f; tail f > f; sort f > f; uniq f > f; wc -c < f",
                b"0\n",
                0,
            ),
            ("printf 'b\\na\\n' > f; wc f > f; cat f", b"0 0 0 f\n", 0),
        ],
    );
}

/// A command inside a redirected loop or group sees what the earlier ones wrote to the same file.
#[test]
fn a_redirected_group_writes_as_each_command_ends() {
    check(
        "stream",
        &[
            (
                "mkdir build; echo 123 > build/a; for f in build/*; do echo \"$(basename $f) $(wc -c < $f)\"; done > build/manifest.txt; cat build/manifest.txt",
                b"a 4\nmanifest.txt 4\n",
                0,
            ),
            (
                "echo in > in; { echo a; cat in; wc -c < o; } > o; cat o",
                b"a\nin\n5\n",
                0,
            ),
            (
                "echo in > in; echo a | { cat; wc -c < o; } > o; cat o",
                b"a\n2\n",
                0,
            ),
            (
                "printf 'p\\nq\\n' > in; while read l; do echo $l; wc -c < o; done < in > o; cat o",
                b"p\n2\nq\n6\n",
                0,
            ),
            (
                "{ echo a; { echo b; wc -c < o; }; } > o; cat o",
                b"a\nb\n4\n",
                0,
            ),
            (
                "for i in 1 2 3; do echo $i; wc -l < o; done > o; cat o",
                b"1\n1\n2\n3\n3\n5\n",
                0,
            ),
            (
                "{ echo a; cat o; } > o; echo rc=$?; cat o",
                b"rc=1\na\n",
                0,
            ),
            (
                "{ echo a; echo b; } >> o; { echo c; wc -l < o; } >> o; cat o",
                b"a\nb\nc\n3\n",
                0,
            ),
            (
                "if true; then echo x; wc -c < o; fi > o; cat o",
                b"x\n2\n",
                0,
            ),
        ],
    );
}

/// A loop that feeds head, sed Nq, grep -m or grep -q stops when the reader is done; under pipefail its status is 141.
#[test]
fn a_producer_stops_once_its_reader_has_all_it_takes() {
    check(
        "stop",
        &[
            (
                "while true; do echo y; done | head -3",
                b"y\ny\ny\n",
                0,
            ),
            (
                "set -o pipefail; while true; do echo y; done | head -3; echo $?",
                b"y\ny\ny\n141\n",
                0,
            ),
            (
                "while true; do echo y; done | head -c 5 | wc -c",
                b"5\n",
                0,
            ),
            (
                "while true; do echo y; done | sed 2q",
                b"y\ny\n",
                0,
            ),
            (
                "while true; do echo y; done | grep -m1 y",
                b"y\n",
                0,
            ),
            (
                "while true; do echo y; done | grep -q y; echo $?",
                b"0\n",
                0,
            ),
            (
                "set -o pipefail; while true; do echo y; done | grep -q y; echo $?",
                b"141\n",
                0,
            ),
            (
                "while true; do echo y; done | cat | head -2",
                b"y\ny\n",
                0,
            ),
            (
                "set -o pipefail; for i in 1 2 3 4 5; do echo $i; done | head -2; echo $?",
                b"1\n2\n0\n",
                0,
            ),
            (
                "set -o pipefail; for i in $(seq 1 200000); do echo $i; done | head -2; echo $?",
                b"1\n2\n141\n",
                0,
            ),
            (
                "i=0; while true; do i=$((i+1)); echo $i; done | head -2",
                b"1\n2\n",
                0,
            ),
            (
                "yes | head -2; seq 1 3000000 | head -2",
                b"y\ny\n1\n2\n",
                0,
            ),
            (
                "while true; do echo y; done | head -3 > o; cat o",
                b"y\ny\ny\n",
                0,
            ),
            (
                "set -o pipefail; i=0; while [ $i -lt 100000 ]; do i=$((i+1)); echo $i; done | grep -m2 9; echo $?",
                b"9\n19\n141\n",
                0,
            ),
        ],
    );
}

/// printf counts bytes, head -c leaves the rest of a pipe, grep -H -h: the last wins, tee names itself in its errors.
#[test]
fn small_differences_in_printf_head_grep_and_tee() {
    check(
        "low",
        &[
            (
                "printf '%5s|\\n' 'é'; printf '%-5s|\\n' 'é'; printf '%.1s|\\n' 'é'; printf '%c|\\n' 'é'",
                b"   \xc3\xa9|\n\xc3\xa9   |\n\xc3|\n\xc3|\n",
                0,
            ),
            (
                "printf '%.2s|\\n' 'éa'; printf '%3.1s|\\n' 'ab'; printf '%5s|\\n' 'abc'",
                b"\xc3\xa9|\n  a|\n  abc|\n",
                0,
            ),
            (
                "printf '1\\n2\\n3\\n' | { head -c2; cat; }",
                b"1\n2\n3\n",
                0,
            ),
            (
                "printf '1\\n2\\n3\\n' > f; { head -c2; cat; } < f",
                b"1\n2\n3\n",
                0,
            ),
            (
                "printf 'a\\n' > f; grep -H -h a f; grep -h -H a f; grep -Hh a f; grep -hH a f; grep --no-filename -H a f",
                b"a\nf:a\na\nf:a\nf:a\n",
                0,
            ),
            (
                "printf 'a\\n' > f; echo x | tee nodir/f; echo rc=$?",
                b"x\nrc=1\n",
                0,
            ),
        ],
    );
}

/// `~` is exactly `$HOME`: `[ ~ = "$HOME" ]` holds and `${P#"$HOME"}` strips,
/// with HOME set to a backslash path and with it unset (on Windows `$HOME` is
/// written with `/`, as `$PWD` is).
#[test]
fn tilde_and_home_agree() {
    let dir = scratch("home");
    let script = r#"[ ~ = "$HOME" ] && echo same; P=~/b; echo "${P#"$HOME"}""#;
    for home in [Some(r"C:\Users\someone"), None] {
        let work = dir.join("w");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ish"));
        cmd.args(["-b", "-c", script])
            .current_dir(&work)
            .env("NO_COLOR", "1")
            .env("IRONSHELL_SESSION_DIR", dir.join("state"))
            .env("IRONSHELL_WORKSPACE", &work)
            .env_remove("IRONSHELL_MODE");
        match home {
            Some(h) => cmd.env("HOME", h),
            None => cmd.env_remove("HOME"),
        };
        let out = cmd.output().expect("run ish");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n"),
            "same\n/b\n",
            "HOME {home:?}: stderr {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `--timeout` that stops a pipeline does not print what an earlier stage had
/// buffered for the next one: `timeout 2 bash -c 'while true; do echo y; done
/// | wc -l'` prints nothing, and the earlier stage's output is not dumped.
#[test]
fn a_timeout_does_not_dump_the_output_of_a_stage_that_feeds_another() {
    let dir = scratch("timeout");
    let (out, err, code) = ish_raw_env(
        "while true; do echo y; done | wc -l",
        &dir,
        &[("IRONSHELL_TIMEOUT", "3")],
    );
    assert_eq!(code, 69, "stderr {err}");
    assert!(
        out.len() < 64,
        "{} bytes of the first stage reached stdout",
        out.len()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// In agent mode a later stage that runs a program opens its files only after
/// the approval gate, also when the first stage's words are expanded first
/// (round 66's rule holds with the deferred opens).
#[test]
fn a_later_stage_program_still_waits_for_the_gate_in_agent_mode() {
    let dir = scratch("agent");
    let work = dir.join("w");
    std::fs::write(work.join("a"), b"keep\n").unwrap();
    for script in [
        "echo * | env printf y > a",
        "for f in *; do echo $f; done | env printf y >> a",
    ] {
        let (out, err, code) = ish_raw_env(script, &dir, &[("IRONSHELL_MODE", "agent")]);
        assert_eq!(code, 75, "{script}: stdout {out:?} stderr {err}");
        assert_eq!(
            std::fs::read(work.join("a")).unwrap(),
            b"keep\n",
            "{script}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}
