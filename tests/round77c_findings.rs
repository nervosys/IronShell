//! Round 77c: findings of the round 76 tester.
//!
//! - M3: `sed -i` stops at a directory operand (`couldn't edit d: not a regular
//!   file`, status 4) and leaves the later files alone; with a `$` address a
//!   directory after the first file is passed over as GNU sed's look-ahead does.
//! - M2: `[[=x=]]` and `[[.x.]]` in `sed`, `grep`, the `${x#p}` trims and
//!   globs, and GNU's errors and statuses for invalid brackets (`[[:foo:]]`,
//!   `[a-c-e]`, a reversed range, a non-ASCII range end, `[[.hyphen.]]` as a
//!   range end, `[:alpha:]`).
//! - M1: the `I` flag of `sed` and `grep -i` fold non-ASCII case as glibc does
//!   (simple `towupper` on both sides), in the shell and without a program.
//! - LOW: `$'\u0000'` ends the word; `cut -d $'\n'` with `-s` and
//!   `--output-delimiter`; `wc - -`; `printf %d` of U+10FFC0 and up; `printf %q`
//!   of C1 controls; `[ x/../a -ef a ]` with a missing `x`.
//!
//! Every expected stdout and status was produced by GNU bash 5.2 with GNU
//! coreutils 9.7, sed 4.9 and grep 3.11 (`LC_ALL=C.UTF-8`) running the same script.

use std::path::{Path, PathBuf};
use std::process::Command;

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ae_r77c_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("w")).expect("scratch dir");
    dir
}

/// Runs `ish -b -c <script>` in `dir/w`.
fn ish_raw(script: &str, dir: &Path) -> (Vec<u8>, String, i32) {
    let work = dir.join("w");
    let out = Command::new(env!("CARGO_BIN_EXE_ish"))
        .args(["-b", "-c", script])
        .current_dir(&work)
        .env("NO_COLOR", "1")
        .env("LC_ALL", "C.UTF-8")
        .env("IRONSHELL_SESSION_DIR", dir.join("state"))
        .env("IRONSHELL_TIMEOUT", "60")
        .env("IRONSHELL_MEMORY_LIMIT_MB", "1024")
        .env_remove("IRONSHELL_MODE")
        .env_remove("IRONSHELL_WORKSPACE")
        .env_remove("IRONSHELL_APPROVE")
        .env_remove("OLDPWD")
        .env_remove("CDPATH")
        .env_remove("IFS")
        .output()
        .expect("run ish");
    (
        out.stdout,
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.code().unwrap_or(-1),
    )
}

/// Each case runs in a fresh directory; stdout is compared byte for byte (the
/// status is part of the script's own output where the case prints it).
fn check(tag: &str, cases: &[(&str, &[u8])]) {
    let mut bad = Vec::new();
    for (n, (script, want)) in cases.iter().enumerate() {
        let dir = scratch(&format!("{tag}{n}"));
        let (out, err, _) = ish_raw(script, &dir);
        if out.as_slice() != *want {
            bad.push(format!(
                "{script}\n  want {:?}\n  got  {:?}\n  stderr {err}",
                String::from_utf8_lossy(want),
                String::from_utf8_lossy(&out)
            ));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
    assert!(
        bad.is_empty(),
        "{} of {} differ:\n{}",
        bad.len(),
        cases.len(),
        bad.join("\n")
    );
}

#[test]
fn sed_in_place_stops_at_a_directory() {
    check(
        "m3",
        &[
            (
                "printf 'a\\nb\\n' > f; printf 'x\\ny\\n' > g; mkdir d; sed -i p d f 2>/dev/null; echo rc=$?; cat f g; ls; echo \"status=$?\"",
                b"rc=4\na\nb\nx\ny\nd\nf\ng\nstatus=0\n",
            ),
            (
                "printf 'a\\nb\\n' > f; printf 'x\\ny\\n' > g; mkdir d; sed -i.bak p f d g 2>/dev/null; echo rc=$?; cat f g; ls; echo \"status=$?\"",
                b"rc=4\na\na\nb\nb\nx\ny\nd\nf\nf.bak\ng\nstatus=0\n",
            ),
            (
                "printf 'a\\nb\\n' > f; printf 'x\\ny\\n' > g; mkdir d; sed -i p f nofile g 2>/dev/null; echo rc=$?; cat f g; ls; echo \"status=$?\"",
                b"rc=2\na\na\nb\nb\nx\nx\ny\ny\nd\nf\ng\nstatus=0\n",
            ),
            (
                "printf 'a\\nb\\n' > f; printf 'x\\ny\\n' > g; mkdir d; sed -i p d 2>/dev/null; echo rc=$?; cat f g; ls; echo \"status=$?\"",
                b"rc=4\na\nb\nx\ny\nd\nf\ng\nstatus=0\n",
            ),
            (
                "printf 'a\\nb\\n' > f; printf 'x\\ny\\n' > g; mkdir d; sed -i p . f 2>/dev/null; echo rc=$?; cat f g; ls; echo \"status=$?\"",
                b"rc=4\na\nb\nx\ny\nd\nf\ng\nstatus=0\n",
            ),
            (
                "printf 'a\\nb\\n' > f; printf 'x\\ny\\n' > g; mkdir d; sed -i p nofile d f 2>/dev/null; echo rc=$?; cat f g; ls; echo \"status=$?\"",
                b"rc=4\na\nb\nx\ny\nd\nf\ng\nstatus=0\n",
            ),
            (
                "printf 'a\\nb\\n' > f; printf 'x\\ny\\n' > g; mkdir d; sed -i -n 1p f g 2>/dev/null; echo rc=$?; cat f g; ls; echo \"status=$?\"",
                b"rc=0\na\nx\nd\nf\ng\nstatus=0\n",
            ),
            (
                "printf 'a\\nb\\n' > f; printf 'x\\ny\\n' > g; mkdir d; sed -n '$p' f d g 2>&1; echo rc=$?; echo \"status=$?\"",
                b"y\nrc=0\nstatus=0\n",
            ),
            (
                "printf 'a\\nb\\n' > f; printf 'x\\ny\\n' > g; mkdir d; sed -n 1p f d g 2>&1; echo rc=$?; echo \"status=$?\"",
                b"sed: read error on d: Is a directory\na\nrc=4\nstatus=0\n",
            ),
        ],
    );
}

#[test]
fn round78_sed_directory_and_empty_regex() {
    check(
        "r78sed",
        &[
            (
                "printf '' > f; printf 'x\\ny\\n' > g; mkdir d; sed -n '$p' f d g 2>&1; echo rc=$?",
                b"sed: read error on d: Is a directory\nrc=4\n",
            ),
            (
                "printf 'x' | sed -n '/é/I{s//X/Ig;p}' 2>&1; echo rc=$?",
                b"sed: -e expression #1, char 14: cannot specify modifiers on empty regexp\nrc=1\n",
            ),
            (
                "printf 'x' | sed -n '//Ip' 2>&1; echo rc=$?",
                b"sed: -e expression #1, char 3: cannot specify modifiers on empty regexp\nrc=1\n",
            ),
        ],
    );
}

#[test]
fn round78_simple_case_mapping_and_single_line_fields() {
    check(
        "r78text",
        &[
            (
                "printf 'ᾀᾈᾐᾘᾠᾨᾳᾼῃῌῳῼ\\n' | sed 's/[ᾀᾐᾠᾳῃῳ]/X/Ig'",
                b"XXXXXXXXXXXX\n",
            ),
            ("printf 'ᾀᾈ\\n' | grep -io 'ᾈ'", "ᾀ\nᾈ\n".as_bytes()),
            (
                r#"x=$'a\c@b'; printf '[%s](%d)\n' "$x" "${#x}""#,
                b"[a](1)\n",
            ),
            (r"printf 'x\n' | cut -d $'\n' -sf1", b"x\n"),
            (r"printf 'x\n' | cut -d $'\n' -sf2", b""),
            (r"printf 'x\n' | cut -d $'\n' -sf1,2", b"x\n"),
            (r"printf 'x' | cut -d $'\n' -sf1", b""),
            (r"printf '\n' | cut -d $'\n' -sf1", b"\n"),
        ],
    );
}

#[test]
fn brackets_equivalence_collating_and_errors() {
    check(
        "m2",
        &[
            (
                "printf 'a-b.c e\\xc3\\xa9E z\\n' > s.txt; sed \"s/[[=e=]]/X/g\" s.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"a-b.c X\xc3\xa9E z\nrc=0\nstatus=0\n",
            ),
            (
                "printf 'a-b.c e\\xc3\\xa9E z\\n' > s.txt; grep -o '[[=e=]]' s.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"e\nrc=0\nstatus=0\n",
            ),
            (
                "printf 'a-b.c e\\xc3\\xa9E z\\n' > s.txt; sed \"s/[[=a=]b]/X/g\" s.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"X-X.c e\xc3\xa9E z\nrc=0\nstatus=0\n",
            ),
            (
                "printf 'a-b.c e\\xc3\\xa9E z\\n' > s.txt; grep -o '[[=a=]b]' s.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"a\nb\nrc=0\nstatus=0\n",
            ),
            (
                "printf 'a-b.c e\\xc3\\xa9E z\\n' > s.txt; sed \"s/[^[=e=]]/X/g\" s.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"XXXXXXeXXXX\nrc=0\nstatus=0\n",
            ),
            (
                "printf 'a-b.c e\\xc3\\xa9E z\\n' > s.txt; grep -o '[^[=e=]]' s.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"a\n-\nb\n.\nc\n \n\xc3\xa9\nE\n \nz\nrc=0\nstatus=0\n",
            ),
            (
                "printf 'a-b.c e\\xc3\\xa9E z\\n' > s.txt; sed \"s/[[.-.]]/X/g\" s.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"aXb.c e\xc3\xa9E z\nrc=0\nstatus=0\n",
            ),
            (
                "printf 'a-b.c e\\xc3\\xa9E z\\n' > s.txt; grep -o '[[.-.]]' s.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"-\nrc=0\nstatus=0\n",
            ),
            (
                "printf 'a-b.c e\\xc3\\xa9E z\\n' > s.txt; sed \"s/[[.hyphen.]]/X/g\" s.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"sed: -e expression #1, char 18: Invalid collation character\nrc=1\nstatus=0\n",
            ),
            (
                "printf 'a-b.c e\\xc3\\xa9E z\\n' > s.txt; grep -o '[[.hyphen.]]' s.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"grep: Invalid collation character\nrc=2\nstatus=0\n",
            ),
            (
                "printf 'a-b.c e\\xc3\\xa9E z\\n' > s.txt; sed \"s/[[.space.]]/X/g\" s.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"sed: -e expression #1, char 17: Invalid collation character\nrc=1\nstatus=0\n",
            ),
            (
                "printf 'a-b.c e\\xc3\\xa9E z\\n' > s.txt; grep -o '[[.space.]]' s.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"grep: Invalid collation character\nrc=2\nstatus=0\n",
            ),
            (
                "printf 'a-b.c e\\xc3\\xa9E z\\n' > s.txt; sed \"s/[[.a.]-c]/X/g\" s.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"X-X.X e\xc3\xa9E z\nrc=0\nstatus=0\n",
            ),
            (
                "printf 'a-b.c e\\xc3\\xa9E z\\n' > s.txt; grep -o '[[.a.]-c]' s.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"a\nb\nc\nrc=0\nstatus=0\n",
            ),
            (
                "printf 'a-b.c e\\xc3\\xa9E z\\n' > s.txt; sed \"s/[[:foo:]]/X/g\" s.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"sed: -e expression #1, char 15: Invalid character class name\nrc=1\nstatus=0\n",
            ),
            (
                "printf 'a-b.c e\\xc3\\xa9E z\\n' > s.txt; grep -o '[[:foo:]]' s.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"grep: Invalid character class name\nrc=2\nstatus=0\n",
            ),
            (
                "printf 'a-b.c e\\xc3\\xa9E z\\n' > s.txt; sed \"s/[[:alpha]]/X/g\" s.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"sed: -e expression #1, char 16: unterminated `s' command\nrc=1\nstatus=0\n",
            ),
            (
                "printf 'a-b.c e\\xc3\\xa9E z\\n' > s.txt; grep -o '[[:alpha]]' s.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"grep: Unmatched [, [^, [:, [., or [=\nrc=2\nstatus=0\n",
            ),
            (
                "printf 'a-b.c e\\xc3\\xa9E z\\n' > s.txt; sed \"s/[a-c-e]/X/g\" s.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"sed: -e expression #1, char 13: Invalid range end\nrc=1\nstatus=0\n",
            ),
            (
                "printf 'a-b.c e\\xc3\\xa9E z\\n' > s.txt; grep -o '[a-c-e]' s.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"grep: Invalid range end\nrc=2\nstatus=0\n",
            ),
            (
                "printf 'a-b.c e\\xc3\\xa9E z\\n' > s.txt; sed \"s/[c-a]/X/g\" s.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"sed: -e expression #1, char 11: Invalid range end\nrc=1\nstatus=0\n",
            ),
            (
                "printf 'a-b.c e\\xc3\\xa9E z\\n' > s.txt; grep -o '[c-a]' s.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"grep: Invalid range end\nrc=2\nstatus=0\n",
            ),
            (
                "printf 'a-b.c e\\xc3\\xa9E z\\n' > s.txt; sed \"s/[a-é]/X/g\" s.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"sed: -e expression #1, char 12: Invalid collation character\nrc=1\nstatus=0\n",
            ),
            (
                "printf 'a-b.c e\\xc3\\xa9E z\\n' > s.txt; grep -o '[a-é]' s.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"grep: Invalid collation character\nrc=2\nstatus=0\n",
            ),
            (
                "printf 'a-b.c e\\xc3\\xa9E z\\n' > s.txt; sed \"s/[[.hyphen.]-z]/X/g\" s.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"sed: -e expression #1, char 20: Invalid collation character\nrc=1\nstatus=0\n",
            ),
            (
                "printf 'a-b.c e\\xc3\\xa9E z\\n' > s.txt; grep -o '[[.hyphen.]-z]' s.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"grep: Invalid collation character\nrc=2\nstatus=0\n",
            ),
            (
                "printf 'a-b.c e\\xc3\\xa9E z\\n' > s.txt; sed \"s/[[=ab=]]/X/g\" s.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"sed: -e expression #1, char 14: Invalid collation character\nrc=1\nstatus=0\n",
            ),
            (
                "printf 'a-b.c e\\xc3\\xa9E z\\n' > s.txt; grep -o '[[=ab=]]' s.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"grep: Invalid collation character\nrc=2\nstatus=0\n",
            ),
            (
                "printf 'a-b.c e\\xc3\\xa9E z\\n' > s.txt; sed \"s/[[.ab.]]/X/g\" s.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"sed: -e expression #1, char 14: Invalid collation character\nrc=1\nstatus=0\n",
            ),
            (
                "printf 'a-b.c e\\xc3\\xa9E z\\n' > s.txt; grep -o '[[.ab.]]' s.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"grep: Invalid collation character\nrc=2\nstatus=0\n",
            ),
            (
                "printf 'a-b.c e\\xc3\\xa9E z\\n' > s.txt; sed \"s/[[:digit:]-z]/X/g\" s.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"sed: -e expression #1, char 19: Invalid range end\nrc=1\nstatus=0\n",
            ),
            (
                "printf 'a-b.c e\\xc3\\xa9E z\\n' > s.txt; grep -o '[[:digit:]-z]' s.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"grep: Invalid range end\nrc=2\nstatus=0\n",
            ),
            (
                "printf 'a-b.c e\\xc3\\xa9E z\\n' > s.txt; sed \"s/[a/X/g\" s.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"sed: -e expression #1, char 8: unterminated `s' command\nrc=1\nstatus=0\n",
            ),
            (
                "printf 'a-b.c e\\xc3\\xa9E z\\n' > s.txt; grep -o '[a' s.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"grep: Unmatched [, [^, [:, [., or [=\nrc=2\nstatus=0\n",
            ),
            (
                "printf 'a-b.c e\\xc3\\xa9E z\\n' > s.txt; sed \"s/[[=e/X/g\" s.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"sed: -e expression #1, char 10: unterminated `s' command\nrc=1\nstatus=0\n",
            ),
            (
                "printf 'a-b.c e\\xc3\\xa9E z\\n' > s.txt; grep -o '[[=e' s.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"grep: Unmatched [, [^, [:, [., or [=\nrc=2\nstatus=0\n",
            ),
            (
                "printf 'a-b.c e\\xc3\\xa9E z\\n' > s.txt; sed \"s/[:alpha:]/X/g\" s.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"sed: character class syntax is [[:space:]], not [:space:]\nrc=4\nstatus=0\n",
            ),
            (
                "printf 'a-b.c e\\xc3\\xa9E z\\n' > s.txt; grep -o '[:alpha:]' s.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"grep: character class syntax is [[:space:]], not [:space:]\nrc=2\nstatus=0\n",
            ),
            (
                "printf 'a-b.c e\\xc3\\xa9E z\\n' > s.txt; sed \"s/[[:alpha:][:space:]]/X/g\" s.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"X-X.XXXXXXX\nrc=0\nstatus=0\n",
            ),
            (
                "printf 'a-b.c e\\xc3\\xa9E z\\n' > s.txt; grep -o '[[:alpha:][:space:]]' s.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"a\nb\nc\n \ne\n\xc3\xa9\nE\n \nz\nrc=0\nstatus=0\n",
            ),
            (
                "x='ab-e.c'; echo \"${x#[[=e=]]}|${x##*[[=e=]]}|${x%[[=e=]]}|${x%%[[=e=]]*}\"; echo \"status=$?\"",
                b"ab-e.c|.c|ab-e.c|ab-\nstatus=0\n",
            ),
            (
                "mkdir gl; cd gl; touch a b e c ./-; echo [[=e=]]; cd ..; rm -rf gl; echo \"status=$?\"",
                b"e\nstatus=0\n",
            ),
            (
                "x='ab-e.c'; echo \"${x#[[.-.]]}|${x##*[[.-.]]}|${x%[[.-.]]}|${x%%[[.-.]]*}\"; echo \"status=$?\"",
                b"ab-e.c|e.c|ab-e.c|ab\nstatus=0\n",
            ),
            (
                "mkdir gl; cd gl; touch a b e c ./-; echo [[.-.]]; cd ..; rm -rf gl; echo \"status=$?\"",
                b"-\nstatus=0\n",
            ),
            (
                "x='ab-e.c'; echo \"${x#[[.hyphen.]]}|${x##*[[.hyphen.]]}|${x%[[.hyphen.]]}|${x%%[[.hyphen.]]*}\"; echo \"status=$?\"",
                b"ab-e.c|e.c|ab-e.c|ab\nstatus=0\n",
            ),
            (
                "mkdir gl; cd gl; touch a b e c ./-; echo [[.hyphen.]]; cd ..; rm -rf gl; echo \"status=$?\"",
                b"-\nstatus=0\n",
            ),
            (
                "x='ab-e.c'; echo \"${x#[[:foo:]]}|${x##*[[:foo:]]}|${x%[[:foo:]]}|${x%%[[:foo:]]*}\"; echo \"status=$?\"",
                b"ab-e.c|ab-e.c|ab-e.c|ab-e.c\nstatus=0\n",
            ),
            (
                "mkdir gl; cd gl; touch a b e c ./-; echo [[:foo:]]; cd ..; rm -rf gl; echo \"status=$?\"",
                b"[[:foo:]]\nstatus=0\n",
            ),
            (
                "x='ab-e.c'; echo \"${x#[a-c-e]}|${x##*[a-c-e]}|${x%[a-c-e]}|${x%%[a-c-e]*}\"; echo \"status=$?\"",
                b"b-e.c||ab-e.|\nstatus=0\n",
            ),
            (
                "mkdir gl; cd gl; touch a b e c ./-; echo [a-c-e]; cd ..; rm -rf gl; echo \"status=$?\"",
                b"- a b c e\nstatus=0\n",
            ),
            (
                "x='ab-e.c'; echo \"${x#[[=a=]]}|${x##*[[=a=]]}|${x%[[=a=]]}|${x%%[[=a=]]*}\"; echo \"status=$?\"",
                b"b-e.c|b-e.c|ab-e.c|\nstatus=0\n",
            ),
            (
                "mkdir gl; cd gl; touch a b e c ./-; echo [[=a=]]; cd ..; rm -rf gl; echo \"status=$?\"",
                b"a\nstatus=0\n",
            ),
            (
                "x='ab-e.c'; echo \"${x#[^[=e=]]}|${x##*[^[=e=]]}|${x%[^[=e=]]}|${x%%[^[=e=]]*}\"; echo \"status=$?\"",
                b"ab-e.c|ab-e.c|ab-e.c|ab-e.c\nstatus=0\n",
            ),
            (
                "mkdir gl; cd gl; touch a b e c ./-; echo [^[=e=]]; cd ..; rm -rf gl; echo \"status=$?\"",
                b"[^[=e=]]\nstatus=0\n",
            ),
            (
                "x='ab-e.c'; echo \"${x#[[.a.]-c]}|${x##*[[.a.]-c]}|${x%[[.a.]-c]}|${x%%[[.a.]-c]*}\"; echo \"status=$?\"",
                b"b-e.c||ab-e.|\nstatus=0\n",
            ),
            (
                "mkdir gl; cd gl; touch a b e c ./-; echo [[.a.]-c]; cd ..; rm -rf gl; echo \"status=$?\"",
                b"a b c\nstatus=0\n",
            ),
            (
                "x='ab-e.c'; echo \"${x#[[.[=]x]}|${x##*[[.[=]x]}|${x%[[.[=]x]}|${x%%[[.[=]x]*}\"; echo \"status=$?\"",
                b"ab-e.c|ab-e.c|ab-e.c|ab-e.c\nstatus=0\n",
            ),
            (
                "mkdir gl; cd gl; touch a b e c ./-; echo [[.[=]x]; cd ..; rm -rf gl; echo \"status=$?\"",
                b"[[.[=]x]\nstatus=0\n",
            ),
        ],
    );
}

#[test]
fn case_folding_of_non_ascii() {
    check(
        "m1",
        &[
            (
                "printf '\\xc3\\x89\\xc3\\xa9 \\xc3\\x89COLE \\xc3\\xa9cole\\n\\xce\\xa3\\xcf\\x83\\xcf\\x82 K k\\n\\xe2\\x84\\xaa kelvin\\n\\xc4\\xb0\\xc4\\xb1Ii\\n\\xd0\\xb6\\xd0\\x96\\n' > t.txt; sed 's/é/X/Ig' t.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"XX XCOLE Xcole\n\xce\xa3\xcf\x83\xcf\x82 K k\n\xe2\x84\xaa kelvin\n\xc4\xb0\xc4\xb1Ii\n\xd0\xb6\xd0\x96\nrc=0\nstatus=0\n",
            ),
            (
                "printf '\\xc3\\x89\\xc3\\xa9 \\xc3\\x89COLE \\xc3\\xa9cole\\n\\xce\\xa3\\xcf\\x83\\xcf\\x82 K k\\n\\xe2\\x84\\xaa kelvin\\n\\xc4\\xb0\\xc4\\xb1Ii\\n\\xd0\\xb6\\xd0\\x96\\n' > t.txt; sed 's/É/X/Ig' t.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"XX XCOLE Xcole\n\xce\xa3\xcf\x83\xcf\x82 K k\n\xe2\x84\xaa kelvin\n\xc4\xb0\xc4\xb1Ii\n\xd0\xb6\xd0\x96\nrc=0\nstatus=0\n",
            ),
            (
                "printf '\\xc3\\x89\\xc3\\xa9 \\xc3\\x89COLE \\xc3\\xa9cole\\n\\xce\\xa3\\xcf\\x83\\xcf\\x82 K k\\n\\xe2\\x84\\xaa kelvin\\n\\xc4\\xb0\\xc4\\xb1Ii\\n\\xd0\\xb6\\xd0\\x96\\n' > t.txt; sed -n '/école/Ip' t.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"\xc3\x89\xc3\xa9 \xc3\x89COLE \xc3\xa9cole\nrc=0\nstatus=0\n",
            ),
            (
                "printf '\\xc3\\x89\\xc3\\xa9 \\xc3\\x89COLE \\xc3\\xa9cole\\n\\xce\\xa3\\xcf\\x83\\xcf\\x82 K k\\n\\xe2\\x84\\xaa kelvin\\n\\xc4\\xb0\\xc4\\xb1Ii\\n\\xd0\\xb6\\xd0\\x96\\n' > t.txt; sed 's/σ/X/Ig' t.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"\xc3\x89\xc3\xa9 \xc3\x89COLE \xc3\xa9cole\nXXX K k\n\xe2\x84\xaa kelvin\n\xc4\xb0\xc4\xb1Ii\n\xd0\xb6\xd0\x96\nrc=0\nstatus=0\n",
            ),
            (
                "printf '\\xc3\\x89\\xc3\\xa9 \\xc3\\x89COLE \\xc3\\xa9cole\\n\\xce\\xa3\\xcf\\x83\\xcf\\x82 K k\\n\\xe2\\x84\\xaa kelvin\\n\\xc4\\xb0\\xc4\\xb1Ii\\n\\xd0\\xb6\\xd0\\x96\\n' > t.txt; sed 's/k/X/Ig' t.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"\xc3\x89\xc3\xa9 \xc3\x89COLE \xc3\xa9cole\n\xce\xa3\xcf\x83\xcf\x82 X X\n\xe2\x84\xaa Xelvin\n\xc4\xb0\xc4\xb1Ii\n\xd0\xb6\xd0\x96\nrc=0\nstatus=0\n",
            ),
            (
                "printf '\\xc3\\x89\\xc3\\xa9 \\xc3\\x89COLE \\xc3\\xa9cole\\n\\xce\\xa3\\xcf\\x83\\xcf\\x82 K k\\n\\xe2\\x84\\xaa kelvin\\n\\xc4\\xb0\\xc4\\xb1Ii\\n\\xd0\\xb6\\xd0\\x96\\n' > t.txt; sed 's/i/X/Ig' t.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"\xc3\x89\xc3\xa9 \xc3\x89COLE \xc3\xa9cole\n\xce\xa3\xcf\x83\xcf\x82 K k\n\xe2\x84\xaa kelvXn\n\xc4\xb0XXX\n\xd0\xb6\xd0\x96\nrc=0\nstatus=0\n",
            ),
            (
                "printf '\\xc3\\x89\\xc3\\xa9 \\xc3\\x89COLE \\xc3\\xa9cole\\n\\xce\\xa3\\xcf\\x83\\xcf\\x82 K k\\n\\xe2\\x84\\xaa kelvin\\n\\xc4\\xb0\\xc4\\xb1Ii\\n\\xd0\\xb6\\xd0\\x96\\n' > t.txt; sed 's/[é]/X/Ig' t.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"XX XCOLE Xcole\n\xce\xa3\xcf\x83\xcf\x82 K k\n\xe2\x84\xaa kelvin\n\xc4\xb0\xc4\xb1Ii\n\xd0\xb6\xd0\x96\nrc=0\nstatus=0\n",
            ),
            (
                "printf '\\xc3\\x89\\xc3\\xa9 \\xc3\\x89COLE \\xc3\\xa9cole\\n\\xce\\xa3\\xcf\\x83\\xcf\\x82 K k\\n\\xe2\\x84\\xaa kelvin\\n\\xc4\\xb0\\xc4\\xb1Ii\\n\\xd0\\xb6\\xd0\\x96\\n' > t.txt; sed 's/[[:upper:]]/X/Ig' t.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"XX XXXXX XXXXX\nXXX X X\nX XXXXXX\nXXXX\nXX\nrc=0\nstatus=0\n",
            ),
            (
                "printf '\\xc3\\x89\\xc3\\xa9 \\xc3\\x89COLE \\xc3\\xa9cole\\n\\xce\\xa3\\xcf\\x83\\xcf\\x82 K k\\n\\xe2\\x84\\xaa kelvin\\n\\xc4\\xb0\\xc4\\xb1Ii\\n\\xd0\\xb6\\xd0\\x96\\n' > t.txt; sed 's/[[:lower:]]/X/Ig' t.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"XX XXXXX XXXXX\nXXX X X\nX XXXXXX\nXXXX\nXX\nrc=0\nstatus=0\n",
            ),
            (
                "printf '\\xc3\\x89\\xc3\\xa9 \\xc3\\x89COLE \\xc3\\xa9cole\\n\\xce\\xa3\\xcf\\x83\\xcf\\x82 K k\\n\\xe2\\x84\\xaa kelvin\\n\\xc4\\xb0\\xc4\\xb1Ii\\n\\xd0\\xb6\\xd0\\x96\\n' > t.txt; sed 's/[^[:upper:]]/X/Ig' t.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"\xc3\x89\xc3\xa9X\xc3\x89COLEX\xc3\xa9cole\n\xce\xa3\xcf\x83\xcf\x82XKXk\n\xe2\x84\xaaXkelvin\n\xc4\xb0\xc4\xb1Ii\n\xd0\xb6\xd0\x96\nrc=0\nstatus=0\n",
            ),
            (
                "printf '\\xc3\\x89\\xc3\\xa9 \\xc3\\x89COLE \\xc3\\xa9cole\\n\\xce\\xa3\\xcf\\x83\\xcf\\x82 K k\\n\\xe2\\x84\\xaa kelvin\\n\\xc4\\xb0\\xc4\\xb1Ii\\n\\xd0\\xb6\\xd0\\x96\\n' > t.txt; sed -E 's/(é|ж)+/X/Ig' t.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"X XCOLE Xcole\n\xce\xa3\xcf\x83\xcf\x82 K k\n\xe2\x84\xaa kelvin\n\xc4\xb0\xc4\xb1Ii\nX\nrc=0\nstatus=0\n",
            ),
            (
                "printf '\\xc3\\x89\\xc3\\xa9 \\xc3\\x89COLE \\xc3\\xa9cole\\n\\xce\\xa3\\xcf\\x83\\xcf\\x82 K k\\n\\xe2\\x84\\xaa kelvin\\n\\xc4\\xb0\\xc4\\xb1Ii\\n\\xd0\\xb6\\xd0\\x96\\n' > t.txt; grep -i 'é' t.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"\xc3\x89\xc3\xa9 \xc3\x89COLE \xc3\xa9cole\nrc=0\nstatus=0\n",
            ),
            (
                "printf '\\xc3\\x89\\xc3\\xa9 \\xc3\\x89COLE \\xc3\\xa9cole\\n\\xce\\xa3\\xcf\\x83\\xcf\\x82 K k\\n\\xe2\\x84\\xaa kelvin\\n\\xc4\\xb0\\xc4\\xb1Ii\\n\\xd0\\xb6\\xd0\\x96\\n' > t.txt; grep -io 'σ' t.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"\xce\xa3\n\xcf\x83\n\xcf\x82\nrc=0\nstatus=0\n",
            ),
            (
                "printf '\\xc3\\x89\\xc3\\xa9 \\xc3\\x89COLE \\xc3\\xa9cole\\n\\xce\\xa3\\xcf\\x83\\xcf\\x82 K k\\n\\xe2\\x84\\xaa kelvin\\n\\xc4\\xb0\\xc4\\xb1Ii\\n\\xd0\\xb6\\xd0\\x96\\n' > t.txt; grep -ic 'k' t.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"2\nrc=0\nstatus=0\n",
            ),
            (
                "printf '\\xc3\\x89\\xc3\\xa9 \\xc3\\x89COLE \\xc3\\xa9cole\\n\\xce\\xa3\\xcf\\x83\\xcf\\x82 K k\\n\\xe2\\x84\\xaa kelvin\\n\\xc4\\xb0\\xc4\\xb1Ii\\n\\xd0\\xb6\\xd0\\x96\\n' > t.txt; grep -ic '[[:lower:]]' t.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"5\nrc=0\nstatus=0\n",
            ),
            (
                "printf '\\xc3\\x89\\xc3\\xa9 \\xc3\\x89COLE \\xc3\\xa9cole\\n\\xce\\xa3\\xcf\\x83\\xcf\\x82 K k\\n\\xe2\\x84\\xaa kelvin\\n\\xc4\\xb0\\xc4\\xb1Ii\\n\\xd0\\xb6\\xd0\\x96\\n' > t.txt; grep -iF 'école' t.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"\xc3\x89\xc3\xa9 \xc3\x89COLE \xc3\xa9cole\nrc=0\nstatus=0\n",
            ),
            (
                "printf '\\xc3\\x89\\xc3\\xa9 \\xc3\\x89COLE \\xc3\\xa9cole\\n\\xce\\xa3\\xcf\\x83\\xcf\\x82 K k\\n\\xe2\\x84\\xaa kelvin\\n\\xc4\\xb0\\xc4\\xb1Ii\\n\\xd0\\xb6\\xd0\\x96\\n' > t.txt; grep -io 'i' t.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"i\n\xc4\xb1\nI\ni\nrc=0\nstatus=0\n",
            ),
            (
                "printf '\\xc3\\x89\\xc3\\xa9 \\xc3\\x89COLE \\xc3\\xa9cole\\n\\xce\\xa3\\xcf\\x83\\xcf\\x82 K k\\n\\xe2\\x84\\xaa kelvin\\n\\xc4\\xb0\\xc4\\xb1Ii\\n\\xd0\\xb6\\xd0\\x96\\n' > t.txt; grep -io 'ς' t.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"\xce\xa3\n\xcf\x83\n\xcf\x82\nrc=0\nstatus=0\n",
            ),
            (
                "printf '\\xc3\\x89\\xc3\\xa9 \\xc3\\x89COLE \\xc3\\xa9cole\\n\\xce\\xa3\\xcf\\x83\\xcf\\x82 K k\\n\\xe2\\x84\\xaa kelvin\\n\\xc4\\xb0\\xc4\\xb1Ii\\n\\xd0\\xb6\\xd0\\x96\\n' > t.txt; grep -iw 'école' t.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"\xc3\x89\xc3\xa9 \xc3\x89COLE \xc3\xa9cole\nrc=0\nstatus=0\n",
            ),
            (
                "printf '\\xc3\\x89\\xc3\\xa9 \\xc3\\x89COLE \\xc3\\xa9cole\\n\\xce\\xa3\\xcf\\x83\\xcf\\x82 K k\\n\\xe2\\x84\\xaa kelvin\\n\\xc4\\xb0\\xc4\\xb1Ii\\n\\xd0\\xb6\\xd0\\x96\\n' > t.txt; sed -n '/ÉCOLE/I,/k/p' t.txt 2>&1; echo rc=$?; echo \"status=$?\"",
                b"\xc3\x89\xc3\xa9 \xc3\x89COLE \xc3\xa9cole\n\xce\xa3\xcf\x83\xcf\x82 K k\nrc=0\nstatus=0\n",
            ),
        ],
    );
}

#[test]
fn low_findings() {
    check(
        "low",
        &[
            (
                "x=$'a\\u0000b'; echo ${#x}; echo \"status=$?\"",
                b"1\nstatus=0\n",
            ),
            (
                "printf '%s' $'a\\u0000b'; printf '\\nstatus=%s\\n' \"$?\"",
                b"a\nstatus=0\n",
            ),
            (
                "set -- $'a\\U00000000b'; printf '[%s]' \"$@\"; echo; echo \"status=$?\"",
                b"[a]\nstatus=0\n",
            ),
            (
                "printf 'a\\nb\\nc\\n' | cut -d $'\\n' -sf1; echo \"status=$?\"",
                b"a\nstatus=0\n",
            ),
            (
                "printf 'a\\nb\\nc\\n' | cut -d $'\\n' -f1-2 --output-delimiter=X; echo \"status=$?\"",
                b"aXb\nstatus=0\n",
            ),
            (
                "printf 'a\\nb\\nc\\n' | cut -d $'\\n' --output-delimiter=, -f1,3; echo \"status=$?\"",
                b"a,c\nstatus=0\n",
            ),
            (
                "printf 'x\\n' | cut -d $'\\n' -f2; echo \"status=$?\"",
                b"\nstatus=0\n",
            ),
            (
                "printf 'x\\n' | cut -d $'\\n' -f2-; echo \"status=$?\"",
                b"\nstatus=0\n",
            ),
            (
                "printf 'x\\n' | cut -d $'\\n' -f1; echo \"status=$?\"",
                b"x\nstatus=0\n",
            ),
            (
                "printf 'x\\n' | cut -d $'\\n' -sf2; echo \"status=$?\"",
                b"status=0\n",
            ),
            (
                "printf 'x\\n' | cut -d $'\\n' -f1-2; echo \"status=$?\"",
                b"x\nstatus=0\n",
            ),
            (
                "printf '\\n' | cut -d $'\\n' -f-2; echo \"status=$?\"",
                b"\nstatus=0\n",
            ),
            (
                "printf 'a:b:c\\n' | cut -d : -f1,3 --output-delimiter=-; echo \"status=$?\"",
                b"a-c\nstatus=0\n",
            ),
            (
                "printf 'abc\\n' > a; printf 'de\\n' > b; wc - - a < b; echo \"status=$?\"",
                b" 1  1  3 -\n 0  0  0 -\n 1  1  4 a\n 2  2  7 total\nstatus=0\n",
            ),
            (
                "printf 'abc\\n' > a; printf 'de\\n' > b; wc -l - - a < b; echo \"status=$?\"",
                b" 1 -\n 0 -\n 1 a\n 2 total\nstatus=0\n",
            ),
            (
                "printf 'abc\\n' > a; printf 'de\\n' > b; wc - a - < b; echo \"status=$?\"",
                b" 1  1  3 -\n 1  1  4 a\n 0  0  0 -\n 2  2  7 total\nstatus=0\n",
            ),
            (
                "printf '%d\\n' \"'$(printf '\\364\\217\\277\\277')\"; echo \"status=$?\"",
                b"1114111\nstatus=0\n",
            ),
            (
                "printf '%d\\n' \"'$(printf '\\364\\217\\277\\200')\"; echo \"status=$?\"",
                b"1114048\nstatus=0\n",
            ),
            (
                "printf '%d\\n' \"'$(printf '\\364\\220\\200\\200')\"; echo \"status=$?\"",
                b"1114112\nstatus=0\n",
            ),
            (
                "printf '%d\\n' \"'$(printf '\\364\\217\\277\\177')\"; echo \"status=$?\"",
                b"244\nstatus=0\n",
            ),
            (
                "printf '%q\\n' \"$(printf 'a\\302\\200b')\"; echo \"status=$?\"",
                b"$'a\\302\\200b'\nstatus=0\n",
            ),
            (
                "printf '%q\\n' \"$(printf '\\355\\237\\277')\"; echo \"status=$?\"",
                b"$'\\355\\237\\277'\nstatus=0\n",
            ),
            (
                "printf '%q\\n' \"é中😀\"; echo \"status=$?\"",
                b"\xc3\xa9\xe4\xb8\xad\xf0\x9f\x98\x80\nstatus=0\n",
            ),
            (
                "printf a > a; [ x/../a -ef a ]; echo $?; echo \"status=$?\"",
                b"1\nstatus=0\n",
            ),
            (
                "printf a > a; mkdir d; [ d/../a -ef a ]; echo $?; echo \"status=$?\"",
                b"0\nstatus=0\n",
            ),
            (
                "printf a > a; [ ./a -ef a ]; echo $?; echo \"status=$?\"",
                b"0\nstatus=0\n",
            ),
        ],
    );
}
