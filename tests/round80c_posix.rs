//! Round 80c: regression tests for all Round 79 Bash/POSIX findings.
//!
//! - H1: `grep -w` (`-Fw`, `-Ew`, `-ow`, `-vw`, `-xw`) word-boundary rule
//! - H2: `head -n -0` and `head -c -0` preserve sign and emit the whole input
//! - H3: BRE `\+` and `\?` after `^` / `\(` / `\|` / start are literal `+`/`?`
//! - H4: POSIX leftmost-longest alternation in `sed` `s///` and `grep -o`
//! - H5: `${var:-...}` brace scanning with quoted and escaped `}`
//! - H6: ANSI-C `$'\c\\'` / `$'\c\\a'` / `$'\c\''` control-backslash escapes
//! - M1: `cut` `--output-delimiter` for `-b`/`-c`, empty `--output-delimiter=''` as NUL, and rejecting `-s`/`-d` with `-b`/`-c`
//! - M2: `grep -lL`/`-Ll` last-wins precedence and `-EF`/`-FE`/`-GE`/`-GF` conflict
//! - M3: `basename` stops option parsing at first operand (`dirname` still permutes)
//! - M4: `${x:off:neg_len}` fails line with status 1 and continues on next line
//! - M5: `${u:?}` / `set -u` in builtin vs external redirections and here-strings
//! - M6: escaped `\-` inside bracket expressions in globs & trims, and `${x#~/}` tilde expansion
//! - M7: `${#?}` / `${#$}` / `${##}` and `$'\uD800'` / `$'\U00110000'` extended UTF-8 bytes
//! - L1: `[ ... ]` error messages name `[` instead of `test`
//! - L2: `sed` empty/whitespace/semicolon/comment scripts & `[[===]]`/`[[...]]` rejection
//!
//! Every expected output and status was verified against GNU bash 5.2, GNU grep 3.11,
//! GNU sed 4.9, and GNU coreutils 9.7 (`LC_ALL=C.UTF-8`).

use std::path::{Path, PathBuf};
use std::process::Command;

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ae_r80c_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("w")).expect("scratch dir");
    dir
}

/// Runs `ish -b -c <script>` in `dir/w`.
fn ish_c(script: &str, dir: &Path) -> (Vec<u8>, String, i32) {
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

/// Runs `ish -b <script_file>` in `dir/w`.
fn ish_file(name: &str, script: &str, dir: &Path) -> (Vec<u8>, String, i32) {
    let work = dir.join("w");
    std::fs::write(work.join(name), script).expect("write script");
    let out = Command::new(env!("CARGO_BIN_EXE_ish"))
        .args(["-b", name])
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

fn check(tag: &str, cases: &[(&str, &[u8], i32)]) {
    let mut bad = Vec::new();
    for (n, (script, want_out, want_rc)) in cases.iter().enumerate() {
        let dir = scratch(&format!("{tag}_{n}"));
        let (out, err, rc) = ish_c(script, &dir);
        if out.as_slice() != *want_out || rc != *want_rc {
            bad.push(format!(
                "{script}\n  want rc={want_rc} out={want_out:?}\n  got  rc={rc} out={out:?}\n  stderr={err:?}"
            ));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
    assert!(
        bad.is_empty(),
        "{} of {} cases failed:\n{}",
        bad.len(),
        cases.len(),
        bad.join("\n")
    );
}

#[test]
fn h1_grep_word_boundaries() {
    check(
        "h1",
        &[
            (
                r#"printf 'foo-a foo-\n' | grep -w 'foo-'"#,
                b"foo-a foo-\n",
                0,
            ),
            (
                r#"printf -- '--flag\na--flag\n--flag1\n --flag \n' | grep -Fw -- '--flag'"#,
                b"--flag\n --flag \n",
                0,
            ),
            (r#"printf 'a\n-\n \n\n' | grep -w ''"#, b"-\n \n\n", 0),
            (r#"printf 'a\n-\n \n\n' | grep -xw ''"#, b"\n", 0),
            (r#"printf 'a\n-\n \n\n' | grep -vw ''"#, b"a\n", 0),
            (r#"printf 'a\n-\n \n\n' | grep -ow ''"#, b"", 0),
            (
                r#"printf 'a-b\n-\n - \n-a\na-\n' | grep -ow '-'"#,
                b"-\n-\n",
                0,
            ),
            (r#"printf 'a----b\n' | grep -ow -- '-'"#, b"-\n-\n", 0),
            (r#"printf '%s\n' '--' | grep -ow -- '-'"#, b"-\n-\n", 0),
            (r#"printf 'a\n-\n \n\n' | grep -w '^'"#, b"-\n \n\n", 0),
            (r#"printf 'a\n-\n \n\n' | grep -w '$'"#, b"-\n \n\n", 0),
            (
                r#"printf 'a\n-\n \n\na-\n-a\n' | grep -w 'a*'"#,
                b"a\n-\n \n\na-\n-a\n",
                0,
            ),
            (
                r#"printf 'ab\nba\na-b\nba-\n' | grep -w 'a*'"#,
                b"a-b\nba-\n",
                0,
            ),
            (r#"printf 'ab\n-\n' | grep -ow 'a*'"#, b"", 0),
            (r#"printf 'a-b\n' | grep -ow 'a*'"#, b"a\n", 0),
            (
                r#"printf 'a\n-\nfoo\nfoobar\n' | grep -Ew '|foo'"#,
                b"-\nfoo\n",
                0,
            ),
            (
                "printf '€\\na€\\n€a\\n € \\n' | grep -w '€'",
                "€\n € \n".as_bytes(),
                0,
            ),
            (
                "printf 'é\\naé\\néa\\n é \\n' | grep -w 'é'",
                "é\n é \n".as_bytes(),
                0,
            ),
            (
                "printf 'éfoo\\nfooé\\n-foo-\\n' | grep -w 'foo'",
                b"-foo-\n",
                0,
            ),
            (r#"printf 'a- b-c\n' | grep -Eow 'a.*-'"#, b"a-\n", 0),
            (r#"printf 'a-b\n' | grep -Eow 'a|a-'"#, b"a\n", 0),
            (r#"printf 'a-b\n' | grep -Eow 'a-|a'"#, b"a\n", 0),
            (r#"printf 'a- b\n' | grep -Eow 'a|a-'"#, b"a-\n", 0),
            (
                r#"printf 'foo-bar\n' | grep -Fow -e foo -e foo- -e bar"#,
                b"foo\nbar\n",
                0,
            ),
            (
                r#"printf '\xfffoo\xff\n' | grep -aw foo"#,
                b"\xfffoo\xff\n",
                0,
            ),
            (r#"printf '%s\n' '-' | grep -xw -- '-'"#, b"-\n", 0),
            (
                r#"printf 'foo_bar\nfoo-bar\n_foo\nfoo_\n' | grep -w 'foo'"#,
                b"foo-bar\n",
                0,
            ),
            (r#"printf 'cat-dog\n' | grep -ow 'cat-'"#, b"", 1),
        ],
    );
}

#[test]
fn h2_head_negative_zero() {
    check(
        "h2",
        &[
            (r#"printf 'a\nb\nc\n' | head -n -0"#, b"a\nb\nc\n", 0),
            (r#"printf 'a\nb\nc\n' | head -c -0"#, b"a\nb\nc\n", 0),
            (r#"printf 'a\nb\nc' | head -n -0"#, b"a\nb\nc", 0),
            (r#"printf 'a\nb\nc' | head -c -0"#, b"a\nb\nc", 0),
            (r#"printf 'a\nb\nc\n' | head -n 0"#, b"", 0),
            (r#"printf 'a\nb\nc\n' | head -c 0"#, b"", 0),
            (r#"printf 'a\nb\nc\n' | head -n +0"#, b"", 0),
            (r#"printf 'a\nb\nc\n' | head -c +0"#, b"", 0),
            (r#"printf 'a\nb\nc\n' | head -n -1"#, b"a\nb\n", 0),
            (r#"printf 'a\nb\nc\n' | head -c -2"#, b"a\nb\n", 0),
        ],
    );
}

#[test]
fn h3_bre_plus_question_after_anchor() {
    check(
        "h3",
        &[
            (r#"printf '+a\na\n' | sed 's/^\+a/X/'"#, b"X\na\n", 0),
            (r#"printf '?a\na\n' | sed 's/^\?a/X/'"#, b"X\na\n", 0),
            (
                r#"printf '++a\n+a\na\n' | sed 's/^\+\+a/X/'"#,
                b"X\nX\na\n",
                0,
            ),
            (r#"printf 'a\n?a\n' | sed 's/^\?\?a/X/'"#, b"X\nX\n", 0),
            (r#"printf '+a\na\n' | grep '^\+a'"#, b"+a\n", 0),
            (r#"printf '?a\na\n' | grep '^\?a'"#, b"?a\n", 0),
            (r#"printf '++a\n+a\na\n' | grep '^\+\+a'"#, b"++a\n+a\n", 0),
            (r#"printf '+a\n' | sed 's/\+a/X/'"#, b"X\n", 0),
            (r#"printf '?a\n' | sed 's/\?a/X/'"#, b"X\n", 0),
            (r#"printf '+a\n' | sed 's/\(\+a\)/X/'"#, b"X\n", 0),
            (r#"printf '?a\n' | sed 's/\(\?a\)/X/'"#, b"X\n", 0),
            (r#"printf '+a\n' | sed 's/b\|\+a/X/'"#, b"X\n", 0),
            (r#"printf '?a\n' | sed 's/b\|\?a/X/'"#, b"X\n", 0),
            (r#"printf '+a\n' | grep '\+a'"#, b"+a\n", 0),
            (r#"printf '?a\n' | grep '\?a'"#, b"?a\n", 0),
            (
                r#"printf '^a\n^^a\n+a\n' | sed 's/^^\+a/X/'"#,
                b"X\nX\n+a\n",
                0,
            ),
            (r#"printf '**a\n' | sed 's/^*\+a/X/'"#, b"X\n", 0),
        ],
    );
}

#[test]
fn h4_leftmost_longest_alternation() {
    check(
        "h4",
        &[
            (r#"printf 'foobar\n' | sed -E 's/foo|foob/X/'"#, b"Xar\n", 0),
            (r#"printf 'foobar\n' | sed 's/foo\|foob/X/'"#, b"Xar\n", 0),
            (r#"printf 'aaa\n' | sed -E 's/a|aa|aaa/X/'"#, b"X\n", 0),
            (
                r#"printf 'foobar\n' | sed -E 's/(foo|foob)/[\1]/'"#,
                b"[foob]ar\n",
                0,
            ),
            (
                r#"printf 'foobar\n' | sed -E 's/f(oo|oob)/[\1]/'"#,
                b"[oob]ar\n",
                0,
            ),
            (r#"printf 'aab\n' | sed -E 's/(a|aa)b/X/'"#, b"X\n", 0),
            (
                r#"printf 'aab\n' | sed -E 's/(a|aa)(b|ab)/[\1][\2]/'"#,
                b"[a][ab]\n",
                0,
            ),
            (
                r#"printf 'foobfoo\n' | sed -E 's/foo|foob/X/g'"#,
                b"XX\n",
                0,
            ),
            (r#"printf 'aaba\n' | sed -E 's/a|aa/X/2'"#, b"aabX\n", 0),
            (r#"printf 'ab\n' | sed -E 's/a*|b/X/g'"#, b"XX\n", 0),
            (r#"printf 'ab\n' | sed -E 's/|a/X/g'"#, b"XbX\n", 0),
            (r#"printf 'ab\n' | sed -E 's/a|b*/X/g'"#, b"XX\n", 0),
            (
                r#"printf 'foobar\n' | grep -o -e foo -e bar -e foob"#,
                b"foob\n",
                0,
            ),
            (
                r#"printf 'foobar\n' | grep -Fo -e foo -e foob"#,
                b"foob\n",
                0,
            ),
            (r#"printf 'foobar\n' | grep -Eo 'foo|foob'"#, b"foob\n", 0),
            (r#"printf 'aaa\n' | grep -Eo 'a|aa|aaa'"#, b"aaa\n", 0),
            (r#"printf 'ab\n' | grep -o 'a\|ab'"#, b"ab\n", 0),
            (
                r#"printf 'xfoobar\n' | grep -Fo -e foo -e foob -e xfoo"#,
                b"xfoo\n",
                0,
            ),
            (r#"printf 'abac\n' | grep -Eo 'a|ab|ac'"#, b"ab\nac\n", 0),
        ],
    );
}

#[test]
fn h5_param_expansion_quoted_escaped_brace() {
    check(
        "h5",
        &[
            (r#"unset u; printf "[%s]\n" "${u:-"a}b"}""#, b"[a}b]\n", 0),
            (r#"unset u; printf "[%s]\n" "${u:-'a}b'}""#, b"['a}b']\n", 0),
            (r#"unset u; printf "[%s]\n" "${u:-a\}b}""#, b"[a}b]\n", 0),
            (r#"unset u; printf "[%s]\n" ${u:-'a}b'}"#, b"[a}b]\n", 0),
            (r#"unset u; printf "[%s]\n" ${u:-"a}b"}"#, b"[a}b]\n", 0),
            (r#"unset u; printf "[%s]\n" ${u:-a\}b}"#, b"[a}b]\n", 0),
            (
                r#"unset u; printf "[%s]\n" "${u:-'a\}b'}""#,
                b"['a}b']\n",
                0,
            ),
            (r#"unset u; printf "[%s]\n" ${u:-'a\}b'}"#, b"[a\\}b]\n", 0),
            (
                r#"unset u; printf "[%s]\n" "${u:-"a\"b}"}""#,
                b"[a\"b}]\n",
                0,
            ),
            (r#"unset u; printf "[%s]\n" "${u:-a\\}b}""#, b"[a\\b}]\n", 0),
            (
                r#"unset u; printf "[%s]\n" "${u:-$(echo '}')}""#,
                b"[}]\n",
                0,
            ),
            (
                r#"unset u; printf "[%s]\n" "${u:-${v:-"a}b"}}""#,
                b"[a}b]\n",
                0,
            ),
            (r#"unset u; printf "[%s]\n" "${u:-a{b}""#, b"[a{b]\n", 0),
            (r#"x='a}b'; printf "[%s]\n" "${x#"a}"}""#, b"[b]\n", 0),
            (r#"x='a}b'; printf "[%s]\n" "${x#a\}}""#, b"[b]\n", 0),
            (r#"x='a}b'; printf "[%s]\n" "${x#'a}'}""#, b"[b]\n", 0),
        ],
    );
}

#[test]
fn h6_ansi_c_control_backslash_escapes() {
    check(
        "h6",
        &[
            (r#"printf '%s' $'\c\\'"#, b"\x1c", 0),
            (r#"printf '%s' $'\c\\a'"#, b"\x1ca", 0),
            (r#"printf '%s' $'\c\\x'"#, b"\x1cx", 0),
            (r#"printf '%s' $'\c\''"#, b"\x1c'", 0),
            (r#"printf '%s' $'\c\'a'"#, b"\x1c'a", 0),
            (r#"printf '%s' $'\c\\\\'"#, b"\x1c\\", 0),
            (r#"printf '%s' $'\c'"#, b"\\c", 0),
            (r#"printf '%s' $'\cA'"#, b"\x01", 0),
            (r#"printf '%s' $'\c?'"#, b"\x7f", 0),
            (r#"printf '%s' $'\c\n'"#, b"\x1cn", 0),
            (r#"printf '%s' $'\c\\n'"#, b"\x1cn", 0),
        ],
    );
}

#[test]
fn m1_cut_output_delimiter_and_mode_validation() {
    check(
        "m1_ok",
        &[
            (
                r#"printf 'abcdef\n' | cut -b1-2,5-6 --output-delimiter=-"#,
                b"ab-ef\n",
                0,
            ),
            (
                r#"printf 'abcdef\n' | cut -b5-6,1-2 --output-delimiter=-"#,
                b"ab-ef\n",
                0,
            ),
            (
                r#"printf 'abcdef\n' | cut -b1-2,3-4 --output-delimiter=-"#,
                b"ab-cd\n",
                0,
            ),
            (
                r#"printf 'abcdef\n' | cut -b1-3,2-5 --output-delimiter=-"#,
                b"abcde\n",
                0,
            ),
            (
                r#"printf 'abcdef\n' | cut -b1-2,2-3 --output-delimiter=-"#,
                b"abc\n",
                0,
            ),
            (
                r#"printf 'abcdef\n' | cut -b1,2,3 --output-delimiter=-"#,
                b"a-b-c\n",
                0,
            ),
            (
                r#"printf 'abcdef\n' | cut -c1-2,5-6 --output-delimiter=:"#,
                b"ab:ef\n",
                0,
            ),
            (
                r#"printf 'abc\n' | cut -b1-2,5-6 --output-delimiter=-"#,
                b"ab\n",
                0,
            ),
            (
                r#"printf 'abcdef\n' | cut -b1-2,5-6 --output-delimiter=''"#,
                b"ab\x00ef\n",
                0,
            ),
            (
                r#"printf 'a:b:c\n' | cut -d: -f1,3 --output-delimiter=''"#,
                b"a\x00c\n",
                0,
            ),
        ],
    );

    for (tag, script, want_err) in [
        (
            "m1_bs",
            r#"printf 'abcdef\n' | cut -b1-2 -s"#,
            "only when operating on fields",
        ),
        (
            "m1_cs",
            r#"printf 'abcdef\n' | cut -c1-2 -s"#,
            "only when operating on fields",
        ),
        (
            "m1_bo",
            r#"printf 'abcdef\n' | cut -b1-2 --only-delimited"#,
            "only when operating on fields",
        ),
        (
            "m1_bd",
            r#"printf 'abcdef\n' | cut -b1-2 -d:"#,
            "an input delimiter may be specified only when operating on fields",
        ),
        (
            "m1_cd",
            r#"printf 'abcdef\n' | cut -c1-2 -d:"#,
            "an input delimiter may be specified only when operating on fields",
        ),
        (
            "m1_bdl",
            r#"printf 'abcdef\n' | cut -b1-2 --delimiter=:"#,
            "an input delimiter may be specified only when operating on fields",
        ),
    ] {
        let dir = scratch(tag);
        let (out, err, rc) = ish_c(script, &dir);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!((out.as_slice(), rc), (&b""[..], 1), "{script}: {err}");
        assert!(err.contains(want_err), "{script}: {err}");
    }
}

#[test]
fn m2_grep_list_precedence_and_conflicting_matchers() {
    check(
        "m2",
        &[
            (r#"printf 'a\n' | grep -lL a; echo rc=$?"#, b"rc=0\n", 0),
            (
                r#"printf 'a\n' | grep -Ll a; echo rc=$?"#,
                b"(standard input)\nrc=0\n",
                0,
            ),
            (
                r#"printf 'b\n' | grep -lL a; echo rc=$?"#,
                b"(standard input)\nrc=1\n",
                0,
            ),
            (r#"printf 'b\n' | grep -Ll a; echo rc=$?"#, b"rc=1\n", 0),
            (r#"printf 'a\n' | grep -EE a"#, b"a\n", 0),
            (r#"printf 'a\n' | grep -FF a"#, b"a\n", 0),
            (r#"printf 'a\n' | grep -GG a"#, b"a\n", 0),
        ],
    );

    for (tag, script) in [
        ("m2_ef", r#"printf 'a\n' | grep -EF a"#),
        ("m2_fe", r#"printf 'a\n' | grep -FE a"#),
        ("m2_ge", r#"printf 'a\n' | grep -GE a"#),
        ("m2_gf", r#"printf 'a\n' | grep -GF a"#),
    ] {
        let dir = scratch(tag);
        let (out, err, rc) = ish_c(script, &dir);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!((out.as_slice(), rc), (&b""[..], 2), "{script}: {err}");
        assert!(
            err.contains("grep: conflicting matchers specified"),
            "{script}: {err}"
        );
    }
}

#[test]
fn m3_basename_stops_at_first_operand_dirname_permutes() {
    check(
        "m3",
        &[
            ("basename /a/foo-b -b", b"foo\n", 0),
            ("basename /a/x.txt -z", b"x.txt\n", 0),
            ("basename -a /a/x.txt -s .txt", b"x.txt\n-s\n.txt\n", 0),
            ("basename -s .txt /a/x.txt /b/y.txt", b"x\ny\n", 0),
            ("dirname /a/b -z", b"/a\x00", 0),
        ],
    );

    let dir = scratch("m3_extra");
    let (out, err, rc) = ish_c("basename /a/x.txt -s .txt", &dir);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!((out.as_slice(), rc), (&b""[..], 1), "{err}");
    assert!(err.contains("extra operand"), "{err}");
}

#[test]
fn m4_substring_negative_length_recovers_next_line() {
    let dir = scratch("m4_one");
    let (out, err, rc) = ish_c(r#"x=abc; echo "${x:2:-2}"; echo after=$?"#, &dir);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!((out.as_slice(), rc), (&b""[..], 1), "{err}");
    assert!(err.contains("-2: substring expression < 0"), "{err}");

    check(
        "m4_multi",
        &[
            ("x=abc\necho \"${x:2:-2}\"\necho after=$?", b"after=1\n", 0),
            (
                "set -e\nx=abc\necho \"${x:2:-2}\"\necho after=$?",
                b"after=1\n",
                0,
            ),
            (
                "x=abc; y=\"${x:2:-2}\"\necho \"rc=$? y=[$y]\"",
                b"rc=1 y=[]\n",
                0,
            ),
        ],
    );
}

#[test]
fn m5_redirect_and_herestring_unbound_semantics() {
    check(
        "m5_c",
        &[
            (r#"unset u; echo hi > "${u:?boom}"; echo "rc=$?""#, b"", 127),
            (
                r#"unset u; cat < "${u:?boom}"; echo "rc=$?""#,
                b"rc=127\n",
                0,
            ),
            (
                r#"unset u; cat <<< "${u:?boom}"; echo "rc=$?""#,
                b"rc=127\n",
                0,
            ),
            (r#"set -u; unset u; echo hi > "$u"; echo "rc=$?""#, b"", 127),
            (
                r#"set -u; unset u; cat < "$u"; echo "rc=$?""#,
                b"rc=127\n",
                0,
            ),
            (
                r#"set -u; unset u; cat <<< "$u"; echo "rc=$?""#,
                b"rc=127\n",
                0,
            ),
            (
                r#"unset u; read x <<< "${u:?boom}"; echo "rc=$?""#,
                b"",
                127,
            ),
            (
                r#"set -e; unset u; cat < "${u:?boom}"; echo "rc=$?""#,
                b"",
                1,
            ),
            (
                r#"unset u; cat < "${u:?boom}" || echo "recovered=$?""#,
                b"recovered=127\n",
                0,
            ),
        ],
    );

    // In a script file, bash 5.2 uses status 1 instead of 127.
    let dir = scratch("m5_file_builtin");
    let (out, err, rc) = ish_file(
        "s.sh",
        "unset u; echo hi > \"${u:?boom}\"; echo \"rc=$?\"\n",
        &dir,
    );
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!((out.as_slice(), rc), (&b""[..], 1), "{err}");

    let dir = scratch("m5_file_ext");
    let (out, err, rc) = ish_file(
        "s.sh",
        "unset u; cat < \"${u:?boom}\"; echo \"rc=$?\"\n",
        &dir,
    );
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!((out.as_slice(), rc), (&b"rc=1\n"[..], 0), "{err}");

    let dir = scratch("m5_file_hs");
    let (out, err, rc) = ish_file(
        "s.sh",
        "unset u; cat <<< \"${u:?boom}\"; echo \"rc=$?\"\n",
        &dir,
    );
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!((out.as_slice(), rc), (&b"rc=1\n"[..], 0), "{err}");
}

#[test]
fn m6_escaped_hyphen_in_brackets_and_tilde_in_trim() {
    check(
        "m6",
        &[
            (r#"x=b; printf '[%s]\n' "${x#[a\-c]}""#, b"[b]\n", 0),
            (r#"x=-; printf '[%s]\n' "${x#[a\-c]}""#, b"[]\n", 0),
            (r#"x=a; printf '[%s]\n' "${x#[a\-c]}""#, b"[]\n", 0),
            (r#"x=c; printf '[%s]\n' "${x#[a\-c]}""#, b"[]\n", 0),
            (r#"x='\'; printf '[%s]\n' "${x#[a\\-c]}""#, b"[]\n", 0),
            (r#"x='b'; printf '[%s]\n' "${x#[a\\-c]}""#, b"[]\n", 0),
            (
                r#"touch a b c -- -; printf '%s\n' [a\-c] | sort"#,
                b"-\na\nc\n",
                0,
            ),
            (
                r#"HOME=/my/home; x=/my/home/file; printf '[%s]\n' "${x#~/}""#,
                b"[file]\n",
                0,
            ),
            (
                r#"HOME=/my/home; x=/my/home/file; printf '[%s]\n' "${x##~/}""#,
                b"[file]\n",
                0,
            ),
            (
                r#"HOME=/my/home; x=pre/my/home/; printf '[%s]\n' "${x%~/}""#,
                b"[pre]\n",
                0,
            ),
            (
                r#"HOME=/my/home; x=pre/my/home; printf '[%s]\n' "${x%~}""#,
                b"[pre]\n",
                0,
            ),
            (
                r#"HOME=/my/home; x=/my/home/file; printf '[%s]\n' "${x##~/*}""#,
                b"[]\n",
                0,
            ),
            (
                r#"HOME=/my/home; x=/my/home/file; printf '[%s]\n' "${x#"~/"}""#,
                b"[/my/home/file]\n",
                0,
            ),
        ],
    );
}

#[test]
fn m7_special_param_length_and_extended_unicode_escapes() {
    check(
        "m7",
        &[
            (r#"true; echo "${#?}"; false; echo "${#?}""#, b"1\n1\n", 0),
            (
                r#"unset u; cat < "${u:?boom}" 2>/dev/null; echo "${#?}""#,
                b"3\n",
                0,
            ),
            (r#"set -- a b c d e f g h i j; echo "${##}""#, b"2\n", 0),
            (r#"echo "${#$}" | grep -Eq '^[1-9][0-9]*$'"#, b"", 0),
            (r#"printf '%s' $'\uD800'"#, b"\xed\xa0\x80", 0),
            (r#"printf '%s' $'\uDFFF'"#, b"\xed\xbf\xbf", 0),
            (r#"printf '%s' $'\U00110000'"#, b"\xf4\x90\x80\x80", 0),
            (r#"printf '%s' $'\U001FFFFF'"#, b"\xf7\xbf\xbf\xbf", 0),
            (r#"printf '%s' $'\U00200000'"#, b"\xf8\x88\x80\x80\x80", 0),
            (
                r#"printf '%s' $'\U7FFFFFFF'"#,
                b"\xfd\xbf\xbf\xbf\xbf\xbf",
                0,
            ),
            (r#"printf '%s' $'\U80000000a'"#, b"a", 0),
            (r#"printf '\U00110000'"#, b"\xf4\x90\x80\x80", 0),
        ],
    );
}

#[test]
fn l1_bracket_test_error_messages() {
    let dir = scratch("l1_unop");
    let (_, err, rc) = ish_c("[ 1 -eq ]", &dir);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(rc, 2, "{err}");
    assert!(err.contains("ish: [: "), "{err}");
    assert!(!err.contains("ish: test:"), "{err}");

    let dir = scratch("l1_int");
    let (_, err, rc) = ish_c("[ a -eq b ]", &dir);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(rc, 2, "{err}");
    assert!(
        err.contains("ish: [: a: integer expression expected"),
        "{err}"
    );

    let dir = scratch("l1_test");
    let (_, err, rc) = ish_c("test a -eq b", &dir);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(rc, 2, "{err}");
    assert!(
        err.contains("ish: test: a: integer expression expected"),
        "{err}"
    );

    let dir = scratch("l1_miss");
    let (_, err, rc) = ish_c("[ a = b", &dir);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(rc, 2, "{err}");
    assert!(err.contains("ish: [: missing `]'"), "{err}");
}

#[test]
fn l2_sed_empty_comment_scripts_and_unterminated_brackets() {
    check(
        "l2_ok",
        &[
            (r#"printf 'hi\n' | sed ''"#, b"hi\n", 0),
            (r#"printf 'hi\n' | sed '   '"#, b"hi\n", 0),
            (r#"printf 'hi\n' | sed ';'"#, b"hi\n", 0),
            (r#"printf 'hi\n' | sed '# comment'"#, b"hi\n", 0),
            (r#"printf 'hi\n' | sed -e '' -e ';'"#, b"hi\n", 0),
            (r#"printf 'hi\n' | sed -n ''"#, b"", 0),
            (r#"printf 'a\nb\n' | sed '#n'"#, b"", 0),
            (r#"printf 'a\nb\n' | sed -e '#n' -e '1p'"#, b"a\n", 0),
            (r#"printf 'a\nb\n' | sed '1p # comment'"#, b"a\na\nb\n", 0),
        ],
    );

    for (tag, script, want_err) in [
        (
            "l2_eq3",
            r#"printf 'hi\n' | sed 's/[[===]]/X/'"#,
            "unterminated `s' command",
        ),
        (
            "l2_dot3",
            r#"printf 'hi\n' | sed 's/[[...]]/X/'"#,
            "unterminated `s' command",
        ),
        (
            "l2_col3",
            r#"printf 'hi\n' | sed 's/[[:::]]/X/'"#,
            "unterminated `s' command",
        ),
        (
            "l2_addr",
            r#"printf 'hi\n' | sed '/[[===]]/p'"#,
            "unterminated address regex",
        ),
        (
            "l2_eq2",
            r#"printf 'hi\n' | sed 's/[[==]]/X/'"#,
            "Invalid collation character",
        ),
        (
            "l2_eq4",
            r#"printf 'hi\n' | sed 's/[[====]]/X/'"#,
            "Invalid collation character",
        ),
    ] {
        let dir = scratch(tag);
        let (out, err, rc) = ish_c(script, &dir);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!((out.as_slice(), rc), (&b""[..], 1), "{script}: {err}");
        assert!(err.contains(want_err), "{script}: {err}");
    }
}
