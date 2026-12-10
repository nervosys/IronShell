//! Round 82c: regression tests for all 14 Round 81 Bash/POSIX findings.
//!
//! - H1: ERE backreferences `\1`..`\9` in `grep -E` and `sed -E` are declined
//!   (while `\\3` and `[\3]` remain literals)
//! - H2: IFS field-splitting with quoted prefix/suffix and leading/trailing
//!   non-whitespace IFS delimiters (full adjacency matrix)
//! - H3: Arithmetic `$((...))` compound assignments evaluate LHS before RHS
//! - H4: BRE interval quantifier `\{m,n\}` after `^` / `\(` / `\|` / start:
//!   literal in `grep`, `Invalid preceding regular expression` (status 1) in `sed`
//! - H5: Double-quoted `${var:-$'...'}` and `'a\'b}'` inside `"${...}"`
//! - H6: `$(...)` command substitution scanner respects `#` comments at token start
//! - M1: `unset IFS` actually unsets `IFS` while splitting/`read`/`"$*"` use default
//! - M2: Double-quoted backticks `` "`...`" `` unescape `\"`
//! - M3: `sed` rejects unescaped newlines in `s///` (status 1) and matches GNU
//!   `a`/`i`/`c` backslash-newline handling
//! - M4: `${#-}` and `${#!}` rejected up front (status 77) like `$-`/`$!`
//! - M5: Multi-redirection expansion errors still create earlier `>` targets
//! - M6: In-process `touch -` / `touch -- -` does not create literal `./-`
//! - L1: `sed 'y'` supports `\t` and GNU escapes, and exits 1 on invalid/unequal `y`
//! - L2: `grep -E` emits GNU stderr warnings for quantifiers right after `^`
//!
//! Every expected output, stderr, and status was verified against GNU bash 5.2.37,
//! GNU sed 4.9, GNU grep 3.11, and GNU coreutils 9.7 (`LC_ALL=C.UTF-8`).

use std::path::{Path, PathBuf};
use std::process::Command;

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ae_r82c_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("w")).expect("scratch dir");
    dir
}

/// Runs `ish -b -c <script>` in `dir/w`.
fn ish_c(script: &str, dir: &Path) -> (Vec<u8>, String, i32) {
    ish_c_env(script, dir, &[])
}

fn ish_c_env(script: &str, dir: &Path, extra_env: &[(&str, &str)]) -> (Vec<u8>, String, i32) {
    let work = dir.join("w");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ish"));
    cmd.args(["-b", "-c", script])
        .current_dir(&work)
        .env("NO_COLOR", "1")
        .env("LC_ALL", "C.UTF-8")
        .env("IRONSHELL_SESSION_DIR", dir.join("state"))
        .env("IRONSHELL_TIMEOUT", "60")
        .env("IRONSHELL_MEMORY_LIMIT_MB", "1024")
        .env_remove("IRONSHELL_MODE")
        .env_remove("IRONSHELL_WORKSPACE")
        .env_remove("IRONSHELL_APPROVE")
        .env_remove("IRONSHELL_APPROVE_ALL")
        .env_remove("OLDPWD")
        .env_remove("CDPATH")
        .env_remove("IFS");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("run ish");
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
                "case {n}: {script}\n  want: ({:?}, {want_rc})\n  got : ({:?}, {rc})\n  err : {err}",
                String::from_utf8_lossy(want_out),
                String::from_utf8_lossy(&out),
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

#[test]
fn h1_ere_backreferences_declined_and_escaped_literals_kept() {
    // Escaped backslash before a digit (`\\3`, `\\1`) and bracketed `[\3]` / `[\1]`
    // are NOT backreferences and must run accurately in-process even with empty PATH.
    for (n, (script, want_out, want_rc)) in [
        (
            r#"printf '%s\n' abcc 'abc\3' abc3 | grep -E '(a)(b)(c)\\3'"#,
            &b"abc\\3\n"[..],
            0,
        ),
        (
            r#"printf '%s\n' abca 'abc\1' abc1 | grep -E '(a)(b)(c)\\1'"#,
            &b"abc\\1\n"[..],
            0,
        ),
        (
            r#"printf '3\n\\\na\n' | grep -E '[\3]'"#,
            &b"3\n\\\n"[..],
            0,
        ),
        (
            r#"printf '1\n\\\na\n' | grep -E '[\1]'"#,
            &b"1\n\\\n"[..],
            0,
        ),
        (
            r#"printf '%s\n' abcc 'abc\3' abc3 | sed -E 's/(a)(b)(c)\\3/X/'"#,
            &b"abcc\nX\nabc3\n"[..],
            0,
        ),
        (r#"printf '3\\\n' | sed -E 's/[\3]/X/g'"#, &b"XX\n"[..], 0),
    ]
    .iter()
    .enumerate()
    {
        let dir = scratch(&format!("h1_lit_{n}"));
        let (out, err, rc) = ish_c_env(script, &dir, &[("PATH", "")]);
        assert_eq!(
            (out.as_slice(), rc),
            (*want_out, *want_rc),
            "{script}: stderr={err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Actual ERE backreferences `\1`..`\9` in `grep -E` and `sed -E` must decline
    // instead of silently matching literal digits `'3'`..`'9'`. With PATH="",
    // declining yields exit 2 on Windows (no GNU fallback on PATH) and exit 127
    // on Unix (PATH fallback reports command not found), with empty stdout.
    let want_decline_rc = if cfg!(windows) { 2 } else { 127 };
    for d in '1'..='9' {
        let dir = scratch(&format!("h1_grep_{d}"));
        let script = format!("printf 'abcc\\nabc{d}\\n' | grep -E '(a)(b)(c)\\{d}'");
        let (out, err, rc) = ish_c_env(&script, &dir, &[("PATH", "")]);
        assert_eq!(
            rc, want_decline_rc,
            "{script}: expected decline status {want_decline_rc}, got {rc}, out={out:?}, err={err}"
        );
        assert!(
            out.is_empty(),
            "{script}: must not silently match literal digit {d}: {out:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);

        let dir = scratch(&format!("h1_sed_{d}"));
        let script = format!("printf 'abcc\\nabc{d}\\n' | sed -E 's/(a)(b)(c)\\{d}/X/'");
        let (out, err, rc) = ish_c_env(&script, &dir, &[("PATH", "")]);
        assert_eq!(
            rc, want_decline_rc,
            "{script}: expected decline status {want_decline_rc}, got {rc}, out={out:?}, err={err}"
        );
        assert!(
            out.is_empty(),
            "{script}: must not silently match literal digit {d}: {out:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn h2_ifs_field_splitting_adjacency_matrix() {
    // Representative single-command checks for the Round 81 repros.
    check(
        "h2_repro",
        &[
            (
                r#"IFS=:; x=':a:'; printf '<%s>\n' "pre"$x"post""#,
                b"<pre>\n<a>\n<post>\n",
                0,
            ),
            (
                r#"IFS=:; x=':'; printf '<%s>\n' "pre"$x"post""#,
                b"<pre>\n<post>\n",
                0,
            ),
            (
                r#"IFS=' :'; x=' :a: '; printf '<%s>\n' "pre"$x"post""#,
                b"<pre>\n<a>\n<post>\n",
                0,
            ),
            (r#"IFS=:; x=':a:'; printf '<%s>\n' $x"#, b"<>\n<a>\n", 0),
            (
                r#"IFS=:; x='::'; printf '<%s>\n' "pre"$x"post""#,
                b"<pre>\n<>\n<post>\n",
                0,
            ),
            (
                r#"IFS=:; x='::a'; printf '<%s>\n' "pre"$x"post""#,
                b"<pre>\n<>\n<apost>\n",
                0,
            ),
            (
                r#"IFS=' :'; x=' '; y=':a'; set -- "pre"$x$y; printf '%d:' $#; for a in "$@"; do printf '<%s>|' "$a"; done"#,
                b"2:<pre>|<a>|",
                0,
            ),
            (
                r#"IFS=' :'; x=' : '; set -- ""$x; printf '%d:' $#; for a in "$@"; do printf '<%s>|' "$a"; done"#,
                b"1:<>|",
                0,
            ),
            (
                r#"IFS=' :'; x=' : '; set -- $x""; printf '%d:' $#; for a in "$@"; do printf '<%s>|' "$a"; done"#,
                b"2:<>|<>|",
                0,
            ),
            (
                r#"IFS=' '; x='a '; set -- ; set -- $x"$@"; printf '%d:' $#; for a in "$@"; do printf '<%s>|' "$a"; done"#,
                b"1:<a>|",
                0,
            ),
            (
                r#"IFS=' '; x='a '; set -- b c; set -- $x"$@"; printf '%d:' $#; for a in "$@"; do printf '<%s>|' "$a"; done"#,
                b"3:<a>|<b>|<c>|",
                0,
            ),
            (
                r#"IFS=' '; x='a '; y=12; set -- $x${#y}; printf '%d:' $#; for a in "$@"; do printf '<%s>|' "$a"; done"#,
                b"2:<a>|<2>|",
                0,
            ),
        ],
    );

    // Exhaustive adjacency matrix verified against GNU bash 5.2.37:
    // (prefix in [none, "", "pre"]) x (x in 10 shapes) x (suffix in [none, "", "post"]) x (IFS in [":", " :", " \t\n", ""])
    // = 360 combinations executed in 4 fast scripts (one per IFS).
    fn expected_split(pref: Option<&str>, x: &str, suff: Option<&str>, ifs: &str) -> Vec<String> {
        let is_ws = |c: char| matches!(c, ' ' | '\t' | '\n') && ifs.contains(c);
        let is_sep = |c: char| ifs.contains(c);
        let mut fields = Vec::new();
        let mut cur = String::new();
        let mut have = false;
        let mut pending_ws = false;
        if let Some(p) = pref {
            cur.push_str(p);
            have = true;
        }
        if ifs.is_empty() {
            if !x.is_empty() {
                cur.push_str(x);
                have = true;
            }
        } else {
            for c in x.chars() {
                if is_ws(c) {
                    if have {
                        pending_ws = true;
                    }
                } else if is_sep(c) {
                    if have {
                        fields.push(std::mem::take(&mut cur));
                        have = false;
                    } else {
                        fields.push(String::new());
                    }
                    pending_ws = false;
                } else {
                    if pending_ws {
                        fields.push(std::mem::take(&mut cur));
                        pending_ws = false;
                    }
                    cur.push(c);
                    have = true;
                }
            }
        }
        if let Some(s) = suff {
            if pending_ws {
                fields.push(std::mem::take(&mut cur));
            }
            cur.push_str(s);
            have = true;
        }
        if have {
            fields.push(cur);
        }
        fields
    }

    let x_vals = ["", ":", "::", ":a", "a:", ":a:", " :a: ", " : ", "::a", " "];
    let prefs: &[(&str, Option<&str>)] =
        &[("", None), (r#""""#, Some("")), (r#""pre""#, Some("pre"))];
    let suffs: &[(&str, Option<&str>)] =
        &[("", None), (r#""""#, Some("")), (r#""post""#, Some("post"))];

    for (tag, ifs_lit, ifs_val) in [
        ("colon", "':'", ":"),
        ("sp_colon", "' :'", " :"),
        ("default", "$' \\t\\n'", " \t\n"),
        ("empty", "''", ""),
    ] {
        let mut script = format!("IFS={ifs_lit}\n");
        let mut want = String::new();
        for &xv in &x_vals {
            script.push_str(&format!("x='{xv}'\n"));
            for &(ps, po) in prefs {
                for &(ss, so) in suffs {
                    script.push_str(&format!(
                        "set -- {ps}$x{ss}; printf '%d:' $#; for _a in \"$@\"; do printf '<%s>|' \"$_a\"; done; printf '\\n'\n"
                    ));
                    let f = expected_split(po, xv, so, ifs_val);
                    want.push_str(&format!("{}:", f.len()));
                    for item in f {
                        want.push_str(&format!("<{item}>|"));
                    }
                    want.push('\n');
                }
            }
        }
        let dir = scratch(&format!("h2_mat_{tag}"));
        let (out, err, rc) = ish_c(&script, &dir);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(rc, 0, "matrix {tag} stderr={err}");
        assert_eq!(String::from_utf8_lossy(&out), want, "matrix {tag} mismatch");
    }
}

#[test]
fn h3_arith_compound_assignment_lhs_before_rhs() {
    check(
        "h3",
        &[
            ("a=1; echo $((a += a += 1)) $a", b"3 3\n", 0),
            ("a=2; echo $((a *= a += 1)) $a", b"6 6\n", 0),
            ("a=1; echo $((a += (a = 5))) $a", b"6 6\n", 0),
            ("a=5; echo $((a -= (a = 2))) $a", b"3 3\n", 0),
            ("a=10; echo $((a /= (a = 2))) $a", b"5 5\n", 0),
            ("a=10; echo $((a %= (a = 3))) $a", b"1 1\n", 0),
            ("a=1; echo $((a <<= (a = 3))) $a", b"8 8\n", 0),
            ("a=16; echo $((a >>= (a = 2))) $a", b"4 4\n", 0),
            ("a=6; echo $((a &= (a = 3))) $a", b"2 2\n", 0),
            ("a=4; echo $((a |= (a = 2))) $a", b"6 6\n", 0),
            ("a=6; echo $((a ^= (a = 3))) $a", b"5 5\n", 0),
            ("a=1; echo $((0 && (a += 1/0))) $a", b"0 1\n", 0),
            ("unset u; set -u; echo $((0 && (u += 1)))", b"0\n", 0),
            ("unset u; set -u; echo $((u = 5)) $u", b"5 5\n", 0),
            ("unset u; set -u; echo $((u += 5)) $u", b"", 127),
            ("unset u; set -u; echo $((u += (u = 5))) $u", b"", 127),
            ("a=1; echo $((a /= (a = 5, 0)))\necho a=$a", b"a=5\n", 0),
            ("a=1; echo $((a /= 0))\necho a=$a", b"a=1\n", 0),
        ],
    );
}

#[test]
fn h4_bre_interval_quantifiers_after_anchor_and_start() {
    // GNU grep 3.11 treats BRE `\{...` at start, after `\(`/`\|`, or after leading `^` as literal.
    check(
        "h4_grep",
        &[
            (r#"printf 'a\n{1,2}a\n' | grep '^\{1,2\}a'"#, b"{1,2}a\n", 0),
            (r#"printf 'a\n{0}a\n' | grep '^\{0\}a'"#, b"{0}a\n", 0),
            (
                r#"printf 'a\n{1,2}a\n^{1,2}a\n' | grep '\{1,2\}a'"#,
                b"{1,2}a\n^{1,2}a\n",
                0,
            ),
            (
                r#"printf 'a\n{1,2}a\n' | grep '\(\{1,2\}a\)'"#,
                b"{1,2}a\n",
                0,
            ),
            (
                r#"printf 'a\n{1,2}b\nb\n' | grep 'a\|\{1,2\}b'"#,
                b"a\n{1,2}b\n",
                0,
            ),
            (
                r#"printf '^a\n^^a\n{1,2}a\n' | grep '^^\{1,2\}a'"#,
                b"^a\n^^a\n",
                0,
            ),
            (r#"printf '}\na\n' | grep '^\}'"#, b"}\n", 0),
            // Valid sed cases where `^^` makes second `^` literal, or `\}` is literal.
            (
                r#"printf '^a\n^^a\n{1,2}a\n' | sed 's/^^\{1,2\}a/X/'"#,
                b"X\nX\n{1,2}a\n",
                0,
            ),
            (r#"printf '}\na\n' | sed 's/^\}/X/'"#, b"X\na\n", 0),
        ],
    );

    // GNU sed 4.9 rejects dangling BRE interval quantifiers with status 1 and
    // `Invalid preceding regular expression`, running nothing.
    for (n, script) in [
        r#"printf 'a\n{1,2}a\n' | sed 's/^\{1,2\}a/X/'"#,
        r#"printf 'a\n{1,2}a\n' | sed -n '/^\{1,2\}a/p'"#,
        r#"printf 'a\n{0}a\n' | sed 's/^\{0\}a/X/'"#,
        r#"printf 'a\n{1,2}a\n' | sed 's/\{1,2\}a/X/'"#,
        r#"printf 'a\n{1,2}a\n' | sed 's/\(\{1,2\}a\)/X/'"#,
        r#"printf 'a\n{1,2}b\n' | sed 's/a\|\{1,2\}b/X/'"#,
        r#"printf 'a\n{1,2}a\n' | sed 's/\(^\{1,2\}a\)/X/'"#,
        r#"printf 'a\n{1,2}b\n' | sed 's/a\|^\{1,2\}b/X/'"#,
        r#"printf 'a\n' | sed 's/a\{1,2\}\{1,2\}/X/'"#,
        r#"printf 'a\n' | sed 's/a*\{1,2\}/X/'"#,
        r#"printf 'a\n' | sed 's/a\{1,2\}*/X/'"#,
    ]
    .iter()
    .enumerate()
    {
        let dir = scratch(&format!("h4_sed_{n}"));
        let (out, err, rc) = ish_c(script, &dir);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(rc, 1, "{script}: stderr={err}");
        assert!(
            out.is_empty(),
            "{script}: stdout should be empty, got {out:?}"
        );
        assert!(
            err.contains("Invalid preceding regular expression"),
            "{script}: stderr={err}"
        );
    }
}

#[test]
fn h5_double_quoted_param_ansi_c_and_single_quotes() {
    check(
        "h5",
        &[
            (
                r#"unset u; printf "[%s]\n" "${u:-$'hello'}""#,
                b"[hello]\n",
                0,
            ),
            (
                r#"unset u; printf "[%s]\n" "${u:-$'a\nb'}""#,
                b"[a\nb]\n",
                0,
            ),
            (r#"unset u; printf "[%s]\n" "${u:-$'a}b'}""#, b"[ab}]\n", 0),
            (r#"u=ok; printf "[%s]\n" "${u:-$'a}b'}""#, b"[okb}]\n", 0),
            (
                r#"unset u; printf "[%s]\n" "${u:-$'a}b'c}X""#,
                b"[abc}X]\n",
                0,
            ),
            (
                r#"u=ok; printf "[%s]\n" "${u:-$'a}b'c}X""#,
                b"[okbc}X]\n",
                0,
            ),
            (r#"unset u; printf "[%s]\n" "${u:-$'\x7d'}""#, b"[}]\n", 0),
            (r#"u=ok; printf "[%s]\n" "${u:-$'\x7d'}""#, b"[ok}]\n", 0),
            (r#"unset u; printf "[%s]\n" "${u:-$'a\}b'}""#, b"[a}b]\n", 0),
            (r#"u=ok; printf "[%s]\n" "${u:-$'a\}b'}""#, b"[ok]\n", 0),
            (r#"unset u; printf "[%s]\n" "${u:-$'\x41'}""#, b"[A]\n", 0),
            (
                r#"b=ZZ; unset u; printf "[%s]\n" "${u:-$'a$b'}""#,
                b"[aZZ]\n",
                0,
            ),
            (
                r#"unset u; printf "[%s]\n" "${u:-$'a\\b'}""#,
                b"[a\\b]\n",
                0,
            ),
            (
                r#"unset u; printf "[%s]\n" "${u:-$'a\\\\b'}""#,
                b"[a\\b]\n",
                0,
            ),
            (
                r#"unset u; printf "[%s]\n" "${u:-'a\'b}'}""#,
                b"['a\\'b'}]\n",
                0,
            ),
            (r#"u=ok; printf "[%s]\n" "${u:-'a\'b}'}""#, b"[ok'}]\n", 0),
            (r#"unset u; printf "[%s]\n" "${u:-'a}b'}""#, b"['a}b']\n", 0),
            (r#"u=ok; printf "[%s]\n" "${u:-'a}b'}""#, b"[ok]\n", 0),
            (r#"unset u; printf "[%s]\n" "${u:-"a}b"}""#, b"[a}b]\n", 0),
            (r#"u=ok; printf "[%s]\n" "${u:-"a}b"}""#, b"[ok]\n", 0),
            (r#"unset u; printf "[%s]\n" ${u:-$'a}b'}"#, b"[a}b]\n", 0),
            (r#"u=ok; printf "[%s]\n" ${u:-$'a}b'}"#, b"[ok]\n", 0),
            (r#"x='a}b'; printf "[%s]\n" "${x#$'a}'}""#, b"[b]\n", 0),
        ],
    );
}

#[test]
fn h6_command_substitution_comments() {
    check(
        "h6",
        &[
            ("echo $(# comment )\necho hi)", b"hi\n", 0),
            ("echo $(# (\necho ok)", b"ok\n", 0),
            ("echo $(echo foo#bar)", b"foo#bar\n", 0),
            ("echo $(echo a # comment )\n)", b"a\n", 0),
            ("echo $(echo a;# comment )\necho b)", b"a b\n", 0),
            ("echo $(echo a| # comment )\ncat)", b"a\n", 0),
            (r##"echo $(echo "#)")"##, b"#)\n", 0),
            ("echo $(echo '#)')", b"#)\n", 0),
            ("echo $(echo $'#)')", b"#)\n", 0),
            (r#"echo $(echo \#\))"#, b"#)\n", 0),
            ("echo $(echo $(# inner )\necho deep))", b"deep\n", 0),
            ("unset u; echo \"${u:-$(# )\necho ok)}\"", b"ok\n", 0),
            ("echo $(echo \"$(# )\necho ok)\")", b"ok\n", 0),
            ("echo $(\\\n# )\necho ok)", b"ok\n", 0),
            ("echo $(echo a\n# comment )\necho b)", b"a b\n", 0),
            ("echo $(echo a && # comment )\necho b)", b"a b\n", 0),
        ],
    );
}

#[test]
fn m1_unset_ifs() {
    check(
        "m1",
        &[
            // IFS starts set to " \t\n".
            (
                r#"[ -v IFS ]; echo init=$?; printf '<%d>\n' "${#IFS}""#,
                b"init=0\n<3>\n",
                0,
            ),
            // After `unset IFS`, IFS is actually unset.
            (
                r#"unset IFS; [ -v IFS ]; echo rc=$?; printf '<%s> len=%d def=%s\n' "$IFS" "${#IFS}" "${IFS-UNSET}""#,
                b"rc=1\n<> len=0 def=UNSET\n",
                0,
            ),
            // Field splitting, `"$*"`, and `read` still use default `" \t\n"` when IFS is unset.
            (
                r#"unset IFS; x="  a  b  "; printf '<%s>\n' $x"#,
                b"<a>\n<b>\n",
                0,
            ),
            (
                r#"unset IFS; set -- a b c; printf '<%s>\n' "$*""#,
                b"<a b c>\n",
                0,
            ),
            (
                r#"unset IFS; printf '  x  y  \n' | { read a b; printf '<%s><%s>\n' "$a" "$b"; }"#,
                b"<x><y>\n",
                0,
            ),
            // Under `set -u`, expanding unset IFS fails like any other unset variable.
            (r#"set -u; unset IFS; echo "$IFS""#, b"", 127),
        ],
    );
}

#[test]
fn m2_double_quoted_backticks_unescape_dquote() {
    check(
        "m2",
        &[
            (r#"echo "`echo \"a\"`""#, b"a\n", 0),
            (r#"echo `echo \"a\"`"#, b"\"a\"\n", 0),
            (r#"echo "`echo \\\"a\\\"`""#, b"\"a\"\n", 0),
            (r#"echo "`printf '<%s>' \"a b\"`""#, b"<a b>\n", 0),
            (r#"echo `printf '<%s>' \"a b\"`"#, b"<\"a><b\">\n", 0),
            (r#"x=hi; echo "`echo \"\$x\"`""#, b"hi\n", 0),
            (r#"echo "`echo \`echo hi\``""#, b"hi\n", 0),
            (r#"unset u; echo "${u:-`echo \"a\"`}""#, b"a\n", 0),
        ],
    );
}

#[test]
fn m3_sed_unescaped_newline_and_aic_backslashes() {
    // Valid sed `s///` escaped newline and `a`/`i`/`c` backslash-newline cases.
    check(
        "m3_ok",
        &[
            ("printf 'a\\n' | sed 's/a/b\\\nc/'", b"b\nc\n", 0),
            ("printf 'a\\n' | sed 's/a/b\\\\\\\nc/'", b"b\\\nc\n", 0),
            ("printf 'a\\n' | sed '1a\\\nhello'", b"a\nhello\n", 0),
            (
                "printf 'a\\n' | sed '1a\\\\\\\nhello'",
                b"a\n\\\nhello\n",
                0,
            ),
            ("printf 'a\\n' | sed '1a\\\\\n='", b"1\na\n\n", 0),
            ("printf 'a\\n' | sed '1a\\\\\\\n='", b"a\n\\\n=\n", 0),
            ("printf 'a\\n' | sed '1a\\\\\\\\\n='", b"1\na\n\\\n", 0),
            (r#"printf 'L\n' | sed 'a\t'"#, b"L\nt\n", 0),
            (r#"printf 'L\n' | sed 'a\\t'"#, b"L\n\t\n", 0),
            (r#"printf 'L\n' | sed 'a\\\t'"#, b"L\n\\t\n", 0),
            (
                "printf 'a\\n' | sed '1a\\\nhello\\\nworld'",
                b"a\nhello\nworld\n",
                0,
            ),
            (
                "printf 'a\\n' | sed '1a\\\nhello\\\\\n='",
                b"1\na\nhello\\\n",
                0,
            ),
            (
                "printf 'a\\n' | sed '1a\\\nhello\\\\\\\n='",
                b"a\nhello\\\n=\n",
                0,
            ),
        ],
    );

    // Invalid sed scripts that must exit 1 with GNU's error and run nothing.
    for (n, (script, want_err)) in [
        (
            "printf 'a\\n' | sed 's/a\nb/X/'",
            "unterminated `s' command",
        ),
        (
            "printf 'a\\n' | sed 's/a/b\nc/'",
            "unterminated `s' command",
        ),
        (
            "printf 'a\\n' | sed 's/a/b\\\\\nc/'",
            "unterminated `s' command",
        ),
        (
            "printf 'a\\n' | sed 's/[a\nb]/X/'",
            "unterminated `s' command",
        ),
        (
            "printf 'a\\n' | sed '1a\\\\\nhello'",
            "extra characters after command",
        ),
        (
            "printf 'a\\n' | sed '1i\\\\\nhello'",
            "extra characters after command",
        ),
        (
            "printf 'a\\n' | sed '1c\\\\\nhello'",
            "extra characters after command",
        ),
        (
            "printf 'a\\n' | sed '1a\\   \nhello'",
            "extra characters after command",
        ),
    ]
    .iter()
    .enumerate()
    {
        let dir = scratch(&format!("m3_err_{n}"));
        let (out, err, rc) = ish_c(script, &dir);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(rc, 1, "{script}: stderr={err}");
        assert!(out.is_empty(), "{script}: stdout={out:?}");
        assert!(
            err.contains(want_err),
            "{script}: want {want_err:?} in {err:?}"
        );
    }

    // `a\\<NL>b` ends `a` at the newline and parses `b` as the next command (never
    // appending `b` as text!).
    let dir = scratch("m3_ab");
    let (out, _err, _rc) = ish_c_env("printf 'a\\n' | sed 'a\\\\\nb'", &dir, &[("PATH", "")]);
    let _ = std::fs::remove_dir_all(&dir);
    assert_ne!(
        out.as_slice(),
        b"a\nb\n",
        "a\\\\<NL>b must not treat b as appended text"
    );
}

#[test]
fn m4_hash_dash_rejected_like_dash() {
    for (n, script) in [
        r#"echo "${#-}""#,
        r#"set -- a b c; echo "${#-}""#,
        r#"echo "${#!}""#,
        r#"echo "$-""#,
    ]
    .iter()
    .enumerate()
    {
        let dir = scratch(&format!("m4_refuse_{n}"));
        let (out, err, rc) = ish_c(script, &dir);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(rc, 77, "{script}: expected up-front refusal 77, err={err}");
        assert!(out.is_empty(), "{script}: out={out:?}");
    }

    // `${#-foo}` is valid `${#}` with `-foo` default (returns `$#`).
    check("m4_ok", &[(r#"set -- a b c; echo "${#-foo}""#, b"3\n", 0)]);
}

#[test]
fn m5_multi_redirection_expansion_errors_create_earlier_targets() {
    // 1. `${u:?boom}` on second redirection still creates `f1` empty.
    let dir = scratch("m5_qmark");
    let (out, err, rc) = ish_c(r#"unset u; echo hi > f1 > "${u:?boom}""#, &dir);
    assert_eq!(rc, 127, "stderr={err}");
    assert!(out.is_empty());
    assert!(err.contains("u: boom"), "stderr={err}");
    assert_eq!(std::fs::read(dir.join("w").join("f1")).unwrap(), b"");
    let _ = std::fs::remove_dir_all(&dir);

    // 2. Ambiguous redirect on second redirection still creates `f1` empty.
    let dir = scratch("m5_ambig");
    let (out, err, rc) = ish_c(r#"x="a b"; echo hi > f1 > $x"#, &dir);
    assert_eq!(rc, 1, "stderr={err}");
    assert!(out.is_empty());
    assert!(err.contains("ambiguous redirect"), "stderr={err}");
    assert_eq!(std::fs::read(dir.join("w").join("f1")).unwrap(), b"");
    let _ = std::fs::remove_dir_all(&dir);

    // 3. `set -u` on second redirection still creates `f1` empty.
    let dir = scratch("m5_nounset");
    let (out, err, rc) = ish_c(r#"set -u; echo hi > f1 > "$u""#, &dir);
    assert_eq!(rc, 127, "stderr={err}");
    assert!(out.is_empty());
    assert!(err.contains("unbound variable"), "stderr={err}");
    assert_eq!(std::fs::read(dir.join("w").join("f1")).unwrap(), b"");
    let _ = std::fs::remove_dir_all(&dir);

    // 4. Arithmetic error on second redirection still creates `f1` empty.
    let dir = scratch("m5_arith");
    let (out, err, rc) = ish_c(r#"echo hi > f1 > $((1/0))"#, &dir);
    assert_eq!(rc, 1, "stderr={err}");
    assert!(out.is_empty());
    assert!(err.contains("division by 0"), "stderr={err}");
    assert_eq!(std::fs::read(dir.join("w").join("f1")).unwrap(), b"");
    let _ = std::fs::remove_dir_all(&dir);

    // 5. Here-string expansion error after `> f1` still creates `f1` empty.
    let dir = scratch("m5_herestr");
    let (out, err, rc) = ish_c(r#"unset u; echo hi > f1 <<< "${u:?boom}""#, &dir);
    assert_eq!(rc, 127, "stderr={err}");
    assert!(out.is_empty());
    assert_eq!(std::fs::read(dir.join("w").join("f1")).unwrap(), b"");
    let _ = std::fs::remove_dir_all(&dir);

    // 6. Multiple earlier targets (`f1`, `f2`) created, stopping at missing `< missing`.
    let dir = scratch("m5_stop_read");
    let (_, err, rc) = ish_c(
        r#"unset u; echo hi > f1 < missing > f2 > "${u:?boom}""#,
        &dir,
    );
    assert_eq!(rc, 127, "stderr={err}");
    assert!(dir.join("w").join("f1").exists(), "f1 must be created");
    assert!(
        !dir.join("w").join("f2").exists(),
        "f2 past missing input must not be created"
    );
    let _ = std::fs::remove_dir_all(&dir);

    // 7. Existing `f1` is truncated on `>` and preserved on `>>`.
    let dir = scratch("m5_trunc_append");
    let (_, _, rc) = ish_c(
        r#"echo old > f1; echo keep > f2; unset u; echo hi > f1 >> f2 > "${u:?boom}""#,
        &dir,
    );
    assert_eq!(rc, 127);
    assert_eq!(std::fs::read(dir.join("w").join("f1")).unwrap(), b"");
    assert_eq!(std::fs::read(dir.join("w").join("f2")).unwrap(), b"keep\n");
    let _ = std::fs::remove_dir_all(&dir);

    // 8. Word expansion error happens before redirections: `f1` must NOT be created.
    let dir = scratch("m5_word_first");
    let (_, _, rc) = ish_c(r#"unset u; echo "${u:?word}" > f1"#, &dir);
    assert_eq!(rc, 127);
    assert!(!dir.join("w").join("f1").exists());
    let _ = std::fs::remove_dir_all(&dir);

    // 9. Workspace jail still refuses outside targets and writes nothing outside.
    let dir = scratch("m5_jail");
    let work = dir.join("w");
    let (_, err, rc) = ish_c_env(
        "echo hi > f1 > ../escape; echo rc=$?",
        &dir,
        &[
            ("IRONSHELL_MODE", "agent"),
            ("IRONSHELL_WORKSPACE", work.to_str().unwrap()),
        ],
    );
    assert_eq!(rc, 0, "stderr={err}");
    assert!(err.contains("outside the workspace"), "stderr={err}");
    assert!(
        !dir.join("escape").exists(),
        "outside file must never be created"
    );
    assert!(
        work.join("f1").exists(),
        "in-workspace f1 before refusal created"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn m6_touch_dash_does_not_create_literal_dash() {
    check(
        "m6",
        &[
            ("touch -; ls -A", b"", 0),
            ("touch -- -; ls -A", b"", 0),
            ("touch a - b; ls -A", b"a\nb\n", 0),
            ("touch -- a - b; ls -A", b"a\nb\n", 0),
            ("touch ./-; ls -A", b"-\n", 0),
            ("touch - > out; ls -A", b"out\n", 0),
            ("touch -- - > out; ls -A", b"out\n", 0),
        ],
    );
}

#[test]
fn l1_sed_y_escapes_and_status_1_errors() {
    check(
        "l1_ok",
        &[
            (r#"printf 'a\tb\n' | sed 'y/\t/ /'"#, b"a b\n", 0),
            (r#"printf 'a b\n' | sed 'y/ /\t/'"#, b"a\tb\n", 0),
            (
                r#"printf '\a\f\r\v\n' | sed 'y/\a\f\r\v/AFRV/'"#,
                b"AFRV\n",
                0,
            ),
            (
                r#"printf 'ABC\n' | sed 'y/\x41\o102\d067/xyz/'"#,
                b"xyz\n",
                0,
            ),
            (r#"printf '\001\n' | sed 'y/\cA/Z/'"#, b"Z\n", 0),
            (r#"printf 'q\\q\n' | sed 'y/\q/Z/'"#, b"Z\\Z\n", 0),
            (r#"printf 'a\n' | sed 'y\a\b\'"#, b"b\n", 0),
        ],
    );

    for (n, (script, want_err)) in [
        (
            r#"printf 'a\n' | sed 'y/ab/a/'"#,
            "sed: -e expression #1, char 7: strings for `y' command are different lengths",
        ),
        (
            r#"printf 'a\n' | sed 'y/a/ab/'"#,
            "sed: -e expression #1, char 7: strings for `y' command are different lengths",
        ),
        (
            r#"printf 'a\n' | sed 'y/a/b'"#,
            "sed: -e expression #1, char 5: unterminated `y' command",
        ),
        (
            r#"printf 'a\n' | sed 'y'"#,
            "sed: -e expression #1, char 1: unterminated `y' command",
        ),
        (
            r#"printf 'a\n' | sed 'y/a/b/extra'"#,
            "sed: -e expression #1, char 7: extra characters after command",
        ),
        (
            "printf 'a\\n' | sed 'y/a\nb/xy/'",
            "sed: -e expression #1, char 3: unterminated `y' command",
        ),
    ]
    .iter()
    .enumerate()
    {
        let dir = scratch(&format!("l1_err_{n}"));
        let (out, err, rc) = ish_c(script, &dir);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(rc, 1, "{script}: stderr={err}");
        assert!(out.is_empty(), "{script}: stdout={out:?}");
        assert_eq!(err.trim_end(), *want_err, "{script}");
    }
}

#[test]
fn l2_grep_e_start_quantifier_warnings() {
    for (n, (script, want_out, want_err, want_rc)) in [
        (
            r#"printf 'a\nba\n+a\n' | grep -E '^+a'"#,
            &b"a\n"[..],
            "grep: warning: + at start of expression\n",
            0,
        ),
        (
            r#"printf 'a\nba\n?a\n' | grep -E '^?a'"#,
            &b"a\nba\n?a\n"[..],
            "grep: warning: ? at start of expression\n",
            0,
        ),
        (
            r#"printf 'a\nba\n*a\n' | grep -E '^*a'"#,
            &b"a\nba\n*a\n"[..],
            "grep: warning: * at start of expression\n",
            0,
        ),
        (
            r#"printf 'a\nba\n{1,2}a\n' | grep -E '^{1,2}a'"#,
            &b"a\n"[..],
            "grep: warning: {...} at start of expression\n",
            0,
        ),
        (
            r#"printf 'a\nba\n' | grep -E '^{0}a'"#,
            &b"a\nba\n"[..],
            "grep: warning: {...} at start of expression\n",
            0,
        ),
        (
            r#"printf 'a\nba\n' | grep -E '(^+a)'"#,
            &b"a\n"[..],
            "grep: warning: + at start of expression\n",
            0,
        ),
        (
            r#"printf 'b\nxb\na\n' | grep -E 'a|^+b'"#,
            &b"b\na\n"[..],
            "grep: warning: + at start of expression\n",
            0,
        ),
        (
            r#"printf 'a\n' | grep -E '^^+a'"#,
            &b"a\n"[..],
            "grep: warning: + at start of expression\n",
            0,
        ),
        (r#"printf 'xa\n' | grep -E 'x^+a'"#, &b""[..], "", 1),
        (
            r#"printf '{a}a\na\n' | grep -E '^{a}a'"#,
            &b"{a}a\n"[..],
            "",
            0,
        ),
        (
            r#"printf 'a\n' | grep -E -q '^+a'"#,
            &b""[..],
            "grep: warning: + at start of expression\n",
            0,
        ),
        (
            r#"printf 'a\n+b\n' | grep -E -e '^+a' -e '^?b'"#,
            &b"a\n+b\n"[..],
            "grep: warning: + at start of expression\ngrep: warning: ? at start of expression\n",
            0,
        ),
    ]
    .iter()
    .enumerate()
    {
        let dir = scratch(&format!("l2_{n}"));
        let (out, err, rc) = ish_c(script, &dir);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            (out.as_slice(), err.as_str(), rc),
            (*want_out, *want_err, *want_rc),
            "case {n}: {script}"
        );
    }
}
