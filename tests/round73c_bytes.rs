//! Round 73c: bytes that are not UTF-8 in `ish -b`, and GNU's handling of an
//! operand it cannot read.
//!
//! - `$'\xHH'` and `$'\NNN'` give the byte, not the Latin-1 character: a run
//!   of them that forms UTF-8 is that character (`$'\xc3\xa9'` is `é`, one
//!   character), any other byte is held as itself, through `printf`, `echo`,
//!   here-strings, `${#x}`, `${x:o:l}`, IFS, `read -d`, file names and
//!   redirections (round 72 bash H1).
//! - A byte held in a variable reaches `grep`, `grep -F`, `tr`, `sed`,
//!   `cut -d`, `sort -t`, `read -d` and IFS as that byte (M1), and `printf`
//!   writes it for `%c`, quotes it for `%q` and pads it as one byte.
//! - A character of the range the shell holds bytes in (U+10FF80 to
//!   U+10FFFF) that comes from outside is written back as its own four bytes.
//! - `sort` stops at an operand it cannot read and writes nothing; `cut`,
//!   `head` and `tail` write an error between the output of the files around
//!   it; `head`/`tail` give a directory its header; `sed` says `can't read`,
//!   skips the error after a `q` that came first and stops at a directory
//!   with status 4; `uniq` and `tr` word their errors as GNU does (M2).
//! - `wc -L` counts columns as glibc's `wcwidth` does (M3).
//!
//! Every expected stdout and status was produced by GNU bash 5.2.37 and GNU
//! coreutils 9.7 on Debian (`LC_ALL=C.UTF-8`) with the same script.

use std::path::{Path, PathBuf};
use std::process::Command;

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ae_r73c_{tag}_{}", std::process::id()));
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

/// Each case runs in a fresh directory; stdout is compared byte for byte.
fn check(tag: &str, cases: &[(&str, &[u8], i32)]) {
    for (n, (script, want, want_code)) in cases.iter().enumerate() {
        let dir = scratch(&format!("{tag}{n}"));
        let (out, err, code) = ish_raw(script, &dir);
        assert_eq!(
            (out.as_slice(), code),
            (*want, *want_code),
            "{script}: stdout {:?}, stderr {err}",
            String::from_utf8_lossy(&out)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn dollar_quote_bytes_are_bytes() {
    check("dq", DOLLAR_QUOTE);
}

#[test]
fn file_names_keep_their_bytes() {
    check("names", NAMES);
}

#[test]
fn a_byte_in_a_variable_is_a_byte_in_patterns_delimiters_and_ifs() {
    check("pat", PATTERNS);
}

#[test]
fn printf_writes_quotes_and_pads_a_held_byte() {
    check("printf", PRINTF);
}

#[test]
fn an_operand_that_cannot_be_read_is_handled_as_gnu_does() {
    check("missing", MISSING);
}

#[test]
fn wc_max_line_length_counts_columns() {
    check("width", WIDTH);
}

/// The round 72 reproducers, as the tester wrote them.
#[test]
fn round72_reproducers() {
    let dir = scratch("repro");
    // The bytes themselves, not `od`: macOS runs BSD od, which pads its columns
    // differently from GNU od.
    let (out, _, _) = ish_raw(r#"x=$'\xc3\xa9'; echo ${#x}; printf '%s' "$x""#, &dir);
    assert_eq!(out, b"1\n\xc3\xa9");
    let (out, _, code) = ish_raw(
        r#"B=$(printf '\377'); printf 'a\377b\nc\n\377\n' > f; grep -a "$B" f; grep -ac "$B" f; tr "$B" X < f; sed "s/$B/X/" f; cut -d "$B" -f1 f"#,
        &dir,
    );
    assert_eq!(
        (out.as_slice(), code),
        (&b"a\xffb\n\xff\n2\naXb\nc\nX\naXb\nc\nX\na\nc\n\n"[..], 0)
    );
    let (out, _, code) = ish_raw("printf '3\\n1\\n2\\n' > f; sort -n nonexist f", &dir);
    assert_eq!((out.as_slice(), code), (&b""[..], 2));
    let (out, _, _) = ish_raw("printf '\\344\\270\\255\\n' | wc -L", &dir);
    assert_eq!(out, b"2\n");
    let _ = std::fs::remove_dir_all(&dir);
}

const DOLLAR_QUOTE: &[(&str, &[u8], i32)] = &[
    (
        r#"x=$'\xc3\xa9'; echo ${#x}; printf '%s' "$x""#,
        b"1\n\xc3\xa9",
        0,
    ),
    (r#"printf '%s' $'\xff'"#, b"\xff", 0),
    (r#"printf '%s' $'\351'"#, b"\xe9", 0),
    (
        r#"printf '%s' $'a\303\251b'; x=$'\303\251'; echo ${#x}"#,
        b"a\xc3\xa9b1\n",
        0,
    ),
    (r#"x=$'\xc3\xa9\xff'; echo ${#x}"#, b"2\n", 0),
    (
        r#"a=$'\xc3'; b=$'\xa9'; y="$a$b"; echo ${#y}; printf '%s' "$y""#,
        b"1\n\xc3\xa9",
        0,
    ),
    (
        r#"x=$'a\xffbc'; printf '[%s]' "${x:1:1}" "${x#a}" "${x%c}""#,
        b"[\xff][\xffbc][a\xffb]",
        0,
    ),
    (
        r#"x=$'\xc3\xa9z'; printf '[%s]' "${x:0:1}" "${x:1:1}""#,
        b"[\xc3\xa9][z]",
        0,
    ),
    (r#"cat <<< $'\xff'"#, b"\xff\n", 0),
    (r#"echo $'\377\200'"#, b"\xff\x80\n", 0),
    (r#"echo -n $'\xff\xfe'"#, b"\xff\xfe", 0),
    (r#"x=$'\xc3\xa9'; [ "$x" = é ] && echo same"#, b"same\n", 0),
    (
        r#"printf '%s\n' $'é' $'\U0001F600'"#,
        b"\xc3\xa9\n\xf0\x9f\x98\x80\n",
        0,
    ),
    (r#"set -- $'\xff\xfe' b; echo ${#1} ${#2}"#, b"2 1\n", 0),
    (
        r#"basename $'a\xff/b\xfe'; dirname $'a\xff/b\xfe'"#,
        b"b\xfe\na\xff\n",
        0,
    ),
    (
        r#"IFS=$'\xc3\xa9'; x=$'a\xc3\xa9b\xc3c'; set -- $x; echo $#"#,
        b"3\n",
        0,
    ),
    (
        r#"IFS=$'\xc3'; x=$'a\xc3\xa9b'; set -- $x; echo $#"#,
        b"1\n",
        0,
    ),
    (
        r#"IFS=$'\xa9'; x=$'a\xc3\xa9b'; set -- $x; echo $#"#,
        b"1\n",
        0,
    ),
    (
        r#"printf 'a\377\n' | { read -r -d $'\377' x; echo "[$x]"; }"#,
        b"[a]\n",
        0,
    ),
    (
        r#"printf 'ab\200cd\200' | { read -r -d $'\200' x; echo "[$x]"; read -r -d $'\200' y; echo "[$y]"; }"#,
        b"[ab]\n[cd]\n",
        0,
    ),
    (
        r#"x=$'\U0010FFFD'; printf '%s' "$x"; echo ${#x}"#,
        b"\xf4\x8f\xbf\xbd1\n",
        0,
    ),
    (
        r#"printf '\364\217\276\200'; printf '%s' $'\xf4\x8f\xbf\xbf'"#,
        b"\xf4\x8f\xbe\x80\xf4\x8f\xbf\xbf",
        0,
    ),
];

const NAMES: &[(&str, &[u8], i32)] = &[
    (
        r#"touch $'a\xffb'; for x in a*; do printf '[%s]' "$x"; done; echo"#,
        b"[a\xffb]\n",
        0,
    ),
    (r#"touch $'a\xffb' c; ls"#, b"a\xffb\nc\n", 0),
    (
        r#"touch $'a\xffb'; ls a*; echo a?b"#,
        b"a\xffb\na\xffb\n",
        0,
    ),
    (r#"echo hi > $'o\xff'; cat $'o\xff'; ls"#, b"hi\no\xff\n", 0),
    (
        r#"mkdir $'d\xff'; ls; [ -d $'d\xff' ] && echo dir"#,
        b"d\xff\ndir\n",
        0,
    ),
    (r#"touch $'\xc3\xa9' z; ls"#, b"z\n\xc3\xa9\n", 0),
    (
        r#"touch $'a\xffb'; rm $'a\xffb'; ls; echo end"#,
        b"end\n",
        0,
    ),
];

const PATTERNS: &[(&str, &[u8], i32)] = &[
    (
        r#"printf 'a\377b\nc\n\377\n' > f; B=$(printf '\377'); grep -a "$B" f; grep -ac "$B" f; grep -F -ac "$B" f"#,
        b"a\xffb\n\xff\n2\n2\n",
        0,
    ),
    (
        r#"printf 'a\377b\nc\n\377\n' > f; grep -a $'\xff' f"#,
        b"a\xffb\n\xff\n",
        0,
    ),
    (
        r#"printf 'a\377b\nc\n\377\n' > f; B=$(printf '\377'); tr "$B" X < f"#,
        b"aXb\nc\nX\n",
        0,
    ),
    (
        r#"printf 'a\377b\nc\n\377\n' > f; B=$(printf '\377'); sed "s/$B/X/" f"#,
        b"aXb\nc\nX\n",
        0,
    ),
    (
        r#"printf 'a\377b\nc\n\377\n' > f; sed 's/\xff/Y/' f"#,
        b"aYb\nc\nY\n",
        0,
    ),
    (
        r#"printf 'a\377b\nc\n\377\n' > f; B=$(printf '\377'); cut -d "$B" -f1 f"#,
        b"a\nc\n\n",
        0,
    ),
    (
        r#"printf 'b\3772\na\3771\n' > f; B=$(printf '\377'); sort -t "$B" -k2,2 f"#,
        b"a\xff1\nb\xff2\n",
        0,
    ),
    (
        r#"B=$(printf '\377'); printf 'a\377b' | { read -r -d "$B" x; echo "[$x]"; }"#,
        b"[a]\n",
        0,
    ),
    (
        r#"IFS=$(printf '\303\251'); x=$(printf 'a\303\251b\303c'); set -- $x; echo $#"#,
        b"3\n",
        0,
    ),
    (
        r#"B=$(printf '\377'); IFS=$B; x=$(printf 'a\377b'); set -- $x; echo $# $2"#,
        b"2 b\n",
        0,
    ),
    (
        r#"printf 'a\377b\nc\n\377\n' > f; sed 'y/'$'\xff''/Z/' f"#,
        b"aZb\nc\nZ\n",
        0,
    ),
];

const PRINTF: &[(&str, &[u8], i32)] = &[
    (r#"B=$(printf '\377'); printf '%c' "$B""#, b"\xff", 0),
    (
        r#"B=$(printf '\377'); printf '%q\n' "$B" "a${B}b""#,
        b"$'\\377'\n$'a\\377b'\n",
        0,
    ),
    (
        r#"B=$(printf '\377'); printf '%-4s|%3s|\n' "$B" "$B""#,
        b"\xff   |  \xff|\n",
        0,
    ),
    (r#"printf '%.1s|' $'\xc3\xa9'; echo"#, b"\xc3|\n", 0),
    (r#"printf '\uD800'"#, b"\xed\xa0\x80", 0),
    (r#"printf '\x\n' 2>/dev/null"#, b"\\x\n", 0),
];

const MISSING: &[(&str, &[u8], i32)] = &[
    (
        r#"printf '3\n1\n2\n' > f; sort -n nonexist f 2>&1; echo rc=$?"#,
        b"sort: cannot read: nonexist: No such file or directory\nrc=2\n",
        0,
    ),
    (
        r#"printf '3\n1\n2\n' > f; sort f nonexist 2>/dev/null; echo rc=$?"#,
        b"rc=2\n",
        0,
    ),
    (
        r#"printf '3\n1\n2\n' > f; mkdir d; sort d f 2>&1; echo rc=$?"#,
        b"sort: read failed: d: Is a directory\nrc=2\n",
        0,
    ),
    (
        r#"printf '3\n1\n2\n' > f; printf 'b\na\n' > g; cut -c1 f nonexist g 2>&1; echo rc=$?"#,
        b"3\n1\n2\ncut: nonexist: No such file or directory\nb\na\nrc=1\n",
        0,
    ),
    (
        r#"printf '3\n1\n2\n' > f; printf 'b\na\n' > g; head -n1 f nonexist g 2>&1; echo rc=$?"#,
        b"==> f <==\n3\nhead: cannot open 'nonexist' for reading: No such file or directory\n\n==> g <==\nb\nrc=1\n",
        0,
    ),
    (
        r#"printf '3\n1\n2\n' > f; printf 'b\na\n' > g; tail -n1 f nonexist g 2>&1; echo rc=$?"#,
        b"==> f <==\n2\ntail: cannot open 'nonexist' for reading: No such file or directory\n\n==> g <==\na\nrc=1\n",
        0,
    ),
    (
        r#"printf '3\n1\n2\n' > f; mkdir d; head -n1 d f 2>&1; echo rc=$?"#,
        b"==> d <==\nhead: error reading 'd': Is a directory\n\n==> f <==\n3\nrc=1\n",
        0,
    ),
    (
        r#"printf '3\n1\n2\n' > f; mkdir d; tail -n1 d f 2>/dev/null; echo rc=$?"#,
        b"==> d <==\n\n==> f <==\n2\nrc=1\n",
        0,
    ),
    (
        r#"printf '3\n1\n2\n' > f; sed p nonexist f 2>&1; echo rc=$?"#,
        b"sed: can't read nonexist: No such file or directory\n3\n3\n1\n1\n2\n2\nrc=2\n",
        0,
    ),
    (
        r#"printf '3\n1\n2\n' > f; sed q f nonexist 2>&1; echo rc=$?"#,
        b"3\nrc=0\n",
        0,
    ),
    (
        r#"printf '3\n1\n2\n' > f; sed 4q f nonexist 2>&1; echo rc=$?"#,
        b"sed: can't read nonexist: No such file or directory\n3\n1\n2\nrc=2\n",
        0,
    ),
    (
        r#"printf '3\n1\n2\n' > f; mkdir d; sed = d f 2>&1; echo rc=$?"#,
        b"sed: read error on d: Is a directory\nrc=4\n",
        0,
    ),
    (
        r#"mkdir d; uniq d 2>&1; echo rc=$?"#,
        b"uniq: error reading 'd': Is a directory\nrc=1\n",
        0,
    ),
    (
        r#"printf 'a\n' > f; tr a b nonexist 2>&1; echo rc=$?"#,
        b"tr: extra operand \xe2\x80\x98nonexist\xe2\x80\x99\nTry 'tr --help' for more information.\nrc=1\n",
        0,
    ),
    (
        r#"tr -d a b 2>&1; echo rc=$?"#,
        b"tr: extra operand \xe2\x80\x98b\xe2\x80\x99\nOnly one string may be given when deleting without squeezing repeats.\nTry 'tr --help' for more information.\nrc=1\n",
        0,
    ),
    (
        r#"printf '3\n1\n2\n' > f; cat nonexist f 2>&1; echo rc=$?"#,
        b"cat: nonexist: No such file or directory\n3\n1\n2\nrc=1\n",
        0,
    ),
    (
        r#"printf '3\n1\n2\n' > f; wc -l f nonexist 2>&1; echo rc=$?"#,
        b"3 f\nwc: nonexist: No such file or directory\n3 total\nrc=1\n",
        0,
    ),
];

const WIDTH: &[(&str, &[u8], i32)] = &[
    (r#"printf '\344\270\255\n' | wc -L"#, b"2\n", 0),
    (
        r#"printf 'a\344\270\255b\n\360\237\230\200\n' | wc -L"#,
        b"4\n",
        0,
    ),
    (
        r#"printf '\303\251\n\342\202\254\n\357\275\261\n' | wc -L"#,
        b"1\n",
        0,
    ),
    (
        r#"printf '\346\227\245\346\234\254\350\252\236\n' | wc -L"#,
        b"6\n",
        0,
    ),
    (r#"printf 'e\314\201\n' | wc -L"#, b"1\n", 0),
    (r#"printf 'a\tb\n\t\344\270\255\n' | wc -L"#, b"10\n", 0),
    (r#"printf 'abc\rde\n' | wc -L"#, b"3\n", 0),
    (r#"printf 'x\302\255y\n' | wc -L"#, b"3\n", 0),
    (r#"printf 'a\377b\n' | wc -L"#, b"2\n", 0),
    (
        r#"printf 'abc\n' > f; printf '\344\270\255\344\270\255\n' > g; wc -L f g; wc -lL g"#,
        b" 3 f\n 4 g\n 4 total\n1 4 g\n",
        0,
    ),
];
