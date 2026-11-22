//! Round 67b: YAML flow collections everywhere a value can go, an invalid
//! SOURCE_DATE_EPOCH, the AECON `@nest` directive in AGENTS.md, semver numbers
//! past the Int range, and zip_extract restoring stored times.

use std::path::{Path, PathBuf};
use std::process::Command;

fn dir(tag: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("round67b_data")
        .join(format!("{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("session")).unwrap();
    std::fs::create_dir_all(root.join("ws")).unwrap();
    root
}

/// Runs `ish <flags> -c code` in `<root>/ws`: stdout, stderr and the exit code.
/// Output is canonical JSON (`--deterministic`) unless `--agent` is given.
fn run_env(root: &Path, flags: &[&str], env: &[(&str, &str)], code: &str) -> (String, String, i32) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ish"));
    cmd.args(flags).args(["--timeout", "60"]);
    if !flags.contains(&"--agent") {
        cmd.arg("--deterministic");
    }
    cmd.args(["-c", code])
        .current_dir(root.join("ws"))
        .env("NO_COLOR", "1")
        .env("IRONSHELL_SESSION_DIR", root.join("session"))
        .env_remove("IRONSHELL_MODE")
        .env_remove("IRONSHELL_WORKSPACE")
        .env_remove("IRONSHELL_SECRETS")
        .env_remove("SOURCE_DATE_EPOCH");
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("run ish");
    (
        String::from_utf8_lossy(&out.stdout).trim().to_string(),
        String::from_utf8_lossy(&out.stderr).trim().to_string(),
        out.status.code().unwrap_or(-1),
    )
}

/// Stdout, or stderr when there is none (an error is JSON on stderr).
fn out(root: &Path, code: &str) -> String {
    let (o, e, _) = run_env(root, &[], &[], code);
    if o.is_empty() {
        e
    } else {
        o
    }
}

/// `from_yaml` of `text` (written to a file, so no escaping in the code).
fn yaml(root: &Path, text: &str) -> String {
    std::fs::write(root.join("ws").join("d.yaml"), text).unwrap();
    out(root, r#"from_yaml(file.read("d.yaml"))"#)
}

// ---- YAML flow collections ----

#[test]
fn a_flow_mapping_is_a_sequence_item() {
    let root = dir("seqitem");
    for (text, want) in [
        ("- {a: 1}\n- {b: 2}\n", r#"[{"a":1},{"b":2}]"#),
        ("- {\"a\": 1}\n", r#"[{"a":1}]"#),
        ("k:\n  - {a: 1}\n  - {b: 2}\n", r#"{"k":[{"a":1},{"b":2}]}"#),
        ("k:\n- {a: 1}\n- {b: 2}\n", r#"{"k":[{"a":1},{"b":2}]}"#),
        ("- - {a: 1}\n", r#"[[{"a":1}]]"#),
        ("- {a: 1, b: 2}\n", r#"[{"a":1,"b":2}]"#),
        ("- {b: [1,2]}\n", r#"[{"b":[1,2]}]"#),
        ("- [1, 2]\n- [3]\n", "[[1,2],[3]]"),
        ("- {}\n- []\n", "[{},[]]"),
        ("- {a: 1} # note\n- b\n", r#"[{"a":1},"b"]"#),
        (
            "- name: x\n  tags: [a, b]\n  meta: {k: v}\n",
            r#"[{"meta":{"k":"v"},"name":"x","tags":["a","b"]}]"#,
        ),
    ] {
        assert_eq!(yaml(&root, text), want, "{text:?}");
    }
}

#[test]
fn flow_collections_nest_and_take_quotes_and_trailing_commas() {
    let root = dir("nested");
    for (text, want) in [
        (
            "k: {a: {b: [1, 2, {c: d}]}}\n",
            r#"{"k":{"a":{"b":[1,2,{"c":"d"}]}}}"#,
        ),
        ("- {a: 1,}\n", r#"[{"a":1}]"#),
        ("k: [1, 2,]\n", r#"{"k":[1,2]}"#),
        (
            "- {'a': 'b'}\n- {\"a b\": \"c, d\", e: 'p: q'}\n",
            r#"[{"a":"b"},{"a b":"c, d","e":"p: q"}]"#,
        ),
        ("- {a: \"]\", b: \"}\"}\n", r#"[{"a":"]","b":"}"}]"#),
        ("k: [don't, x]\n", r#"{"k":["don't","x"]}"#),
        ("k: {a: , b: 1}\n", r#"{"k":{"a":null,"b":1}}"#),
        ("k: [[], {}, [[]]]\n", r#"{"k":[[],{},[[]]]}"#),
    ] {
        assert_eq!(yaml(&root, text), want, "{text:?}");
    }
}

#[test]
fn flow_collections_run_over_lines_and_hold_comments() {
    let root = dir("multiline");
    for (text, want) in [
        ("k: [\n  1,\n  2,\n  3\n]\n", r#"{"k":[1,2,3]}"#),
        (
            "k: {\n  a: 1,\n  b: 2\n}\nj: 3\n",
            r#"{"j":3,"k":{"a":1,"b":2}}"#,
        ),
        (
            "k: [\n  1, # one\n  # whole line\n  2\n]\n",
            r#"{"k":[1,2]}"#,
        ),
        ("- [\n  1,\n  2\n]\n- {\n  a: 1\n}\n", r#"[[1,2],{"a":1}]"#),
        ("- k: [1,\n    2]\n  j: 3\n", r#"[{"j":3,"k":[1,2]}]"#),
        ("{\n  a: 1,\n  b: [1, 2]\n}\n", r#"{"a":1,"b":[1,2]}"#),
        ("[\n  {a: 1},\n  {b: 2}\n]\n", r#"[{"a":1},{"b":2}]"#),
        (
            "k: [\"x\",\n  \"y\"] # c\nb: 1\n",
            r#"{"b":1,"k":["x","y"]}"#,
        ),
    ] {
        assert_eq!(yaml(&root, text), want, "{text:?}");
    }
}

#[test]
fn what_the_parser_cannot_read_is_an_error_not_a_wrong_value() {
    let root = dir("errors");
    for text in [
        "k: {a: 1\n",
        "k: [1, 2\n",
        "- {a: 1\n- b\n",
        "k: [1, 2]]\n",
        "k: {a: 1}}\n",
        "- {a: 1 b: 2}\n",
        "- [,]\n",
        "- [1,,2]\n",
        "- {a: 1, a: 2}\n",
        "k: [1, 2] x\n",
        "- {a: 1} x\n",
        "a: \"unterminated\n",
        "a: 'unterminated\n",
        "a: \"x\" y\n",
        "a: - b\n",
    ] {
        let got = yaml(&root, text);
        assert!(got.contains(r#""error""#), "{text:?} gave {got}");
    }
}

#[test]
fn a_tab_after_the_colon_separates_the_value() {
    let root = dir("tab");
    assert_eq!(yaml(&root, "a:\t1\n"), r#"{"a":1}"#);
}

// ---- SOURCE_DATE_EPOCH ----

#[test]
fn an_invalid_source_date_epoch_is_refused_and_nothing_is_written() {
    let root = dir("sde-bad");
    std::fs::create_dir_all(root.join("ws").join("pkg")).unwrap();
    std::fs::write(root.join("ws").join("pkg").join("f.txt"), "hi").unwrap();
    for (n, bad) in ["abc", "-5", "", "1.5", "0x10", " 5", "99999999999999999999"]
        .iter()
        .enumerate()
    {
        for (b, code) in [
            ("tar_create", format!(r#"tar_create("t{n}.tar", "pkg")"#)),
            ("zip_create", format!(r#"zip_create("z{n}.zip", "pkg")"#)),
        ] {
            let (o, e, rc) = run_env(&root, &[], &[("SOURCE_DATE_EPOCH", bad)], &code);
            let o = format!("{o}{e}");
            assert_ne!(rc, 0, "{b} {bad:?}");
            assert!(o.contains("E_BAD_ARG"), "{b} {bad:?}: {o}");
            assert!(o.contains("SOURCE_DATE_EPOCH"), "{b} {bad:?}: {o}");
        }
        assert!(!root.join("ws").join(format!("t{n}.tar")).exists());
        assert!(!root.join("ws").join(format!("z{n}.zip")).exists());
    }
}

#[test]
fn a_valid_source_date_epoch_is_kept_and_zip_clamps_past_2107() {
    let root = dir("sde-ok");
    std::fs::create_dir_all(root.join("ws").join("pkg")).unwrap();
    std::fs::write(root.join("ws").join("pkg").join("f.txt"), "hi").unwrap();
    for (n, v) in ["0", "1234567890", "99999999999", "18446744073709551615"]
        .iter()
        .enumerate()
    {
        let code = format!(r#"tar_create("t{n}.tar", "pkg"); zip_create("z{n}.zip", "pkg")"#);
        let (o, e, rc) = run_env(&root, &[], &[("SOURCE_DATE_EPOCH", v)], &code);
        assert_eq!(rc, 0, "{v}: {o} {e}");
    }
    // The tar header holds the number as written (mtime field: bytes 136..148,
    // octal); a zip entry is clamped to 2107-12-31 23:59:58.
    let tar_bytes = std::fs::read(root.join("ws").join("t1.tar")).unwrap();
    let field = std::str::from_utf8(&tar_bytes[136..147]).unwrap();
    assert_eq!(
        u64::from_str_radix(field.trim_matches('\0').trim(), 8).unwrap(),
        1234567890
    );
    let zip_bytes = std::fs::read(root.join("ws").join("z2.zip")).unwrap();
    // The DOS time 0xBF7D and date 0xFF9F, little-endian in the header.
    let needle = [0x7Du8, 0xBF, 0x9F, 0xFF];
    assert!(
        zip_bytes.windows(4).any(|w| w == needle),
        "the zip entry did not carry 2107-12-31 23:59:58"
    );
}

// ---- AECON @nest in AGENTS.md ----

#[test]
fn agents_md_lists_every_directive_the_encoder_emits() {
    let root = dir("aecon");
    let agents =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("AGENTS.md")).unwrap();
    for d in [
        "@const", "@prefix", "@same", "@delta", "@dict", "@suffix", "@nest", "@type",
    ] {
        assert!(agents.contains(d), "AGENTS.md does not mention {d}");
    }
    let (o, _, rc) = run_env(&root, &["--agent"], &[], r#"[{"a":{"x":1}},{"a":{"x":2}}]"#);
    assert_eq!(rc, 0);
    assert!(o.contains("@nest a"), "{o}");
}

// ---- semver ----

#[test]
fn semver_parse_gives_a_string_for_a_number_past_the_int_range() {
    let root = dir("semver-big");
    assert_eq!(
        out(
            &root,
            r#"semver_parse("18446744073709551615.9223372036854775807.9223372036854775808-18446744073709551615.7")"#
        ),
        r#"{"build":[],"major":"18446744073709551615","minor":9223372036854775807,"patch":"9223372036854775808","prerelease":["18446744073709551615",7]}"#
    );
    assert_eq!(out(&root, r#"semver_parse("1.2.3").major"#), "1");
}

#[test]
fn semver_orders_the_large_numbers_correctly() {
    let root = dir("semver-order");
    assert_eq!(
        out(
            &root,
            r#"["18446744073709551615.0.0","9223372036854775808.0.0","9223372036854775807.0.0","1.0.0"] | semver_sort"#
        ),
        r#"["1.0.0","9223372036854775807.0.0","9223372036854775808.0.0","18446744073709551615.0.0"]"#
    );
    assert_eq!(
        out(
            &root,
            r#"semver_compare("9223372036854775808.0.0", "9223372036854775807.0.0")"#
        ),
        "1"
    );
}

#[test]
fn semver_bump_past_u64_max_is_e_bad_value_not_a_panic_or_a_wrap() {
    let root = dir("semver-bump");
    for code in [
        r#"semver_bump("18446744073709551615.0.0", "major")"#,
        r#"semver_bump("1.18446744073709551615.0", "minor")"#,
        r#"semver_bump("1.2.18446744073709551615", "patch")"#,
        r#"semver_bump("1.2.18446744073709551615", "prerelease")"#,
        r#"semver_bump("1.2.3-18446744073709551615", "prerelease")"#,
    ] {
        let (o, e, rc) = run_env(&root, &[], &[], code);
        let o = format!("{o}{e}");
        assert_ne!(rc, 0, "{code}");
        assert!(o.contains("E_BAD_VALUE"), "{code}: {o}");
        assert!(!o.contains("panicked"), "{code}: {o}");
    }
    // A prerelease is released without a raise, so it does not overflow.
    assert_eq!(
        out(
            &root,
            r#"semver_bump("18446744073709551615.0.0-rc.1", "major")"#
        ),
        r#""18446744073709551615.0.0""#
    );
    assert_eq!(out(&root, r#"semver_bump("1.2.3", "patch")"#), r#""1.2.4""#);
}

#[test]
fn semver_bump_refuses_an_empty_prerelease_id() {
    let root = dir("semver-id");
    let o = out(&root, r#"semver_bump("1.2.3", "prerelease", "")"#);
    assert!(o.contains("E_BAD_ARG"), "{o}");
}

// ---- zip_extract restores times ----

#[test]
fn zip_extract_puts_the_stored_time_back_on_each_file() {
    let root = dir("zip-mtime");
    std::fs::create_dir_all(root.join("ws").join("pkg")).unwrap();
    std::fs::write(root.join("ws").join("pkg").join("f.txt"), "hi").unwrap();
    let (o, e, rc) = run_env(
        &root,
        &[],
        &[("SOURCE_DATE_EPOCH", "1234567890")],
        r#"zip_create("a.zip", "pkg")"#,
    );
    assert_eq!(rc, 0, "{o} {e}");
    let (o, e, rc) = run_env(&root, &[], &[], r#"zip_extract("a.zip", "x")"#);
    assert_eq!(rc, 0, "{o} {e}");
    let got = std::fs::metadata(root.join("ws").join("x").join("pkg").join("f.txt"))
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert_eq!(got, 1234567890);
}
