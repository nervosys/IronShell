//! Round 86b: Data & Ops (CSV & YAML) fixes for Findings M1, M2, M3, L1.
//!
//! - M1: `csv_columns` respects `{delimiter: ...}` (on text and file paths, with
//!   `header: true`/`false`, BOM, quoted headers, and CRLF) and attributes all
//!   option errors to `"csv_columns"` rather than `"from_csv"`.
//! - M2: `from_yaml` and `from_yaml_all` parse YAML 1.2 values written inline
//!   after a `--- ` document-start marker (flow collections, scalars, quoted
//!   strings, block scalars, anchors), keep `---foo` literal, and refuse invalid
//!   inline block structures (`--- a: 1`, `--- - 1`, trailing content).
//! - M3: `from_yaml` refuses subsequent documents (`a: 1\n...\n---\nb: 2\n`),
//!   bare content after `...` (`a: 1\n...\nb: 2\n`), and stray leading `...`
//!   (`...\na: 1\n`, `...\n`) with `E_BAD_VALUE`, while accepting comments and
//!   blank lines on or after `...`.
//! - L1: `from_yaml` accepts `--- # comment` (matching `from_yaml_all` and
//!   PyYAML), `from_yaml_all` refuses bare content after `...` without `---`,
//!   and `config_edit` handles `--- # comment` and multi-doc `...` files cleanly.

#![cfg(feature = "native")]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::{json, Value};

struct Dirs {
    root: PathBuf,
    ws: PathBuf,
    session: PathBuf,
}

impl Dirs {
    fn new(tag: &str) -> Dirs {
        let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join("round86b_dataops")
            .join(format!("{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let d = Dirs {
            ws: root.join("ws"),
            session: root.join("session"),
            root,
        };
        std::fs::create_dir_all(&d.ws).unwrap();
        std::fs::create_dir_all(&d.session).unwrap();
        d
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_ish"))
            .current_dir(&self.ws)
            .env("NO_COLOR", "1")
            .env("IRONSHELL_SESSION_DIR", &self.session)
            .env_remove("IRONSHELL_MODE")
            .env_remove("IRONSHELL_WORKSPACE")
            .env_remove("IRONSHELL_APPROVE")
            .env_remove("IRONSHELL_DETERMINISTIC")
            .env_remove("IRONSHELL_JOURNAL")
            .args(args)
            .output()
            .expect("run ish")
    }

    fn eval_json(&self, code: &str) -> Value {
        let o = self.run(&["--deterministic", "--timeout", "60", "-c", code]);
        assert!(o.status.success(), "{code}: {}", stderr(&o));
        serde_json::from_str(&stdout(&o))
            .unwrap_or_else(|e| panic!("{code}: invalid json {:?}: {e}", stdout(&o)))
    }

    fn catch_error(&self, expr: &str) -> Value {
        self.eval_json(&format!("try {{ {expr} }} catch e {{ e.error }}"))
    }

    fn write(&self, rel: &str, bytes: &[u8]) {
        let p = self.ws.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, bytes).unwrap();
    }

    fn read(&self, rel: &str) -> String {
        std::fs::read_to_string(self.ws.join(rel)).unwrap()
    }

    fn yaml_ok(&self, name: &str, text: &str) -> Value {
        self.write(name, text.as_bytes());
        self.eval_json(&format!(r#"from_yaml(file.read("{name}"))"#))
    }

    fn yaml_err(&self, name: &str, text: &str) -> Value {
        self.write(name, text.as_bytes());
        self.catch_error(&format!(r#"from_yaml(file.read("{name}"))"#))
    }

    fn yaml_all_ok(&self, name: &str, text: &str) -> Value {
        self.write(name, text.as_bytes());
        self.eval_json(&format!(r#"from_yaml_all(file.read("{name}"))"#))
    }

    fn yaml_all_err(&self, name: &str, text: &str) -> Value {
        self.write(name, text.as_bytes());
        self.catch_error(&format!(r#"from_yaml_all(file.read("{name}"))"#))
    }
}

impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).trim_end().to_string()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).trim_end().to_string()
}

// ── Finding M1: csv_columns delimiter & option error attribution ────────────

#[test]
fn m1_csv_columns_respects_custom_delimiters_and_header_option() {
    let d = Dirs::new("m1_delim");

    // Reported repros: semicolon text with header: true and header: false.
    assert_eq!(
        d.eval_json(r#"csv_columns("x;y;z\n1;2;3\n", {delimiter: ";"})"#),
        json!(["x", "y", "z"])
    );
    assert_eq!(
        d.eval_json(r#"csv_columns("x;y;z\n1;2;3\n", {delimiter: ";", header: false})"#),
        json!(["c1", "c2", "c3"])
    );

    // Piped form with options.
    assert_eq!(
        d.eval_json(r#""x;y;z\n1;2;3\n" | csv_columns({delimiter: ";"})"#),
        json!(["x", "y", "z"])
    );
    assert_eq!(
        d.eval_json(r#""x;y;z\n1;2;3\n" | csv_columns({delimiter: ";", header: false})"#),
        json!(["c1", "c2", "c3"])
    );

    // File path input with TSV, pipe, BOM, quoted headers, and CRLF.
    d.write("sample.tsv", b"col1\tcol2\tcol3\n1\t2\t3\n");
    assert_eq!(
        d.eval_json(r#"csv_columns("sample.tsv", {delimiter: "\t"})"#),
        json!(["col1", "col2", "col3"])
    );
    assert_eq!(
        d.eval_json(r#"csv_columns("sample.tsv", {delimiter: "\t", header: false})"#),
        json!(["c1", "c2", "c3"])
    );

    d.write("pipe.csv", b"a|b|c\r\n1|2|3\r\n");
    assert_eq!(
        d.eval_json(r#"csv_columns("pipe.csv", {delimiter: "|"})"#),
        json!(["a", "b", "c"])
    );

    // UTF-8 BOM before unquoted and quoted headers containing the delimiter.
    d.write("bom_plain.csv", b"\xef\xbb\xbfx;y;z\r\n1;2;3\r\n");
    assert_eq!(
        d.eval_json(r#"csv_columns("bom_plain.csv", {delimiter: ";"})"#),
        json!(["x", "y", "z"])
    );

    d.write(
        "bom_quoted.csv",
        b"\xef\xbb\xbf\"a;b\";\"c;d\";e\r\n1;2;3\r\n",
    );
    assert_eq!(
        d.eval_json(r#"csv_columns("bom_quoted.csv", {delimiter: ";"})"#),
        json!(["a;b", "c;d", "e"])
    );

    // Quoted headers inline.
    assert_eq!(
        d.eval_json(r#"csv_columns("\"first;col\";second\n1;2\n", {delimiter: ";"})"#),
        json!(["first;col", "second"])
    );

    // Empty CSV with custom delimiter and header: true/false.
    assert_eq!(
        d.eval_json(r#"csv_columns("", {delimiter: ";"})"#),
        json!([])
    );
    assert_eq!(
        d.eval_json(r#"csv_columns("", {delimiter: ";", header: false})"#),
        json!([])
    );
}

#[test]
fn m1_csv_columns_attributes_option_errors_to_csv_columns() {
    let d = Dirs::new("m1_errors");

    let cases = [
        (
            r#"csv_columns("a,b\n1,2\n", {sep: ","})"#,
            "csv_columns: unknown option 'sep'",
        ),
        (
            r#"csv_columns("a,b\n1,2\n", 123)"#,
            "csv_columns: expected options: Record",
        ),
        (
            r#""a,b\n1,2\n" | csv_columns(123)"#,
            "csv_columns: expected options: Record",
        ),
        (
            r#"csv_columns("a,b\n1,2\n", {delimiter: ";;"})"#,
            "csv_columns: delimiter",
        ),
        (
            r#"csv_columns("a,b\n1,2\n", {delimiter: "\""})"#,
            "csv_columns: delimiter",
        ),
        (
            r#"csv_columns("a,b\n1,2\n", {delimiter: "\n"})"#,
            "csv_columns: delimiter",
        ),
        (
            r#"csv_columns("a,b\n1,2\n", {delimiter: 42})"#,
            "csv_columns: delimiter is a Int, not a String",
        ),
        (
            r#"csv_columns("a,b\n1,2\n", {header: "yes"})"#,
            "csv_columns: header is a String, not a Bool",
        ),
    ];

    for (expr, expected_msg) in cases {
        let err = d.catch_error(expr);
        assert_eq!(err["code"], "E_BAD_ARG", "{expr}: {err}");
        assert_eq!(err["builtin"], "csv_columns", "{expr}: {err}");
        let msg = err["message"].as_str().unwrap_or("");
        assert!(
            msg.contains(expected_msg),
            "{expr}: expected {expected_msg:?} in {msg:?}"
        );
        assert!(
            !msg.contains("from_csv"),
            "{expr}: error message leaked from_csv: {msg:?}"
        );
        let hint = err["hint"].as_str().unwrap_or("");
        assert!(
            !hint.contains("from_csv"),
            "{expr}: error hint leaked from_csv: {hint:?}"
        );
    }

    // `from_csv` itself continues to attribute its option errors to `"from_csv"`.
    let from_csv_err = d.catch_error(r#"from_csv("a,b\n1,2\n", {sep: ","})"#);
    assert_eq!(from_csv_err["code"], "E_BAD_ARG", "{from_csv_err}");
    assert_eq!(from_csv_err["builtin"], "from_csv", "{from_csv_err}");
    assert!(
        from_csv_err["message"]
            .as_str()
            .unwrap_or("")
            .contains("from_csv: unknown option 'sep'"),
        "{from_csv_err}"
    );
}

// ── Finding M2: inline YAML values after `--- ` ─────────────────────────────

#[test]
fn m2_from_yaml_parses_inline_values_after_doc_start_marker() {
    let d = Dirs::new("m2_inline");

    let cases: &[(&str, Value)] = &[
        ("--- {a: 1}\n", json!({"a": 1})),
        ("--- 42\n", json!(42)),
        ("--- -7\n", json!(-7)),
        ("--- 3.5\n", json!(3.5)),
        ("--- \"hello\"\n", json!("hello")),
        ("--- 'it''s'\n", json!("it's")),
        ("--- true\n", json!(true)),
        ("--- false\n", json!(false)),
        ("--- null\n", json!(null)),
        ("--- ~\n", json!(null)),
        ("--- [1, 2]\n", json!([1, 2])),
        ("--- |-\n  hello\n", json!("hello")),
        ("--- >-\n  hello\n  world\n", json!("hello world")),
        ("--- |\n  a\n  ---\n  b\n", json!("a\n---\nb\n")),
        ("--- |2\n    hello\n", json!("  hello\n")),
        ("--- &a {x: 1}\n", json!({"x": 1})),
        ("--- {\n  a: 1,\n  b: 2\n}\n", json!({"a": 1, "b": 2})),
        ("--- [\n  1,\n  2\n]\n", json!([1, 2])),
        ("--- \"hello\n  world\"\n", json!("hello world")),
        ("--- \"a: b\"\n", json!("a: b")),
        ("--- {a: 1} # comment\n", json!({"a": 1})),
        ("--- 42 # comment\n", json!(42)),
        ("---\t{a: 1}\n", json!({"a": 1})),
        ("---\t42\n", json!(42)),
        ("\u{feff}--- {a: 1}\n", json!({"a": 1})),
        // `---foo` without whitespace is a plain scalar, not a document marker.
        ("---foo\n", json!("---foo")),
        ("...foo\n", json!("...foo")),
        // Indented `---` / `...` are not column-0 markers.
        ("  ---\n", json!("---")),
        ("  ...\n", json!("...")),
    ];

    for (idx, (yaml, expected)) in cases.iter().enumerate() {
        let got = d.yaml_ok(&format!("ok_{idx}.yaml"), yaml);
        assert_eq!(&got, expected, "from_yaml({yaml:?})");
        let got_all = d.yaml_all_ok(&format!("all_{idx}.yaml"), yaml);
        assert_eq!(got_all, json!([expected]), "from_yaml_all({yaml:?})");
    }
}

#[test]
fn m2_from_yaml_all_reads_multi_document_streams_with_inline_values() {
    let d = Dirs::new("m2_all");

    assert_eq!(
        d.yaml_all_ok("two.yaml", "--- {a: 1}\n--- {b: 2}\n"),
        json!([{"a": 1}, {"b": 2}])
    );
    assert_eq!(
        d.yaml_all_ok("three.yaml", "--- {a: 1}\n---\n--- 42\n"),
        json!([{"a": 1}, null, 42])
    );
    assert_eq!(
        d.yaml_all_ok("block_then_flow.yaml", "--- |-\n  hello\n--- {b: 2}\n"),
        json!(["hello", {"b": 2}])
    );
    assert_eq!(
        d.yaml_all_ok("mixed.yaml", "a: 1\n--- {b: 2}\n...\n# note\n--- 99\n"),
        json!([{"a": 1}, {"b": 2}, 99])
    );
    assert_eq!(
        d.yaml_all_ok("crlf.yaml", "--- {a: 1}\r\n--- [1, 2]\r\n"),
        json!([{"a": 1}, [1, 2]])
    );

    // `open()` uses `parse_all` under the hood and handles inline multi-doc files.
    assert_eq!(
        d.eval_json(r#"open("two.yaml")"#),
        json!([{"a": 1}, {"b": 2}])
    );
}

#[test]
fn m2_invalid_inline_constructs_after_doc_start_are_refused() {
    let d = Dirs::new("m2_invalid");

    let bad_cases = [
        "--- a: 1\n",
        "--- \"a: b\": 1\n",
        "--- - 1\n",
        "--- -\n",
        "--- ? a\n: b\n",
        "--- : a\n",
        "--- !!str 1\n",
        "--- {a: 1}\nb: 2\n",
        "--- 42\nb: 2\n",
        "--- |\nhello\n",
        "--- {a: 1} trailing\n",
        "--- \"hello\" trailing\n",
        "a: \"hello\n--- {b: 2}\"\n",
        "a: [1, 2\n--- {b: 2}\n",
    ];

    for (idx, yaml) in bad_cases.iter().enumerate() {
        let e1 = d.yaml_err(&format!("bad_{idx}.yaml"), yaml);
        assert_eq!(e1["code"], "E_BAD_VALUE", "from_yaml({yaml:?}): {e1}");
        let e2 = d.yaml_all_err(&format!("bad_all_{idx}.yaml"), yaml);
        assert_eq!(e2["code"], "E_BAD_VALUE", "from_yaml_all({yaml:?}): {e2}");
    }

    // Multiple inline documents in `from_yaml` direct the caller to `from_yaml_all`.
    let multi = d.yaml_err("multi.yaml", "--- {a: 1}\n--- {b: 2}\n");
    assert_eq!(multi["code"], "E_BAD_VALUE", "{multi}");
    assert!(
        multi["message"]
            .as_str()
            .unwrap_or("")
            .contains("from_yaml_all"),
        "{multi}"
    );
}

// ── Finding M3: `...` document-end marker validation in `from_yaml` ─────────

#[test]
fn m3_from_yaml_refuses_documents_or_content_after_doc_end_and_keeps_valid_comments() {
    let d = Dirs::new("m3_doc_end");

    // Multi-document stream separated by `...` then `---` must refuse and name `from_yaml_all`.
    for (idx, yaml) in [
        "a: 1\n...\n---\nb: 2\n",
        "a: 1\n...\n--- {b: 2}\n",
        "---\n...\n---\n",
        "a: 1\n...\n# comment\n---\nb: 2\n",
    ]
    .iter()
    .enumerate()
    {
        let err = d.yaml_err(&format!("multi_{idx}.yaml"), yaml);
        assert_eq!(err["code"], "E_BAD_VALUE", "{yaml:?}: {err}");
        assert!(
            err["message"]
                .as_str()
                .unwrap_or("")
                .contains("from_yaml_all"),
            "{yaml:?}: {err}"
        );
    }

    // Leading `...`, bare content after `...`, and junk on the `...` line must all be refused.
    for (idx, yaml) in [
        "...\na: 1\n",
        "...\n",
        "...\n---\na: 1\n",
        "# leading comment\n...\n",
        "a: 1\n...\nb: 2\n",
        "a: 1\n... foo\n",
    ]
    .iter()
    .enumerate()
    {
        let err = d.yaml_err(&format!("bad_end_{idx}.yaml"), yaml);
        assert_eq!(err["code"], "E_BAD_VALUE", "{yaml:?}: {err}");
    }

    // Valid `...` with trailing comments, blank lines, or repeated `...` must still succeed.
    let ok_cases: &[(&str, Value)] = &[
        ("a: 1\n...\n", json!({"a": 1})),
        ("a: 1\n...\n# trailing comment\n", json!({"a": 1})),
        ("a: 1\n... # comment\n", json!({"a": 1})),
        ("a: 1\n...\t# tab comment\n", json!({"a": 1})),
        ("a: 1\n...\n...\n", json!({"a": 1})),
        ("---\n...\n", json!(null)),
        ("--- {a: 1}\n...\n# comment\n", json!({"a": 1})),
        ("a: 1\r\n...\r\n# crlf trailing\r\n", json!({"a": 1})),
    ];
    for (idx, (yaml, expected)) in ok_cases.iter().enumerate() {
        assert_eq!(
            &d.yaml_ok(&format!("ok_end_{idx}.yaml"), yaml),
            expected,
            "{yaml:?}"
        );
    }
}

// ── Finding L1: `--- # comment`, `from_yaml_all` after `...`, `config_edit` ─

#[test]
fn l1_doc_start_comment_and_strict_doc_end_in_from_yaml_all_and_config_edit() {
    let d = Dirs::new("l1_markers");

    // `from_yaml` accepts `--- # comment` (matching `from_yaml_all` and PyYAML).
    assert_eq!(d.yaml_ok("c1.yaml", "--- # doc 1\na: 1\n"), json!({"a": 1}));
    assert_eq!(
        d.yaml_ok("c2.yaml", "---\t# doc 1\na: 1\n"),
        json!({"a": 1})
    );
    assert_eq!(d.yaml_ok("c3.yaml", "--- # doc 1\n"), json!(null));
    assert_eq!(
        d.yaml_ok("c4.yaml", "--- # doc 1\n- 1\n- 2\n"),
        json!([1, 2])
    );
    assert_eq!(
        d.yaml_all_ok("c5.yaml", "--- # doc 1\na: 1\n---\n--- # doc 3\nb: 2\n"),
        json!([{"a": 1}, null, {"b": 2}])
    );

    // `from_yaml_all` refuses bare content after `...` without `---`, and stray leading `...`.
    let bare = d.yaml_all_err("bare_after_end.yaml", "a: 1\n...\nb: 2\n");
    assert_eq!(bare["code"], "E_BAD_VALUE", "{bare}");
    assert!(
        bare["message"].as_str().unwrap_or("").contains("line 3"),
        "{bare}"
    );

    let lead = d.yaml_all_err("leading_end.yaml", "...\na: 1\n");
    assert_eq!(lead["code"], "E_BAD_VALUE", "{lead}");
    assert!(
        lead["message"].as_str().unwrap_or("").contains("line 1"),
        "{lead}"
    );

    let lone_end = d.yaml_all_err("lone_end.yaml", "...\n");
    assert_eq!(lone_end["code"], "E_BAD_VALUE", "{lone_end}");

    let trailing_token = d.yaml_all_err("end_token.yaml", "a: 1\n... foo\n");
    assert_eq!(trailing_token["code"], "E_BAD_VALUE", "{trailing_token}");

    // Valid multi-doc with `...`, comments, and `---` succeeds in `from_yaml_all`.
    assert_eq!(
        d.yaml_all_ok(
            "valid_stream.yaml",
            "a: 1\n... # end 1\n# between\n--- # doc 2\nb: 2\n...\n# after\n"
        ),
        json!([{"a": 1}, {"b": 2}])
    );

    // `config_edit` edits YAML with `--- # comment` cleanly, preserving the comment.
    d.write("edit_comment.yaml", b"--- # doc 1\na: 1\n");
    d.eval_json(r#"config_edit("edit_comment.yaml", "a", 2)"#);
    assert_eq!(d.read("edit_comment.yaml"), "--- # doc 1\na: 2\n");

    // `config_edit` returns `E_BAD_STATE` for multi-doc YAML separated by `...\n---`.
    let multi_src = "a: 1\n...\n---\nb: 2\n";
    d.write("edit_multi.yaml", multi_src.as_bytes());
    let multi_err = d.catch_error(r#"config_edit("edit_multi.yaml", "a", 2)"#);
    assert_eq!(multi_err["code"], "E_BAD_STATE", "{multi_err}");
    assert_eq!(d.read("edit_multi.yaml"), multi_src);

    // `config_edit` returns `E_BAD_VALUE` for invalid bare content after `...`.
    let bad_src = "a: 1\n...\nb: 2\n";
    d.write("edit_bad.yaml", bad_src.as_bytes());
    let bad_err = d.catch_error(r#"config_edit("edit_bad.yaml", "a", 2)"#);
    assert_eq!(bad_err["code"], "E_BAD_VALUE", "{bad_err}");
    assert_eq!(d.read("edit_bad.yaml"), bad_src);
}
