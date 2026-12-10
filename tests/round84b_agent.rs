//! Round 84b: Coding Chores / Editing fixes (M1, M2, L1, L2).
//!
//! - M1: `file_edit` validates all edit ranges against the original file line
//!   count and rejects overlapping range edits (`replace`/`delete` +
//!   `replace`/`delete`) and `insert` strictly inside a replaced/deleted range
//!   upfront with `E_BAD_ARG`, leaving the file untouched; adjacent ranges,
//!   inserts at range boundaries (in any input order), and tied inserts stay
//!   deterministic.
//! - M2: `refactor_rename` handles Rust source files starting with a UTF-8 BOM
//!   (`\u{feff}`), keeping token spans aligned and preserving the leading BOM.
//! - L1: `refactor_rename` macro/attribute refusals accurately report whether
//!   the old name, the new name, or both occur in a macro or non-doc attribute.
//! - L2: `file_edit` `{op: "insert", content: ""}` inserts a single blank line
//!   instead of acting as a silent 0-line no-op, while preserving the pinned
//!   `replace` `content: ""` contract (`replace` with `"\n"` replaces with a
//!   blank line) and trailing-newline stability for multi-line strings.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Mutex;

use ironshell::builtins::call;
use ironshell::env::Env;
use ironshell::safety::SafetyError;
use ironshell::value::Value;

static LOCK: Mutex<()> = Mutex::new(());

struct Fixture {
    root: PathBuf,
    ws: PathBuf,
    session: PathBuf,
    prev_session: Option<std::ffi::OsString>,
    prev_workspace: Option<std::ffi::OsString>,
    prev_mode: Option<std::ffi::OsString>,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join("round84b_agent")
            .join(format!("{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let ws = root.join("ws");
        let session = root.join("session");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&session).unwrap();
        let prev_session = std::env::var_os("IRONSHELL_SESSION_DIR");
        let prev_workspace = std::env::var_os("IRONSHELL_WORKSPACE");
        let prev_mode = std::env::var_os("IRONSHELL_MODE");
        std::env::set_var("IRONSHELL_SESSION_DIR", &session);
        std::env::set_var("IRONSHELL_WORKSPACE", &ws);
        std::env::remove_var("IRONSHELL_MODE");
        Self {
            root,
            ws,
            session,
            prev_session,
            prev_workspace,
            prev_mode,
        }
    }

    fn path(&self, rel: &str) -> String {
        self.ws.join(rel).to_string_lossy().into_owned()
    }

    fn write(&self, rel: &str, bytes: &[u8]) -> String {
        let p = self.ws.join(rel);
        std::fs::write(&p, bytes).unwrap();
        p.to_string_lossy().into_owned()
    }

    fn read_bytes(&self, rel: &str) -> Vec<u8> {
        std::fs::read(self.ws.join(rel)).unwrap()
    }

    fn read_string(&self, rel: &str) -> String {
        std::fs::read_to_string(self.ws.join(rel)).unwrap()
    }

    fn run_ish(&self, code: &str) -> Output {
        Command::new(env!("CARGO_BIN_EXE_ish"))
            .current_dir(&self.ws)
            .env("NO_COLOR", "1")
            .env("IRONSHELL_SESSION_DIR", &self.session)
            .env_remove("IRONSHELL_MODE")
            .env_remove("IRONSHELL_WORKSPACE")
            .env_remove("IRONSHELL_JOURNAL")
            .args(["--deterministic", "--timeout", "60", "-c", code])
            .output()
            .expect("run ish")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        match &self.prev_session {
            Some(v) => std::env::set_var("IRONSHELL_SESSION_DIR", v),
            None => std::env::remove_var("IRONSHELL_SESSION_DIR"),
        }
        match &self.prev_workspace {
            Some(v) => std::env::set_var("IRONSHELL_WORKSPACE", v),
            None => std::env::remove_var("IRONSHELL_WORKSPACE"),
        }
        match &self.prev_mode {
            Some(v) => std::env::set_var("IRONSHELL_MODE", v),
            None => std::env::remove_var("IRONSHELL_MODE"),
        }
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn s(text: &str) -> Value {
    Value::Str(text.to_string())
}

fn rec(pairs: &[(&str, Value)]) -> Value {
    let mut map = BTreeMap::new();
    for (k, v) in pairs {
        map.insert((*k).to_string(), v.clone());
    }
    Value::Record(map)
}

fn refusal(name: &str, args: Vec<Value>) -> SafetyError {
    let mut env = Env::default();
    let err = call(name, args, &mut env).expect_err("expected refusal");
    err.downcast_ref::<SafetyError>()
        .expect("expected structured SafetyError")
        .clone()
}

fn ok_record(name: &str, args: Vec<Value>) -> BTreeMap<String, Value> {
    let mut env = Env::default();
    match call(name, args, &mut env).expect("expected success") {
        Value::Record(map) => map,
        other => panic!("expected Record, got {other:?}"),
    }
}

fn ok_string(name: &str, args: Vec<Value>) -> String {
    let mut env = Env::default();
    match call(name, args, &mut env).expect("expected success") {
        Value::Str(text) => text,
        other => panic!("expected String, got {other:?}"),
    }
}

#[test]
fn m1_file_edit_rejects_overlapping_ranges_without_modifying_file() {
    let _lock = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let f = Fixture::new("m1_overlap");
    let orig = "L1\nL2\nL3\nL4\n";
    let path = f.write("f.txt", orig.as_bytes());

    let cases: Vec<(&str, Vec<Value>, &[&str])> = vec![
        // Reported repro: replace 1..=3 + delete 2 previously deleted untouched L4.
        (
            "replace_1_3_and_delete_2",
            vec![
                rec(&[
                    ("op", s("replace")),
                    ("start_line", Value::Int(1)),
                    ("end_line", Value::Int(3)),
                    ("content", s("R")),
                ]),
                rec(&[("op", s("delete")), ("line", Value::Int(2))]),
            ],
            &["lines 1-3", "line 2", "overlap"],
        ),
        // Overlapping delete + delete (partial overlap).
        (
            "delete_1_2_and_delete_2_3",
            vec![
                rec(&[
                    ("op", s("delete")),
                    ("start_line", Value::Int(1)),
                    ("end_line", Value::Int(2)),
                ]),
                rec(&[
                    ("op", s("delete")),
                    ("start_line", Value::Int(2)),
                    ("end_line", Value::Int(3)),
                ]),
            ],
            &["lines 1-2", "lines 2-3", "overlap"],
        ),
        // Identical single-line delete + delete on a multi-line file.
        (
            "delete_2_twice",
            vec![
                rec(&[("op", s("delete")), ("line", Value::Int(2))]),
                rec(&[("op", s("delete")), ("line", Value::Int(2))]),
            ],
            &["line 2", "overlap"],
        ),
        // Overlapping replace + replace (partial overlap, both input orders).
        (
            "replace_1_3_and_replace_2_4",
            vec![
                rec(&[
                    ("op", s("replace")),
                    ("start_line", Value::Int(1)),
                    ("end_line", Value::Int(3)),
                    ("content", s("A")),
                ]),
                rec(&[
                    ("op", s("replace")),
                    ("start_line", Value::Int(2)),
                    ("end_line", Value::Int(4)),
                    ("content", s("B")),
                ]),
            ],
            &["lines 1-3", "lines 2-4", "overlap"],
        ),
        (
            "replace_2_4_and_replace_1_3",
            vec![
                rec(&[
                    ("op", s("replace")),
                    ("start_line", Value::Int(2)),
                    ("end_line", Value::Int(4)),
                    ("content", s("B")),
                ]),
                rec(&[
                    ("op", s("replace")),
                    ("start_line", Value::Int(1)),
                    ("end_line", Value::Int(3)),
                    ("content", s("A")),
                ]),
            ],
            &["lines 1-3", "lines 2-4", "overlap"],
        ),
        // Insert strictly inside (start, end] of replace (line 2 and line 3).
        (
            "replace_1_3_and_insert_2",
            vec![
                rec(&[
                    ("op", s("replace")),
                    ("start_line", Value::Int(1)),
                    ("end_line", Value::Int(3)),
                    ("content", s("R")),
                ]),
                rec(&[
                    ("op", s("insert")),
                    ("line", Value::Int(2)),
                    ("content", s("I")),
                ]),
            ],
            &["insert at line 2", "lines 1-3", "overlap"],
        ),
        (
            "replace_1_3_and_insert_3",
            vec![
                rec(&[
                    ("op", s("replace")),
                    ("start_line", Value::Int(1)),
                    ("end_line", Value::Int(3)),
                    ("content", s("R")),
                ]),
                rec(&[
                    ("op", s("insert")),
                    ("line", Value::Int(3)),
                    ("content", s("I")),
                ]),
            ],
            &["insert at line 3", "lines 1-3", "overlap"],
        ),
        // Insert strictly inside (start, end] of delete.
        (
            "delete_1_3_and_insert_2",
            vec![
                rec(&[
                    ("op", s("delete")),
                    ("start_line", Value::Int(1)),
                    ("end_line", Value::Int(3)),
                ]),
                rec(&[
                    ("op", s("insert")),
                    ("line", Value::Int(2)),
                    ("content", s("I")),
                ]),
            ],
            &["insert at line 2", "lines 1-3", "overlap"],
        ),
    ];

    for (label, edits, needles) in cases {
        let se = refusal("file_edit", vec![s(&path), Value::Array(edits)]);
        assert_eq!(se.code.as_str(), "E_BAD_ARG", "{label}: {}", se.message);
        for needle in needles {
            assert!(
                se.message.contains(needle),
                "{label}: expected {needle:?} in {:?}",
                se.message
            );
        }
        assert_eq!(
            f.read_string("f.txt"),
            orig,
            "{label}: file must stay untouched on refusal"
        );
    }

    // An out-of-range delete combined with an earlier EOF insert must still
    // fail against the original file length without touching the file.
    let short = f.write("short.txt", b"L1\nL2\n");
    let se = refusal(
        "file_edit",
        vec![
            s(&short),
            Value::Array(vec![
                rec(&[
                    ("op", s("insert")),
                    ("line", Value::Int(4)),
                    ("content", s("X\nY")),
                ]),
                rec(&[("op", s("delete")), ("line", Value::Int(3))]),
            ]),
        ],
    );
    assert_eq!(se.code.as_str(), "E_BAD_ARG", "{}", se.message);
    assert!(
        se.message.contains("start line out of range"),
        "{}",
        se.message
    );
    assert_eq!(f.read_string("short.txt"), "L1\nL2\n");
}

#[test]
fn m1_file_edit_allows_disjoint_adjacent_boundary_and_tied_inserts() {
    let _lock = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let f = Fixture::new("m1_valid");

    // Adjacent ranges: replace 1..=2 + delete 3..=3.
    let path = f.write("adj.txt", b"L1\nL2\nL3\nL4\n");
    let res = ok_record(
        "file_edit",
        vec![
            s(&path),
            Value::Array(vec![
                rec(&[
                    ("op", s("replace")),
                    ("start_line", Value::Int(1)),
                    ("end_line", Value::Int(2)),
                    ("content", s("R")),
                ]),
                rec(&[("op", s("delete")), ("line", Value::Int(3))]),
            ]),
        ],
    );
    assert_eq!(res["success"], Value::Bool(true));
    assert_eq!(res["final_lines"], Value::Int(2));
    assert_eq!(f.read_string("adj.txt"), "R\nL4\n");

    // Insert before range start (`pos == start`) in BOTH input orders must
    // yield the exact same deterministic result.
    for (name, edits) in [
        (
            "insert_then_replace.txt",
            vec![
                rec(&[
                    ("op", s("insert")),
                    ("line", Value::Int(1)),
                    ("content", s("HDR")),
                ]),
                rec(&[
                    ("op", s("replace")),
                    ("start_line", Value::Int(1)),
                    ("end_line", Value::Int(2)),
                    ("content", s("R")),
                ]),
            ],
        ),
        (
            "replace_then_insert.txt",
            vec![
                rec(&[
                    ("op", s("replace")),
                    ("start_line", Value::Int(1)),
                    ("end_line", Value::Int(2)),
                    ("content", s("R")),
                ]),
                rec(&[
                    ("op", s("insert")),
                    ("line", Value::Int(1)),
                    ("content", s("HDR")),
                ]),
            ],
        ),
    ] {
        let p = f.write(name, b"L1\nL2\nL3\n");
        let res = ok_record("file_edit", vec![s(&p), Value::Array(edits)]);
        assert_eq!(res["success"], Value::Bool(true));
        assert_eq!(f.read_string(name), "HDR\nR\nL3\n", "{name}");
    }

    // Insert right at the boundary between replace 1..=2 and delete 3.
    let p = f.write("mid.txt", b"L1\nL2\nL3\nL4\n");
    ok_record(
        "file_edit",
        vec![
            s(&p),
            Value::Array(vec![
                rec(&[
                    ("op", s("replace")),
                    ("start_line", Value::Int(1)),
                    ("end_line", Value::Int(2)),
                    ("content", s("R")),
                ]),
                rec(&[
                    ("op", s("insert")),
                    ("line", Value::Int(3)),
                    ("content", s("MID")),
                ]),
                rec(&[("op", s("delete")), ("line", Value::Int(3))]),
            ]),
        ],
    );
    assert_eq!(f.read_string("mid.txt"), "R\nMID\nL4\n");

    // Clamped replace to EOF + insert after EOF must not swallow the inserted line.
    let p = f.write("eof.txt", b"L1\nL2\nL3\n");
    ok_record(
        "file_edit",
        vec![
            s(&p),
            Value::Array(vec![
                rec(&[
                    ("op", s("replace")),
                    ("start_line", Value::Int(2)),
                    ("end_line", Value::Int(999)),
                    ("content", s("R")),
                ]),
                rec(&[
                    ("op", s("insert")),
                    ("line", Value::Int(4)),
                    ("content", s("TAIL")),
                ]),
            ]),
        ],
    );
    assert_eq!(f.read_string("eof.txt"), "L1\nR\nTAIL\n");

    // Multiple inserts at the same line stay allowed and preserve tie order.
    let p = f.write("tied.txt", b"L1\nL2\n");
    ok_record(
        "file_edit",
        vec![
            s(&p),
            Value::Array(vec![
                rec(&[
                    ("op", s("insert")),
                    ("line", Value::Int(2)),
                    ("content", s("A")),
                ]),
                rec(&[
                    ("op", s("insert")),
                    ("line", Value::Int(2)),
                    ("content", s("B")),
                ]),
            ]),
        ],
    );
    assert_eq!(f.read_string("tied.txt"), "L1\nB\nA\nL2\n");

    // End-to-end CLI check on the reported repro.
    let _ = f.write("cli.txt", b"L1\nL2\nL3\nL4\n");
    let out = f.run_ish(
        r#"file_edit("cli.txt", [{op: "replace", start_line: 1, end_line: 3, content: "R"}, {op: "delete", line: 2}])"#,
    );
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("E_BAD_ARG") && stderr.contains("overlap"),
        "{stderr}"
    );
    assert_eq!(f.read_string("cli.txt"), "L1\nL2\nL3\nL4\n");
}

#[test]
fn m2_refactor_rename_preserves_utf8_bom_comments_and_spacing() {
    let _lock = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let f = Fixture::new("m2_bom");

    // Reported repros with leading UTF-8 BOM.
    let out1 = ok_string(
        "refactor_rename",
        vec![s("\u{feff}fn    abcdef() {}"), s("abcdef"), s("xyz")],
    );
    assert_eq!(out1, "\u{feff}fn    xyz() {}");
    assert!(out1.as_bytes().starts_with(b"\xEF\xBB\xBF"));

    let out2 = ok_string(
        "refactor_rename",
        vec![s("\u{feff}fn foo() -> i32 { 1 }"), s("foo"), s("bar")],
    );
    assert_eq!(out2, "\u{feff}fn bar() -> i32 { 1 }");
    assert!(out2.as_bytes().starts_with(b"\xEF\xBB\xBF"));

    // BOM + comments + CRLF + multi-byte UTF-8 + string literal + multiple uses.
    let rich = "\u{feff}// foo comment\r\nfn foo() -> &'static str {\r\n    let s = \"é foo\";\r\n    let _ = foo();\r\n    s\r\n}\r\n";
    let want = "\u{feff}// foo comment\r\nfn bar() -> &'static str {\r\n    let s = \"é foo\";\r\n    let _ = bar();\r\n    s\r\n}\r\n";
    let got = ok_string("refactor_rename", vec![s(rich), s("foo"), s("bar")]);
    assert_eq!(got, want);

    // BOM + raw identifier rename.
    let raw_out = ok_string(
        "refactor_rename",
        vec![
            s("\u{feff}pub fn f(x: i32) -> i32 { x + 1 }"),
            s("x"),
            s("r#type"),
        ],
    );
    assert_eq!(
        raw_out,
        "\u{feff}pub fn f(r#type: i32) -> i32 { r#type + 1 }"
    );

    // BOM-only source has no occurrences of old name.
    let se = refusal("refactor_rename", vec![s("\u{feff}"), s("foo"), s("bar")]);
    assert_eq!(se.code.as_str(), "E_BAD_ARG", "{}", se.message);
    assert!(
        se.message.contains("old name does not occur"),
        "{}",
        se.message
    );

    // Double BOM is invalid Rust syntax.
    let se = refusal(
        "refactor_rename",
        vec![s("\u{feff}\u{feff}fn foo() {}"), s("foo"), s("bar")],
    );
    assert_eq!(se.code.as_str(), "E_BAD_ARG", "{}", se.message);
    assert!(se.message.contains("Rust source file"), "{}", se.message);

    // CLI round-trip passing a UTF-8 BOM string directly into `refactor_rename`.
    let out = f.run_ish(r#"refactor_rename("\u{feff}fn    abcdef() {}\n", "abcdef", "xyz")"#);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: String = serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(parsed, "\u{feff}fn    xyz() {}\n");
}

#[test]
fn l1_refactor_rename_macro_error_blames_accurate_name() {
    let _lock = LOCK.lock().unwrap_or_else(|e| e.into_inner());

    // Only `new` occurs in a macro: must blame `new name`, not `old name`.
    let se = refusal(
        "refactor_rename",
        vec![
            s("fn old_fn() { eprintln!(\"{new_fn}\"); }"),
            s("old_fn"),
            s("new_fn"),
        ],
    );
    assert_eq!(se.code.as_str(), "E_BAD_ARG", "{}", se.message);
    assert!(
        se.message.contains("new name") && se.message.contains("macro"),
        "{}",
        se.message
    );
    assert!(
        !se.message.contains("old name"),
        "should not blame old name when only new occurs in macro: {}",
        se.message
    );

    // Only `old` occurs in a macro: must blame `old name`, not `new name`.
    let se = refusal(
        "refactor_rename",
        vec![
            s("fn old_fn() { eprintln!(\"{old_fn}\"); }"),
            s("old_fn"),
            s("new_fn"),
        ],
    );
    assert_eq!(se.code.as_str(), "E_BAD_ARG", "{}", se.message);
    assert!(
        se.message.contains("old name") && se.message.contains("macro"),
        "{}",
        se.message
    );
    assert!(
        !se.message.contains("new name"),
        "should not blame new name when only old occurs in macro: {}",
        se.message
    );

    // Only `old` occurs in a non-doc attribute.
    let se = refusal(
        "refactor_rename",
        vec![s("#[cfg(old_fn)] fn old_fn() {}"), s("old_fn"), s("new_fn")],
    );
    assert_eq!(se.code.as_str(), "E_BAD_ARG", "{}", se.message);
    assert!(
        se.message.contains("old name") && se.message.contains("attribute"),
        "{}",
        se.message
    );
    assert!(!se.message.contains("new name"), "{}", se.message);

    // Both `old` and `new` occur in a macro: names both.
    let se = refusal(
        "refactor_rename",
        vec![
            s("fn old_fn() { eprintln!(\"{old_fn} {new_fn}\"); }"),
            s("old_fn"),
            s("new_fn"),
        ],
    );
    assert_eq!(se.code.as_str(), "E_BAD_ARG", "{}", se.message);
    assert!(
        se.message.contains("old") && se.message.contains("new") && se.message.contains("macro"),
        "{}",
        se.message
    );

    // Positive control: unrelated macro does not block rename.
    let out = ok_string(
        "refactor_rename",
        vec![
            s("fn old_fn() { eprintln!(\"hello\"); }"),
            s("old_fn"),
            s("new_fn"),
        ],
    );
    assert_eq!(out, "fn new_fn() { eprintln!(\"hello\"); }");
}

#[test]
fn l2_file_edit_empty_content_and_trailing_newline_stability() {
    let _lock = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let f = Fixture::new("l2_empty");

    // `insert` with `content: ""` inserts one blank line instead of 0 lines.
    let p = f.write("ins_empty.txt", b"a\nb\n");
    let res = ok_record(
        "file_edit",
        vec![
            s(&p),
            rec(&[
                ("op", s("insert")),
                ("line", Value::Int(2)),
                ("content", s("")),
            ]),
        ],
    );
    assert_eq!(res["final_lines"], Value::Int(3));
    let Value::Array(applied) = &res["applied"] else {
        panic!("expected applied array");
    };
    let Value::Record(first) = &applied[0] else {
        panic!("expected record");
    };
    assert_eq!(first["lines_inserted"], Value::Int(1));
    assert_eq!(f.read_string("ins_empty.txt"), "a\n\nb\n");

    // `insert` with `content: "\n"` also inserts one blank line.
    let p = f.write("ins_nl.txt", b"a\nb\n");
    let res = ok_record(
        "file_edit",
        vec![
            s(&p),
            rec(&[
                ("op", s("insert")),
                ("line", Value::Int(2)),
                ("content", s("\n")),
            ]),
        ],
    );
    assert_eq!(res["final_lines"], Value::Int(3));
    assert_eq!(f.read_string("ins_nl.txt"), "a\n\nb\n");

    // `insert` with `content: ""` on a CRLF file writes CRLF blank line.
    let p = f.write("ins_crlf.txt", b"a\r\nb\r\n");
    ok_record(
        "file_edit",
        vec![
            s(&p),
            rec(&[
                ("op", s("insert")),
                ("line", Value::Int(1)),
                ("content", s("")),
            ]),
        ],
    );
    assert_eq!(f.read_bytes("ins_crlf.txt"), b"\r\na\r\nb\r\n");

    // `replace` with `content: "\n"` replaces line 2 with a blank line.
    let p = f.write("rep_nl.txt", b"a\nb\nc\n");
    let res = ok_record(
        "file_edit",
        vec![
            s(&p),
            rec(&[
                ("op", s("replace")),
                ("line", Value::Int(2)),
                ("content", s("\n")),
            ]),
        ],
    );
    assert_eq!(res["final_lines"], Value::Int(3));
    assert_eq!(f.read_string("rep_nl.txt"), "a\n\nc\n");

    // `replace` with `content: ""` preserves the pinned contract (removes range).
    let p = f.write("rep_empty.txt", b"a\nb\nc\n");
    let res = ok_record(
        "file_edit",
        vec![
            s(&p),
            rec(&[
                ("op", s("replace")),
                ("line", Value::Int(2)),
                ("content", s("")),
            ]),
        ],
    );
    assert_eq!(res["final_lines"], Value::Int(2));
    assert_eq!(f.read_string("rep_empty.txt"), "a\nc\n");

    // Multi-line inserts/replaces with trailing `\n` must not add a bogus extra blank line.
    for (file, content, expected) in [
        ("ml_trail.txt", "x\ny\n", "a\nx\ny\nb\n"),
        ("ml_notrail.txt", "x\ny", "a\nx\ny\nb\n"),
        ("ml_blank.txt", "x\n\n", "a\nx\n\nb\n"),
    ] {
        let p = f.write(file, b"a\nb\n");
        ok_record(
            "file_edit",
            vec![
                s(&p),
                rec(&[
                    ("op", s("insert")),
                    ("line", Value::Int(2)),
                    ("content", s(content)),
                ]),
            ],
        );
        assert_eq!(f.read_string(file), expected, "{file}");
    }

    let p = f.write("rep_ml.txt", b"a\nb\nc\n");
    ok_record(
        "file_edit",
        vec![
            s(&p),
            rec(&[
                ("op", s("replace")),
                ("line", Value::Int(2)),
                ("content", s("x\ny\n")),
            ]),
        ],
    );
    assert_eq!(f.read_string("rep_ml.txt"), "a\nx\ny\nc\n");
    let _ = f.path("rep_ml.txt");
}
