//! Round 92b: Data & Ops fixes for the Round 91 tester's findings. Each
//! expected value is the oracle's answer (PyYAML 6.0.2 under Python 3.13,
//! `json.loads`, `tarfile`), written as a literal.
//!
//! - D-M1: a block mapping key that holds an apostrophe or a lone `"`
//!   (`it's:`, `O'Reilly:`) is a key; a quote opens a quoted scalar only at
//!   the start of the key.
//! - D-M2: a quoted scalar over several lines inside a flow collection folds
//!   as PyYAML folds it (each empty line a line break, an escaped line break
//!   joins with nothing between).
//! - D-M3: `project_version` and `project_name` read a `package.json` that
//!   starts with a UTF-8 BOM.
//! - D-M4: `project_version` reports an unquoted number as the file writes
//!   it (`appVersion: 1.10` is "1.10", not "1.1").
//! - D-M5: `tar_create`, `zip_create` and `zip_add` take an Array of member
//!   paths (or of `ls()` rows), with every per-member check kept.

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
            .join("round92b_dataops")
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
            .env_remove("SOURCE_DATE_EPOCH")
            .args(args)
            .output()
            .expect("run ish")
    }

    fn det(&self, code: &str) -> Output {
        self.run(&["--deterministic", "--timeout", "60", "-c", code])
    }

    fn eval_json(&self, code: &str) -> Value {
        let o = self.det(code);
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

    /// `open` of `text` written to a `.yaml` file.
    fn yaml(&self, text: &str) -> Value {
        self.write("in.yaml", text.as_bytes());
        self.eval_json(r#"open("in.yaml")"#)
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

// ── D-M1: a quote inside a plain key ──────────────────────────────────────

#[test]
fn d_m1_a_key_with_an_apostrophe_or_a_lone_quote_is_a_key() {
    let d = Dirs::new("m1");
    // (YAML text, PyYAML's reading)
    let cases: &[(&str, Value)] = &[
        ("it's: x\n", json!({"it's": "x"})),
        ("a: 1\nit's: x\n", json!({"a": 1, "it's": "x"})),
        (
            "O'Reilly: author\nyear: 2001\n",
            json!({"O'Reilly": "author", "year": 2001}),
        ),
        ("x:\n  c: 2\n  it's: 1\n", json!({"x": {"c": 2, "it's": 1}})),
        ("- name: a\n  it's: 1\n", json!([{"name": "a", "it's": 1}])),
        ("a\"b: 1\n", json!({"a\"b": 1})),
        ("don't: [1, 2]\n", json!({"don't": [1, 2]})),
        ("it's:\n  - 1\n", json!({"it's": [1]})),
        ("x: {it's: 1}\n", json!({"x": {"it's": 1}})),
        // Unchanged: a quote at the start of a key or value still quotes it.
        ("'it''s': 1\n", json!({"it's": 1})),
        ("\"a: b\": 1\n", json!({"a: b": 1})),
        ("a'b'c: 1\n", json!({"a'b'c": 1})),
        ("k: it's\n", json!({"k": "it's"})),
        ("- it's\n", json!(["it's"])),
    ];
    for (text, want) in cases {
        assert_eq!(&d.yaml(text), want, "{text:?}");
    }
}

#[test]
fn d_m1_config_edit_edits_a_file_with_such_a_key() {
    let d = Dirs::new("m1edit");
    d.write("q6.yaml", b"version: 1.0.0\nit's: x\n");
    let r = d.eval_json(r#"config_edit("q6.yaml", "version", "2.0.0").written"#);
    assert_eq!(r, json!(true));
    assert_eq!(d.read("q6.yaml"), "version: 2.0.0\nit's: x\n");
    d.write("q7.yaml", b"O'Reilly: author\nyear: 2001\n");
    d.eval_json(r#"config_edit("q7.yaml", "O'Reilly", "someone")"#);
    assert_eq!(d.read("q7.yaml"), "O'Reilly: someone\nyear: 2001\n");
    assert_eq!(
        d.eval_json(r#"open("q7.yaml")"#),
        json!({"O'Reilly": "someone", "year": 2001})
    );
}

// ── D-M2: multi-line quoted scalars in a flow collection ──────────────────

#[test]
fn d_m2_a_quoted_scalar_over_lines_in_a_flow_collection_folds_as_pyyaml() {
    let d = Dirs::new("m2");
    let cases: &[(&str, Value)] = &[
        ("{v: 'a\n\n  b'}\n", json!({"v": "a\nb"})),
        ("v: [ \"a\n\n   b\", x]\n", json!({"v": ["a\nb", "x"]})),
        ("[ 'a\n\n\n  b' ]\n", json!(["a\n\nb"])),
        ("{v: \"a\\\n  b\"}\n", json!({"v": "ab"})),
        ("{v: 'a\n  b'}\n", json!({"v": "a b"})),
        ("{v: \"a \\\n  b\"}\n", json!({"v": "a b"})),
        ("{v: \"a\\\\\n  b\"}\n", json!({"v": "a\\ b"})),
        ("{v: 'a  \n\n   b  c'}\n", json!({"v": "a\nb  c"})),
        ("- [ 'x\n\n  y', 'z' ]\n", json!([["x\ny", "z"]])),
        // Block context was already right; it stays so.
        ("v: 'a\n\n  b'\n", json!({"v": "a\nb"})),
    ];
    for (text, want) in cases {
        assert_eq!(&d.yaml(text), want, "{text:?}");
    }
}

// ── D-M3: package.json with a BOM ─────────────────────────────────────────

#[test]
fn d_m3_project_version_and_name_read_a_package_json_with_a_bom() {
    let d = Dirs::new("m3");
    d.write(
        "package.json",
        b"\xef\xbb\xbf{\"name\": \"demo\", \"version\": \"1.0.0\"}\r\n",
    );
    assert_eq!(d.eval_json("project_version()"), json!("1.0.0"));
    assert_eq!(
        d.eval_json("project_version({all: true})"),
        json!([{"file": "package.json", "key": "version", "version": "1.0.0"}])
    );
    assert_eq!(d.eval_json("project_name()"), json!("demo"));
    // A Cargo.toml with a BOM is read too.
    d.write(
        "Cargo.toml",
        b"\xef\xbb\xbf[package]\nname = \"crate-x\"\nversion = \"0.3.1\"\n",
    );
    assert_eq!(d.eval_json("project_name()"), json!("crate-x"));
    assert_eq!(d.eval_json("project_version()"), json!("0.3.1"));
}

// ── D-M4: an unquoted version keeps its text ──────────────────────────────

#[test]
fn d_m4_project_version_keeps_the_text_of_an_unquoted_version() {
    let d = Dirs::new("m4");
    d.write(
        "Chart.yaml",
        b"apiVersion: v2\nname: x\nversion: 1.0\nappVersion: 1.10 # app\n",
    );
    assert_eq!(
        d.eval_json("project_version({all: true})"),
        json!([
            {"file": "Chart.yaml", "key": "version", "version": "1.0"},
            {"file": "Chart.yaml", "key": "appVersion", "version": "1.10"}
        ])
    );
    assert_eq!(d.eval_json("project_version()"), json!("1.0"));
    // An Int stays as written too, and a quoted version is unchanged.
    d.write("Chart.yaml", b"version: \"2.0.0\"\nappVersion: 007\n");
    assert_eq!(
        d.eval_json("project_version({all: true}) | map(.version)"),
        json!(["2.0.0", "007"])
    );
    std::fs::remove_file(d.ws.join("Chart.yaml")).unwrap();
    d.write(
        "pyproject.toml",
        b"[project]\nname = \"p\"\nversion = 2.10\n\n[tool.poetry]\nversion = 3.0 # x\n",
    );
    assert_eq!(
        d.eval_json("project_version({all: true})"),
        json!([
            {"file": "pyproject.toml", "key": "project.version", "version": "2.10"},
            {"file": "pyproject.toml", "key": "tool.poetry.version", "version": "3.0"}
        ])
    );
}

// ── D-M5: an Array of archive members ─────────────────────────────────────

fn logs(d: &Dirs) {
    d.write("logs/a.log", b"a\n");
    d.write("logs/b.log", b"b\n");
    d.write("logs/c.log", b"c\n");
}

#[test]
fn d_m5_tar_create_takes_a_computed_list_of_members() {
    let d = Dirs::new("m5tar");
    logs(&d);
    // The report's task: a list computed at run time.
    let r = d.eval_json(
        r#"old = ls("logs") | where(fn(f) => f.name != "b.log") | map(fn(f) => "logs/" + f.name)
tar_create("old.tar.gz", old)
tar_list("old.tar.gz") | map(.path)"#,
    );
    assert_eq!(r, json!(["logs/a.log", "logs/c.log"]));
    // ls() rows directly: their `path` is used.
    let r = d.eval_json(
        r#"tar_create("rows.tar", ls("logs") | where(.name == "c.log")); tar_list("rows.tar") | map(.path)"#,
    );
    assert_eq!(r, json!(["logs/c.log"]));
    // Strings and Arrays mixed, nested, with the exclude option kept.
    let r = d.eval_json(
        r#"tar_create("mix.tar", "logs/a.log", [glob("logs/*")], {exclude: "a.log"}); tar_list("mix.tar") | map(.path)"#,
    );
    assert_eq!(r, json!(["logs/b.log", "logs/c.log"]));
    // An empty list is no member.
    let e = d.catch_error(r#"tar_create("none.tar", [])"#);
    assert_eq!(e["code"], json!("E_BAD_ARG"), "{e}");
    assert!(!d.ws.join("none.tar").exists());
    // A missing member in the list is named.
    let e = d.catch_error(r#"tar_create("miss.tar", ["logs/a.log", "logs/zz.log"])"#);
    assert_eq!(e["code"], json!("E_NOT_FOUND"), "{e}");
    // A list element that is no path gets the hint.
    let e = d.catch_error(r#"tar_create("bad.tar", ["logs/a.log", 5])"#);
    assert_eq!(e["code"], json!("E_BAD_ARG"), "{e}");
    let msg = e.to_string();
    assert!(msg.contains("args[1][1]"), "{msg}");
    assert!(msg.contains("an Array of them"), "{msg}");
}

#[test]
fn d_m5_zip_create_and_zip_add_take_a_list_of_members() {
    let d = Dirs::new("m5zip");
    logs(&d);
    let r = d.eval_json(
        r#"zip_create("l.zip", glob("logs/*") | where(fn(p) => p != "logs/c.log")); zip_list("l.zip") | map(.path) | sort"#,
    );
    assert_eq!(r, json!(["a.log", "b.log"]));
    let r = d.eval_json(
        r#"zip_add("l.zip", ls("logs") | where(.name == "c.log")); zip_list("l.zip") | map(.path) | sort"#,
    );
    assert_eq!(r, json!(["a.log", "b.log", "c.log"]));
}

#[test]
fn d_m5_a_listed_member_outside_the_workspace_is_refused() {
    let d = Dirs::new("m5jail");
    logs(&d);
    d.write("../outside.txt", b"o\n");
    let o = d.run(&[
        "--agent",
        "--workspace",
        ".",
        "--timeout",
        "60",
        "-c",
        r#"tar_create("j.tar", ["logs/a.log", "../outside.txt"])"#,
    ]);
    assert!(!o.status.success());
    assert!(
        stderr(&o).contains("E_OUTSIDE_WORKSPACE") || stdout(&o).contains("E_OUTSIDE_WORKSPACE"),
        "{}{}",
        stdout(&o),
        stderr(&o)
    );
    assert!(!d.ws.join("j.tar").exists());
}
