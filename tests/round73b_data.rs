//! Round 73b: the data-analyst findings of round 72.
//!
//! - H1: `config_edit` writes a String into YAML the way `to_yaml` does, so an
//!   `@scope/pkg`, a `%x`, a backtick, `yes`, a date, `=` or `<<` is quoted and
//!   every YAML consumer reads it back as the same String.
//! - M1: `config_edit` of a TOML or YAML file with a UTF-8 BOM edits it and keeps
//!   the BOM.
//! - M6: `max_by`, `min_by`, `mode`, `distinct`, `join_rows`, composite
//!   `sort_by` keys, and hints for names that are not builtins.

#![cfg(feature = "native")]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Dirs {
    root: PathBuf,
    ws: PathBuf,
    session: PathBuf,
}

impl Dirs {
    fn new(tag: &str) -> Dirs {
        let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join("round73b_data")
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

    fn eval(&self, code: &str) -> String {
        let o = self.run(&["--timeout", "60", "-c", code]);
        assert!(o.status.success(), "{code}: {}", stderr(&o));
        stdout(&o)
    }

    fn write(&self, rel: &str, bytes: &[u8]) {
        std::fs::write(self.ws.join(rel), bytes).unwrap();
    }

    fn read(&self, rel: &str) -> Vec<u8> {
        std::fs::read(self.ws.join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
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

// ---- H1 ------------------------------------------------------------------

#[test]
fn h1_the_reported_reproducer_writes_a_quoted_scalar() {
    let d = Dirs::new("h1a");
    d.write("s.yaml", b"name: old\n");
    d.eval(r#"config_edit("s.yaml", "name", "@scope/pkg")"#);
    assert_eq!(d.read("s.yaml"), b"name: \"@scope/pkg\"\n");
}

#[test]
fn h1_awkward_strings_are_written_as_to_yaml_writes_them() {
    let d = Dirs::new("h1b");
    let values = [
        "@scope/pkg",
        "`cmd`",
        "%x",
        "!tag",
        "&anc",
        "*al",
        "|x",
        ">x",
        "'q'",
        "\"dq\"",
        "#c",
        "{a}",
        "[a]",
        ",x",
        "-",
        "?",
        ":",
        "a: b",
        "a #b",
        " lead",
        "trail ",
        "",
        "yes",
        "no",
        "on",
        "off",
        "y",
        "n",
        "true",
        "null",
        "~",
        "True",
        "Off",
        "12",
        "1.5",
        "1e3",
        "0x1F",
        "0o17",
        "0b101",
        "1_000",
        "+12",
        ".5",
        "2026-01-01",
        "12:30",
        "007",
        "- x",
        "? x",
        "=",
        "<<",
        "---",
        "a\u{85}b",
        "line\nbreak",
        "tab\there",
        "it's",
        "say \"hi\"",
        "back\\slash",
        "unicode \u{e9}",
        "plain",
        "v1.2.3",
        "a,b",
        "x#y",
    ];
    let json = serde_json::to_string(
        &values
            .iter()
            .enumerate()
            .map(|(i, v)| serde_json::json!({"i": i, "v": v}))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    d.write("vals.json", json.as_bytes());
    // One process: write each file, edit it, and compare it with the text the
    // shell's own to_yaml writes for the same document, then read it back.
    let script = r#"
vals = open("vals.json")
vals | map(fn(r) => file.write("f${r.i}.yaml", "name: old\nother: 1\n"))
vals | map(fn(r) => config_edit("f${r.i}.yaml", "name", r.v).written)
vals | map(fn(r) => (file.read("f${r.i}.yaml") == to_yaml({name: r.v, other: 1})) && (open("f${r.i}.yaml").name == r.v) && (open("f${r.i}.yaml").other == 1))
"#;
    std::fs::write(d.ws.join("run.ish"), script).unwrap();
    let o = d.run(&["--deterministic", "--timeout", "120", "run.ish"]);
    assert!(o.status.success(), "{}", stderr(&o));
    let got: Vec<bool> = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!(got.len(), values.len());
    for (ok, v) in got.iter().zip(values) {
        assert!(
            ok,
            "{v:?} was written as {:?}",
            String::from_utf8_lossy(&d.read(&format!(
                "f{}.yaml",
                values.iter().position(|x| *x == v).unwrap()
            )))
        );
    }
}

#[test]
fn h1_a_plain_safe_value_stays_plain_and_a_quoted_slot_stays_quoted() {
    let d = Dirs::new("h1c");
    d.write("a.yaml", b"v: old # keep\nq: \"old\"\ns: 'old'\n");
    d.eval(r#"config_edit("a.yaml", "v", "1.11.0")"#);
    d.eval(r#"config_edit("a.yaml", "q", "new")"#);
    d.eval(r#"config_edit("a.yaml", "s", "it's")"#);
    assert_eq!(
        String::from_utf8(d.read("a.yaml")).unwrap(),
        "v: 1.11.0 # keep\nq: \"new\"\ns: 'it''s'\n"
    );
}

// ---- M1 ------------------------------------------------------------------

#[test]
fn m1_a_bom_is_kept_and_the_file_is_edited() {
    let d = Dirs::new("m1");
    d.write("b.toml", b"\xef\xbb\xbf[p]\nv = 1\n");
    d.write("b.yaml", b"\xef\xbb\xbfa:\n  b: 1\n");
    d.write("b.json", b"\xef\xbb\xbf{\"a\": 1}\n");
    d.eval(r#"config_edit("b.toml", "p.v", 2)"#);
    d.eval(r#"config_edit("b.yaml", "a.b", "x")"#);
    d.eval(r#"config_edit("b.json", "a", 2)"#);
    assert_eq!(d.read("b.toml"), b"\xef\xbb\xbf[p]\nv = 2\n");
    assert_eq!(d.read("b.yaml"), b"\xef\xbb\xbfa:\n  b: x\n");
    assert_eq!(d.read("b.json"), b"\xef\xbb\xbf{\"a\": 2}\n");
    // A key that is not there is still not found.
    let o = d.run(&["-c", r#"config_edit("b.toml", "p.nope", 1)"#]);
    assert!(stderr(&o).contains("E_NOT_FOUND"), "{}", stderr(&o));
}

// ---- M6 ------------------------------------------------------------------

#[test]
fn m6_max_by_and_min_by_return_the_row() {
    let d = Dirs::new("m6a");
    let rows = r#"rows = [{n: "a", ms: 5}, {n: "b", ms: 9}, {n: "c", ms: 9}, {n: "d", ms: 1}]"#;
    assert_eq!(
        d.eval(&format!(r#"{rows}; rows | max_by("ms") | fn(r) => r.n"#)),
        "b"
    );
    assert_eq!(
        d.eval(&format!(r#"{rows}; rows | min_by(.ms) | fn(r) => r.n"#)),
        "d"
    );
    assert_eq!(
        d.eval(&format!(
            r#"{rows}; max_by(rows, fn(r) => r.n) | fn(r) => r.ms"#
        )),
        "1"
    );
    for code in [
        r#"max_by([], "v")"#,
        r#"[{v: 1}, {v: "x"}] | min_by("v")"#,
        r#"[{v: 1}] | max_by("zz")"#,
    ] {
        let o = d.run(&["-c", code]);
        assert!(!o.status.success(), "{code}");
    }
}

#[test]
fn m6_mode_and_distinct() {
    let d = Dirs::new("m6b");
    assert_eq!(d.eval("[1, 2, 2, 3] | mode"), "2");
    assert_eq!(d.eval(r#"mode(["b", "a", "b", "a"])"#), "b");
    assert_eq!(d.eval("[1, 1.0, 2] | mode"), "1");
    assert_eq!(d.eval("[1, 2, 1, 3] | distinct"), "[1, 2, 3]");
    let o = d.run(&["-c", "mode([])"]);
    assert!(stderr(&o).contains("E_BAD_ARG"), "{}", stderr(&o));
}

#[test]
fn m6_sort_by_takes_a_composite_key() {
    let d = Dirs::new("m6c");
    let rows = "rows = [{a: 1, b: 2}, {a: 1, b: 1}, {a: 0, b: 9}]";
    assert_eq!(
        d.eval(&format!(
            r#"{rows}; rows | sort_by(["a", "b"]) | map(fn(r) => r.b)"#
        )),
        "[9, 1, 2]"
    );
    assert_eq!(
        d.eval(&format!(
            r#"{rows}; rows | sort_by(["a", "b desc"]) | map(fn(r) => r.b)"#
        )),
        "[9, 2, 1]"
    );
    assert_eq!(
        d.eval(&format!(
            r#"{rows}; rows | sort_by(fn(r) => [r.a, r.b], "desc") | map(fn(r) => r.b)"#
        )),
        "[2, 1, 9]"
    );
    // Strings and numbers by position.
    assert_eq!(
        d.eval(r#"[{s: "b", n: 1}, {s: "a", n: 2}, {s: "a", n: 1}] | sort_by(["s", "n"]) | map(fn(r) => r.n)"#),
        "[1, 2, 1]"
    );
    // A key of mixed kinds in one position is still refused.
    let o = d.run(&["-c", r#"[{a: 1}, {a: "x"}] | sort_by(["a"])"#]);
    assert!(stderr(&o).contains("E_BAD_ARG"), "{}", stderr(&o));
    // A single key still works as before.
    assert_eq!(
        d.eval(r#"[{n: 2}, {n: 1}] | sort_by("n") | first | fn(r) => r.n"#),
        "1"
    );
}

#[test]
fn m6_join_rows_inner_and_left() {
    let d = Dirs::new("m6d");
    let t = r#"o = [{id: 1, a: "x"}, {id: 2, a: "y"}, {id: 2, a: "z"}]; c = [{id: 2, a: "C", b: 7}, {id: 3, b: 8}]"#;
    assert_eq!(
        d.eval(&format!(r#"{t}; o | join_rows(c, "id") | to_json"#)),
        r#"[{"a":"y","a_right":"C","b":7,"id":2},{"a":"z","a_right":"C","b":7,"id":2}]"#
    );
    assert_eq!(
        d.eval(&format!(
            r#"{t}; join_rows(o, c, "id", {{how: "left"}}) | len"#
        )),
        "3"
    );
    assert_eq!(
        d.eval(&format!(r#"{t}; join_rows(o, c, ["id"]) | len"#)),
        "2"
    );
    let o = d.run(&["-c", r#"join_rows([{id: 1}], [{k: 1}], "id")"#]);
    assert!(stderr(&o).contains("E_UNKNOWN_FIELD"), "{}", stderr(&o));
    let o = d.run(&[
        "-c",
        r#"join_rows([{id: 1}], [{id: 1}], "id", {how: "full"})"#,
    ]);
    assert!(stderr(&o).contains("E_BAD_ARG"), "{}", stderr(&o));
}

#[test]
fn m6_unknown_names_point_at_sql() {
    let d = Dirs::new("m6e");
    let o = d.run(&["-c", "pivot([1])"]);
    assert!(stderr(&o).contains("sql("), "{}", stderr(&o));
    let o = d.run(&["-c", "unique_by([1], 1)"]);
    assert!(stderr(&o).contains("group_by"), "{}", stderr(&o));
    let o = d.run(&["-c", "var([1, 2])"]);
    assert!(stderr(&o).contains("variance"), "{}", stderr(&o));
}
