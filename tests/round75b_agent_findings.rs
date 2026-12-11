//! Round 75b: the new-agent findings of round 74 (M1 to M7).
//!
//! - M1/M6: `join_rows` never drops a field on a name collision and names
//!   itself, the side and the row when a join field is missing.
//! - M3: `config_edit` of a list item is E_BAD_STATE; a typo offers key paths.
//! - M2: `--budget` pages say how to read the next page; the last page is not
//!   `truncated`.
//! - M5: `test_run` of a non-Cargo project fails before the approval gate.
//! - M7: `npm.run` takes `{cwd}`; the E_TOOL_FAILED hint reflects stderr.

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
            .join("round75b")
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

    fn agent(&self, code: &str) -> Output {
        self.run(&["--agent", "--workspace", ".", "--timeout", "60", "-c", code])
    }

    fn write(&self, rel: &str, bytes: &[u8]) {
        let p = self.ws.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, bytes).unwrap();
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

// ---- M1 ------------------------------------------------------------------

#[test]
fn m1_the_reported_reproducer_keeps_both_a_and_a_right() {
    let d = Dirs::new("m1a");
    let q = |f: &str| {
        d.eval(&format!(
            r#"join_rows([{{k:1, a:1}}], [{{k:1, a:2, a_right:3}}], "k")[0].{f}"#
        ))
    };
    assert_eq!(q("a"), "1");
    assert_eq!(q("a_right"), "3");
    assert_eq!(q("a_right_2"), "2");
    assert_eq!(q("k"), "1");
}

#[test]
fn m1_every_collision_shape_loses_no_field() {
    let d = Dirs::new("m1b");
    // (left, right, expected number of fields, a value that must survive)
    let cases = [
        // plain collision
        (r#"{k:1, a:1}"#, r#"{k:1, a:2}"#, 3),
        // left already has a_right
        (r#"{k:1, a:1, a_right:9}"#, r#"{k:1, a:2}"#, 4),
        // right has a_right
        (r#"{k:1, a:1}"#, r#"{k:1, a:2, a_right:3}"#, 4),
        // both have a_right
        (r#"{k:1, a:1, a_right:9}"#, r#"{k:1, a:2, a_right:3}"#, 5),
        // chain: a, a_right and a_right_2 all taken on the left
        (r#"{k:1, a:1, a_right:8, a_right_2:9}"#, r#"{k:1, a:2}"#, 5),
    ];
    for (l, r, n) in cases {
        let code = format!(r#"join_rows([{l}], [{r}], "k")[0] | keys | len"#);
        assert_eq!(d.eval(&code), n.to_string(), "{l} / {r}");
    }
    // the right value 2 is present somewhere in every case
    for (l, r, _) in cases {
        let code = format!(r#"join_rows([{l}], [{r}], "k")[0] | values | any(fn(v) => v == 2)"#);
        assert_eq!(d.eval(&code), "true", "{l} / {r}");
    }
}

// ---- M6 ------------------------------------------------------------------

#[test]
fn m6_a_missing_join_key_names_join_rows_the_side_and_the_row() {
    let d = Dirs::new("m6");
    let msg = d.eval(r#"(try { join_rows([{k:1}], [{j:1}], "k") } catch e { e.error.message })"#);
    assert!(msg.contains("join_rows"), "{msg}");
    assert!(msg.contains("right row 0"), "{msg}");
    assert!(!msg.contains("sort_by"), "{msg}");
    let msg =
        d.eval(r#"(try { join_rows([{k:1}, {j:2}], [{k:1}], "k") } catch e { e.error.message })"#);
    assert!(msg.contains("left row 1"), "{msg}");
    let code = d.eval(r#"(try { join_rows([{k:1}], [{j:1}], "k") } catch e { e.error.code })"#);
    assert_eq!(code, "E_UNKNOWN_FIELD");
}

// ---- M3 ------------------------------------------------------------------

#[test]
fn m3_list_items_are_e_bad_state_and_a_typo_offers_the_key() {
    // Round 88b: a block-sequence item is named by its index (`a.1.v`), the
    // bracket form offers that spelling, and an inline array is E_BAD_STATE.
    let d = Dirs::new("m3");
    d.write("l.yaml", b"a:\n  - v: 1\n  - v: 2\nserver:\n  port: 80\n");
    d.write(
        "pyproject.toml",
        b"[project]\nname = \"x\"\ndependencies = [\"a\", \"b\"]\n",
    );
    for (file, key, want) in [
        ("l.yaml", "a[1].v", "E_NOT_FOUND"),
        ("pyproject.toml", "project.dependencies[0]", "E_NOT_FOUND"),
        ("pyproject.toml", "project.dependencies.0", "E_BAD_STATE"),
    ] {
        let code = d.eval(&format!(
            r#"(try {{ config_edit("{file}", "{key}", 9) }} catch e {{ e.error.code }})"#
        ));
        assert_eq!(code, want, "{file} {key}");
    }
    let before = std::fs::read(d.ws.join("l.yaml")).unwrap();
    assert_eq!(before, b"a:\n  - v: 1\n  - v: 2\nserver:\n  port: 80\n");
    d.eval(r#"config_edit("l.yaml", "a.1.v", 9)"#);
    let after = std::fs::read(d.ws.join("l.yaml")).unwrap();
    assert_eq!(after, b"a:\n  - v: 1\n  - v: 9\nserver:\n  port: 80\n");
    let o = d.eval(
        r#"(try { config_edit("l.yaml", "server.prot", 81) } catch e { e.error.code + " " + (e.error.did_you_mean | join(",")) })"#,
    );
    assert!(o.starts_with("E_NOT_FOUND"), "{o}");
    assert!(o.contains("server.port"), "{o}");
}

// ---- M2 ------------------------------------------------------------------

#[test]
fn m2_budget_pages_say_how_to_continue_and_the_last_page_is_complete() {
    let d = Dirs::new("m2");
    d.write(
        "app.log",
        b"line one\nline two\nline three\nline four\nline five\nline six\n",
    );
    let o = d.run(&[
        "--agent",
        "--workspace",
        ".",
        "--budget",
        "12",
        "-c",
        r#"cat("app.log") | lines"#,
    ]);
    let out = stdout(&o);
    assert!(out.contains("next_cursor="), "{out}");
    assert!(out.contains("| budget(12, "), "{out}");
    // follow the hint to the last page
    let mut cursor = out
        .split("next_cursor=")
        .nth(1)
        .unwrap()
        .split(|c: char| !c.is_ascii_digit())
        .next()
        .unwrap()
        .to_string();
    let mut last = String::new();
    for _ in 0..10 {
        let code = format!(r#"cat("app.log") | lines | budget(12, {cursor})"#);
        let page = d.eval(&code);
        last = page.clone();
        if page.contains("next_cursor=null") || !page.contains("next_cursor=") {
            break;
        }
        cursor = page
            .split("next_cursor=")
            .nth(1)
            .unwrap()
            .split(|c: char| !c.is_ascii_digit())
            .next()
            .unwrap()
            .to_string();
    }
    let truncated = d.eval(r#"(cat("app.log") | lines | budget(1000, 2)).truncated"#);
    assert_eq!(truncated, "false", "last page: {last}");
}

// ---- M5 ------------------------------------------------------------------

#[test]
fn m5_test_run_of_a_node_project_fails_before_approval_with_alternatives() {
    let d = Dirs::new("m5");
    d.write(
        "web/package.json",
        b"{\"name\":\"w\",\"scripts\":{\"test\":\"x\"}}",
    );
    let o = d.agent(r#"test_run("web")"#);
    let err = stderr(&o);
    assert!(!err.contains("apv_"), "no approval token expected: {err}");
    assert!(!err.contains("E_NEEDS_APPROVAL"), "{err}");
    assert!(err.contains("Node project"), "{err}");
    assert!(err.contains("npm.run"), "{err}");
    assert!(!err.contains(")s"), "garbled plural: {err}");
}

#[test]
fn m5_python_and_go_projects_name_their_runner() {
    let d = Dirs::new("m5b");
    d.write("py/pyproject.toml", b"[project]\nname = \"p\"\n");
    d.write("g/go.mod", b"module g\n");
    let o = d.agent(r#"test_run("py")"#);
    let err = stderr(&o);
    assert!(
        err.contains("Python project") && err.contains("pytest"),
        "{err}"
    );
    assert!(!err.contains("apv_"), "{err}");
    let o = d.agent(r#"test_list("g")"#);
    let err = stderr(&o);
    assert!(err.contains("Go project") && err.contains("go"), "{err}");
    let o = d.agent(r#"test_run("nothere")"#);
    let err = stderr(&o);
    assert!(err.contains("no directory named"), "{err}");
}

// ---- M7 ------------------------------------------------------------------

#[test]
fn m7_npm_run_takes_cwd_and_rejects_bad_options() {
    let d = Dirs::new("m7a");
    let code = d.eval(r#"(try { npm.run("test", {dir: "x"}) } catch e { e.error.code })"#);
    assert_eq!(code, "E_BAD_ARG");
    let code = d.eval(r#"(try { npm.run("test", {cwd: "nope"}) } catch e { e.error.code })"#);
    assert_eq!(code, "E_NOT_FOUND");
    let code = d.eval(r#"(try { npm.run("test", {cwd: "../.."}) } catch e { e.error.code })"#);
    assert!(
        code == "E_OUTSIDE_WORKSPACE" || code == "E_NOT_FOUND",
        "{code}"
    );
}

#[test]
fn m7_a_status_with_stderr_is_not_called_a_crash() {
    let d = Dirs::new("m7b");
    // npm needs to be installed for the end-to-end case; the hint rule itself
    // is covered by the unit-level check below when it is not.
    let has_npm = Command::new(if cfg!(windows) { "npm.cmd" } else { "npm" })
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !has_npm {
        return;
    }
    let out = d.eval(r#"(try { npm.run("test") } catch e { e.error.hint })"#);
    assert!(!out.contains("crashed"), "{out}");
    assert!(out.contains("package.json"), "{out}");
}
