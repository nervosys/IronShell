//! Run worked examples that require a project or an isolated working directory.

use iron_shell::signature::signature_of;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

struct Project {
    name: &'static str,
    builtins: &'static [&'static str],
    files: &'static [(&'static str, &'static str)],
}

const PROJECTS: &[Project] = &[
    Project {
        name: "cargo",
        builtins: &["cargo_build_cmd", "cargo_run", "cargo_test_cmd"],
        files: &[
            (
                "Cargo.toml",
                r#"[package]
name = "hello-example"
version = "0.1.0"
edition = "2021"

[workspace]
"#,
            ),
            (
                "src/main.rs",
                r#"fn main() {
    println!("{}", std::env::args().nth(1).as_deref().unwrap_or("Hello"));
}

#[test]
fn greeting_test() {
    assert_eq!(2 + 2, 4);
}
"#,
            ),
        ],
    },
    Project {
        name: "go",
        builtins: &["go_build", "go_run", "go_test"],
        files: &[
            (
                "go.mod",
                r#"module example.com/greeting

go 1.16
"#,
            ),
            (
                "main.go",
                r#"package main

import "fmt"

func main() { fmt.Println("Hello") }
"#,
            ),
            (
                "main_test.go",
                r#"package main

import "testing"

func TestRoot(t *testing.T) {}
"#,
            ),
            (
                "cmd/greet/main.go",
                r#"package main

import "fmt"

func main() { fmt.Println("Hello from greet") }
"#,
            ),
            (
                "cmd/greet/main_test.go",
                r#"package main

import "testing"

func TestGreeting(t *testing.T) {}
"#,
            ),
        ],
    },
    Project {
        name: "npm",
        builtins: &["npm_run"],
        files: &[
            (
                "package.json",
                r#"{"private":true,"scripts":{"status":"echo Project ready"}}
"#,
            ),
            (
                "frontend/package.json",
                r#"{"private":true,"scripts":{"status":"echo Frontend ready"}}
"#,
            ),
        ],
    },
    Project {
        name: "cmake",
        builtins: &["cmake_configure", "cmake_build"],
        files: &[
            (
                "CMakeLists.txt",
                r#"cmake_minimum_required(VERSION 3.10)
project(Example NONE)
set(GREETING "Hello" CACHE STRING "Greeting")
add_custom_target(greet ALL COMMAND ${CMAKE_COMMAND} -E echo "${GREETING}")
"#,
            ),
            (
                "sample/CMakeLists.txt",
                r#"cmake_minimum_required(VERSION 3.10)
project(Example NONE)
set(GREETING "Hello" CACHE STRING "Greeting")
add_custom_target(greet ALL COMMAND ${CMAKE_COMMAND} -E echo "${GREETING}")
"#,
            ),
        ],
    },
    Project {
        name: "make",
        builtins: &["make_targets"],
        files: &[
            (
                "Makefile",
                r#"check:
package: check
"#,
            ),
            (
                "tools.mk",
                r#"lint:
format:
"#,
            ),
        ],
    },
];

const LOCAL_WORKSPACES: &[Project] = &[
    Project {
        name: "git",
        builtins: &[
            "git_clean",
            "git_reset",
            "git_tag",
            "session_checkpoint",
            "session_export",
            "session_restore",
            "session_rollback",
        ],
        files: &[],
    },
    Project {
        name: "local",
        builtins: &["db_kv_store", "dd_copy", "search_by_size", "top_snapshot"],
        files: &[],
    },
];

pub(super) fn uses_project(name: &str, expected: &str) -> bool {
    !expected.starts_with("E_")
        && PROJECTS
            .iter()
            .chain(LOCAL_WORKSPACES)
            .any(|project| project.builtins.contains(&name))
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// Keep both setup and example commands pointed at the repository that this test
// created, even when the parent process inherits Git overrides.
fn isolated_git_env(command: &mut Command, cwd: &Path) {
    for (name, _) in std::env::vars_os() {
        if name
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with("GIT_")
        {
            command.env_remove(name);
        }
    }
    command
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", cwd.join(".git/fixture-global-config"))
        .env("GIT_CEILING_DIRECTORIES", cwd.parent().unwrap())
        .env("GIT_AUTHOR_NAME", "Example")
        .env("GIT_AUTHOR_EMAIL", "example@example.invalid")
        .env("GIT_COMMITTER_NAME", "Example")
        .env("GIT_COMMITTER_EMAIL", "example@example.invalid");
}

fn fixture_git(cwd: &Path, args: &[&str]) -> bool {
    let mut git = Command::new("git");
    isolated_git_env(&mut git, cwd);
    match git.current_dir(cwd).args(args).output() {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => panic!("could not run git {args:?}: {err}"),
        Ok(out) => {
            assert!(
                out.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            true
        }
    }
}

fn prepare_git_repository(cwd: &Path) -> bool {
    if !fixture_git(cwd, &["init", "--quiet", "--template="]) {
        eprintln!("repository examples need git on PATH");
        return false;
    }
    for contents in ["first", "second"] {
        std::fs::write(cwd.join("notes.txt"), contents).unwrap();
        assert!(fixture_git(cwd, &["add", "--", "notes.txt"]));
        assert!(fixture_git(cwd, &["commit", "--quiet", "-m", contents]));
    }
    true
}

#[test]
fn project_examples_produce_the_results_they_claim() {
    run_examples(PROJECTS, false);
}

#[test]
fn local_workspace_examples_produce_the_results_they_claim() {
    run_examples(LOCAL_WORKSPACES, true);
}

fn run_examples(projects: &[Project], fresh_workspace: bool) {
    let scratch = Scratch(
        Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("optional-projects-{}", uuid::Uuid::new_v4())),
    );
    std::fs::create_dir_all(&scratch.0).expect("create project example workspace");

    for project in projects {
        let project_dir = scratch.0.join(project.name);
        for (path, content) in project.files {
            let path = project_dir.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, content).unwrap();
        }

        for builtin in project.builtins {
            let sig = signature_of(builtin).unwrap_or_else(|| panic!("unknown builtin {builtin}"));
            let mut examples = sig
                .examples
                .iter()
                .filter(|(_, want)| uses_project(builtin, want))
                .peekable();
            assert!(
                examples.peek().is_some(),
                "{builtin} has no worked project examples"
            );
            for (index, (code, expected)) in examples.enumerate() {
                let cwd = if fresh_workspace {
                    let dir = project_dir.join(format!("{builtin}-{index}"));
                    std::fs::create_dir_all(&dir).expect("create a workspace for the example");
                    dir
                } else {
                    project_dir.clone()
                };
                let mut shell = Command::new(env!("CARGO_BIN_EXE_ish"));
                if fresh_workspace {
                    shell.env("IRONSHELL_AUDIT_LOG", cwd.join("audit.jsonl"));
                }
                if project.name == "git" {
                    if !prepare_git_repository(&cwd) {
                        continue;
                    }
                    isolated_git_env(&mut shell, &cwd);
                }
                let out = shell
                    .current_dir(&cwd)
                    .args(["--deterministic", "--workspace"])
                    .arg(&cwd)
                    .args(["-c", code])
                    .env_remove("IRONSHELL_MODE")
                    .env_remove("IRONSHELL_AGENT")
                    .env("IRONSHELL_SESSION_DIR", cwd.join("session"))
                    .env("CARGO_NET_OFFLINE", "true")
                    .env("CARGO_TARGET_DIR", cwd.join("target"))
                    .env("GOENV", "off")
                    .env("GOTOOLCHAIN", "local")
                    .env("GOPROXY", "off")
                    .env("GOSUMDB", "off")
                    .env("GOFLAGS", "-buildvcs=false")
                    .env("GOCACHE", cwd.join("go-cache"))
                    .env("CGO_ENABLED", "0")
                    .env("npm_config_cache", cwd.join("npm-cache"))
                    .env("npm_config_offline", "true")
                    .env("npm_config_update_notifier", "false")
                    .output()
                    .unwrap_or_else(|err| panic!("run {builtin} example through ish: {err}"));

                let stderr = String::from_utf8_lossy(&out.stderr);
                if !out.status.success()
                    && stderr
                        .lines()
                        .last()
                        .and_then(|line| serde_json::from_str::<Value>(line).ok())
                        .is_some_and(|error| error["error"]["code"] == "E_TOOL_MISSING")
                {
                    eprintln!("{builtin} example: {stderr}");
                    continue;
                }
                assert!(out.status.success(), "{builtin}: {code}\n{stderr}");
                let actual: Value = serde_json::from_slice(&out.stdout)
                    .unwrap_or_else(|err| panic!("{builtin}: {code}\ninvalid JSON result: {err}"));
                let expected = serde_json::from_str::<Value>(expected)
                    .unwrap_or_else(|_| Value::String((*expected).into()));
                assert_eq!(actual, expected, "{builtin}: {code}");
            }
        }
    }
}
