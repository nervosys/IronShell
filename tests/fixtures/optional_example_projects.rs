//! Run worked examples that need a fixture or a separate shell process.

use ironshell::signature::signature_of;
use serde_json::Value;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

struct Project {
    name: &'static str,
    builtins: &'static [&'static str],
    files: &'static [(&'static str, &'static str)],
}

const MAKE_FIXTURE_FILES: &[(&str, &str)] = &[
    (
        "Makefile",
        "check:\n\t@echo default target\npackage: check\n",
    ),
    ("tools.mk", "lint:\nformat:\n"),
    ("subproject/ci.mk", "preview:\n\t@echo preview target\n"),
];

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
        files: MAKE_FIXTURE_FILES,
    },
];

const TERRAFORM_GREETING: &str = r#"terraform {
  required_version = ">= 1.4.0"
}

variable "greeting" {
  type    = string
  default = "Hello"
}

resource "terraform_data" "greeting" {
  input = var.greeting
}

output "greeting" {
  value = terraform_data.greeting.output
}
"#;

const LOCAL_WORKSPACES: &[Project] = &[
    Project {
        name: "terraform",
        builtins: &[
            "terraform_init",
            "terraform_validate",
            "terraform_plan",
            "terraform_apply",
            "terraform_output",
            "terraform_state",
            "terraform_workspace",
            "terraform_destroy",
        ],
        files: &[
            ("main.tf", TERRAFORM_GREETING),
            ("infra/main.tf", TERRAFORM_GREETING),
            (
                "review.tfvars",
                r#"greeting = "Reviewed"
"#,
            ),
            ("terraform.rc", r#""#),
            ("terraform.tfstate.d/review/.keep", r#""#),
        ],
    },
    Project {
        name: "python",
        builtins: &["uv_run", "uv_venv", "pytest_run"],
        files: &[
            (
                "hello.py",
                r#"import sys

print(sys.argv[1] if len(sys.argv) > 1 else "Hello")
"#,
            ),
            (
                "test_math.py",
                r#"def test_addition():
    assert 2 + 3 == 5


def test_multiply():
    assert 2 * 3 == 6
"#,
            ),
        ],
    },
    Project {
        name: "audit",
        builtins: &["audit_log", "audit_tail"],
        files: &[],
    },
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
        builtins: &[
            "db_kv_store",
            "dd_copy",
            "gui_wait",
            "monitor_alert_create",
            "rag_index",
            "search_by_size",
            "top_snapshot",
        ],
        files: &[],
    },
];

const JAVASCRIPT_FIXTURE_FILES: &[(&str, &str)] = &[
    (
        "package.json",
        r#"{"name":"fixture-app","private":true,"scripts":{"status":"echo Project ready"},"dependencies":{"example-shared":"file:./shared"}}"#,
    ),
    (
        "shared/package.json",
        r#"{"name":"example-shared","version":"1.0.0"}"#,
    ),
    (
        "extra/package.json",
        r#"{"name":"example-extra","version":"1.0.0"}"#,
    ),
    (
        "frontend/package.json",
        r#"{"private":true,"scripts":{"status":"echo Frontend ready"}}"#,
    ),
];

const SYSTEM_WORKSPACES: &[Project] = &[
    Project {
        name: "gate",
        builtins: &["ai_local_generate"],
        files: &[],
    },
    // The cluster registry is process-wide, so `cluster_create()` holds the
    // name "default" only once per process: each example needs its own.
    Project {
        name: "image-match",
        builtins: &["gui_find_image"],
        files: &[],
    },
    Project {
        name: "package-registry",
        builtins: &["marketplace_install"],
        files: &[],
    },
    Project {
        name: "marketplace",
        builtins: &["marketplace_search"],
        files: &[],
    },
    Project {
        name: "cluster",
        builtins: &["cluster_create"],
        files: &[],
    },
    Project {
        name: "network",
        builtins: &[
            "net_connect",
            "net_listen",
            "net_ping",
            "net_scan",
            "net_traceroute",
            "nc_listen",
            "nmap_scan",
        ],
        files: &[],
    },
    Project {
        name: "javascript",
        builtins: &["npm_install", "bun_install", "bun_run"],
        files: JAVASCRIPT_FIXTURE_FILES,
    },
    Project {
        name: "uv",
        builtins: &["uv_pip"],
        files: &[],
    },
    Project {
        name: "ssh",
        builtins: &["ssh_keygen"],
        files: &[],
    },
    Project {
        name: "ninja",
        builtins: &["ninja_build"],
        files: &[
            ("build.ninja", "build all: phony\ndefault all\n"),
            ("subproject/build.ninja", "build report: phony\n"),
        ],
    },
    Project {
        name: "openssl",
        builtins: &["openssl_genrsa"],
        files: &[],
    },
    Project {
        name: "mcp_git",
        builtins: &["mcp_call"],
        files: &[("example.txt", "fixture data\n")],
    },
    Project {
        name: "platform",
        builtins: &["platform_db_store"],
        files: &[],
    },
    Project {
        name: "identity",
        builtins: &["rbac_principal", "rbac_register"],
        files: &[],
    },
    Project {
        name: "repl",
        builtins: &["repl_serve"],
        files: &[],
    },
    Project {
        name: "model",
        builtins: &["ai", "agent", "swarm", "rlm_agent", "rlm_spawn"],
        files: &[],
    },
    Project {
        name: "make",
        builtins: &["make_run"],
        files: MAKE_FIXTURE_FILES,
    },
    Project {
        name: "rsync",
        builtins: &["rsync_sync"],
        files: &[
            ("source/notes.txt", "fixture notes\n"),
            ("source/skip.tmp", "temporary file\n"),
            ("destination/.keep", ""),
        ],
    },
    #[cfg(windows)]
    Project {
        name: "acl",
        builtins: &["acl_set"],
        files: &[("owned.txt", "fixture data\n")],
    },
];

const ADMIN_WORKSPACES: &[Project] = &[
    Project {
        name: "ansible",
        builtins: &["ansible_playbook"],
        files: &[
            ("ansible.cfg", "[defaults]\ninventory = default.ini\n"),
            (
                "default.ini",
                "[sample]\nlocal_default ansible_connection=local release_channel=dev\n",
            ),
            (
                "staging.ini",
                "[sample]\nlocal_staging ansible_connection=local release_channel=staging\n",
            ),
            (
                "report.yml",
                r#"- hosts: sample
  connection: local
  gather_facts: false
  vars:
    retries: 1
    preview: false
  tasks:
    - name: Report selected settings
      ansible.builtin.debug:
        msg: "{{ inventory_hostname }} channel={{ release_channel }} retries={{ retries }} preview={{ preview | ternary('yes', 'no') }}"
"#,
            ),
        ],
    },
    Project {
        name: "direnv",
        builtins: &["direnv_allow"],
        files: &[
            (".envrc", "export EXAMPLE_SECTION=project\n"),
            ("docs/.envrc", "export EXAMPLE_SECTION=docs\n"),
        ],
    },
    Project {
        name: "logrotate",
        builtins: &["logrotate_run"],
        files: &[
            (
                "logs/app.conf",
                "\"app.log\" {\n    daily\n    rotate 1\n    create\n}\n",
            ),
            ("logs/app.log", "service ready\n"),
        ],
    },
];

const STYLE_WORKSPACES: &[Project] = &[
    Project {
        name: "python-style",
        builtins: &["ruff_check", "ruff_format", "black_format", "mypy_check"],
        files: &[
            (
                "pyproject.toml",
                "[tool.ruff]\n[tool.black]\n[tool.mypy]\nshow_error_codes = true\n",
            ),
            ("main.py", "VALUE=1\n"),
            ("other.py", "OTHER=2\n"),
            ("unused.py", "import os\n"),
            ("mismatch.py", "count: int = \"three\"\n"),
        ],
    },
    Project {
        name: "javascript-style",
        builtins: &["eslint_check", "prettier_format"],
        files: &[
            (
                "eslint.config.mjs",
                r#"export default [{ rules: { "no-undef": "error" } }];"#,
            ),
            (".prettierrc.json", r#"{"endOfLine":"lf"}"#),
            ("main.js", "export const total={value:1}\n"),
            ("bad.js", "missingName();\n"),
        ],
    },
];

const PACKAGE_WORKSPACES: &[Project] = &[
    Project {
        name: "node-packages",
        builtins: &["pnpm_install", "pnpm_run", "yarn_install", "yarn_run"],
        files: JAVASCRIPT_FIXTURE_FILES,
    },
    Project {
        name: "pre-commit",
        builtins: &["pre_commit_run"],
        files: &[
            ("published.txt", "Published notes\n"),
            (
                ".pre-commit-config.yaml",
                r#"repos:
  - repo: local
    hooks:
      - id: note-attributes
        name: Check note attributes
        language: system
        entry: git check-attr text --
        files: '\.txt$'
        verbose: true
      - id: review-staged
        name: Review staged changes
        language: system
        entry: git diff --cached --check
        pass_filenames: false
        always_run: true
"#,
            ),
        ],
    },
];

const DISCOVERY_WORKSPACES: &[Project] = &[Project {
    name: "file-discovery",
    builtins: &[
        "fd_find",
        "eza_list",
        "tokei_count",
        "zoxide_add",
        "rga_search",
    ],
    files: &[
        ("notes.txt", "Project notes\n"),
        ("main.rs", "fn main() {}\n"),
        ("sample/notes.txt", "Sample notes\n"),
        ("sample/notes.md", "# Workshop notes\n"),
        ("sample/notes-dir.txt/.keep", ""),
        ("sample/lib.rs", "pub fn greeting() {}\n"),
    ],
}];

const PROJECT_TOOL_WORKSPACES: &[Project] = &[
    Project {
        name: "age",
        builtins: &["age_decrypt"],
        files: &[(".age/.keep", ""), ("notes.txt", "Local sample note\n")],
    },
    Project {
        name: "just",
        builtins: &["just_run"],
        files: &[(
            "justfile",
            r#"set windows-shell := ["cmd.exe", "/c"]

greet name="world":
    @echo Hello {{name}}
"#,
        )],
    },
    Project {
        name: "poetry",
        builtins: &["poetry_run"],
        files: &[(
            "pyproject.toml",
            r#"[project]
name = "example-project"
version = "0.1.0"
requires-python = ">=3.10"

[tool.poetry]
package-mode = false
"#,
        )],
    },
    Project {
        name: "hadolint",
        builtins: &["hadolint_check"],
        files: &[
            ("Dockerfile", "FROM alpine:latest\n"),
            ("containers/Dockerfile", "FROM scratch\n"),
            (".hadolint.yaml", "ignored: []\n"),
            (".hadolint.yml", "ignored: [DL3007]\n"),
        ],
    },
];

/// What one example's stdin holds, the prompt it should print, and how many
/// times it prints that prompt.
type StdinAnswer = (&'static str, &'static str, usize);

const STDIN_EXAMPLES: &[(&str, [StdinAnswer; 2])] = &[
    (
        "input_read_line",
        [("Ada\n", "", 0), ("Garden bench\n", "Project name: ", 1)],
    ),
    (
        "input_read_password",
        [
            ("demo-pass\n", "Password: ", 1),
            ("only a sample\n", "Example passphrase: ", 1),
        ],
    ),
    (
        "input_confirm",
        [
            ("\n", "Confirm? [y/N]: ", 1),
            ("yes\n", "Use sample settings? [y/N] ", 1),
        ],
    ),
    (
        "input_number",
        [("42\n", "Enter number: ", 1), ("2.5\n", "Rate: ", 1)],
    ),
    (
        "input_date",
        [
            ("2028-02-29\n", "Enter date (YYYY-MM-DD): ", 1),
            ("2026-02-30\n2026-03-01\n", "Report date (YYYY-MM-DD): ", 2),
        ],
    ),
    (
        "input_table",
        [
            ("2\n", "Select a row (1-2): ", 1),
            ("1\n", "Choose a reviewer: ", 1),
        ],
    ),
];

pub(super) fn uses_fixture(name: &str, expected: &str) -> bool {
    !expected.starts_with("E_")
        && (matches!(
            name,
            "exit"
                | "acl_set"
                | "docker_build"
                | "docker_compose_down"
                | "docker_compose_ps"
                | "docker_compose_up"
                | "docker_logs"
                | "docker_rm"
                | "docker_run"
                | "entr_watch"
                | "gh_issue"
                | "gh_pr"
                | "gh_repo_cmd"
                | "glab_issue"
                | "glab_mr"
                | "helm_list"
                | "helm_install"
                | "helm_upgrade"
                | "helm_uninstall"
                | "helm_status"
                | "k8s_context"
                | "k8s_get"
                | "k8s_pods"
                | "k8s_services"
                | "k8s_configmaps"
                | "k8s_events"
                | "k8s_deployments"
                | "k8s_ingresses"
                | "k8s_logs"
                | "k8s_describe"
                | "k8s_apply"
                | "k8s_delete"
                | "k8s_exec"
                | "k8s_secrets"
                | "k8s_rollout_status"
                | "k8s_rollout_restart"
                | "k8s_scale"
                | "k8s_top_pods"
                | "nodemon_run"
                | "proc_kill"
                | "watchexec_run"
                // Run as root in the disposable distro by
                // tests/disposable_optional_examples.rs: they change the machine.
                | "monitor_tcpdump"
                | "monitor_perf_record"
                | "monitor_perf_stat"
                | "iperf3_client"
                | "iperf3_server"
                | "sudo_exec"
                | "ssh_exec"
                | "scp_download"
                | "scp_upload"
                | "ssh_copy_id"
                | "group_add"
                | "user_add"
                | "user_del"
                | "svc_create"
                | "fs_mount"
                | "fs_unmount"
                | "pkg_install"
                | "pkg_remove"
                | "pkg_add_source"
                | "pkg_upgrade"
                | "podman_build"
                | "podman_run"
                | "podman_ps"
                | "podman_logs"
                | "podman_rm"
                | "buildah_build"
                | "gdb_run"
                | "mtr_trace"
                | "asdf_install"
                | "asdf_list"
                | "act_run"
                | "trivy_scan"
                | "lazygit_open"
                // Run in Windows Sandbox by tests/sandbox_gui_examples.rs: they
                // show dialogs, move and click the mouse, capture the screen or
                // replace the clipboard.
                | "clipboard_set"
                | "gui_dialog_file_open"
                | "gui_dialog_file_save"
                | "gui_dialog_folder"
                | "gui_dialog_input"
                | "gui_dialog_message"
                | "gui_mouse_click"
                | "gui_mouse_double_click"
                | "gui_mouse_scroll"
                | "gui_notify"
                | "gui_screenshot"
                | "gui_screenshot_window"
        ) || STDIN_EXAMPLES.iter().any(|(builtin, _)| *builtin == name)
            || PROJECTS
                .iter()
                .chain(LOCAL_WORKSPACES)
                .chain(SYSTEM_WORKSPACES)
                .chain(ADMIN_WORKSPACES)
                .chain(STYLE_WORKSPACES)
                .chain(PACKAGE_WORKSPACES)
                .chain(DISCOVERY_WORKSPACES)
                .chain(PROJECT_TOOL_WORKSPACES)
                .any(|project| project.builtins.contains(&name)))
}

pub(super) fn needs_terminal(code: &str) -> bool {
    code.starts_with("# At a terminal,")
}

fn worked_examples(builtin: &str) -> impl Iterator<Item = (&'static str, &'static str)> {
    signature_of(builtin)
        .unwrap_or_else(|| panic!("unknown builtin {builtin}"))
        .examples
        .iter()
        .copied()
        .filter(|(code, expected)| !expected.starts_with("E_") && !needs_terminal(code))
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("optional-examples-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).expect("create workspace for the examples");
        Self(root)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn remove_env_prefixes(command: &mut Command, prefixes: &[&str]) {
    for (name, _) in std::env::vars_os() {
        let upper = name.to_string_lossy().to_ascii_uppercase();
        if prefixes.iter().any(|prefix| upper.starts_with(prefix)) {
            command.env_remove(name);
        }
    }
}

// Keep both setup and example commands pointed at the repository that this test
// created, even when the parent process inherits Git overrides.
fn isolated_git_env(command: &mut Command, cwd: &Path) {
    remove_env_prefixes(command, &["GIT_"]);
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
    run_fixture_command(git.current_dir(cwd), args)
}

fn run_fixture_command(command: &mut Command, args: &[&str]) -> bool {
    let program = command.get_program().to_string_lossy().into_owned();
    match command.args(args).output() {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => panic!("could not run {program} {args:?}: {err}"),
        Ok(out) => {
            assert!(
                out.status.success(),
                "{program} {args:?}: {}",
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

fn prepare_pre_commit_repository(cwd: &Path) -> bool {
    if !fixture_git(cwd, &["init", "--quiet", "--template="]) {
        eprintln!("pre-commit examples need git on PATH");
        return false;
    }
    assert!(fixture_git(
        cwd,
        &["add", "--", ".pre-commit-config.yaml", "published.txt"]
    ));
    assert!(fixture_git(
        cwd,
        &["commit", "--quiet", "-m", "Publish notes"]
    ));
    std::fs::write(cwd.join("draft.txt"), "Draft notes\n").unwrap();
    assert!(fixture_git(cwd, &["add", "--", "draft.txt"]));
    true
}

fn isolated_terraform_env(command: &mut Command, cwd: &Path) {
    remove_env_prefixes(command, &["TF_"]);
    command
        .env_remove("TERRAFORM_CONFIG")
        .env("TF_CLI_CONFIG_FILE", cwd.join("terraform.rc"))
        .env("TF_IN_AUTOMATION", "1")
        .env("CHECKPOINT_DISABLE", "1");
}

fn prepare_terraform_state(cwd: &Path) -> bool {
    // The nested configuration uses only Terraform's built-in terraform_data
    // resource, which keeps initialization and apply within this directory.
    let steps: &[&[&str]] = &[
        &["init", "-input=false", "-no-color"],
        &["apply", "-input=false", "-no-color", "-auto-approve"],
    ];
    for args in steps {
        let mut terraform = Command::new("terraform");
        isolated_terraform_env(&mut terraform, cwd);
        if !run_fixture_command(terraform.current_dir(cwd.join("infra")), args) {
            eprintln!("local state examples need terraform on PATH");
            return false;
        }
    }
    true
}

fn isolated_javascript_env(command: &mut Command, cwd: &Path) {
    remove_env_prefixes(command, &["NPM_CONFIG_", "BUN_"]);
    command
        .env("HOME", cwd)
        .env("USERPROFILE", cwd)
        .env("BUN_INSTALL_CACHE_DIR", cwd.join("bun-cache"))
        .env("npm_config_userconfig", cwd.join("npm-user.rc"))
        .env("npm_config_globalconfig", cwd.join("npm-global.rc"))
        .env("npm_config_ignore_scripts", "true")
        .env("npm_config_audit", "false");
}

fn prepare_package_archive(cwd: &Path) {
    let file = std::fs::File::create(cwd.join("example-extra-1.0.0.tgz")).unwrap();
    let gzip = flate2::write::GzEncoder::new(file, flate2::Compression::default());
    let mut archive = tar::Builder::new(gzip);
    archive
        .append_path_with_name(cwd.join("extra/package.json"), "package/package.json")
        .unwrap();
    archive.into_inner().unwrap().finish().unwrap();
}

fn prepare_yarn_scripts(shell: &Command, cwd: &Path) -> bool {
    let program = if cfg!(windows) { "yarn.cmd" } else { "yarn" };
    for directory in [cwd, &cwd.join("frontend")] {
        let mut yarn = Command::new(program);
        yarn.current_dir(directory);
        for (key, value) in shell.get_envs() {
            match value {
                Some(value) => yarn.env(key, value),
                None => yarn.env_remove(key),
            };
        }
        if !run_fixture_command(&mut yarn, &["install"]) {
            eprintln!("Yarn script examples need yarn on PATH");
            return false;
        }
    }
    true
}

fn isolated_python_env(command: &mut Command, cwd: &Path) {
    remove_env_prefixes(command, &["UV_", "PYTEST_"]);
    command
        .env_remove("VIRTUAL_ENV")
        .env_remove("CONDA_PREFIX")
        .env_remove("PYTHONPATH")
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
        .env("UV_CACHE_DIR", cwd.join("uv-cache"))
        .env("UV_OFFLINE", "1")
        .env("UV_PYTHON_DOWNLOADS", "never")
        .env("UV_NO_CONFIG", "1");
}

fn write_project_files(project: &Project, cwd: &Path) {
    std::fs::create_dir_all(cwd).expect("create a workspace for the examples");
    for (path, content) in project.files {
        let path = cwd.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }
}

#[test]
fn project_examples_produce_the_results_they_claim() {
    run_examples(PROJECTS, false);
}

#[test]
fn local_workspace_examples_produce_the_results_they_claim() {
    run_examples(LOCAL_WORKSPACES, true);
}

#[test]
fn system_workspace_examples_produce_the_results_they_claim() {
    run_examples(SYSTEM_WORKSPACES, true);
}

#[test]
fn administration_workspace_examples_produce_the_results_they_claim() {
    run_examples(ADMIN_WORKSPACES, true);
}

#[test]
fn style_workspace_examples_produce_the_results_they_claim() {
    run_examples(STYLE_WORKSPACES, true);
}

#[test]
fn package_workspace_examples_produce_the_results_they_claim() {
    run_examples(PACKAGE_WORKSPACES, true);
}

#[test]
fn discovery_workspace_examples_produce_the_results_they_claim() {
    run_examples(DISCOVERY_WORKSPACES, true);
}

#[test]
fn project_tool_examples_produce_the_results_they_claim() {
    run_examples(PROJECT_TOOL_WORKSPACES, true);
}

fn accept_example_peer(listener: TcpListener) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).unwrap();
                return stream;
            }
            Err(err) if err.kind() == ErrorKind::WouldBlock && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(err) => panic!("accept the example's local connection: {err}"),
        }
    }
}

fn tcp_example_peer(shell: &mut Command, peer_sends: bool) -> JoinHandle<()> {
    let listener = TcpListener::bind("127.0.0.1:0").expect("reserve a local TCP port");
    let address = listener.local_addr().unwrap();
    shell.env("IRONSHELL_EXAMPLE_TCP_PORT", address.port().to_string());
    let deadline = Instant::now() + Duration::from_secs(10);
    let retry = Duration::from_millis(10);
    let io_timeout = Some(Duration::from_secs(2));
    if peer_sends {
        thread::spawn(move || {
            let mut stream = accept_example_peer(listener);
            stream.set_write_timeout(io_timeout).unwrap();
            stream.write_all(b"A").unwrap();
        })
    } else {
        drop(listener);
        thread::spawn(move || loop {
            match TcpStream::connect_timeout(&address, Duration::from_millis(50)) {
                Ok(mut stream) => {
                    stream.set_read_timeout(io_timeout).unwrap();
                    let mut byte = [0];
                    stream.read_exact(&mut byte).unwrap();
                    assert_eq!(&byte, b"A");
                    break;
                }
                Err(_) if Instant::now() < deadline => thread::sleep(retry),
                Err(err) => panic!("connect to the example's local listener: {err}"),
            }
        })
    }
}

/// A client for an example that listens: it connects once the shell listens on
/// `IRONSHELL_EXAMPLE_TCP_PORT`, sends `payload` and closes the connection.
fn tcp_example_client(shell: &mut Command, payload: &'static [u8]) -> JoinHandle<()> {
    let listener = TcpListener::bind("127.0.0.1:0").expect("reserve a local TCP port");
    let address = listener.local_addr().unwrap();
    shell.env("IRONSHELL_EXAMPLE_TCP_PORT", address.port().to_string());
    drop(listener);
    let deadline = Instant::now() + Duration::from_secs(10);
    thread::spawn(move || loop {
        match TcpStream::connect_timeout(&address, Duration::from_millis(50)) {
            Ok(mut stream) => {
                stream
                    .set_write_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                // The listener may close once it has its bytes, before all of
                // ours are taken: that is the truncated case, not a failure.
                let _ = stream.write_all(payload);
                break;
            }
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            Err(err) => panic!("connect to the example's local listener: {err}"),
        }
    })
}

/// `screen.png`, 6x4 and white, holding the 2x2 `button.png` exactly at 3, 1
/// and as a copy whose every channel is 5 off at 0, 2.
fn write_find_image_fixture(dir: &Path) {
    let button = [[255, 0, 0], [0, 255, 0], [0, 0, 255], [0, 0, 0]];
    let near = |c: u8| if c == 255 { 250 } else { 5 };
    let mut screen = image::RgbaImage::from_pixel(6, 4, image::Rgba([255, 255, 255, 255]));
    let mut needle = image::RgbaImage::new(2, 2);
    for (i, [r, g, b]) in button.into_iter().enumerate() {
        let (x, y) = ((i % 2) as u32, (i / 2) as u32);
        needle.put_pixel(x, y, image::Rgba([r, g, b, 255]));
        screen.put_pixel(3 + x, 1 + y, image::Rgba([r, g, b, 255]));
        screen.put_pixel(x, 2 + y, image::Rgba([near(r), near(g), near(b), 255]));
    }
    screen
        .save(dir.join("screen.png"))
        .expect("write screen.png");
    needle
        .save(dir.join("button.png"))
        .expect("write button.png");
}

/// IronGate on loopback for `ai_local_generate`: it answers the health probe,
/// then one chat completion whose `max_tokens` must be `max_tokens`.
fn gate_example_peer(shell: &mut Command, max_tokens: u64) -> JoinHandle<()> {
    let listener = TcpListener::bind("127.0.0.1:0").expect("open the IronGate fixture");
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    shell
        .env("IRONGATE_URL", format!("{endpoint}/v1"))
        .env_remove("IRONGATE_API_KEY")
        .env_remove("IRONGATE_TOKEN")
        .env_remove("IRONGATE_MODEL")
        .env_remove("IRONSHELL_NET_ALLOW")
        .env_remove("IRONSHELL_POLICY");
    for proxy in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
        shell
            .env_remove(proxy)
            .env_remove(proxy.to_ascii_lowercase());
    }
    thread::spawn(move || loop {
        let mut stream = accept_example_peer(listener.try_clone().unwrap());
        let timeout = Some(Duration::from_secs(3));
        stream.set_read_timeout(timeout).unwrap();
        stream.set_write_timeout(timeout).unwrap();
        let mut reader = BufReader::new(&mut stream);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let request_line = line.clone();
        let mut length = 0;
        loop {
            line.clear();
            assert_ne!(reader.read_line(&mut line).unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            if let Some((name, value)) = line.split_once(':') {
                if name.eq_ignore_ascii_case("Content-Length") {
                    length = value.trim().parse().unwrap();
                }
            }
        }
        assert!(length <= 64 * 1024, "IronGate request length");
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        let (headers, response, done) = if request_line.starts_with("GET /health ") {
            (
                "",
                serde_json::json!({"providers": 1, "models": ["auto"]}),
                false,
            )
        } else {
            assert!(
                request_line.starts_with("POST /v1/chat/completions "),
                "{request_line}"
            );
            let request: Value = serde_json::from_slice(&body).expect("IronGate request JSON");
            assert_eq!(request["model"], "auto");
            assert_eq!(
                request["messages"],
                serde_json::json!([{"role": "user", "content": "Reply with the word ready."}])
            );
            assert_eq!(
                request["max_tokens"], max_tokens,
                "max_tokens sent to IronGate"
            );
            let reply = serde_json::json!({
                "choices": [{"message": {"content": "ready"}}],
                "usage": {"prompt_tokens": 6, "completion_tokens": 1},
            });
            ("x-irongate-target: ironworks-local\r\n", reply, true)
        };
        let response = response.to_string();
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{headers}Content-Length: {}\r\n\
             Connection: close\r\n\r\n{response}",
            response.len()
        )
        .unwrap();
        if done {
            break;
        }
    })
}

/// A package registry on loopback that answers as `infra/aws/lambda` does:
/// the package's detail lists every version with its digest (in text order,
/// so 1.9.0 before 1.10.0), and a version's `/download` is a JSON
/// `download_url` that the archive is then fetched from. It serves the three
/// requests of one install of `version` and checks each.
fn registry_example_peer(shell: &mut Command, cwd: &Path, version: &str) -> JoinHandle<()> {
    use sha2::Digest;
    let listener = TcpListener::bind("127.0.0.1:0").expect("open the registry fixture");
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    shell
        .env("IRONSHELL_REGISTRY_URL", &endpoint)
        .env("IRONSHELL_CACHE_HOME", cwd.join("cache"))
        .env_remove("IRONSHELL_REGISTRY_TOKEN")
        .env_remove("IRONSHELL_TOKEN")
        .env_remove("IRONSHELL_NET_ALLOW")
        .env_remove("IRONSHELL_POLICY");
    for proxy in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
        shell
            .env_remove(proxy)
            .env_remove(proxy.to_ascii_lowercase());
    }
    let archive = |v: &str| {
        let mut tar = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::default(),
        ));
        let body = format!("print(\"lint rules {v}\")\n");
        let mut header = tar::Header::new_gnu();
        header.set_size(body.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(&mut header, "main.ish", body.as_bytes())
            .unwrap();
        tar.into_inner().unwrap().finish().unwrap()
    };
    let versions = ["1.9.0", "1.10.0"].map(|v| {
        let bytes = archive(v);
        let digest = format!("{:x}", sha2::Sha256::digest(&bytes));
        (v, bytes, digest)
    });
    let detail = serde_json::json!({
        "registry": "ironshell",
        "name": "example-lint-rules",
        "description": "Lint rules for the examples",
        "authors": ["octo"],
        "keywords": ["lint"],
        "downloads": 3,
        "created_at": "2026-11-01T00:00:00Z",
        "updated_at": "2026-12-01T00:00:00Z",
        "versions": versions.iter().map(|(v, bytes, digest)| serde_json::json!({
            "version": v,
            "checksum": digest,
            "size": bytes.len(),
            "created_at": "2026-12-01T00:00:00Z",
            "download_url": null,
        })).collect::<Vec<_>>(),
    })
    .to_string();
    let (_, archive, _) = versions
        .into_iter()
        .find(|(v, _, _)| *v == version)
        .unwrap();
    let version = version.to_string();
    thread::spawn(move || {
        let api = "/ironshell/api/v1/packages/example-lint-rules";
        let blob = format!("/blobs/example-lint-rules-{version}.tar.gz");
        let link = serde_json::json!({"download_url": format!("{endpoint}{blob}")}).to_string();
        let answers: [(String, &str, Vec<u8>); 3] = [
            (api.to_string(), "application/json", detail.into_bytes()),
            (
                format!("{api}/{version}/download"),
                "application/json",
                link.into_bytes(),
            ),
            (blob, "application/gzip", archive),
        ];
        for (path, content_type, body) in answers {
            let mut stream = accept_example_peer(listener.try_clone().unwrap());
            let timeout = Some(Duration::from_secs(5));
            stream.set_read_timeout(timeout).unwrap();
            stream.set_write_timeout(timeout).unwrap();
            let mut reader = BufReader::new(&mut stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line, format!("GET {path} HTTP/1.1\r\n"), "registry request");
            loop {
                let mut header = String::new();
                assert_ne!(reader.read_line(&mut header).unwrap(), 0);
                assert!(
                    !header.to_ascii_lowercase().starts_with("authorization:"),
                    "no credential is sent to the registry: {header}"
                );
                if header == "\r\n" {
                    break;
                }
            }
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n",
                body.len()
            )
            .unwrap();
            stream.write_all(&body).unwrap();
        }
    })
}

fn model_example_peer(shell: &mut Command, agent_reply: bool) -> JoinHandle<()> {
    let listener = TcpListener::bind("127.0.0.1:0").expect("open the model fixture on loopback");
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    shell
        .env("IRONSHELL_AI", "openai_compat")
        .env("IRONSHELL_MODEL_URI", "compat:fixture")
        .env("IRONSHELL_AGENT_MODEL_URI", "compat:fixture")
        .env("IRONSHELL_RLM_MODEL_URI", "compat:fixture")
        .env("IRONSHELL_COMPAT_BASE", format!("{endpoint}/v1"))
        .env("IRONSHELL_COMPAT_MODEL", "fixture")
        .env("HTTP_PROXY", &endpoint)
        .env("HTTPS_PROXY", &endpoint)
        .env("ALL_PROXY", &endpoint)
        .env("NO_PROXY", "127.0.0.1")
        .env_remove("IRONSHELL_AI_ROUTER")
        .env_remove("IRONSHELL_NET_ALLOW")
        .env_remove("IRONSHELL_MAX_NET")
        .env_remove("IRONSHELL_POLICY");
    thread::spawn(move || {
        let mut stream = accept_example_peer(listener);
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut reader = BufReader::new(&mut stream);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(line.starts_with("POST /v1/chat/completions "), "{line}");
        let mut length = 0;
        loop {
            line.clear();
            assert_ne!(reader.read_line(&mut line).unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            if let Some((name, value)) = line.split_once(':') {
                if name.eq_ignore_ascii_case("Content-Length") {
                    length = value.trim().parse().unwrap();
                }
            }
        }
        assert!((1..=64 * 1024).contains(&length), "model request length");
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        let request: Value = serde_json::from_slice(&body).expect("model request JSON");
        assert_eq!(request["model"], "fixture");
        assert!(request["messages"].is_array());
        let reply = if agent_reply {
            r#"{"type":"final","output":"ready"}"#
        } else {
            "ready"
        };
        let response =
            serde_json::json!({"choices": [{"message": {"content": reply}}]}).to_string();
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{response}",
            response.len()
        )
        .unwrap();
    })
}

fn run_examples(projects: &[Project], fresh_workspace: bool) {
    let scratch = Scratch::new();

    for project in projects {
        let project_dir = scratch.0.join(project.name);
        if !fresh_workspace {
            write_project_files(project, &project_dir);
        }

        for builtin in project.builtins {
            let mut examples = worked_examples(builtin).peekable();
            assert!(
                examples.peek().is_some(),
                "{builtin} has no worked project examples"
            );
            for (index, (code, expected)) in examples.enumerate() {
                let cwd = if fresh_workspace {
                    let dir = project_dir.join(format!("{builtin}-{index}"));
                    write_project_files(project, &dir);
                    dir
                } else {
                    project_dir.clone()
                };
                let mut shell = example_shell(&cwd, code);
                if fresh_workspace {
                    shell.env("IRONSHELL_AUDIT_LOG", cwd.join("audit.jsonl"));
                    shell.env("IRONSHELL_DATA_HOME", cwd.join("data"));
                }
                match project.name {
                    "git" | "mcp_git" => {
                        if !prepare_git_repository(&cwd) {
                            continue;
                        }
                        isolated_git_env(&mut shell, &cwd);
                    }
                    "terraform" => {
                        if matches!(
                            *builtin,
                            "terraform_output" | "terraform_state" | "terraform_destroy"
                        ) && !prepare_terraform_state(&cwd)
                        {
                            continue;
                        }
                        isolated_terraform_env(&mut shell, &cwd);
                    }
                    "javascript" => isolated_javascript_env(&mut shell, &cwd),
                    "node-packages" => {
                        isolated_javascript_env(&mut shell, &cwd);
                        remove_env_prefixes(&mut shell, &["PNPM_", "YARN_"]);
                        shell
                            .env_remove("NODE_OPTIONS")
                            .env_remove("NODE_PATH")
                            .env("npm_config_registry", "http://127.0.0.1:1")
                            .env("npm_config_store_dir", cwd.join("pnpm-store"))
                            .env("YARN_CACHE_FOLDER", cwd.join("yarn-cache"))
                            .env("YARN_GLOBAL_FOLDER", cwd.join("yarn-global"));
                        if builtin.starts_with("yarn_") {
                            // Classic reads .yarnrc, and modern Yarn reads .yarnrc.yml.
                            std::fs::write(cwd.join(".yarnrc"), "registry http://127.0.0.1:1\n")
                                .unwrap();
                            std::fs::write(
                                cwd.join(".yarnrc.yml"),
                                "enableNetwork: false\nenableScripts: false\nenableImmutableInstalls: false\nnodeLinker: node-modules\n",
                            )
                            .unwrap();
                            std::fs::write(cwd.join("frontend/yarn.lock"), "").unwrap();
                        }
                        if *builtin == "yarn_run" && !prepare_yarn_scripts(&shell, &cwd) {
                            continue;
                        }
                        if matches!(*builtin, "pnpm_install" | "yarn_install") {
                            prepare_package_archive(&cwd);
                        }
                    }
                    "pre-commit" => {
                        if !prepare_pre_commit_repository(&cwd) {
                            continue;
                        }
                        isolated_git_env(&mut shell, &cwd);
                        shell.env("PRE_COMMIT_HOME", cwd.join("pre-commit-cache"));
                    }
                    "make" => {
                        for var in ["MAKEFLAGS", "MFLAGS", "MAKEFILES", "GNUMAKEFLAGS"] {
                            shell.env_remove(var);
                        }
                    }
                    "ansible" => {
                        remove_env_prefixes(&mut shell, &["ANSIBLE_"]);
                        shell
                            .env("ANSIBLE_CONFIG", cwd.join("ansible.cfg"))
                            .env("ANSIBLE_HOME", cwd.join("ansible-home"))
                            .env("ANSIBLE_NOCOLOR", "1")
                            .env_remove("PYTHONHOME")
                            .env_remove("PYTHONPATH")
                            .env_remove("IRONSHELL_NET_ALLOW");
                    }
                    "direnv" => {
                        remove_env_prefixes(&mut shell, &["DIRENV_"]);
                        shell
                            .env("XDG_CONFIG_HOME", cwd.join("direnv-config"))
                            .env("XDG_DATA_HOME", cwd.join("direnv-data"));
                    }
                    "acl" => {
                        shell.env_remove("IRONSHELL_POLICY");
                    }
                    "python" | "uv" => isolated_python_env(&mut shell, &cwd),
                    "python-style" => {
                        isolated_python_env(&mut shell, &cwd);
                        shell
                            .env_remove("MYPYPATH")
                            .env("MYPY_CACHE_DIR", cwd.join("mypy-cache"))
                            .env("RUFF_CACHE_DIR", cwd.join("ruff-cache"))
                            .env("BLACK_CACHE_DIR", cwd.join("black-cache"));
                    }
                    "javascript-style" => {
                        isolated_javascript_env(&mut shell, &cwd);
                        shell
                            .env_remove("NODE_OPTIONS")
                            .env_remove("NODE_PATH")
                            .env("ESLINT_USE_FLAT_CONFIG", "true");
                    }
                    "ssh" => {
                        std::fs::create_dir(cwd.join(".ssh")).unwrap();
                        shell.env("HOME", &cwd);
                    }
                    "platform" | "age" => {
                        shell.env("HOME", &cwd).env("USERPROFILE", &cwd);
                    }
                    "just" => remove_env_prefixes(&mut shell, &["JUST_"]),
                    "poetry" => {
                        isolated_python_env(&mut shell, &cwd);
                        remove_env_prefixes(&mut shell, &["POETRY_", "VIRTUALENV_", "PIP_"]);
                        shell
                            .env("POETRY_CONFIG_DIR", cwd.join("poetry-config"))
                            .env("POETRY_CACHE_DIR", cwd.join("poetry-cache"))
                            .env("POETRY_DATA_DIR", cwd.join("poetry-data"))
                            .env("POETRY_VIRTUALENVS_IN_PROJECT", "true")
                            .env("VIRTUALENV_OVERRIDE_APP_DATA", cwd.join("virtualenv-cache"))
                            .env("VIRTUALENV_NO_PERIODIC_UPDATE", "true");
                    }
                    "hadolint" => {
                        remove_env_prefixes(&mut shell, &["HADOLINT_"]);
                        shell
                            .env("HOME", &cwd)
                            .env("USERPROFILE", &cwd)
                            .env("XDG_CONFIG_HOME", cwd.join("config"));
                    }
                    "image-match" => write_find_image_fixture(&cwd),
                    "marketplace" => {
                        // Every proxy names a closed loopback port, so the
                        // registry is unreachable and the local catalogue answers.
                        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
                        let proxy = format!("http://{}", closed.local_addr().unwrap());
                        drop(closed);
                        for name in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
                            shell
                                .env(name, &proxy)
                                .env(name.to_ascii_lowercase(), &proxy);
                        }
                        shell
                            .env_remove("NO_PROXY")
                            .env_remove("no_proxy")
                            .env_remove("IRONSHELL_REGISTRY_TOKEN")
                            .env_remove("IRONSHELL_TOKEN")
                            .env("LOCALAPPDATA", cwd.join("app-data"))
                            .env("XDG_CACHE_HOME", cwd.join("cache"));
                    }
                    "file-discovery" => {
                        remove_env_prefixes(&mut shell, &["_ZO_", "EZA_"]);
                        // rga 0.10 finds no home directory at all when
                        // USERPROFILE is not the account's own profile, and
                        // panics before searching. Plain text is searched
                        // without its cache, so it keeps the real profile.
                        if *builtin != "rga_search" {
                            shell.env("USERPROFILE", &cwd);
                        } else {
                            // The audit entry records the pattern, so a log in
                            // the searched folder would be a match of its own.
                            shell.env("IRONSHELL_AUDIT_LOG", cwd.with_extension("audit.jsonl"));
                        }
                        shell
                            .env("HOME", &cwd)
                            .env("APPDATA", cwd.join("app-data"))
                            .env("LOCALAPPDATA", cwd.join("app-data"))
                            .env("XDG_CONFIG_HOME", cwd.join("config"))
                            .env("XDG_CACHE_HOME", cwd.join("cache"))
                            .env("_ZO_DATA_DIR", cwd.join("zoxide-db"))
                            .env_remove("CLICOLOR_FORCE")
                            .env("NO_COLOR", "1");
                    }
                    "identity" => {
                        shell
                            .env_remove("IRONSHELL_POLICY")
                            .env_remove("IRONSHELL_RBAC_CONFIG")
                            .env_remove("IRONSHELL_PRINCIPAL");
                    }
                    "repl" => {
                        shell
                            .env("IRONSHELL_MODE", "agent")
                            .env("IRONSHELL_NET_ALLOW", "127.0.0.1")
                            .env_remove("IRONSHELL_POLICY");
                    }
                    "network" => {
                        shell
                            .env("IRONSHELL_NET_ALLOW", "127.0.0.1")
                            .env_remove("IRONSHELL_POLICY")
                            .env_remove("IRONSHELL_TEST_ALLOW_LOOPBACK");
                    }
                    _ => {}
                }
                let tcp_peer = match *builtin {
                    "net_connect" => Some(tcp_example_peer(&mut shell, true)),
                    "net_listen" => Some(tcp_example_peer(&mut shell, false)),
                    "nc_listen" => Some(tcp_example_client(&mut shell, b"hello")),
                    "marketplace_install" => {
                        let version = if code.contains(r#""1.9.0""#) {
                            "1.9.0"
                        } else {
                            "1.10.0"
                        };
                        Some(registry_example_peer(&mut shell, &cwd, version))
                    }
                    "ai_local_generate" => {
                        let max_tokens = if code.contains("{max_tokens: 16}") {
                            16
                        } else {
                            2048
                        };
                        Some(gate_example_peer(&mut shell, max_tokens))
                    }
                    name if project.name == "model" => {
                        Some(model_example_peer(&mut shell, name != "ai"))
                    }
                    _ => None,
                };
                let scan_listener = matches!(*builtin, "net_scan" | "nmap_scan").then(|| {
                    let listener = TcpListener::bind("127.0.0.1:0").expect("open a local TCP port");
                    shell.env(
                        "IRONSHELL_EXAMPLE_TCP_PORT",
                        listener.local_addr().unwrap().port().to_string(),
                    );
                    listener
                });
                let out = shell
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
                drop(scan_listener);

                let stderr = String::from_utf8_lossy(&out.stderr);
                if !out.status.success()
                    // The JSON error is not always the last line: a redaction
                    // note can follow it.
                    && stderr
                        .lines()
                        .rev()
                        .find_map(|line| serde_json::from_str::<Value>(line).ok())
                        .is_some_and(|error| error["error"]["code"] == "E_TOOL_MISSING")
                {
                    eprintln!("{builtin} example: {stderr}");
                    continue;
                }
                assert_example_result(builtin, code, expected, &out);
                if let Some(peer) = tcp_peer {
                    peer.join().expect("finish the example's local TCP peer");
                }
            }
        }
    }
}

fn example_shell(cwd: &Path, code: &str) -> Command {
    let mut shell = Command::new(env!("CARGO_BIN_EXE_ish"));
    shell
        .current_dir(cwd)
        .args(["--deterministic", "--workspace"])
        .arg(cwd)
        .args(["-c", code])
        .env_remove("IRONSHELL_MODE")
        .env_remove("IRONSHELL_AGENT")
        .env("IRONSHELL_SESSION_DIR", cwd.join("session"));
    shell
}

fn assert_example_result(builtin: &str, code: &str, expected: &str, out: &Output) {
    assert!(
        out.status.success(),
        "{builtin}: {code}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let actual: Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|err| panic!("{builtin}: {code}\ninvalid JSON result: {err}"));
    let expected =
        serde_json::from_str::<Value>(expected).unwrap_or_else(|_| Value::String(expected.into()));
    assert_eq!(actual, expected, "{builtin}: {code}");
}

#[cfg(any(windows, unix))]
#[test]
#[ignore = "requires a terminal and the documented sample input"]
fn terminal_examples_produce_the_results_they_claim() {
    use std::io::IsTerminal;

    const CASE_ENV: &str = "IRONSHELL_TEST_TERMINAL_EXAMPLE";
    const TEST: &str =
        "optional_example_projects::terminal_examples_produce_the_results_they_claim";

    assert!(
        std::io::stdin().is_terminal()
            && std::io::stdout().is_terminal()
            && std::io::stderr().is_terminal(),
        "run this test in a terminal with --nocapture"
    );
    let examples: Vec<_> = [
        "input_read_char",
        "input_editor",
        "rbac_register",
        "rbac_login",
        "secret_read",
    ]
    .into_iter()
    .flat_map(|builtin| {
        signature_of(builtin)
            .unwrap()
            .examples
            .iter()
            .copied()
            .filter(|(code, _)| needs_terminal(code))
            .map(move |(code, expected)| (builtin, code, expected))
    })
    .collect();
    assert!(
        !examples.is_empty(),
        "declare at least one terminal example"
    );
    if let Ok(case) = std::env::var(CASE_ENV) {
        let index: usize = case.parse().expect("terminal example index");
        let (builtin, code, expected) = examples[index];
        let statements = ironshell::parser::parse_program(code).unwrap();
        let actual = ironshell::eval::eval_program(&statements, &mut ironshell::env::Env::new())
            .unwrap_or_else(|error| panic!("{builtin}: {error}"));
        let expected = expected
            .parse()
            .map(ironshell::value::Value::Bool)
            .unwrap_or_else(|_| ironshell::value::Value::Str(expected.into()));
        assert_eq!(actual, expected, "{builtin}: {code}");
        return;
    }

    let scratch = Scratch::new();
    let cwd = &scratch.0;
    let editor = if cfg!(windows) {
        let path = cwd.join("append-ready.cmd");
        std::fs::write(&path, "@echo off\r\necho ready>>\"%~1\"\r\n").unwrap();
        path
    } else {
        let path = cwd.join("append-ready");
        std::fs::write(&path, "#!/bin/sh\nprintf 'ready\\n' >> \"$1\"\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        path
    };
    eprintln!("The fixture editor appends ready and closes automatically.");
    let exe = std::env::current_exe().unwrap();
    for (index, (builtin, code, _)) in examples.into_iter().enumerate() {
        if builtin != "input_editor" {
            eprintln!("{}", code.lines().next().unwrap().trim_start_matches("# "));
        }
        // Each subprocess starts with its own principal and terminal state.
        let mut child = Command::new(&exe)
            .current_dir(cwd)
            .args(["--ignored", "--exact", TEST, "--nocapture"])
            .env(CASE_ENV, index.to_string())
            .env("EDITOR", &editor)
            .env("TEMP", cwd)
            .env("TMP", cwd)
            .env("TMPDIR", cwd)
            .env("IRONSHELL_WORKSPACE", cwd)
            .env("IRONSHELL_SESSION_DIR", cwd.join("session"))
            .env("IRONSHELL_AUDIT_LOG", cwd.join("audit.jsonl"))
            .env("IRONSHELL_DATA_HOME", cwd.join("data"))
            .env_remove("IRONSHELL_MODE")
            .env_remove("IRONSHELL_AGENT")
            .env_remove("IRONSHELL_POLICY")
            .env_remove("IRONSHELL_RBAC_CONFIG")
            .env_remove("IRONSHELL_PRINCIPAL")
            .spawn()
            .expect("start the terminal example");
        let deadline = Instant::now() + Duration::from_secs(60);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("{builtin} example timed out");
            }
            thread::sleep(Duration::from_millis(20));
        };
        assert!(status.success(), "{builtin}: {code}");
    }
}

#[test]
fn stdin_examples_produce_the_results_they_claim() {
    let scratch = Scratch::new();
    for (builtin, inputs) in STDIN_EXAMPLES {
        let examples: Vec<_> = worked_examples(builtin).collect();
        assert_eq!(examples.len(), inputs.len(), "{builtin} fixture count");
        for (index, ((code, expected), (answers, prompt, prompt_count))) in
            examples.into_iter().zip(inputs).enumerate()
        {
            let cwd = scratch.0.join(format!("{builtin}-{index}"));
            std::fs::create_dir(&cwd).unwrap();
            let stdin = cwd.join("stdin.txt");
            std::fs::write(&stdin, answers).unwrap();
            // The input file has finite replies, so the child sees EOF after
            // the last one even if it unexpectedly asks another question.
            let out = example_shell(&cwd, code)
                .stdin(Stdio::from(std::fs::File::open(&stdin).unwrap()))
                .output()
                .expect("run stdin example through ish");

            assert_example_result(builtin, code, expected, &out);
            let stderr = String::from_utf8_lossy(&out.stderr);
            if prompt.is_empty() {
                assert_eq!(stderr, "", "{builtin}: {code}");
            } else {
                assert_eq!(
                    stderr.matches(prompt).count(),
                    *prompt_count,
                    "{builtin}: {code}\nstderr: {stderr}"
                );
            }
        }
    }
}

#[test]
fn exit_examples_set_the_child_status_they_claim() {
    let scratch = Scratch::new();
    for (code, expected) in worked_examples("exit") {
        let status: i32 = expected
            .strip_prefix("exit status ")
            .expect("exit example must describe its process status")
            .parse()
            .unwrap();
        let out = example_shell(&scratch.0, code)
            .output()
            .expect("run exit example through ish");
        assert_eq!(
            out.status.code(),
            Some(status),
            "{code}\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stdout.is_empty(), "{code} printed a value");
    }
}
