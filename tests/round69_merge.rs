//! Round 69 merge: an `ish -b` program that the approval gate or the steering
//! rule refuses never runs and its redirections are never opened, so the
//! refusal is the shell's message and goes to the standard error the command
//! had before its redirections. Sent to the command's own `2>` file, which is
//! not created until approval, the approval request and its token were lost.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn dirs(tag: &str) -> (PathBuf, PathBuf) {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("round69_merge")
        .join(format!("{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("ws")).unwrap();
    std::fs::create_dir_all(root.join("session")).unwrap();
    (root.join("ws"), root.join("session"))
}

fn agent_b(ws: &Path, session: &Path, script: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ish"))
        .args(["--timeout", "60", "-b", "-c", script])
        .current_dir(ws)
        .env("NO_COLOR", "1")
        .env("IRONSHELL_SESSION_DIR", session)
        .env("IRONSHELL_MODE", "agent")
        .env("IRONSHELL_WORKSPACE", ws)
        .env_remove("IRONSHELL_APPROVE")
        .env_remove("IRONSHELL_APPROVE_ALL")
        .env_remove("IRONSHELL_ALLOW_SH")
        .env_remove("IRONSHELL_POLICY")
        .output()
        .expect("run ish")
}

#[test]
fn a_refused_program_reports_to_the_agent_whatever_its_stderr_redirection() {
    let (ws, session) = dirs("gate");
    std::fs::write(ws.join("g"), "old\n").unwrap();
    for (script, code, status) in [
        ("env printf x 2> f", "E_NEEDS_APPROVAL", 75),
        ("env printf x 2> g", "E_NEEDS_APPROVAL", 75),
        ("env printf x > h 2>&1", "E_NEEDS_APPROVAL", 75),
        ("env printf x 2>/dev/null", "E_NEEDS_APPROVAL", 75),
        ("env printf x 2>> g", "E_NEEDS_APPROVAL", 75),
        ("env HOME=/x printf y 2> m", "E_POLICY_DENY", 77),
        ("env -S 'PGHOST=h printf y' 2> m", "E_POLICY_DENY", 77),
    ] {
        let out = agent_b(&ws, &session, script);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(status), "{script}: {err}");
        assert!(err.contains(code), "{script}: stderr was {err:?}");
        if code == "E_NEEDS_APPROVAL" {
            assert!(err.contains("apv_"), "{script}: no token in {err:?}");
        }
    }
    // Nothing was created or changed: the program never ran.
    for name in ["f", "h", "m"] {
        assert!(!ws.join(name).exists(), "{name} was created");
    }
    assert_eq!(std::fs::read_to_string(ws.join("g")).unwrap(), "old\n");
}
