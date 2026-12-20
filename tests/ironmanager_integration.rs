//! Integration and safety-invariant tests for IronManager in IronShell.

use std::path::PathBuf;
use std::process::Command;

use ironshell::agent_api::ontology_describe_json;
use ironshell::builtins::call;
use ironshell::ironmanager::{validate_generic_op, FORBIDDEN_GENERIC_OPS};
use ironshell::modules::env_with_modules;
use ironshell::safety::{effect_of, Effect};
use ironshell::value::Value;

const ISH: &str = env!("CARGO_BIN_EXE_ish");

#[test]
fn ironmanager_effects_enforce_read_exec_and_privileged_tiers() {
    for ro in [
        "im_board",
        "im_status",
        "im_events",
        "im_introspect",
        "im_verify",
        "im_settings",
        "im_brief",
        "im_review",
        "im_transcript",
        "im_provider_list",
        "im_lease_list",
        "im_rank",
        "im_compare",
        "im_irongate_catalog",
        "im_memory_recall",
        "im_director_status",
    ] {
        assert_eq!(effect_of(ro), Effect::ReadLocal, "{ro} must be ReadLocal");
    }
    for ex in [
        "im_init",
        "im_plan",
        "im_hire",
        "im_launch",
        "im_run",
        "im_serve_stop",
        "im_steer",
        "im_report",
        "im_judge",
        "im_propose",
        "im_suggest",
        "im_calibrate",
        "im_sweep",
        "im_export",
        "im_provider_add",
        "im_provider_remove",
        "im_probe",
        "im_lease_block",
        "im_lease_unblock",
        "im_benchmarks_import",
        "im_irongate_charge",
        "im_memory_sync",
        "im_memory_remember",
        "im_found",
        "im_delegate",
        "im_reclaim",
        "im_director_steer",
        "im_bridge_sync",
        "im_call",
    ] {
        assert_eq!(effect_of(ex), Effect::Exec, "{ex} must be Exec");
    }
    for priv_op in ["im_approve", "im_deny", "im_resolve", "im_report_done"] {
        assert_eq!(
            effect_of(priv_op),
            Effect::Privileged,
            "{priv_op} must be Privileged"
        );
    }
}

#[test]
fn im_call_refuses_person_decisions_and_daemons() {
    let mut env = env_with_modules();
    for blocked in FORBIDDEN_GENERIC_OPS {
        let err = call("im_call", vec![Value::Str((*blocked).into())], &mut env)
            .expect_err(&format!("{blocked} must be refused"));
        assert!(
            err.to_string().contains("E_POLICY_DENY"),
            "{blocked} refusal must be E_POLICY_DENY: {err}"
        );
    }
    assert!(validate_generic_op("im_call", "serve", &[]).is_err());
    assert!(validate_generic_op("im_call", "serve", &["--stop".into()]).is_ok());
    assert!(validate_generic_op("im_call", "report", &["--done".into()]).is_err());
    assert!(validate_generic_op("im_call", "board", &["--watch".into()]).is_err());
    assert!(validate_generic_op("im_call", "events", &["--follow".into()]).is_err());
}

#[test]
fn ontology_describes_ironmanager_category_and_im_module() {
    let cat = ontology_describe_json("IronManager");
    let listed = cat["builtins"]
        .as_array()
        .expect("IronManager category builtins");
    assert_eq!(listed.len(), 49, "expected all 49 IronManager builtins");

    let mod_info = ontology_describe_json("im");
    let members = mod_info["members"].as_array().expect("im module members");
    assert_eq!(members.len(), 49, "expected all 49 im.* module members");
}

#[test]
fn human_only_decisions_fail_closed_in_agent_mode_even_under_permissive_policy() {
    let root = std::env::temp_dir().join(format!("ish_im_agent_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&root);

    for code in [
        r#"im.approve({seq: 1})"#,
        r#"im.deny({seq: 1, reason: "no"})"#,
        r#"im.resolve({seq: 1, decision: "accept"})"#,
        r#"im.report_done({worker: "alice", message: "done"})"#,
        r#"im.call("approve", ["--approval", "1"])"#,
    ] {
        let out = Command::new(ISH)
            .args(["-c", code])
            .current_dir(&root)
            .env("IRONSHELL_MODE", "agent")
            .env("IRONSHELL_POLICY", "permissive")
            .output()
            .expect("spawn ish");
        assert!(
            !out.status.success(),
            "{code} must fail in agent mode even under permissive policy"
        );
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            text.contains("E_POLICY_DENY"),
            "{code} must fail with E_POLICY_DENY, got: {text}"
        );
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn agent_mode_jails_explicit_state_directory_to_workspace() {
    let root = std::env::temp_dir().join(format!("ish_im_jail_{}", std::process::id()));
    let ws = root.join("workspace");
    let outside = root.join("outside_state");
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&ws).expect("create workspace");
    std::fs::create_dir_all(&outside).expect("create outside dir");

    let code = format!(r#"im.board({:?})"#, outside.to_string_lossy());
    let out = Command::new(ISH)
        .args(["-c", &code])
        .current_dir(&ws)
        .env("IRONSHELL_MODE", "agent")
        .env_remove("IRONSHELL_WORKSPACE")
        .output()
        .expect("spawn ish");
    assert!(!out.status.success(), "outside state must be refused");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        text.contains("E_OUTSIDE_WORKSPACE"),
        "expected E_OUTSIDE_WORKSPACE, got: {text}"
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn live_ironmanager_round_trip_when_binary_is_present() {
    let bin = match std::env::var("IRONMANAGER").ok().map(PathBuf::from) {
        Some(p) if p.is_file() => p,
        _ => return,
    };

    let root = std::env::temp_dir().join(format!("ish_im_live_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let repo = root.join("repo");
    let state = root.join("state");
    std::fs::create_dir_all(&repo).expect("create repo");
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .arg(&repo)
            .status()
            .expect("git init")
            .success(),
        "git init succeeded"
    );

    let script = format!(
        r#"
let info = im.introspect()
let st = {state:?}
let rp = {repo:?}
let init_res = im.init({{manager: "ish-lead", goal: "test integration", budget_usd: 15, root: rp, checks: ["ok=echo ok"], state: st}})
let plan_res = im.plan({{tasks: [{{id: "t1", title: "First task", detail: "do it"}}], state: st}})
let b = im.board(st)
let v = im.verify(st)
let ready_count = b.cards | where(fn(c) => c.phase == "ready") | len
let ev = im.events(st)
let s = im.call("status", [], st)
{{
    ops: info.operations | len,
    contract: b.contract,
    manager: b.manager,
    ready: ready_count,
    intact: v.intact,
    events_len: ev | len,
    status_goal: s.goal
}} | to_json
"#,
        state = state.to_string_lossy(),
        repo = repo.to_string_lossy(),
    );

    let out = Command::new(ISH)
        .args(["-c", &script])
        .current_dir(&root)
        .env("IRONMANAGER", &bin)
        .env_remove("IRONSHELL_MODE")
        .env_remove("IRONSHELL_AGENT")
        .output()
        .expect("spawn ish");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "live ish script failed:\nstdout: {stdout}\nstderr: {stderr}"
    );
    let parsed: serde_json::Value =
        serde_json::from_str(stdout.trim()).expect("valid JSON from ish script");
    assert_eq!(parsed["contract"], "ironmanager.board/1");
    assert_eq!(parsed["manager"], "ish-lead");
    assert_eq!(parsed["ready"], 1);
    assert_eq!(parsed["intact"], true);
    assert_eq!(parsed["status_goal"], "test integration");
    assert!(parsed["ops"].as_u64().unwrap_or(0) >= 50);
    assert!(parsed["events_len"].as_u64().unwrap_or(0) >= 2);

    let _ = std::fs::remove_dir_all(&root);
}

/// Round 117: the words a builtin hands to IronManager are judged before it
/// runs. `--state` is a global clap option whose last value wins, so one in
/// `extra` or `im_call`'s args replaced the jailed state; the read-only
/// builtins run with no approval, so their `extra` reached any option, and
/// the files IronManager reads for them (`--config`, `--evidence`, `--store`,
/// a `--run` state folder) were not judged at all.
#[test]
fn ironmanager_arguments_are_judged_before_ironmanager_runs() {
    let root = std::env::temp_dir().join(format!("ish_im_args_{}", std::process::id()));
    let ws = root.join("workspace");
    let outside = root.join("outside");
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&ws).expect("create workspace");
    std::fs::create_dir_all(&outside).expect("create outside dir");
    std::fs::create_dir_all(root.join("session")).expect("create session dir");
    let outside_file = outside.join("gw.toml");
    std::fs::write(&outside_file, "a = 1\n").expect("outside file");
    std::fs::write(ws.join("gw.toml"), "a = 1\n").expect("inside file");
    let key = format!(
        "{}{}\n{}\n{}{}\n",
        "-----BEGIN ",
        "PRIVATE KEY-----",
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7",
        "-----END ",
        "PRIVATE KEY-----"
    );
    std::fs::write(ws.join("gw-key.toml"), key).expect("key file");
    let missing_bin = root.join("no-such-ironmanager");

    let run = |agent: bool, code: &str| -> String {
        let mut cmd = Command::new(ISH);
        cmd.args(["-c", code])
            .current_dir(&ws)
            .env("IRONMANAGER", &missing_bin)
            .env("IRONSHELL_SESSION_DIR", root.join("session"))
            .env_remove("IRONSHELL_APPROVE")
            .env_remove("IRONSHELL_APPROVE_ALL")
            .env_remove("IRONSHELL_POLICY")
            .env_remove("IRONSHELL_SECRETS")
            .env_remove("RODEO_IRONMANAGER_STATE")
            .env_remove("IRONMANAGER_STATE");
        if agent {
            cmd.env("IRONSHELL_MODE", "agent")
                .env("IRONSHELL_WORKSPACE", &ws);
        } else {
            cmd.env_remove("IRONSHELL_MODE")
                .env_remove("IRONSHELL_WORKSPACE");
        }
        let out = cmd.output().expect("spawn ish");
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    };
    let out_s = outside.to_string_lossy().replace('\\', "/");
    let out_f = outside_file.to_string_lossy().replace('\\', "/");
    let cases: Vec<(bool, String, &str)> = vec![
        // A second --state, in every mode and on every surface.
        (
            false,
            format!(r#"im_call("status", ["--state", "{out_s}"])"#),
            "E_POLICY_DENY",
        ),
        (
            false,
            format!(r#"im_call("status", ["--state={out_s}"])"#),
            "E_POLICY_DENY",
        ),
        (
            true,
            format!(r#"im_rank({{extra: ["--state", "{out_s}"]}})"#),
            "E_POLICY_DENY",
        ),
        // An option the read-only command does not take.
        (
            true,
            r#"im_rank({extra: ["--config", "gw.toml"]})"#.to_string(),
            "E_POLICY_DENY",
        ),
        // Files IronManager would read, outside the workspace.
        (
            true,
            format!(r#"im_irongate_catalog({{extra: ["--config", "{out_f}"]}})"#),
            "E_OUTSIDE_WORKSPACE",
        ),
        (
            true,
            format!(r#"im_irongate_catalog({{extra: ["--config={out_f}"]}})"#),
            "E_OUTSIDE_WORKSPACE",
        ),
        (
            true,
            format!(r#"im_rank({{extra: ["--evidence", "{out_f}"]}})"#),
            "E_OUTSIDE_WORKSPACE",
        ),
        (
            true,
            format!(r#"im_compare({{states: ["a={out_s}"]}})"#),
            "E_OUTSIDE_WORKSPACE",
        ),
        (
            true,
            format!(r#"im_memory_recall({{store: "{out_f}"}})"#),
            "E_OUTSIDE_WORKSPACE",
        ),
        // A private key inside the workspace.
        (
            true,
            r#"im_irongate_catalog({extra: ["--config", "gw-key.toml"]})"#.to_string(),
            "E_POLICY_DENY",
        ),
        // `transcript` reads a session: a file is judged as `cat` judges it,
        // and an id is looked up under Claude Code's projects folder, which is
        // outside the workspace (round 118).
        (
            true,
            format!(r#"im_transcript({{session: "{out_f}"}})"#),
            "E_OUTSIDE_WORKSPACE",
        ),
        (
            true,
            r#"im_transcript({session: "0b7c-session-id"})"#.to_string(),
            "E_OUTSIDE_WORKSPACE",
        ),
        (
            true,
            r#"im_transcript({session: "gw-key.toml"})"#.to_string(),
            "E_POLICY_DENY",
        ),
        (
            true,
            r#"im_transcript({session: "gw.toml"})"#.to_string(),
            "E_TOOL_MISSING",
        ),
        (
            false,
            r#"im_transcript({session: "0b7c-session-id"})"#.to_string(),
            "E_TOOL_MISSING",
        ),
        // The folder of the manager `delegate` funds is judged as `state` is.
        (
            true,
            format!(r#"im_delegate({{budget_usd: 1, manager: "m", manager_state: "{out_s}"}})"#),
            "E_OUTSIDE_WORKSPACE",
        ),
        // Refused before a token is asked for, and `--explain` agrees
        // (round 118).
        (
            true,
            r#"im_call("report", ["--worker=w", "--done"])"#.to_string(),
            "E_POLICY_DENY",
        ),
        (
            true,
            format!(
                r#"explain_effects("im_init({{manager: \"m\", goal: \"g\", budget_usd: 1, state: \"{out_s}\"}})").decision"#
            ),
            "deny",
        ),
        (
            true,
            r#"explain_effects("im_call(\"approve\", [])").decision"#.to_string(),
            "deny",
        ),
        // `rank` has no objective.
        (
            false,
            r#"im_rank({objective: "maximize utility"})"#.to_string(),
            "E_BAD_ARG",
        ),
        // Allowed words pass the checks and reach the (missing) program.
        (
            true,
            r#"im_irongate_catalog({extra: ["--config", "gw.toml", "--toml", "--skill=-x"]})"#
                .to_string(),
            "E_TOOL_MISSING",
        ),
        (
            true,
            r#"im_rank({skill: "-leading-dash", extra: ["--explore"]})"#.to_string(),
            "E_TOOL_MISSING",
        ),
    ];
    let mut bad = Vec::new();
    for (agent, code, want) in &cases {
        let text = run(*agent, code);
        if !text.contains(want) {
            bad.push(format!("{code} (agent={agent}): want {want}, got: {text}"));
        }
    }
    let _ = std::fs::remove_dir_all(&root);
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}
