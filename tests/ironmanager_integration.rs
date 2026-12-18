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
