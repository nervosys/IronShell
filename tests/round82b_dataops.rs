//! Round 82b: Data & Ops fixes (M1, M2, L1, L2).
//!
//! - M1: `config_edit` returns `E_BAD_STATE` (exit 76) with a clear message and
//!   never self-contradictory `E_NOT_FOUND` ("did you mean <same key>") when a
//!   key exists in the document inside a YAML flow collection, TOML inline
//!   table, TOML table header, or YAML merge/alias. JSON array-object editing
//!   and diagnostics stay intact.
//! - M2: `did you mean:` hints across the CLI evaluator, `help()`, module
//!   member suggestions, and the Agent HTTP API include discoverable
//!   `FALLBACK_BUILTINS` (`from_json`, `to_json`, `from_yaml`, `to_yaml`,
//!   `from_csv`, `to_csv`, `open`, `group_by`, `select`, `journal`, `sql_value`,
//!   etc.) without duplicates, hyphenated aliases, or retired builtins.
//! - L1: `config_edit` validates TOML/YAML/JSON syntax up front so unparseable
//!   files consistently return `E_BAD_VALUE` without writing anything, while
//!   valid multi-document YAML keeps `E_BAD_STATE`.
//! - L2: `help("from_yaml")` accurately documents supported anchors, aliases,
//!   merge keys, and block scalars (with `E_BUDGET_EXCEEDED` bound) alongside
//!   genuinely refused constructs.

#![cfg(feature = "native")]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::OnceLock;

use ironshell::agent_api::server::{start_agent_api_server, AgentApiConfig};
use ironshell::agent_api::{process_request, AgentRequest};
use serde_json::{json, Value};

const RETIRED: &[&str] = &[
    "cloud_deploy",
    "cloud_instance_connect",
    "cloud_instance_create",
    "cloud_instance_destroy",
    "cloud_instance_status",
    "cloud_instances",
    "cloud_regions",
    "finetune_start",
    "job_submit",
    "repl_broadcast",
    "sso_auth",
    "sso_authenticate",
    "start_finetune",
    "submit",
    "workspace_sync",
    "cloud.deploy",
    "cloud.instances",
    "cloud.instance_create",
    "cloud.instance_destroy",
    "cloud.instance_status",
    "cloud.instance_connect",
    "cloud.regions",
    "cluster.job_submit",
    "repl.broadcast",
    "sso.auth",
    "workspace.sync",
];

struct Dirs {
    root: PathBuf,
    ws: PathBuf,
    session: PathBuf,
}

impl Dirs {
    fn new(tag: &str) -> Dirs {
        let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join("round82b")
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

    fn eval_json(&self, code: &str) -> Value {
        let o = self.run(&["--deterministic", "--timeout", "60", "-c", code]);
        assert!(o.status.success(), "{code}: {}", stderr(&o));
        serde_json::from_str(&stdout(&o))
            .unwrap_or_else(|e| panic!("{code}: invalid json {:?}: {e}", stdout(&o)))
    }

    fn write(&self, rel: &str, bytes: &[u8]) {
        let p = self.ws.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, bytes).unwrap();
    }

    fn read(&self, rel: &str) -> String {
        std::fs::read_to_string(self.ws.join(rel)).unwrap()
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

fn dym_list(err: &Value) -> Vec<String> {
    err["did_you_mean"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(String::from))
        .collect()
}

// ---- M1: config_edit on YAML flow, TOML inline table, YAML merge ---------

#[test]
fn m1_yaml_flow_toml_inline_table_and_yaml_merge_return_bad_state_never_self_suggest() {
    let d = Dirs::new("m1_uneditable");
    let yaml_flow = "flow: {k: 1}\n";
    let toml_inline = "inl = { a = 1, b = 2 }\n";
    let toml_sec = "[sec]\nx = 1\n";
    let yaml_merge = "base: &b\n  x: 1\nderived:\n  <<: *b\n  y: 2\n";
    d.write("edge.yaml", yaml_flow.as_bytes());
    d.write("edge.toml", toml_inline.as_bytes());
    d.write("sec.toml", toml_sec.as_bytes());
    d.write("merge.yaml", yaml_merge.as_bytes());

    let cases = [
        ("edge.yaml", "flow.k", r#""x""#, "flow collection"),
        ("edge.toml", "inl.a", r#""x""#, "inline table"),
        ("sec.toml", "sec", r#""x""#, "table"),
        ("merge.yaml", "derived.x", "99", "merged"),
    ];

    for (file, key, val, expected_substr) in cases {
        let call_expr = format!(r#"config_edit("{file}", "{key}", {val})"#);
        let o = d.run(&["--timeout", "60", "-c", &call_expr]);
        assert_eq!(o.status.code(), Some(76), "{call_expr}: {}", stderr(&o));

        let err = d.eval_json(&format!(r#"try {{ {call_expr} }} catch e {{ e.error }}"#));
        assert_eq!(err["code"], "E_BAD_STATE", "{call_expr}: {err}");
        let msg = err["message"].as_str().unwrap_or("");
        let hint = err["hint"].as_str().unwrap_or("");
        assert!(
            msg.contains(expected_substr),
            "{call_expr}: expected {expected_substr:?} in message {msg:?}"
        );
        assert!(
            !hint.contains(&format!("did you mean {key}")),
            "{call_expr}: self-contradictory hint {hint:?}"
        );
        let dym = dym_list(&err);
        assert!(
            !dym.iter().any(|s| s == key),
            "{call_expr}: self-suggested {key:?} in did_you_mean: {err}"
        );
    }

    // Nothing was written by any failed edit.
    assert_eq!(d.read("edge.yaml"), yaml_flow);
    assert_eq!(d.read("edge.toml"), toml_inline);
    assert_eq!(d.read("sec.toml"), toml_sec);
    assert_eq!(d.read("merge.yaml"), yaml_merge);

    // Genuine missing keys still return E_NOT_FOUND (exit 66) with non-self suggestions.
    let miss_o = d.run(&[
        "--timeout",
        "60",
        "-c",
        r#"config_edit("edge.toml", "inl.z", "x")"#,
    ]);
    assert_eq!(miss_o.status.code(), Some(66), "{}", stderr(&miss_o));
    let miss_err =
        d.eval_json(r#"try { config_edit("edge.toml", "inl.z", "x") } catch e { e.error }"#);
    assert_eq!(miss_err["code"], "E_NOT_FOUND", "{miss_err}");
    let dym = dym_list(&miss_err);
    assert!(!dym.iter().any(|s| s == "inl.z"), "{miss_err}");
    assert!(
        dym.iter().any(|s| s == "inl.a" || s == "inl.b"),
        "{miss_err}"
    );

    // JSON array-object editing and missing-key diagnostics remain 100% intact.
    let json_doc = "{\"servers\":[{\"host\":\"x\"}]}\n";
    d.write("srv.json", json_doc.as_bytes());
    let j_miss = d.eval_json(
        r#"try { config_edit("srv.json", "servers.0.missing", "y") } catch e { e.error }"#,
    );
    assert_eq!(j_miss["code"], "E_NOT_FOUND", "{j_miss}");
    assert!(
        dym_list(&j_miss).iter().any(|s| s == "servers.0.host"),
        "{j_miss}"
    );
    d.eval(r#"config_edit("srv.json", "servers.0.host", "y")"#);
    assert_eq!(d.read("srv.json"), "{\"servers\":[{\"host\":\"y\"}]}\n");
}

// ---- M2: FALLBACK_BUILTINS included in did you mean hints ----------------

#[test]
fn m2_cli_help_and_module_member_suggest_fallback_builtins_without_retired_or_hyphens() {
    let d = Dirs::new("m2_hints");

    let cli_probes = [
        (r#"from_jso("{}")"#, "from_json"),
        (r#"from_yam("a: 1")"#, "from_yaml"),
        (r#"from_cs("a\n1\n")"#, "from_csv"),
        (r#"to_jso({a: 1})"#, "to_json"),
        (r#"to_yam({a: 1})"#, "to_yaml"),
        (r#"to_cs([{a: 1}])"#, "to_csv"),
        (r#"group_b([{k: 1}], "k")"#, "group_by"),
        (r#"journa()"#, "journal"),
        (r#"sql_valu(1)"#, "sql_value"),
        (r#"ope("f")"#, "open"),
        (r#"selec([{a: 1}], ["a"])"#, "select"),
        (r#"help("from_yam")"#, "from_yaml"),
        (r#"help("from_jso")"#, "from_json"),
        (r#"help("from_cs")"#, "from_csv"),
        (r#"help("to_jso")"#, "to_json"),
        (r#"help("group_b")"#, "group_by"),
        (r#"help("journa")"#, "journal"),
        (r#"help("sql_valu")"#, "sql_value"),
        (r#"file.from_yam("a: 1")"#, "from_yaml"),
        (r#"json.from_jso("{}")"#, "from_json"),
    ];

    for (expr, expected) in cli_probes {
        let err = d.eval_json(&format!(r#"try {{ {expr} }} catch e {{ e.error }}"#));
        let dym = dym_list(&err);
        assert!(
            dym.iter().any(|s| s == expected),
            "{expr}: expected {expected:?} in did_you_mean, got {err}"
        );
        // Deduplicated and free of uncallable hyphenated names / retired builtins.
        let unique: BTreeSet<&str> = dym.iter().map(String::as_str).collect();
        assert_eq!(
            unique.len(),
            dym.len(),
            "{expr}: duplicate suggestions in {err}"
        );
        for s in &dym {
            assert!(
                !s.contains('-'),
                "{expr}: hyphenated suggestion {s:?} in {err}"
            );
            assert!(
                !RETIRED.contains(&s.as_str()),
                "{expr}: retired suggestion {s:?} in {err}"
            );
        }
    }

    // Overlap names (`ai_backends`, `typeof`, `type_of` exist in both tables) never duplicate.
    for expr in [r#"ai_backend()"#, r#"typeo(1)"#, r#"type_o(1)"#] {
        let err = d.eval_json(&format!(r#"try {{ {expr} }} catch e {{ e.error }}"#));
        let dym = dym_list(&err);
        let unique: BTreeSet<&str> = dym.iter().map(String::as_str).collect();
        assert_eq!(
            unique.len(),
            dym.len(),
            "{expr}: duplicate suggestions in {err}"
        );
    }

    // Round 80b invariant: retired builtins STILL never appear in did_you_mean.
    for expr in [
        "cloud_deplo()",
        "finetune_star()",
        "job_submi()",
        "workspace_syn()",
        "repl_broadcas()",
        "sso_aut()",
        r#"help("cloud_deplo")"#,
        r#"help("sso_aut")"#,
    ] {
        let err = d.eval_json(&format!(r#"try {{ {expr} }} catch e {{ e.error }}"#));
        let dym = dym_list(&err);
        let hint = err["hint"].as_str().unwrap_or("");
        for retired in RETIRED {
            assert!(
                !dym.iter().any(|s| s == retired),
                "{expr}: retired {retired:?} leaked into did_you_mean: {err}"
            );
            assert!(
                !hint.contains(retired),
                "{expr}: retired {retired:?} leaked into hint: {err}"
            );
        }
    }
}

const TOKEN: &str = "round82b-token";

fn api_scratch() -> &'static PathBuf {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join("round82b_api")
            .join(format!("srv-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("ws")).expect("create ws");
        std::fs::create_dir_all(dir.join("session")).expect("create session");
        let dir = dir.canonicalize().expect("canonical dir");
        std::env::set_var("IRONSHELL_MODE", "agent");
        std::env::set_var("IRONSHELL_WORKSPACE", dir.join("ws"));
        std::env::set_var("IRONSHELL_SESSION_DIR", dir.join("session"));
        dir
    })
}

async fn start_server() -> u16 {
    let _dir = api_scratch();
    for _attempt in 0..5 {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("bind probe");
        let port = probe.local_addr().expect("addr").port();
        drop(probe);
        let config = AgentApiConfig {
            host: "127.0.0.1".to_string(),
            port,
            enable_cors: true,
            auth_token: Some(TOKEN.to_string()),
            request_timeout_secs: 60,
        };
        let server = tokio::spawn(async move {
            let _ = start_agent_api_server(config).await;
        });
        for _ in 0..400 {
            if tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_ok()
            {
                return port;
            }
            if server.is_finished() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        if !server.is_finished() {
            panic!("agent api server did not listen on port {port}");
        }
    }
    panic!("agent api server failed to start");
}

#[tokio::test]
async fn m2_agent_http_api_execute_suggests_fallback_builtins() {
    let port = start_server().await;
    ironshell::tls::install_provider();
    let client = reqwest::Client::new();

    for (typo, expected) in [
        ("from_yam", "from_yaml"),
        ("from_jso", "from_json"),
        ("from_cs", "from_csv"),
        ("to_jso", "to_json"),
        ("group_b", "group_by"),
        ("sql_valu", "sql_value"),
    ] {
        // Direct process_request check
        let direct = process_request(&AgentRequest::Call {
            builtin: typo.to_string(),
            args: json!({}),
        });
        assert_eq!(direct.code.as_deref(), Some("E_UNKNOWN_BUILTIN"));
        let direct_dym: Vec<String> = direct
            .metadata
            .as_ref()
            .and_then(|m| m["did_you_mean"].as_array())
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(String::from))
            .collect();
        assert!(
            direct_dym.iter().any(|s| s == expected),
            "process_request({typo:?}): expected {expected:?}, got {direct:?}"
        );

        // Real HTTP POST /api/v1/execute check
        let res = client
            .post(format!("http://127.0.0.1:{port}/api/v1/execute"))
            .bearer_auth(TOKEN)
            .json(&json!({"action": "call", "builtin": typo, "args": {}}))
            .send()
            .await
            .expect("http execute");
        let body: Value = res.json().await.expect("json response");
        assert_eq!(body["code"], "E_UNKNOWN_BUILTIN", "{typo}: {body}");
        let dym: Vec<String> = body["metadata"]["did_you_mean"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(String::from))
            .collect();
        assert!(
            dym.iter().any(|s| s == expected),
            "HTTP /api/v1/execute {typo:?}: expected {expected:?}, got {body}"
        );
        for s in &dym {
            assert!(!s.contains('-'), "{typo}: hyphenated {s:?} in {body}");
            assert!(
                !RETIRED.contains(&s.as_str()),
                "{typo}: retired {s:?} in {body}"
            );
        }
    }
}

// ---- L1: config_edit syntax validation order -----------------------------

#[test]
fn l1_unparseable_toml_yaml_and_json_return_e_bad_value_without_writing() {
    let d = Dirs::new("l1_parse_order");
    let bad_toml = "[a]\n[a]\nx = 1\n";
    let broken_toml = "a = [1, 2\n";
    let broken_yaml = "a: [1, 2\n";
    let dup_yaml = "a: 1\na: 2\n";
    let tab_yaml = "a:\n\tb: 1\n";
    let bad_json = "{\"a\": tru}\n";
    let multi_yaml = "a: 1\n---\nb: 2\n";

    d.write("bad.toml", bad_toml.as_bytes());
    d.write("broken.toml", broken_toml.as_bytes());
    d.write("broken.yaml", broken_yaml.as_bytes());
    d.write("dup.yaml", dup_yaml.as_bytes());
    d.write("tab.yaml", tab_yaml.as_bytes());
    d.write("bad.json", bad_json.as_bytes());
    d.write("multi.yaml", multi_yaml.as_bytes());

    for (file, key) in [
        ("bad.toml", "a.x"),
        ("bad.toml", "a.missing"),
        ("broken.toml", "a"),
        ("broken.toml", "missing"),
        ("broken.yaml", "a"),
        ("broken.yaml", "missing"),
        ("dup.yaml", "a"),
        ("dup.yaml", "missing"),
        ("tab.yaml", "a.b"),
        ("tab.yaml", "missing"),
        ("bad.json", "b"),
    ] {
        let err = d.eval_json(&format!(
            r#"try {{ config_edit("{file}", "{key}", 2) }} catch e {{ e.error }}"#
        ));
        assert_eq!(
            err["code"], "E_BAD_VALUE",
            "config_edit({file:?}, {key:?}): expected E_BAD_VALUE, got {err}"
        );
    }

    // Valid multi-document YAML keeps its E_BAD_STATE refusal.
    let multi_err = d.eval_json(r#"try { config_edit("multi.yaml", "a", 2) } catch e { e.error }"#);
    assert_eq!(multi_err["code"], "E_BAD_STATE", "{multi_err}");

    // Nothing was written to any file.
    assert_eq!(d.read("bad.toml"), bad_toml);
    assert_eq!(d.read("broken.toml"), broken_toml);
    assert_eq!(d.read("broken.yaml"), broken_yaml);
    assert_eq!(d.read("dup.yaml"), dup_yaml);
    assert_eq!(d.read("tab.yaml"), tab_yaml);
    assert_eq!(d.read("bad.json"), bad_json);
    assert_eq!(d.read("multi.yaml"), multi_yaml);
}

// ---- L2: help("from_yaml") documentation accuracy ------------------------

#[test]
fn l2_help_from_yaml_accurately_documents_supported_and_refused_features() {
    let d = Dirs::new("l2_from_yaml_doc");
    let info = d.eval_json(r#"help("from_yaml")"#);
    let desc = info["description"].as_str().expect("description string");

    // Must not falsely claim anchors, aliases, and block scalars are refused.
    assert!(
        !desc.contains("anchors, aliases, tags, block scalars"),
        "stale from_yaml description: {desc}"
    );
    let (supported_part, refused_part) = desc
        .split_once("Refused:")
        .unwrap_or_else(|| panic!("expected 'Refused:' section in from_yaml doc: {desc}"));
    for expected in [
        "anchor",
        "alias",
        "merge",
        "block scalar",
        "E_BUDGET_EXCEEDED",
    ] {
        assert!(
            supported_part.contains(expected),
            "expected {expected:?} in supported section of from_yaml doc: {supported_part}"
        );
    }
    assert!(
        !refused_part.contains("block scalar"),
        "refused section still mentions block scalars: {refused_part}"
    );
    for refused in ["!!type", "tab", "from_yaml_all", ".inf"] {
        assert!(
            refused_part.contains(refused),
            "expected {refused:?} in refused section of from_yaml doc: {refused_part}"
        );
    }

    // Verify the documented features actually work as described.
    let parsed = d.eval_json(
        r#"from_yaml("base: &b\n  x: 1\nderived:\n  <<: *b\n  y: 2\nref: *b\nlit: |\n  hi\n  there\nfold: >-\n  one\n  two\n")"#,
    );
    assert_eq!(parsed["derived"]["x"], 1);
    assert_eq!(parsed["derived"]["y"], 2);
    assert_eq!(parsed["ref"]["x"], 1);
    assert_eq!(parsed["lit"], "hi\nthere\n");
    assert_eq!(parsed["fold"], "one two");
}
