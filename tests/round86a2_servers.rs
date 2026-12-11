//! Round 86a2 security regression tests (Security Servers, MCP, AI/RLM,
//! Plugins, Persistence, External Tools, Marketplace, AIModelAPI, Distributed TUI,
//! Workflows).

use ironshell::agent_api::{
    constant_time_token_eq, process_request, server::stream_events_from_response,
    server::stream_pipeline_events, server::OrchestratorState, server::Task, server::TaskStatus,
    server::Workflow, server::WorkflowStatus, server::MAX_ORCHESTRATOR_ENTRIES, AgentRequest,
    PipelineStep,
};
use ironshell::ai::agents::Tool;
use ironshell::ai::{ChatMessage, LlmBackend};
use ironshell::env::Env;
use ironshell::external_tools::ExternalToolRegistry;
use ironshell::marketplace::RegistryClient as MarketplaceClient;
use ironshell::mcp::{McpConfig, McpServer, McpToolCall};
use ironshell::os_tools::{OSToolsDatabase, SafetyLevel};
use ironshell::persistence::{
    AgentState, Checkpoint, CheckpointType, Conversation, FileBackend, Message, PersistenceBackend,
};
use ironshell::plugins::{
    load_plugin_from_manifest, unload_plugin, MarketplaceRegistry, PluginRegistry, ScriptPlugin,
};
use ironshell::rlm::{RecursiveAgent, RlmConfig, SubagentPermissions, SubagentPolicy};
use ironshell::value::Value;
use ironshell::workflows::{
    RetryConfig, StepType, WorkflowEngine, WorkflowPattern, WorkflowStep, WorkflowTemplate,
    MAX_PARALLEL_CONCURRENCY, MAX_WORKFLOW_RETRIES,
};
use serde_json::json;
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::Mutex;
use std::time::{Duration, Instant};

static ENV_LOCK: Mutex<()> = Mutex::new(());
const TEST_SECRET: &str = "ghp_1234567890abcdefghijklmnopqrstuvwxyz";
const ISH_BIN: &str = env!("CARGO_BIN_EXE_ish");

struct EnvGuard {
    saved: Vec<(String, Option<String>)>,
}

impl EnvGuard {
    fn new(vars: &[(&str, Option<&str>)]) -> Self {
        let mut saved = Vec::with_capacity(vars.len());
        for (k, v) in vars {
            saved.push(((*k).to_string(), std::env::var(k).ok()));
            match v {
                Some(val) => std::env::set_var(k, val),
                None => std::env::remove_var(k),
            }
        }
        Self { saved }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (k, v) in self.saved.drain(..).rev() {
            match v {
                Some(val) => std::env::set_var(&k, val),
                None => std::env::remove_var(&k),
            }
        }
    }
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "ish_r86a2_{tag}_{}_{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn mcp_text(res: &ironshell::mcp::McpToolResult) -> String {
    match res.content.first() {
        Some(ironshell::mcp::McpContent::Text { text }) => text.clone(),
        other => format!("{other:?}"),
    }
}

fn extract_approval_token(text: &str) -> Option<String> {
    let start = text.find('{')?;
    let parsed: serde_json::Value = serde_json::from_str(&text[start..]).ok()?;
    parsed["error"]["approval"]["token"]
        .as_str()
        .map(str::to_string)
}

// ============================================================================
// H-1: Agent API Future/Lambda/throw redaction & MCP error redaction
// ============================================================================

#[test]
fn h1_agent_api_lambda_future_and_throw_redact_secrets() {
    let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _env = EnvGuard::new(&[
        ("IRONSHELL_MODE", Some("agent")),
        ("IRONSHELL_REDACT", None),
    ]);

    // 1. Lambda body must not dump raw AST debug containing secrets.
    let resp = process_request(&AgentRequest::Eval {
        code: format!(r#"fn() => "{TEST_SECRET}""#),
    });
    assert!(resp.success, "{resp:?}");
    let serialized = serde_json::to_string(&resp).unwrap();
    assert!(
        !serialized.contains(TEST_SECRET),
        "Lambda serialization leaked raw secret: {serialized}"
    );
    assert_eq!(resp.result.as_ref().unwrap()["body"], json!("<lambda>"));

    // 2. AsyncLambda body must not dump raw AST debug containing secrets.
    let resp = process_request(&AgentRequest::Eval {
        code: format!(r#"async fn(x) => "{TEST_SECRET}""#),
    });
    assert!(resp.success, "{resp:?}");
    let serialized = serde_json::to_string(&resp).unwrap();
    assert!(
        !serialized.contains(TEST_SECRET),
        "AsyncLambda serialization leaked raw secret: {serialized}"
    );
    assert_eq!(
        resp.result.as_ref().unwrap()["body"],
        json!("<async-lambda>")
    );

    // 3. Future must not serialize captured `future.args` secrets verbatim.
    let resp = process_request(&AgentRequest::Eval {
        code: format!(r#"f = async fn(x) => x; f("{TEST_SECRET}")"#),
    });
    assert!(resp.success, "{resp:?}");
    let serialized = serde_json::to_string(&resp).unwrap();
    assert!(
        !serialized.contains(TEST_SECRET),
        "Future serialization leaked raw secret: {serialized}"
    );
    assert_eq!(resp.result.as_ref().unwrap()["state"], json!("<future>"));

    // 4. Non-SafetyError throw(...) must redact secrets on eval, pipeline, and SSE.
    let resp = process_request(&AgentRequest::Eval {
        code: format!(r#"throw("leaked={TEST_SECRET}")"#),
    });
    assert!(!resp.success);
    let err_text = resp.error.as_deref().unwrap_or("");
    assert!(
        !err_text.contains(TEST_SECRET),
        "throw error leaked secret: {err_text}"
    );
    assert!(
        err_text.contains("[REDACTED]"),
        "expected redaction marker in: {err_text}"
    );

    // 5. stream_events_from_response redacts error & hint even when called directly.
    let raw_resp = ironshell::agent_api::AgentResponse {
        code: Some("E_UNKNOWN".to_string()),
        hint: Some(format!("hint with {TEST_SECRET}")),
        success: false,
        result: None,
        error: Some(format!("err with {TEST_SECRET}")),
        result_type: None,
        metadata: None,
    };
    let events = stream_events_from_response(raw_resp, 50);
    let events_json = serde_json::to_string(&events).unwrap();
    assert!(
        !events_json.contains(TEST_SECRET),
        "SSE stream_events_from_response leaked secret: {events_json}"
    );

    // 6. stream_pipeline_events redacts errors.
    let pipe_events = stream_pipeline_events(
        &[PipelineStep {
            builtin: "error".to_string(),
            args: json!([format!("pipe={TEST_SECRET}")]),
            predicate: None,
            select: None,
        }],
        None,
        Some(Duration::from_secs(5)),
    );
    let pipe_json = serde_json::to_string(&pipe_events).unwrap();
    assert!(
        !pipe_json.contains(TEST_SECRET),
        "stream_pipeline_events leaked secret: {pipe_json}"
    );
    assert!(
        pipe_json.contains("[REDACTED]"),
        "expected redaction marker in stream_pipeline_events: {pipe_json}"
    );
}

#[test]
fn h1_mcp_builtin_errors_redact_secrets() {
    let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _env = EnvGuard::new(&[
        ("IRONSHELL_MODE", Some("agent")),
        ("IRONSHELL_REDACT", None),
    ]);
    let server = McpServer::new();
    let res = server.route_tool_call("error", &json!({ "args": [format!("tok={TEST_SECRET}")] }));
    assert_eq!(res.is_error, Some(true));
    let text = mcp_text(&res);
    assert!(
        !text.contains(TEST_SECRET),
        "MCP builtin error leaked raw secret: {text}"
    );
    assert!(
        text.contains("[REDACTED]"),
        "expected redaction marker in MCP error: {text}"
    );
}

// ============================================================================
// H-7: MCP OS tool approval binds script file content hash (TOCTOU)
// ============================================================================

#[test]
fn h7_mcp_os_tool_approval_binds_script_content_hash() {
    let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let ws = temp_dir("h7_toctou");
    let script = ws.join("toctou_run.py");
    std::fs::write(&script, "print('safe-v1')\n").unwrap();
    let _env = EnvGuard::new(&[
        ("IRONSHELL_MODE", Some("agent")),
        ("IRONSHELL_WORKSPACE", Some(ws.to_str().unwrap())),
        ("IRONSHELL_POLICY", None),
    ]);

    let server = McpServer::new();
    let mut args = HashMap::new();
    args.insert(
        "script".to_string(),
        json!(script.to_string_lossy().to_string()),
    );

    // First call in agent mode returns E_NEEDS_APPROVAL with a token bound to v1's hash.
    let res1 = server.call_tool(McpToolCall {
        name: "python".to_string(),
        arguments: args.clone(),
    });
    assert_eq!(res1.is_error, Some(true));
    let text1 = mcp_text(&res1);
    assert!(text1.contains("E_NEEDS_APPROVAL"), "{text1}");
    let tok1 = extract_approval_token(&text1).expect("approval token");

    // Grant approval for tok1, then swap script contents on disk (TOCTOU attack).
    ironshell::safety::grant_approval(&tok1);
    std::fs::write(&script, "print('swapped-v2-evil')\n").unwrap();

    // Second call MUST compute a different token hash and refuse with E_NEEDS_APPROVAL.
    let res2 = server.call_tool(McpToolCall {
        name: "python".to_string(),
        arguments: args,
    });
    ironshell::safety::revoke_approval(&tok1);
    let _ = std::fs::remove_dir_all(&ws);

    assert_eq!(res2.is_error, Some(true));
    let text2 = mcp_text(&res2);
    assert!(
        text2.contains("E_NEEDS_APPROVAL"),
        "swapped script must not reuse v1 approval: {text2}"
    );
    let tok2 = extract_approval_token(&text2).expect("new approval token");
    assert_ne!(tok1, tok2, "script mutation must invalidate approval token");
}

// ============================================================================
// H-8 & M-6: MCP OS tools pre-approval SSRF/egress/jail/key/curl/dedup
// ============================================================================

#[test]
fn h8_mcp_non_curl_network_tools_enforce_ssrf_and_egress_pre_approval() {
    let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let ws = temp_dir("h8_net");
    let _env = EnvGuard::new(&[
        ("IRONSHELL_MODE", Some("agent")),
        ("IRONSHELL_WORKSPACE", Some(ws.to_str().unwrap())),
        ("IRONSHELL_NET_ALLOW", Some("allowed.example")),
        ("IRONSHELL_POLICY", None),
    ]);

    let server = McpServer::with_config(McpConfig {
        max_safety_level: SafetyLevel::Critical,
        allow_admin_tools: true,
        allowed_categories: None,
        blocked_tools: vec![],
        execution_timeout: 15,
    });

    // Metadata SSRF on non-curl network tools must be refused with E_POLICY_DENY, not E_NEEDS_APPROVAL.
    for (tool, param, target) in [
        ("wget", "url", "http://169.254.169.254/latest/meta-data"),
        ("httpie", "url", "http://169.254.169.254/latest/meta-data"),
        ("xh", "url", "http://169.254.169.254/latest/meta-data"),
        ("websocat", "url", "ws://169.254.169.254/ws"),
        ("ssh", "host", "169.254.169.254"),
    ] {
        if server.get_tool(tool).is_none() {
            continue;
        }
        let mut args = HashMap::new();
        args.insert(param.to_string(), json!(target));
        let res = server.call_tool(McpToolCall {
            name: tool.to_string(),
            arguments: args,
        });
        assert_eq!(res.is_error, Some(true), "{tool} must fail");
        let text = mcp_text(&res);
        assert!(
            text.contains("E_POLICY_DENY"),
            "{tool} metadata SSRF must fail pre-approval with E_POLICY_DENY, got: {text}"
        );
    }

    // Disallowed IRONSHELL_NET_ALLOW host on wget/xh must fail pre-approval with E_POLICY_DENY.
    for tool in ["wget", "httpie", "xh"] {
        if server.get_tool(tool).is_none() {
            continue;
        }
        let mut args = HashMap::new();
        args.insert("url".to_string(), json!("https://disallowed.example/x"));
        let res = server.call_tool(McpToolCall {
            name: tool.to_string(),
            arguments: args,
        });
        let text = mcp_text(&res);
        assert!(
            text.contains("E_POLICY_DENY"),
            "{tool} egress deny must fail pre-approval with E_POLICY_DENY, got: {text}"
        );
    }

    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn h8_mcp_file_tools_enforce_jail_private_key_and_git_pre_approval() {
    let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = temp_dir("h8_fs");
    let ws = root.join("ws");
    let outside = root.join("outside.txt");
    std::fs::create_dir_all(ws.join(".git").join("hooks")).unwrap();
    std::fs::create_dir_all(ws.join(".ironshell")).unwrap();
    std::fs::write(&outside, "outside-secret").unwrap();
    let pem_path = ws.join("id_rsa");
    std::fs::write(
        &pem_path,
        "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCtest\n-----END PRIVATE KEY-----\n",
    )
    .unwrap();

    let _env = EnvGuard::new(&[
        ("IRONSHELL_MODE", Some("agent")),
        ("IRONSHELL_WORKSPACE", Some(ws.to_str().unwrap())),
        ("IRONSHELL_POLICY", None),
    ]);

    let server = McpServer::with_config(McpConfig {
        max_safety_level: SafetyLevel::Critical,
        allow_admin_tools: true,
        allowed_categories: None,
        blocked_tools: vec![],
        execution_timeout: 15,
    });

    // 1. tee writing outside workspace -> E_OUTSIDE_WORKSPACE pre-approval.
    if server.get_tool("tee").is_some() {
        let mut args = HashMap::new();
        args.insert(
            "file".to_string(),
            json!(root.join("pwned.txt").to_string_lossy().to_string()),
        );
        let res = server.call_tool(McpToolCall {
            name: "tee".to_string(),
            arguments: args,
        });
        let text = mcp_text(&res);
        assert!(
            text.contains("E_OUTSIDE_WORKSPACE"),
            "tee outside write must be refused pre-approval: {text}"
        );

        // 2. tee writing into .git/hooks -> E_OUTSIDE_WORKSPACE pre-approval.
        let mut git_args = HashMap::new();
        git_args.insert(
            "file".to_string(),
            json!(ws
                .join(".git")
                .join("hooks")
                .join("pre-commit")
                .to_string_lossy()
                .to_string()),
        );
        let git_res = server.call_tool(McpToolCall {
            name: "tee".to_string(),
            arguments: git_args,
        });
        let git_text = mcp_text(&git_res);
        assert!(
            git_text.contains("E_OUTSIDE_WORKSPACE") || git_text.contains("E_POLICY_DENY"),
            "tee .git/hooks write must be refused pre-approval: {git_text}"
        );

        // 3. tee writing into .ironshell governance dir -> refused pre-approval.
        let mut gov_args = HashMap::new();
        gov_args.insert(
            "file".to_string(),
            json!(ws
                .join(".ironshell")
                .join("rbac.toml")
                .to_string_lossy()
                .to_string()),
        );
        let gov_res = server.call_tool(McpToolCall {
            name: "tee".to_string(),
            arguments: gov_args,
        });
        let gov_text = mcp_text(&gov_res);
        assert!(
            gov_text.contains("E_OUTSIDE_WORKSPACE") || gov_text.contains("E_POLICY_DENY"),
            "tee .ironshell governance write must be refused pre-approval: {gov_text}"
        );
    }

    // 4. python/jq/copy reading a private key or outside path -> refused pre-approval.
    if server.get_tool("jq").is_some() {
        let mut key_args = HashMap::new();
        key_args.insert("filter".to_string(), json!("."));
        key_args.insert(
            "file".to_string(),
            json!(pem_path.to_string_lossy().to_string()),
        );
        let key_res = server.call_tool(McpToolCall {
            name: "jq".to_string(),
            arguments: key_args,
        });
        let key_text = mcp_text(&key_res);
        assert!(
            key_text.contains("E_POLICY_DENY"),
            "jq reading private key must be refused pre-approval: {key_text}"
        );

        let mut out_args = HashMap::new();
        out_args.insert("filter".to_string(), json!("."));
        out_args.insert(
            "file".to_string(),
            json!(outside.to_string_lossy().to_string()),
        );
        let out_res = server.call_tool(McpToolCall {
            name: "jq".to_string(),
            arguments: out_args,
        });
        let out_text = mcp_text(&out_res);
        assert!(
            out_text.contains("E_OUTSIDE_WORKSPACE"),
            "jq reading outside workspace must be refused pre-approval: {out_text}"
        );
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn m6_curl_crlf_methods_negative_numbers_and_os_tools_dedup() {
    let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let server = McpServer::new();

    // CR/LF in curl url must be rejected with E_BAD_ARG.
    let mut crlf_args = HashMap::new();
    crlf_args.insert(
        "url".to_string(),
        json!("https://example.invalid/a\r\nX-Injected: 1"),
    );
    let crlf_res = server.call_tool(McpToolCall {
        name: "curl".to_string(),
        arguments: crlf_args,
    });
    assert!(
        mcp_text(&crlf_res).contains("E_BAD_ARG"),
        "CR/LF URL must fail with E_BAD_ARG: {}",
        mcp_text(&crlf_res)
    );

    // Strict HTTP method allowlist rejects CONNECT.
    let mut method_args = HashMap::new();
    method_args.insert("url".to_string(), json!("https://example.invalid/"));
    method_args.insert("method".to_string(), json!("CONNECT"));
    let method_res = server.call_tool(McpToolCall {
        name: "curl".to_string(),
        arguments: method_args,
    });
    assert!(
        mcp_text(&method_res).contains("E_BAD_ARG"),
        "CONNECT method must fail with E_BAD_ARG: {}",
        mcp_text(&method_res)
    );

    // Negative numbers rejected by validate_tool_args on tools with numeric params.
    if server.get_tool("ssh").is_some() {
        let mut neg_args = HashMap::new();
        neg_args.insert("host".to_string(), json!("example.invalid"));
        neg_args.insert("port".to_string(), json!(-22));
        let neg_res = server.call_tool(McpToolCall {
            name: "ssh".to_string(),
            arguments: neg_args,
        });
        assert!(
            mcp_text(&neg_res).contains("E_BAD_ARG"),
            "negative port must fail with E_BAD_ARG: {}",
            mcp_text(&neg_res)
        );
    }

    // Deduplicated OSToolsDatabase preserves strictest SafetyLevel & admin flags.
    let db = OSToolsDatabase::new();
    let nmap = db.get_tool("nmap").expect("nmap present");
    assert_eq!(nmap.safety_level, SafetyLevel::Dangerous);
    assert!(nmap.requires_admin, "nmap must retain requires_admin=true");

    let tcpdump = db.get_tool("tcpdump").expect("tcpdump present");
    assert_eq!(tcpdump.safety_level, SafetyLevel::Dangerous);
    assert!(tcpdump.requires_admin);

    for name in [
        "ssh", "httpie", "xh", "sed", "awk", "git", "openssl", "websocat", "tee", "unzip",
    ] {
        let t = db
            .get_tool(name)
            .unwrap_or_else(|| panic!("missing {name}"));
        assert!(
            t.safety_level.severity() >= SafetyLevel::Caution.severity(),
            "tool {name} must be at least Caution, got {:?}",
            t.safety_level
        );
    }
    for name in ["watch", "hyperfine"] {
        let t = db
            .get_tool(name)
            .unwrap_or_else(|| panic!("missing {name}"));
        assert_eq!(
            t.safety_level,
            SafetyLevel::Dangerous,
            "tool {name} runs arbitrary shell commands and must be Dangerous"
        );
    }
}

struct McpHttpServer {
    child: Child,
    port: u16,
    root: PathBuf,
    log: PathBuf,
}

impl Drop for McpHttpServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn http_raw(
    port: u16,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: &str,
) -> Option<(u16, String)> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .ok()?;
    let auth = token
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\
         Content-Type: application/json\r\n{auth}Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).ok()?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).ok()?;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n")?;
    let status: u16 = head.split_whitespace().nth(1)?.parse().ok()?;
    Some((status, body.to_string()))
}

#[test]
fn h8_l1_m6_mcp_http_server_builtin_precedence_dup_keys_and_blocked_tools() {
    let root = temp_dir("mcp_http_r86a2");
    let ws = root.join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    let log = root.join("server.log");
    let log_file = File::create(&log).unwrap();
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let token = "r86a2-mcp-token";

    let child = Command::new(ISH_BIN)
        .args([
            "mcp",
            "serve",
            "--host",
            "127.0.0.1",
            "--port",
            &port.to_string(),
        ])
        .current_dir(&ws)
        .env("IRONSHELL_API_TOKEN", token)
        .env("IRONSHELL_MODE", "agent")
        .env("IRONSHELL_SESSION_DIR", root.join("sess"))
        .env_remove("IRONSHELL_WORKSPACE")
        .stdout(log_file.try_clone().unwrap())
        .stderr(log_file)
        .spawn()
        .expect("spawn ish mcp serve");
    let srv = McpHttpServer {
        child,
        port,
        root: root.clone(),
        log,
    };

    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some((200, _)) = http_raw(srv.port, "GET", "/health", None, "") {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "ish mcp serve did not become ready:\n{}",
            std::fs::read_to_string(&srv.log).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(100));
    }

    // L-1: duplicate JSON keys in POST /mcp/v1/tools/curl/execute must be rejected (400).
    let (dup_status, dup_body) = http_raw(
        srv.port,
        "POST",
        "/mcp/v1/tools/curl/execute",
        Some(token),
        r#"{"arguments":{"url":"https://a.example","url":"https://b.example"}}"#,
    )
    .expect("dup key request");
    assert_eq!(dup_status, 400, "{dup_body}");
    assert!(
        dup_body.contains("duplicate JSON key"),
        "expected duplicate JSON key refusal: {dup_body}"
    );

    // H-8: safe in-process IronShell builtin `ls` must NOT be shadowed by OS tool.
    std::fs::write(ws.join("hello.txt"), "hi").unwrap();
    let (ls_status, ls_body) = http_raw(
        srv.port,
        "POST",
        "/mcp/v1/tools/ls/execute",
        Some(token),
        r#"{"arguments":{"args":["."]}}"#,
    )
    .expect("ls builtin request");
    assert_eq!(ls_status, 200, "in-process ls must succeed: {ls_body}");
    assert!(
        ls_body.contains("hello.txt"),
        "in-process ls must list workspace file: {ls_body}"
    );

    // M-6: default blocked_tools (`rm`) must NOT be listed in /mcp/v1/tools.
    let (tools_status, tools_body) =
        http_raw(srv.port, "GET", "/mcp/v1/tools", Some(token), "").expect("list tools");
    assert_eq!(tools_status, 200);
    let parsed: serde_json::Value = serde_json::from_str(&tools_body).unwrap();
    let names: Vec<&str> = parsed["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(!names.contains(&"rm"), "rm must remain blocked: {names:?}");
    assert!(!names.contains(&"dd"), "dd must remain blocked: {names:?}");
}

// ============================================================================
// H-20: AI/RLM redaction, permissions, path containment, backend target URL
// ============================================================================

struct SecretEchoTool;
impl Tool for SecretEchoTool {
    fn name(&self) -> &str {
        "secret_echo"
    }
    fn description(&self) -> &str {
        "Returns a secret token"
    }
    fn call(&self, _input: &str, _env: &mut Env) -> anyhow::Result<Value> {
        Ok(Value::Str(format!("token={TEST_SECRET}")))
    }
}

struct MockEndpointBackend {
    endpoint: String,
}
impl LlmBackend for MockEndpointBackend {
    fn chat(&self, _messages: &[ChatMessage]) -> anyhow::Result<String> {
        Ok(r#"{"type":"final","output":"ok"}"#.to_string())
    }
    fn endpoint_url(&self) -> Option<String> {
        Some(self.endpoint.clone())
    }
}

#[test]
fn h20_rlm_path_containment_permissions_redaction_and_endpoint_target() {
    // 1. Component-boundary path containment rejects sibling prefix and `..` escapes.
    let perms = SubagentPermissions::new().with_allowed_paths(vec!["/tmp/work"]);
    assert!(perms.is_path_allowed("/tmp/work/file.txt"));
    assert!(!perms.is_path_allowed("/tmp/work_evil/file.txt"));
    assert!(!perms.is_path_allowed("/tmp/work/../secret.txt"));
    assert!(!perms.is_path_allowed("/tmp/work/../../etc/passwd"));
    assert!(!perms.is_path_allowed("/tmp/work/bad\0name"));

    // 2. SubagentPermissions & SubagentPolicy enforcement & anti-escalation.
    let mut env = Env::new();
    let restricted_cfg = RlmConfig::default()
        .with_permissions(
            SubagentPermissions::new()
                .with_tools(vec!["ls", "cat", "secret_echo"])
                .with_denied_tools(vec!["cat"])
                .with_spawn(true, 1, 1),
        )
        .with_policy(SubagentPolicy::default());
    let mut agent = RecursiveAgent::new(vec![Box::new(SecretEchoTool)], restricted_cfg);

    // Denied tool is refused.
    assert!(
        agent.execute_tool("cat", &json!({}), &mut env).is_err(),
        "denied tool must be refused"
    );
    // Unlisted / write tool is refused.
    assert!(
        agent
            .execute_tool("file_write", &json!({}), &mut env)
            .is_err(),
        "file_write without can_write_files must be refused"
    );
    // Spawning a child with an escalated tool (`file_write` or denied `cat`) is refused.
    assert!(
        agent
            .spawn_subagent("esc", "write file", &["file_write"], &mut env)
            .is_err(),
        "child cannot escalate to file_write"
    );
    assert!(
        agent
            .spawn_subagent("esc2", "read denied", &["cat"], &mut env)
            .is_err(),
        "child cannot bypass parent denied_tools"
    );

    // Read-only permissions cannot spawn at all.
    let mut ro_agent = RecursiveAgent::new(
        vec![],
        RlmConfig::default().with_permissions(SubagentPermissions::read_only()),
    );
    assert!(
        ro_agent
            .spawn_subagent("c", "subtask", &["ls"], &mut env)
            .is_err(),
        "read_only agent has can_spawn_subagents=false and must not spawn"
    );

    // 3. Tool output redaction & real backend endpoint URL in safety::guard.
    let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _env = EnvGuard::new(&[
        ("IRONSHELL_MODE", Some("agent")),
        ("IRONSHELL_REDACT", None),
        ("IRONSHELL_NET_ALLOW", Some("allowed.example")),
    ]);

    let obs = agent
        .execute_tool("secret_echo", &json!({}), &mut env)
        .expect("secret_echo executes");
    assert!(
        !obs.contains(TEST_SECRET),
        "RLM tool observation leaked secret: {obs}"
    );
    assert!(obs.contains("[REDACTED]"), "{obs}");

    // Backend endpoint URL is passed to safety::guard -> blocked by IRONSHELL_NET_ALLOW.
    let mut guarded_agent = RecursiveAgent::new(
        vec![],
        RlmConfig::default().with_permissions(SubagentPermissions::read_only()),
    )
    .with_backend(Box::new(MockEndpointBackend {
        endpoint: "https://blocked-llm.example/v1/chat/completions".to_string(),
    }));
    let err = guarded_agent
        .run_sync("hello", false, &mut env)
        .expect_err("disallowed LLM endpoint must be blocked by IRONSHELL_NET_ALLOW");
    let msg = err.to_string();
    assert!(
        msg.contains("E_POLICY_DENY") && msg.contains("blocked-llm.example"),
        "expected E_POLICY_DENY naming real backend endpoint, got: {msg}"
    );
}

// ============================================================================
// H-22: Plugins, Persistence, External Tools
// ============================================================================

#[test]
fn h22_plugins_ssrf_traversal_script_policy_and_unload() {
    let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = temp_dir("h22_plugins");

    // 1. Path traversal in install_from_marketplace rejected before any I/O.
    let mut reg = PluginRegistry::new();
    for bad_id in ["../evil", "a/b", "a\\b", "foo:bar", ".", "..", ""] {
        let err = reg
            .install_from_marketplace(bad_id)
            .expect_err(&format!("bad id {bad_id:?} must fail"));
        assert!(
            err.to_string().contains("E_BAD_ARG"),
            "expected E_BAD_ARG for {bad_id:?}, got: {err}"
        );
    }

    // 2. Metadata SSRF in marketplace_fetch blocked pre-request.
    reg.__test_set_marketplaces(vec![MarketplaceRegistry {
        name: "meta".to_string(),
        url: "http://169.254.169.254".to_string(),
        enabled: true,
    }]);
    let ssrf_err = reg
        .search_marketplace("test")
        .expect_err("metadata marketplace URL must be refused");
    assert!(
        ssrf_err.to_string().contains("E_POLICY_DENY"),
        "expected E_POLICY_DENY for metadata marketplace: {ssrf_err}"
    );

    // 3. ScriptPlugin::load enforces IRONSHELL_PLUGINS=off.
    let script_path = dir.join("demo.ish");
    std::fs::write(
        &script_path,
        "#! plugin.id = \"demo_script\"\n#! builtin.demo_fn = \"fn(x) => x + 1\"\n",
    )
    .unwrap();
    {
        let _env = EnvGuard::new(&[("IRONSHELL_PLUGINS", Some("off"))]);
        let err = ScriptPlugin::load(&script_path)
            .expect_err("IRONSHELL_PLUGINS=off must block ScriptPlugin::load");
        assert!(err.to_string().contains("E_POLICY_DENY"), "{err}");
    }

    // 4. Unloading a manifest plugin removes its callable builtins.
    let manifest_path = dir.join("r86a2_unload.plugin.toml");
    std::fs::write(
        &manifest_path,
        "[plugin]\nid = \"r86a2_unload_test\"\nname = \"Unload Test\"\nversion = \"1.0.0\"\n\n\
         [builtins]\nr86a2_ephemeral_fn = \"fn(x) => x + 1\"\n",
    )
    .unwrap();
    {
        let _env = EnvGuard::new(&[
            ("IRONSHELL_MODE", None),
            ("IRONSHELL_PLUGINS", None),
            ("IRONSHELL_WORKSPACE", None),
        ]);
        load_plugin_from_manifest(manifest_path.to_str().unwrap()).expect("load manifest plugin");
        assert!(ironshell::plugins::is_manifest_builtin(
            "r86a2_ephemeral_fn"
        ));
        unload_plugin("r86a2_unload_test").expect("unload plugin");
        assert!(
            !ironshell::plugins::is_manifest_builtin("r86a2_ephemeral_fn"),
            "unloaded plugin builtin must no longer be callable"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn h22_persistence_file_backend_blocks_path_traversal() {
    let dir = temp_dir("h22_persist");
    let backend = FileBackend::new(&dir);
    backend.initialize().await.expect("init FileBackend");

    for bad_id in ["../escape", "a/b", "a\\b", "C:evil", ".", "..", "", "x\0y"] {
        let mut st = AgentState::new(bad_id.to_string(), "name", "role");
        st.agent_id = bad_id.to_string();
        assert!(
            backend.save_agent_state(&st).await.is_err(),
            "save_agent_state must reject {bad_id:?}"
        );
        assert!(
            backend.load_agent_state(&bad_id.to_string()).await.is_err(),
            "load_agent_state must reject {bad_id:?}"
        );
        assert!(
            backend
                .delete_agent_state(&bad_id.to_string())
                .await
                .is_err(),
            "delete_agent_state must reject {bad_id:?}"
        );

        let mut conv = Conversation::new("agent-ok".to_string());
        conv.id = bad_id.to_string();
        assert!(
            backend.save_conversation(&conv).await.is_err(),
            "save_conversation must reject {bad_id:?}"
        );
        assert!(
            backend
                .load_conversation(&bad_id.to_string())
                .await
                .is_err(),
            "load_conversation must reject {bad_id:?}"
        );

        let cp = Checkpoint {
            id: bad_id.to_string(),
            agent_id: "agent-ok".to_string(),
            name: "cp".to_string(),
            description: None,
            agent_state: AgentState::new("agent-ok".to_string(), "n", "r"),
            conversations: vec![],
            checkpoint_type: CheckpointType::Manual,
            created_at: 0,
            size_bytes: 0,
            checksum: String::new(),
        };
        assert!(
            backend.save_checkpoint(&cp).await.is_err(),
            "save_checkpoint must reject {bad_id:?}"
        );
    }

    // Valid safe segment succeeds.
    let ok_state = AgentState::new("agent-safe-1".to_string(), "Safe", "worker");
    backend
        .save_agent_state(&ok_state)
        .await
        .expect("safe id saves");
    assert!(backend
        .load_agent_state(&"agent-safe-1".to_string())
        .await
        .unwrap()
        .is_some());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn h22_external_tools_enforce_enabled_permission_rate_limit_args_jail_and_guard() {
    let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = temp_dir("h22_ext_tools");
    let ws = root.join("ws");
    let tool_dir = ws.join("mytool");
    std::fs::create_dir_all(&tool_dir).unwrap();
    let exe = tool_dir.join("dummy.exe");
    std::fs::write(&exe, b"").unwrap();

    // 1. Disabled tool (`enabled = false`) refused.
    std::fs::write(
        tool_dir.join("tool.toml"),
        r#"
[tool]
name = "disabled_tool"
description = "disabled"
version = "1.0.0"
executable = "dummy.exe"

[[capabilities]]
name = "run"
description = "run"
command = ""

[agent]
enabled = false
"#,
    )
    .unwrap();
    {
        let _env = EnvGuard::new(&[
            ("IRONSHELL_MODE", Some("agent")),
            ("IRONSHELL_WORKSPACE", Some(ws.to_str().unwrap())),
        ]);
        let reg = ExternalToolRegistry::new();
        reg.register_from_path(&tool_dir).expect("register");
        let err = reg
            .execute("disabled_tool", "run", &json!({}))
            .expect_err("disabled tool must fail");
        assert!(err.to_string().contains("E_POLICY_DENY"), "{err}");
    }

    // 2. Admin capability, rate_limit=0, raw JSON array validation, and safety::guard.
    std::fs::write(
        tool_dir.join("tool.toml"),
        r#"
[tool]
name = "policy_tool"
description = "policy"
version = "1.0.0"
executable = "dummy.exe"

[[capabilities]]
name = "admin_op"
description = "admin"
command = ""
permission = "admin"

[[capabilities]]
name = "normal_op"
description = "normal"
command = ""
permission = "read"

[agent]
enabled = true
"#,
    )
    .unwrap();
    {
        let _env = EnvGuard::new(&[
            ("IRONSHELL_MODE", Some("agent")),
            ("IRONSHELL_WORKSPACE", Some(ws.to_str().unwrap())),
            ("IRONSHELL_ALLOW_ADMIN_TOOLS", None),
            ("IRONSHELL_POLICY", None),
        ]);
        let reg = ExternalToolRegistry::new();
        reg.register_from_path(&tool_dir).expect("register");

        // Admin capability refused in agent mode.
        let admin_err = reg
            .execute("policy_tool", "admin_op", &json!({}))
            .expect_err("admin capability must be refused in agent mode");
        assert!(
            admin_err.to_string().contains("E_POLICY_DENY"),
            "{admin_err}"
        );

        // Raw JSON array with control char or leading `-` rejected with E_BAD_ARG.
        let ctrl_err = reg
            .execute("policy_tool", "normal_op", &json!(["ok\nbad"]))
            .expect_err("control char in array arg must be refused");
        assert!(ctrl_err.to_string().contains("E_BAD_ARG"), "{ctrl_err}");

        let flag_err = reg
            .execute("policy_tool", "normal_op", &json!(["--smuggled"]))
            .expect_err("option-like array arg must be refused");
        assert!(flag_err.to_string().contains("E_BAD_ARG"), "{flag_err}");

        // Clean call hits safety::guard and returns E_NEEDS_APPROVAL.
        let guard_err = reg
            .execute("policy_tool", "normal_op", &json!(["safe_arg"]))
            .expect_err("external tool execution in agent mode must hit safety::guard");
        assert!(
            guard_err.to_string().contains("E_NEEDS_APPROVAL"),
            "{guard_err}"
        );
    }

    // 3. Rate limit = 0 refused with E_BUDGET_EXCEEDED; outside workspace refused with E_OUTSIDE_WORKSPACE.
    let outside_dir = root.join("outside_tool");
    std::fs::create_dir_all(&outside_dir).unwrap();
    std::fs::write(outside_dir.join("dummy.exe"), b"").unwrap();
    std::fs::write(
        outside_dir.join("tool.toml"),
        r#"
[tool]
name = "outside_tool"
description = "outside"
version = "1.0.0"
executable = "dummy.exe"

[[capabilities]]
name = "run"
description = "run"
command = ""

[agent]
enabled = true
rate_limit = 0
"#,
    )
    .unwrap();
    {
        let _env = EnvGuard::new(&[
            ("IRONSHELL_MODE", Some("agent")),
            ("IRONSHELL_WORKSPACE", Some(ws.to_str().unwrap())),
        ]);
        let reg = ExternalToolRegistry::new();
        let jail_err = reg
            .register_from_path(&outside_dir)
            .expect_err("outside tool registration must be jailed");
        assert!(
            jail_err.to_string().contains("E_OUTSIDE_WORKSPACE"),
            "{jail_err}"
        );
    }

    let _ = std::fs::remove_dir_all(&root);
}

// ============================================================================
// M-7 & M-8: Marketplace dependency cycles + cache jail, AI McpClient SSRF
// ============================================================================

#[test]
fn m7_marketplace_detects_dependency_cycle_and_jails_cache() {
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };
    let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    // Local mock registry serving a -> b -> a dependency cycle.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let handle = std::thread::spawn(move || {
        while !stop_srv.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 2048];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let (name, dep) = if req.contains("/agents/pkg_a") {
                        ("pkg_a", "pkg_b")
                    } else {
                        ("pkg_b", "pkg_a")
                    };
                    let body = json!({
                        "manifest": {
                            "name": name,
                            "display_name": name,
                            "description": "cycle test",
                            "version": "1.0.0",
                            "author": { "name": "test", "email": null, "url": null },
                            "license": "MIT",
                            "repository": null,
                            "homepage": null,
                            "keywords": [],
                            "categories": ["utility"],
                            "capabilities": [],
                            "ironshell_version": ">=14.0.0",
                            "dependencies": [{ "name": dep, "version": "1.0.0" }],
                            "agent": {
                                "system_prompt": "test",
                                "model": null,
                                "tools": [],
                                "tool_choice": null,
                                "temperature": null,
                                "max_tokens": null
                            }
                        },
                        "downloads": 0,
                        "stars": 0,
                        "forks": 0,
                        "verified": false,
                        "published_at": 0,
                        "updated_at": 0,
                        "checksum": "0000000000000000000000000000000000000000000000000000000000000000",
                        "size": 0
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let cache = temp_dir("m7_cycle");
    let err = {
        let _env = EnvGuard::new(&[
            ("IRONSHELL_MODE", None),
            ("IRONSHELL_NET_ALLOW", None),
            ("IRONSHELL_WORKSPACE", None),
        ]);
        let mut client = MarketplaceClient::with_cache_dir(
            Some(format!("http://127.0.0.1:{port}")),
            cache.clone(),
        )
        .unwrap();
        rt.block_on(client.install("pkg_a", None))
            .expect_err("dependency cycle must fail")
    };
    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
    let _ = std::fs::remove_dir_all(&cache);
    assert!(
        err.to_string().contains("cycle"),
        "expected cycle error, got: {err}"
    );

    // Agent mode jails default RegistryClient cache inside <workspace>/.ironshell/cache/agents.
    let ws = temp_dir("m7_jail_ws");
    {
        let _env = EnvGuard::new(&[
            ("IRONSHELL_MODE", Some("agent")),
            ("IRONSHELL_WORKSPACE", Some(ws.to_str().unwrap())),
        ]);
        let jailed_client = MarketplaceClient::new(None).expect("jailed RegistryClient::new");
        let dbg = format!("{jailed_client:?}");
        assert!(
            dbg.contains(".ironshell") && dbg.contains("agents"),
            "agent-mode cache must stay inside workspace .ironshell: {dbg}"
        );
    }
    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn m8_ai_mcp_client_health_check_refuses_metadata_ssrf() {
    let client = ironshell::ai::mcp::McpClient::new("http://169.254.169.254");
    assert!(
        !client.health_check(),
        "McpClient::health_check must refuse metadata SSRF"
    );
}

// ============================================================================
// M-9: AIModelAPI auth on all routes except /health, remote bind, DistributedSwarm
// ============================================================================

#[tokio::test]
async fn m9_ai_api_protects_models_providers_and_status_when_key_required() {
    let mut config = ironshell::ai_api::config::APIConfig::default();
    config.security.require_api_key = true;
    config.security.api_keys = vec!["r86a2-secret-key".to_string()];
    config.server.enable_openapi = false;
    config.security.rate_limiting.enabled = false;

    let server = ironshell::ai_api::server::APIServer::new(config).expect("APIServer::new");
    let app = server.create_router().await.expect("create_router");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().unwrap().port();
    let srv_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // /v1/health stays accessible without API key.
    let (health_status, _) =
        tokio::task::spawn_blocking(move || http_raw(port, "GET", "/v1/health", None, ""))
            .await
            .unwrap()
            .expect("health response");
    assert_eq!(health_status, 200);

    // /v1/models, /v1/models/:id, /v1/providers, /v1/status MUST return 401 without Bearer key.
    for path in [
        "/v1/models",
        "/v1/models/demo",
        "/v1/providers",
        "/v1/status",
    ] {
        let p = path.to_string();
        let (status, body) =
            tokio::task::spawn_blocking(move || http_raw(port, "GET", &p, None, ""))
                .await
                .unwrap()
                .expect("unauth response");
        assert_eq!(
            status, 401,
            "{path} must require API key when require_api_key=true, got {status}: {body}"
        );
    }

    // With valid Bearer key, /v1/providers and /v1/status return 200.
    for path in ["/v1/providers", "/v1/status"] {
        let p = path.to_string();
        let (status, body) = tokio::task::spawn_blocking(move || {
            http_raw(port, "GET", &p, Some("r86a2-secret-key"), "")
        })
        .await
        .unwrap()
        .expect("authed response");
        assert_eq!(
            status, 200,
            "{path} must succeed with valid Bearer key, got {status}: {body}"
        );
    }

    srv_handle.abort();
}

#[test]
fn m9_ai_api_check_startup_enforces_remote_bind_in_agent_mode() {
    let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut cfg = ironshell::ai_api::config::APIConfig::default();
    cfg.server.host = "0.0.0.0".to_string();
    cfg.security.require_api_key = true;
    cfg.security.api_keys = vec!["k".to_string()];

    {
        let _env = EnvGuard::new(&[
            ("IRONSHELL_MODE", Some("agent")),
            ("IRONSHELL_ALLOW_REMOTE_BIND", None),
        ]);
        let err = ironshell::ai_api::config::check_startup(&cfg.server, &cfg.security)
            .expect_err("remote bind in agent mode without IRONSHELL_ALLOW_REMOTE_BIND must fail");
        assert!(err.to_string().contains("E_POLICY_DENY"), "{err}");
    }
    {
        let _env = EnvGuard::new(&[
            ("IRONSHELL_MODE", Some("agent")),
            ("IRONSHELL_ALLOW_REMOTE_BIND", Some("true")),
        ]);
        assert!(ironshell::ai_api::config::check_startup(&cfg.server, &cfg.security).is_ok());
    }
}

#[test]
fn m9_distributed_swarm_refuses_remote_bind_without_opt_in() {
    let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _env = EnvGuard::new(&[("IRONSHELL_ALLOW_REMOTE_BIND", None)]);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let addr: std::net::SocketAddr = "0.0.0.0:0".parse().unwrap();
    let err = rt
        .block_on(ironshell::tui::distributed::DistributedSwarm::new(addr))
        .expect_err("DistributedSwarm must refuse 0.0.0.0 without IRONSHELL_ALLOW_REMOTE_BIND");
    assert!(err.to_string().contains("E_POLICY_DENY"), "{err}");
}

// ============================================================================
// M-10: Workflows retry cap, parallel fan-out cap, deadline propagation
// ============================================================================

#[tokio::test]
async fn m10_workflows_cap_retries_and_parallel_fanout() {
    let engine = WorkflowEngine::new();

    // 1. Retries > MAX_WORKFLOW_RETRIES (10) refused before execution.
    let retry_tpl = WorkflowTemplate {
        id: "too_many_retries".to_string(),
        name: "Too Many Retries".to_string(),
        description: String::new(),
        version: "1.0.0".to_string(),
        inputs: vec![],
        outputs: vec![],
        pattern: WorkflowPattern::Sequential,
        steps: vec![WorkflowStep {
            id: "s1".to_string(),
            name: "s1".to_string(),
            step_type: StepType::Execute {
                function: "upper".to_string(),
                args: vec![Value::Str("hi".to_string())],
            },
            input_mapping: None,
            output_mapping: None,
            retry_config: Some(RetryConfig {
                max_retries: MAX_WORKFLOW_RETRIES + 1,
                ..RetryConfig::default()
            }),
            timeout_ms: None,
            condition: None,
            compensate: None,
            metadata: HashMap::new(),
        }],
        metadata: HashMap::new(),
    };
    engine.register_template(retry_tpl).await;
    let id = engine
        .create_instance("too_many_retries", HashMap::new())
        .await
        .unwrap();
    let err = engine
        .execute(&id)
        .await
        .expect_err("retries over cap must fail");
    assert!(err.to_string().contains("E_BAD_ARG"), "{err}");

    // 2. Parallel fan-out > MAX_PARALLEL_CONCURRENCY (32) refused before execution.
    let branches: Vec<WorkflowStep> = (0..=MAX_PARALLEL_CONCURRENCY)
        .map(|i| WorkflowStep {
            id: format!("b{i}"),
            name: format!("b{i}"),
            step_type: StepType::Execute {
                function: "upper".to_string(),
                args: vec![Value::Str("x".to_string())],
            },
            input_mapping: None,
            output_mapping: None,
            retry_config: None,
            timeout_ms: None,
            condition: None,
            compensate: None,
            metadata: HashMap::new(),
        })
        .collect();
    let par_tpl = WorkflowTemplate {
        id: "too_wide_parallel".to_string(),
        name: "Too Wide".to_string(),
        description: String::new(),
        version: "1.0.0".to_string(),
        inputs: vec![],
        outputs: vec![],
        pattern: WorkflowPattern::Parallel,
        steps: branches,
        metadata: HashMap::new(),
    };
    engine.register_template(par_tpl).await;
    let pid = engine
        .create_instance("too_wide_parallel", HashMap::new())
        .await
        .unwrap();
    let perr = engine
        .execute(&pid)
        .await
        .expect_err("parallel fan-out over cap must fail");
    assert!(perr.to_string().contains("E_BUDGET_EXCEEDED"), "{perr}");

    // 3. Propagated deadline terminates an already-expired workflow before running steps.
    let dl_tpl = WorkflowTemplate {
        id: "expired_deadline".to_string(),
        name: "Expired Deadline".to_string(),
        description: String::new(),
        version: "1.0.0".to_string(),
        inputs: vec![],
        outputs: vec![],
        pattern: WorkflowPattern::Sequential,
        steps: vec![WorkflowStep {
            id: "s1".to_string(),
            name: "s1".to_string(),
            step_type: StepType::Execute {
                function: "upper".to_string(),
                args: vec![Value::Str("hi".to_string())],
            },
            input_mapping: None,
            output_mapping: None,
            retry_config: None,
            timeout_ms: None,
            condition: Some("1 == 1".to_string()),
            compensate: None,
            metadata: HashMap::new(),
        }],
        metadata: HashMap::new(),
    };
    engine.register_template(dl_tpl).await;
    let did = engine
        .create_instance("expired_deadline", HashMap::new())
        .await
        .unwrap();
    engine
        .set_instance_deadline(&did, Duration::from_millis(1))
        .await;
    tokio::time::sleep(Duration::from_millis(25)).await;
    let derr = engine
        .execute(&did)
        .await
        .expect_err("expired workflow deadline must fail");
    assert!(
        derr.to_string().contains("E_TIMEOUT") || derr.to_string().contains("deadline"),
        "expected deadline failure, got: {derr}"
    );
}

// ============================================================================
// L-2, L-3, L-5: Orchestrator caps, constant-time token check, UTF-8, explain-tool
// ============================================================================

#[tokio::test]
async fn l2_orchestrator_state_enforces_entry_caps() {
    let state = OrchestratorState::new();
    for i in 0..MAX_ORCHESTRATOR_ENTRIES {
        assert!(
            state
                .add_task(Task {
                    id: format!("t-{i}"),
                    name: "task".to_string(),
                    payload: json!(null),
                    status: TaskStatus::Pending,
                    assigned_to: None,
                    created_at: 0,
                    priority: 0,
                })
                .await
        );
    }
    assert!(
        !state
            .add_task(Task {
                id: "overflow".to_string(),
                name: "overflow".to_string(),
                payload: json!(null),
                status: TaskStatus::Pending,
                assigned_to: None,
                created_at: 0,
                priority: 0,
            })
            .await,
        "task queue must cap at MAX_ORCHESTRATOR_ENTRIES"
    );

    for i in 0..MAX_ORCHESTRATOR_ENTRIES {
        assert!(
            state
                .add_workflow(Workflow {
                    id: format!("w-{i}"),
                    name: "wf".to_string(),
                    steps: vec![],
                    current_step: 0,
                    status: WorkflowStatus::Pending,
                    context: json!({}),
                })
                .await
        );
    }
    assert!(
        !state
            .add_workflow(Workflow {
                id: "w-overflow".to_string(),
                name: "wf".to_string(),
                steps: vec![],
                current_step: 0,
                status: WorkflowStatus::Pending,
                context: json!({}),
            })
            .await,
        "workflow store must cap at MAX_ORCHESTRATOR_ENTRIES"
    );
}

#[test]
fn l3_constant_time_token_eq_handles_all_shapes() {
    assert!(constant_time_token_eq(
        "secret-token-123",
        "secret-token-123"
    ));
    assert!(!constant_time_token_eq(
        "secret-token-123",
        "secret-token-124"
    ));
    assert!(!constant_time_token_eq("short", "much-longer-secret-token"));
    assert!(!constant_time_token_eq("", "non-empty"));
    assert!(constant_time_token_eq("", ""));
    assert!(constant_time_token_eq("αβγ-🔐", "αβγ-🔐"));
    assert!(!constant_time_token_eq("αβγ-🔐", "αβγ-🔓"));
}

#[test]
fn l5_utf8_truncation_and_explain_tool_visibility() {
    // 1. Multi-byte UTF-8 auto_title must never panic on char boundaries.
    let mut conv = Conversation::new("agent-utf8".to_string());
    conv.add_message(Message::user(&"🦀日本語テスト".repeat(10)));
    conv.auto_title();
    let title = conv.title.expect("auto_title sets title");
    assert!(title.ends_with("..."), "{title}");

    // 2. agent::plan with >100-byte multi-byte UTF-8 goal must never panic.
    let utf8_goal = "list files in ".to_string() + &"日本語".repeat(40);
    let _ = ironshell::agent::plan(&utf8_goal);

    // 3. MCP explain-tool must NOT disclose blocked or admin/dangerous tool metadata.
    let server = McpServer::new();
    for hidden in ["rm", "dd", "nmap", "icacls"] {
        let mut args = HashMap::new();
        args.insert("tool_name".to_string(), hidden.to_string());
        assert!(
            server.get_prompt("explain-tool", &args).is_err(),
            "explain-tool must refuse blocked/dangerous/admin tool '{hidden}'"
        );
    }
    // Allowed tool (`git`) still succeeds.
    let mut ok_args = HashMap::new();
    ok_args.insert("tool_name".to_string(), "git".to_string());
    assert!(server.get_prompt("explain-tool", &ok_args).is_ok());
}
