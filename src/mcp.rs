//! Model Context Protocol (MCP) Server Implementation
//!
//! This module provides a comprehensive MCP server that exposes IronShell's
//! OS tools database through the Model Context Protocol, enabling AI agents
//! to discover and execute tools in a standardized way.
//!
//! Features:
//! - Full MCP protocol compliance
//! - Tool discovery and execution
//! - Schema generation for function calling
//! - Safety level enforcement
//! - Cross-platform command translation

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as JsonValue};
use std::collections::HashMap;
use std::sync::Arc;

use crate::os_tools::{
    OSTool, OSToolsDatabase, OperatingSystem, ParameterType, SafetyLevel, ToolCategory,
};

/// RAII scope that resets `safety::ENV_BOUND` on entry and restores the
/// previous state on drop (even on panic or early return).
struct BuiltinCallScope(bool);

impl BuiltinCallScope {
    fn enter() -> Self {
        Self(crate::safety::begin_builtin_call())
    }
}

impl Drop for BuiltinCallScope {
    fn drop(&mut self) {
        crate::safety::end_builtin_call(self.0);
    }
}

fn mcp_redact(text: String) -> String {
    if crate::safety::current_mode() == crate::safety::Mode::Agent
        && crate::safety::redaction_enabled()
    {
        crate::safety::redact_str(&text).0
    } else {
        text
    }
}

/// A coded error for the MCP module (`builtin` = "mcp"). The remote client and
/// the serve command build these so a caller can tell a failed remote call (`Io`)
/// from a bad address (`BadArg`) or a policy refusal (`PolicyDeny`).
fn mcp_coded(code: crate::safety::ErrorCode, message: String, hint: &str) -> anyhow::Error {
    anyhow::Error::new(crate::safety::SafetyError {
        code,
        message,
        builtin: "mcp".to_string(),
        hint: hint.to_string(),
        approval: None,
        did_you_mean: Vec::new(),
        expected: String::new(),
        got: String::new(),
        extra: serde_json::Map::new(),
    })
}

/// Check caller-supplied OS tool arguments before anything is spawned.
///
/// A parameter that declares allowed values (`enum_values`, such as curl's
/// `method`) must hold one of them. A string value beginning with `-` is
/// refused, because the tool would parse it as an option: `method: "-o"` made
/// curl write its response to whatever path the next argument named. The one
/// exception is a parameter declared as a flag, which here means a parameter
/// whose name begins with `-`; no OS tool declares one today.
fn validate_tool_args(tool: &OSTool, args: &HashMap<String, JsonValue>) -> Result<()> {
    for param in &tool.parameters {
        let Some(value) = args.get(&param.name) else {
            continue;
        };
        if !param.enum_values.is_empty() {
            let allowed = matches!(value, JsonValue::String(s) if param.enum_values.contains(s));
            if !allowed {
                return Err(mcp_coded(
                    crate::safety::ErrorCode::BadArg,
                    format!(
                        "{}: '{}' must be one of [{}]",
                        tool.name,
                        param.name,
                        param.enum_values.join(", ")
                    ),
                    "pass one of the listed values for this parameter",
                ));
            }
        }
        if param.name.starts_with('-') {
            continue;
        }
        // Reject negative numeric arguments: rendered as `-N` without `--`, CLI
        // tools parse them as flags (e.g., `-5`, `-1`).
        let has_negative_number = match value {
            JsonValue::Number(n) => {
                n.as_i64().is_some_and(|v| v < 0) || n.as_f64().is_some_and(|v| v < 0.0)
            }
            JsonValue::Array(items) => items.iter().any(|v| {
                v.as_number().is_some_and(|n| {
                    n.as_i64().is_some_and(|i| i < 0) || n.as_f64().is_some_and(|f| f < 0.0)
                })
            }),
            _ => false,
        };
        if has_negative_number {
            return Err(mcp_coded(
                crate::safety::ErrorCode::BadArg,
                format!(
                    "{}: '{}' must not be negative (tools parse a leading '-' as a flag)",
                    tool.name, param.name
                ),
                "pass a non-negative number for this parameter",
            ));
        }
        let strings: Vec<&str> = match value {
            JsonValue::String(s) => vec![s.as_str()],
            JsonValue::Array(items) => items.iter().filter_map(|v| v.as_str()).collect(),
            _ => Vec::new(),
        };
        let allow_multiline = matches!(
            param.name.as_str(),
            "data" | "program" | "expression" | "query" | "filter" | "prompt" | "code"
        );
        for s in &strings {
            let bad_ctrl = if allow_multiline {
                s.contains('\0')
            } else {
                s.chars().any(char::is_control)
            };
            if bad_ctrl {
                return Err(mcp_coded(
                    crate::safety::ErrorCode::BadArg,
                    format!(
                        "{}: '{}' contains a control character, which is not permitted",
                        tool.name, param.name
                    ),
                    "remove CR, LF, NUL, and other control characters from this parameter",
                ));
            }
        }
        if let Some(bad) = strings.iter().find(|s| s.starts_with('-')) {
            return Err(mcp_coded(
                crate::safety::ErrorCode::BadArg,
                format!(
                    "{}: '{}' is an option-like value {:?}, which the tool would read as a flag",
                    tool.name, param.name, bad
                ),
                "pass a value that does not begin with '-'; a path that does is reachable as ./-name",
            ));
        }
        // On Windows (or Windows-only tools), guard against `/` option switches
        // on non-Path, non-Url parameters.
        let windows_tool = cfg!(windows)
            || (tool.supported_os.len() == 1
                && tool.supported_os.contains(&OperatingSystem::Windows));
        if windows_tool
            && !matches!(param.param_type, ParameterType::Path | ParameterType::Url)
            && !matches!(tool.name.as_str(), "sed" | "awk")
        {
            if let Some(bad) = strings.iter().find(|s| {
                s.starts_with('/') && s.len() >= 2 && s.as_bytes()[1].is_ascii_alphanumeric()
            }) {
                return Err(mcp_coded(
                    crate::safety::ErrorCode::BadArg,
                    format!(
                        "{}: '{}' looks like a Windows '/' switch ({:?}), which is not permitted",
                        tool.name, param.name, bad
                    ),
                    "pass a plain value without a leading '/' switch",
                ));
            }
        }
    }
    Ok(())
}

/// Allowed HTTP methods for the MCP `curl` OS tool.
const ALLOWED_CURL_METHODS: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];

/// Mandatory leading flags passed to `curl` before any caller arguments.
/// `-q` MUST be the very first argument so curl does not read `~/.curlrc`.
/// `-g` (`--globoff`) disables `[1-100000]` URL glob amplification.
pub(crate) fn curl_spawn_prefix() -> &'static [&'static str] {
    &["-q", "-g", "--proto", "=http,https", "--max-redirs", "0"]
}

/// The argv of a call to the `curl` OS tool, built from its declared parameters
/// alone: `method` becomes `-X <method>`, each `headers` item `-H <item>`, `data`
/// `--data-raw <data>`, and `url` follows `--`, so no value is read as an option.
/// The values used to be passed as bare arguments, so curl took `GET` for a URL.
///
/// `--data-raw` rather than `--data`, because `--data` reads a file for a value
/// beginning with `@`. A header beginning with `@` names a file of headers, so it
/// is refused. `output` is refused too: curl would write the response to that
/// path, which the argument checks never judge against the workspace, and the
/// response is returned as the tool's output anyway.
///
/// Pure, so the mapping can be tested without a network.
fn curl_argv(args: &HashMap<String, JsonValue>) -> Result<Vec<String>> {
    if args.contains_key("output") {
        return Err(curl_refusal(
            "output",
            "is not supported: the response is returned as the tool's output",
        ));
    }
    // A string the tool would read as an option is refused, and so is any other type.
    let text = |name: &str, value: &JsonValue| -> Result<String> {
        match value {
            JsonValue::String(s) if s.starts_with('-') => Err(curl_refusal(
                name,
                "begins with '-', which curl would read as an option",
            )),
            JsonValue::String(s) => Ok(s.clone()),
            _ => Err(curl_refusal(name, "must be a string")),
        }
    };
    let mut argv = Vec::new();
    if let Some(method) = args.get("method") {
        let m = text("method", method)?;
        if m.chars().any(char::is_control) {
            return Err(curl_refusal("method", "contains a control character"));
        }
        if !ALLOWED_CURL_METHODS.contains(&m.as_str()) {
            return Err(curl_refusal(
                "method",
                &format!("must be one of [{}]", ALLOWED_CURL_METHODS.join(", ")),
            ));
        }
        argv.push("-X".to_string());
        argv.push(m);
    }
    let headers: Vec<&JsonValue> = match args.get("headers") {
        None => Vec::new(),
        Some(JsonValue::Array(items)) => items.iter().collect(),
        Some(single) => vec![single],
    };
    for header in headers {
        let line = text("headers", header)?;
        if line.chars().any(char::is_control) {
            return Err(curl_refusal("headers", "contains a control character"));
        }
        if line.starts_with('@') {
            return Err(curl_refusal(
                "headers",
                "begins with '@', which curl reads as a file of headers",
            ));
        }
        argv.push("-H".to_string());
        argv.push(line);
    }
    if let Some(data) = args.get("data") {
        let body = match data {
            JsonValue::Number(n) => text("data", &JsonValue::String(n.to_string()))?,
            other => text("data", other)?,
        };
        if body.contains('\0') {
            return Err(curl_refusal("data", "contains a NUL byte"));
        }
        argv.push("--data-raw".to_string());
        argv.push(body);
    }
    let url = match args.get("url") {
        Some(value) => text("url", value)?,
        None => return Err(curl_refusal("url", "is required")),
    };
    if url.chars().any(char::is_control) {
        return Err(curl_refusal("url", "contains a control character"));
    }
    // Only HTTP(S): curl also reads file://, dict://, gopher:// and others, and
    // a file:// URL would return a local file as the tool's output.
    let lower = url.to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return Err(curl_refusal("url", "must be an http:// or https:// URL"));
    }
    argv.push("--".to_string());
    argv.push(url);
    Ok(argv)
}

/// Pre-approval validation for the MCP `curl` OS tool: validates argument shapes
/// via [`curl_argv`], enforces URL syntax and SSRF literal-host policy
/// (`169.254.169.254` / metadata / private-in-agent-mode), and enforces
/// `IRONSHELL_NET_ALLOW` egress policy before any approval token is issued.
pub(crate) fn preflight_curl_args(args: &HashMap<String, JsonValue>) -> Result<String> {
    let argv = curl_argv(args)?;
    let url = argv
        .last()
        .cloned()
        .ok_or_else(|| curl_refusal("url", "is required"))?;
    url::Url::parse(&url)
        .map_err(|e| crate::safety::bad_arg("curl", "an absolute http(s) URL", &e.to_string()))?;
    crate::security::refuse_literal_internal_url("curl", &url)?;
    crate::safety::check_egress("curl", std::slice::from_ref(&url))?;
    Ok(url)
}

fn is_network_os_tool(tool: &OSTool) -> bool {
    matches!(
        tool.category,
        ToolCategory::NetworkTools
            | ToolCategory::WebTools
            | ToolCategory::Reconnaissance
            | ToolCategory::CyberSecurity
    ) || matches!(
        tool.name.as_str(),
        "wget"
            | "httpie"
            | "xh"
            | "curl"
            | "websocat"
            | "nc"
            | "netcat"
            | "socat"
            | "nmap"
            | "ssh"
            | "scp"
            | "rsync"
            | "grpcurl"
            | "hey"
            | "wrk"
            | "vegeta"
            | "yt-dlp"
            | "dig"
            | "nslookup"
            | "traceroute"
            | "ping"
            | "mtr"
            | "ngrok"
            | "cloudflared"
            | "openssl"
    )
}

fn is_remote_scp_spec(s: &str) -> bool {
    if let Some((before, _)) = s.split_once(':') {
        // A single ASCII letter followed by ':' is a Windows drive path, not user@host:path.
        before.len() > 1 && !before.contains('/') && !before.contains('\\')
    } else {
        false
    }
}

fn extract_host_from_target(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let after_user = s.rsplit_once('@').map(|(_, h)| h).unwrap_or(s);
    if let Some(rest) = after_user.strip_prefix('[') {
        let host = rest.split(']').next()?;
        return (!host.is_empty()).then(|| host.to_string());
    }
    let before_path = after_user.split('/').next().unwrap_or(after_user);
    // Strip single :port or :remote_path, while keeping bare IPv6 literals intact.
    let host = if before_path.matches(':').count() == 1 {
        before_path.split(':').next().unwrap_or(before_path)
    } else {
        before_path
    };
    (!host.is_empty()).then(|| host.to_string())
}

fn check_network_url_or_host(
    builtin: &str,
    raw: &str,
    allow_ws: bool,
    urls_out: &mut Vec<String>,
) -> Result<()> {
    if raw.chars().any(char::is_control) {
        return Err(crate::safety::bad_arg(
            builtin,
            "a URL or host without control characters",
            raw,
        ));
    }
    if let Some((scheme, rest)) = raw.split_once("://") {
        let scheme_lc = scheme.to_ascii_lowercase();
        let http_url = match scheme_lc.as_str() {
            "http" | "https" => raw.to_string(),
            "ws" if allow_ws => format!("http://{rest}"),
            "wss" if allow_ws => format!("https://{rest}"),
            _ => {
                return Err(crate::safety::policy_deny(
                    builtin,
                    format!("{builtin}: URL scheme '{scheme}://' is not permitted"),
                    "only http:// and https:// URLs are permitted",
                ));
            }
        };
        url::Url::parse(&http_url)
            .map_err(|e| crate::safety::bad_arg(builtin, "a valid absolute URL", &e.to_string()))?;
        crate::security::refuse_literal_internal_url(builtin, &http_url)?;
        crate::safety::check_egress(builtin, std::slice::from_ref(&http_url))?;
        urls_out.push(http_url);
        return Ok(());
    }
    if let Some(host) = extract_host_from_target(raw) {
        crate::safety::refuse_metadata_host(builtin, &host)?;
        let synth = if host.contains(':') {
            format!("http://[{host}]/")
        } else {
            format!("http://{host}/")
        };
        crate::security::refuse_literal_internal_url(builtin, &synth)?;
        crate::safety::check_egress(builtin, std::slice::from_ref(&synth))?;
    }
    Ok(())
}

fn check_os_tool_write_path(builtin: &str, path: &str) -> Result<()> {
    let resolved = crate::safety::resolve_path_str(path);
    crate::safety::check_write_jail_target(builtin, crate::safety::Effect::WriteLocal, &resolved)?;
    crate::security::refuse_key_edit(builtin, &resolved)?;
    if cfg!(windows) {
        if let Some(e) = crate::safety::windows_name_refusal(builtin, &resolved) {
            return Err(e.into());
        }
    }
    Ok(())
}

/// Pre-approval validation across ALL MCP OS tools: enforces SSRF / egress on
/// network tools and URL arguments, plus workspace read/write jail, private-key
/// refusal, and governance/`.git` protection on filesystem/text/archive tools
/// BEFORE any approval token is issued. Returns any HTTP(S) URLs discovered so
/// the caller can also run DNS-resolution checks right before spawn.
fn preflight_os_tool_args(tool: &OSTool, args: &HashMap<String, JsonValue>) -> Result<Vec<String>> {
    if tool.name == "curl" {
        return Ok(vec![preflight_curl_args(args)?]);
    }
    let is_net = is_network_os_tool(tool);
    let allow_ws = matches!(tool.name.as_str(), "websocat");
    let mut urls = Vec::new();
    let mut keys: Vec<&String> = args.keys().collect();
    keys.sort();

    let sed_in_place = tool.name == "sed"
        && matches!(
            args.get("in_place"),
            Some(JsonValue::Bool(true)) | Some(JsonValue::String(_))
        );

    for key in keys {
        let param = tool.parameters.iter().find(|p| &p.name == key);
        let param_type = param.map(|p| &p.param_type);
        let values: Vec<&str> = match &args[key] {
            JsonValue::String(s) => vec![s.as_str()],
            JsonValue::Array(items) => items.iter().filter_map(|v| v.as_str()).collect(),
            _ => Vec::new(),
        };
        if values.is_empty() {
            continue;
        }

        let is_url_param = matches!(
            param_type,
            Some(ParameterType::Url) | Some(ParameterType::IpAddr)
        ) || (is_net
            && matches!(
                key.as_str(),
                "url"
                    | "uri"
                    | "host"
                    | "hostname"
                    | "target"
                    | "address"
                    | "domain"
                    | "endpoint"
                    | "server"
                    | "proxy"
            ));
        let is_remote_transfer_param = matches!(tool.name.as_str(), "scp" | "rsync")
            && matches!(key.as_str(), "source" | "destination" | "dest");

        let is_path_param = matches!(param_type, Some(ParameterType::Path))
            || matches!(
                key.as_str(),
                "path"
                    | "file"
                    | "file1"
                    | "file2"
                    | "files"
                    | "source"
                    | "destination"
                    | "dest"
                    | "output"
                    | "out"
                    | "input"
                    | "dir"
                    | "directory"
                    | "logdir"
                    | "database"
                    | "identity_file"
                    | "archive"
                    | "collection"
                    | "script"
                    | "config"
            );

        for raw in values {
            if raw.is_empty() {
                continue;
            }
            if raw.contains("://")
                || is_url_param
                || (is_remote_transfer_param && is_remote_scp_spec(raw))
            {
                check_network_url_or_host(&tool.name, raw, allow_ws, &mut urls)?;
                continue;
            }
            if is_path_param {
                let is_write = matches!(key.as_str(), "destination" | "dest" | "output" | "out")
                    || (key == "file"
                        && (matches!(
                            tool.name.as_str(),
                            "tee" | "chmod" | "icacls" | "zip" | "tar" | "7z" | "unzip"
                        ) || sed_in_place))
                    || (key == "path"
                        && matches!(
                            tool.name.as_str(),
                            "chmod" | "icacls" | "rm" | "del" | "mkdir"
                        ))
                    || (key == "source" && matches!(tool.name.as_str(), "mv"));

                let is_read = !(key == "file" && tool.name == "tee")
                    && !matches!(key.as_str(), "destination" | "dest" | "output" | "out");

                if is_read {
                    crate::security::check_read_jail(&tool.name, raw)?;
                    crate::security::refuse_private_key_in_path_or_dir(&tool.name, raw)?;
                }
                if is_write {
                    check_os_tool_write_path(&tool.name, raw)?;
                }
            }
        }
    }

    // Archive extraction tools write into the current directory when no explicit
    // output directory is supplied; verify the working target is inside the jail.
    if matches!(tool.name.as_str(), "unzip" | "tar" | "7z") {
        check_os_tool_write_path(&tool.name, ".")?;
    }

    Ok(urls)
}

/// Render the exact positional/flag argv that will be passed to the OS tool
/// process (excluding the binary name itself). Used both to bind approval
/// context (`blast_radius["args"]` -> `safety::bind_exec_context`) and to build
/// the spawned `Command`.
fn render_tool_argv(tool: &OSTool, args: &HashMap<String, JsonValue>) -> Result<Vec<String>> {
    if tool.name == "curl" {
        return curl_argv(args);
    }
    let mut argv = Vec::new();
    for param in &tool.parameters {
        if let Some(value) = args.get(&param.name) {
            match value {
                JsonValue::String(s) => argv.push(s.clone()),
                JsonValue::Bool(true) => {
                    if let Some(ref default) = param.default_value {
                        if default == "false" {
                            argv.push(format!("-{}", param.name.chars().next().unwrap_or('?')));
                        }
                    }
                }
                JsonValue::Number(n) => argv.push(n.to_string()),
                JsonValue::Array(arr) => {
                    for item in arr {
                        if let JsonValue::String(s) = item {
                            argv.push(s.clone());
                        }
                    }
                }
                _ => {}
            }
        }
    }
    Ok(argv)
}

fn curl_refusal(param: &str, why: &str) -> anyhow::Error {
    mcp_coded(
        crate::safety::ErrorCode::BadArg,
        format!("curl: '{param}' {why}"),
        "pass a value of the declared type that does not begin with '-' (or '@' for headers)",
    )
}

const MCP_REMOTE_UNREACHABLE: &str =
    "the remote MCP server could not be reached; check the endpoint URL and that the server is running";
const MCP_REMOTE_STATUS: &str =
    "the remote MCP server answered with an error status; check the endpoint and the server's logs";
const MCP_REMOTE_BODY: &str =
    "the remote MCP server sent a body this client cannot parse; check that it speaks MCP over this endpoint";

/// How long a catalogue tool may run for one `mcp_call` before it is killed.
const MCP_TOOL_TIMEOUT_SECS: u64 = 60;
/// The most output of one stream a tool result carries back to the caller.
const MCP_TOOL_OUTPUT_CAP: usize = 256 * 1024;
/// The longest JSON-RPC request line `ish mcp stdio` reads. A client line was
/// read whole, so one with no newline could exhaust memory.
const MCP_MAX_REQUEST_BYTES: usize = 16 * 1024 * 1024;

// ============================================================================
// MCP Protocol Types
// ============================================================================

/// MCP Tool definition for protocol communication
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpTool {
    pub name: String,
    pub description: String,
    #[serde(rename = "inputSchema")]
    pub input_schema: JsonValue,
}

/// MCP Tool call request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpToolCall {
    pub name: String,
    pub arguments: HashMap<String, JsonValue>,
}

/// MCP Tool call result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpToolResult {
    pub content: Vec<McpContent>,
    #[serde(rename = "isError", skip_serializing_if = "Option::is_none")]
    pub is_error: Option<bool>,
    /// The result as JSON (an object; a non-object value is wrapped as `{"result": value}`),
    /// beside the text, as protocol 2025-06-18 allows.
    #[serde(
        rename = "structuredContent",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub structured_content: Option<JsonValue>,
}

/// MCP Content block
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum McpContent {
    #[serde(rename = "text")]
    Text { text: String },
    #[serde(rename = "image")]
    Image { data: String, mime_type: String },
    #[serde(rename = "resource")]
    Resource {
        uri: String,
        mime_type: Option<String>,
    },
}

/// MCP Resource definition
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpResource {
    pub uri: String,
    pub name: String,
    pub description: Option<String>,
    #[serde(rename = "mimeType", skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
}

/// MCP Prompt definition
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpPrompt {
    pub name: String,
    pub description: Option<String>,
    pub arguments: Option<Vec<McpPromptArgument>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpPromptArgument {
    pub name: String,
    pub description: Option<String>,
    pub required: Option<bool>,
}

/// MCP Server capabilities
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpCapabilities {
    pub tools: Option<McpToolsCapability>,
    pub resources: Option<McpResourcesCapability>,
    pub prompts: Option<McpPromptsCapability>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpToolsCapability {
    #[serde(rename = "listChanged")]
    pub list_changed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpResourcesCapability {
    pub subscribe: bool,
    #[serde(rename = "listChanged")]
    pub list_changed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpPromptsCapability {
    #[serde(rename = "listChanged")]
    pub list_changed: bool,
}

/// MCP Server information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpServerInfo {
    pub name: String,
    pub version: String,
}

/// The MCP protocol versions this server speaks, newest first.
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];

/// The protocol version `initialize` answers with: the client's requested
/// version when the server supports it, otherwise the newest version it
/// supports. A missing or unknown request gets the newest.
pub fn negotiate_protocol_version(requested: Option<&str>) -> &'static str {
    requested
        .and_then(|r| {
            SUPPORTED_PROTOCOL_VERSIONS
                .iter()
                .copied()
                .find(|v| *v == r)
        })
        .unwrap_or(SUPPORTED_PROTOCOL_VERSIONS[0])
}

/// MCP Initialize response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpInitializeResult {
    #[serde(rename = "protocolVersion")]
    pub protocol_version: String,
    pub capabilities: McpCapabilities,
    #[serde(rename = "serverInfo")]
    pub server_info: McpServerInfo,
}

// ============================================================================
// MCP Server Implementation
// ============================================================================

/// MCP Server configuration
#[derive(Debug, Clone)]
pub struct McpConfig {
    /// Maximum safety level allowed for tool execution
    pub max_safety_level: SafetyLevel,
    /// Whether to allow admin-requiring tools
    pub allow_admin_tools: bool,
    /// Allowed tool categories (None = all)
    pub allowed_categories: Option<Vec<ToolCategory>>,
    /// Explicitly blocked tools
    pub blocked_tools: Vec<String>,
    /// Timeout for tool execution in seconds
    pub execution_timeout: u64,
}

impl Default for McpConfig {
    fn default() -> Self {
        Self {
            max_safety_level: SafetyLevel::Caution,
            allow_admin_tools: false,
            allowed_categories: None,
            blocked_tools: vec![
                "rm".to_string(),
                "del".to_string(),
                "format".to_string(),
                "dd".to_string(),
            ],
            execution_timeout: 30,
        }
    }
}

/// IronShell MCP Server
pub struct McpServer {
    tools_db: Arc<OSToolsDatabase>,
    config: McpConfig,
    /// Registered tools (filtered by config)
    registered_tools: HashMap<String, McpTool>,
}

impl McpServer {
    /// Create a new MCP server with default configuration
    pub fn new() -> Self {
        Self::with_config(McpConfig::default())
    }

    /// Create a new MCP server with custom configuration
    pub fn with_config(config: McpConfig) -> Self {
        let tools_db = Arc::new(OSToolsDatabase::new());
        let mut server = Self {
            tools_db,
            config,
            registered_tools: HashMap::new(),
        };
        server.register_all_tools();
        server
    }

    /// Register all available tools based on configuration
    fn register_all_tools(&mut self) {
        let current_os = OperatingSystem::current();

        for (name, tool) in &self.tools_db.tools {
            // Skip blocked tools
            if self.config.blocked_tools.contains(name) {
                continue;
            }

            // Check safety level
            if !self.is_safety_level_allowed(&tool.safety_level) {
                continue;
            }

            // Check admin requirement
            if tool.requires_admin && !self.config.allow_admin_tools {
                continue;
            }

            // Check category filter
            if let Some(ref allowed) = self.config.allowed_categories {
                if !allowed.contains(&tool.category) {
                    continue;
                }
            }

            // Check OS compatibility
            if !tool.supported_os.contains(&current_os) {
                continue;
            }

            // Register the tool
            self.registered_tools
                .insert(name.clone(), self.tool_to_mcp_tool(tool));
        }
    }

    /// Check if a safety level is allowed
    fn is_safety_level_allowed(&self, level: &SafetyLevel) -> bool {
        match (&self.config.max_safety_level, level) {
            (SafetyLevel::Safe, SafetyLevel::Safe) => true,
            (SafetyLevel::Caution, SafetyLevel::Safe | SafetyLevel::Caution) => true,
            (
                SafetyLevel::Dangerous,
                SafetyLevel::Safe | SafetyLevel::Caution | SafetyLevel::Dangerous,
            ) => true,
            (SafetyLevel::Critical, _) => true,
            _ => false,
        }
    }

    /// Convert an OSTool to MCP tool format
    fn tool_to_mcp_tool(&self, tool: &OSTool) -> McpTool {
        // A name that a builtin of its own serves runs that builtin (see
        // `handle_call_tool`), so the schema is the builtin's: the OS tool's
        // parameter names (`file` for `wc`, `sort`, `strings`, `bat`) were
        // refused by it as unknown arguments (round 100a S-L2).
        let input_schema = match Self::served_builtin_signature(&tool.name) {
            Some(sig) => crate::agent_api::signature_json_schema(sig),
            None => tool.to_openai_function_schema()["function"]["parameters"].clone(),
        };
        McpTool {
            name: tool.name.clone(),
            description: tool.description.clone(),
            input_schema,
        }
    }

    /// The signature of the builtin that a call of the tool `name` runs in
    /// place of the OS tool, when there is one.
    fn served_builtin_signature(name: &str) -> Option<&'static crate::signature::Signature> {
        crate::signature::signature_of(name)
            .filter(|sig| sig.name == name && crate::builtins::is_served(name))
    }

    /// Handle MCP initialize request
    pub fn initialize(&self) -> McpInitializeResult {
        McpInitializeResult {
            protocol_version: negotiate_protocol_version(None).to_string(),
            capabilities: McpCapabilities {
                tools: Some(McpToolsCapability { list_changed: true }),
                resources: Some(McpResourcesCapability {
                    subscribe: false,
                    list_changed: true,
                }),
                prompts: Some(McpPromptsCapability {
                    list_changed: false,
                }),
            },
            server_info: McpServerInfo {
                name: "ironshell-mcp".to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
            },
        }
    }

    /// List all available tools
    pub fn list_tools(&self) -> Vec<McpTool> {
        self.registered_tools.values().cloned().collect()
    }

    /// The name of the compact-mode meta-tool that invokes any builtin by name.
    pub const META_INVOKE_TOOL: &'static str = "ironshell";

    /// Whether the MCP tool surface is in compact discovery mode (the default).
    /// `IRONSHELL_MCP_TOOLS=all` (or `full`) restores the flat per-builtin listing.
    fn tools_compact_mode() -> bool {
        match std::env::var("IRONSHELL_MCP_TOOLS") {
            Ok(v) => !(v.eq_ignore_ascii_case("all") || v.eq_ignore_ascii_case("full")),
            Err(_) => true,
        }
    }

    /// Expose IronShell's builtins to an MCP agent. By **default** this is the
    /// *compact discovery surface* — three meta-tools instead of ~1k individual
    /// tool definitions, which otherwise cost ~26k tokens of standing context every
    /// session (measured: `examples/standing_context.rs`). The agent indexes the
    /// catalog via `ontology_manifest`, expands a slice with `ontology_describe`,
    /// and invokes any builtin through the `ironshell` meta-tool — all routed through
    /// [`Self::call_builtin`], so effect policy / approval / jail / audit apply
    /// unchanged. Set `IRONSHELL_MCP_TOOLS=all` for the flat, per-builtin `x-effect`
    /// listing (every operation's danger level visible up front).
    pub fn list_builtin_tools(&self) -> Vec<McpTool> {
        if Self::tools_compact_mode() {
            Self::compact_discovery_tools()
        } else {
            Self::full_builtin_tools()
        }
    }

    /// The compact discovery surface (default): `ontology_manifest` +
    /// `ontology_describe` (progressive disclosure of the catalog) and the `ironshell`
    /// invoke meta-tool. Effect classes remain discoverable per-category in the
    /// manifest and per-builtin via describe; enforcement is unchanged on call.
    fn compact_discovery_tools() -> Vec<McpTool> {
        vec![
            McpTool {
                name: "ontology_manifest".to_string(),
                description: "List IronShell's builtin categories (name, count, effect classes) — the compact index of the full toolset. Call with no args, then ontology_describe(\"<category>\") to expand a slice.".to_string(),
                input_schema: serde_json::json!({ "type": "object", "properties": {} }),
            },
            McpTool {
                name: "ontology_describe".to_string(),
                description: "Expand one slice of the ontology: a category name -> its builtins (name, signature, effect); or a builtin name -> full detail (params, examples, effect class). Arg: name, a category or builtin name; or args, an array holding that one name.".to_string(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "name": { "type": "string", "description": "a category or builtin name" },
                        "args": { "type": "array", "description": "[query]: a category or builtin name" }
                    },
                }),
            },
            McpTool {
                name: Self::META_INVOKE_TOOL.to_string(),
                description: "Invoke any IronShell builtin by name (discover names via ontology_manifest / ontology_describe, and check a builtin's effect class there before invoking a destructive one). Runs under the same effect policy / approval / workspace jail / audit as every builtin.".to_string(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "name": { "type": "string", "description": "builtin name to invoke; `builtin` is accepted as an alias of `name`" },
                        "builtin": { "type": "string", "description": "alias of `name`" },
                        "args": {
                            "type": ["array", "object"],
                            "description": "the arguments: an array in parameter order, or an object keyed by parameter name (subject is the piped value)"
                        }
                    },
                    "anyOf": [{ "required": ["name"] }, { "required": ["builtin"] }],
                }),
            },
        ]
    }

    /// The flat per-builtin listing (`IRONSHELL_MCP_TOOLS=all`): every builtin as its
    /// own MCP tool, annotated with its safety effect class under `x-effect`.
    fn full_builtin_tools() -> Vec<McpTool> {
        crate::agent_api::builtin_tool_specs()
            .into_iter()
            .filter_map(|spec| {
                let name = spec.get("name").and_then(|v| v.as_str())?.to_string();
                let desc = spec
                    .get("description")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let sig = spec.get("signature").and_then(|v| v.as_str()).unwrap_or("");
                let effect = spec
                    .get("effect")
                    .and_then(|v| v.as_str())
                    .unwrap_or("pure");
                // The proven return shape, when there is one. Lets an agent
                // compose against the result without a discovery call first.
                let returns = spec.get("returns").and_then(|v| v.as_str());
                let mut input_schema = serde_json::json!({
                    "type": "object",
                    "properties": {
                        "args": { "type": "array", "description": "positional arguments" }
                    },
                    "x-effect": effect,
                });
                if let (Some(r), Some(obj)) = (returns, input_schema.as_object_mut()) {
                    obj.insert("x-returns".to_string(), serde_json::json!(r));
                }
                Some(McpTool {
                    name,
                    description: format!("{} | {}", sig, desc),
                    input_schema,
                })
            })
            .collect()
    }

    /// Invoke an IronShell builtin as an MCP tool. `args` is a JSON array of
    /// positional arguments. The call goes through `builtins::call`, so guarded
    /// builtins enforce policy/approval/jail and emit audit entries; a refusal
    /// is returned as an error result carrying the structured `E_*` code.
    pub fn call_builtin(&self, name: &str, args: &JsonValue) -> McpToolResult {
        self.call_builtin_as(name, name, args)
    }

    /// [`Self::call_builtin`] for a builtin the caller named `written`: a module
    /// member (`file.read`) runs the builtin `name` (`cat`), and an error from
    /// it names what the caller wrote.
    fn call_builtin_as(&self, name: &str, written: &str, args: &JsonValue) -> McpToolResult {
        let values: Vec<crate::value::Value> = match args {
            JsonValue::Array(a) => a.iter().map(crate::value::Value::from_json).collect(),
            JsonValue::Null => vec![],
            other => vec![crate::value::Value::from_json(other)],
        };
        self.run_builtin(name, written, values, None)
    }

    /// The builtin a module-qualified name (`math.sqrt`) runs, as the HTTP
    /// `/call/:builtin` resolves it. `None` for a name with no module prefix or
    /// that no module member answers to.
    fn module_member_target(name: &str) -> Option<String> {
        let (module, member) = name.split_once('.')?;
        crate::modules::builtin_for_member(module, member)
    }

    /// An error result whose text is the error as the builtin raised it,
    /// scrubbed of secrets in agent mode.
    fn error_result(text: String) -> McpToolResult {
        McpToolResult {
            content: vec![McpContent::Text {
                text: mcp_redact(text),
            }],
            is_error: Some(true),
            structured_content: None,
        }
    }

    /// The text of a successful result, and the same value as JSON for
    /// `structuredContent` (a non-object is wrapped as `{"result": value}`).
    ///
    /// The text is JSON for every value but a String, which is its own text.
    /// Deterministic mode (`--deterministic` / IRONSHELL_DETERMINISTIC) wins, as
    /// in `ish -c`: the whole value as canonical JSON. In agent mode a result too
    /// large to send whole stays a server-side handle, and the text is a JSON
    /// object describing it; with `IRONSHELL_TOKEN_BUDGET` set, a table or array
    /// is the JSON of one page.
    fn render_success(v: &crate::value::Value) -> (String, JsonValue) {
        let json = v.to_json();
        let wrapped = if json.is_object() {
            json.clone()
        } else {
            json!({ "result": json.clone() })
        };
        if crate::agent_api::deterministic_mode() {
            let text = crate::builtins::render_canonical(v).unwrap_or_else(|| "null".to_string());
            return (text, wrapped);
        }
        if crate::safety::current_mode() == crate::safety::Mode::Agent
            && matches!(
                v,
                crate::value::Value::Array(_) | crate::value::Value::Table(_)
            )
        {
            let budget = std::env::var("IRONSHELL_TOKEN_BUDGET")
                .ok()
                .and_then(|s| s.parse::<usize>().ok())
                .filter(|m| *m > 0);
            let summary = match budget {
                Some(max) => Some(crate::builtins::budget_value(v, max, 0)),
                None => crate::builtins::handle_summary_for_agent(v),
            };
            if let Some(summary) = summary {
                let j = summary.to_json();
                let text = serde_json::to_string(&j).unwrap_or_else(|_| "{}".to_string());
                let structured = if j.is_object() {
                    j
                } else {
                    json!({ "result": j })
                };
                return (text, structured);
            }
        }
        let text = match v {
            crate::value::Value::Str(s) => s.clone(),
            _ => serde_json::to_string(&json).unwrap_or_else(|_| v.to_display_string()),
        };
        (text, wrapped)
    }

    /// Run a builtin with its values and an optional piped subject, and render
    /// the outcome as an MCP result. `written` is the name the caller used.
    fn run_builtin(
        &self,
        name: &str,
        written: &str,
        values: Vec<crate::value::Value>,
        input: Option<crate::value::Value>,
    ) -> McpToolResult {
        let _scope = BuiltinCallScope::enter();
        let mut env = crate::env::Env::new();
        match crate::builtins::call_with_input(name, values, input, &mut env) {
            Ok(v) => {
                let v = crate::agent_api::redact_for_agent(v);
                let (text, structured) = Self::render_success(&v);
                McpToolResult {
                    content: vec![McpContent::Text { text }],
                    is_error: Some(false),
                    structured_content: Some(structured),
                }
            }
            Err(e) => {
                let e = if name != written {
                    crate::safety::rename_builtin(e, name, written)
                } else {
                    e
                };
                Self::error_result(format!("{}", e))
            }
        }
    }

    /// The builtin a call to the `ironshell` meta-tool names, and the key that
    /// named it: `name`, or `builtin` as an alias. Empty when neither is a
    /// non-empty string.
    fn meta_builtin_key(arguments: &JsonValue) -> (&'static str, &str) {
        for key in ["name", "builtin"] {
            if let Some(s) = arguments.get(key).and_then(JsonValue::as_str) {
                if !s.is_empty() {
                    return (key, s);
                }
            }
        }
        ("name", "")
    }

    /// Route an MCP `tools/call` by tool name. The compact-mode `ironshell` meta-tool
    /// unwraps `{name, args}` and invokes that builtin; any other name is treated as
    /// a builtin invoked with its `args` array. Every path goes through
    /// [`Self::call_builtin`], so effect policy / approval / jail / audit apply
    /// uniformly whether the agent is in compact or full mode.
    pub fn route_tool_call(&self, name: &str, arguments: &JsonValue) -> McpToolResult {
        if name == Self::META_INVOKE_TOOL {
            let (key, inner) = Self::meta_builtin_key(arguments);
            if inner.is_empty() {
                return McpToolResult {
                    content: vec![McpContent::Text {
                        text: "ironshell: missing 'name' (the builtin to invoke)".to_string(),
                    }],
                    is_error: Some(true),
                    structured_content: None,
                };
            }
            // With `args`, the builtin's arguments are all in `args`, so a key
            // beside it is refused rather than dropped.
            if let Some(map) = arguments.as_object() {
                if map.contains_key("args") {
                    if let Some(extra) = map
                        .keys()
                        .find(|k| k.as_str() != key && k.as_str() != "args")
                    {
                        return Self::unknown_argument("ironshell", extra, "name, args");
                    }
                }
            }
            let mut rest = arguments.clone();
            if let Some(map) = rest.as_object_mut() {
                map.remove(key);
            }
            return self.route_resolved(inner, &rest);
        }
        self.route_resolved(name, arguments)
    }

    /// [`Self::route_named`] for a name that may be module-qualified
    /// (`math.sqrt`): it runs the builtin that member is, and errors name the
    /// qualified spelling the client used.
    fn route_resolved(&self, written: &str, arguments: &JsonValue) -> McpToolResult {
        match Self::module_member_target(written) {
            Some(target) => self.route_named(&target, written, arguments),
            None => self.route_named(written, written, arguments),
        }
    }

    /// Run `name` with MCP `arguments`, in one of three forms:
    ///
    /// - an object with an `args` array: the positional list;
    /// - an empty object: no arguments;
    /// - any other object: each key is a parameter, by the name the schema
    ///   advertises (`subject` is the piped value). A builtin with no declared
    ///   signature has no names to map, so the object is one argument, as before.
    ///
    /// A bare array or `null` is the positional list itself.
    fn route_named(&self, name: &str, written: &str, arguments: &JsonValue) -> McpToolResult {
        let Some(map) = arguments.as_object() else {
            return self.call_builtin_as(name, written, arguments);
        };
        if let Some(args) = map.get("args") {
            if let Some(extra) = map.keys().find(|k| k.as_str() != "args") {
                return Self::unknown_argument(written, extra, "args");
            }
            // An object here is named, as in agent execute: each key is a
            // parameter, mapped by the same conversion that `args` objects use.
            return match args {
                JsonValue::Object(named) => {
                    match crate::agent_api::named_args_to_positional(name, named) {
                        Ok(positional) => {
                            self.call_builtin_as(name, written, &JsonValue::Array(positional))
                        }
                        Err(e) => Self::error_result(format!(
                            "{}",
                            crate::safety::rename_builtin(e, name, written)
                        )),
                    }
                }
                _ => self.call_builtin_as(name, written, args),
            };
        }
        if map.is_empty() {
            return self.call_builtin_as(name, written, &JsonValue::Array(vec![]));
        }
        let Some(sig) = crate::signature::signature_of(name) else {
            return self.call_builtin_as(name, written, arguments);
        };
        match Self::named_arguments(sig, map) {
            Ok((input, values)) => self.run_builtin(name, written, values, input),
            Err(e) => Self::error_result(format!(
                "{}",
                crate::safety::rename_builtin(e, name, written)
            )),
        }
    }

    /// The refusal for a key the tool does not take, naming the keys it does.
    fn unknown_argument(tool: &str, key: &str, valid: &str) -> McpToolResult {
        McpToolResult {
            content: vec![McpContent::Text {
                text: format!("unknown argument '{key}' for '{tool}'; valid arguments: {valid}"),
            }],
            is_error: Some(true),
            structured_content: None,
        }
    }

    /// Map a named-argument object onto a declared signature: the `subject`
    /// becomes the piped input, and the parameters become the positional values
    /// in declaration order. A null is the same as an absent key. A variadic
    /// parameter given an array is spread over its values, unless it takes
    /// arrays itself. A parameter left out before a later one is refused, since
    /// the positions would otherwise shift.
    fn named_arguments(
        sig: &crate::signature::Signature,
        map: &serde_json::Map<String, JsonValue>,
    ) -> Result<(Option<crate::value::Value>, Vec<crate::value::Value>)> {
        use crate::value::Value;
        let takes_subject = sig.subject.is_some();
        for key in map.keys() {
            let known =
                (key == "subject" && takes_subject) || sig.params.iter().any(|p| p.name == key);
            if !known {
                return Err(crate::safety::bad_arg_with_hint(
                    sig.name,
                    &sig.render(),
                    &format!("unknown argument '{key}'"),
                    "pass each argument under the name the signature gives it",
                ));
            }
        }
        let input = if takes_subject {
            map.get("subject")
                .filter(|v| !v.is_null())
                .map(Value::from_json)
        } else {
            None
        };
        let mut values = Vec::new();
        let mut gap: Option<&str> = None;
        for p in sig.params {
            let Some(v) = map.get(p.name).filter(|v| !v.is_null()) else {
                if gap.is_none() {
                    gap = Some(p.name);
                }
                continue;
            };
            if let Some(missing) = gap {
                return Err(crate::safety::bad_arg_with_hint(
                    sig.name,
                    &sig.render(),
                    &format!("'{}' given without '{missing}'", p.name),
                    &format!("give '{missing}' too: parameters are positional"),
                ));
            }
            match v {
                JsonValue::Array(items) if p.variadic && p.ty != crate::signature::Ty::Array => {
                    values.extend(items.iter().map(Value::from_json));
                }
                _ => values.push(Value::from_json(v)),
            }
        }
        Ok((input, values))
    }

    /// Run a strict **JSON-RPC 2.0 over stdio** MCP server (the canonical MCP
    /// transport, complementing the HTTP server). Reads newline-delimited requests
    /// from stdin and dispatches:
    ///
    /// - `initialize` → protocol/capabilities/serverInfo;
    /// - `tools/list` → the builtin tool surface ([`Self::list_builtin_tools`]);
    /// - `tools/call` → routes through [`Self::call_builtin`], so policy / jail /
    ///   approval / audit apply exactly as on the REPL and HTTP paths;
    /// - `ping` → `{}`.
    ///
    /// Writes one JSON-RPC response line per request to stdout. Notifications
    /// (messages with no `id`, e.g. `notifications/initialized`) get no reply.
    /// Loops until stdin EOF. Runs in whatever safety mode the process is in;
    /// `ish mcp stdio` implies agent mode unless `IRONSHELL_MODE` is set.
    pub fn serve_stdio(&self) -> std::io::Result<()> {
        use std::io::BufRead;
        let stdin = std::io::stdin();
        let stdout = std::io::stdout();
        let mut out = stdout.lock();
        let mut handle = stdin.lock();
        let mut raw = Vec::new();
        loop {
            raw.clear();
            let limit = MCP_MAX_REQUEST_BYTES as u64 + 1;
            if std::io::Read::take(&mut handle, limit).read_until(b'\n', &mut raw)? == 0 {
                break; // EOF
            }
            if raw.len() > MCP_MAX_REQUEST_BYTES && !raw.ends_with(b"\n") {
                // Discard the rest of the over-long line, then refuse it.
                let mut rest = Vec::new();
                loop {
                    rest.clear();
                    let n =
                        std::io::Read::take(&mut handle, 1 << 20).read_until(b'\n', &mut rest)?;
                    if n == 0 || rest.ends_with(b"\n") {
                        break;
                    }
                }
                Self::write_message(
                    &mut out,
                    &Self::rpc_error(
                        JsonValue::Null,
                        -32600,
                        &format!("request longer than {MCP_MAX_REQUEST_BYTES} bytes"),
                    ),
                )?;
                continue;
            }
            let buf = String::from_utf8_lossy(&raw);
            let line = buf.trim();
            if line.is_empty() {
                continue;
            }
            let req: JsonValue = match serde_json::from_str(line) {
                Ok(v) => v,
                Err(e) => {
                    Self::write_message(
                        &mut out,
                        &Self::rpc_error(JsonValue::Null, -32700, &format!("parse error: {}", e)),
                    )?;
                    continue;
                }
            };
            // A repeated key would be resolved to its last value, and a reader
            // of the line could take the first: refuse it, as agent execute does.
            if let Some(repeated) = crate::agent_api::first_repeated_key(line) {
                let id = req.get("id").cloned().unwrap_or(JsonValue::Null);
                Self::write_message(
                    &mut out,
                    &Self::rpc_error(id, -32600, &format!("duplicate key \"{repeated}\"")),
                )?;
                continue;
            }
            if let Some(response) = self.handle_rpc(&req) {
                Self::write_message(&mut out, &response)?;
            }
        }
        Ok(())
    }

    /// Dispatch one JSON-RPC request, returning the response (or `None` for a
    /// notification, which gets no reply). Pure w.r.t. I/O so it is unit-testable.
    pub fn handle_rpc(&self, req: &JsonValue) -> Option<JsonValue> {
        // Only a request object is dispatched. Protocol 2025-06-18 removed
        // batching, so an array is one error, and any other top-level value is
        // an invalid request: a message that is not a valid notification is
        // never left without an answer.
        let obj = match req {
            JsonValue::Object(o) => o,
            JsonValue::Array(_) => {
                return Some(Self::rpc_error(
                    JsonValue::Null,
                    -32600,
                    "Invalid Request: batch requests are not supported in protocol 2025-06-18",
                ))
            }
            _ => return Some(Self::rpc_error(JsonValue::Null, -32600, "Invalid Request")),
        };
        // An `id` of null is not a request id, and is not a notification either.
        if matches!(obj.get("id"), Some(JsonValue::Null)) {
            return Some(Self::rpc_error(
                JsonValue::Null,
                -32600,
                "Invalid Request: id must be a string or a number, not null",
            ));
        }
        // No `id`: a notification, which gets no reply when it is valid.
        let id = obj.get("id").cloned();
        let reply_id = id.clone().unwrap_or(JsonValue::Null);
        if id
            .as_ref()
            .is_some_and(|v| !matches!(v, JsonValue::String(_) | JsonValue::Number(_)))
        {
            return Some(Self::rpc_error(
                JsonValue::Null,
                -32600,
                "Invalid Request: id must be a string or a number",
            ));
        }
        if obj.get("jsonrpc").and_then(JsonValue::as_str) != Some("2.0") {
            return Some(Self::rpc_error(
                reply_id,
                -32600,
                "Invalid Request: \"jsonrpc\" must be \"2.0\"",
            ));
        }
        let Some(method) = obj.get("method").and_then(JsonValue::as_str) else {
            return Some(Self::rpc_error(
                reply_id,
                -32600,
                "Invalid Request: \"method\" must be a string",
            ));
        };
        // A valid notification gets no reply.
        let id = id?;
        if let Some(params) = obj.get("params") {
            if !matches!(params, JsonValue::Object(_) | JsonValue::Array(_)) {
                return Some(Self::rpc_error(
                    id,
                    -32602,
                    "Invalid params: \"params\" must be an object or an array",
                ));
            }
        }
        let response = match method {
            "initialize" => Self::rpc_ok(id, self.stdio_initialize(req.get("params"))),
            "tools/list" => Self::rpc_ok(
                id,
                serde_json::json!({
                    "tools": serde_json::to_value(self.list_builtin_tools())
                        .unwrap_or_else(|_| serde_json::json!([])),
                }),
            ),
            "tools/call" => match self.stdio_tools_call(req.get("params")) {
                Ok(result) => Self::rpc_ok(id, result),
                Err((code, msg, data)) => Self::rpc_error_data(id, code, &msg, data),
            },
            "ping" => Self::rpc_ok(id, serde_json::json!({})),
            other => Self::rpc_error(id, -32601, &format!("method not found: {}", other)),
        };
        Some(response)
    }

    fn stdio_initialize(&self, params: Option<&JsonValue>) -> JsonValue {
        let requested = params
            .and_then(|p| p.get("protocolVersion"))
            .and_then(JsonValue::as_str);
        serde_json::json!({
            "protocolVersion": negotiate_protocol_version(requested),
            "capabilities": { "tools": { "listChanged": false } },
            "serverInfo": { "name": "ironshell", "version": env!("CARGO_PKG_VERSION") },
        })
    }

    /// Handle a `tools/call`: extract the tool name and positional args
    /// (`arguments.args` if present, else the whole `arguments`), route through
    /// `call_builtin`, and serialize the [`McpToolResult`].
    ///
    /// A name that is neither the `ironshell` meta-tool nor a builtin is a
    /// protocol error (`-32602`), not a tool result: the call never reached a
    /// tool. Its did-you-mean suggestions go in `error.data`.
    fn stdio_tools_call(
        &self,
        params: Option<&JsonValue>,
    ) -> Result<JsonValue, (i64, String, Option<JsonValue>)> {
        let params = params.ok_or((-32602, "missing params".to_string(), None))?;
        let name = params.get("name").and_then(|v| v.as_str()).ok_or((
            -32602,
            "missing tool name".to_string(),
            None,
        ))?;
        if name != Self::META_INVOKE_TOOL
            && !crate::builtins::is_served(name)
            && Self::module_member_target(name).is_none()
        {
            let suggestions = crate::builtins::did_you_mean(name);
            let data = (!suggestions.is_empty())
                .then(|| json!({ "code": "E_UNKNOWN_BUILTIN", "did_you_mean": suggestions }));
            return Err((-32602, format!("unknown tool: {}", name), data));
        }
        let arguments = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| JsonValue::Array(vec![]));
        // The meta-tool without a builtin name is a protocol error too, in the
        // same error object as an unknown tool, not a tool result.
        if name == Self::META_INVOKE_TOOL && Self::meta_builtin_key(&arguments).1.is_empty() {
            return Err((
                -32602,
                "ironshell: missing 'name' (the builtin to invoke)".to_string(),
                Some(json!({ "code": "E_BAD_ARG" })),
            ));
        }
        let result = self.route_tool_call(name, &arguments);
        serde_json::to_value(result).map_err(|e| (-32603, format!("serialize result: {}", e), None))
    }

    fn rpc_ok(id: JsonValue, result: JsonValue) -> JsonValue {
        serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": result })
    }

    fn rpc_error(id: JsonValue, code: i64, message: &str) -> JsonValue {
        Self::rpc_error_data(id, code, message, None)
    }

    fn rpc_error_data(
        id: JsonValue,
        code: i64,
        message: &str,
        data: Option<JsonValue>,
    ) -> JsonValue {
        let mut error = serde_json::json!({ "code": code, "message": message });
        if let (Some(data), Some(obj)) = (data, error.as_object_mut()) {
            obj.insert("data".to_string(), data);
        }
        serde_json::json!({ "jsonrpc": "2.0", "id": id, "error": error })
    }

    fn write_message(out: &mut impl std::io::Write, msg: &JsonValue) -> std::io::Result<()> {
        let s = serde_json::to_string(msg).unwrap_or_else(|_| "{}".to_string());
        writeln!(out, "{}", s)?;
        out.flush()
    }

    /// Get a specific tool by name
    pub fn get_tool(&self, name: &str) -> Option<&McpTool> {
        self.registered_tools.get(name)
    }

    /// Call a tool with arguments
    pub fn call_tool(&self, call: McpToolCall) -> McpToolResult {
        // Check if tool exists
        let tool = match self.tools_db.get_tool(&call.name) {
            Some(t) => t,
            None => {
                return McpToolResult {
                    content: vec![McpContent::Text {
                        text: format!("Tool '{}' not found", call.name),
                    }],
                    is_error: Some(true),
                    structured_content: None,
                };
            }
        };

        // Check if tool is registered (passes safety checks)
        if !self.registered_tools.contains_key(&call.name) {
            return McpToolResult {
                content: vec![McpContent::Text {
                    text: format!(
                        "Tool '{}' is not available (blocked by security policy)",
                        call.name
                    ),
                }],
                is_error: Some(true),
                structured_content: None,
            };
        }

        let _scope = BuiltinCallScope::enter();
        match self.execute_tool(tool, &call.arguments) {
            Ok(output) => McpToolResult {
                content: vec![McpContent::Text {
                    text: mcp_redact(output),
                }],
                is_error: Some(false),
                structured_content: None,
            },
            Err(e) => McpToolResult {
                content: vec![McpContent::Text {
                    text: mcp_redact(format!("Tool execution failed: {}", e)),
                }],
                is_error: Some(true),
                structured_content: None,
            },
        }
    }

    /// Execute a tool with the given arguments.
    ///
    /// Every route to an OS tool ends in `call_tool` and then here (the HTTP
    /// server, `mcp_call` and the tests), so the argument checks and the effect
    /// gate live in this one place rather than at each caller. Both run before
    /// anything is spawned.
    fn execute_tool(&self, tool: &OSTool, args: &HashMap<String, JsonValue>) -> Result<String> {
        // Malformed input is refused first, so a bad call never reaches the
        // approval step.
        validate_tool_args(tool, args)?;
        // Enforce SSRF / `IRONSHELL_NET_ALLOW` / workspace read+write jail /
        // private-key / governance/`.git` protections across ALL OS tools
        // before issuing any approval token.
        let preflight_urls = preflight_os_tool_args(tool, args)?;
        let rendered_argv = render_tool_argv(tool, args)?;

        // The effect gate every program-running builtin passes (see
        // `safety::guard_exec`). The targets are the program and the caller's
        // argument values; `blast_radius` carries both the caller map AND
        // `"program"`/`"args"` so `safety::bind_exec_context` binds every
        // existing workspace script/file operand by its content hash (preventing
        // TOCTOU script swaps between approval and execution).
        let cmd_name = tool.command_for_current_os();
        let mut targets = vec![cmd_name.clone()];
        let mut keys: Vec<&String> = args.keys().collect();
        keys.sort();
        for key in keys {
            targets.push(match &args[key] {
                JsonValue::String(s) => s.clone(),
                other => other.to_string(),
            });
        }
        let mut radius_map = serde_json::Map::new();
        for (k, v) in args {
            radius_map.insert(k.clone(), v.clone());
        }
        radius_map.insert("program".to_string(), json!(cmd_name));
        radius_map.insert("args".to_string(), json!(rendered_argv));

        crate::safety::guard(crate::safety::GuardCtx {
            builtin: &tool.name,
            effect: crate::safety::Effect::Exec,
            what: "exec",
            targets,
            blast_radius: JsonValue::Object(radius_map),
            reversible: false,
            // The targets are a program and its arguments, not a jailed path
            // (path jail & key checks were enforced per-parameter above).
            fs_paths: false,
        })?;

        // Build command
        let mut cmd = crate::safety::child_command(&cmd_name);

        if tool.name == "curl" {
            let url = preflight_urls
                .first()
                .ok_or_else(|| curl_refusal("url", "is required"))?;
            // Re-check DNS + IP reachability right before spawn and pin curl's
            // protocol and DNS resolution, matching `web_curl_once`.
            // `-q` MUST be the very first argument to disable `.curlrc`, and
            // `-g` (`--globoff`) disables URL glob amplification.
            let checked = crate::security::check_http_url("curl", url)?;
            cmd.args(curl_spawn_prefix());
            if let Some(pin) = checked.curl_resolve() {
                cmd.args(["--resolve", &pin]);
            }
            for arg in rendered_argv {
                cmd.arg(arg);
            }
        } else {
            // Re-check DNS + IP reachability right before spawn for every
            // URL-bearing network tool (prevents DNS rebinding TOCTOU).
            for url in &preflight_urls {
                crate::security::check_http_url(&tool.name, url)?;
            }
            for arg in rendered_argv {
                cmd.arg(arg);
            }
        }

        // A tool that hangs must not hang the caller. `Command::output` waited
        // forever; the deadline below kills it.
        let output =
            crate::safety::output_with_timeout(cmd, MCP_TOOL_TIMEOUT_SECS).map_err(|e| {
                crate::safety::io_budget_error(&e)
                    .unwrap_or_else(|| crate::safety::spawn_error("mcp_call", &cmd_name, &e))
            })?;

        // Output is capped as well: a tool that printed without limit filled the
        // agent's context with it.
        let capped = |bytes: &[u8]| -> String {
            let take = bytes.len().min(MCP_TOOL_OUTPUT_CAP);
            let mut text = String::from_utf8_lossy(&bytes[..take]).into_owned();
            if bytes.len() > take {
                text.push_str(&format!(
                    "\n[output truncated at {MCP_TOOL_OUTPUT_CAP} bytes; {} bytes dropped]",
                    bytes.len() - take
                ));
            }
            mcp_redact(text)
        };
        let stdout = capped(&output.stdout);
        let stderr = capped(&output.stderr);

        if output.status.success() {
            Ok(stdout)
        } else {
            if stderr.is_empty() {
                Ok(stdout)
            } else {
                Err(crate::safety::tool_failed(
                    "mcp_call",
                    &cmd_name,
                    output.status.code(),
                    &stderr,
                ))
            }
        }
    }

    /// List available resources
    pub fn list_resources(&self) -> Vec<McpResource> {
        vec![
            McpResource {
                uri: "ironshell://tools".to_string(),
                name: "Available Tools".to_string(),
                description: Some("List of all available OS tools".to_string()),
                mime_type: Some("application/json".to_string()),
            },
            McpResource {
                uri: "ironshell://categories".to_string(),
                name: "Tool Categories".to_string(),
                description: Some("List of tool categories".to_string()),
                mime_type: Some("application/json".to_string()),
            },
            McpResource {
                uri: "ironshell://system-info".to_string(),
                name: "System Information".to_string(),
                description: Some("Current system information".to_string()),
                mime_type: Some("application/json".to_string()),
            },
        ]
    }

    /// Read a resource
    pub fn read_resource(&self, uri: &str) -> Result<McpContent> {
        match uri {
            "ironshell://tools" => {
                let tools: Vec<_> = self.registered_tools.keys().collect();
                Ok(McpContent::Text {
                    text: serde_json::to_string_pretty(&tools)?,
                })
            }
            "ironshell://categories" => {
                let categories: Vec<_> = self.tools_db.categories.keys().collect();
                Ok(McpContent::Text {
                    text: serde_json::to_string_pretty(&categories)?,
                })
            }
            "ironshell://system-info" => {
                let info = json!({
                    "os": format!("{:?}", OperatingSystem::current()),
                    "tool_count": self.registered_tools.len(),
                    "server_version": env!("CARGO_PKG_VERSION"),
                });
                Ok(McpContent::Text {
                    text: serde_json::to_string_pretty(&info)?,
                })
            }
            _ => Err(anyhow!("Unknown resource: {}", uri)),
        }
    }

    /// List available prompts
    pub fn list_prompts(&self) -> Vec<McpPrompt> {
        vec![
            McpPrompt {
                name: "find-tool".to_string(),
                description: Some("Find the best tool for a task".to_string()),
                arguments: Some(vec![McpPromptArgument {
                    name: "task".to_string(),
                    description: Some("Description of the task to accomplish".to_string()),
                    required: Some(true),
                }]),
            },
            McpPrompt {
                name: "explain-tool".to_string(),
                description: Some("Get detailed explanation of a tool".to_string()),
                arguments: Some(vec![McpPromptArgument {
                    name: "tool_name".to_string(),
                    description: Some("Name of the tool to explain".to_string()),
                    required: Some(true),
                }]),
            },
        ]
    }

    /// Get a prompt
    pub fn get_prompt(
        &self,
        name: &str,
        args: &HashMap<String, String>,
    ) -> Result<Vec<McpContent>> {
        match name {
            "find-tool" => {
                let task = args
                    .get("task")
                    .ok_or_else(|| anyhow!("Missing 'task' argument"))?;
                let tools = self.search_tools_for_task(task);
                let response = format!(
                    "Based on the task '{}', here are the recommended tools:\n\n{}",
                    task,
                    tools
                        .iter()
                        .map(|t| format!("- **{}**: {}", t.name, t.description))
                        .collect::<Vec<_>>()
                        .join("\n")
                );
                Ok(vec![McpContent::Text { text: response }])
            }
            "explain-tool" => {
                let tool_name = args
                    .get("tool_name")
                    .ok_or_else(|| anyhow!("Missing 'tool_name' argument"))?;
                // Respect blocked_tools, safety_level, and allow_admin_tools so
                // disallowed/admin tool metadata is not disclosed.
                if !self.registered_tools.contains_key(tool_name) {
                    return Err(crate::safety::not_found("mcp_prompt", "tool", tool_name));
                }
                let tool = self
                    .tools_db
                    .get_tool(tool_name)
                    .ok_or_else(|| anyhow!("Tool '{}' not found", tool_name))?;

                let explanation = format!(
                    "# {}\n\n{}\n\n## Category\n{:?}\n\n## Safety Level\n{:?}\n\n## Examples\n{}\n\n## Parameters\n{}",
                    tool.name,
                    tool.description,
                    tool.category,
                    tool.safety_level,
                    tool.examples.iter()
                        .map(|e| format!("- `{}` - {}", e.command, e.description))
                        .collect::<Vec<_>>()
                        .join("\n"),
                    tool.parameters.iter()
                        .map(|p| format!("- **{}** ({:?}): {}", p.name, p.param_type, p.description))
                        .collect::<Vec<_>>()
                        .join("\n")
                );
                Ok(vec![McpContent::Text { text: explanation }])
            }
            _ => Err(anyhow!("Unknown prompt: {}", name)),
        }
    }

    /// Search tools relevant to a task description
    fn search_tools_for_task(&self, task: &str) -> Vec<&McpTool> {
        let task_lower = task.to_lowercase();
        let keywords: Vec<&str> = task_lower.split_whitespace().collect();

        let mut scored_tools: Vec<(&McpTool, usize)> = self
            .registered_tools
            .values()
            .map(|tool| {
                let tool_text = format!("{} {}", tool.name, tool.description).to_lowercase();
                let score = keywords.iter().filter(|kw| tool_text.contains(*kw)).count();
                (tool, score)
            })
            .filter(|(_, score)| *score > 0)
            .collect();

        scored_tools.sort_by(|a, b| b.1.cmp(&a.1));
        scored_tools
            .into_iter()
            .take(5)
            .map(|(tool, _)| tool)
            .collect()
    }

    /// Get all tools for a category
    pub fn get_tools_by_category(&self, category: &ToolCategory) -> Vec<&McpTool> {
        self.registered_tools
            .values()
            .filter(|tool| {
                if let Some(os_tool) = self.tools_db.get_tool(&tool.name) {
                    os_tool.category == *category
                } else {
                    false
                }
            })
            .collect()
    }

    /// Get tool count
    pub fn tool_count(&self) -> usize {
        self.registered_tools.len()
    }

    /// Get the underlying tools database
    pub fn tools_db(&self) -> &OSToolsDatabase {
        &self.tools_db
    }
}

impl Default for McpServer {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// MCP Client for connecting to external MCP servers
// ============================================================================

/// MCP Client for connecting to external MCP servers
pub struct McpClient {
    endpoint: String,
    client: reqwest::blocking::Client,
}

impl McpClient {
    /// Create a new MCP client (automatic redirects disabled for SSRF safety)
    pub fn new(endpoint: &str) -> Self {
        crate::tls::install_provider();
        Self {
            endpoint: endpoint.trim_end_matches('/').to_string(),
            client: reqwest::blocking::Client::builder()
                .timeout(std::time::Duration::from_secs(30))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("Failed to create HTTP client"),
        }
    }

    fn read_json_capped<T: serde::de::DeserializeOwned>(
        response: reqwest::blocking::Response,
        label: &str,
    ) -> Result<T> {
        use crate::http_body::BlockingBodyExt;
        response.json_capped().map_err(|e| {
            if e.downcast_ref::<crate::safety::SafetyError>().is_some() {
                return e;
            }
            mcp_coded(
                crate::safety::ErrorCode::Io,
                format!("Failed to parse {label}: {e}"),
                MCP_REMOTE_BODY,
            )
        })
    }

    /// Initialize connection to MCP server
    pub fn initialize(&self) -> Result<McpInitializeResult> {
        let url = format!("{}/mcp/v1/initialize", self.endpoint);
        crate::security::validate_service_endpoint_url("mcp", &url)?;
        let response = self
            .client
            .post(&url)
            .json(&json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {
                    "name": "ironshell",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }))
            .send()
            .map_err(|e| {
                mcp_coded(
                    crate::safety::ErrorCode::Io,
                    format!("Failed to connect to MCP server: {}", e),
                    MCP_REMOTE_UNREACHABLE,
                )
            })?;
        crate::security::refuse_http_redirect("mcp", &response)?;

        if !response.status().is_success() {
            return Err(mcp_coded(
                crate::safety::ErrorCode::Io,
                format!("MCP server returned error: {}", response.status()),
                MCP_REMOTE_STATUS,
            ));
        }

        Self::read_json_capped(response, "response")
    }

    /// List tools from remote MCP server
    pub fn list_tools(&self) -> Result<Vec<McpTool>> {
        let url = format!("{}/mcp/v1/tools/list", self.endpoint);
        crate::security::validate_service_endpoint_url("mcp", &url)?;
        let response = self.client.get(&url).send().map_err(|e| {
            mcp_coded(
                crate::safety::ErrorCode::Io,
                format!("Failed to list tools: {}", e),
                MCP_REMOTE_UNREACHABLE,
            )
        })?;
        crate::security::refuse_http_redirect("mcp", &response)?;

        if !response.status().is_success() {
            return Err(mcp_coded(
                crate::safety::ErrorCode::Io,
                format!("Failed to list tools: {}", response.status()),
                MCP_REMOTE_STATUS,
            ));
        }

        #[derive(Deserialize)]
        struct ToolsResponse {
            tools: Vec<McpTool>,
        }

        let result: ToolsResponse = Self::read_json_capped(response, "tools")?;

        Ok(result.tools)
    }

    /// Call a tool on remote MCP server
    pub fn call_tool(
        &self,
        name: &str,
        arguments: HashMap<String, JsonValue>,
    ) -> Result<McpToolResult> {
        let url = format!("{}/mcp/v1/tools/call", self.endpoint);
        crate::security::validate_service_endpoint_url("mcp", &url)?;
        let response = self
            .client
            .post(&url)
            .json(&json!({
                "name": name,
                "arguments": arguments
            }))
            .send()
            .map_err(|e| {
                mcp_coded(
                    crate::safety::ErrorCode::Io,
                    format!("Failed to call tool: {}", e),
                    MCP_REMOTE_UNREACHABLE,
                )
            })?;
        crate::security::refuse_http_redirect("mcp", &response)?;

        if !response.status().is_success() {
            return Err(mcp_coded(
                crate::safety::ErrorCode::Io,
                format!("Tool call failed: {}", response.status()),
                MCP_REMOTE_STATUS,
            ));
        }

        Self::read_json_capped(response, "result")
    }

    /// List resources from remote MCP server
    pub fn list_resources(&self) -> Result<Vec<McpResource>> {
        let url = format!("{}/mcp/v1/resources/list", self.endpoint);
        crate::security::validate_service_endpoint_url("mcp", &url)?;
        let response = self.client.get(&url).send().map_err(|e| {
            mcp_coded(
                crate::safety::ErrorCode::Io,
                format!("Failed to list resources: {}", e),
                MCP_REMOTE_UNREACHABLE,
            )
        })?;
        crate::security::refuse_http_redirect("mcp", &response)?;

        if !response.status().is_success() {
            return Err(mcp_coded(
                crate::safety::ErrorCode::Io,
                format!("Failed to list resources: {}", response.status()),
                MCP_REMOTE_STATUS,
            ));
        }

        #[derive(Deserialize)]
        struct ResourcesResponse {
            resources: Vec<McpResource>,
        }

        let result: ResourcesResponse = Self::read_json_capped(response, "resources")?;

        Ok(result.resources)
    }

    /// Read a resource from remote MCP server
    pub fn read_resource(&self, uri: &str) -> Result<Vec<McpContent>> {
        let url = format!("{}/mcp/v1/resources/read", self.endpoint);
        crate::security::validate_service_endpoint_url("mcp", &url)?;
        let response = self
            .client
            .post(&url)
            .json(&json!({ "uri": uri }))
            .send()
            .map_err(|e| {
                mcp_coded(
                    crate::safety::ErrorCode::Io,
                    format!("Failed to read resource: {}", e),
                    MCP_REMOTE_UNREACHABLE,
                )
            })?;
        crate::security::refuse_http_redirect("mcp", &response)?;

        if !response.status().is_success() {
            return Err(mcp_coded(
                crate::safety::ErrorCode::Io,
                format!("Failed to read resource: {}", response.status()),
                MCP_REMOTE_STATUS,
            ));
        }

        #[derive(Deserialize)]
        struct ReadResponse {
            contents: Vec<McpContent>,
        }

        let result: ReadResponse = Self::read_json_capped(response, "resource")?;

        Ok(result.contents)
    }
}

// ============================================================================
// Helper Functions
// ============================================================================

/// Create an MCP server with all tools (maximum safety)
pub fn create_full_mcp_server() -> McpServer {
    McpServer::with_config(McpConfig {
        max_safety_level: SafetyLevel::Critical,
        allow_admin_tools: true,
        allowed_categories: None,
        blocked_tools: vec![],
        execution_timeout: 60,
    })
}

/// Create an MCP server with safe tools only
pub fn create_safe_mcp_server() -> McpServer {
    McpServer::with_config(McpConfig {
        max_safety_level: SafetyLevel::Safe,
        allow_admin_tools: false,
        allowed_categories: None,
        blocked_tools: vec![],
        execution_timeout: 30,
    })
}

/// Create an MCP server for specific categories
pub fn create_category_mcp_server(categories: Vec<ToolCategory>) -> McpServer {
    McpServer::with_config(McpConfig {
        max_safety_level: SafetyLevel::Caution,
        allow_admin_tools: false,
        allowed_categories: Some(categories),
        blocked_tools: vec![],
        execution_timeout: 30,
    })
}

// ============================================================================
// MCP HTTP Server (for `ish mcp serve`)
// ============================================================================

#[cfg(feature = "native")]
pub mod server {
    use super::*;
    use axum::{
        extract::State,
        http::{header, StatusCode},
        response::IntoResponse,
        routing::{get, post},
        Json, Router,
    };
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;
    use tower_http::cors::{Any, CorsLayer};
    use tower_http::timeout::TimeoutLayer;

    /// MCP HTTP Server configuration
    #[derive(Debug, Clone)]
    pub struct McpServerConfig {
        pub host: String,
        pub port: u16,
        pub enable_cors: bool,
        /// Bearer token required on every route except `/health`.
        ///
        /// `None` mints one at startup and prints it -- the server is never
        /// reachable without a credential, matching `agent_api`.
        pub auth_token: Option<String>,
        pub safety_level: SafetyLevel,
        pub allow_admin: bool,
    }

    impl Default for McpServerConfig {
        fn default() -> Self {
            Self {
                host: "127.0.0.1".to_string(),
                port: 3001,
                // Off by default. `allow_origin(Any)` on a server that executes
                // builtins means any page the user visits can drive it; a
                // library caller taking Default should not opt into that
                // silently.
                enable_cors: false,
                auth_token: None,
                safety_level: SafetyLevel::Caution,
                allow_admin: false,
            }
        }
    }

    /// Shared state for the HTTP server
    //
    // No lock: the server never mutates the tool set after startup, and a read
    // guard held across a blocking tool call would stall any writer for the
    // length of that call.
    struct AppState {
        mcp: Arc<McpServer>,
    }

    /// A request may wait this long on a tool before the caller gets 408. It
    /// sits above the tool's own deadline so an ordinary timeout still comes
    /// back as the tool's coded error.
    const MCP_REQUEST_TIMEOUT: Duration = Duration::from_secs(90);
    /// Requests in flight at once. Each can hold a blocking-pool thread for up
    /// to the tool deadline.
    const MCP_MAX_CONCURRENT_REQUESTS: usize = 16;
    /// How long a request waits for a slot before it is answered 503.
    const MCP_QUEUE_WAIT: Duration = Duration::from_secs(30);

    /// Start the MCP HTTP server
    /// Mint a bearer token, matching `agent_api`'s construction.
    fn generate_mcp_token() -> Result<String> {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        let mut bytes = [0u8; 32];
        crate::safety::ic_fill_random("mcp", &mut bytes)?;
        Ok(URL_SAFE_NO_PAD.encode(bytes))
    }

    /// Constant-time comparison without length early-return, so a token cannot
    /// be recovered a byte or length at a time by timing the response.
    fn mcp_tokens_match(presented: &str, expected: &str) -> bool {
        crate::agent_api::constant_time_token_eq(presented, expected)
    }

    pub async fn start_mcp_server(config: McpServerConfig) -> Result<()> {
        if let Some(root) = crate::safety::enter_workspace_if_outside() {
            println!(
                "   Working directory moved to the workspace root {}",
                root.display()
            );
        }
        // Resolved first so the bind is refused before anything else happens --
        // in particular before a bearer token is minted and printed for a server
        // that is not going to start.
        let addr: SocketAddr = format!("{}:{}", config.host, config.port)
            .parse()
            .map_err(|e| {
                mcp_coded(
                    crate::safety::ErrorCode::BadArg,
                    format!("Invalid address: {}", e),
                    "pass a host and port that form a socket address, such as 127.0.0.1:3002",
                )
            })?;

        // A non-loopback bind is now opt-in rather than merely warned about.
        // Warning is the right response to a risk the operator chose; this one
        // is more often an accident (`--host 0.0.0.0` copied from a tutorial),
        // and the consequence is builtin execution plus a plaintext bearer
        // token exposed to the network. TLS would protect the token in transit
        // but not the decision to expose the endpoint at all, which is the part
        // actually worth a deliberate act.
        if !addr.ip().is_loopback()
            && !matches!(
                std::env::var("IRONSHELL_ALLOW_REMOTE_BIND").as_deref(),
                Ok("1") | Ok("true")
            )
        {
            return Err(crate::safety::policy_deny(
                "mcp",
                format!(
                    concat!(
                    "refusing to bind {} - this server executes builtins over ",
                    "plaintext HTTP, so binding beyond loopback exposes both the ",
                    "operations and the bearer token to anything that can route ",
                    "here. If that is genuinely intended, set ",
                    "IRONSHELL_ALLOW_REMOTE_BIND=true; prefer an SSH tunnel or a ",
                    "reverse proxy terminating TLS."
                ),
                    addr.ip()
                ),
                "bind to 127.0.0.1, or set IRONSHELL_ALLOW_REMOTE_BIND=true if this exposure is intended",
            ));
        }

        let mcp_config = McpConfig {
            max_safety_level: config.safety_level.clone(),
            allow_admin_tools: config.allow_admin,
            allowed_categories: None,
            blocked_tools: McpConfig::default().blocked_tools,
            execution_timeout: 30,
        };

        let mcp = McpServer::with_config(mcp_config);
        let state = Arc::new(AppState { mcp: Arc::new(mcp) });

        let mut app = Router::new()
            // MCP Protocol endpoints
            .route("/mcp/v1/initialize", post(handle_initialize))
            .route("/mcp/v1/tools", get(handle_list_tools))
            .route("/mcp/v1/builtins", get(handle_list_builtin_tools))
            .route("/mcp/v1/tools/:name/execute", post(handle_call_tool))
            .route("/mcp/v1/resources", get(handle_list_resources))
            .route("/mcp/v1/resources/:uri", get(handle_read_resource))
            .route("/mcp/v1/prompts", get(handle_list_prompts))
            .route("/mcp/v1/prompts/:name", post(handle_get_prompt))
            // Health check
            .route("/health", get(handle_health))
            // Info endpoint
            .route("/", get(handle_info))
            .with_state(state);

        // The same admission scheme as agent_api: a per-request deadline, then
        // one semaphore shared by every route. Both sit inside the auth layer
        // added below, so an unauthenticated request never waits for a slot.
        app = app.layer(TimeoutLayer::new(MCP_REQUEST_TIMEOUT));
        let permits = Arc::new(tokio::sync::Semaphore::new(MCP_MAX_CONCURRENT_REQUESTS));
        app = app.layer(axum::middleware::from_fn(move |req, next| {
            crate::agent_api::server::admit(
                permits.clone(),
                MCP_MAX_CONCURRENT_REQUESTS,
                MCP_QUEUE_WAIT,
                req,
                next,
            )
        }));

        // Security headers. These servers return JSON, never a page, so the
        // policy is simply "this is not a document": no sniffing, no framing,
        // no subresources, no referrer. `no-store` because responses routinely
        // carry file contents and command output that should not sit in an
        // intermediary cache.
        app = app.layer(axum::middleware::from_fn(
            |req: axum::extract::Request, next: axum::middleware::Next| async move {
                let mut res = next.run(req).await;
                let h = res.headers_mut();
                h.insert(
                    "x-content-type-options",
                    header::HeaderValue::from_static("nosniff"),
                );
                h.insert("x-frame-options", header::HeaderValue::from_static("DENY"));
                h.insert(
                    "content-security-policy",
                    header::HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
                );
                h.insert(
                    "referrer-policy",
                    header::HeaderValue::from_static("no-referrer"),
                );
                h.insert(
                    "cache-control",
                    header::HeaderValue::from_static("no-store"),
                );
                res
            },
        ));

        // Authentication, applied before CORS so it wraps every route.
        //
        // This server had none, and `POST /mcp/v1/tools/:name/execute` runs
        // builtins. With `--cors` that was demonstrably exploitable: a page on
        // https://evil.example POSTed here and read `C:/Windows/win.ini` off
        // the disk, cross-origin, unauthenticated. `agent_api` carries a
        // comment explaining that its own `allow_origin(Any)` is only tolerable
        // *because* a bearer token is required -- the reasoning was right there
        // and this server did not have the token.
        //
        // Loopback binding is not a defence: the browser making the request is
        // on the same machine, which is the entire point of the CORS control.
        let token = Arc::new(match config.auth_token.clone() {
            Some(t) if !t.trim().is_empty() => t,
            _ => {
                let t = generate_mcp_token()?;
                println!("MCP bearer token: {t}");
                println!(
                    "Send it as `Authorization: Bearer <token>` on every route except /health."
                );
                t
            }
        });
        let auth_token = Arc::clone(&token);
        app = app.layer(axum::middleware::from_fn(
            move |req: axum::extract::Request, next: axum::middleware::Next| {
                let expected = Arc::clone(&auth_token);
                async move {
                    if req.uri().path() == "/health" {
                        return next.run(req).await;
                    }
                    let presented = req
                        .headers()
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|v| v.strip_prefix("Bearer "))
                        .map(str::trim)
                        .unwrap_or("");
                    if mcp_tokens_match(presented, &expected) {
                        next.run(req).await
                    } else {
                        (
                            StatusCode::UNAUTHORIZED,
                            [(header::WWW_AUTHENTICATE, "Bearer")],
                            Json(serde_json::json!({
                                "error": "unauthorized",
                                "detail": "Send `Authorization: Bearer <token>`. The token is printed when the server starts.",
                            })),
                        )
                            .into_response()
                    }
                }
            },
        ));

        if config.enable_cors {
            app = app.layer(
                CorsLayer::new()
                    .allow_origin(Any)
                    .allow_methods(Any)
                    .allow_headers(Any),
            );
        }

        if !addr.ip().is_loopback() {
            println!(
                "⚠  Binding {} — this server executes builtins, so it is now
                 ⚠  reachable by anything that can route to this host. The bearer
                 ⚠  token is the only thing standing in front of it, and it travels
                 ⚠  in plaintext over HTTP: anything on the path can read it.",
                addr.ip()
            );
        }
        if config.enable_cors {
            println!(
                "⚠  CORS is enabled: any web page the user visits may call this
                 ⚠  server from their browser. It is safe only because the bearer
                 ⚠  token is required and a cross-origin page cannot read it."
            );
        }

        println!("🚀 IronShell MCP Server starting on http://{}", addr);
        println!("   Protocol: MCP {}", SUPPORTED_PROTOCOL_VERSIONS[0]);
        println!("   Safety level: {:?}", config.safety_level);
        // MCP's own `--safety` level gates which *tools* are exposed. It is a
        // different question from the effect gate and the workspace jail, which
        // are keyed on the execution mode, so both are printed.
        match crate::safety::current_mode() {
            crate::safety::Mode::Agent => println!(
                "   Effect gate: agent mode — writes confined to {}",
                crate::safety::workspace_root().display()
            ),
            other => println!(
                "⚠  Effect gate: {other:?} mode (IRONSHELL_MODE set explicitly) — OFF. Unset IRONSHELL_MODE to get the agent profile."
            ),
        }
        println!();
        println!("Endpoints:");
        println!("  POST /mcp/v1/initialize     - Initialize MCP session");
        println!("  GET  /mcp/v1/tools          - List available tools");
        println!("  POST /mcp/v1/tools/:name/execute - Execute a tool");
        println!("  GET  /mcp/v1/resources      - List resources");
        println!("  GET  /mcp/v1/prompts        - List prompts");
        println!("  GET  /health                - Health check");
        println!();

        let listener = tokio::net::TcpListener::bind(addr).await?;
        crate::serve::serve_until(
            listener,
            app,
            crate::serve::shutdown_signal(),
            crate::serve::DRAIN,
        )
        .await?;

        Ok(())
    }

    // Handler implementations

    async fn handle_info() -> impl IntoResponse {
        Json(json!({
            "name": "ironshell-mcp",
            "version": env!("CARGO_PKG_VERSION"),
            "protocol": format!("MCP {}", SUPPORTED_PROTOCOL_VERSIONS[0]),
            "description": "IronShell Model Context Protocol Server"
        }))
    }

    async fn handle_health() -> impl IntoResponse {
        Json(json!({
            "status": "healthy",
            "version": env!("CARGO_PKG_VERSION")
        }))
    }

    async fn handle_initialize(State(state): State<Arc<AppState>>) -> impl IntoResponse {
        let mcp = &state.mcp;
        Json(mcp.initialize())
    }

    async fn handle_list_tools(State(state): State<Arc<AppState>>) -> impl IntoResponse {
        let mcp = &state.mcp;
        Json(json!({
            "tools": mcp.list_tools()
        }))
    }

    /// Discover IronShell builtins as MCP tools (effect-tagged). Kept separate
    /// from `/tools` so the OS-tool list stays small; builtins are executed via
    /// the same `/tools/:name/execute` route (it falls back to builtins).
    async fn handle_list_builtin_tools(State(state): State<Arc<AppState>>) -> impl IntoResponse {
        let mcp = &state.mcp;
        Json(json!({
            "tools": mcp.list_builtin_tools()
        }))
    }

    #[derive(Deserialize)]
    struct ToolCallRequest {
        arguments: HashMap<String, JsonValue>,
    }

    async fn handle_call_tool(
        State(state): State<Arc<AppState>>,
        axum::extract::Path(name): axum::extract::Path<String>,
        body: String,
    ) -> impl IntoResponse {
        // Reject duplicate JSON object keys (matching `agent_api` and MCP stdio)
        // so ambiguous payloads cannot bypass validation via last-key-wins.
        if let Some(repeated) = crate::agent_api::first_repeated_key(&body) {
            return (
                StatusCode::BAD_REQUEST,
                Json(McpServer::error_result(format!(
                    "{}",
                    mcp_coded(
                        crate::safety::ErrorCode::BadArg,
                        format!("duplicate JSON key '{repeated}' in request body"),
                        "send each key at most once in a JSON object",
                    )
                ))),
            );
        }
        let payload: ToolCallRequest = match serde_json::from_str(&body) {
            Ok(p) => p,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(McpServer::error_result(format!(
                        "{}",
                        mcp_coded(
                            crate::safety::ErrorCode::BadArg,
                            format!("invalid tool call JSON body: {e}"),
                            "send a JSON object of the form {\"arguments\": {...}}",
                        )
                    ))),
                );
            }
        };

        // Prefer safe in-process IronShell builtins over OS tools so OS tools
        // cannot shadow built-in IronShell tool names (`ls`, `grep`, `find`,
        // `jq`, `where`, etc.). OS tools without a declared IronShell builtin
        // signature (such as `curl`, `wget`, `git`, `cp`) still dispatch to the
        // gated OS tool runner unless invoked with the builtin `args` array.
        //
        // Running a tool blocks on a child process or interpreter evaluation
        // for up to its deadline, so it runs on the blocking pool with an
        // active `safety::enter_deadline` and `BuiltinCallScope`.
        let mcp = Arc::clone(&state.mcp);
        let timeout_secs = mcp.config.execution_timeout.max(1);
        let result = tokio::task::spawn_blocking(move || {
            let _deadline = crate::safety::enter_deadline(Duration::from_secs(timeout_secs));
            let _scope = BuiltinCallScope::enter();
            let prefer_builtin = name == McpServer::META_INVOKE_TOOL
                || McpServer::module_member_target(&name).is_some()
                || (crate::builtins::is_served(&name)
                    && (payload.arguments.contains_key("args")
                        || crate::signature::signature_of(&name)
                            .is_some_and(|sig| sig.name == name)));
            if prefer_builtin {
                let arguments = serde_json::json!(payload.arguments);
                mcp.route_tool_call(&name, &arguments)
            } else if mcp.get_tool(&name).is_some() {
                mcp.call_tool(McpToolCall {
                    name,
                    arguments: payload.arguments,
                })
            } else {
                let arguments = serde_json::json!(payload.arguments);
                mcp.route_tool_call(&name, &arguments)
            }
        })
        .await
        .unwrap_or_else(|e| McpServer::error_result(format!("tool task failed: {e}")));

        if result.is_error.unwrap_or(false) {
            (StatusCode::BAD_REQUEST, Json(result))
        } else {
            (StatusCode::OK, Json(result))
        }
    }

    async fn handle_list_resources(State(state): State<Arc<AppState>>) -> impl IntoResponse {
        let mcp = &state.mcp;
        Json(json!({
            "resources": mcp.list_resources()
        }))
    }

    async fn handle_read_resource(
        State(state): State<Arc<AppState>>,
        axum::extract::Path(uri): axum::extract::Path<String>,
    ) -> impl IntoResponse {
        let mcp = &state.mcp;
        // URL decode the URI
        let decoded_uri = urlencoding::decode(&uri)
            .map(|s| s.into_owned())
            .unwrap_or(uri);

        match mcp.read_resource(&decoded_uri) {
            Ok(content) => (StatusCode::OK, Json(json!({ "content": content }))),
            Err(e) => (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": mcp_redact(e.to_string()) })),
            ),
        }
    }

    async fn handle_list_prompts(State(state): State<Arc<AppState>>) -> impl IntoResponse {
        let mcp = &state.mcp;
        Json(json!({
            "prompts": mcp.list_prompts()
        }))
    }

    #[derive(Deserialize)]
    struct PromptRequest {
        arguments: HashMap<String, String>,
    }

    async fn handle_get_prompt(
        State(state): State<Arc<AppState>>,
        axum::extract::Path(name): axum::extract::Path<String>,
        body: String,
    ) -> impl IntoResponse {
        if let Some(repeated) = crate::agent_api::first_repeated_key(&body) {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": format!("duplicate JSON key '{repeated}' in request body")
                })),
            );
        }
        let payload: PromptRequest = match serde_json::from_str(&body) {
            Ok(p) => p,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": format!("invalid prompt request JSON: {e}") })),
                );
            }
        };
        let mcp = &state.mcp;
        match mcp.get_prompt(&name, &payload.arguments) {
            Ok(content) => (StatusCode::OK, Json(json!({ "messages": content }))),
            Err(e) => (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": mcp_redact(e.to_string()) })),
            ),
        }
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mcp_server_creation() {
        let server = McpServer::new();
        assert!(server.tool_count() > 0);
    }

    #[test]
    fn test_mcp_initialize() {
        let server = McpServer::new();
        let result = server.initialize();
        assert_eq!(result.protocol_version, "2025-06-18");
        assert_eq!(result.server_info.name, "ironshell-mcp");
    }

    #[test]
    fn test_mcp_list_tools() {
        let server = McpServer::new();
        let tools = server.list_tools();
        assert!(!tools.is_empty());
    }

    #[test]
    fn test_mcp_get_tool() {
        let server = create_full_mcp_server();
        // ls should be available on Unix-like systems
        #[cfg(not(windows))]
        {
            let tool = server.get_tool("ls");
            assert!(tool.is_some());
        }
        #[cfg(windows)]
        {
            let tool = server.get_tool("dir");
            assert!(tool.is_some());
        }
    }

    #[test]
    fn test_mcp_list_resources() {
        let server = McpServer::new();
        let resources = server.list_resources();
        assert!(!resources.is_empty());
    }

    #[test]
    fn test_mcp_list_prompts() {
        let server = McpServer::new();
        let prompts = server.list_prompts();
        assert_eq!(prompts.len(), 2);
    }

    #[test]
    fn test_safe_server_blocks_dangerous() {
        let server = create_safe_mcp_server();
        // Dangerous tools should not be registered
        assert!(server.get_tool("nmap").is_none());
    }

    #[test]
    fn test_full_server_allows_all() {
        let server = create_full_mcp_server();
        // Should have more tools than safe server
        let safe_server = create_safe_mcp_server();
        assert!(server.tool_count() >= safe_server.tool_count());
    }

    #[test]
    fn test_category_filter() {
        let server = create_category_mcp_server(vec![ToolCategory::TextProcessing]);
        let tools = server.list_tools();
        // Should only have text processing tools
        for tool in &tools {
            let os_tool = server.tools_db().get_tool(&tool.name).unwrap();
            assert_eq!(os_tool.category, ToolCategory::TextProcessing);
        }
    }

    #[test]
    fn test_search_tools_for_task() {
        let server = McpServer::new();
        let tools = server.search_tools_for_task("search for text in files");
        assert!(!tools.is_empty());
    }

    fn args_of(pairs: &[(&str, JsonValue)]) -> HashMap<String, JsonValue> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect()
    }

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn curl_maps_declared_parameters_to_flags_with_the_url_last() {
        let args = args_of(&[
            ("url", json!("https://api.example.com/data")),
            ("method", json!("POST")),
            (
                "headers",
                json!(["Content-Type: application/json", "Accept: */*"]),
            ),
            ("data", json!("{\"key\":\"value\"}")),
        ]);
        let argv = curl_argv(&args).expect("a well-formed call builds");
        assert_eq!(
            argv,
            strings(&[
                "-X",
                "POST",
                "-H",
                "Content-Type: application/json",
                "-H",
                "Accept: */*",
                "--data-raw",
                "{\"key\":\"value\"}",
                "--",
                "https://api.example.com/data",
            ])
        );
    }

    #[test]
    fn curl_refuses_a_url_that_is_not_http() {
        for url in [
            "file:///etc/passwd",
            "FILE:///c:/windows/win.ini",
            "gopher://127.0.0.1:6379/_x",
            "dict://127.0.0.1:11211/stat",
            "example.com",
        ] {
            let args = args_of(&[("url", json!(url))]);
            assert!(curl_argv(&args).is_err(), "{url} must not reach curl");
        }
        assert!(curl_argv(&args_of(&[("url", json!("HTTPS://example.com"))])).is_ok());
    }

    #[test]
    fn curl_with_only_a_url_is_a_plain_get() {
        let argv = curl_argv(&args_of(&[("url", json!("https://example.com"))])).unwrap();
        assert_eq!(argv, strings(&["--", "https://example.com"]));
    }

    #[test]
    fn curl_sends_data_literally_and_never_reads_a_file_for_it() {
        let args = args_of(&[
            ("url", json!("https://example.com")),
            ("data", json!("@/etc/passwd")),
        ]);
        let argv = curl_argv(&args).unwrap();
        assert!(
            argv.windows(2).any(|w| w == ["--data-raw", "@/etc/passwd"]),
            "{argv:?}"
        );
        assert!(!argv.iter().any(|a| a == "--data"), "{argv:?}");
    }

    #[test]
    fn curl_refuses_a_value_that_would_become_a_flag() {
        for (name, value) in [
            ("url", json!("-K/tmp/evil.conf")),
            ("method", json!("-o")),
            ("headers", json!(["-H"])),
            ("data", json!("-o")),
            ("data", json!(-5)),
        ] {
            let args = args_of(&[("url", json!("https://example.com")), (name, value)]);
            let err = curl_argv(&args).expect_err(name);
            let coded = err
                .downcast_ref::<crate::safety::SafetyError>()
                .expect("a coded refusal");
            assert!(
                matches!(coded.code, crate::safety::ErrorCode::BadArg),
                "{name}: {coded:?}"
            );
        }
    }

    #[test]
    fn curl_refuses_output_and_headers_that_name_a_file() {
        let to_file = args_of(&[
            ("url", json!("https://example.com")),
            ("output", json!("/tmp/x")),
        ]);
        assert!(curl_argv(&to_file).is_err(), "output must not reach curl");
        let from_file = args_of(&[
            ("url", json!("https://example.com")),
            ("headers", json!(["@/etc/hosts"])),
        ]);
        assert!(
            curl_argv(&from_file).is_err(),
            "@file headers must not reach curl"
        );
    }

    #[test]
    fn curl_refuses_an_option_like_value_at_the_validation_gate_too() {
        // The catalogue entry itself, through the check that runs before the gate.
        let db = OSToolsDatabase::new();
        let tool = db.get_tool("curl").expect("curl is in the catalogue");
        for (name, value) in [("url", json!("-o")), ("data", json!("-K"))] {
            let args = args_of(&[(name, value)]);
            assert!(validate_tool_args(tool, &args).is_err(), "{name}");
        }
    }
}
