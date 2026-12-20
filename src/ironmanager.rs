//! IronManager integration for IronShell.
//!
//! Reaches IronManager strictly through its CLI binary (`IRONMANAGER` env var,
//! else `ironmanager` on `PATH`) with zero crate-level path dependency, matching
//! IronVault (`iv`) in [`crate::model_plane`]. Every child process is spawned via
//! [`crate::safety::child_command`] and bounded by
//! [`crate::safety::output_with_timeout`], and every refusal carries a coded
//! [`crate::safety::SafetyError`].
//!
//! # Human-only decision invariant
//!
//! `approve`, `deny`, `resolve`, and `report --done` are a person's decisions.
//! They are never callable through [`bi_im_call`], their dedicated builtins
//! (`im_approve`, `im_deny`, `im_resolve`, `im_report_done`) classify as
//! [`crate::safety::Effect::Privileged`], and they additionally fail closed
//! whenever IronShell is in Agent mode (even under `IRONSHELL_POLICY=permissive`)
//! or when standard input is not an interactive terminal.

use std::collections::BTreeMap;
use std::io::IsTerminal as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::Result;
use serde_json::Value as Json;

use crate::safety::{self, Effect, Mode};
use crate::value::Value;

/// Expected board contract version (`ironmanager.board/1`).
pub const BOARD_CONTRACT: &str = "ironmanager.board/1";
/// Expected event stream contract version (`ironmanager.events/1`).
pub const EVENTS_CONTRACT: &str = "ironmanager.events/1";

/// Operations that can never be invoked through `im_call`:
/// human-only decisions, hook/MCP endpoints, and daemon loops.
pub const FORBIDDEN_GENERIC_OPS: &[&str] = &["approve", "deny", "resolve", "hook", "mcp", "watch"];

/// Timeout (seconds) for fast local queries and journal writes.
const QUERY_TIMEOUT_SECS: u64 = 60;
/// Timeout (seconds) for long-running orchestration / model calls (`run`, `launch`, `sweep`, `judge`, `propose`, `probe`, `calibrate`).
const WORKER_TIMEOUT_SECS: u64 = 3600;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Resolve the `ironmanager` binary path (`IRONMANAGER` env var, else `"ironmanager"`).
pub fn ironmanager_bin() -> String {
    std::env::var("IRONMANAGER")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "ironmanager".to_string())
}

/// Validate an operation name and argument slice for generic non-person invocation (`im_call`).
/// Refuses person-only decisions, `report --done`, `hook`, `mcp`, `watch`,
/// `serve` without `--stop`, and `--watch`/`--follow` streaming flags.
pub fn validate_generic_op(builtin: &str, op: &str, extra_args: &[String]) -> Result<()> {
    let op = op.trim();
    if op.is_empty()
        || op.starts_with('-')
        || !op
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(safety::bad_arg(
            builtin,
            "a lowercase IronManager subcommand name (e.g. \"status\", \"rank\", \"lease-list\")",
            op,
        ));
    }
    if FORBIDDEN_GENERIC_OPS.contains(&op) {
        return Err(safety::policy_deny(
            builtin,
            format!(
                "`{op}` cannot be called through `{builtin}`; approvals, escalations, hooks, MCP, and watch daemons are blocked on the generic surface"
            ),
            "use an interactive human terminal (`im_approve`/`im_deny`/`im_resolve`) for person-only decisions",
        ));
    }
    if op == "serve" && !extra_args.iter().any(|a| a == "--stop") {
        return Err(safety::policy_deny(
            builtin,
            "`serve` without `--stop` runs indefinitely as a daemon",
            "pass `[\"--stop\"]` to stop a running manager, or use `im_run` for bounded execution",
        ));
    }
    if op == "report"
        && extra_args
            .iter()
            .any(|a| a == "--done" || a.starts_with("--done="))
    {
        return Err(safety::policy_deny(
            builtin,
            "`report --done` is a person's decision and cannot be called through `im_call`",
            "use `im_report_done` interactively at a human terminal",
        ));
    }
    if matches!(op, "board" | "events" | "director-status")
        && extra_args.iter().any(|a| {
            matches!(a.as_str(), "--watch" | "--follow")
                || a.starts_with("--watch=")
                || a.starts_with("--follow=")
        })
    {
        return Err(safety::policy_deny(
            builtin,
            format!("`{op}` with `--watch`/`--follow` streams indefinitely"),
            "omit `--watch`/`--follow` to take a bounded snapshot",
        ));
    }
    Ok(())
}

/// Fail closed for person-only IronManager decisions (`approve`, `deny`, `resolve`, `report --done`).
/// Refuses in Agent mode (even under `IRONSHELL_POLICY=permissive`) and whenever stdin is not a TTY.
pub fn require_human_tty(builtin: &str) -> Result<()> {
    if safety::current_mode() == Mode::Agent {
        return Err(safety::policy_deny(
            builtin,
            format!("{builtin}: person-only IronManager decisions are refused in agent mode"),
            "a human must approve, deny, resolve escalations, or mark human tasks done from an interactive terminal",
        ));
    }
    if !std::io::stdin().is_terminal() {
        return Err(safety::policy_deny(
            builtin,
            format!("{builtin}: requires an interactive terminal (stdin is not a TTY)"),
            "run this command interactively in a terminal; non-interactive scripts and agents may not decide held calls or escalations",
        ));
    }
    Ok(())
}

/// Resolve and jail-check the IronManager `--state` directory.
fn resolve_state(builtin: &str, effect: Effect, explicit: Option<&str>) -> Result<String> {
    let raw = match explicit.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => s.to_string(),
        None => std::env::var("RODEO_IRONMANAGER_STATE")
            .or_else(|_| std::env::var("IRONMANAGER_STATE"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                std::env::current_dir()
                    .unwrap_or_else(|_| PathBuf::from("."))
                    .join(".ironmanager")
                    .to_string_lossy()
                    .into_owned()
            }),
    };
    safety::reject_option_like(builtin, &[raw.clone()])?;
    if cfg!(windows) {
        if let Some(e) = safety::windows_name_refusal(builtin, &raw) {
            return Err(e.into());
        }
    }
    let resolved = safety::resolve_path_str(&raw);
    safety::check_write_jail_target(builtin, effect, &resolved)?;
    Ok(resolved)
}

/// Run `ironmanager` with `--state <state>` (when `state` is `Some`) and `args`.
fn run_im(
    builtin: &str,
    state: Option<&str>,
    args: &[String],
    timeout_secs: u64,
) -> Result<String> {
    refuse_state_override(builtin, args)?;
    let bin = ironmanager_bin();
    let mut full: Vec<String> = Vec::with_capacity(args.len() + 2);
    if let Some(s) = state {
        full.push("--state".to_string());
        full.push(s.to_string());
    }
    full.extend(args.iter().cloned());

    let mut cmd = safety::child_command(&bin);
    cmd.args(&full);

    let out = safety::output_with_timeout(cmd, timeout_secs).map_err(|e| {
        if let Some(coded) = safety::io_budget_error(&e) {
            return coded;
        }
        match e.kind() {
            std::io::ErrorKind::TimedOut => safety::budget_exceeded(
                builtin,
                format!(
                    "`{bin} {}` did not finish within {timeout_secs}s and was stopped",
                    full.join(" ")
                ),
                "a stopped IronManager command may leave work in progress; inspect `im_status()` or `im_board()` before retrying",
            ),
            std::io::ErrorKind::NotFound => safety::tool_missing(
                builtin,
                &bin,
                &format!(
                    "{e}; install IronManager or set IRONMANAGER to the ironmanager binary path"
                ),
            ),
            _ => safety::spawn_error(builtin, &bin, &e),
        }
    })?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let msg = extract_refusal(&stderr);
        return Err(safety::tool_failed(
            builtin,
            &format!("{bin} {}", full.join(" ")),
            out.status.code(),
            &msg,
        ));
    }

    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn extract_refusal(stderr: &str) -> String {
    for line in stderr.lines().rev() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<Json>(t) {
            if let Some(e) = v.get("error").and_then(Json::as_str) {
                return e.to_string();
            }
        }
        return t.to_string();
    }
    "ironmanager exited non-zero without diagnostics".to_string()
}

fn parse_json_or_text(stdout: &str) -> Value {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Value::Record(BTreeMap::new());
    }
    if let Ok(json) = serde_json::from_str::<Json>(trimmed) {
        return Value::from_json(&json);
    }
    // Check for JSONL (e.g. `events`).
    let mut rows = Vec::new();
    let mut all_json = true;
    for line in trimmed.lines() {
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        match serde_json::from_str::<Json>(l) {
            Ok(j) => rows.push(Value::from_json(&j)),
            Err(_) => {
                all_json = false;
                break;
            }
        }
    }
    if all_json && !rows.is_empty() {
        return Value::Array(rows);
    }
    Value::Str(trimmed.to_string())
}

fn parse_contract_json(builtin: &str, stdout: &str, want: &str) -> Result<Value> {
    let json: Json = serde_json::from_str(stdout.trim()).map_err(|e| {
        safety::tool_failed(
            builtin,
            "ironmanager",
            Some(0),
            &format!("answer was not valid JSON: {e}"),
        )
    })?;
    match json.get("contract").and_then(Json::as_str) {
        Some(c) if c == want => Ok(Value::from_json(&json)),
        Some(c) => Err(safety::tool_failed(
            builtin,
            "ironmanager",
            Some(0),
            &format!("unexpected contract `{c}` (expected `{want}`)"),
        )),
        None => Err(safety::tool_failed(
            builtin,
            "ironmanager",
            Some(0),
            &format!("missing `contract` field (expected `{want}`)"),
        )),
    }
}

// ── Argument extraction helpers ─────────────────────────────────────────────

fn refuse_piped(builtin: &str, input: &Option<Value>) -> Result<()> {
    if input.is_some() {
        return Err(safety::bad_arg(builtin, "no pipeline input", "piped value"));
    }
    Ok(())
}

/// Optional config argument: either omitted, a state-path String, or a Record.
fn optional_cfg(builtin: &str, args: &[Value]) -> Result<BTreeMap<String, Value>> {
    match args {
        [] => Ok(BTreeMap::new()),
        [Value::Record(r)] => Ok(r.clone()),
        [Value::Str(s)] => {
            let mut m = BTreeMap::new();
            m.insert("state".to_string(), Value::Str(s.clone()));
            Ok(m)
        }
        [other] => Err(safety::bad_arg(
            builtin,
            "a config record or state path string",
            other.type_name(),
        )),
        _ => Err(safety::bad_arg(
            builtin,
            "at most 1 argument (config record or state path)",
            &format!("{} arguments", args.len()),
        )),
    }
}

fn required_cfg<'a>(
    builtin: &str,
    args: &'a [Value],
    shape: &str,
) -> Result<&'a BTreeMap<String, Value>> {
    match args {
        [Value::Record(r)] => Ok(r),
        [other] => Err(safety::bad_arg(builtin, shape, other.type_name())),
        _ => Err(safety::bad_arg(
            builtin,
            shape,
            &format!("{} arguments", args.len()),
        )),
    }
}

fn opt_str(builtin: &str, cfg: &BTreeMap<String, Value>, key: &str) -> Result<Option<String>> {
    match cfg.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Str(s)) => Ok(Some(s.clone())),
        Some(other) => Err(safety::bad_arg(
            builtin,
            &format!("{key}: String"),
            other.type_name(),
        )),
    }
}

fn req_str(builtin: &str, cfg: &BTreeMap<String, Value>, key: &str) -> Result<String> {
    match opt_str(builtin, cfg, key)? {
        Some(s) if !s.trim().is_empty() => Ok(s),
        _ => Err(safety::bad_arg(
            builtin,
            &format!("{key}: non-empty String"),
            "missing or empty",
        )),
    }
}

fn opt_bool(builtin: &str, cfg: &BTreeMap<String, Value>, key: &str) -> Result<bool> {
    match cfg.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(other) => Err(safety::bad_arg(
            builtin,
            &format!("{key}: Bool"),
            other.type_name(),
        )),
    }
}

fn opt_u64(builtin: &str, cfg: &BTreeMap<String, Value>, key: &str) -> Result<Option<u64>> {
    match cfg.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Int(n)) if *n >= 0 => Ok(Some(*n as u64)),
        Some(other) => Err(safety::bad_arg(
            builtin,
            &format!("{key}: non-negative Int"),
            other.type_name(),
        )),
    }
}

fn req_u64(builtin: &str, cfg: &BTreeMap<String, Value>, key: &str) -> Result<u64> {
    opt_u64(builtin, cfg, key)?
        .ok_or_else(|| safety::bad_arg(builtin, &format!("{key}: non-negative Int"), "missing"))
}

fn opt_f64(builtin: &str, cfg: &BTreeMap<String, Value>, key: &str) -> Result<Option<f64>> {
    match cfg.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Int(n)) => Ok(Some(*n as f64)),
        Some(Value::Float(f)) if f.is_finite() => Ok(Some(*f)),
        Some(other) => Err(safety::bad_arg(
            builtin,
            &format!("{key}: finite Number"),
            other.type_name(),
        )),
    }
}

fn req_f64(builtin: &str, cfg: &BTreeMap<String, Value>, key: &str) -> Result<f64> {
    opt_f64(builtin, cfg, key)?
        .ok_or_else(|| safety::bad_arg(builtin, &format!("{key}: Number"), "missing"))
}

fn opt_str_list(builtin: &str, cfg: &BTreeMap<String, Value>, key: &str) -> Result<Vec<String>> {
    match cfg.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Value::Str(s) => out.push(s.clone()),
                    other => {
                        return Err(safety::bad_arg(
                            builtin,
                            &format!("{key}: Array<String>"),
                            other.type_name(),
                        ));
                    }
                }
            }
            Ok(out)
        }
        Some(other) => Err(safety::bad_arg(
            builtin,
            &format!("{key}: Array<String>"),
            other.type_name(),
        )),
    }
}

/// IronManager's `--state` is a global option and clap keeps its last value,
/// so a `--state` among a caller's words (`extra`, `im_call`'s args) replaced
/// the jailed one this module puts first. The state is named by `state`.
fn refuse_state_override(builtin: &str, args: &[String]) -> Result<()> {
    if let Some(w) = args
        .iter()
        .find(|a| a.as_str() == "--state" || a.starts_with("--state="))
    {
        return Err(safety::policy_deny(
            builtin,
            format!("`{w}` among the arguments would replace the state directory this call was checked for"),
            "name the IronManager state directory with the `state` option, which is checked against the workspace",
        ));
    }
    Ok(())
}

/// How an option of a read-only IronManager command takes its value.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ImOpt {
    /// A switch with no value.
    Flag,
    /// A value that names no file.
    Value,
    /// A file or folder IronManager reads.
    Path,
    /// `<label>=<path>`: the path after the first `=`.
    LabeledPath,
}

/// The routing options `rank` and `irongate-catalog` share (`RoutingArgs`).
const ROUTING_OPTS: &[(&str, ImOpt)] = &[
    ("--weights", ImOpt::Value),
    ("--explore", ImOpt::Flag),
    ("--evidence", ImOpt::Path),
    ("--candidate", ImOpt::Value),
    ("--half-life-days", ImOpt::Value),
    ("--hourly", ImOpt::Value),
    ("--harness", ImOpt::Value),
];

/// The options each read-only command that takes caller words accepts, as
/// IronManager's CLI declares them.
fn read_only_opts(op: &str) -> Vec<(&'static str, ImOpt)> {
    let own: &[(&str, ImOpt)] = match op {
        "rank" => &[("--task", ImOpt::Value), ("--skill", ImOpt::Value)],
        "compare" => &[("--run", ImOpt::LabeledPath)],
        "irongate-catalog" => &[
            ("--config", ImOpt::Path),
            ("--provider", ImOpt::Value),
            ("--skill", ImOpt::Value),
            ("--min-evidence", ImOpt::Value),
            ("--toml", ImOpt::Flag),
        ],
        "memory-recall" => &[
            ("--store", ImOpt::Path),
            ("--namespace", ImOpt::Value),
            ("--query", ImOpt::Value),
            ("--minimum-grounding", ImOpt::Value),
            ("--budget", ImOpt::Value),
            ("--include-unclean", ImOpt::Flag),
        ],
        _ => &[],
    };
    let mut all = own.to_vec();
    if matches!(op, "rank" | "irongate-catalog") {
        all.extend_from_slice(ROUTING_OPTS);
    }
    all
}

/// Judge the words a read-only builtin passes to IronManager. These builtins
/// run with no approval, so a caller's `extra` must not reach an option they
/// were not checked for, and each file IronManager would read for them
/// (`--config`, `--evidence`, `--store`, a `--run` state folder) is judged by
/// the read jail and the private-key rule as `cat` judges a path. An option
/// outside the list is refused: `im_call`, which asks for approval, runs it.
fn judge_read_args(builtin: &str, op: &str, args: &[String]) -> Result<()> {
    let known = read_only_opts(op);
    let mut i = 0;
    while i < args.len() {
        let word = &args[i];
        i += 1;
        let (name, inline) = match word.split_once('=') {
            Some((n, v)) if n.starts_with("--") => (n, Some(v.to_string())),
            _ => (word.as_str(), None),
        };
        let Some(&(_, kind)) = known.iter().find(|(n, _)| *n == name) else {
            return Err(safety::policy_deny(
                builtin,
                format!("`{word}` is not an option `ironmanager {op}` takes from this read-only builtin"),
                format!(
                    "the options it passes on are {}; run any other through `im_call(\"{op}\", [...])`, which asks for approval",
                    known.iter().map(|(n, _)| *n).collect::<Vec<_>>().join(", ")
                ),
            ));
        };
        if kind == ImOpt::Flag {
            continue;
        }
        // clap reads a separate value only when it does not start with `-`.
        let value = match inline {
            Some(v) => v,
            None => match args.get(i) {
                Some(v) if !v.starts_with('-') => {
                    i += 1;
                    v.clone()
                }
                _ => continue,
            },
        };
        let path = match kind {
            ImOpt::Path => value,
            ImOpt::LabeledPath => match value.split_once('=') {
                Some((_, p)) => p.to_string(),
                None => value,
            },
            _ => continue,
        };
        if path.trim().is_empty() {
            continue;
        }
        if cfg!(windows) {
            if let Some(e) = safety::windows_name_refusal(builtin, &path) {
                return Err(e.into());
            }
        }
        let resolved = safety::resolve_path_str(&path);
        crate::security::check_read_jail(builtin, &resolved)?;
        if std::path::Path::new(&resolved).is_file() {
            crate::security::refuse_private_key_read(builtin, &resolved)?;
        }
    }
    Ok(())
}

/// `--flag=value` as one word. IronManager parses with clap, which reads a
/// separate word that starts with `-` as the next option, so `--note -x`
/// failed and `--skill --state=...` was read as two options; after `=` the
/// value is the value whatever it holds.
fn opt_word(flag: &str, val: impl std::fmt::Display) -> String {
    format!("{flag}={val}")
}

fn push_opt(args: &mut Vec<String>, flag: &str, val: Option<String>) {
    if let Some(v) = val {
        args.push(opt_word(flag, v));
    }
}

fn push_opt_num<T: std::fmt::Display>(args: &mut Vec<String>, flag: &str, val: Option<T>) {
    if let Some(v) = val {
        args.push(opt_word(flag, v));
    }
}

fn check_state_and_run(
    builtin: &str,
    effect: Effect,
    cfg: &BTreeMap<String, Value>,
    op: &str,
    extra: Vec<String>,
    timeout_secs: u64,
) -> Result<Value> {
    let explicit = opt_str(builtin, cfg, "state")?;
    let state = resolve_state(builtin, effect, explicit.as_deref())?;
    let mut argv = vec![op.to_string()];
    argv.extend(extra);
    let stdout = run_im(builtin, Some(&state), &argv, timeout_secs)?;
    Ok(parse_json_or_text(&stdout))
}

// ── Read-only builtins (Effect::ReadLocal) ──────────────────────────────────

pub(crate) fn bi_im_board(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_board";
    refuse_piped(B, &input)?;
    let cfg = optional_cfg(B, &args)?;
    let explicit = opt_str(B, &cfg, "state")?;
    let state = resolve_state(B, Effect::ReadLocal, explicit.as_deref())?;
    let stdout = run_im(B, Some(&state), &["board".to_string()], QUERY_TIMEOUT_SECS)?;
    parse_contract_json(B, &stdout, BOARD_CONTRACT)
}

pub(crate) fn bi_im_status(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_status";
    refuse_piped(B, &input)?;
    let cfg = optional_cfg(B, &args)?;
    check_state_and_run(
        B,
        Effect::ReadLocal,
        &cfg,
        "status",
        Vec::new(),
        QUERY_TIMEOUT_SECS,
    )
}

pub(crate) fn bi_im_events(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_events";
    refuse_piped(B, &input)?;
    let cfg = optional_cfg(B, &args)?;
    let explicit = opt_str(B, &cfg, "state")?;
    let state = resolve_state(B, Effect::ReadLocal, explicit.as_deref())?;
    let mut argv = vec!["events".to_string()];
    push_opt_num(&mut argv, "--since", opt_u64(B, &cfg, "since")?);
    let limit = opt_u64(B, &cfg, "limit")?;
    let stdout = run_im(B, Some(&state), &argv, QUERY_TIMEOUT_SECS)?;
    let mut rows = Vec::new();
    for line in stdout.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        rows.push(parse_contract_json(B, t, EVENTS_CONTRACT)?);
        if let Some(max) = limit {
            if rows.len() as u64 >= max {
                break;
            }
        }
    }
    Ok(Value::Array(rows))
}

pub(crate) fn bi_im_introspect(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_introspect";
    refuse_piped(B, &input)?;
    if !args.is_empty() {
        return Err(safety::bad_arg(
            B,
            "0 arguments",
            &format!("{} arguments", args.len()),
        ));
    }
    let stdout = run_im(B, None, &["introspect".to_string()], QUERY_TIMEOUT_SECS)?;
    Ok(parse_json_or_text(&stdout))
}

pub(crate) fn bi_im_verify(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_verify";
    refuse_piped(B, &input)?;
    let cfg = optional_cfg(B, &args)?;
    check_state_and_run(
        B,
        Effect::ReadLocal,
        &cfg,
        "verify",
        Vec::new(),
        QUERY_TIMEOUT_SECS,
    )
}

pub(crate) fn bi_im_settings(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_settings";
    refuse_piped(B, &input)?;
    let cfg = optional_cfg(B, &args)?;
    check_state_and_run(
        B,
        Effect::ReadLocal,
        &cfg,
        "settings",
        Vec::new(),
        QUERY_TIMEOUT_SECS,
    )
}

pub(crate) fn bi_im_brief(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_brief";
    refuse_piped(B, &input)?;
    let cfg = required_cfg(B, &args, "{worker, state?}")?;
    let worker = req_str(B, cfg, "worker")?;
    safety::reject_option_like(B, &[worker.clone()])?;
    check_state_and_run(
        B,
        Effect::ReadLocal,
        cfg,
        "brief",
        vec![opt_word("--worker", worker)],
        QUERY_TIMEOUT_SECS,
    )
}

pub(crate) fn bi_im_review(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_review";
    refuse_piped(B, &input)?;
    let cfg = required_cfg(B, &args, "{worker, max_chars?, state?}")?;
    let worker = req_str(B, cfg, "worker")?;
    safety::reject_option_like(B, &[worker.clone()])?;
    let mut extra = vec![opt_word("--worker", worker), "--json".to_string()];
    push_opt_num(&mut extra, "--max-chars", opt_u64(B, cfg, "max_chars")?);
    check_state_and_run(
        B,
        Effect::ReadLocal,
        cfg,
        "review",
        extra,
        QUERY_TIMEOUT_SECS,
    )
}

pub(crate) fn bi_im_transcript(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_transcript";
    refuse_piped(B, &input)?;
    let cfg = required_cfg(B, &args, "{worker, state?}")?;
    let worker = req_str(B, cfg, "worker")?;
    safety::reject_option_like(B, &[worker.clone()])?;
    check_state_and_run(
        B,
        Effect::ReadLocal,
        cfg,
        "transcript",
        vec![opt_word("--worker", worker)],
        QUERY_TIMEOUT_SECS,
    )
}

pub(crate) fn bi_im_provider_list(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_provider_list";
    refuse_piped(B, &input)?;
    let cfg = optional_cfg(B, &args)?;
    check_state_and_run(
        B,
        Effect::ReadLocal,
        &cfg,
        "provider-list",
        Vec::new(),
        QUERY_TIMEOUT_SECS,
    )
}

pub(crate) fn bi_im_lease_list(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_lease_list";
    refuse_piped(B, &input)?;
    let cfg = optional_cfg(B, &args)?;
    check_state_and_run(
        B,
        Effect::ReadLocal,
        &cfg,
        "lease-list",
        Vec::new(),
        QUERY_TIMEOUT_SECS,
    )
}

pub(crate) fn bi_im_rank(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_rank";
    refuse_piped(B, &input)?;
    let cfg = optional_cfg(B, &args)?;
    let mut extra = Vec::new();
    push_opt(&mut extra, "--skill", opt_str(B, &cfg, "skill")?);
    if opt_str(B, &cfg, "objective")?.is_some() {
        // `ironmanager rank` has no --objective (it is `init`'s and `run
        // --route`'s), so passing it failed inside IronManager.
        return Err(safety::bad_arg(
            B,
            "{state?, skill?, harness?, extra?}: `ironmanager rank` takes no objective (give it to `im_init`)",
            "objective",
        ));
    }
    push_opt(&mut extra, "--harness", opt_str(B, &cfg, "harness")?);
    extra.extend(opt_str_list(B, &cfg, "extra")?);
    judge_read_args(B, "rank", &extra)?;
    check_state_and_run(
        B,
        Effect::ReadLocal,
        &cfg,
        "rank",
        extra,
        QUERY_TIMEOUT_SECS,
    )
}

pub(crate) fn bi_im_compare(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_compare";
    refuse_piped(B, &input)?;
    let cfg = optional_cfg(B, &args)?;
    let mut extra = Vec::new();
    for s in opt_str_list(B, &cfg, "states")? {
        extra.push(opt_word("--run", s));
    }
    extra.extend(opt_str_list(B, &cfg, "extra")?);
    judge_read_args(B, "compare", &extra)?;
    check_state_and_run(
        B,
        Effect::ReadLocal,
        &cfg,
        "compare",
        extra,
        QUERY_TIMEOUT_SECS,
    )
}

pub(crate) fn bi_im_irongate_catalog(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_irongate_catalog";
    refuse_piped(B, &input)?;
    let cfg = optional_cfg(B, &args)?;
    let extra = opt_str_list(B, &cfg, "extra")?;
    judge_read_args(B, "irongate-catalog", &extra)?;
    check_state_and_run(
        B,
        Effect::ReadLocal,
        &cfg,
        "irongate-catalog",
        extra,
        QUERY_TIMEOUT_SECS,
    )
}

pub(crate) fn bi_im_memory_recall(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_memory_recall";
    refuse_piped(B, &input)?;
    let cfg = optional_cfg(B, &args)?;
    let mut extra = Vec::new();
    push_opt(&mut extra, "--store", opt_str(B, &cfg, "store")?);
    push_opt(&mut extra, "--namespace", opt_str(B, &cfg, "namespace")?);
    push_opt(&mut extra, "--query", opt_str(B, &cfg, "query")?);
    push_opt(
        &mut extra,
        "--minimum-grounding",
        opt_str(B, &cfg, "minimum_grounding")?,
    );
    push_opt_num(&mut extra, "--budget", opt_u64(B, &cfg, "budget")?);
    if opt_bool(B, &cfg, "include_unclean")? {
        extra.push("--include-unclean".to_string());
    }
    judge_read_args(B, "memory-recall", &extra)?;
    check_state_and_run(
        B,
        Effect::ReadLocal,
        &cfg,
        "memory-recall",
        extra,
        QUERY_TIMEOUT_SECS,
    )
}

pub(crate) fn bi_im_director_status(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_director_status";
    refuse_piped(B, &input)?;
    let cfg = optional_cfg(B, &args)?;
    check_state_and_run(
        B,
        Effect::ReadLocal,
        &cfg,
        "director-status",
        Vec::new(),
        QUERY_TIMEOUT_SECS,
    )
}

// ── Mutating / orchestration builtins (Effect::Exec) ────────────────────────

pub(crate) fn bi_im_init(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_init";
    refuse_piped(B, &input)?;
    let cfg = required_cfg(B, &args, "{manager, goal, budget_usd, root?, scope?, checks?, autonomy?, objective?, prove?, prove_runner?, min_gate?, sandbox?, sandbox_backend?, memory?, extra?, state?}")?;
    let manager = req_str(B, cfg, "manager")?;
    let goal = req_str(B, cfg, "goal")?;
    let budget = req_f64(B, cfg, "budget_usd")?;
    safety::reject_option_like(B, &[manager.clone()])?;

    let mut extra = vec![
        opt_word("--manager", manager),
        opt_word("--goal", goal),
        opt_word("--budget-usd", budget),
    ];
    push_opt(&mut extra, "--root", opt_str(B, cfg, "root")?);
    for s in opt_str_list(B, cfg, "scope")? {
        extra.push(opt_word("--scope", s));
    }
    for c in opt_str_list(B, cfg, "checks")? {
        extra.push(opt_word("--check", c));
    }
    push_opt(&mut extra, "--autonomy", opt_str(B, cfg, "autonomy")?);
    push_opt(&mut extra, "--objective", opt_str(B, cfg, "objective")?);
    push_opt(&mut extra, "--prove", opt_str(B, cfg, "prove")?);
    push_opt(
        &mut extra,
        "--prove-runner",
        opt_str(B, cfg, "prove_runner")?,
    );
    push_opt(&mut extra, "--min-gate", opt_str(B, cfg, "min_gate")?);
    if opt_bool(B, cfg, "sandbox")? {
        extra.push("--sandbox".to_string());
    }
    push_opt(
        &mut extra,
        "--sandbox-backend",
        opt_str(B, cfg, "sandbox_backend")?,
    );
    push_opt(&mut extra, "--memory", opt_str(B, cfg, "memory")?);
    extra.extend(opt_str_list(B, cfg, "extra")?);

    let explicit = opt_str(B, cfg, "state")?;
    let state = resolve_state(B, Effect::Exec, explicit.as_deref())?;
    let _ = std::fs::create_dir_all(&state);
    let mut argv = vec!["init".to_string()];
    argv.extend(extra);
    let stdout = run_im(B, Some(&state), &argv, QUERY_TIMEOUT_SECS)?;
    Ok(parse_json_or_text(&stdout))
}

pub(crate) fn bi_im_plan(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_plan";
    refuse_piped(B, &input)?;
    let cfg = required_cfg(B, &args, "{tasks? | task? | file?, drafted_by?, state?}")?;
    let explicit = opt_str(B, cfg, "state")?;
    let state = resolve_state(B, Effect::Exec, explicit.as_deref())?;

    let mut argv = vec!["plan".to_string()];
    let mut temp_file: Option<PathBuf> = None;

    if let Some(tasks_val) = cfg.get("tasks") {
        let Value::Array(_) = tasks_val else {
            return Err(safety::bad_arg(
                B,
                "tasks: Array<Record>",
                tasks_val.type_name(),
            ));
        };
        let json = tasks_val.to_json();
        let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let p =
            std::env::temp_dir().join(format!("ironshell-im-plan-{}-{n}.json", std::process::id()));
        let bytes = serde_json::to_vec_pretty(&json)
            .map_err(|e| safety::arg_err(format!("{B}: could not serialize tasks JSON: {e}")))?;
        std::fs::write(&p, bytes).map_err(|e| safety::spawn_error(B, "plan-temp-file", &e))?;
        argv.push(opt_word("--file", p.to_string_lossy()));
        temp_file = Some(p);
    }

    for spec in opt_str_list(B, cfg, "task")? {
        argv.push(opt_word("--task", spec));
    }
    push_opt(&mut argv, "--file", opt_str(B, cfg, "file")?);
    push_opt(&mut argv, "--drafted-by", opt_str(B, cfg, "drafted_by")?);

    let res = run_im(B, Some(&state), &argv, QUERY_TIMEOUT_SECS);
    if let Some(p) = temp_file {
        let _ = std::fs::remove_file(p);
    }
    let stdout = res?;
    Ok(parse_json_or_text(&stdout))
}

pub(crate) fn bi_im_hire(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_hire";
    refuse_piped(B, &input)?;
    let cfg = required_cfg(B, &args, "{worker, budget_usd, task?, kind?, human?, provider?, model?, grade?, backend?, remote?, session_id?, state?}")?;
    let worker = req_str(B, cfg, "worker")?;
    let budget = req_f64(B, cfg, "budget_usd")?;
    safety::reject_option_like(B, &[worker.clone()])?;
    let mut extra = vec![
        opt_word("--worker", worker),
        opt_word("--budget-usd", budget),
    ];
    push_opt(&mut extra, "--task", opt_str(B, cfg, "task")?);
    push_opt(&mut extra, "--kind", opt_str(B, cfg, "kind")?);
    if opt_bool(B, cfg, "human")? {
        extra.push("--human".to_string());
    }
    push_opt(&mut extra, "--provider", opt_str(B, cfg, "provider")?);
    push_opt(&mut extra, "--model", opt_str(B, cfg, "model")?);
    push_opt(&mut extra, "--grade", opt_str(B, cfg, "grade")?);
    push_opt(&mut extra, "--backend", opt_str(B, cfg, "backend")?);
    push_opt(&mut extra, "--remote", opt_str(B, cfg, "remote")?);
    push_opt(&mut extra, "--session-id", opt_str(B, cfg, "session_id")?);
    check_state_and_run(B, Effect::Exec, cfg, "hire", extra, QUERY_TIMEOUT_SECS)
}

pub(crate) fn bi_im_launch(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_launch";
    refuse_piped(B, &input)?;
    let cfg = required_cfg(
        B,
        &args,
        "{worker, prompt?, dir?, provider?, model?, extra?, state?}",
    )?;
    let worker = req_str(B, cfg, "worker")?;
    safety::reject_option_like(B, &[worker.clone()])?;
    let mut extra = vec![opt_word("--worker", worker)];
    push_opt(&mut extra, "--prompt", opt_str(B, cfg, "prompt")?);
    push_opt(&mut extra, "--dir", opt_str(B, cfg, "dir")?);
    push_opt(&mut extra, "--provider", opt_str(B, cfg, "provider")?);
    push_opt(&mut extra, "--model", opt_str(B, cfg, "model")?);
    extra.extend(opt_str_list(B, cfg, "extra")?);
    check_state_and_run(B, Effect::Exec, cfg, "launch", extra, WORKER_TIMEOUT_SECS)
}

pub(crate) fn bi_im_run(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_run";
    refuse_piped(B, &input)?;
    let cfg = optional_cfg(B, &args)?;
    let mut extra = Vec::new();
    push_opt(&mut extra, "--worktrees", opt_str(B, &cfg, "worktrees")?);
    push_opt_num(&mut extra, "--parallel", opt_u64(B, &cfg, "parallel")?);
    push_opt_num(
        &mut extra,
        "--budget-per-task-usd",
        opt_f64(B, &cfg, "budget_per_task_usd")?,
    );
    push_opt_num(&mut extra, "--max-turns", opt_u64(B, &cfg, "max_turns")?);
    push_opt_num(&mut extra, "--best-of", opt_u64(B, &cfg, "best_of")?);
    if opt_bool(B, &cfg, "route")? {
        extra.push("--route".to_string());
    }
    if opt_bool(B, &cfg, "proactive")? {
        extra.push("--proactive".to_string());
    }
    if opt_bool(B, &cfg, "isolate_target_dir")? {
        extra.push("--isolate-target-dir".to_string());
    }
    extra.extend(opt_str_list(B, &cfg, "extra")?);
    check_state_and_run(B, Effect::Exec, &cfg, "run", extra, WORKER_TIMEOUT_SECS)
}

pub(crate) fn bi_im_serve_stop(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_serve_stop";
    refuse_piped(B, &input)?;
    let cfg = optional_cfg(B, &args)?;
    check_state_and_run(
        B,
        Effect::Exec,
        &cfg,
        "serve",
        vec!["--stop".to_string()],
        QUERY_TIMEOUT_SECS,
    )
}

pub(crate) fn bi_im_steer(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_steer";
    refuse_piped(B, &input)?;
    let cfg = required_cfg(
        B,
        &args,
        "{worker? | task?, note? | redirect? | halt? | resume? | accept_suggestion?, by?, state?}",
    )?;
    let mut extra = Vec::new();
    let worker = opt_str(B, cfg, "worker")?;
    let task = opt_str(B, cfg, "task")?;
    if worker.is_none() && task.is_none() {
        return Err(safety::bad_arg(B, "either `worker` or `task`", "neither"));
    }
    push_opt(&mut extra, "--worker", worker);
    push_opt(&mut extra, "--task", task);
    push_opt(&mut extra, "--note", opt_str(B, cfg, "note")?);
    push_opt(&mut extra, "--redirect", opt_str(B, cfg, "redirect")?);
    push_opt(&mut extra, "--halt", opt_str(B, cfg, "halt")?);
    if opt_bool(B, cfg, "resume")? {
        extra.push("--resume".to_string());
    }
    push_opt_num(
        &mut extra,
        "--accept-suggestion",
        opt_u64(B, cfg, "accept_suggestion")?,
    );
    push_opt(&mut extra, "--by", opt_str(B, cfg, "by")?);
    check_state_and_run(B, Effect::Exec, cfg, "steer", extra, QUERY_TIMEOUT_SECS)
}

pub(crate) fn bi_im_report(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_report";
    refuse_piped(B, &input)?;
    let cfg = required_cfg(B, &args, "{worker, message, escalate?, state?}")?;
    if cfg.contains_key("done") {
        return Err(safety::policy_deny(
            B,
            "`done` is a person-only decision and is refused on `im_report`",
            "use `im_report_done` interactively at a human terminal",
        ));
    }
    let worker = req_str(B, cfg, "worker")?;
    let message = req_str(B, cfg, "message")?;
    safety::reject_option_like(B, &[worker.clone()])?;
    let mut extra = vec![opt_word("--worker", worker), opt_word("--message", message)];
    if opt_bool(B, cfg, "escalate")? {
        extra.push("--escalate".to_string());
    }
    check_state_and_run(B, Effect::Exec, cfg, "report", extra, QUERY_TIMEOUT_SECS)
}

pub(crate) fn bi_im_judge(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_judge";
    refuse_piped(B, &input)?;
    let cfg = required_cfg(B, &args, "{worker, extra?, state?}")?;
    let worker = req_str(B, cfg, "worker")?;
    safety::reject_option_like(B, &[worker.clone()])?;
    let mut extra = vec![opt_word("--worker", worker)];
    extra.extend(opt_str_list(B, cfg, "extra")?);
    check_state_and_run(B, Effect::Exec, cfg, "judge", extra, WORKER_TIMEOUT_SECS)
}

pub(crate) fn bi_im_propose(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_propose";
    refuse_piped(B, &input)?;
    let cfg = optional_cfg(B, &args)?;
    let mut extra = Vec::new();
    push_opt(&mut extra, "--provider", opt_str(B, &cfg, "provider")?);
    push_opt(&mut extra, "--model", opt_str(B, &cfg, "model")?);
    push_opt_num(
        &mut extra,
        "--max-budget-usd",
        opt_f64(B, &cfg, "max_budget_usd")?,
    );
    if opt_bool(B, &cfg, "admit")? {
        extra.push("--admit".to_string());
    }
    if opt_bool(B, &cfg, "dry_run")? {
        extra.push("--dry-run".to_string());
    }
    extra.extend(opt_str_list(B, &cfg, "extra")?);
    check_state_and_run(B, Effect::Exec, &cfg, "propose", extra, WORKER_TIMEOUT_SECS)
}

pub(crate) fn bi_im_suggest(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_suggest";
    refuse_piped(B, &input)?;
    let cfg = required_cfg(
        B,
        &args,
        "{worker, provider?, model?, max_budget_usd?, extra?, state?}",
    )?;
    let worker = req_str(B, cfg, "worker")?;
    safety::reject_option_like(B, &[worker.clone()])?;
    let mut extra = vec![opt_word("--worker", worker)];
    push_opt(&mut extra, "--provider", opt_str(B, cfg, "provider")?);
    push_opt(&mut extra, "--model", opt_str(B, cfg, "model")?);
    push_opt_num(
        &mut extra,
        "--max-budget-usd",
        opt_f64(B, cfg, "max_budget_usd")?,
    );
    extra.extend(opt_str_list(B, cfg, "extra")?);
    check_state_and_run(B, Effect::Exec, cfg, "suggest", extra, WORKER_TIMEOUT_SECS)
}

pub(crate) fn bi_im_calibrate(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_calibrate";
    refuse_piped(B, &input)?;
    let cfg = optional_cfg(B, &args)?;
    let extra = opt_str_list(B, &cfg, "extra")?;
    check_state_and_run(
        B,
        Effect::Exec,
        &cfg,
        "calibrate",
        extra,
        WORKER_TIMEOUT_SECS,
    )
}

pub(crate) fn bi_im_sweep(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_sweep";
    refuse_piped(B, &input)?;
    let cfg = optional_cfg(B, &args)?;
    let mut extra = Vec::new();
    push_opt(&mut extra, "--provider", opt_str(B, &cfg, "provider")?);
    push_opt(&mut extra, "--model", opt_str(B, &cfg, "model")?);
    push_opt_num(
        &mut extra,
        "--max-budget-usd",
        opt_f64(B, &cfg, "max_budget_usd")?,
    );
    push_opt_num(&mut extra, "--max-tasks", opt_u64(B, &cfg, "max_tasks")?);
    if opt_bool(B, &cfg, "dry_run")? {
        extra.push("--dry-run".to_string());
    }
    for src in opt_str_list(B, &cfg, "sources")? {
        extra.push(opt_word("--source", src));
    }
    extra.extend(opt_str_list(B, &cfg, "extra")?);
    check_state_and_run(B, Effect::Exec, &cfg, "sweep", extra, WORKER_TIMEOUT_SECS)
}

pub(crate) fn bi_im_export(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_export";
    refuse_piped(B, &input)?;
    let cfg = optional_cfg(B, &args)?;
    let mut extra = Vec::new();
    push_opt(&mut extra, "--dir", opt_str(B, &cfg, "dir")?);
    if opt_bool(B, &cfg, "send")? {
        extra.push("--send".to_string());
    }
    extra.extend(opt_str_list(B, &cfg, "extra")?);
    check_state_and_run(B, Effect::Exec, &cfg, "export", extra, QUERY_TIMEOUT_SECS)
}

pub(crate) fn bi_im_provider_add(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_provider_add";
    refuse_piped(B, &input)?;
    let cfg = required_cfg(B, &args, "{name, kind, base_url?, price?, token_env?, auth?, region?, project?, resource?, direct?, agentic?, max_context?, concurrency?, needs?, min_free_ram_gb?, timeout_secs?, env?, header?, state?}")?;
    let name = req_str(B, cfg, "name")?;
    let kind = req_str(B, cfg, "kind")?;
    safety::reject_option_like(B, &[name.clone(), kind.clone()])?;
    let mut extra = vec![opt_word("--name", name), opt_word("--kind", kind)];
    push_opt(&mut extra, "--base-url", opt_str(B, cfg, "base_url")?);
    push_opt(&mut extra, "--price", opt_str(B, cfg, "price")?);
    push_opt(&mut extra, "--token-env", opt_str(B, cfg, "token_env")?);
    push_opt(&mut extra, "--auth", opt_str(B, cfg, "auth")?);
    push_opt(&mut extra, "--region", opt_str(B, cfg, "region")?);
    push_opt(&mut extra, "--project", opt_str(B, cfg, "project")?);
    push_opt(&mut extra, "--resource", opt_str(B, cfg, "resource")?);
    if opt_bool(B, cfg, "direct")? {
        extra.push("--direct".to_string());
    }
    if opt_bool(B, cfg, "agentic")? {
        extra.push("--agentic".to_string());
    }
    push_opt_num(&mut extra, "--max-context", opt_u64(B, cfg, "max_context")?);
    push_opt_num(&mut extra, "--concurrency", opt_u64(B, cfg, "concurrency")?);
    for n in opt_str_list(B, cfg, "needs")? {
        extra.push(opt_word("--needs", n));
    }
    push_opt_num(
        &mut extra,
        "--min-free-ram-gb",
        opt_u64(B, cfg, "min_free_ram_gb")?,
    );
    push_opt_num(
        &mut extra,
        "--timeout-secs",
        opt_u64(B, cfg, "timeout_secs")?,
    );
    for e in opt_str_list(B, cfg, "env")? {
        extra.push(opt_word("--env", e));
    }
    for h in opt_str_list(B, cfg, "header")? {
        extra.push(opt_word("--header", h));
    }
    check_state_and_run(
        B,
        Effect::Exec,
        cfg,
        "provider-add",
        extra,
        QUERY_TIMEOUT_SECS,
    )
}

pub(crate) fn bi_im_provider_remove(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_provider_remove";
    refuse_piped(B, &input)?;
    let cfg = required_cfg(B, &args, "{name, state?}")?;
    let name = req_str(B, cfg, "name")?;
    safety::reject_option_like(B, &[name.clone()])?;
    check_state_and_run(
        B,
        Effect::Exec,
        cfg,
        "provider-remove",
        vec![opt_word("--name", name)],
        QUERY_TIMEOUT_SECS,
    )
}

pub(crate) fn bi_im_probe(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_probe";
    refuse_piped(B, &input)?;
    let cfg = optional_cfg(B, &args)?;
    let mut extra = Vec::new();
    push_opt(&mut extra, "--provider", opt_str(B, &cfg, "provider")?);
    push_opt(&mut extra, "--model", opt_str(B, &cfg, "model")?);
    push_opt(&mut extra, "--harness", opt_str(B, &cfg, "harness")?);
    push_opt(&mut extra, "--command", opt_str(B, &cfg, "command")?);
    check_state_and_run(B, Effect::Exec, &cfg, "probe", extra, WORKER_TIMEOUT_SECS)
}

pub(crate) fn bi_im_lease_block(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_lease_block";
    refuse_piped(B, &input)?;
    let cfg = required_cfg(B, &args, "{lease, mins?, reason?, state?}")?;
    let lease = req_str(B, cfg, "lease")?;
    safety::reject_option_like(B, &[lease.clone()])?;
    let mut extra = vec![opt_word("--lease", lease)];
    push_opt_num(&mut extra, "--mins", opt_u64(B, cfg, "mins")?);
    push_opt(&mut extra, "--reason", opt_str(B, cfg, "reason")?);
    check_state_and_run(
        B,
        Effect::Exec,
        cfg,
        "lease-block",
        extra,
        QUERY_TIMEOUT_SECS,
    )
}

pub(crate) fn bi_im_lease_unblock(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_lease_unblock";
    refuse_piped(B, &input)?;
    let cfg = required_cfg(B, &args, "{lease, state?}")?;
    let lease = req_str(B, cfg, "lease")?;
    safety::reject_option_like(B, &[lease.clone()])?;
    check_state_and_run(
        B,
        Effect::Exec,
        cfg,
        "lease-unblock",
        vec![opt_word("--lease", lease)],
        QUERY_TIMEOUT_SECS,
    )
}

pub(crate) fn bi_im_benchmarks_import(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_benchmarks_import";
    refuse_piped(B, &input)?;
    let cfg = required_cfg(B, &args, "{args? | file?, state?}")?;
    let mut extra = Vec::new();
    push_opt(&mut extra, "--file", opt_str(B, cfg, "file")?);
    extra.extend(opt_str_list(B, cfg, "args")?);
    check_state_and_run(
        B,
        Effect::Exec,
        cfg,
        "benchmarks-import",
        extra,
        QUERY_TIMEOUT_SECS,
    )
}

pub(crate) fn bi_im_irongate_charge(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_irongate_charge";
    refuse_piped(B, &input)?;
    let cfg = optional_cfg(B, &args)?;
    let extra = opt_str_list(B, &cfg, "extra")?;
    check_state_and_run(
        B,
        Effect::Exec,
        &cfg,
        "irongate-charge",
        extra,
        QUERY_TIMEOUT_SECS,
    )
}

pub(crate) fn bi_im_memory_sync(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_memory_sync";
    refuse_piped(B, &input)?;
    let cfg = optional_cfg(B, &args)?;
    let mut extra = Vec::new();
    push_opt(&mut extra, "--store", opt_str(B, &cfg, "store")?);
    check_state_and_run(
        B,
        Effect::Exec,
        &cfg,
        "memory-sync",
        extra,
        QUERY_TIMEOUT_SECS,
    )
}

pub(crate) fn bi_im_memory_remember(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_memory_remember";
    refuse_piped(B, &input)?;
    let cfg = required_cfg(B, &args, "{namespace, key, value, grounding, store?, kind?, by?, cite_seq?, tags?, replace?, state?}")?;
    let ns = req_str(B, cfg, "namespace")?;
    let key = req_str(B, cfg, "key")?;
    let val = req_str(B, cfg, "value")?;
    let grounding = req_str(B, cfg, "grounding")?;
    let mut extra = vec![
        opt_word("--namespace", ns),
        opt_word("--key", key),
        opt_word("--value", val),
        opt_word("--grounding", grounding),
    ];
    push_opt(&mut extra, "--store", opt_str(B, cfg, "store")?);
    push_opt(&mut extra, "--kind", opt_str(B, cfg, "kind")?);
    push_opt(&mut extra, "--by", opt_str(B, cfg, "by")?);
    push_opt_num(&mut extra, "--cite-seq", opt_u64(B, cfg, "cite_seq")?);
    for t in opt_str_list(B, cfg, "tags")? {
        extra.push(opt_word("--tag", t));
    }
    if opt_bool(B, cfg, "replace")? {
        extra.push("--replace".to_string());
    }
    check_state_and_run(
        B,
        Effect::Exec,
        cfg,
        "memory-remember",
        extra,
        QUERY_TIMEOUT_SECS,
    )
}

pub(crate) fn bi_im_found(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_found";
    refuse_piped(B, &input)?;
    let cfg = required_cfg(
        B,
        &args,
        "{manager, goal, budget_usd, root?, checks?, extra?, state?}",
    )?;
    let manager = req_str(B, cfg, "manager")?;
    let goal = req_str(B, cfg, "goal")?;
    let budget = req_f64(B, cfg, "budget_usd")?;
    safety::reject_option_like(B, &[manager.clone()])?;
    let mut extra = vec![
        opt_word("--manager", manager),
        opt_word("--goal", goal),
        opt_word("--budget-usd", budget),
    ];
    push_opt(&mut extra, "--root", opt_str(B, cfg, "root")?);
    for c in opt_str_list(B, cfg, "checks")? {
        extra.push(opt_word("--check", c));
    }
    extra.extend(opt_str_list(B, cfg, "extra")?);
    let explicit = opt_str(B, cfg, "state")?;
    let state = resolve_state(B, Effect::Exec, explicit.as_deref())?;
    let _ = std::fs::create_dir_all(&state);
    let mut argv = vec!["found".to_string()];
    argv.extend(extra);
    let stdout = run_im(B, Some(&state), &argv, QUERY_TIMEOUT_SECS)?;
    Ok(parse_json_or_text(&stdout))
}

pub(crate) fn bi_im_delegate(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_delegate";
    refuse_piped(B, &input)?;
    let cfg = required_cfg(B, &args, "{manager, budget_usd, state?}")?;
    let manager = req_str(B, cfg, "manager")?;
    let budget = req_f64(B, cfg, "budget_usd")?;
    safety::reject_option_like(B, &[manager.clone()])?;
    check_state_and_run(
        B,
        Effect::Exec,
        cfg,
        "delegate",
        vec![
            opt_word("--manager", manager),
            opt_word("--budget-usd", budget),
        ],
        QUERY_TIMEOUT_SECS,
    )
}

pub(crate) fn bi_im_reclaim(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_reclaim";
    refuse_piped(B, &input)?;
    let cfg = required_cfg(B, &args, "{manager, state?}")?;
    let manager = req_str(B, cfg, "manager")?;
    safety::reject_option_like(B, &[manager.clone()])?;
    check_state_and_run(
        B,
        Effect::Exec,
        cfg,
        "reclaim",
        vec![opt_word("--manager", manager)],
        QUERY_TIMEOUT_SECS,
    )
}

pub(crate) fn bi_im_director_steer(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_director_steer";
    refuse_piped(B, &input)?;
    let cfg = required_cfg(B, &args, "{manager, message, extra?, state?}")?;
    let manager = req_str(B, cfg, "manager")?;
    let message = req_str(B, cfg, "message")?;
    safety::reject_option_like(B, &[manager.clone()])?;
    let mut extra = vec![
        opt_word("--manager", manager),
        opt_word("--message", message),
    ];
    extra.extend(opt_str_list(B, cfg, "extra")?);
    check_state_and_run(
        B,
        Effect::Exec,
        cfg,
        "director-steer",
        extra,
        QUERY_TIMEOUT_SECS,
    )
}

pub(crate) fn bi_im_bridge_sync(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_bridge_sync";
    refuse_piped(B, &input)?;
    let cfg = optional_cfg(B, &args)?;
    let mut extra = Vec::new();
    push_opt(&mut extra, "--session", opt_str(B, &cfg, "session")?);
    push_opt(
        &mut extra,
        "--steer-key-env",
        opt_str(B, &cfg, "steer_key_env")?,
    );
    if opt_bool(B, &cfg, "push")? {
        extra.push("--push".to_string());
    }
    if opt_bool(B, &cfg, "pull_steers")? {
        extra.push("--pull-steers".to_string());
    }
    if opt_bool(B, &cfg, "pull_children")? {
        extra.push("--pull-children".to_string());
    }
    if opt_bool(B, &cfg, "push_steers")? {
        extra.push("--push-steers".to_string());
    }
    check_state_and_run(
        B,
        Effect::Exec,
        &cfg,
        "bridge-sync",
        extra,
        QUERY_TIMEOUT_SECS,
    )
}

pub(crate) fn bi_im_call(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_call";
    refuse_piped(B, &input)?;
    let op = match args.first() {
        Some(Value::Str(s)) => s.clone(),
        Some(other) => return Err(safety::bad_arg(B, "op: String", other.type_name())),
        None => return Err(safety::bad_arg(B, "op: String", "missing")),
    };
    let extra = match args.get(1) {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Value::Str(s) => out.push(s.clone()),
                    other => {
                        return Err(safety::bad_arg(B, "args: Array<String>", other.type_name()));
                    }
                }
            }
            out
        }
        Some(other) => return Err(safety::bad_arg(B, "args: Array<String>", other.type_name())),
    };
    let explicit_state = match args.get(2) {
        None | Some(Value::Null) => None,
        Some(Value::Str(s)) => Some(s.clone()),
        Some(other) => return Err(safety::bad_arg(B, "state: String", other.type_name())),
    };
    if args.len() > 3 {
        return Err(safety::bad_arg(
            B,
            "at most 3 arguments (op, args?, state?)",
            &format!("{} arguments", args.len()),
        ));
    }

    validate_generic_op(B, &op, &extra)?;
    let state = resolve_state(B, Effect::Exec, explicit_state.as_deref())?;
    let mut argv = vec![op];
    argv.extend(extra);
    let stdout = run_im(B, Some(&state), &argv, WORKER_TIMEOUT_SECS)?;
    Ok(parse_json_or_text(&stdout))
}

// ── Human-only decision builtins (Effect::Privileged + TTY guard) ───────────

pub(crate) fn bi_im_approve(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_approve";
    refuse_piped(B, &input)?;
    let cfg = required_cfg(B, &args, "{seq, always?, ttl_mins?, by?, state?}")?;
    let seq = req_u64(B, cfg, "seq")?;
    let always = opt_bool(B, cfg, "always")?;
    let ttl_mins = opt_u64(B, cfg, "ttl_mins")?;
    let by = opt_str(B, cfg, "by")?.unwrap_or_else(|| "human (via IronShell)".to_string());
    require_human_tty(B)?;

    let mut extra = vec![opt_word("--approval", seq), opt_word("--by", by)];
    if always {
        extra.push("--always".to_string());
    }
    push_opt_num(&mut extra, "--ttl-mins", ttl_mins);
    check_state_and_run(
        B,
        Effect::Privileged,
        cfg,
        "approve",
        extra,
        QUERY_TIMEOUT_SECS,
    )
}

pub(crate) fn bi_im_deny(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_deny";
    refuse_piped(B, &input)?;
    let cfg = required_cfg(B, &args, "{seq, reason, by?, state?}")?;
    let seq = req_u64(B, cfg, "seq")?;
    let reason = req_str(B, cfg, "reason")?;
    let by = opt_str(B, cfg, "by")?.unwrap_or_else(|| "human (via IronShell)".to_string());
    require_human_tty(B)?;

    check_state_and_run(
        B,
        Effect::Privileged,
        cfg,
        "deny",
        vec![
            opt_word("--approval", seq),
            opt_word("--reason", reason),
            opt_word("--by", by),
        ],
        QUERY_TIMEOUT_SECS,
    )
}

pub(crate) fn bi_im_resolve(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_resolve";
    refuse_piped(B, &input)?;
    let cfg = required_cfg(B, &args, "{seq, decision, manager?, by?, state?}")?;
    let seq = req_u64(B, cfg, "seq")?;
    let decision = req_str(B, cfg, "decision")?;
    let manager = opt_str(B, cfg, "manager")?;
    let by = opt_str(B, cfg, "by")?.unwrap_or_else(|| "human (via IronShell)".to_string());
    require_human_tty(B)?;

    let mut extra = vec![
        opt_word("--escalation", seq),
        opt_word("--decision", decision),
        opt_word("--by", by),
    ];
    push_opt(&mut extra, "--manager", manager);
    check_state_and_run(
        B,
        Effect::Privileged,
        cfg,
        "resolve",
        extra,
        QUERY_TIMEOUT_SECS,
    )
}

pub(crate) fn bi_im_report_done(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const B: &str = "im_report_done";
    refuse_piped(B, &input)?;
    let cfg = required_cfg(B, &args, "{worker, message?, by?, state?}")?;
    let worker = req_str(B, cfg, "worker")?;
    safety::reject_option_like(B, &[worker.clone()])?;
    let message = opt_str(B, cfg, "message")?.unwrap_or_default();
    let _by = opt_str(B, cfg, "by")?;
    require_human_tty(B)?;

    check_state_and_run(
        B,
        Effect::Privileged,
        cfg,
        "report",
        vec![
            opt_word("--worker", worker),
            opt_word("--message", message),
            "--done".to_string(),
        ],
        QUERY_TIMEOUT_SECS,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generic_op_refuses_person_decisions_and_daemons() {
        for blocked in FORBIDDEN_GENERIC_OPS {
            assert!(
                validate_generic_op("im_call", blocked, &[]).is_err(),
                "{blocked} must be refused"
            );
        }
        assert!(validate_generic_op("im_call", "serve", &[]).is_err());
        assert!(validate_generic_op("im_call", "serve", &["--stop".into()]).is_ok());
        assert!(validate_generic_op("im_call", "report", &["--done".into()]).is_err());
        assert!(validate_generic_op("im_call", "report", &["--done=true".into()]).is_err());
        assert!(validate_generic_op("im_call", "board", &["--watch".into()]).is_err());
        assert!(validate_generic_op("im_call", "events", &["--follow".into()]).is_err());
        assert!(validate_generic_op("im_call", "status", &[]).is_ok());
        assert!(validate_generic_op("im_call", "lease-list", &[]).is_ok());
        assert!(validate_generic_op("im_call", "memory-recall", &[]).is_ok());
        assert!(validate_generic_op("im_call", "bridge-sync", &["--push".into()]).is_ok());
        assert!(validate_generic_op("im_call", "--bad", &[]).is_err());
    }

    #[test]
    fn option_values_are_one_word() {
        let mut v = Vec::new();
        push_opt(&mut v, "--note", Some("-x".to_string()));
        push_opt(&mut v, "--skill", Some("--state=/elsewhere".to_string()));
        push_opt_num(&mut v, "--budget", Some(5u64));
        push_opt(&mut v, "--none", None);
        assert_eq!(v, ["--note=-x", "--skill=--state=/elsewhere", "--budget=5"]);
    }

    #[test]
    fn a_caller_state_is_refused() {
        for args in [
            vec!["--state".to_string(), "x".to_string()],
            vec!["--state=x".to_string()],
        ] {
            assert!(refuse_state_override("im_call", &args).is_err(), "{args:?}");
        }
        // A value that only mentions --state after its own flag is no option.
        assert!(refuse_state_override("im_rank", &["--skill=--state=x".to_string()]).is_ok());
    }

    #[test]
    fn read_only_builtins_pass_only_the_options_of_their_command() {
        let ok = |op: &str, args: &[&str]| {
            let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
            judge_read_args("im_x", op, &args).is_ok()
        };
        assert!(ok("rank", &["--skill=a", "--explore", "--weights", "x=1"]));
        assert!(ok("irongate-catalog", &["--toml", "--provider", "p"]));
        assert!(!ok("rank", &["--config", "c.toml"]));
        assert!(!ok("compare", &["--evidence", "e.json"]));
        assert!(!ok("memory-recall", &["--state", "s"]));
        assert!(!ok("rank", &["positional"]));
        assert!(!ok("status", &["--anything"]));
    }
}
