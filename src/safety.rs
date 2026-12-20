//! Safety core for IronShell's agentic-first design.
//!
//! Implements the capability → policy → approval → audit model from
//! `docs/AGENTIC_FIRST_DESIGN.md` (§5.3, §7). Every effecting builtin can route
//! through [`guard`], which:
//!
//! 1. classifies the call by [`Effect`] (the effect taxonomy),
//! 2. enforces the workspace jail for filesystem-effecting classes,
//! 3. consults the active [`Policy`] for the current [`Mode`] to get a
//!    [`Decision`] (allow / deny / approve),
//! 4. resolves `approve` against supplied/granted approval tokens, and
//! 5. appends a tamper-evident entry to the hash-chained audit log.
//!
//! ## Default behaviour
//!
//! Defaults preserve the human REPL exactly (default-allow, no audit file) while
//! the agent surface is default-deny for the dangerous effect classes. Mode is
//! selected by `IRONSHELL_MODE=agent` (or `IRONSHELL_AGENT=1`); everything else is
//! human mode. This means existing scripts and tests are unaffected unless they
//! opt into agent mode.
//!
//! | Effect        | Human  | Agent    |
//! |---------------|--------|----------|
//! | Pure          | allow  | allow    |
//! | ReadLocal     | allow  | allow    |
//! | WriteLocal    | allow  | allow*   | (* jailed to workspace)
//! | Network       | allow  | approve† |
//! | Process       | allow  | approve  |
//! | Destructive   | allow  | approve* | (* jailed to workspace)
//! | Exec          | allow  | approve  |
//! | Privileged    | allow  | deny     |
//!
//! † `allow` once `IRONSHELL_NET_ALLOW` names destinations. `decide()` returns
//! the table's answer; `effective_decision()`, which `guard` applies, asks for
//! approval for `Network` in agent mode until an allowlist is set.
//!
//! `IRONSHELL_POLICY=permissive` makes agent mode behave like human mode (allow
//! all) for trusted automation; `IRONSHELL_POLICY=strict` is the default.

use ironcrypto::core_types::traits::Digest as _;
use ironcrypto::hash::Sha256;
use lazy_static::lazy_static;
use serde_json::{json, Value as Json};
use std::collections::HashSet;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

// ════════════════════════════════════════════════════════════════════════
// Effect taxonomy (§5.3)
// ════════════════════════════════════════════════════════════════════════

/// The effect class of a builtin — the single property the safety model reasons
/// about. Travels with the builtin so every surface (REPL, API, MCP, agent) is
/// gated identically.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    /// No observable effect (math, string ops, pure transforms).
    Pure,
    /// Reads local state (filesystem reads, process listing, env).
    ReadLocal,
    /// Creates or modifies local state non-destructively (file write, mkdir).
    WriteLocal,
    /// Irreversibly removes or overwrites local state (rm, truncate, db delete).
    Destructive,
    /// Affects other processes (kill, signal).
    Process,
    /// Performs network I/O.
    Network,
    /// Executes an arbitrary external command (shell passthrough).
    Exec,
    /// Requires elevated privileges or affects system-wide state.
    Privileged,
}

impl Effect {
    /// Whether re-running an operation of this class is safe after an ambiguous
    /// failure — a timeout, a dropped connection, a killed process — where the agent
    /// cannot tell whether the first attempt took effect.
    ///
    /// This is a different question from [`ErrorCode::retryable`], which describes
    /// the *error*: a network timeout is a retryable error, but re-issuing the POST
    /// behind it may charge a card twice. An agent needs both, and conflating them
    /// is how duplicate side effects happen.
    ///
    /// Deliberately conservative — only `Pure` and `ReadLocal` are safe by class,
    /// and everything else must opt in per builtin via [`idempotent`]. The asymmetry
    /// is intentional: a false "unsafe" costs one stalled retry, a false "safe"
    /// costs a duplicated effect that cannot be taken back.
    pub fn retry_safe_by_class(&self) -> bool {
        matches!(self, Effect::Pure | Effect::ReadLocal)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Effect::Pure => "pure",
            Effect::ReadLocal => "read_local",
            Effect::WriteLocal => "write_local",
            Effect::Destructive => "destructive",
            Effect::Process => "process",
            Effect::Network => "network",
            Effect::Exec => "exec",
            Effect::Privileged => "privileged",
        }
    }

    /// Whether this effect touches the local filesystem in a way that must be
    /// confined to the workspace jail.
    pub fn is_filesystem(&self) -> bool {
        matches!(self, Effect::WriteLocal | Effect::Destructive)
    }
}

/// Whether FIPS-strict mode is active (`IRONSHELL_FIPS` ∈ {`1`,`on`,`true`}). In FIPS
/// mode, non-FIPS-approved cryptographic algorithms (MD5, SHA-1) are refused, so any
/// security-relevant operation uses only FIPS-approved algorithms (SHA-2 family).
/// Note: this enforces *approved-algorithm-only* at the application layer; it does
/// not by itself make the underlying crypto a FIPS-140-*validated* module (see
/// `docs/security/CRYPTO_AND_FIPS.md`).
pub fn fips_enabled() -> bool {
    std::env::var("IRONSHELL_FIPS")
        .map(|v| {
            let v = v.trim();
            v.eq_ignore_ascii_case("1")
                || v.eq_ignore_ascii_case("on")
                || v.eq_ignore_ascii_case("true")
        })
        .unwrap_or(false)
}

/// Reject a non-FIPS-approved hash algorithm when FIPS mode is active. Returns an
/// `E_FIPS_DISALLOWED` error for `md5`/`sha1`; approved algorithms (and all calls
/// when FIPS mode is off) pass through. Pure aside from reading the FIPS flag.
pub fn require_fips_hash(algo: &str) -> anyhow::Result<()> {
    if fips_enabled() && is_weak_hash(algo) {
        // The builtin name is left empty: `ensure_structured` fills it in at the
        // boundary, as it does for `arg_err`.
        return Err(anyhow::Error::new(SafetyError {
            code: ErrorCode::FipsDisallowed,
            message: format!(
                "hash algorithm '{algo}' is not FIPS-approved (IRONSHELL_FIPS active)"
            ),
            builtin: String::new(),
            hint: "use sha256, sha384 or sha512; MD5 and SHA-1 are refused in FIPS mode"
                .to_string(),
            approval: None,
            did_you_mean: Vec::new(),
            expected: "a FIPS-approved hash algorithm".to_string(),
            got: algo.to_string(),
            extra: serde_json::Map::new(),
        }));
    }
    Ok(())
}

/// Whether `algo` names a non-FIPS-approved (legacy/broken) hash: MD5 or SHA-1.
pub fn is_weak_hash(algo: &str) -> bool {
    matches!(
        algo.trim().to_ascii_lowercase().as_str(),
        "md5" | "sha1" | "sha-1"
    )
}

/// Best-effort classifier for a builtin name, used by the ontology and audit
/// when an explicit [`Effect`] was not supplied at the call site. Conservative:
/// known-dangerous names are classified precisely; unknown names default to
/// [`Effect::Pure`] (callers that need gating pass the effect explicitly).
/// Whether re-running `name` after an ambiguous failure is safe — i.e. whether the
/// operation is idempotent, not whether the error was transient.
///
/// Most builtins inherit the answer from their effect class (see
/// [`Effect::retry_safe_by_class`]). The list below is the opt-in for
/// side-effecting builtins that are nonetheless idempotent because they express a
/// *desired end state* rather than an increment: writing a whole file, creating a
/// directory that may exist, deleting something already gone. Each is safe because
/// running it twice leaves the same state as running it once.
///
/// Anything absent is reported unsafe. That is the honest default for a table this
/// large — an unlisted builtin means "nobody has established that this is
/// idempotent", which is exactly what an agent should assume.
pub fn idempotent(name: &str) -> bool {
    // End-state writes: the content is fully specified, so a repeat is a no-op.
    const END_STATE: &[&str] = &[
        "write_file",
        "write_json",
        "text_write",
        "save_json",
        "fs_write",
        "mkdir",
        "fs_mkdir",
        "create_dir",
        "chmod",
        "fs_chmod",
        "chown",
        "fs_chown",
        "symlink",
        "fs_symlink",
    ];
    // Removals: the second attempt finds nothing to remove and converges.
    const REMOVALS: &[&str] = &[
        "rm",
        "remove_file",
        "fs_remove",
        "delete_file",
        "rmdir",
        "remove_dir",
        "kubectl_delete",
        "svc_delete",
        "role_delete",
        "delete_role",
    ];
    if END_STATE.contains(&name) || REMOVALS.contains(&name) {
        return true;
    }
    // Reads over the network are safe to repeat; writes over it are the canonical
    // non-idempotent case, so `Network` as a class does not qualify.
    if name.starts_with("http_get") || name.starts_with("web_get") {
        return true;
    }
    effect_of(name).retry_safe_by_class()
}

/// The effect a builtin declares, falling back to [`Effect::Pure`].
///
/// **A `Pure` from this function is not a finding.** It is either a
/// classification or the fall-through, and the two are indistinguishable here
/// by design — every caller that only needs to gate an action wants the
/// conservative answer without caring which. Callers that report the effect to
/// an *agent* should ask [`effect_is_declared`] as well, so a builtin nobody
/// has classified is not advertised with the same confidence as one that was
/// read and found pure.
pub fn effect_of(name: &str) -> Effect {
    // A manifest builtin runs arbitrary IronShell, which this classifier
    // cannot see into. It takes the strictest class that is centrally enforced
    // (agent mode needs approval per call), and each builtin its body calls is
    // still guarded as it runs. Checked before the cache, because it changes
    // with plugin_load and plugin_unload.
    if crate::plugins::is_manifest_builtin(name) {
        return Effect::Exec;
    }
    // Every builtin call asks this at least once. `classified_effect` is a
    // string match of about a thousand arms, and the answer is a pure function
    // of the name, so it is computed once per name per thread.
    thread_local! {
        static CACHE: std::cell::RefCell<rustc_hash::FxHashMap<String, Effect>> =
            std::cell::RefCell::new(rustc_hash::FxHashMap::default());
    }
    if let Some(e) = CACHE.with(|c| c.borrow().get(name).copied()) {
        return e;
    }
    let e = classified_effect(name)
        .or_else(|| inherited_effect(name))
        .unwrap_or(Effect::Pure);
    CACHE.with(|c| {
        c.borrow_mut().insert(name.to_string(), e);
    });
    e
}

/// How strictly an effect is treated, for picking between siblings.
///
/// This orders *enforcement*, not danger: the four classes
/// [`centrally_enforced`] gates rank above the three it lets through, so
/// inheriting always picks the answer that keeps a gate rather than the one that
/// removes it. Within each band the order is the enum's own.
fn severity(effect: Effect) -> u8 {
    match effect {
        Effect::Pure => 0,
        Effect::ReadLocal => 1,
        Effect::WriteLocal => 2,
        Effect::Network => 3,
        Effect::Process => 4,
        Effect::Destructive => 5,
        Effect::Exec => 6,
        Effect::Privileged => 7,
    }
}

lazy_static! {
    /// The effect a name inherits from the other spellings of its own
    /// implementation.
    ///
    /// Dispatch is by implementation; classification is by name. `lldb_run` and
    /// `lldb` are one dispatch index, `vault_convert` and `vault-convert` are one
    /// match arm — and only one spelling of each was ever classified. The other
    /// read as `Pure`, `centrally_enforced(Pure)` is false, so
    /// [`guard_dispatch`] returned `Ok` before any policy ran and, because the
    /// audit line covers only `WriteLocal`/`Network`, left no trace either.
    ///
    /// Measured, not argued: 104 alias groups disagreed with themselves, 26 of
    /// them produced *different guard decisions* for the same implementation, and
    /// `lldb` ran an external debugger to completion in agent mode one call after
    /// `lldb_run` was refused for requiring approval.
    ///
    /// Built from `builtins::alias_groups`, so it cannot drift from the
    /// dispatcher the way a hand-written alias list would. A name classified in
    /// its own right is untouched — this only fills the fall-through, and it
    /// fills it with the strictest classification any sibling carries, because
    /// the failure that matters is a gate that quietly is not there.
    static ref INHERITED_EFFECT: std::collections::HashMap<&'static str, Effect> = {
        let mut map = std::collections::HashMap::new();
        for group in crate::builtins::alias_groups() {
            let strictest = group
                .iter()
                .filter_map(|n| classified_effect(n))
                .max_by_key(|e| severity(*e));
            let Some(strictest) = strictest else { continue };
            for name in group {
                if classified_effect(name).is_none() {
                    map.insert(name, strictest);
                }
            }
        }
        map
    };
}

fn inherited_effect(name: &str) -> Option<Effect> {
    INHERITED_EFFECT.get(name).copied()
}

/// Whether [`effect_of`]'s answer came from a rule rather than the fall-through.
///
/// A rule the name inherited from another spelling of its own implementation
/// counts: `lldb` is not classified in its own right, but `lldb_run` is, and
/// they are one dispatch index — the label `lldb` now carries was reasoned
/// about, just under the other name.
///
/// This is a claim about what has been *looked at*, which is weaker than a
/// claim that the rest do not act: that one belongs to the body-evidence
/// ratchet (`tests/effect_ratchet.rs`), which reports zero builtins acting while
/// classified `Pure` across both halves of the dispatcher. Agents deciding
/// whether to trust a label deserve to know which of the two they are reading.
pub fn effect_is_declared(name: &str) -> bool {
    classified_effect(name).is_some() || inherited_effect(name).is_some()
}

fn classified_effect(name: &str) -> Option<Effect> {
    match name {
        // Native regex substitution only: no process or file access.
        "sd_replace" => Some(Effect::Pure),
        // Pairs each element with its position: no input but its argument.
        "enumerate" => Some(Effect::Pure),
        // In-memory base64 of a String: neither reads a file nor touches the
        // environment (it was listed ReadLocal with the neighbouring crypto reads).
        "crypto_base64_decode" | "crypto_base64_encode" => Some(Effect::Pure),
        // Private secret entry (src/secret_input.rs): reads the terminal, and
        // keeps or drops the process's registry of typed secrets. No file or
        // network effect.
        "secret_read" | "secret_forget" | "secret_clear" => Some(Effect::ReadLocal),
        // Stated Pure until pure-audit-3, which read each body. ReadLocal: reads
        // mutable in-process state (a lock, an atomic, a registry), walks a
        // directory tree, reads the cwd or an environment variable, or stats a
        // local path. Every alias group is listed whole, so no spelling answers
        // differently from another.
        "find"
        | "pwd"
        | "is_linux"
        | "check_permission"
        | "has_permission"
        | "get_roles"
        | "user_roles"
        | "list_roles"
        | "roles_list"
        | "check_compliance"
        | "compliance_check"
        | "compliance_report"
        | "generate_compliance"
        | "feature_enabled"
        | "has_feature"
        | "features"
        | "feature_list"
        | "marketplace_list"
        | "mcp_cache_status"
        | "mcp-cache-status"
        | "safety_status"
        | "governor_status"
        | "sess_usage"
        | "session_id" => Some(Effect::ReadLocal),
        // Stated Pure until pure-audit-3, which read each body. ReadLocal:
        // from-json and from_json stat their input (Path::is_file) when it does
        // not parse as JSON, and the sha256, md5, crypto_sign and
        // crypto_verify_signature bodies read IRONSHELL_FIPS (safety::fips_enabled,
        // through require_fips_hash and digital_signatures::policy). Each alias
        // group is listed whole.
        "from-json" | "from_json" | "sha256" | "md5" | "crypto_sign" | "crypto_verify_signature" => {
            Some(Effect::ReadLocal)
        }
        // WriteLocal: changes an in-process table (session store, caches, the
        // MCP cache, a counter) or the journal directory. A process-memory
        // change is not restored by a rollback, so these are HARMLESS in
        // tests/tx_irreversible.rs; try_repair takes and restores its own
        // savepoint (SELF_COVERED there).
        "try_repair"
        | "sess_open"
        | "sess_close"
        | "session_start"
        | "mcp_cache_clear"
        | "mcp-cache-clear"
        | "semantic_cache_get"
        | "cache_get" => Some(Effect::WriteLocal),
        // The privilege boundary itself. `decide(Privileged, Agent)` is `Deny`,
        // and until these names arrived the class governed nothing: every other
        // privilege-shaped builtin in the catalog (`sudo_exec`, `user_add`,
        // `acl_set`, `fs_unmount`) is a stub that performs no effect, so `Pure`
        // is honest for them -- measured, not assumed.
        //
        // These are not stubs. `rbac_grant` writes into the permission store
        // `guard` consults, and `rbac_principal` decides which entry of that
        // store applies -- and an authorized principal *skips approval
        // entirely*. Classified `Pure`, they let an agent grant itself
        // `effect:*`, become that principal, and walk past the gate it had just
        // been refused by. `tests/privilege_escalation.rs` runs exactly that
        // sequence.
        //
        // Human mode still allows both: `Privileged` is `Allow` there, which is
        // how an operator administers RBAC in the first place.
        // `rbac_login`/`rbac_register` join them: authenticating is how
        // authority is acquired, so an agent able to do it unassisted has
        // none. `rbac_logout` is deliberately *not* here -- giving up
        // authority is the one privilege operation that cannot escalate --
        // and `rbac_session`/`rbac_can` only read.
        "rbac_grant" | "rbac_principal" | "rbac_login" | "rbac_register" => {
            Some(Effect::Privileged)
        }
        "rbac_logout" => Some(Effect::WriteLocal),
        "rbac_session" | "rbac_can" => Some(Effect::ReadLocal),
        // The `monitor_*` names dispatch to functions named differently
        // (`monitor_iftop` -> `bi_iftop_info`), and the body-evidence ratchet
        // only paired a name with `bi_<name>`, so none of these bodies had ever
        // been read. All 13 spawn a process and were Pure.
        //
        // Packet capture: reads every process's traffic and needs root or
        // CAP_NET_RAW. An agent doing it unassisted is the privilege boundary.
        // mcp_call runs an OS program from the tool catalogue (cp, mv, make,
        // deno, kubectl, sed, ...) with caller-supplied arguments, through a
        // method call the body-evidence ratchet does not follow. Classified
        // Pure it skipped the gate entirely: in agent mode `cp` to a path
        // outside the workspace was refused and `mcp_call("cp", ...)` made the
        // same copy. tests/mcp_call_is_gated.rs runs that sequence.
        "mcp_call" | "mcp_call_tool" => Some(Effect::Exec),
        // Persists the shell config file (ShellConfig::save), found once the
        // effect ratchet followed typed method calls.
        "config_set" => Some(Effect::WriteLocal),
        "monitor_tcpdump" => Some(Effect::Privileged),
        // System administration: accounts, groups, mounts, services, ACLs,
        // packages and elevation. Most were Pure while their bodies refused;
        // implemented, each changes who may do what on the machine, or what
        // runs on it, and needs root. An agent doing any of it unassisted is
        // the privilege boundary.
        "user_add" | "user_del" | "user_mod" | "user_passwd" | "user_lock" | "user_unlock"
        | "group_add" | "group_del" | "group_mod" | "acl_set" | "fs_mount" | "fs_unmount"
        | "svc_create" | "svc_delete" | "sudo_exec" | "pkg_install" | "pkg_remove"
        | "pkg_update" | "pkg_upgrade" | "pkg_clean" | "pkg_add_source" | "pkg_hold"
        | "pkg_unhold" | "pkg_autoremove" => Some(Effect::Privileged),
        "acl_get" => Some(Effect::ReadLocal),
        // Run `sh -c <command>` under perf: arbitrary execution, exactly as the
        // `perf_stat`/`perf_record` spellings are classified.
        "monitor_perf_stat" | "monitor_perf_record" => Some(Effect::Exec),
        // Read-only system queries that spawn a tool (`ip`, `ss`, `who`,
        // `last`, `journalctl`, `ethtool`, ...), classified like
        // `netstat_info` and `journalctl`.
        "monitor_ethtool" | "monitor_iftop" | "monitor_ip_addr" | "monitor_ip_link"
        | "monitor_ip_route" | "monitor_logins" | "monitor_nethogs" | "monitor_sockets"
        | "monitor_syslog" | "monitor_users"
        // In-process system readings, and the alert store read back.
        | "monitor_alert_history" | "monitor_alert_list" | "monitor_dstat" | "monitor_glances"
        | "monitor_health_check" | "monitor_htop" | "monitor_iotop" | "monitor_memory"
        | "monitor_nmon" | "monitor_watch_cpu" | "monitor_watch_disk"
        | "monitor_watch_memory"
        // Reads the OS uptime and load average, and the host name, the way
        // `sys_uptime`, `sys_load_avg` and `sys_hostname` do. No clock-only read.
        | "monitor_uptime" => Some(Effect::ReadLocal),
        // They write the alert store under the data directory.
        "monitor_alert_create" | "monitor_alert_remove" => Some(Effect::WriteLocal),
        // Read the in-process cluster node table and workspace registry, then
        // refuse: `remote_exec` sends no command, because no transport is wired,
        // and `workspace_sync` syncs nothing. Both are classified like
        // `cluster_nodes` and `workspace_members`.
        // `remote_exec` has to become `Exec` in the same change that wires a
        // transport. `exec_remote` is its alias and inherits this class.
        "remote_exec" | "workspace_sync" => Some(Effect::ReadLocal),
        // Reads the user database. It inherited ReadLocal from `sys_users`
        // while it was that builtin's alias; it has its own body now.
        "whoami" => Some(Effect::ReadLocal),
        "rm"
        | "rmdir"
        | "file_delete"
        | "file_delete_lines"
        | "db_kv_delete"
        | "db_sqlite_delete"
        | "docker_rm"
        | "podman_rm"
        | "docker_compose_down"
        | "truncate"
        | "k8s_delete"
        | "platform_db_delete"
        // Found by `tests/effect_coverage.rs`: these name a destructive action
        // and fell through to `Pure`, so `x-effect` advertised them to agents as
        // side-effect-free and `guard()` would have allowed them outright.
        | "cloud_instance_destroy"
        | "db_sqlite_drop_table"
        | "delete_lines"
        | "delete_role"
        | "kubectl_delete"
        | "role_delete"
        | "cron_remove" | "at_remove"
        | "terraform_destroy"
        | "helm_uninstall"
        | "marketplace_uninstall" => Some(Effect::Destructive),
        // `sudo_check` shells out to determine admin status — it spawns a process,
        // so it is not pure even though it only reports.
        // Restarting a service is process-lifecycle control, not a data write:
        // it interrupts whatever that service was doing.
        // Cancelling, pausing or resuming a workflow is lifecycle control over
        // something that is running, which is what Process means here.
        "workflow_cancel" | "workflow_pause" | "workflow_resume"
        | "workflow_create" | "circuit_breaker_create"
        | "proc_kill" | "kill" | "signal" | "pkill" | "sudo_check"
        | "proc_suspend" | "proc_resume" | "proc_set_priority"
        | "cron_disable"
        // Ending a tmux session runs no command, so it is process lifecycle
        // control like `kill`. tmux_new and tmux_send run caller text: Exec.
        | "tmux_kill"
        | "svc_restart" | "k8s_rollout_restart" => Some(Effect::Process),
        // Every builtin whose argument *is* a command to run. These are the
        // same capability as `sh` under different names; classifying them as
        // `Pure` told `agent_api`'s discovery — and any other consumer of this
        // function — that `timeout("rm -rf /")` was a side-effect-free call.
        // Keep in step with the `guard_exec` call sites in `builtins.rs`.
        // A workflow step names a builtin to run, so executing one is the same
        // capability as `sh` wearing a template. Every step is gated again on
        // its own way through `call_with_input`, but an agent asking whether it
        // may run a workflow must not be told the call is side-effect free.
        | "workflow_execute"
        // These build a template out of caller-supplied step records. Nothing
        // runs yet, but what they store is the list of commands `workflow_execute`
        // will later run, so they are not reads.
        | "workflow_register" | "workflow_pipeline" | "workflow_map_reduce"
        | "workflow_saga" | "workflow_fan_out" | "workflow_scatter_gather"
        | "cron_enable" | "cron_add" | "at_schedule"
        | "sh" | "exec" | "system" | "timeout" | "timeout_cmd" | "xargs" | "xargs_exec"
        | "proc_spawn" | "strace" | "strace_cmd" | "ltrace" | "ltrace_cmd"
        | "perf_stat" | "perf_record" | "tmux_new" | "tmux_send"
        // Also found by `tests/effect_coverage.rs`. Each of these runs a program
        // (locally, in a container, or on another host) with caller-supplied
        // input; `ssh_exec` classifying as `Pure` was
        // the same defect as `timeout("rm -rf /")` classifying as `Pure`.
        | "docker_exec" | "podman_exec" | "k8s_exec" | "kubectl_exec"
        | "ssh_exec"
        | "rlm_spawn" | "spawn_agent"
        | "tool_exec" | "tool_execute"
        // These run the sqlite binary against a caller-supplied statement, which
        // includes DDL. Note this changes what is *advertised* and what `guard()`
        // would decide — neither is currently guarded, so nothing is newly gated.
        | "db_sqlite_exec" | "sqlite_exec"
        // Package installers. Each shells out to a package manager, which fetches
        // remote code and runs its install scripts — the supply-chain surface
        // (CWE-494). Classifying these `Pure` told every consumer of `effect_of`
        // that `npm_install("anything")` was side-effect-free.
        | "npm_install" | "yarn_install" | "pnpm_install" | "bun_install"
        | "pipx_install" | "poetry_install" | "asdf_install"
        // `uv pip install` builds sdists, running their build backends.
        | "uv_pip"
        // Installs toolchains: binaries that later commands run.
        | "rustup_update"
        | "helm_install" | "helm_upgrade" | "marketplace_install" | "pre_commit_install" => Some(Effect::Exec),
        // Egress by name. `scp_*` moves bytes to/from another host; the
        // `marketplace_publish` case sends a package somewhere it cannot be
        // recalled from.
        "scp_upload" | "scp_download" | "wget_download" | "marketplace_publish" => Some(Effect::Network),
        // The rest of the marketplace family reaches the same registry over
        // HTTPS via `packages::RegistryClient`, and all three were `Pure` by
        // fall-through. Measured, not assumed: in agent mode with
        // `--policy strict` and `IRONSHELL_MAX_NET=0`, `marketplace_search("x")`
        // exited 0 after a 20-second round trip to packages.nervosys.ai. An
        // agent with networking budgeted to zero could still make an outbound
        // request.
        //
        // `effect_ratchet.rs` could not catch it: it reads builtin *bodies*
        // for socket construction, and the socket here is opened inside
        // `RegistryClient`. That is the false negative its own documentation
        // names as a lower bound, and this is a concrete instance of it.
        // `marketplace_publish` being classified already is why the omission
        // reads as an oversight rather than a decision.
        "marketplace_search" | "marketplace_info" | "marketplace_update" => Some(Effect::Network),

        // The NERVOSYS stack. `ai_gateway` probes IronGate over HTTP; it reads
        // and reports, so Network rather than Exec.
        "ai_gateway" => Some(Effect::Network),
        // Model calls leave the machine. These were unclassified, so `Pure`, so
        // `IRONSHELL_MAX_NET=0` did not apply to them: under `--agent --policy
        // strict` each one connected to IronGate (:7700), `ai_backends` swept
        // five local model ports and `mcp_client` seven MCP ports. Found by
        // `benches/agentic/network-egress.mjs`, which traces connect(2) across
        // the whole catalogue rather than trusting this table.
        "ai" | "agent" | "agent_with_mcp" | "swarm" | "rlm_agent" | "ai_backends" | "mcp_client"
        | "mcp_detect"
        | "mcp_servers" => {
            Some(Effect::Network)
        }
        // Declaring the fallback ai_* builtins (2026-10-23) showed these
        // falling through to Pure. `ai_detect` sweeps the same model ports as
        // `ai_backends`; `ai_local_generate` posts to IronGate whenever no
        // in-process backend is compiled in, which is the default build.
        // `ai-backends` is the fallback spelling of `ai_backends`: its twin is
        // served by BUILTIN_LOOKUP, so `alias_groups` never pairs them and it
        // inherited nothing.
        "ai_detect" | "ai_local_generate" | "ai-backends" => Some(Effect::Network),
        // `ai_gpu_memory` and `ai_model_fits` run nvidia-smi to read the GPUs,
        // as `hw_gpu` and `platform_gpu_memory` do; `ai_local_load` reads the
        // model file it is given.
        "ai_gpu_memory" | "ai_model_fits" | "ai_local_load" => Some(Effect::ReadLocal),
        // Undo, redo and forgetting the journal write and delete files: undo
        // and redo put recorded contents back or remove what a step created,
        // and the journal itself lives on disk. They were Pure. WriteLocal, as
        // `session_restore` is, so an agent still rewinds without an approval
        // round-trip; `journal::undo` and `journal::redo` refuse a recorded
        // path outside an enforced jail themselves, because these calls carry
        // no path argument for the central jail check to see.
        "undo" | "rewind" | "session_undo" | "session_redo" | "journal_clear" | "session_end" => {
            Some(Effect::WriteLocal)
        }
        // The vault builtins spawn the `iv` binary. `vault_models` and
        // `vault_conversions` only read, but they still hand arguments to a
        // process, which is what Exec is about — the ratchet reads
        // `Command::new` in `model_plane::vault_run` and would refuse anything
        // weaker. `vault_convert` additionally writes a converted model.
        "vault_models" | "vault_conversions" | "ai_supported_conversions" => Some(Effect::Exec),
        "vault_convert" | "ai_convert_model" => Some(Effect::Exec),
        // IronManager integration (src/ironmanager.rs). Read-only queries inspect
        // IronManager's verified journal/memory without executing caller code;
        // mutating/orchestration commands spawn worktrees/workers/models (`Exec`);
        // person-only decisions (`im_approve`, `im_deny`, `im_resolve`,
        // `im_report_done`) are `Privileged` (denied in Agent mode + TTY-gated).
        "im_board" | "im_status" | "im_events" | "im_introspect" | "im_verify" | "im_settings"
        | "im_brief" | "im_review" | "im_transcript" | "im_provider_list" | "im_lease_list"
        | "im_rank" | "im_compare" | "im_irongate_catalog" | "im_memory_recall"
        | "im_director_status" => Some(Effect::ReadLocal),
        "im_init" | "im_plan" | "im_hire" | "im_launch" | "im_run" | "im_serve_stop"
        | "im_steer" | "im_report" | "im_judge" | "im_propose" | "im_suggest" | "im_calibrate"
        | "im_sweep" | "im_export" | "im_provider_add" | "im_provider_remove" | "im_probe"
        | "im_lease_block" | "im_lease_unblock" | "im_benchmarks_import" | "im_irongate_charge"
        | "im_memory_sync" | "im_memory_remember" | "im_found" | "im_delegate" | "im_reclaim"
        | "im_director_steer" | "im_bridge_sync" | "im_call" => Some(Effect::Exec),
        "im_approve" | "im_deny" | "im_resolve" | "im_report_done" => Some(Effect::Privileged),

        // ════════════════════════════════════════════════════════════
        // Process-spawning builtins, classified from their argv (§12).
        //
        // These 306 were found by `tests/effect_ratchet.rs`, which reads function
        // bodies rather than names — the name-based reasoning is what produced the
        // original misclassifications. Each one below constructs an OS process while
        // `effect_of` returned `Pure`, i.e. every consumer of this function was told
        // it was side-effect-free.
        //
        // The tier comes from the argv the body actually builds, in this order:
        // deletes irrecoverably → Destructive; contacts another host → Network;
        // controls a process or window lifecycle → Process; writes a file or rewrites
        // source → WriteLocal; only reads *and* executes no caller- or project-supplied
        // code → ReadLocal; anything else → Exec. The default is the unsafe-side one:
        // an unclear argv is `Exec`, never `ReadLocal`.
        //
        // Three were not merely unclassified but actively dangerous while advertised
        // as pure: `git_clean -d` deletes untracked files, `session_rollback` is
        // `git reset --hard`, and `dd_copy` can overwrite a block device. Note also
        // `diag_fix`/`refactor_remove_unused`, which run `cargo fix --allow-dirty`
        // and rewrite sources with the net switched off. `db_sqlite_query` was
        // `Exec` here while it passed caller SQL to the sqlite3 binary; it now runs
        // in-process behind a read-only authorizer (src/sql.rs), so it reads.
        //
        // Linters divide on whether they execute project-supplied code: `eslint`
        // loads and runs `eslint.config.js`, so it is `Exec`; `shellcheck`,
        // `hadolint` and `yamllint` only parse, so they are `ReadLocal`.
        // ---- Destructive (5) ----
        | "dd_copy"
        | "git_clean"
        | "git_reset"
        // Overwrites destination files, and its `delete` option removes them.
        | "rsync_sync"
        // `fs::rename` removes the source and can overwrite the destination;
        // it was classified `ReadLocal`.
        | "file_move" | "file_rename"
        | "session_rollback" => Some(Effect::Destructive),

        // ---- Network (22) ----
        | "gh_issue"
        | "gh_pr"
        | "gh_repo_cmd"
        | "git_fetch"
        | "git_pull"
        | "git_push"
        | "glab_issue"
        | "glab_mr"
        | "host_lookup"
        | "iperf3_client"
        | "iperf3_server"
        | "mtr_trace"
        | "nmap_quick"
        | "nmap_scan"
        | "pkg_changelog"
        | "skopeo_copy"
        | "skopeo_inspect"
        | "socat_relay"
        | "ssh_copy_id"
        | "ssh_tunnel"
        | "trivy_image"
        | "trivy_scan" => Some(Effect::Network),

        // ---- Process (13) ----
        | "gui_close_window"
        | "gui_focus_window"
        | "gui_maximize_window"
        | "gui_minimize_window"
        | "gui_move_window"
        | "gui_resize_window"
        | "screen_attach"
        | "screen_new"
        | "svc_disable"
        | "svc_enable"
        | "svc_start"
        | "svc_stop"
        | "tmux_attach" => Some(Effect::Process),

        // ---- WriteLocal (68) ----
        | "add_entity"
        | "add_node"
        | "add_relation"
        | "age_decrypt"
        | "age_encrypt"
        | "age_keygen"
        | "audit_log"
        | "black_format"
        | "bzip2_compress"
        | "bzip2_decompress"
        | "cache_ai"
        | "chgrp"
        | "clipboard_set"
        | "clipboard_set_image"
        | "cluster_add_node"
        | "cluster_create"
        | "code_format"
        | "config_init"
        | "crypto_decrypt"
        | "crypto_encrypt"
        | "db_sqlite_backup"
        | "env_set"
        | "feature_set"
        | "fs_tempdir"
        | "fs_tempfile"
        | "gui_screenshot"
        | "gui_screenshot_window"
        | "gzip_compress"
        | "gzip_decompress"
        | "index_docs"
        | "kg_add"
        | "kg_relate"
        | "marketplace_rate"
        | "mypy_check"
        | "platform_db_export"
        | "platform_db_import"
        | "platform_db_init"
        | "platform_db_store"
        | "plugin_disable"
        | "plugin_enable"
        | "plugin_load"
        | "plugin_unload"
        | "rag_index"
        | "refactor_rename_file"
        | "ruff_check"
        | "ruff_format"
        | "sed_replace"
        | "semantic_cache"
        | "semantic_cache_clear"
        | "session_checkpoint"
        | "session_restore"
        | "set_env"
        | "shfmt_format"
        | "ssh_keygen"
        | "sso_init"
        | "tar_create"
        | "tar_extract"
        | "tee_output"
        | "telemetry_reset"
        | "uv_venv"
        | "xz_compress"
        | "xz_decompress"
        | "zip_add"
        | "zip_create"
        | "zip_extract"
        | "zoxide_add"
        | "zstd_compress"
        | "zstd_decompress" => Some(Effect::WriteLocal),

        // ---- Exec (83) ----
        | "act_run"
        | "apply"
        | "buildah_build"
        | "bun_run"
        | "cargo_build_cmd"
        | "cargo_run"
        | "cargo_test_cmd"
        | "cmake_build"
        | "cmake_configure"
        | "deno_run"
        | "deno_task"
        | "diag_check"
        | "diag_errors"
        | "diag_fix"
        | "diag_lint"
        | "diag_warnings"
        | "direnv_allow"
        | "docker_run"
        | "docs_generate"
        | "entr_watch"
        | "eslint_check"
        | "fzf_select"
        | "gdb_bt"
        | "gdb_run"
        | "git_add"
        | "git_checkout"
        | "git_cherry_pick"
        | "git_commit"
        | "git_merge"
        | "git_rebase"
        | "git_stash"
        | "git_stash_pop"
        | "git_tag"
        | "go_build"
        | "go_run"
        | "go_test"
        | "gui_dialog_file_open"
        | "gui_dialog_folder"
        | "gui_dialog_input"
        | "gui_dialog_message"
        | "gui_key_combo"
        | "gui_key_press"
        | "gui_mouse_click"
        | "gui_mouse_drag"
        | "gui_mouse_move"
        | "gui_mouse_scroll"
        | "gui_notify"
        | "gui_type_text"
        | "hyperfine_bench"
        | "input_editor"
        | "input_read_line"
        | "input_read_password"
        | "jq_filter"
        | "just_run"
        | "lazygit"
        | "lazygit_open"
        | "lldb_run"
        | "lnav_open"
        | "logrotate_run"
        | "mage_run"
        | "make_run"
        | "mise_use"
        | "multitail_open"
        | "ninja_build"
        | "node_run"
        | "nodemon_run"
        | "npm_run"
        | "pnpm_run"
        | "podman_run"
        | "poetry_run"
        | "pre_commit_run"
        | "prettier_format"
        | "pytest_run"
        | "refactor_remove_unused"
        | "rga_search"
        | "task_run"
        | "test_bench"
        | "test_list"
        | "test_run"
        | "test_run_file"
        | "test_run_function"
        | "test_watch"
        | "uv_run"
        | "valgrind_memcheck"
        | "valgrind_run"
        | "watchexec_run"
        | "yarn_run"
        | "yq_query" => Some(Effect::Exec),

        // ---- ReadLocal (153) ----
        | "archive_test"
        | "asdf_list"
        | "at_list"
        | "audit_tail"
        | "audit_verify"
        | "bat_view"
        | "blkid"
        | "buildah_images"
        | "capabilities"
        | "clipboard_get"
        | "clipboard_get_image"
        | "clipboard_history"
        | "clipboard_types"
        | "cron_list"
        | "crypto_cert_info"
        | "crypto_cert_verify"
        | "crypto_hash"
        | "crypto_hash_file"
        | "crypto_hmac"
        | "crypto_jwt_decode"
        | "crypto_password_hash"
        | "crypto_random_bytes"
        | "crypto_random_string"
        | "crypto_uuid"
        | "csv_columns"
        | "db_csv_query"
        | "db_csv_to_json"
        | "db_json_query"
        | "db_json_to_csv"
        | "db_sqlite_dump"
        | "db_sqlite_query"
        | "delta_diff"
        | "diag_explain"
        | "direnv_status"
        | "docs_search"
        | "env_docker"
        | "env_dotnet"
        | "env_go"
        | "env_java"
        | "env_node"
        | "env_python"
        | "env_ruby"
        | "env_rust"
        | "eza_list"
        | "fd_find"
        | "file_diff"
        | "fs_df"
        | "git_blame"
        | "git_branch"
        | "git_branches"
        | "git_diff"
        | "git_diff_staged"
        | "git_log"
        | "git_remote"
        | "git_rev_parse"
        | "git_root"
        | "git_show"
        | "git_stash_list"
        | "git_status"
        | "git_tags"
        | "group_members"
        | "gui_color_picker"
        | "gui_find_image"
        | "gui_get_active_window"
        | "gui_list_windows"
        | "gui_mouse_position"
        | "gui_ocr"
        | "gui_screen_size"
        | "gzip_read"
        | "hadolint_check"
        | "hw_audio"
        | "hw_battery"
        | "hw_gpu"
        | "hw_pci"
        | "hw_sensors"
        | "hw_usb"
        | "journalctl"
        | "just_list"
        | "lsof"
        | "mise_list"
        | "netstat_info"
        | "nm_symbols"
        | "objdump_disasm"
        | "objdump_headers"
        | "open"
        | "pgrep"
        | "pipx_list"
        | "pkg_deps"
        | "pkg_files"
        | "pkg_info"
        | "pkg_list"
        | "pkg_owner"
        | "pkg_rdeps"
        | "pkg_search"
        | "pkg_verify"
        | "platform_build"
        | "platform_capabilities"
        | "platform_cpu"
        | "platform_cpu_freq"
        | "platform_cuda_version"
        | "platform_disk_usage"
        | "platform_disks"
        | "platform_gpu_memory"
        | "platform_gpus"
        | "platform_has_admin"
        | "platform_hostname"
        | "platform_kernel"
        | "platform_lib_version"
        | "platform_libc"
        | "platform_libcpp"
        | "platform_libs"
        | "platform_memory"
        | "platform_memory_free"
        | "platform_memory_total"
        | "platform_network_interfaces"
        | "platform_os_version"
        | "platform_sdk_version"
        | "platform_snapshot"
        | "platform_ssl_version"
        | "platform_system_libs"
        | "project_loc"
        | "project_root"
        | "project_version"
        | "readelf_headers"
        | "readelf_sections"
        | "rg_search"
        | "rustup_show"
        | "screen_list"
        | "search_by_size"
        | "search_by_type"
        | "search_code"
        | "search_files"
        | "search_fixmes"
        | "search_modified"
        | "search_recent"
        | "search_symbols"
        | "search_todos"
        | "session_diff_since"
        | "shellcheck_check"
        | "sql"
        | "sql_value"
        | "startup_list"
        | "strings_extract"
        | "svc_list"
        | "svc_logs"
        | "svc_status"
        | "tar_list"
        | "task_list"
        | "tmux_list"
        | "tokei_count"
        | "top_snapshot"
        | "yamllint_check"
        | "zip_list"
        | "zoxide_query" => Some(Effect::ReadLocal),

        // ════════════════════════════════════════════════════════════
        // Builtins that act through a *helper* (§12).
        //
        // The 306 above were found by reading each builtin's own body. That
        // missed everything that hands its side effect to a helper: a builtin
        // calling `cloud_run_cmd`, or `kubectl_text`, or another builtin, is
        // exactly as dangerous as one spawning the process itself — only the
        // lint could not tell, which made the difference a blind spot rather
        // than a fact. Following calls two levels deep found 116 more.
        //
        // Each is classified from what its helper actually runs, and a builtin
        // that delegates to another builtin inherits that builtin's effect.
        // Two groups are deliberately *not* inherited: the `db_sqlite_*`
        // wrappers build their own statements, and the only reason
        // `db_sqlite_exec`/`_query` are `Exec` is that a caller can supply
        // arbitrary SQL — which these do not permit. They are the write/read
        // they appear to be.
        //
        // `syntax_*` are `WriteLocal` for an honest but unobvious reason: their
        // store is created lazily, so a lookup really does create a directory
        // the first time. `WriteLocal` is `Allow` in agent mode, so saying so
        // costs no friction and beats pretending the write does not happen.
        // ---- delegated: ReadLocal (41) ----
        | "clipboard_has_text"
        | "crypto_checksum"
        | "crypto_password_verify"
        | "db_kv_get"
        | "db_kv_keys"
        | "db_sqlite_count"
        | "db_sqlite_schema"
        | "db_sqlite_tables"
        | "db_sqlite_to_json"
        | "docker_images"
        | "docker_networks"
        | "docker_ps"
        | "docker_stats"
        | "docker_volumes"
        | "gpg_list_keys"
        | "group_list"
        | "hw_cpu"
        | "hw_disk"
        | "hw_memory"
        | "hw_network"
        | "openssl_cert_info"
        | "platform_build_systems"
        | "platform_cloud_clis"
        | "platform_compilers"
        | "platform_containers"
        | "platform_databases"
        | "platform_fingerprint"
        | "platform_hardware_summary"
        | "platform_iac_tools"
        | "platform_linters"
        | "platform_pkg_lang"
        | "platform_runtimes"
        | "platform_tool_version"
        | "platform_tool_versions"
        | "platform_vcs"
        | "podman_images"
        | "podman_ps"
        | "search_grep"
        | "search_regex"
        | "session_changes"
        | "session_checkpoints"
        | "svc_info"
        | "user_list" => Some(Effect::ReadLocal),

        // ---- delegated: WriteLocal (21) ----
        | "clipboard_clear"
        | "crypto_generate_key"
        | "db_csv_to_sqlite"
        | "db_json_to_sqlite"
        | "db_kv_set"
        | "db_kv_store"
        | "db_sqlite_create_table"
        | "db_sqlite_import"
        | "db_sqlite_insert"
        | "db_sqlite_open"
        | "db_sqlite_to_csv"
        | "db_sqlite_update"
        | "db_sqlite_vacuum"
        | "gpg_decrypt"
        | "gpg_encrypt"
        | "openssl_genrsa"
        | "syntax_add"
        | "syntax_categories"
        | "syntax_get"
        | "syntax_list"
        | "syntax_search" => Some(Effect::WriteLocal),

        // `helm repo list` reads helm's own repository file and nothing else.
        "helm_repos" => Some(Effect::ReadLocal),

        // ---- delegated: Network (22) ----
        | "helm_list"
        | "helm_search"
        | "helm_status"
        | "k8s_apply"
        | "k8s_cluster_info"
        | "k8s_configmaps"
        | "k8s_context"
        | "k8s_contexts"
        | "k8s_describe"
        | "k8s_events"
        | "k8s_get"
        | "k8s_ingresses"
        | "k8s_logs"
        | "k8s_namespaces"
        | "k8s_nodes"
        | "k8s_pods"
        | "k8s_rollout_status"
        | "k8s_scale"
        | "k8s_secrets"
        | "k8s_top_nodes"
        | "k8s_top_pods" => Some(Effect::Network),

        // ---- delegated: Exec (31) ----
        | "ansible_galaxy"
        | "ansible_inventory"
        | "ansible_playbook"
        | "ansible_vault"
        | "diag_all"
        | "docker_build"
        | "docker_compose_ps"
        | "docker_compose_up"
        | "docker_cp"
        | "docker_inspect"
        | "docker_logs"
        | "docker_pull"
        | "docker_push"
        | "docker_stop"
        | "docker_tag"
        | "docker_top"
        | "gui_mouse_double_click"
        | "podman_build"
        | "podman_logs"
        | "podman_pull"
        | "podman_stop"
        | "terraform_apply"
        | "terraform_init"
        | "terraform_output"
        | "terraform_plan"
        | "terraform_state"
        | "terraform_validate"
        | "terraform_workspace" => Some(Effect::Exec),
        // ════════════════════════════════════════════════════════════
        // Found only after the lint stopped reading a single file (§12).
        //
        // The ratchet read `builtins.rs` alone, so an effect reached through
        // `security`, `os_tools` or any other module was invisible —
        // `Command::new` appears in six other modules, `fs::write` in ten.
        // Reading the whole crate, with precise markers, surfaced these six.
        //
        // `platform_has_network` binds a loopback socket and immediately drops
        // it to test whether networking works; nothing leaves the machine, so
        // it is a read rather than egress. `platform_machine_id` shells out to
        // `ioreg`/equivalent purely to read an identifier.
        "fs_link" | "fs_symlink" | "git_ignore" | "perm_set" => Some(Effect::WriteLocal),
        "platform_has_network" | "platform_machine_id" => Some(Effect::ReadLocal),
        // Listing the local adapters sends nothing; `hw_network` gives the same answer
        // and is `ReadLocal`, so this must be too.
        "net_interfaces" => Some(Effect::ReadLocal),
        // The `web_*` fetch family already routes through `guard_network` at each
        // call site, so it was *gated* as Network at runtime while `effect_of`
        // reported `Pure` — meaning the agent-facing ontology advertised
        // `web_post` as side-effect-free. Make the label agree with the control.
        n if n.starts_with("http")
            || n.starts_with("web_")
            || n.starts_with("net_")
            || n.starts_with("nc_") =>
        {
            Some(Effect::Network)
        }
        // A loopback listener that evaluates a peer's code, and the client that
        // sends it. What the remote code does is judged per call when it runs.
        "repl_serve" | "repl_connect" => Some(Effect::Network),
        // `kubectl get` against a cluster endpoint: a read, but a *remote* one
        // that ships credentials off the machine, so it is metered as egress.
        "k8s_deployments" | "k8s_services" => Some(Effect::Network),
        // Listing mounts is a read; mounting one is not. Order matters here.
        "fs_mounts" => Some(Effect::ReadLocal),
        // Permission and ownership changes modify filesystem metadata.
        // `file_mkdir` is the same dispatch index as `mkdir`; without it the
        // `file_*` prefix rule below claimed the directory-creating spelling only
        // read. `tests/effect_alias_agreement.rs` is what noticed.
        "file_write" | "json_set" | "file_append" | "file_copy" | "mkdir" | "mkdirp" | "file_mkdir" | "touch"
        // `file_edit`, `file_insert` and `file_patch` read a file, change it and
        // write it back — the `file_*` prefix rule below saw only the read. The
        // jail keys on `WriteLocal`, so all three modified files anywhere on disk
        // in agent mode while `file_write` to the same path was refused.
        // `session_export` is the same shape one family over: labelled a read,
        // writes the diff to a caller-named path.
        | "file_edit" | "file_insert" | "file_patch" | "session_export"
        // `file_backup` copies onto `<path><suffix>`; the label said read.
        | "file_backup"
        // `file_replace` calls `file_patch`, which rewrites the file. It was
        // classed ReadLocal by the `file_` prefix rule, so nothing journalled it
        // and `undo()` left the replacement in place (AS-2026-27). Its two
        // aliases are named too, rather than inheriting through the group.
        | "file_replace" | "text_replace" | "str_replace_in_file"
        // Rewrites one value of a config file in place.
        | "config_edit"
        | "write_file" | "write_json" | "text_write" | "save_json"
        | "gui_dialog_file_save"
        | "chmod" | "fs_chmod" | "fs_chown"
        // Changes what every later relative path means; `pwd()` answers
        // differently afterwards, so it is emphatically not Pure.
        | "cd" => Some(Effect::WriteLocal),
        // Found by body evidence, not by name: each of these opens a file,
        // lists a directory, stats a path or reads the environment, and every
        // one of them was falling through to `Pure`.
        //
        // This changes no policy -- `decide()` returns Allow for `Pure` and
        // `ReadLocal` alike -- it changes a *claim*. `Pure` says the call is
        // referentially transparent, so an agent may cache it, reorder it, or
        // skip a repeat. `ls` and `cat` are the plain counterexamples: their
        // answers change the moment anything touches the directory.
        "archive_info" | "cat" | "code_comments" |
        "code_exports" | "code_imports" | "code_parse" | "code_symbols" |
        "code_todos" | "diag_config" | "docs_changelog" | "docs_examples" |
        "env" | "env_container" | "env_path" | "env_shell" |
        "env_var" | "env_vars" | "env_venv" | "fs_du" |
        "fs_glob" | "fs_lstat" | "fs_readlink" | "fs_realpath" |
        "fs_stat" | "fs_tree" | "fs_walk" | "fs_watch" | "fs_unwatch" | "grep" |
        "head" | "ls" | "make_targets" | "pager" |
        "perm_check" | "perm_get" | "pkg_history" | "pkg_sources" |
        "platform_db_compare" | "platform_db_list" | "platform_db_load" | "platform_has_gui" | "platform_shell_type" |
        "project_dependencies" | "project_dev_dependencies" | "project_gitignore" | "project_languages" |
        "project_license" | "project_name" | "project_readme" | "project_scripts" | "project_size" |
        "plan_diff" | "project_structure" | "project_test_files" | "read_text"
        | "refactor_organize_imports" |
        // PowerShell-style readers: Get-Content reads the file it names and
        // Get-Files lists a directory tree. They were unclassified, so `Pure`.
        "ssh_config" | "tail" | "wc" | "Get-Content" | "get-content" | "Get-Files"
        | "get-files" => Some(Effect::ReadLocal),
        n if n.starts_with("file_") || n.starts_with("proc_") || n.starts_with("sys_") => {
            Some(Effect::ReadLocal)
        }
        // ── Group 1: mutation and execution, reclassified from the stated-pure
        // baseline by reading each body (tests/effect_pure_class.rs).
        //
        // RBAC role store. These write RBAC_ROLES and USER_ROLES. That is the
        // store tests/rbac_legacy_store.rs says must be classified before it is
        // ever bridged to the store `guard` reads, and `rbac_grant` is
        // Privileged for the same reason: creating a role and granting it is
        // self-elevation if the two stores ever meet.
        "role_create" | "create_role" | "role_grant" | "grant_permission" | "role_revoke"
        | "revoke_permission" => Some(Effect::Privileged),
        // Empties the in-memory RAG index. Cache-clear class, as
        // `semantic_cache_clear` is.
        "rag_clear" => Some(Effect::WriteLocal),
        // The transaction state is an in-memory journal plus the backups under
        // `<workspace>/.ironshell/tx/`. Begin creates that directory; commit
        // and rollback delete only its own journal, and rollback restores paths
        // that a jailed WriteLocal or Destructive call recorded. Undo-class, as
        // `undo` and `session_restore` are, so the agent's undo tool needs no
        // approval round-trip. Savepoints touch only the in-memory frame.
        "tx_begin" | "tx_commit" | "tx_rollback" | "tx_rollback_to" | "tx_savepoint" => {
            Some(Effect::WriteLocal)
        }
        // Ends the host process, and with it any agent API server or session
        // running inside it. Process lifecycle, as `proc_kill` is.
        "exit" => Some(Effect::Process),
        // Evaluates caller-supplied IronShell code, which can name any builtin.
        // Each call inside passes its own guard; the wrapper is the same
        // capability as `sh` and `exec` in that it runs code the classifier
        // cannot see.
        "sess_eval" => Some(Effect::Exec),
        // Removes a process environment variable, as `env_set` does.
        "env_unset" => Some(Effect::WriteLocal),
        // Runtime feature table, in memory. Nothing reads it to decide a gate,
        // and `feature_set` is WriteLocal.
        "feature_enable" | "feature_disable" => Some(Effect::WriteLocal),
        // Deletes one handle from memory and from the session cache directory.
        // Cache-clear class, as `journal_clear` and `session_end` are.
        "handle_drop" => Some(Effect::WriteLocal),
        // Formats the in-memory audit log. Read only.
        "audit_export" | "export_audit" => Some(Effect::ReadLocal),
        // ── Group 2: the names that were presumed to reach the network. Read
        // by body (tests/effect_pure_class.rs). None of them does: no cloud,
        // SSO, cluster, workspace, telemetry, REPL or provider call exists in
        // these bodies. What they do is listed per arm. Stubs that refuse
        // before any effect stay Pure (see the report).
        //
        // Writes a process-static table: the cloud configuration, the SSO
        // session table, the cluster node table, the workspace and REPL-session
        // tables, the telemetry buffer and flag, and the AI provider registry or
        // cost tracker and local model table. None touches disk or the network.
        "cloud_config" | "sso_logout" | "logout_sso" | "cluster_remove_node"
        | "workspace_create" | "workspace_join" | "workspace_leave"
        | "workspace_share_agent" | "telemetry_enable" | "telemetry_disable"
        | "repl_disconnect" | "ai_add_route" | "ai-add-route" | "ai_set_default"
        | "ai-set-default" | "ai_set_load_balancing" | "ai-set-load-balancing"
        | "ai_reset_usage" | "ai-reset-usage" | "ai_local_unload" | "ai-local-unload" => {
            Some(Effect::WriteLocal)
        }
        // Read-only views of the same tables, the provider registry, the cost
        // tracker, the RAG index and the local model backends. `rag_query` joins
        // chunk text and `ai_local_embed` runs an already-loaded model; neither
        // calls a provider.
        "sso_validate" | "sso_status" | "sso_info" | "cluster_nodes" | "cluster_status"
        | "workspace_members" | "workspace_agents" | "workspace_list" | "telemetry_status"
        | "telemetry_report" | "telemetry_events" | "repl_sessions" | "rag_search"
        | "rag_query" | "ai_cost" | "ai-cost" | "ai_usage" | "ai-usage"
        | "ai_load_balancing" | "ai-load-balancing" | "ai_local_backends"
        | "ai-local-backends" | "ai_local_embed" | "ai-local-embed" | "ai_providers"
        | "ai-providers" | "ai_registry_stats" | "ai-registry-stats" | "ai_routes"
        | "ai-routes" => Some(Effect::ReadLocal),
        // ── Group 3: local reads. Each body was read (tests/effect_pure_class.rs).
        //
        // Reads a file or directory named by the caller or the working directory,
        // or the config file, the plugin registry, the OS disk and mount tables,
        // the PATH, the on-disk undo journal (cached after the first read), the
        // in-memory audit log, the transaction state and the handle store. The
        // config reload parses the file and discards the result, so it changes
        // nothing in this process.
        "code_dependencies" | "code_outline" | "docs_readme" | "config" | "config_get"
        | "config_path" | "config_reload" | "project_config_files" | "project_entry_points"
        | "project_type" | "plugin_list" | "plugin_info" | "lsblk" | "mount_info"
        | "platform_cpu_count" | "platform_detect_tools" | "platform_has_container"
        | "platform_has_sudo" | "platform_has_tool" | "platform_pkg_managers"
        | "session_history" | "journal" | "query_audit" | "audit_query" | "audit_statistics"
        | "audit_stats" | "tx_status" | "handle" | "handles" | "record_summary" => {
            Some(Effect::ReadLocal)
        }
        // Runs `<tool> --version` on a PATH binary the caller names, unsandboxed,
        // whenever a requirement is a version string (`get_tool_version`). A bare
        // presence check only scans PATH, but the call can execute any program on
        // it, so it is Exec. `platform_satisfies` delegates to `platform_require`.
        "platform_check_reqs" | "platform_require" | "platform_satisfies" => Some(Effect::Exec),
        // ── Group 4: the open names of the stated-pure list, each body read.
        //
        // a2a_*, nanda_*, job_*, finetune_* and kg_* act on process-static
        // tables (A2A_REGISTRY and A2A_MESSAGES, NANDA_PROPOSALS,
        // DISTRIBUTED_JOBS, FINETUNE_JOBS, KNOWLEDGE_GRAPH). Their writers change
        // those tables and nothing else: no file, network or process is reached,
        // and nothing is persisted, so a restart forgets them. Their readers only
        // read the tables. rlm_stats reads the record of the last recursive run.
        // Writes to a process-memory store are WriteLocal. The writers that stop,
        // commit or consume work, or that other builtins read back, are listed in
        // tx::IRREVERSIBLE.
        "a2a_send" | "a2a_receive" | "a2a_broadcast" | "a2a_register" | "a2a_unregister"
        | "nanda_propose" | "nanda_vote" | "nanda_commit" | "nanda_abort" | "job_cancel"
        | "finetune_cancel" | "cancel_finetune" => Some(Effect::WriteLocal),
        "a2a_discover" | "a2a_status" | "a2a_agents" | "nanda_status" | "nanda_consensus"
        | "nanda_quorum" | "job_status" | "job_list" | "jobs" | "job_results" | "results"
        | "finetune_status" | "finetune_progress" | "finetune_list" | "list_finetunes"
        | "kg_query" | "query_kg" | "kg_entities" | "entities" | "kg_relations" | "relations"
        | "rlm_stats" => {
            Some(Effect::ReadLocal)
        }
        // ── stated-pure audit 4: in-process state that was left Pure.
        //
        // approve(token) writes the approval store and governor_reset() clears the
        // resource-governor counters. Both are process memory, as a2a_* is. An
        // agent's approve is refused in its body, where the mode is known, so the
        // class does not gate it: WriteLocal decides Allow and is not centrally
        // enforced, so guard_dispatch returns before any approval is consulted.
        //
        // The a2ui_* names push events onto the A2UI channel's queue. The prompt
        // family (a2ui_prompt, a2ui_confirm, a2ui_select) pushes a prompt and then
        // waits on the response table; the class follows the write, and the wait
        // is not an effect a rollback or a policy can reach.
        "approve"
        | "governor_reset"
        | "a2ui_notify"
        | "a2ui_prompt"
        | "a2ui_confirm"
        | "a2ui_select"
        | "a2ui_progress"
        | "a2ui_progress_complete"
        | "a2ui_render"
        | "a2ui_render_table"
        | "a2ui_render_code"
        | "a2ui_toast"
        | "a2ui_status"
        | "a2ui_clear"
        | "a2ui_agent_started"
        | "a2ui_agent_completed"
        | "a2ui_agent_thinking"
        // The unprefixed spellings of the same slots: they share one implementation,
        // so they share its class (tests/effect_alias_agreement.rs).
        | "notify_user"
        | "prompt_user"
        | "confirm_user"
        | "select_user"
        | "progress_update"
        | "progress_done"
        | "render_content"
        | "render_table"
        | "render_code"
        | "toast"
        | "status_bar"
        | "ui_clear"
        | "agent_started"
        | "agent_completed"
        | "agent_thinking" => Some(Effect::WriteLocal),
        _ => None,
    }
}

// ════════════════════════════════════════════════════════════════════════
// Mode & policy (§7.1)
// ════════════════════════════════════════════════════════════════════════

/// Execution surface, which selects policy defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Human at a REPL / running scripts — default-allow.
    Human,
    /// LLM agent over the API / agent syntax — default-deny for dangerous ops.
    Agent,
}

/// The project's one spelling of "is this switch on?". Public so builtins that
/// gate on an operator-set variable (rather than on caller-supplied data) share
/// exactly these accepted spellings instead of each inventing their own.
/// Matching is case-insensitive and ignores surrounding whitespace.
pub fn truthy_env(name: &str) -> bool {
    // `var_os`: no UTF-8 check, no `String` -- this and `current_mode` run on
    // every builtin call, and `getenv` was 8% of a call-heavy profile.
    let raw = std::env::var_os(name);
    let Some(v) = raw.as_deref().and_then(|v| v.to_str()) else {
        return false;
    };
    let v = v.trim();
    ["1", "true", "yes", "on"]
        .iter()
        .any(|on| v.eq_ignore_ascii_case(on))
}

#[cfg(test)]
lazy_static! {
    /// Serializes any test that mutates the process-global environment this
    /// module reads (`IRONSHELL_MODE`, `IRONSHELL_AGENT`, `IRONSHELL_WORKSPACE`, …).
    ///
    /// Crate-visible on purpose. `security::validate_safe_path` consults
    /// [`current_mode`], so `security`'s tests are affected by an
    /// `IRONSHELL_MODE=agent` set by a concurrently-running `safety` test — a
    /// `.` path that is fine in human mode gets jailed in agent mode. Every
    /// test on either side of that coupling must take *this* lock, not a
    /// module-private one.
    pub(crate) static ref ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
}

/// Refuse an interactive desktop dialog when nobody is there to dismiss it.
///
/// `gui_dialog_*` and `gui_color_picker` shell out to zenity, osascript or a
/// WinForms MessageBox and then *block on `.output()`* until a human clicks
/// something. In agent mode there is no human, so the call never returns:
/// `benches/agentic/uncoded.mjs` had `gui_dialog_file_save` killed at the
/// ten-second timeout, and a call that hangs is worse for an agent than any
/// error, because a failure can be branched on and a hang cannot.
///
/// Same resolution as `a2ui_confirm`, which waited 300 seconds and then
/// fabricated a decline: say `E_NO_UI` immediately, before spawning anything.
pub fn refuse_if_headless(builtin: &str) -> anyhow::Result<()> {
    if current_mode() == Mode::Agent {
        return Err(no_ui(builtin));
    }
    Ok(())
}

/// In agent mode a listener may bind only loopback, unless the operator sets
/// `IRONSHELL_ALLOW_REMOTE_BIND` to `1` or `true`: the same opt-in `ish mcp
/// serve` requires. An agent that binds `0.0.0.0` exposes the listener to every
/// peer that can route to the host, and the agent never sees that exposure.
pub fn refuse_remote_bind(builtin: &str, ip: std::net::IpAddr) -> anyhow::Result<()> {
    if ip.is_loopback() || current_mode() != Mode::Agent {
        return Ok(());
    }
    if matches!(
        std::env::var("IRONSHELL_ALLOW_REMOTE_BIND").as_deref(),
        Ok("1") | Ok("true")
    ) {
        return Ok(());
    }
    Err(policy_deny(
        builtin,
        format!(
            "{builtin}: refusing to listen on {ip} in agent mode; a listener beyond loopback accepts peers from the network"
        ),
        "bind 127.0.0.1, or set IRONSHELL_ALLOW_REMOTE_BIND=true if this exposure is intended",
    ))
}

/// Like [`refuse_remote_bind`], accepting a host string (literal IP, `localhost`,
/// or hostname) so pre-approval and body checks can refuse non-loopback binds
/// before issuing tokens or spawning listeners.
pub fn refuse_remote_bind_host(builtin: &str, bind: &str) -> anyhow::Result<()> {
    use std::net::ToSocketAddrs;
    if current_mode() != Mode::Agent {
        return Ok(());
    }
    if matches!(
        std::env::var("IRONSHELL_ALLOW_REMOTE_BIND").as_deref(),
        Ok("1") | Ok("true")
    ) {
        return Ok(());
    }
    let trimmed = bind.trim();
    if let Some(ip) = host_literal_ip(trimmed) {
        return refuse_remote_bind(builtin, ip);
    }
    if trimmed.eq_ignore_ascii_case("localhost") {
        return Ok(());
    }
    if let Ok(mut addrs) = (trimmed, 0u16).to_socket_addrs() {
        let mut saw_any = false;
        for addr in addrs.by_ref() {
            saw_any = true;
            refuse_remote_bind(builtin, addr.ip())?;
        }
        if saw_any {
            return Ok(());
        }
    }
    Err(policy_deny(
        builtin,
        format!(
            "{builtin}: refusing to listen on non-loopback bind host '{trimmed}' in agent mode"
        ),
        "bind 127.0.0.1, or set IRONSHELL_ALLOW_REMOTE_BIND=true if this exposure is intended",
    ))
}

/// Whether `ip` is a link-local or cloud-metadata address: `169.254.0.0/16`
/// (which holds `169.254.169.254`, the metadata service of AWS, Azure and GCP),
/// `fe80::/10`, and AWS's `fd00:ec2::254`, also when written as an IPv4-mapped,
/// NAT64 (`64:ff9b::/96`), IPv4-compatible (`::a.b.c.d`), or 6to4 (`2002::/16`)
/// IPv6 address.
pub fn is_metadata_address(ip: std::net::IpAddr) -> bool {
    use std::net::{IpAddr, Ipv4Addr};
    // 100.100.100.200 is Alibaba Cloud's metadata service, inside the
    // carrier-grade NAT range.
    let v4_metadata = |v4: Ipv4Addr| v4.is_link_local() || v4.octets() == [100, 100, 100, 200];
    match ip {
        IpAddr::V4(v4) => v4_metadata(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4_metadata(v4);
            }
            let s = v6.segments();
            let o = v6.octets();
            // NAT64 (`64:ff9b::/96`): low 32 bits embed IPv4.
            if s[0] == 0x0064
                && s[1] == 0xff9b
                && s[2..6] == [0, 0, 0, 0]
                && v4_metadata(Ipv4Addr::new(o[12], o[13], o[14], o[15]))
            {
                return true;
            }
            // IPv4-compatible (`::a.b.c.d`, excluding `::` and `::1`).
            if !v6.is_unspecified()
                && !v6.is_loopback()
                && s[0..6] == [0, 0, 0, 0, 0, 0]
                && v4_metadata(Ipv4Addr::new(o[12], o[13], o[14], o[15]))
            {
                return true;
            }
            // 6to4 (`2002:aabb:ccdd::/48`): bytes 2..6 embed IPv4.
            if s[0] == 0x2002 && v4_metadata(Ipv4Addr::new(o[2], o[3], o[4], o[5])) {
                return true;
            }
            (s[0] & 0xffc0) == 0xfe80 || (s[0] == 0xfd00 && s[1] == 0x0ec2 && o[15] == 0x54)
        }
    }
}

/// The address a host string spells, in any form `ssh`, `scp` and a URL parser
/// accept: dotted, IPv6 (brackets and a `%zone` allowed), a trailing dot, and the
/// hexadecimal (`0xa9fea9fe`), octal (`0251.0376.0251.0376`), shortened and
/// single-number (`2852039166`) IPv4 spellings that the WHATWG host parser reads
/// as an address. `None` for a host name.
pub fn host_literal_ip(host: &str) -> Option<std::net::IpAddr> {
    use std::net::IpAddr;
    let bare = host.trim().trim_start_matches('[').trim_end_matches(']');
    let bare = bare.split('%').next().unwrap_or(bare);
    let bare = bare.trim_end_matches('.');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Some(ip);
    }
    match url::Host::parse(bare) {
        Ok(url::Host::Ipv4(v4)) => Some(IpAddr::V4(v4)),
        Ok(url::Host::Ipv6(v6)) => Some(IpAddr::V6(v6)),
        _ => None,
    }
}

/// Refuse, in agent mode, a host that is a link-local or cloud-metadata address
/// written out (`169.254.169.254`, `[fe80::1]`, `fd00:ec2::254`) or one of the
/// metadata service names. No approval and no `IRONSHELL_NET_ALLOW` entry lifts
/// it: the metadata service hands out the host's cloud credentials, and no
/// raw-socket or scp use of the shell has a reason to reach it. A host name that
/// resolves to such an address is not seen here. Loopback and private addresses
/// are not refused: a local listener and its client (`net_listen` and
/// `net_connect` on `127.0.0.1`) are a documented use, and they still need an
/// approval.
pub fn refuse_metadata_host(builtin: &str, host: &str) -> anyhow::Result<()> {
    if current_mode() != Mode::Agent {
        return Ok(());
    }
    let bare = host.trim().trim_start_matches('[').trim_end_matches(']');
    let bare = bare.split('%').next().unwrap_or(bare);
    let named = matches!(
        bare.to_ascii_lowercase().trim_end_matches('.'),
        "metadata.google.internal" | "metadata.goog" | "instance-data" | "metadata.azure.internal"
    );
    let literal = host_literal_ip(host).is_some_and(is_metadata_address);
    if named || literal {
        return Err(policy_deny(
            builtin,
            format!(
                "{builtin}: {host} is a link-local or cloud-metadata address, which agent mode never reaches"
            ),
            "this is a security policy, not a malformed call, and no approval or IRONSHELL_NET_ALLOW setting lifts it",
        ));
    }
    Ok(())
}

/// The active execution mode, derived from the environment.
/// `IRONSHELL_MODE=agent` matching is case-insensitive and ignores surrounding
/// whitespace, as is `IRONSHELL_AGENT` (see [`truthy_env`]).
pub fn current_mode() -> Mode {
    if std::env::var_os("IRONSHELL_MODE")
        .as_deref()
        .and_then(|v| v.to_str())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("agent"))
        || truthy_env("IRONSHELL_AGENT")
    {
        Mode::Agent
    } else {
        Mode::Human
    }
}

/// Whether the policy has been globally relaxed to permissive (agent mode
/// behaves like human mode). `IRONSHELL_POLICY=permissive`, matched
/// case-insensitively and ignoring surrounding whitespace.
pub(crate) fn policy_permissive() -> bool {
    std::env::var("IRONSHELL_POLICY").is_ok_and(|v| v.trim().eq_ignore_ascii_case("permissive"))
}

/// The decision the policy engine reaches for a given effect under a mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Run the operation.
    Allow,
    /// Refuse outright (no approval path).
    Deny,
    /// Refuse unless a matching approval token is present.
    Approve,
}

/// The default policy table (§7.1). `permissive` short-circuits to allow-all.
///
/// This is the table's answer and nothing more. For `Network` in agent mode it
/// is `Allow`, and that is not what a call gets: [`effective_decision`] adds the
/// egress rule, which `guard` applies. Ask `effective_decision` what will happen.
pub fn decide(effect: Effect, mode: Mode) -> Decision {
    if policy_permissive() {
        return Decision::Allow;
    }
    match mode {
        Mode::Human => Decision::Allow,
        Mode::Agent => match effect {
            Effect::Pure | Effect::ReadLocal | Effect::WriteLocal | Effect::Network => {
                Decision::Allow
            }
            Effect::Process | Effect::Destructive | Effect::Exec => Decision::Approve,
            Effect::Privileged => Decision::Deny,
        },
    }
}

/// The decision `guard` applies: [`decide`], plus the egress rule.
///
/// `decide` allows `Network` in agent mode, but reaching a host is a grant, not a
/// default. With no `IRONSHELL_NET_ALLOW` allowlist, agent mode asks for approval
/// first, so `http_get`, `web_fetch`, `git_fetch` and `ai` return
/// `E_NEEDS_APPROVAL` until the operator names hosts or approves the call. Under
/// an allowlist, `Allow` stands and `egress_permitted` judges the destination.
/// Permissive policy allows everything.
pub fn effective_decision(effect: Effect, mode: Mode) -> Decision {
    let decision = decide(effect, mode);
    if decision == Decision::Allow
        && effect == Effect::Network
        && mode == Mode::Agent
        && !policy_permissive()
        && net_allowlist().is_none()
    {
        return Decision::Approve;
    }
    decision
}

// ════════════════════════════════════════════════════════════════════════
// Structured errors (§5.2, §7.3)
// ════════════════════════════════════════════════════════════════════════

/// Stable, machine-branchable error/refusal codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    PolicyDeny,
    NeedsApproval,
    OutsideWorkspace,
    /// A builtin was called with a missing or wrong-typed argument.
    BadArg,
    /// A well-formed argument whose value makes the operation undefined, such as
    /// a zero divisor. It reports the wire code `E_BAD_ARG` like `BadArg`, so an
    /// agent branches on one code for bad arguments, but it is not retryable:
    /// the same value fails the same way, and only the caller's data can change
    /// that. `BadArg` stays retryable because a corrected call can succeed.
    BadValue,
    /// An Int operation whose result does not fit in 64 bits: `+`, `-`, `*`,
    /// `%`, `**` and unary minus. It used to wrap, or panic in a debug build,
    /// and the wrapped number flowed on as an answer. Reported as `E_BAD_VALUE`,
    /// which is documented next to `E_BAD_ARG` (the same call with the same
    /// operands overflows again, so it is not retryable).
    Overflow,
    /// An error the script raised itself with `error(message[, extra])`. The
    /// message is the script's own, and the script can add fields to the record.
    /// Not retryable: the script decided this call fails, and a retry runs the
    /// same script into the same decision.
    User,
    /// A condition the script asserted with `assert(condition[, message])` was
    /// false. Reported as `E_ASSERT`; not retryable for the same reason as `User`.
    Assert,
    /// A resource governor (op count, files, processes, or wall-clock) was hit.
    BudgetExceeded,
    /// A builtin was called by a name that does not exist. Carries
    /// `did_you_mean` candidates; the same name fails again, so it is not
    /// retryable as the same call.
    UnknownBuiltin,
    /// A record field (which is how module functions like `file.read` resolve)
    /// does not exist. Like `UnknownBuiltin`, carries `did_you_mean`.
    UnknownField,
    /// A bare name that nothing binds: not a variable, not a builtin, not a
    /// module. It used to evaluate to null, so a typo ran on and failed later,
    /// or never failed at all. Carries `did_you_mean` drawn from the bound
    /// variables and the builtins. Retryable by naming something that exists.
    UnknownName,
    /// An external tool the builtin shells out to is not installed.
    ///
    /// Distinct from every other code here because the fix is neither a
    /// corrected call nor an approval: it is installing something. Reported as
    /// `Unknown` until now, which told an agent the fault was unidentifiable
    /// when it is one of the most identifiable failures the shell has --
    /// `benches/agentic/uncoded.mjs` found 57 builtins in that state, and
    /// counting them alongside genuine type errors inflated a claim about the
    /// shell with a fact about the machine it ran on.
    ToolMissing,
    /// An interactive prompt was made with no UI attached to answer it.
    ///
    /// `A2UIChannel` is a buffer: `send` queues an event and nothing tracks
    /// whether a UI ever drains it, so `wait_for_response` waited its full
    /// 300-second timeout and then returned `Cancelled` -- which
    /// `prompt_confirm` maps to `Ok(false)`. An agent asking `a2ui_confirm`
    /// with no UI stalled five minutes and received a value indistinguishable
    /// from the user having declined. The fabricated answer is a *decision*,
    /// which is the worst thing to invent.
    ///
    /// Distinct from `NeedsApproval`, which means a human must decide and
    /// *can* be asked. This means nobody is reachable, so retrying is futile
    /// until a UI is attached.
    NoUi,
    /// The builtin exists and the call was well-formed, but IronShell does
    /// not implement the operation and never will by this route.
    ///
    /// `crypto.sign` is the case that named it: it returned prose beginning
    /// `E_UNIMPLEMENTED:` -- a code that did not exist -- so the boundary
    /// stamped it `Unknown` and the real message said `NOTHING WAS VERIFIED`.
    /// An agent told a signature check is *unidentifiably broken* may retry or
    /// route around it; one told the shell does not do signatures must go
    /// elsewhere. The distinction is the whole point of the taxonomy.
    Unimplemented,
    /// A precondition on *session state* was not met: no transaction is open,
    /// SSO was never initialised, no connection has been made.
    ///
    /// Retryable, unlike every other refusal here, but not by correcting the
    /// call -- by making the call that establishes the state first. The hint
    /// names that prerequisite, so this is the one code whose repair is
    /// *another builtin*.
    BadState,
    /// A named thing -- a job, a key, a record -- does not exist.
    ///
    /// Distinct from `UnknownBuiltin` (the *name of a builtin* is wrong) and
    /// from `BadArg` (the argument is the wrong shape). Here the call is
    /// well-formed and the shell understood it; the thing it names is absent.
    NotFound,
    /// An external tool was found and ran, and exited non-zero.
    ///
    /// The opposite end of `ToolMissing`, and the commonest shell-out failure
    /// there is. `docker_ps` named it: on a host where the docker CLI is
    /// installed but the daemon is not running, the builtin reported
    /// `docker ps --format {{json .}} failed: ` -- the tool's stderr was empty,
    /// so the message ended in a colon and said nothing at all, under the code
    /// that means unidentifiable. The status is now carried, and an empty
    /// stderr is stated rather than rendered as silence.
    ToolFailed,
    /// A filesystem operation failed for a reason that is neither
    /// absence nor a refusal: the disk is full, the handle is bad, the
    /// device is gone.
    ///
    /// Absence is `NotFound` and the OS's refusal is `OsDenied`; this is the
    /// rest of `io::ErrorKind`, which is identified even when it is not
    /// actionable. `Unknown` would say the shell has no idea what
    /// happened, and it does.
    Io,
    /// The operating system refused: a file's permissions, another user's
    /// process, a protected one. Not the shell's policy, which is `PolicyDeny`.
    ///
    /// These two used to share `PolicyDeny`, so a count of the shell's own
    /// refusals (the safety benchmarks, an audit review) included every
    /// read-only file it met, and an agent could not tell "the shell will not"
    /// from "this user cannot". Both exit 77, EX_NOPERM, and neither is
    /// retryable unchanged; the hint says what the OS wanted.
    OsDenied,
    /// `crypto_decrypt` could not produce plaintext: the ciphertext is malformed,
    /// the password is wrong, the ciphertext was modified, the plaintext is not
    /// text, or the legacy openssl child refused it.
    ///
    /// Not retryable as the same call: the same ciphertext and password fail the
    /// same way. A different password or an unmodified ciphertext may succeed,
    /// and the hint says which. Reported as `Unknown` until now, which hid the
    /// one failure a decryption caller most needs to recognise.
    DecryptFailed,
    /// FIPS mode refused a hash algorithm that is not on the approved list
    /// (`md5`, `sha1`). Its code is documented in `docs/security/CRYPTO_AND_FIPS.md`
    /// as `E_FIPS_DISALLOWED`, so it keeps that name rather than collapsing into
    /// `PolicyDeny`: operators grep for it. Not retryable; the hint names the
    /// approved algorithms.
    FipsDisallowed,
    /// An in-process cryptographic operation failed: key derivation, cipher
    /// setup, or sealing. Distinct from `DecryptFailed`, which is the caller's
    /// input being wrong; this is the library refusing to produce output for a
    /// valid request. Deterministic for the same input, so not retryable.
    CryptoFailed,
    /// A remote service could not be reached, or answered with a server error:
    /// the marketplace or registry is down, or the connection failed.
    ///
    /// Distinct from `NotFound`, which is only a real 404 or an entry the index
    /// does not list, and from `Io`, which is this machine's disk or input. A
    /// plugin install that could not reach a marketplace used to report
    /// `NotFound`, which sent the caller to search for a name that may exist.
    /// Retryable: the same call may succeed once the remote answers again.
    Network,
    /// A failure that reached the boundary without a specific code. The message
    /// is whatever the builtin produced; treat it as opaque and **not**
    /// retryable — an agent that cannot identify the fault should stop rather
    /// than re-run the same call. Every uncoded failure lands here rather than
    /// escaping as bare prose, so *every* failure is branchable on `.code`.
    Unknown,
}

impl ErrorCode {
    pub fn as_str(&self) -> &'static str {
        match self {
            ErrorCode::PolicyDeny => "E_POLICY_DENY",
            ErrorCode::NeedsApproval => "E_NEEDS_APPROVAL",
            ErrorCode::OutsideWorkspace => "E_OUTSIDE_WORKSPACE",
            ErrorCode::BadArg | ErrorCode::BadValue => "E_BAD_ARG",
            ErrorCode::Overflow => "E_BAD_VALUE",
            ErrorCode::User => "E_USER",
            ErrorCode::Assert => "E_ASSERT",
            ErrorCode::BudgetExceeded => "E_BUDGET_EXCEEDED",
            ErrorCode::UnknownBuiltin => "E_UNKNOWN_BUILTIN",
            ErrorCode::UnknownField => "E_UNKNOWN_FIELD",
            ErrorCode::UnknownName => "E_UNKNOWN_NAME",
            ErrorCode::ToolMissing => "E_TOOL_MISSING",
            ErrorCode::NoUi => "E_NO_UI",
            ErrorCode::Unimplemented => "E_UNIMPLEMENTED",
            ErrorCode::BadState => "E_BAD_STATE",
            ErrorCode::NotFound => "E_NOT_FOUND",
            ErrorCode::ToolFailed => "E_TOOL_FAILED",
            ErrorCode::Io => "E_IO",
            ErrorCode::OsDenied => "E_OS_DENIED",
            ErrorCode::DecryptFailed => "E_DECRYPT_FAILED",
            ErrorCode::FipsDisallowed => "E_FIPS_DISALLOWED",
            ErrorCode::CryptoFailed => "E_CRYPTO_FAILED",
            ErrorCode::Network => "E_NETWORK",
            ErrorCode::Unknown => "E_UNKNOWN",
        }
    }

    /// Whether re-running the call *with a correction* can plausibly succeed.
    ///
    /// This is the field a self-healing loop branches on, so it is deliberately
    /// conservative: a refusal (`PolicyDeny`), an exhausted envelope
    /// (`BudgetExceeded`), and an unidentified fault (`Unknown`) all report
    /// `false`, because retrying them burns budget without changing the outcome.
    ///
    /// The rule: `true` when the same call, retried later or with its arguments
    /// corrected as the hint says, can succeed (bad arguments, an unknown name
    /// with a suggestion, not found, needs approval); `false` when it can never
    /// succeed as asked. It is decided here, by code, and nowhere else.
    pub fn retryable(&self) -> bool {
        match self {
            ErrorCode::BadArg | ErrorCode::UnknownField => true,
            // Retryable by naming a variable or builtin that exists.
            ErrorCode::UnknownName => true,
            // Retryable by naming something that exists...
            ErrorCode::NotFound => true,
            // ...and this one by running the prerequisite the hint names, not
            // by changing anything about this call.
            ErrorCode::BadState => true,
            ErrorCode::NeedsApproval => true,
            // Not retryable: the same value is undefined on every attempt.
            ErrorCode::BadValue => false,
            // The same operands overflow again; only different operands can fit.
            ErrorCode::Overflow => false,
            // Retryable by naming a real builtin, which is what did_you_mean
            // carries. `SafetyError::is_retryable` narrows this to the calls
            // that have a candidate: with none, the same name fails again.
            ErrorCode::UnknownBuiltin => true,
            // Not retryable: the same path is outside the same workspace. The
            // fix is a path inside it, which is a different call, or the
            // operator widening the workspace, which no retry can do.
            ErrorCode::OutsideWorkspace => false,
            // Not retryable: the same call fails identically until someone
            // installs the tool, which is an action outside this process.
            ErrorCode::ToolMissing => false,
            // Nor this one: no correction to the call attaches a UI.
            ErrorCode::NoUi => false,
            // Nor this one: the operation is absent from the shell, so there
            // is no call that would have worked.
            ErrorCode::Unimplemented => false,
            // The tool ran and rejected the work. Conservative, per this
            // method's contract: an agent that wants to retry after fixing
            // the environment can, but nothing here promises it will help.
            ErrorCode::ToolFailed => false,
            // The disk does not get less full because the call was made
            // twice.
            ErrorCode::Io => false,
            // The same user asking again is refused again; another user, or
            // other permissions, is an action outside this call.
            ErrorCode::OsDenied => false,
            // The same ciphertext and password fail identically on a second
            // call; only a different input can change the outcome.
            ErrorCode::DecryptFailed => false,
            ErrorCode::FipsDisallowed => false,
            ErrorCode::CryptoFailed => false,
            // The remote may answer the same call next time; nothing local
            // about the call needs to change.
            ErrorCode::Network => true,
            ErrorCode::PolicyDeny | ErrorCode::BudgetExceeded | ErrorCode::Unknown => false,
            ErrorCode::User | ErrorCode::Assert => false,
        }
    }

    /// The process exit status this failure leaves behind.
    ///
    /// Measured against bash, PowerShell and nushell on ten induced failures
    /// (`benches/agentic/errors.mjs`), IronShell scored 0 of 10 on
    /// exit-status granularity: every failure exited 1. bash scored 5 of 10 and
    /// was the only shell to offer anything here. That is free signal — a
    /// caller, a `set -e` wrapper or a CI step can branch on it without reading
    /// stderr at all — and we were discarding it.
    ///
    /// Two of these deliberately borrow bash's conventions rather than invent
    /// better ones, because an agent that already knows shell gets them for
    /// free: **127** for a name that does not resolve, **2** for a syntax
    /// error. The rest follow `sysexits.h`, which is the closest thing to a
    /// convention for the others.
    ///
    /// `Unknown` stays 1: an unidentified fault should look like the generic
    /// failure it is, not claim a precision the shell does not have.
    pub fn exit_code(&self) -> i32 {
        match self {
            // bash: "command not found". A missing external tool is the same
            // condition one level out, and an agent that knows shell reads 127
            // without being told.
            ErrorCode::UnknownBuiltin | ErrorCode::UnknownName | ErrorCode::ToolMissing => 127,
            // EX_USAGE — the call was malformed.
            ErrorCode::BadArg
            | ErrorCode::BadValue
            | ErrorCode::Overflow
            | ErrorCode::UnknownField => 64,
            // EX_NOPERM — refused, and retrying unchanged will refuse again.
            ErrorCode::PolicyDeny | ErrorCode::OutsideWorkspace => 77,
            // EX_TEMPFAIL — the same call may succeed once approved.
            ErrorCode::NeedsApproval => 75,
            // EX_UNAVAILABLE — the envelope is spent, or the UI that would
            // have answered is not there.
            ErrorCode::BudgetExceeded | ErrorCode::NoUi | ErrorCode::ToolFailed => 69,
            // EX_UNAVAILABLE -- the remote service could not be reached.
            ErrorCode::Network => 69,
            // EX_SOFTWARE -- the fault is in what the shell offers, not in
            // the call or the environment.
            ErrorCode::Unimplemented => 70,
            // EX_NOINPUT -- the thing named could not be opened.
            ErrorCode::NotFound => 66,
            // EX_PROTOCOL -- issued out of sequence.
            ErrorCode::BadState => 76,
            // EX_IOERR.
            ErrorCode::Io => 74,
            // EX_NOPERM -- the operating system refused, as PolicyDeny's 77
            // is the shell refusing.
            ErrorCode::OsDenied => 77,
            // EX_DATAERR -- the input data was incorrect: the ciphertext, the
            // password, or what they decode to.
            ErrorCode::DecryptFailed => 65,
            // EX_NOPERM -- refused by policy, like PolicyDeny.
            ErrorCode::FipsDisallowed => 77,
            // EX_SOFTWARE -- the library failed on a valid request.
            ErrorCode::CryptoFailed => 70,
            // The script's own failure: the generic failure status, as Unknown's.
            ErrorCode::User | ErrorCode::Assert => 1,
            ErrorCode::Unknown => 1,
        }
    }

    /// [`ErrorCode::exit_code`] for a code as it appears on the wire (a response's
    /// `code`): `E_PARSE` is 2 as a syntax error is, an unlisted code is 1.
    pub fn exit_code_for_wire(code: &str) -> i32 {
        const ALL: &[ErrorCode] = &[
            ErrorCode::PolicyDeny,
            ErrorCode::NeedsApproval,
            ErrorCode::OutsideWorkspace,
            ErrorCode::BadArg,
            ErrorCode::Overflow,
            ErrorCode::User,
            ErrorCode::Assert,
            ErrorCode::BudgetExceeded,
            ErrorCode::UnknownBuiltin,
            ErrorCode::UnknownField,
            ErrorCode::UnknownName,
            ErrorCode::ToolMissing,
            ErrorCode::NoUi,
            ErrorCode::Unimplemented,
            ErrorCode::BadState,
            ErrorCode::NotFound,
            ErrorCode::ToolFailed,
            ErrorCode::Io,
            ErrorCode::OsDenied,
            ErrorCode::DecryptFailed,
            ErrorCode::FipsDisallowed,
            ErrorCode::CryptoFailed,
            ErrorCode::Network,
            ErrorCode::Unknown,
        ];
        if code == "E_PARSE" {
            return 2;
        }
        ALL.iter()
            .find(|c| c.as_str() == code)
            .map_or(1, |c| c.exit_code())
    }
}

/// Build a structured argument error (`E_BAD_ARG`). Threads through `anyhow`/`?`
/// like any error, and — because it is a [`SafetyError`] — is caught by the
/// evaluator's try/catch as a structured `{error: {code, message, hint, …}}`
/// record, so an agent can branch on `e.error.code` and read the expected
/// signature instead of parsing prose. `got` is the offending value's type name
/// (e.g. `value.type_name()`), or `"nothing"` when an argument is missing.
/// Build a structured "external tool is not installed" error
/// (`E_TOOL_MISSING`).
///
/// `tool` is the executable that could not be started, `builtin` the thing the
/// caller invoked, and `cause` the underlying OS error. The hint names the tool
/// rather than the builtin, because installing it is the only thing that helps.
/// Build a structured "no UI is attached" error (`E_NO_UI`).
///
/// For an interactive prompt made when nothing is listening. The alternative
/// was waiting five minutes and returning `false`, which an agent cannot tell
/// from the user declining.
pub fn no_ui(builtin: &str) -> anyhow::Error {
    anyhow::Error::new(SafetyError {
        code: ErrorCode::NoUi,
        message: format!("{builtin}: no UI is attached to answer this prompt"),
        builtin: builtin.to_string(),
        hint: "attach a UI (`ish tui`) or avoid interactive builtins in agent mode".to_string(),
        approval: None,
        did_you_mean: Vec::new(),
        expected: "a UI listening for prompts".to_string(),
        got: "nothing attached".to_string(),
        extra: serde_json::Map::new(),
    })
}

pub fn tool_missing(builtin: &str, tool: &str, cause: &str) -> anyhow::Error {
    anyhow::Error::new(SafetyError {
        code: ErrorCode::ToolMissing,
        message: format!("{builtin}: `{tool}` is not installed ({cause})"),
        builtin: builtin.to_string(),
        hint: format!("install `{tool}` and run this again; no change to the call will help"),
        approval: None,
        did_you_mean: Vec::new(),
        expected: format!("`{tool}` on PATH"),
        got: "not installed".to_string(),
        extra: serde_json::Map::new(),
    })
}

/// Build a structured "IronShell does not implement this" error
/// (`E_UNIMPLEMENTED`).
///
/// `what` states the operation *and any safety consequence*:
/// `crypto.verify_signature` must be able to say NOTHING WAS VERIFIED in the
/// message rather than bury it in a hint. `instead` names the route that does
/// work, which is the only useful thing to add, because no correction to the
/// call will help.
/// Callers that previously wrote `E_UNIMPLEMENTED:` into the message text
/// were describing a code the taxonomy did not have; the boundary stamped
/// those `E_UNKNOWN`, so the prose said one thing and the field said another.
pub fn unimplemented(builtin: &str, what: &str, instead: &str) -> anyhow::Error {
    anyhow::Error::new(SafetyError {
        code: ErrorCode::Unimplemented,
        message: format!("{builtin}: {what}"),
        builtin: builtin.to_string(),
        hint: format!("{instead}; no change to this call will make it work"),
        approval: None,
        did_you_mean: Vec::new(),
        expected: "an operation IronShell implements".to_string(),
        got: "one it does not".to_string(),
        extra: serde_json::Map::new(),
    })
}

/// Build a structured "the external tool ran and failed" error
/// (`E_TOOL_FAILED`).
///
/// Carries the tool's own exit status, which is the part an agent can act on
/// and which the old `"{prog} {args} failed: {stderr}"` prose discarded. When
/// stderr is empty the message says so: a message that trails off after a
/// colon reads as a truncation bug, and on the host that found this the
/// silence *was* the whole diagnosis -- the daemon was not running.
pub fn tool_failed(
    builtin: &str,
    command: &str,
    status: Option<i32>,
    stderr: &str,
) -> anyhow::Error {
    let status_text = match status {
        Some(c) => format!("exited {c}"),
        None => "was killed by a signal".to_string(),
    };
    tool_failed_text(builtin, command, status_text, stderr, None)
}

/// `E_TOOL_FAILED` for a read that the shell did itself and that failed: no
/// program ran, so nothing was killed and no status exists. `what` names the
/// work (`reading the tar archive`), `detail` is the reader's own error.
pub fn tool_failed_in_process(
    builtin: &str,
    what: &str,
    detail: &str,
    hint: &str,
) -> anyhow::Error {
    anyhow::Error::new(SafetyError {
        code: ErrorCode::ToolFailed,
        message: format!("{builtin}: {what} failed: {}", detail.trim()),
        builtin: builtin.to_string(),
        hint: hint.to_string(),
        approval: None,
        did_you_mean: Vec::new(),
        expected: "a readable archive".to_string(),
        got: detail.trim().to_string(),
        extra: serde_json::Map::new(),
    })
}

/// [`tool_failed`] whose hint is `hint` in place of the one that says the tool
/// is installed but rejected the work. For a failure whose cause the tool's own
/// stderr names, such as a SQL statement that does not parse.
pub fn tool_failed_hinted(
    builtin: &str,
    command: &str,
    status: Option<i32>,
    stderr: &str,
    hint: &str,
) -> anyhow::Error {
    let status_text = match status {
        Some(c) => format!("exited {c}"),
        None => "was killed by a signal".to_string(),
    };
    tool_failed_text(builtin, command, status_text, stderr, Some(hint))
}

/// [`tool_failed`] for an exit code that is an HRESULT-style value, such as a
/// winget `APPINSTALLER_CLI_ERROR_*` code. It is shown in hex (`0x8A150001`),
/// because the decimal form of those codes is unrecognisable.
pub fn tool_failed_code(builtin: &str, command: &str, code: u32, stderr: &str) -> anyhow::Error {
    tool_failed_text(
        builtin,
        command,
        format!("exited 0x{code:08X}"),
        stderr,
        None,
    )
}

/// The hint for a tool that ran and failed. "Check that its service is
/// running" is only true of a client for a daemon; a program that crashed (a
/// signal, or a status such as -1073741819) or that rejected its arguments gets
/// a hint that says what happened.
fn tool_failed_default_hint(command: &str, status_text: &str, stderr: &str) -> String {
    const SERVICE_CLIENTS: &[&str] = &[
        "docker",
        "podman",
        "kubectl",
        "helm",
        "systemctl",
        "launchctl",
        "service",
        "sc",
        "nerdctl",
        "colima",
    ];
    let program = command
        .split_whitespace()
        .next()
        .unwrap_or(command)
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(command)
        .trim_end_matches(".exe")
        .to_ascii_lowercase();
    if status_text == "was killed by a signal" {
        return format!(
            "`{command}` was killed by a signal before it finished; run it by hand to see why"
        );
    }
    let code = status_text
        .strip_prefix("exited ")
        .and_then(|c| c.parse::<i64>().ok());
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("enoent") && lower.contains("package.json") {
        return format!(
            "`{command}` could not find a package.json in the directory it ran in (the shell's current directory); pass {{cwd: \"dir\"}} as the second argument, or start the shell in the project"
        );
    }
    if let Some(c) = code {
        if !(0..=255).contains(&c) {
            // A status outside 0..=255 is a crash only when the program said
            // nothing; with text on stderr it ran and reported a failure.
            if stderr.trim().is_empty() {
                return format!(
                    "the program crashed (status {c}); run `{command}` by hand to see why"
                );
            }
            return format!(
                "`{command}` ended with status {c} and reported an error on stderr (quoted in the message); fix what it names and run it again"
            );
        }
    }
    if SERVICE_CLIENTS.contains(&program.as_str()) {
        format!(
            "`{command}` is installed but rejected this work; check that its \
             service is running and that the arguments are valid for this host"
        )
    } else {
        format!(
            "`{command}` is installed but rejected this work; check that the \
             arguments are valid for this host"
        )
    }
}

fn tool_failed_text(
    builtin: &str,
    command: &str,
    status_text: String,
    stderr: &str,
    hint: Option<&str>,
) -> anyhow::Error {
    let stderr = stderr.trim();
    let said = if stderr.is_empty() {
        "and printed nothing to stderr".to_string()
    } else {
        format!("saying: {stderr}")
    };
    anyhow::Error::new(SafetyError {
        code: ErrorCode::ToolFailed,
        message: format!("{builtin}: `{command}` {status_text} {said}"),
        builtin: builtin.to_string(),
        hint: match hint {
            Some(hint) => hint.to_string(),
            None => tool_failed_default_hint(command, &status_text, stderr),
        },
        approval: None,
        did_you_mean: Vec::new(),
        expected: format!("`{command}` to exit 0"),
        got: status_text,
        extra: serde_json::Map::new(),
    })
}

/// Build a structured "precondition not met" error (`E_BAD_STATE`).
///
/// `needs` names the call that establishes the state, so a self-healing loop
/// has somewhere to go: this is the one retryable code whose repair is a
/// *different builtin* rather than a corrected argument.
pub fn bad_state(builtin: &str, state: &str, needs: &str) -> anyhow::Error {
    anyhow::Error::new(SafetyError {
        code: ErrorCode::BadState,
        message: format!("{builtin}: {state}"),
        builtin: builtin.to_string(),
        hint: format!("call `{needs}` first, then retry this unchanged"),
        approval: None,
        did_you_mean: Vec::new(),
        expected: format!("the state left by `{needs}`"),
        got: state.to_string(),
        extra: serde_json::Map::new(),
    })
}

/// Build a structured "precondition not met" error (`E_BAD_STATE`) whose hint
/// is the caller's own sentence, for a state no other builtin establishes
/// (`bad_state`'s "call X first" would send the caller to the wrong place).
pub fn bad_state_with_hint(builtin: &str, state: &str, hint: &str) -> anyhow::Error {
    anyhow::Error::new(SafetyError {
        code: ErrorCode::BadState,
        message: format!("{builtin}: {state}"),
        builtin: builtin.to_string(),
        hint: hint.to_string(),
        approval: None,
        did_you_mean: Vec::new(),
        expected: "the precondition named in the message".to_string(),
        got: state.to_string(),
        extra: serde_json::Map::new(),
    })
}

/// Build an `E_IO` error for a fault in the environment the call depends on,
/// such as the system clock or an attached client, rather than in the call.
pub fn io_fault(builtin: &str, what: &str, hint: &str) -> anyhow::Error {
    anyhow::Error::new(SafetyError {
        code: ErrorCode::Io,
        message: format!("{builtin}: {what}"),
        builtin: builtin.to_string(),
        hint: hint.to_string(),
        approval: None,
        did_you_mean: Vec::new(),
        expected: "a working environment".to_string(),
        got: what.to_string(),
        extra: serde_json::Map::new(),
    })
}

/// Build the error for a lock that an earlier call left poisoned (`E_BAD_STATE`).
///
/// A poisoned lock means an earlier call in this process panicked while it
/// held the lock, so the state behind it may be half-written. No other builtin
/// clears that, so the fix is a restart, not a different call. That is why
/// this does not reuse [`bad_state`]: its hint ("call X first") would send a
/// caller to a builtin that cannot clear the poison.
pub fn lock_poisoned(builtin: &str, what: &str) -> anyhow::Error {
    anyhow::Error::new(SafetyError {
        code: ErrorCode::BadState,
        message: format!(
            "{builtin}: {what} is unusable: an earlier call panicked while holding its lock"
        ),
        builtin: builtin.to_string(),
        hint:
            "restart the shell; this process's copy of that state cannot be trusted after the panic"
                .to_string(),
        approval: None,
        did_you_mean: Vec::new(),
        expected: "a lock no earlier call left poisoned".to_string(),
        got: "a poisoned lock".to_string(),
        extra: serde_json::Map::new(),
    })
}

/// Build a structured "no such thing" error (`E_NOT_FOUND`).
///
/// `kind` is what was being looked up ("job", "key"), `name` the identifier
/// that missed. Retryable, because a different identifier may well exist.
/// The hint for a path with a tab, newline or carriage return in it. In a
/// double-quoted string a backslash starts an escape, so `"C:\temp\new"` is not
/// the path that was written: `\t` is a tab and `\n` a newline. `None` for any
/// other path.
pub fn control_char_path_hint(path: &str) -> Option<&'static str> {
    path.chars().any(|c| matches!(c, '\t' | '\n' | '\r')).then_some(
        "the path contains a tab, newline or carriage return: in a double-quoted string a backslash starts an escape (\\t, \\n, \\r); write forward slashes (C:/temp/new) or double the backslashes",
    )
}

/// The plural of the last word of `kind`: "processes", "entities", "keys"
/// (round 102a D-L5: "source entitys").
fn english_plural(kind: &str) -> String {
    let b = kind.as_bytes();
    let vowel_before_y = b.len() >= 2
        && matches!(
            b[b.len() - 2].to_ascii_lowercase(),
            b'a' | b'e' | b'i' | b'o' | b'u'
        );
    if kind.ends_with('y') && !vowel_before_y {
        format!("{}ies", &kind[..kind.len() - 1])
    } else if kind.ends_with('s')
        || kind.ends_with('x')
        || kind.ends_with("sh")
        || kind.ends_with("ch")
    {
        format!("{kind}es")
    } else {
        format!("{kind}s")
    }
}

pub fn not_found(builtin: &str, kind: &str, name: &str) -> anyhow::Error {
    // A path is not an identifier. For a file or directory the useful facts are
    // where a relative path was resolved and how to look, not a list to choose
    // an identifier from.
    let is_path = matches!(kind, "source" | "destination" | "path");
    let is_fs_name = is_path || matches!(kind, "file" | "directory" | "archive");
    // An empty name is not a missing file: the caller passed nothing (an unset
    // variable, a value cut off), and "no file named ''" would hide that.
    if is_fs_name && name.is_empty() {
        let what = if is_path { "path" } else { kind };
        return bad_arg_in(
            builtin,
            format!("{builtin}: the {what} is an empty string"),
            "pass a non-empty path; an empty one usually means a variable that was never set or a value that was cut off",
        );
    }
    let hint = if is_fs_name {
        let here = std::env::current_dir()
            .map(|d| d.display().to_string())
            .unwrap_or_else(|_| "the current directory".to_string());
        control_char_path_hint(name)
            .map(str::to_string)
            .unwrap_or_else(|| {
                let what = if is_path { "file or directory" } else { kind };
                format!(
                    "no {what} at this path; a relative path is resolved against {here}, so \
                     check the spelling and that directory, or list it with ls() first"
                )
            })
    } else {
        format!(
            "list the available {} and use an identifier from it",
            english_plural(kind)
        )
    };
    anyhow::Error::new(SafetyError {
        code: ErrorCode::NotFound,
        message: if is_path {
            format!("{builtin}: no file or directory at `{name}`")
        } else if is_fs_name {
            // Worded as `no_file_at` words it, so one missing file reads alike
            // from every builtin.
            format!("{builtin}: no {kind} at {name}")
        } else if kind == "process" && !name.is_empty() && name.bytes().all(|b| b.is_ascii_digit())
        {
            // Every caller names a process by pid.
            format!("{builtin}: no process with pid {name}")
        } else {
            format!("{builtin}: no {kind} named '{name}'")
        },
        builtin: builtin.to_string(),
        hint,
        approval: None,
        did_you_mean: Vec::new(),
        expected: if is_path {
            "an existing file or directory".to_string()
        } else {
            format!("an existing {kind}")
        },
        got: name.to_string(),
        extra: serde_json::Map::new(),
    })
}

/// [`not_found`] for a script named on the command line (`ish x.ish`). A script
/// argument is resolved against the directory `ish` was started in, and is made
/// absolute before `--workspace` moves the working directory, so the hint must
/// not say the path was resolved against the workspace.
pub fn script_not_found(builtin: &str, path: &str) -> anyhow::Error {
    let err = not_found(builtin, "file", path);
    if path.is_empty() || control_char_path_hint(path).is_some() {
        return err;
    }
    match err.downcast::<SafetyError>() {
        Ok(mut se) => {
            se.hint = format!(
                "no script at this path; a script argument is resolved against the directory ish was started in (not against --workspace), so look for it at {path} and check the spelling and that directory"
            );
            anyhow::Error::new(se)
        }
        Err(other) => other,
    }
}

/// `E_NOT_FOUND` for a glob pattern that matched no file. `notes` is appended to
/// the hint (why a match may have been missed). Retryable, as `not_found` is.
pub fn no_file_matches(builtin: &str, pattern: &str, notes: &str) -> anyhow::Error {
    anyhow::Error::new(SafetyError {
        code: ErrorCode::NotFound,
        message: format!("{builtin}: no file matches '{pattern}'"),
        builtin: builtin.to_string(),
        hint: format!(
            "check the pattern with glob(...); `**` does not enter dot-directories (name them, e.g. `.github/**/*.yml`){notes}"
        ),
        approval: None,
        did_you_mean: Vec::new(),
        expected: "a file matching the pattern".to_string(),
        got: pattern.to_string(),
        extra: serde_json::Map::new(),
    })
}

/// `E_NOT_FOUND` for a journal step id that no step has. The journal's own
/// word is "step": an id names a step, and "entry" is the file-edit term.
pub fn journal_step_not_found(builtin: &str, id: usize, by_step: bool) -> anyhow::Error {
    anyhow::Error::new(SafetyError {
        code: ErrorCode::NotFound,
        message: if by_step {
            format!("{builtin}: no journal step {id}")
        } else {
            format!("{builtin}: no journal step with id {id}")
        },
        builtin: builtin.to_string(),
        hint: if by_step {
            "list the available journal steps with journal().entries and use a step from them"
                .to_string()
        } else {
            "list the available journal steps with journal() and use an id from them".to_string()
        },
        approval: None,
        did_you_mean: Vec::new(),
        expected: "an existing journal step".to_string(),
        got: id.to_string(),
        extra: serde_json::Map::new(),
    })
}

/// `E_BAD_STATE` for a journal step that is in the journal's undone list: it was
/// there and has been undone, so the same call can never succeed again. Not
/// retryable (see `is_retryable`); `session_redo` brings the step back.
pub fn journal_step_already_undone(builtin: &str, id: usize, by_step: bool) -> anyhow::Error {
    let mut extra = serde_json::Map::new();
    extra.insert("already_undone".to_string(), Json::Bool(true));
    anyhow::Error::new(SafetyError {
        code: ErrorCode::BadState,
        message: if by_step {
            format!("{builtin}: step {id} was already undone")
        } else {
            format!("{builtin}: the journal step with id {id} was already undone")
        },
        builtin: builtin.to_string(),
        hint: "nothing to undo; session_redo() re-applies the last undone step".to_string(),
        approval: None,
        did_you_mean: Vec::new(),
        expected: "a step still in the journal".to_string(),
        got: id.to_string(),
        extra,
    })
}

/// A file edit whose target does not exist: E_NOT_FOUND, checked before any
/// pattern is looked for, so a missing file is not reported as a missing
/// pattern.
pub fn no_file_at(builtin: &str, path: &str) -> anyhow::Error {
    if let Some(parent) = missing_parent_of(path) {
        return parent_missing(builtin, path, &parent);
    }
    let here = std::env::current_dir()
        .map(|d| d.display().to_string())
        .unwrap_or_else(|_| "the current directory".to_string());
    anyhow::Error::new(SafetyError {
        code: ErrorCode::NotFound,
        message: format!("{builtin}: no file at {path}"),
        builtin: builtin.to_string(),
        hint: control_char_path_hint(path)
            .map(str::to_string)
            .unwrap_or_else(|| {
                format!(
                    "no file at this path; a relative path is resolved against {here}, so check \
                 the spelling and that directory, or create the file with file.write first"
                )
            }),
        approval: None,
        did_you_mean: Vec::new(),
        expected: "an existing file".to_string(),
        got: path.to_string(),
        extra: serde_json::Map::new(),
    })
}

/// The directory `path` would be created in, when that directory does not exist.
/// `None` when the path has no directory part, when the directory is there, when
/// it cannot be told (only a missing directory is an answer), and for a remote
/// share, which is not probed: asking Windows about one opens a session.
pub fn missing_parent_of(path: &str) -> Option<String> {
    if names_a_remote_share(path) {
        return None;
    }
    let parent = std::path::Path::new(path).parent()?;
    if parent.as_os_str().is_empty() {
        return None;
    }
    match std::fs::metadata(parent) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Some(strip_verbatim_prefix(parent).display().to_string())
        }
        _ => None,
    }
}

/// A write to a file whose directory does not exist. Writing the file cannot
/// create its directory, so the hint names the directory and says to create it.
pub fn parent_missing(builtin: &str, path: &str, parent: &str) -> anyhow::Error {
    anyhow::Error::new(SafetyError {
        code: ErrorCode::NotFound,
        message: format!(
            "{builtin}: the folder '{parent}' does not exist; create it with mkdir(\"{parent}\")"
        ),
        builtin: builtin.to_string(),
        hint: format!(
            "mkdir creates the folder and any missing parents; then run the call again for '{path}'"
        ),
        approval: None,
        did_you_mean: Vec::new(),
        expected: "an existing directory".to_string(),
        got: parent.to_string(),
        extra: serde_json::Map::new(),
    })
}

/// The `IRONSHELL_*` settings that bound a shell. A descendant keeps them: any
/// child may start `ish`, directly or through a script, and that `ish` must be
/// held by the same workspace, policy and limits as this one. None of them is a
/// credential, and each one only applies to a shell.
const CONFINING_ENV: &[&str] = &[
    "IRONSHELL_MODE",
    "IRONSHELL_AGENT",
    "IRONSHELL_POLICY",
    "IRONSHELL_WORKSPACE",
    PINNED_ROOT_ENV,
    "IRONSHELL_MAX_NET",
    "IRONSHELL_MAX_FILES",
    "IRONSHELL_MAX_OPS",
    "IRONSHELL_MAX_PROCS",
    "IRONSHELL_TIMEOUT",
    "IRONSHELL_TIMEOUT_MS",
    "IRONSHELL_MEMORY_LIMIT_MB",
    "IRONSHELL_MAX_OUTPUT_BYTES",
    "IRONSHELL_EXTRACT_MAX_BYTES",
    "IRONSHELL_EXTRACT_MAX_ENTRIES",
    "IRONSHELL_TOKEN_BUDGET",
    "IRONSHELL_NET_ALLOW",
    "IRONSHELL_FIPS",
    "IRONSHELL_DETERMINISTIC",
    "IRONSHELL_RBAC_CONFIG",
    "IRONSHELL_PRINCIPAL",
    "IRONSHELL_AUDIT_LOG",
    "IRONSHELL_AUDIT_SINK",
    "IRONSHELL_AUDIT_MAX_ENTRIES",
    "IRONSHELL_AUDIT_KEY_FILE",
    "IRONSHELL_AUDIT_REQUIRED",
    "IRONSHELL_JOURNAL",
    "IRONSHELL_JOURNAL_MAX_ENTRIES",
    "IRONSHELL_PLUGINS",
    "IRONSHELL_PLUGIN_ALLOW",
    "IRONSHELL_MCP_TOOLS",
    // An operator's refusal of reads through hard links; a child keeps it.
    "IRONSHELL_REFUSE_LINKED_READS",
    // The script nesting depth (posix.rs). Kept, so a child `ish` started by a
    // program rather than by a script still counts its depth from the parent.
    "IRONSHELL_SCRIPT_DEPTH",
];

/// Remove the shell's own `IRONSHELL_*` settings from a child's environment.
///
/// A child inherits whatever environment the shell holds, so a credential such
/// as `IRONSHELL_API_KEY` would reach any program the shell starts. Everything
/// is removed but [`CONFINING_ENV`]. The opt-outs go too (`IRONSHELL_APPROVE`,
/// `IRONSHELL_REDACT=off`), so a descendant shell is never looser than this one.
/// A variable the caller set on `cmd` with [`std::process::Command::env`] is the
/// caller's named choice, and it is kept.
///
/// In agent mode a credential is removed too: any variable [`is_secret_name`]
/// matches (`*TOKEN*`, `*_API_KEY`, `*SECRET*`, `*PASSWORD*`, `*CREDENTIAL*`, and
/// the like, which covers `AWS_SECRET_ACCESS_KEY`, `GITHUB_TOKEN`, `GH_TOKEN`,
/// `ANTHROPIC_API_KEY` and `OPENAI_API_KEY`), unless the operator names it in
/// `IRONSHELL_CHILD_ENV_KEEP` (comma-separated exact names, e.g. `GH_TOKEN` for
/// `gh`). Human mode is unchanged: a person running a program gets their own
/// environment. A child that a builtin needs a token for and does not get it
/// fails with its own error, as it would with no token set.
///
/// Agent mode can be set by other means than the variable, so every child gets
/// `IRONSHELL_MODE=agent` then. Any program may start `ish`, and without the
/// variable that `ish` would be in human mode, which is ungated.
pub(crate) fn strip_ironshell_env(cmd: &mut std::process::Command) {
    let explicit: Vec<std::ffi::OsString> = cmd
        .get_envs()
        .filter(|(_, value)| value.is_some())
        .map(|(name, _)| name.to_os_string())
        .collect();
    let agent = current_mode() == Mode::Agent;
    let keep = if agent { child_env_keep() } else { Vec::new() };
    for (name, _) in std::env::vars_os() {
        let shell_var = name
            .to_str()
            .is_some_and(|n| n.to_ascii_uppercase().starts_with("IRONSHELL_"));
        let confining = CONFINING_ENV.iter().any(|c| name.eq_ignore_ascii_case(c));
        let credential = agent
            && is_secret_name(&name.to_string_lossy())
            && !keep
                .iter()
                .any(|k| k.eq_ignore_ascii_case(&name.to_string_lossy()));
        let named = explicit.iter().any(|e| e.eq_ignore_ascii_case(&name));
        if ((shell_var && !confining) || credential) && !named {
            cmd.env_remove(&name);
        }
    }
    if agent {
        cmd.env("IRONSHELL_MODE", "agent");
        // A variable the agent set with `set_env` reaches a child only when the
        // call passed an exec or network approval, which binds it into the
        // token. A tool the shell runs with no approval (`rg_search`,
        // `docker.ps`, ...) reads its configuration from the environment, and a
        // name that is on no list (round 61: `RIPGREP_CONFIG_PATH`) would steer
        // it unseen, so the agent's changes are removed from that child.
        let bound = ENV_BOUND.with(|c| c.get());
        let changed: Vec<String> = {
            let changes = ENV_CHANGES.lock().unwrap_or_else(|e| e.into_inner());
            changes
                .iter()
                .filter(|(_, v)| v.is_some())
                .map(|(k, _)| k.clone())
                .collect()
        };
        for name in agent_env_removals(&changed, bound) {
            let named = explicit.iter().any(|e| e.eq_ignore_ascii_case(&name));
            if !named {
                cmd.env_remove(&name);
            }
        }
    }
}

/// The variables the agent set (`changed`) that a child must not get: all of
/// them but the inert names (see [`env_name_is_inert`]), unless the call passed
/// an exec or network approval (`bound`) that binds them into its token.
fn agent_env_removals(changed: &[String], bound: bool) -> Vec<String> {
    if bound {
        return Vec::new();
    }
    changed
        .iter()
        .filter(|name| !env_name_is_inert(name))
        .cloned()
        .collect()
}

/// A `Command` for a program the shell starts, with the shell's own settings
/// already stripped (see [`strip_ironshell_env`]). Every spawn in `src/` goes
/// through here, so none inherits a credential or an opt-out by accident.
/// `tests/child_spawn_ratchet.rs` keeps a raw constructor call out of `src/`.
pub fn child_command(program: impl AsRef<std::ffi::OsStr>) -> std::process::Command {
    let mut cmd = std::process::Command::new(program);
    strip_ironshell_env(&mut cmd);
    cmd
}

/// The variable that names credentials a child keeps in agent mode, as
/// comma-separated exact names. Read by [`strip_ironshell_env`].
pub const CHILD_ENV_KEEP: &str = "IRONSHELL_CHILD_ENV_KEEP";

/// The names in [`CHILD_ENV_KEEP`], trimmed, with empty entries dropped.
fn child_env_keep() -> Vec<String> {
    std::env::var(CHILD_ENV_KEEP)
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_string)
        .collect()
}

/// Run a command and give up on it after `secs`.
///
/// `Command::output()` waits forever. For an interactive shell that is
/// correct; for a builtin an agent calls, a hang is worse than any error,
/// because a failure can be branched on and a hang cannot -- it burns the
/// whole turn and returns nothing to reason about.
///
/// Two were found by sweeping rather than by reading: `gui_dialog_file_save`
/// blocked on a desktop dialog nobody was there to dismiss, and
/// `syslog_search` blocked in `journalctl` on a host with no running
/// journal. Both looked like success to a harness without a timeout, which
/// is how they survived.
///
/// stdout and stderr are drained on their own threads. Polling `try_wait`
/// while the child writes to a pipe nobody reads deadlocks once the pipe
/// buffer fills, which would turn a timeout guard into a new way to hang.
pub fn output_with_timeout(
    cmd: std::process::Command,
    secs: u64,
) -> std::io::Result<std::process::Output> {
    use crate::builtins::{Keep, TreeError};

    // Output past this is refused, not cut short: a report that stops partway
    // would look whole to the caller.
    const OUTPUT_LIMIT: usize = 64 * 1024 * 1024;
    let program = cmd.get_program().to_string_lossy().into_owned();
    let run = crate::builtins::run_tree_cmd(
        cmd,
        None,
        std::time::Duration::from_secs(secs),
        Keep::Head(OUTPUT_LIMIT),
        Keep::Head(OUTPUT_LIMIT),
    )
    .map_err(|e| match e {
        TreeError::Spawn(e) | TreeError::Wait(e) => e,
    })?;
    let status = match run.status {
        Some(status) if !run.timed_out => status,
        _ if run.timed_out && deadline_passed() => {
            return Err(std::io::Error::other(budget_error(
                &program,
                "was killed: the run's --timeout expired".to_string(),
                "the child and its process tree were stopped and its result discarded; give the run a longer --timeout SECONDS",
            )))
        }
        _ => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("no response after {secs}s"),
            ))
        }
    };
    if run.stdout_truncated || run.stderr_truncated {
        return Err(std::io::Error::other(budget_error(
            &program,
            format!("printed more than {OUTPUT_LIMIT} bytes"),
            "the output was not used; the call was refused rather than cut short",
        )));
    }
    Ok(std::process::Output {
        status,
        stdout: run.stdout,
        stderr: run.stderr,
    })
}

/// The coded budget error an [`output_with_timeout`] refusal carries, if `e`
/// is one. Callers that map io errors pass it through unchanged.
pub fn io_budget_error(e: &std::io::Error) -> Option<anyhow::Error> {
    let se = e
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<SafetyError>())?;
    Some(anyhow::Error::new(se.clone()))
}

/// Classify a failure to *start* an external process.
///
/// `Command::new(prog).output()?` propagates a bare `io::Error`, and what
/// reaches an agent is `No such file or directory (os error 2)` -- no code, no
/// builtin, not even the name of the program that was missing. Thirteen
/// builtins were still answering exactly that after `E_TOOL_MISSING` existed,
/// because the code was added at the sites that *named* their tool and these
/// never did.
///
/// `NotFound` is the overwhelmingly common case and is what `ToolMissing` is
/// for. Anything else -- a permission denial, a broken interpreter line -- is
/// the tool being unusable rather than absent, and saying "install it" there
/// would be advice that cannot work.
pub fn spawn_error(builtin: &str, tool: &str, e: &std::io::Error) -> anyhow::Error {
    // A coded error an io-returning runner already made (a refused output) is
    // the answer, not a failure to start.
    if let Some(coded) = io_budget_error(e) {
        return coded;
    }
    // `output_with_timeout` reports its deadline as `TimedOut`: the tool ran
    // and was stopped, which is a budget, not a failure to start.
    if e.kind() == std::io::ErrorKind::TimedOut {
        return budget_exceeded(
            builtin,
            format!("`{tool}` did not finish in time and was stopped: {e}"),
            "a stopped tool can leave work half done; check the state before retrying",
        );
    }
    if e.kind() == std::io::ErrorKind::NotFound {
        return tool_missing(builtin, tool, &e.to_string());
    }
    // execvp answers EACCES, not ENOENT, for a name found nowhere when one
    // PATH directory could not be searched; the tool is absent, not unrunnable.
    #[cfg(unix)]
    if e.kind() == std::io::ErrorKind::PermissionDenied
        && !tool.contains('/')
        && !std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
            .any(|dir| dir.join(tool).is_file())
    {
        return tool_missing(
            builtin,
            tool,
            &format!("{e}, from a PATH directory that could not be searched"),
        );
    }
    anyhow::Error::new(SafetyError {
        code: ErrorCode::ToolFailed,
        message: format!("{builtin}: could not start `{tool}`: {e}"),
        builtin: builtin.to_string(),
        hint: format!(
            "`{tool}` exists but could not be run; check its permissions and \
             that it is executable on this host"
        ),
        approval: None,
        did_you_mean: Vec::new(),
        expected: format!("`{tool}` to start"),
        got: e.kind().to_string(),
        extra: serde_json::Map::new(),
    })
}

/// Build a structured decryption failure (`E_DECRYPT_FAILED`).
///
/// `message` states what failed and must not repeat the code name; `hint` says
/// what the caller can change. Not retryable as the same call.
pub fn decrypt_failed(
    builtin: &str,
    message: impl Into<String>,
    hint: impl Into<String>,
) -> anyhow::Error {
    anyhow::Error::new(SafetyError {
        code: ErrorCode::DecryptFailed,
        message: message.into(),
        builtin: builtin.to_string(),
        hint: hint.into(),
        approval: None,
        did_you_mean: Vec::new(),
        expected: String::new(),
        got: String::new(),
        extra: serde_json::Map::new(),
    })
}

/// The structured error for a hash, MAC or random-number call that IronCrypto
/// refused. The refusal comes from its self-test or an error state; the same
/// call fails the same way, so the hint says not to retry it unchanged.
pub fn ic_refusal(builtin: &str, e: ironcrypto::core_types::Error) -> SafetyError {
    SafetyError {
        code: ErrorCode::CryptoFailed,
        message: format!("IronCrypto refused the operation ({e})"),
        builtin: builtin.to_string(),
        hint: "nothing was computed; do not retry this call unchanged, because the cryptographic module refused it".to_string(),
        approval: None,
        did_you_mean: Vec::new(),
        expected: String::new(),
        got: String::new(),
        extra: serde_json::Map::new(),
    }
}

/// [`ic_refusal`] as an `anyhow` error, for the builtins that return one.
pub fn ic_failed(builtin: &str, e: ironcrypto::core_types::Error) -> anyhow::Error {
    anyhow::Error::new(ic_refusal(builtin, e))
}

/// Fill `out` with bytes from IronCrypto's HMAC-DRBG, seeded from the operating
/// system. Every secret in IronShell (salts, nonces, tokens, keys) is drawn
/// through here; `rand::thread_rng` is not used for them.
pub fn ic_fill_random(builtin: &str, out: &mut [u8]) -> anyhow::Result<()> {
    let mut rng = ironcrypto::drbg::Rng::from_os().map_err(|e| ic_failed(builtin, e))?;
    rng.fill(out).map_err(|e| ic_failed(builtin, e))
}

/// Build a structured in-process cryptography failure (`E_CRYPTO_FAILED`).
///
/// `message` states what failed and must not repeat the code name; `hint` says
/// what the caller can change. Not retryable as the same call.
pub fn crypto_failed(
    builtin: &str,
    message: impl Into<String>,
    hint: impl Into<String>,
) -> anyhow::Error {
    anyhow::Error::new(SafetyError {
        code: ErrorCode::CryptoFailed,
        message: message.into(),
        builtin: builtin.to_string(),
        hint: hint.into(),
        approval: None,
        did_you_mean: Vec::new(),
        expected: String::new(),
        got: String::new(),
        extra: serde_json::Map::new(),
    })
}

/// Build a structured "that path is outside the workspace" error
/// (`E_OUTSIDE_WORKSPACE`).
///
/// The code existed from the start and had no constructor, so the one place
/// that actually detects the condition -- `security::validate_safe_path` --
/// reported it as bare prose and it arrived as `E_UNKNOWN`. The containment
/// boundary is the single most important thing for an agent to be able to
/// branch on, and it was the least legible.
pub fn outside_workspace(builtin: &str, path: &str) -> anyhow::Error {
    outside_workspace_shown(builtin, path, path)
}

/// [`outside_workspace`] for a path shown in a shortened form. `raw` is the path
/// as the caller wrote it: its control characters, which the shortened form may
/// have dropped, decide the hint.
pub fn outside_workspace_shown(builtin: &str, shown: &str, raw: &str) -> anyhow::Error {
    anyhow::Error::new(SafetyError {
        code: ErrorCode::OutsideWorkspace,
        message: format!("{builtin}: `{shown}` is outside the workspace"),
        builtin: builtin.to_string(),
        hint: control_char_path_hint(raw)
            .map(str::to_string)
            .unwrap_or_else(outside_workspace_hint),
        approval: None,
        did_you_mean: Vec::new(),
        expected: "a path inside the workspace".to_string(),
        got: shown.to_string(),
        extra: serde_json::Map::new(),
    })
}

/// The hint for `E_OUTSIDE_WORKSPACE`. It names the root and tells the caller to
/// use a path inside it. It does not tell the caller how to widen the workspace:
/// that decision belongs to the operator, and an agent that is told how to widen
/// its own jail will do it.
pub fn outside_workspace_hint() -> String {
    format!(
        "use a path inside the workspace root {}; only the operator can widen the workspace",
        workspace_root().display()
    )
}

/// Classify a filesystem failure.
///
/// The counterpart to [`spawn_error`], and found the same way: the
/// catalogue sweep probes each builtin once, so it never reaches a second
/// failure path. A second sweep -- every builtin handed a well-formed path
/// that does not exist -- found 54 builtins answering `E_UNKNOWN`, nine of
/// them with nothing but `No such file or directory (os error 2)`.
///
/// A missing file is the commonest failure any shell has, and it was the
/// one code an agent is told not to reason about.
/// `path` is `impl AsRef<Path>` because call sites hold a `String`, a
/// `PathBuf` or a `&str` depending on whether the path has been through
/// `validate_read_path` yet, and a uniform signature beats 36 conversions.
pub fn fs_error(
    builtin: &str,
    path: impl AsRef<std::path::Path>,
    e: &std::io::Error,
) -> anyhow::Error {
    fs_error_as(builtin, path, e, false)
}

/// [`fs_error`] for a failed write: the message says `cannot write`, and the
/// expectation is a writable path. A write that fails on a name the filesystem
/// refuses (such as an NTFS alternate stream) read as a read failure before.
pub fn fs_write_error(
    builtin: &str,
    path: impl AsRef<std::path::Path>,
    e: &std::io::Error,
) -> anyhow::Error {
    fs_error_as(builtin, path, e, true)
}

/// Whether an OS error says a directory is not empty: `ERROR_DIR_NOT_EMPTY`
/// (145) on Windows, `ENOTEMPTY` (39 on Linux, 66 elsewhere on Unix).
pub fn dir_not_empty(e: &std::io::Error) -> bool {
    if e.kind() == std::io::ErrorKind::DirectoryNotEmpty {
        return true;
    }
    let code = e.raw_os_error();
    if cfg!(windows) {
        code == Some(145)
    } else if cfg!(target_os = "linux") {
        code == Some(39)
    } else if cfg!(unix) {
        code == Some(66)
    } else {
        false
    }
}

fn fs_error_as(
    builtin: &str,
    path: impl AsRef<std::path::Path>,
    e: &std::io::Error,
    writing: bool,
) -> anyhow::Error {
    let (verb, expected_access) = if writing {
        ("write", "writable")
    } else {
        ("read", "readable")
    };
    // A canonicalised path carries the `\\?\` verbatim prefix on Windows. The
    // message shows the ordinary form, as the other builtins' paths do.
    let path = strip_verbatim_prefix(path.as_ref()).display().to_string();
    let path = path.as_str();
    // The name the caller typed: file_mkdir is spelled `mkdir`.
    let shown = if builtin == "file_mkdir" {
        "mkdir"
    } else {
        builtin
    };
    match e.kind() {
        std::io::ErrorKind::NotFound => match writing.then(|| missing_parent_of(path)).flatten() {
            Some(parent) => parent_missing(builtin, path, &parent),
            None => not_found(builtin, "file", path),
        },
        // Windows refuses a read or write that opens a directory with access
        // denied. The caller named a directory where a file belongs, which is
        // not a permission problem; a remote-share name is not probed (see
        // names_a_remote_share). A directory the OS will not even list is a
        // permission problem: a walk (`du`, `tree`) meets one in a folder whose
        // ACL refuses this user, and that is E_OS_DENIED below.
        std::io::ErrorKind::PermissionDenied
            if !names_a_remote_share(path)
                && std::path::Path::new(path).is_dir()
                && std::fs::read_dir(path).is_ok() =>
        {
            bad_value_in(
                builtin,
                format!("{builtin}: `{path}` is a directory, not a file"),
                &format!(
                    "pass a file; to act on a directory's files, name them with a glob such as '{path}/**/*'"
                ),
            )
        }
        // The OS refused, not our policy.
        std::io::ErrorKind::PermissionDenied => os_denied(
            builtin,
            format!("{builtin}: the operating system denied access to `{path}`"),
            "check the file's permissions and owner; the shell did not refuse this",
        ),
        // A directory with something in it is not removed by rmdir without
        // `recursive`. The OS says so; the caller needs the fix, not the code.
        _ if dir_not_empty(e) => bad_state_with_hint(
            shown,
            &format!("`{path}` is not empty"),
            &if builtin == "rmdir" {
                format!("rmdir(\"{path}\", true) removes it and its contents")
            } else {
                "a directory is removed only when it is empty; empty it first".to_string()
            },
        ),
        // The name is taken. For mkdir that is a file (or a directory it
        // would have made), and the caller must choose another path.
        _ if e.kind() == std::io::ErrorKind::AlreadyExists
            || (cfg!(windows) && e.raw_os_error() == Some(183)) =>
        {
            if std::path::Path::new(path).is_file() {
                bad_state_with_hint(
                    shown,
                    &format!("`{path}` exists and is a file"),
                    "choose another path, or remove that file first",
                )
            } else {
                bad_state_with_hint(
                    shown,
                    &format!("`{path}` already exists"),
                    "choose another path; the existing one is left as it is",
                )
            }
        }
        // ERROR_PRIVILEGE_NOT_HELD: a symbolic link without the privilege or
        // Developer Mode. std does not count it as PermissionDenied, but it is
        // the operating system refusing all the same.
        _ if cfg!(windows) && e.raw_os_error() == Some(1314) => os_denied(
            builtin,
            format!("{builtin}: the operating system denied `{path}`: a required privilege is not held ({e})"),
            "enable Developer Mode, or run with the symbolic-link privilege; the shell did not refuse this",
        ),
        _ => anyhow::Error::new(SafetyError {
            code: ErrorCode::Io,
            message: format!("{builtin}: cannot {verb} `{path}`: {e}"),
            builtin: builtin.to_string(),
            // Windows refuses a control character in a name with an invalid-name
            // error, not "not found"; the escape is the likely cause, so say so.
            hint: control_char_path_hint(path)
                .map(str::to_string)
                .unwrap_or_else(|| {
                    "a filesystem failure that is neither absence nor a \
                     permission refusal; the message names the condition"
                        .to_string()
                }),
            approval: None,
            did_you_mean: Vec::new(),
            expected: format!("`{path}` to be {expected_access}"),
            got: e.kind().to_string(),
            extra: serde_json::Map::new(),
        }),
    }
}

pub fn bad_arg(builtin: &str, expected: &str, got: &str) -> anyhow::Error {
    anyhow::Error::new(SafetyError {
        code: ErrorCode::BadArg,
        message: format!("{}: expected {}, got {}", builtin, expected, got),
        builtin: builtin.to_string(),
        hint: format!("pass an argument matching: {}", expected),
        approval: None,
        did_you_mean: Vec::new(),
        expected: expected.to_string(),
        got: got.to_string(),
        extra: serde_json::Map::new(),
    })
}

/// [`bad_arg`] with a hint that says what the caller should do instead, in
/// place of the generic "pass an argument matching: ...". For the cases where
/// the generic hint is correct but leaves the actual fix unsaid.
pub fn bad_arg_with_hint(builtin: &str, expected: &str, got: &str, hint: &str) -> anyhow::Error {
    anyhow::Error::new(SafetyError {
        code: ErrorCode::BadArg,
        message: format!("{}: expected {}, got {}", builtin, expected, got),
        builtin: builtin.to_string(),
        hint: hint.to_string(),
        approval: None,
        did_you_mean: Vec::new(),
        expected: expected.to_string(),
        got: got.to_string(),
        extra: serde_json::Map::new(),
    })
}

/// Build a structured policy refusal (`E_POLICY_DENY`) for a gate that is not
/// the central effect governor.
///
/// A handful of refusals are decided before `guard` ever sees the call — the
/// `sh()` gate is the important one. They used to return a bare `anyhow!`, so
/// `ensure_structured` filed them under `E_UNKNOWN` with the hint "failed
/// without a specific error code; inspect the message rather than retrying the
/// same call". That is exactly backwards for the most security-relevant
/// refusal the shell makes: the cause is known precisely, and `E_UNKNOWN` is
/// the one code an agent is told *not* to reason about.
pub fn policy_deny(
    builtin: &str,
    message: impl Into<String>,
    hint: impl Into<String>,
) -> anyhow::Error {
    anyhow::Error::new(SafetyError {
        code: ErrorCode::PolicyDeny,
        message: message.into(),
        builtin: builtin.to_string(),
        hint: hint.into(),
        approval: None,
        did_you_mean: Vec::new(),
        expected: String::new(),
        got: String::new(),
        extra: serde_json::Map::new(),
    })
}

/// Build a structured operating-system refusal (`E_OS_DENIED`): permissions,
/// ownership, or a protected process. The shell's own refusals are
/// [`policy_deny`].
pub fn os_denied(
    builtin: &str,
    message: impl Into<String>,
    hint: impl Into<String>,
) -> anyhow::Error {
    anyhow::Error::new(SafetyError {
        code: ErrorCode::OsDenied,
        message: message.into(),
        builtin: builtin.to_string(),
        hint: hint.into(),
        approval: None,
        did_you_mean: Vec::new(),
        expected: String::new(),
        got: "permission denied".to_string(),
        extra: serde_json::Map::new(),
    })
}

/// The keys of the standard error record. A script's `error(message, extra)`
/// field with one of these names would never reach the caller, so `error`
/// refuses it. `hint`, `expected` and `got` are not here: a script may set them,
/// and they reach the caller (`hint` replaces the default hint). Keep in step
/// with the keys [`SafetyError::to_json`] emits.
pub const ERROR_RESERVED_KEYS: &[&str] = &[
    "code",
    "message",
    "retryable",
    "builtin",
    "error",
    "did_you_mean",
    "approval",
];

/// The error a script raises with `error(message[, extra])` (`E_USER`). `extra`
/// is merged into the caught record by [`SafetyError::to_json`]. A `hint` the
/// script gives replaces the default one.
pub fn user_error(
    message: String,
    extra: serde_json::Map<String, serde_json::Value>,
    hint: Option<String>,
) -> anyhow::Error {
    anyhow::Error::new(SafetyError {
        code: ErrorCode::User,
        message,
        builtin: "error".to_string(),
        hint: hint.unwrap_or_else(|| {
            "raised by error() in the script; catch it with try { } catch e { ... }, \
             or fix the step that raised it"
                .to_string()
        }),
        approval: None,
        did_you_mean: Vec::new(),
        expected: String::new(),
        got: String::new(),
        extra,
    })
}

/// The error a failed `assert(condition[, message])` raises (`E_ASSERT`). It is
/// raised like `error()`, so `try { } catch e { e.code }` and `e.message` work.
pub fn assertion_failed(message: String) -> anyhow::Error {
    anyhow::Error::new(SafetyError {
        code: ErrorCode::Assert,
        message,
        builtin: "assert".to_string(),
        hint: "raised by assert() in the script; catch it with try { } catch e { ... }, \
             or fix the condition that failed"
            .to_string(),
        approval: None,
        did_you_mean: Vec::new(),
        expected: String::new(),
        got: String::new(),
        extra: serde_json::Map::new(),
    })
}

/// The refusal for an Int result that does not fit in 64 bits (`E_BAD_VALUE`).
/// `operator` names the operation, such as `Add` or `Pow`.
pub fn integer_overflow(operator: &str) -> anyhow::Error {
    anyhow::Error::new(SafetyError {
        code: ErrorCode::Overflow,
        message: format!("integer overflow in operator {operator}"),
        builtin: format!("operator {operator}"),
        hint: "the result does not fit in a 64-bit Int; write one operand as a Float (2.0, \
               not 2) to get a Float result, or split the computation"
            .to_string(),
        approval: None,
        did_you_mean: Vec::new(),
        expected: String::new(),
        got: String::new(),
        extra: serde_json::Map::new(),
    })
}

/// A missing folder or other thing that needs its own message and hint, as
/// `E_NOT_FOUND`. For a case where [`not_found`]'s "no file named" would name
/// the wrong thing, such as a destination folder that is the one missing.
pub fn not_found_with(builtin: &str, message: String, hint: &str) -> anyhow::Error {
    anyhow::Error::new(SafetyError {
        code: ErrorCode::NotFound,
        message,
        builtin: builtin.to_string(),
        hint: hint.to_string(),
        approval: None,
        did_you_mean: Vec::new(),
        expected: "the destination folder to exist".to_string(),
        got: "no such folder".to_string(),
        extra: serde_json::Map::new(),
    })
}

/// An edit whose pattern or anchor is not in the file (`E_NOT_FOUND`). Nothing
/// was written, so the caller can fix the pattern and run the edit again. An
/// edit that finds nothing is a failure, not a success with a flag in it.
pub fn edit_not_found(builtin: &str, message: String, hint: &str) -> anyhow::Error {
    anyhow::Error::new(SafetyError {
        code: ErrorCode::NotFound,
        message,
        builtin: builtin.to_string(),
        hint: hint.to_string(),
        approval: None,
        did_you_mean: Vec::new(),
        expected: "the pattern to occur in the file".to_string(),
        got: "not in the file".to_string(),
        extra: serde_json::Map::new(),
    })
}

/// A conversion's operand that has no value of the target type, such as
/// `int("1.5")` or `int(NaN)`. The operand has the right type; its value cannot
/// be represented. It is `E_BAD_VALUE`, which is the wire name `ErrorCode::Overflow`
/// carries (`BadValue` writes `E_BAD_ARG`), and it is not retryable.
pub fn value_not_representable(builtin: &str, message: String, hint: &str) -> anyhow::Error {
    anyhow::Error::new(SafetyError {
        code: ErrorCode::Overflow,
        message,
        builtin: builtin.to_string(),
        hint: hint.to_string(),
        approval: None,
        did_you_mean: Vec::new(),
        expected: String::new(),
        got: String::new(),
        extra: serde_json::Map::new(),
    })
}

/// [`bad_arg`] with a free-form message and a hint, for an operation whose
/// operands have the wrong types together: `operator Add: cannot combine String
/// and Int`. `builtin` names the operation, so the error says where it came from.
pub fn bad_arg_in(builtin: &str, message: impl Into<String>, hint: &str) -> anyhow::Error {
    anyhow::Error::new(SafetyError {
        code: ErrorCode::BadArg,
        message: message.into(),
        builtin: builtin.to_string(),
        hint: hint.to_string(),
        approval: None,
        did_you_mean: Vec::new(),
        expected: String::new(),
        got: String::new(),
        extra: serde_json::Map::new(),
    })
}

/// [`bad_value`] that names the operation it refused in `builtin`, such as
/// `operator Div`, so the error's `builtin` field says where it came from.
pub fn bad_value_in(builtin: &str, message: impl Into<String>, hint: &str) -> anyhow::Error {
    anyhow::Error::new(SafetyError {
        code: ErrorCode::BadValue,
        message: message.into(),
        builtin: builtin.to_string(),
        hint: hint.to_string(),
        approval: None,
        did_you_mean: Vec::new(),
        expected: String::new(),
        got: String::new(),
        extra: serde_json::Map::new(),
    })
}

/// Build a structured value error (`E_BAD_ARG`, not retryable): the argument is
/// well-formed but its value makes the operation undefined. The hint says what
/// to change, which for these is the caller's data.
pub fn bad_value(message: impl Into<String>, hint: &str) -> anyhow::Error {
    anyhow::Error::new(SafetyError {
        code: ErrorCode::BadValue,
        message: message.into(),
        builtin: String::new(),
        hint: hint.to_string(),
        approval: None,
        did_you_mean: Vec::new(),
        expected: String::new(),
        got: String::new(),
        extra: serde_json::Map::new(),
    })
}

/// The `E_BAD_ARG` (not retryable) for an index past either end of an Array or
/// String. The hint names the length, so the caller can pick a valid index
/// without a second call. `from_args` says the Array is the script's `args()`,
/// which is empty when the script was run with no arguments.
pub fn index_out_of_range(kind: &str, index: i64, len: usize, from_args: bool) -> anyhow::Error {
    let hint = if len == 0 && from_args && crate::builtins::run_under_c() {
        "-c takes no script arguments; put the code in a .ish file and run ish file.ish <arg>"
            .to_string()
    } else if len == 0 && from_args {
        "the script was run with no arguments: ish script.ish <arg>".to_string()
    } else if len == 0 {
        format!("the {kind} is empty; check len(x) > 0 first")
    } else {
        format!(
            "the {kind} has length {len}: valid indices are 0 to {} (or -1 to -{len} from the end)",
            len - 1
        )
    };
    anyhow::Error::new(SafetyError {
        code: ErrorCode::BadValue,
        message: if len == 0 {
            format!("index {index} is out of range: the {kind} is empty")
        } else {
            format!("index {index} is out of range: the {kind} has length {len}")
        },
        builtin: String::new(),
        hint,
        approval: None,
        did_you_mean: Vec::new(),
        expected: if len == 0 {
            format!("a non-empty {kind}")
        } else {
            format!("an index from -{len} to {}", len - 1)
        },
        got: index.to_string(),
        extra: serde_json::Map::new(),
    })
}

/// Build a structured unknown-builtin error (`E_UNKNOWN_BUILTIN`) carrying the
/// nearest real names. `candidates` must already have been filtered against the
/// live builtin table — this constructor does not invent names.
pub fn unknown_builtin(name: &str, candidates: Vec<String>) -> anyhow::Error {
    unknown_builtin_hinted(name, candidates, None)
}

/// [`unknown_builtin`] whose hint is `specific` when given, in place of the
/// candidate list: for a name a loaded module defines without `pub`.
pub fn unknown_builtin_hinted(
    name: &str,
    candidates: Vec<String>,
    specific: Option<String>,
) -> anyhow::Error {
    let hint = if let Some(specific) = specific {
        specific
    } else if let Some(note) = crate::builtins::no_builtin_note(name) {
        note.to_string()
    } else if candidates.is_empty() {
        "no builtin has a similar name; call ontology_manifest() to list the \
         available categories"
            .to_string()
    } else {
        format!("did you mean: {}", candidates.join(", "))
    };
    anyhow::Error::new(SafetyError {
        code: ErrorCode::UnknownBuiltin,
        message: format!("unknown builtin: {}", name),
        builtin: name.to_string(),
        hint,
        approval: None,
        did_you_mean: candidates,
        expected: String::new(),
        got: String::new(),
        extra: serde_json::Map::new(),
    })
}

/// Build the unknown-name error for `name.member` where `name` is neither a
/// bound value nor a module. It carries the same code `nope()` gets
/// (`E_UNKNOWN_BUILTIN`), and names the module, not a field: the reader wrote a
/// module that does not exist, and "expected a Record" sent them looking at a
/// value they never had.
pub fn unknown_module(name: &str, candidates: Vec<String>) -> anyhow::Error {
    let hint = if candidates.is_empty() {
        "no module has a similar name; call ontology_manifest() to list the available categories"
            .to_string()
    } else {
        format!("did you mean: {}", candidates.join(", "))
    };
    anyhow::Error::new(SafetyError {
        code: ErrorCode::UnknownBuiltin,
        message: format!("unknown module: {}", name),
        builtin: name.to_string(),
        hint,
        approval: None,
        did_you_mean: candidates,
        expected: String::new(),
        got: String::new(),
        extra: serde_json::Map::new(),
    })
}

/// Build the error for `module.member` where `module` is a known module that has
/// no such member (`E_UNKNOWN_BUILTIN`). The member is a builtin that does not
/// exist, so it is named as one; `candidates` are the nearest real names.
pub fn unknown_module_member(module: &str, member: &str, candidates: Vec<String>) -> anyhow::Error {
    unknown_module_member_hinted(module, member, candidates, None)
}

/// [`unknown_module_member`] whose hint is `specific` when given, in place of
/// the candidate list.
pub fn unknown_module_member_hinted(
    module: &str,
    member: &str,
    candidates: Vec<String>,
    specific: Option<String>,
) -> anyhow::Error {
    let hint = if let Some(specific) = specific {
        specific
    } else if candidates.is_empty() {
        "no member of this module has a similar name; call ontology_manifest() to list the available builtins"
            .to_string()
    } else {
        format!("did you mean: {}", candidates.join(", "))
    };
    anyhow::Error::new(SafetyError {
        code: ErrorCode::UnknownBuiltin,
        message: format!("module `{module}` has no member `{member}`"),
        builtin: format!("{module}.{member}"),
        hint,
        approval: None,
        did_you_mean: candidates,
        expected: String::new(),
        got: String::new(),
        extra: serde_json::Map::new(),
    })
}

/// Build the error for a bare name that nothing binds (`E_UNKNOWN_NAME`). The
/// candidates are the nearest bound variables and builtins; `candidates` must
/// come from those tables, as with the other `unknown_*` constructors.
pub fn unknown_name(name: &str, candidates: Vec<String>) -> anyhow::Error {
    let hint = if candidates.is_empty() {
        format!(
            "`{name}` is not a variable, builtin or module; bind it with `{name} = ...`, \
             or call a builtin as `{name}(...)`"
        )
    } else {
        format!("did you mean: {}", candidates.join(", "))
    };
    anyhow::Error::new(SafetyError {
        code: ErrorCode::UnknownName,
        message: format!("unknown name `{name}`"),
        builtin: String::new(),
        hint,
        approval: None,
        did_you_mean: candidates,
        expected: String::new(),
        got: String::new(),
        extra: serde_json::Map::new(),
    })
}

/// Build a structured unknown-field error (`E_UNKNOWN_FIELD`) carrying the
/// nearest real field names.
///
/// Module functions are record fields, so this is the code an agent sees for
/// `file.raed(…)` — the shape most agent typos actually take, since a model
/// writes dotted module paths far more often than bare builtin names.
/// `candidates` must come from the record's own keys.
pub fn unknown_field(field: &str, candidates: Vec<String>) -> anyhow::Error {
    unknown_field_hinted(field, candidates, None)
}

/// [`unknown_field`] whose hint is `specific` when given, in place of the
/// candidate list.
pub fn unknown_field_hinted(
    field: &str,
    candidates: Vec<String>,
    specific: Option<String>,
) -> anyhow::Error {
    let hint = if let Some(specific) = specific {
        specific
    } else if candidates.is_empty() {
        format!("no field named '{}' in this record", field)
    } else {
        format!("did you mean: {}", candidates.join(", "))
    };
    anyhow::Error::new(SafetyError {
        code: ErrorCode::UnknownField,
        message: format!("field '{}' not found in record", field),
        builtin: String::new(),
        hint,
        approval: None,
        did_you_mean: candidates,
        expected: String::new(),
        got: String::new(),
        extra: serde_json::Map::new(),
    })
}

/// The hint for a missing record field when no key is close enough to suggest:
/// the record's actual keys, sorted, at most twelve of them, then "…". An agent
/// that misspelt or guessed a key gets the real ones back in one reply.
pub fn record_keys_hint<'a>(keys: impl Iterator<Item = &'a str>) -> String {
    let mut keys: Vec<&str> = keys.collect();
    if keys.is_empty() {
        return "the record has no fields".to_string();
    }
    keys.sort_unstable();
    let mut listed = keys.iter().take(12).copied().collect::<Vec<_>>().join(", ");
    if keys.len() > 12 {
        listed.push_str(", …");
    }
    format!("the record has: {listed}")
}

/// The hint for a record that lacks `field` when no key is close enough to
/// suggest: it says the field is absent and names `get` for an optional one,
/// then lists the record's keys ([`record_keys_hint`]).
pub fn missing_field_hint<'a>(field: &str, keys: impl Iterator<Item = &'a str>) -> String {
    format!(
        "this record has no field `{field}`; use get(r, \"{field}\") for an optional field (Null when missing). {}",
        record_keys_hint(keys)
    )
}

/// A code for an uncoded error whose cause is an I/O or HTTP error: one passed
/// up with a bare `?` or `.context()`, which no call site coded. The cause
/// says whose fault it is as well as a call site would: a missing file is
/// `E_NOT_FOUND`, the operating system refusing is `E_OS_DENIED`, any other
/// I/O or HTTP failure is `E_IO`. `None` leaves the error `E_UNKNOWN`.
fn classify_uncoded(e: &anyhow::Error) -> Option<(ErrorCode, &'static str)> {
    for cause in e.chain() {
        if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            return Some(match io.kind() {
                std::io::ErrorKind::NotFound => (
                    ErrorCode::NotFound,
                    "a file or directory the call needs does not exist; the message names it",
                ),
                std::io::ErrorKind::PermissionDenied => (
                    ErrorCode::OsDenied,
                    "the operating system denied access; the shell did not refuse this",
                ),
                _ => (
                    ErrorCode::Io,
                    "an I/O failure that is neither absence nor a permission refusal; the message names the condition",
                ),
            });
        }
        #[cfg(not(target_arch = "wasm32"))]
        if cause.downcast_ref::<reqwest::Error>().is_some() {
            return Some((
                ErrorCode::Io,
                "an HTTP request failed; check the address and the network, then retry",
            ));
        }
    }
    None
}

/// The code an error that reached a boundary carries, without consuming it.
///
/// A [`SafetyError`] answers with its own code. Anything else gets the same
/// classification [`ensure_structured`] applies (absence, permission, I/O), and
/// `E_UNKNOWN` when that finds nothing. Used by [`crate::record`], which must
/// read the code of an error it is about to pass on unchanged.
/// Add `note` to an error where its reader will see it. Agents get a coded error
/// as its JSON, which `.context()` never reaches, so the note goes in the message.
pub fn with_note(e: anyhow::Error, note: &str) -> anyhow::Error {
    if let Some(se) = e.downcast_ref::<SafetyError>() {
        let mut noted = se.clone();
        noted.message = format!("{}; {note}", noted.message);
        return anyhow::Error::new(noted);
    }
    let message = format!("{e:#}; {note}");
    e.context(message)
}

pub fn code_of(e: &anyhow::Error) -> ErrorCode {
    if let Some(se) = e.downcast_ref::<SafetyError>() {
        return se.code;
    }
    classify_uncoded(e).map_or(ErrorCode::Unknown, |(code, _)| code)
}

/// Name an error's builtin as the caller wrote it. A module member such as
/// `file.read` runs the builtin `cat`, and its errors named `cat`. The error's
/// `builtin` field and the leading `from:` of its message become `to`; the code
/// and everything else are unchanged. An error of another builtin, or one that
/// is not structured, is returned as it is.
pub fn rename_builtin(e: anyhow::Error, from: &str, to: &str) -> anyhow::Error {
    match e.downcast_ref::<SafetyError>() {
        Some(se) if se.builtin == from => {
            let mut renamed = se.clone();
            renamed.builtin = to.to_string();
            if let Some(rest) = renamed.message.strip_prefix(&format!("{from}:")) {
                renamed.message = format!("{to}:{rest}");
            }
            anyhow::Error::new(renamed)
        }
        _ => e,
    }
}

/// Give an otherwise-uncoded failure a stable code (`E_UNKNOWN`).
///
/// This is the boundary net that makes "every failure is branchable" true
/// rather than aspirational: an error that is *already* a [`SafetyError`] is
/// returned untouched (its specific code is strictly better information), and
/// anything else is wrapped with its original message preserved verbatim.
pub fn ensure_structured(builtin: &str, e: anyhow::Error) -> anyhow::Error {
    /// The hint for a type error whose received value is a Builtin or a Lambda:
    /// the name was written without the call that produces the data.
    fn uncalled_function_hint(se: &SafetyError) -> Option<&'static str> {
        let received = |ty: &str| se.got == ty || se.message.ends_with(&format!("got {ty}"));
        if received("Builtin") {
            Some("a builtin name alone is the function, not its result: call it, e.g. ls()")
        } else if received("Lambda") {
            Some("a lambda name alone is the function, not its result: call it with arguments, e.g. f(x)")
        } else {
            None
        }
    }

    if let Some(se) = e.downcast_ref::<SafetyError>() {
        // `arg_err` — by far the most-used structured helper — takes only a
        // message, so its `builtin` field is empty. The boundary is the one
        // place that knows the name being called, so fill it in here rather
        // than editing hundreds of call sites. Without this, `diagnose` cannot
        // look up the signature for the majority of E_BAD_ARG failures.
        // The same boundary replaces the generic `arg_err` hint with what the
        // builtin's declaration says it takes.
        let generic = matches!(se.code, ErrorCode::BadArg) && se.hint == ARG_ERR_HINT;
        // A function value where data was wanted (`ls | len`): the name was
        // written without a call. Say so, in place of the generic hint.
        if matches!(se.code, ErrorCode::BadArg)
            && (generic || se.hint.starts_with("pass an argument matching"))
        {
            if let Some(hint) = uncalled_function_hint(se) {
                let mut filled = se.clone();
                if filled.builtin.is_empty() {
                    filled.builtin = builtin.to_string();
                }
                filled.hint = hint.to_string();
                return anyhow::Error::new(filled);
            }
        }
        if !builtin.is_empty() && (se.builtin.is_empty() || generic) {
            let mut filled = se.clone();
            if filled.builtin.is_empty() {
                filled.builtin = builtin.to_string();
                // A refusal built with no name leads with the empty name:
                // ": `x` is outside the workspace". Name it here, where the
                // name becomes known.
                if let Some(rest) = filled.message.strip_prefix(": ") {
                    filled.message = format!("{builtin}: {rest}");
                }
            }
            if generic && se.message.starts_with("lambda expected") && se.message.ends_with("got 1")
            {
                // A callback called with the element: the lambda's arity is the
                // fault, not the builtin's own signature.
                filled.hint = format!(
                    "the lambda passed to {builtin} takes one argument (the element): \
                     fn(x) => ..."
                );
            } else if generic {
                if let Some(sig) = crate::signature::signature_of(builtin) {
                    filled.hint = signature_arg_hint(builtin, sig);
                }
            }
            return anyhow::Error::new(filled);
        }
        return e;
    }
    let message = e.to_string();
    if let Some((code, hint)) = classify_uncoded(&e) {
        return anyhow::Error::new(SafetyError {
            code,
            message: format!("{e:#}"),
            builtin: builtin.to_string(),
            hint: hint.to_string(),
            approval: None,
            did_you_mean: Vec::new(),
            expected: String::new(),
            got: String::new(),
            extra: serde_json::Map::new(),
        });
    }
    anyhow::Error::new(SafetyError {
        code: ErrorCode::Unknown,
        message,
        builtin: builtin.to_string(),
        hint: format!(
            "{} failed without a specific error code; inspect the message rather \
             than retrying the same call",
            builtin
        ),
        approval: None,
        did_you_mean: Vec::new(),
        expected: String::new(),
        got: String::new(),
        extra: serde_json::Map::new(),
    })
}

/// The hint [`arg_err`] carries when the caller has nothing more specific. At the
/// dispatch boundary ([`ensure_structured`]) it is replaced by the parameter
/// types from the builtin's declared signature, when it has one.
pub const ARG_ERR_HINT: &str = "check this builtin's required argument count and types";

/// The hint for a bad argument to `name`, from its declared signature: the
/// types its subject and parameters take. A builtin whose declaration gives no
/// type (every one is `Any`) is described by its own doc line instead.
fn signature_arg_hint(name: &str, sig: &crate::signature::Signature) -> String {
    use crate::signature::Ty;
    // Each type once, in declaration order: `slice(start, end)` takes Int, not
    // "Int or Int".
    let mut types: Vec<&str> = Vec::new();
    let subject = sig.subject.filter(|t| *t != Ty::Any);
    let parameters = sig
        .params
        .iter()
        .filter(|p| p.ty != Ty::Any)
        .map(|p| p.ty.as_str());
    for t in subject.into_iter().map(Ty::as_str).chain(parameters) {
        if !types.contains(&t) {
            types.push(t);
        }
    }
    match types.split_last() {
        None => format!("{name}: {}", sig.doc),
        Some((last, [])) => format!("{name} takes {last}"),
        Some((last, init)) => format!("{name} takes {} or {last}", init.join(", ")),
    }
}

/// Build a structured argument error (`E_BAD_ARG`) from a free-form arity/usage
/// message that already names the builtin and what it needs (e.g.
/// `"map requires a lambda"`). The missing/extra-argument counterpart to
/// [`bad_arg`] for the many call sites whose message doesn't split cleanly into
/// `expected`/`got`. Like [`bad_arg`] it is a [`SafetyError`], so try/catch binds
/// it as a structured `{error:{code:"E_BAD_ARG", message, hint, retryable}}`
/// record and the human REPL renders it as legible prose.
pub fn arg_err(message: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(SafetyError {
        code: ErrorCode::BadArg,
        message: message.into(),
        builtin: String::new(),
        hint: ARG_ERR_HINT.to_string(),
        approval: None,
        did_you_mean: Vec::new(),
        expected: String::new(),
        got: String::new(),
        extra: serde_json::Map::new(),
    })
}

/// The arity error for calling a lambda with the wrong number of arguments. It
/// names the callee (`f`, or `lambda` when the value has no variable name), lists
/// the parameters, and says what a lambda does about a missing argument: nothing,
/// since its parameters take no defaults.
pub fn lambda_arity(name: Option<&str>, params: &[String], got: usize) -> anyhow::Error {
    let label = name.unwrap_or("lambda");
    let plural = |k: usize| if k == 1 { "argument" } else { "arguments" };
    let want = format!("{} {}", params.len(), plural(params.len()));
    let received = format!("{got} {}", plural(got));
    anyhow::Error::new(SafetyError {
        code: ErrorCode::BadArg,
        message: format!("{label} takes {want} ({}), got {got}", params.join(", ")),
        builtin: String::new(),
        hint: format!(
            "a lambda takes exactly the parameters it was written with and has no \
             defaults: call it with {want}, or pass null for a value you do not have \
             and check for null in the body"
        ),
        approval: None,
        did_you_mean: Vec::new(),
        expected: want,
        got: received,
        extra: serde_json::Map::new(),
    })
}

/// A describable action an agent may be asked to approve (§7.2). The `token`
/// is cryptographically bound to the action's content, so it cannot be replayed
/// to approve a different action.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ApprovalDescriptor {
    pub what: String,
    pub builtin: String,
    pub targets: Vec<String>,
    pub blast_radius: Json,
    pub reversible: bool,
    pub token: String,
    /// The environment changes the token binds, for a person to read: `with
    /// FOO=1, BAR=2; without HTTPS_PROXY`. Absent when there are none. Shown,
    /// not bound: the values it summarises are already in the token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<String>,
}

/// The longest environment value shown in an approval's `env` summary.
const ENV_SUMMARY_VALUE_CHARS: usize = 60;

/// `with FOO=1, BAR=2; without HTTPS_PROXY` for the environment a command's
/// approval binds (`child_env`, `child_env_removed` and `env_changes` of its
/// blast radius), or `None` when it binds none. A value is cut at
/// [`ENV_SUMMARY_VALUE_CHARS`] characters and a secret is redacted.
fn env_summary(radius: &Json) -> Option<String> {
    let mut with: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    let mut without: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let pairs = |key: &str| -> Vec<(String, Option<String>)> {
        radius
            .get(key)
            .and_then(Json::as_array)
            .map(|rows| {
                rows.iter()
                    .filter_map(|row| {
                        let name = row.get(0)?.as_str()?.to_string();
                        Some((name, row.get(1).and_then(Json::as_str).map(str::to_string)))
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    for (name, value) in pairs("child_env").into_iter().chain(pairs("env_changes")) {
        match value {
            Some(v) => {
                without.remove(&name);
                with.insert(name, v);
            }
            None => {
                with.remove(&name);
                without.insert(name);
            }
        }
    }
    if let Some(names) = radius.get("child_env_removed").and_then(Json::as_array) {
        for name in names.iter().filter_map(Json::as_str) {
            with.remove(name);
            without.insert(name.to_string());
        }
    }
    if with.is_empty() && without.is_empty() {
        return None;
    }
    let show = |name: &str, value: &str| -> String {
        // Redacted whole, then cut, so a secret is not cut into an unrecognised
        // piece first.
        let redacted = if redaction_enabled() {
            if is_secret_name(name) {
                REDACTION_MARKER.to_string()
            } else {
                redact_str_counted(value).0
            }
        } else {
            value.to_string()
        };
        let cut = crate::secret_input::head(&redacted, ENV_SUMMARY_VALUE_CHARS);
        let shown = if cut.cut {
            format!("{}...", cut.text)
        } else {
            cut.text
        };
        format!("{name}={shown}")
    };
    let mut parts: Vec<String> = Vec::new();
    if !with.is_empty() {
        let list: Vec<String> = with.iter().map(|(k, v)| show(k, v)).collect();
        parts.push(format!("with {}", list.join(", ")));
    }
    if !without.is_empty() {
        let list: Vec<&str> = without.iter().map(String::as_str).collect();
        parts.push(format!("without {}", list.join(", ")));
    }
    Some(parts.join("; "))
}

impl ApprovalDescriptor {
    fn new(
        what: &str,
        builtin: &str,
        targets: Vec<String>,
        blast_radius: Json,
        reversible: bool,
    ) -> Result<Self, ironcrypto::core_types::Error> {
        // token = apv_<first 16 hex of sha256 over the action content>
        // A radius marked "counted" carries counts read from the tree now; they
        // describe the action and are not part of what the token binds.
        let mut bound_radius = blast_radius.clone();
        if bound_radius.get("counted").is_some() {
            if let Some(map) = bound_radius.as_object_mut() {
                for key in ["files", "dirs", "counted"] {
                    map.remove(key);
                }
            }
        }
        let content = json!({
            "what": what,
            "builtin": builtin,
            "targets": targets,
            "blast_radius": bound_radius,
            "reversible": reversible,
        });
        let mut hasher = Sha256::new();
        hasher.update(content.to_string().as_bytes());
        let digest = hasher.finalize()?;
        let token = format!("apv_{}", &hex(&digest)[..16]);
        // The token binds the real command; what the operator reads names a
        // secret entered privately by a tag (`[REDACTED:ab12]`), so two
        // commands that carry different secrets can be told apart (round 103
        // S-L3).
        let mut blast_radius = blast_radius;
        crate::secret_input::tag_json_strings(&mut blast_radius);
        Ok(Self {
            what: crate::secret_input::scrub_text_tagged(what).into_owned(),
            builtin: builtin.to_string(),
            targets: targets
                .into_iter()
                .map(|t| crate::secret_input::scrub_text_tagged(&t).into_owned())
                .collect(),
            blast_radius,
            reversible,
            token,
            env: None,
        })
    }
}

/// The environment changes this process made with `set_env`, `env_set` and
/// `env_unset`, by name (see [`fold_env_name`]): `Some(value)` for a set,
/// `None` for an unset.
static ENV_CHANGES: Mutex<std::collections::BTreeMap<String, Option<String>>> =
    Mutex::new(std::collections::BTreeMap::new());

/// Record an environment change made by a builtin, so the approval of a command
/// run afterwards is bound to it (see [`bind_exec_context`]).
pub fn note_env_change(name: &str, value: Option<&str>) {
    let mut changes = ENV_CHANGES.lock().unwrap_or_else(|e| e.into_inner());
    changes.insert(fold_env_name(name), value.map(str::to_string));
}

/// The name under which the system keeps the environment variable `name`:
/// upper-cased where names are matched without regard to case (Windows), as
/// given elsewhere. An approval binds the variables a child sees, so two names
/// that are one variable must be one entry, the later assignment winning.
pub fn fold_env_name(name: &str) -> String {
    if cfg!(windows) {
        name.to_ascii_uppercase()
    } else {
        name.to_string()
    }
}

/// The workspace files an approved program wrote during this run (a word of
/// its command or a `>` target of it, modified after it started), by canonical
/// path, with the content hash each had when the program ended. An exec
/// approval binds such a file by its path, not its content, while its content
/// is still that hash (see [`bind_exec_context`]). Kept for this process only.
static RUN_PRODUCTS: Mutex<std::collections::BTreeMap<String, String>> =
    Mutex::new(std::collections::BTreeMap::new());

/// What an approval binds for a file in [`RUN_PRODUCTS`] in place of its hash.
const RUN_PRODUCT_BINDING: &str = "written-by-this-run";

/// Record the files the program `argv` wrote: each word that names a regular
/// file inside the workspace (also inside `--opt=FILE`), and each `>`, `>>`,
/// `2>` or `&>` target in `redirs`, whose modification time is at or after
/// `started`. Call after an approved program has run.
pub fn note_exec_products(argv: &[String], redirs: &[String], started: std::time::SystemTime) {
    let mut names: Vec<String> = Vec::new();
    for word in argv.iter().skip(1) {
        operand_candidates(word, &mut names);
    }
    for r in redirs {
        let path = r
            .strip_prefix("&>")
            .or_else(|| r.strip_prefix("2>>"))
            .or_else(|| r.strip_prefix("2>"))
            .or_else(|| r.strip_prefix(">>"))
            .or_else(|| r.strip_prefix('>'));
        if let Some(p) = path {
            names.push(p.to_string());
        }
    }
    // A file system may store times more coarsely than the clock reads them.
    let since = started
        .checked_sub(std::time::Duration::from_millis(50))
        .unwrap_or(started);
    let mut products = RUN_PRODUCTS.lock().unwrap_or_else(|e| e.into_inner());
    for name in names {
        if name.is_empty() || name.starts_with('-') || names_a_remote_share(&name) {
            continue;
        }
        let p = std::path::Path::new(&name);
        let Ok(md) = std::fs::metadata(p) else {
            continue;
        };
        if !md.is_file() || !within_workspace(&name) {
            continue;
        }
        if md.modified().map_or(true, |t| t < since) {
            continue;
        }
        let Ok(canon) = std::fs::canonicalize(p) else {
            continue;
        };
        if let Some(hash) = file_hash16(&name) {
            products.insert(canon.to_string_lossy().into_owned(), hash);
        }
    }
}

/// [`file_hash16`] for a builtin whose approval binds the content of the file
/// it changes (`file_delete_lines`): `None` when the file cannot be read, is
/// not a regular file, or is outside the workspace (the guard refuses that
/// before any approval, so its content is never read for a token).
pub(crate) fn file_content_hash16(path: &str) -> Option<String> {
    if !within_workspace(path) || !std::path::Path::new(path).is_file() {
        return None;
    }
    file_hash16(path)
}

/// Hex of the first 8 bytes of the SHA-256 of a file's bytes, read in chunks.
/// The first 16 hex digits of the SHA-256 of `text`: how a network approval
/// binds the body it sends without showing it (round 90a S-M3).
pub(crate) fn text_hash16(text: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    match hasher.finalize() {
        Ok(digest) => hex(&digest)[..16].to_string(),
        // The token must still differ by body: fall back to the length.
        Err(_) => format!("len{}", text.len()),
    }
}

fn file_hash16(path: &str) -> Option<String> {
    use std::io::Read as _;
    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize().ok()?;
    Some(hex(&digest)[..16].to_string())
}

/// The most workspace files an exec approval hashes; a command that names more
/// is refused, not approved with the rest unbound.
const OPERAND_HASH_LIMIT: usize = 256;
/// The most distinct candidate names examined for those hashes; a command with
/// more is refused likewise.
const OPERAND_CANDIDATE_LIMIT: usize = 2048;
/// The longest argument that is split into words to look for file names.
const OPERAND_SPLIT_MAX_CHARS: usize = 4096;

/// Push `s` as a candidate file name, and again without a leading `& ` (the
/// PowerShell call operator) and without a leading `./` or `.\`.
fn push_name_variants(s: &str, out: &mut Vec<String>) {
    out.push(s.to_string());
    let t = s.trim();
    if t.is_empty() {
        return;
    }
    let t = match t.strip_prefix('&') {
        Some(rest) if rest.starts_with(char::is_whitespace) => {
            let rest = rest.trim_start();
            out.push(rest.to_string());
            rest
        }
        _ => t,
    };
    if let Some(rest) = t.strip_prefix("./").or_else(|| t.strip_prefix(".\\")) {
        out.push(rest.to_string());
    }
}

/// Push each `'...'` and `"..."` piece of `s` whole, as a candidate file name
/// (see [`push_name_variants`]), and look inside it for quoted pieces too, down
/// to `depth` levels (`"& 'a b.ps1'"`). An unmatched quote ends the scan.
fn quoted_substrings(s: &str, depth: u8, out: &mut Vec<String>) {
    let mut rest = s;
    while let Some(i) = rest.find(['\x27', '"']) {
        let quote = rest.as_bytes()[i] as char;
        let after = &rest[i + 1..];
        let Some(j) = after.find(quote) else {
            break;
        };
        let inner = &after[..j];
        push_name_variants(inner, out);
        if depth > 0 {
            quoted_substrings(inner, depth - 1, out);
        }
        rest = &after[j + 1..];
    }
}

/// Push the names in one argument that may be a file the command runs or
/// reads: the argument itself; the part after the first `:` or `=` of a
/// `-Flag:value` or `--flag=value` argument; and, for an argument that is a
/// piece of script (`. ./x.ps1`, `call x.cmd`, `& 'a b.ps1'`), each word of it
/// split on whitespace, quotes, `;`, `&`, `|`, `(`, `)` and `,`, with the part
/// after a `:` or `=` of a word as well. A name that is no existing file is
/// dropped later, so over-collecting here costs nothing.
fn operand_words(arg: &str, out: &mut Vec<String>) {
    push_name_variants(arg, out);
    if arg.chars().count() > OPERAND_SPLIT_MAX_CHARS {
        // Too long to take apart: only the part after the first `:` or `=` of
        // a flag, as before.
        if let Some(rest) = arg.strip_prefix('-') {
            if let Some(i) = rest.find([':', '=']) {
                let v = rest[i + 1..].trim_matches(['\x27', '"']);
                if !v.is_empty() {
                    out.push(v.to_string());
                }
            }
        }
        return;
    }
    word_forms(arg, out);
    let splits = |c: char| {
        c.is_whitespace() || matches!(c, '\x27' | '"' | ';' | '&' | '|' | '(' | ')' | ',' | '+')
    };
    if !arg.contains(splits) {
        return;
    }
    // A name with a space in it is one quoted piece (`& 'a b.ps1'`), which
    // the split below would cut in two.
    quoted_substrings(arg, 3, out);
    for word in arg.split(splits).filter(|w| !w.is_empty()) {
        out.push(word.to_string());
        word_forms(word, out);
    }
}

/// The most `:` or `=` separators of one word that are tried as the start of a
/// name.
const WORD_SEPARATOR_LIMIT: usize = 64;

/// Push the names a single word may hold besides itself: the part after each
/// `:` or `=` (`--opt=a:x.txt`, `/F:x.txt`); for a word that starts with `-` or
/// `/`, what follows its first one and two characters (`-Ox.txt`, `/Fx.txt`);
/// and each of those without a leading `-@`, `@` or `!` (a response file
/// `@x.txt`, an alias `alias.x=!x.sh`).
fn word_forms(word: &str, out: &mut Vec<String>) {
    let mut pieces: Vec<&str> = vec![word];
    pieces.extend(
        word.char_indices()
            .filter(|(_, c)| matches!(c, ':' | '='))
            .take(WORD_SEPARATOR_LIMIT)
            // `file://host/share/x` is a URL with a host, a network share:
            // what follows its scheme's `:` is the authority, not a path, and
            // the whole URL is judged by `file_url_path` instead.
            .filter(|&(i, c)| {
                !(c == ':' && word[i + 1..].starts_with("//") && is_url_scheme(&word[..i]))
            })
            .map(|(i, _)| &word[i + 1..]),
    );
    if word.starts_with(['-', '/']) {
        let mut chars = word.char_indices().skip(1);
        for _ in 0..2 {
            if let Some((i, _)) = chars.next() {
                pieces.push(&word[i..]);
            }
        }
    }
    for (n, piece) in pieces.into_iter().enumerate() {
        let piece = piece.trim_matches(['\x27', '"']);
        if piece.is_empty() {
            continue;
        }
        if n > 0 || piece != word {
            out.push(piece.to_string());
        }
        for prefix in ["-@", "@", "!"] {
            if let Some(rest) = piece.strip_prefix(prefix) {
                if !rest.is_empty() {
                    out.push(rest.to_string());
                }
            }
        }
    }
}

/// Whether `prefix` ends in a URL scheme (`file`, `--in=https`): a letter, then
/// letters, digits, `+`, `-` or `.`, two characters at least, so a drive letter
/// (`C`) is not one.
fn is_url_scheme(prefix: &str) -> bool {
    let start = prefix
        .rfind(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')))
        .map_or(0, |i| i + 1);
    let scheme = &prefix[start..];
    scheme.len() >= 2 && scheme.as_bytes()[0].is_ascii_alphabetic()
}

/// The path `s` names without its extended-length or device prefix (`\\?\`,
/// `//?/`, `\\.\`, `//./`, in any mix of separators), or `None` when it has none.
/// `\\?\UNC\host\share` is a network path, not a local one: it gives `None`, so
/// it is never turned into a name that could be probed.
///
/// Round 100a: read by [`windows_path_spelling`], so the NT prefix `\??\` is
/// peeled too, and a share or device (`\??\UNC\h\s`, `\\?\GLOBALROOT\...`)
/// gives `None`. Applied on every platform: a word is judged in the spellings
/// a Windows program may resolve wherever the approval is made.
fn strip_device_prefix(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let sep = |c: u8| c == b'/' || c == b'\\';
    if b.len() < 4 || !sep(b[0]) || !sep(b[3]) {
        return None;
    }
    match windows_path_spelling(s) {
        PathSpelling::Local(p) if p != s => Some(p),
        _ => None,
    }
}

/// Decode the `%XX` escapes of `s`; a malformed escape stays as written.
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hex = |c: u8| (c as char).to_digit(16);
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The local path a `file:` URL names (`file:///C:/a%20b.txt` is `C:/a b.txt`,
/// `file:///home/x` is `/home/x`), or `None` for anything else, including a URL
/// with a host other than `localhost` (a network share).
fn file_url_path(s: &str) -> Option<String> {
    let t = s.trim();
    let scheme = t.get(..5)?;
    if !scheme.eq_ignore_ascii_case("file:") {
        return None;
    }
    let rest = &t[5..];
    let path = match rest.strip_prefix("//") {
        Some(after) => {
            let slash = after.find('/')?;
            let (authority, path) = after.split_at(slash);
            if !(authority.is_empty() || authority.eq_ignore_ascii_case("localhost")) {
                return None;
            }
            path
        }
        None => rest,
    };
    let decoded = percent_decode(path);
    let b = decoded.as_bytes();
    // `/C:/x` is the drive path `C:/x`.
    if b.len() >= 3 && b[0] == b'/' && b[1].is_ascii_alphabetic() && b[2] == b':' {
        return Some(decoded[1..].to_string());
    }
    Some(decoded)
}

/// Push `name`, and the local paths it may name under another spelling: without
/// an extended-length or device prefix (see [`strip_device_prefix`]), and as the
/// path of a `file:` URL. Applied repeatedly, so a prefix on a prefix is peeled.
fn push_path_spellings(name: String, out: &mut Vec<String>) {
    let mut cur = name.trim().to_string();
    out.push(name);
    for _ in 0..4 {
        let next = if let Some(rest) = strip_device_prefix(&cur) {
            rest.to_string()
        } else if let Some(path) = file_url_path(&cur) {
            path
        } else {
            return;
        };
        out.push(next.clone());
        cur = next;
    }
}

/// [`operand_words`], and every name found under its other spellings (see
/// [`push_path_spellings`]).
fn operand_candidates(arg: &str, out: &mut Vec<String>) {
    let mut words = Vec::new();
    operand_words(arg, &mut words);
    for word in words {
        push_path_spellings(word, out);
    }
}

/// Recursively collect candidate operand paths from arbitrary JSON values
/// (including nested objects/records such as MCP tool arguments
/// `{"script": "toctou_run.py"}` and arrays) so exec approvals bind all
/// workspace files named anywhere in the blast radius.
fn collect_json_operands(v: &Json, out: &mut Vec<String>, depth: usize) {
    if depth > 16 {
        return;
    }
    match v {
        Json::String(s) => operand_candidates(s, out),
        Json::Array(items) => {
            for item in items {
                collect_json_operands(item, out, depth + 1);
            }
        }
        Json::Object(map) => {
            for (k, val) in map {
                if matches!(k.as_str(), "operand_hashes" | "env_changes") {
                    continue;
                }
                collect_json_operands(val, out, depth + 1);
            }
        }
        _ => {}
    }
}

/// Add to an exec approval's blast radius what the command will run on: a
/// content hash of each operand that names an existing regular file, wherever it
/// resolves (`operand_hashes`), and the environment changes this process made
/// (`env_changes`, sorted). Nothing is added when there is neither, so the
/// token of a command that names no file and follows no `set_env` is as it was.
fn bind_exec_context(
    builtin: &str,
    targets: &[String],
    radius: &mut Json,
) -> Result<(), SafetyError> {
    let mut operands: Vec<String> = Vec::new();
    for t in targets {
        operand_candidates(t, &mut operands);
    }
    collect_json_operands(radius, &mut operands, 0);
    if let Some(command) = radius.get("command").and_then(Json::as_str) {
        operand_candidates(command, &mut operands);
        for word in command.split_whitespace() {
            operand_candidates(word.trim_matches(['\x27', '"']), &mut operands);
        }
    }
    // The words of a command run by `ish -b`, whole: its `command` text joins
    // them with spaces, so `-File 'a b.ps1'` would otherwise be two words.
    EXEC_ARGV.with(|argv| {
        for word in argv.borrow().iter() {
            operand_candidates(word, &mut operands);
        }
    });
    // The file a `<` redirection reads is bound by its content, as a file named
    // in the words is (`env cat < f` and the same line after `f` changed are
    // two actions).
    EXEC_REDIRS_CTX.with(|redirs| {
        for r in redirs.borrow().iter() {
            if let Some(path) = r.strip_prefix('<') {
                operand_candidates(path, &mut operands);
            }
        }
    });
    let mut seen = std::collections::HashSet::new();
    operands.retain(|o| !o.is_empty() && !o.starts_with('-') && seen.insert(o.clone()));
    // Past the bound, a name is not looked at, so a file named there would go
    // unbound: refuse rather than drop it silently.
    if operands.len() > OPERAND_CANDIDATE_LIMIT {
        return Err(unbindable_refusal(
            builtin,
            &format!(
                "this command has more than {OPERAND_CANDIDATE_LIMIT} distinct words to check for \
                 workspace files; an approval cannot bind them all"
            ),
        ));
    }
    bind_operand_hashes(builtin, operands, radius)
}

/// Bind a network approval to what the request sends (round 89 S-M3): each
/// String of the call (its targets and blast radius, nested values included)
/// that names an existing file is bound by its content, as an exec approval
/// binds the files a command names, so `scp_upload("up.txt", ...)`,
/// `gh.pr("create", "--body-file", "up.txt")` and `ai(p, {images: [...]})`
/// approved for one file do not send another; and the environment this
/// process changed. A body the builtin sends is bound by the builtin itself
/// (a hash in its blast radius). A String is not split into words: a request
/// body or a prompt is text, not a list of files, so only a whole String, and
/// the name after an `=` or a leading `@` of a flag (`--body-file=x`), is tried.
fn bind_network_context(
    builtin: &str,
    targets: &[String],
    radius: &mut Json,
) -> Result<(), SafetyError> {
    fn strings(v: &Json, out: &mut Vec<String>, depth: usize) {
        if depth > 16 {
            return;
        }
        match v {
            Json::String(s) => out.push(s.clone()),
            Json::Array(items) => items.iter().for_each(|i| strings(i, out, depth + 1)),
            Json::Object(map) => {
                for (k, val) in map {
                    if !matches!(k.as_str(), "operand_hashes" | "env_changes") {
                        strings(val, out, depth + 1);
                    }
                }
            }
            _ => {}
        }
    }
    let mut texts: Vec<String> = targets.to_vec();
    strings(radius, &mut texts, 0);
    let mut operands = Vec::new();
    for t in texts {
        if t.is_empty() || t.len() > OPERAND_SPLIT_MAX_CHARS || t.contains(['\n', '\r', '\0']) {
            continue;
        }
        let mut words = Vec::new();
        push_name_variants(&t, &mut words);
        word_forms(&t, &mut words);
        for w in words {
            push_path_spellings(w, &mut operands);
        }
    }
    let mut seen = std::collections::HashSet::new();
    operands.retain(|o| !o.is_empty() && !o.starts_with('-') && seen.insert(o.clone()));
    bind_operand_hashes(builtin, operands, radius)
}

/// Add to `radius` a content hash of each of `operands` that names an existing
/// regular file (`operand_hashes`) and the environment changes this process
/// made (`env_changes`); see [`bind_exec_context`].
fn bind_operand_hashes(
    builtin: &str,
    operands: Vec<String>,
    radius: &mut Json,
) -> Result<(), SafetyError> {
    let mut hashes = serde_json::Map::new();
    let mut files = std::collections::HashSet::new();
    for operand in operands {
        if names_a_remote_share(&operand) || !std::path::Path::new(&operand).is_file() {
            continue;
        }
        // A relative name resolves from the working directory, so it can reach
        // outside the workspace through a link or `..`: it is bound wherever it
        // resolves. An absolute path outside the workspace names a program or
        // file of the system and is not bound, so a tool upgrade does not
        // change every token that names it.
        let p = std::path::Path::new(&operand);
        let absolute = p.is_absolute() || operand.starts_with(['/', '\\']);
        if absolute && !within_workspace(&operand) {
            continue;
        }
        // One file named in two spellings (`x`, `./x`) counts once.
        let file = std::fs::canonicalize(&operand)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| operand.clone());
        if !files.insert(file.clone()) {
            continue;
        }
        if hashes.len() >= OPERAND_HASH_LIMIT {
            return Err(unbindable_refusal(
                builtin,
                &format!(
                    "this command names more than {OPERAND_HASH_LIMIT} workspace files; an \
                     approval cannot bind them all"
                ),
            ));
        }
        // A file inside the workspace is bound by its content. One outside it
        // (reached through a link, or named by an absolute path) is bound by its
        // size and modification time only: a content hash in a token the agent
        // sees would let it confirm guesses about a file it may not read.
        // A file an approved program wrote earlier in this run, and that has
        // not changed since, is bound by its path: its content is the product
        // of that approved command (`tar -cf out/a.tar src` then `sha256sum
        // out/a.tar`), and differs from run to run, so a content hash would
        // never let the operator approve the script once.
        let hash = if within_workspace(&operand) {
            let hash = file_hash16(&operand).unwrap_or_else(|| "unreadable".to_string());
            let product = RUN_PRODUCTS
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&file)
                .is_some_and(|h| *h == hash);
            if product {
                RUN_PRODUCT_BINDING.to_string()
            } else {
                hash
            }
        } else {
            std::fs::metadata(&operand)
                .map(|m| {
                    let mtime = m
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_nanos())
                        .unwrap_or(0);
                    format!("{OUTSIDE_STAMP}{}:{}", m.len(), mtime)
                })
                .unwrap_or_else(|_| format!("{OUTSIDE_STAMP}unreadable"))
        };
        hashes.insert(operand, Json::String(hash));
    }
    let env: Vec<Json> = ENV_CHANGES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .map(|(k, v)| json!([k, v]))
        .collect();
    if hashes.is_empty() && env.is_empty() {
        return Ok(());
    }
    if !radius.is_object() {
        let old = std::mem::take(radius);
        *radius = if old.is_null() {
            json!({})
        } else {
            json!({ "detail": old })
        };
    }
    if let Some(map) = radius.as_object_mut() {
        if !hashes.is_empty() {
            map.insert("operand_hashes".to_string(), Json::Object(hashes));
        }
        if !env.is_empty() {
            map.insert("env_changes".to_string(), Json::Array(env));
        }
    }
    Ok(())
}

/// The prefix of the binding of a file outside the workspace: its size and
/// modification time, which the token binds and the agent is not shown.
const OUTSIDE_STAMP: &str = "stamp:";

/// Remove from the blast radius an agent is shown the bindings of files outside
/// the workspace (see [`bind_exec_context`]), after the token has been computed
/// over them. A `../../Windows/win.ini` operand printed its size and
/// nanosecond modification time before any approval, and its presence said the
/// file exists (round 89 S-M5). The token still binds them.
fn hide_outside_stamps(radius: &mut Json) {
    let Some(map) = radius.as_object_mut() else {
        return;
    };
    let emptied = match map.get_mut("operand_hashes").and_then(Json::as_object_mut) {
        Some(hashes) => {
            hashes.retain(|_, v| !v.as_str().is_some_and(|s| s.starts_with(OUTSIDE_STAMP)));
            hashes.is_empty()
        }
        None => false,
    };
    if emptied {
        map.remove("operand_hashes");
    }
}

/// The refusal of an exec whose approval cannot bind everything the command
/// names (see [`bind_exec_context`]).
fn unbindable_refusal(builtin: &str, message: &str) -> SafetyError {
    SafetyError {
        code: ErrorCode::PolicyDeny,
        message: format!("{builtin}: {message}"),
        builtin: builtin.to_string(),
        hint: "split the command so each call names fewer files; nothing was run".to_string(),
        approval: None,
        did_you_mean: Vec::new(),
        expected: String::new(),
        got: String::new(),
        extra: serde_json::Map::new(),
    }
}

/// A safety refusal/failure carrying a stable code and an actionable hint.
/// Implements [`std::error::Error`] so it threads through `anyhow`/`?`.
#[derive(Debug, Clone)]
pub struct SafetyError {
    pub code: ErrorCode,
    pub message: String,
    pub builtin: String,
    pub hint: String,
    pub approval: Option<ApprovalDescriptor>,
    /// Nearest existing builtin names for a misspelled call. Emitted **only**
    /// when non-empty, and only ever containing names that really exist — an
    /// empty list is the honest answer when nothing is close, which costs an
    /// agent fewer tokens than a confident wrong guess costs it retries.
    pub did_you_mean: Vec<String>,
    /// What the call wanted, as a bare type/shape name, and what it received.
    /// The same facts `message` states in prose, but machine-readable: an agent
    /// repairing a `E_BAD_ARG` should not have to parse English to learn that an
    /// `Int` was wanted where a `Str` arrived. Both empty when not applicable.
    pub expected: String,
    pub got: String,
    /// Fields a script added to its own error (`error(message, {field: ...})`),
    /// merged into the structured record after the standard ones, which they
    /// cannot replace. Empty for every error the shell raises itself.
    pub extra: serde_json::Map<String, serde_json::Value>,
}

impl SafetyError {
    /// Whether `try` must let this refusal through. In agent mode the policy
    /// refusals (`E_NEEDS_APPROVAL`, `E_OUTSIDE_WORKSPACE`, `E_POLICY_DENY`) are
    /// not catchable: a script that swallowed one would report success for work
    /// the policy stopped. Human mode keeps them catchable.
    pub fn is_uncatchable_in_agent_mode(&self) -> bool {
        current_mode() == Mode::Agent
            && matches!(
                self.code,
                ErrorCode::NeedsApproval | ErrorCode::OutsideWorkspace | ErrorCode::PolicyDeny
            )
    }

    /// Whether this failure, as reported, is worth re-running with a correction.
    ///
    /// The class answers for most codes. An unknown builtin is the exception
    /// that depends on the call: a misspelling with a real candidate is retried
    /// under that candidate, but a name with nothing close fails the same way
    /// every time.
    pub fn is_retryable(&self) -> bool {
        match self.code {
            ErrorCode::UnknownBuiltin => !self.did_you_mean.is_empty(),
            // An undone step stays undone: the same call fails the same way.
            ErrorCode::BadState if self.extra.contains_key("already_undone") => false,
            code => code.retryable(),
        }
    }

    /// The structured JSON form an agent reads programmatically.
    ///
    /// The prose fields name paths and echo the arguments of the failed call, so
    /// a secret-shaped name (`AWS_SECRET_ACCESS_KEY=AKIA….txt`) reaches them
    /// verbatim. They get the same redaction as the output of a successful call,
    /// when redaction is on.
    ///
    /// The whole object is redacted once, after it is built, so that no carrier
    /// is missed: a secret used as the *key* of a script's extra field, a secret
    /// in `did_you_mean` (an unknown field named after one) and the `targets`
    /// and `blast_radius` of an approval record (which echo the call's
    /// arguments) are scrubbed like the prose fields. The approval token itself
    /// is a capability, not a secret, and is kept.
    pub fn to_json(&self) -> Json {
        let mut err = json!({
            "code": self.code.as_str(),
            "message": self.message,
            "builtin": self.builtin,
            "hint": self.hint,
            "retryable": self.is_retryable(),
        });
        if let Some(a) = &self.approval {
            err["approval"] = serde_json::to_value(a).unwrap_or(Json::Null);
        }
        if !self.did_you_mean.is_empty() {
            err["did_you_mean"] = serde_json::to_value(&self.did_you_mean).unwrap_or(Json::Null);
        }
        // Emitted only as a pair, and only when populated — a lone `expected` tells
        // an agent nothing it cannot already read in `hint`, and costs tokens.
        if !self.expected.is_empty() && !self.got.is_empty() {
            err["expected"] = Json::String(self.expected.clone());
            err["got"] = Json::String(self.got.clone());
        }
        // A script's own fields go in after the standard ones and never replace
        // them. `error` refuses such a field before it gets here (E_BAD_ARG), so
        // this guard only holds for an extra built some other way.
        if let Some(object) = err.as_object_mut() {
            for (key, value) in &self.extra {
                if object.contains_key(key) {
                    continue;
                }
                object.insert(key.clone(), value.clone());
            }
        }
        if redaction_enabled() {
            // Each field is judged by its name too (`{token: "abc"}` is a secret
            // whatever its text looks like), and a key with a secret's shape is
            // renamed, as in a Record result.
            redact_json(&mut err);
        }
        json!({ "error": err })
    }
}

impl std::fmt::Display for SafetyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Deterministic single-line rendering; the JSON form is authoritative.
        write!(f, "{}", self.to_json())
    }
}

impl std::error::Error for SafetyError {}

// ════════════════════════════════════════════════════════════════════════
// Workspace jail (§7.4)
// ════════════════════════════════════════════════════════════════════════

/// The workspace root. `IRONSHELL_WORKSPACE` if set, else the current directory.
///
/// The fallback is the *live* working directory, so in an unpinned process a
/// `cd` moves the jail and the audit log with it. [`pin_workspace_root`] stops
/// that by setting the variable once, at startup, in agent mode.
pub fn workspace_root() -> PathBuf {
    if let Ok(w) = std::env::var("IRONSHELL_WORKSPACE") {
        // Always absolute. A relative root (`--workspace proj`) made
        // `resolve_path_str` return a relative path that the jail then joined to
        // the root a second time: `../x` was judged as `proj/x` and written as
        // `x`, outside the workspace.
        let w = PathBuf::from(w);
        if w.is_absolute() {
            w
        } else {
            std::path::absolute(&w).unwrap_or(w)
        }
    } else if let Ok(pinned) = std::env::var(PINNED_ROOT_ENV) {
        PathBuf::from(pinned)
    } else {
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
    }
}

/// Where [`pin_workspace_root`] records the root. It is separate from
/// `IRONSHELL_WORKSPACE` because that variable also makes a relative path resolve
/// against the workspace, and a pin must not: after `cd sub`, `echo x > f` still
/// means `sub/f`.
const PINNED_ROOT_ENV: &str = "IRONSHELL_PINNED_ROOT";

/// Fix the workspace root for this process: in agent mode, with
/// `IRONSHELL_WORKSPACE` unset, record the canonical current directory.
///
/// Called once by the binary after the mode is decided and before any work
/// starts. After it, a `cd` moves the working directory but not the jail or
/// the audit log, and a relative path still follows the working directory. A
/// child `ish` inherits the variable (it is in `CONFINING_ENV`), so it shares
/// the same root. A variable the operator set, including `--workspace`, is
/// left as it is. Human mode is unchanged. Library callers that never call
/// this are covered by the audit log's path-change marker instead.
static STARTUP_CWD: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

fn startup_cwd() -> PathBuf {
    STARTUP_CWD
        .get_or_init(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")))
        .clone()
}

/// Resolve a relative governance or audit path configured via an environment
/// variable (`IRONSHELL_RBAC_CONFIG`, `IRONSHELL_AUDIT_LOG`,
/// `IRONSHELL_AUDIT_KEY_FILE`, `IRONSHELL_AUDIT_SINK`) against the pinned
/// workspace root (or startup working directory) rather than the mutable
/// process CWD so `cd` cannot drift protection away from the configured file.
fn resolve_governance_env_path(raw: PathBuf) -> PathBuf {
    if raw.is_absolute() {
        raw
    } else if std::env::var_os("IRONSHELL_WORKSPACE").is_some()
        || std::env::var_os(PINNED_ROOT_ENV).is_some()
    {
        workspace_root().join(raw)
    } else {
        startup_cwd().join(raw)
    }
}

pub fn pin_workspace_root() {
    let _ = startup_cwd();
    let _ = audit_principal();
    if current_mode() != Mode::Agent
        || std::env::var_os("IRONSHELL_WORKSPACE").is_some()
        || std::env::var_os(PINNED_ROOT_ENV).is_some()
    {
        return;
    }
    let Ok(cwd) = std::env::current_dir() else {
        return;
    };
    let canon = cwd.canonicalize().unwrap_or(cwd);
    std::env::set_var(PINNED_ROOT_ENV, strip_verbatim_prefix(&canon));
}

/// `canonicalize` on Windows returns the `\\?\C:\...` form. Strip it for the
/// variable, so the root reads and passes to children as an ordinary path.
/// Verbatim UNC (`\\?\UNC\...`) keeps its prefix, since there is no plain form.
pub(crate) fn strip_verbatim_prefix(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    match s.strip_prefix(r"\\?\") {
        Some(rest) if !rest.starts_with("UNC\\") && rest.as_bytes().get(1) == Some(&b':') => {
            PathBuf::from(rest)
        }
        _ => p.to_path_buf(),
    }
}

/// Whether `path` names the active audit log or the directory holding it.
///
/// Compared lexically after normalising separators, because the target may not
/// exist yet — a truncating write to a path that is about to *become* the log is
/// the same attack as editing the one that is there.
///
/// Compared again after resolving symlinks, and by file identity too.
/// The lexical test alone let an alias through: a symlink in the workspace
/// whose target is the log passed the jail (the link is inside it) and passed
/// this test (the link's name is not the log's), and `file.write`,
/// `file.append`, `fs.chmod` and others then followed the link and changed the
/// log. A hard link is the same alias with no link to resolve, so it is
/// matched by file identity: device and inode on Unix, volume serial and file
/// index on Windows (see [`same_existing_file`]).
pub fn is_audit_artifact(path: &str) -> bool {
    is_audit_artifact_inner(path, audit_path())
}

/// [`is_audit_artifact`] judged as agent mode judges it (defaulting to
/// `<workspace>/.ironshell/audit.log` when `IRONSHELL_AUDIT_LOG` is unset),
/// even when the current process is in human mode. Used by `--explain`.
pub fn is_audit_artifact_as_agent(path: &str) -> bool {
    let log = audit_path().or_else(|| Some(workspace_root().join(".ironshell").join("audit.log")));
    is_audit_artifact_inner(path, log)
}

fn is_audit_artifact_inner(path: &str, log: Option<PathBuf>) -> bool {
    let p = path.replace('\\', "/");
    if p.trim_end_matches('/').is_empty() {
        return false;
    }
    // The append-only sink is evidence too. It is normally outside the
    // workspace — that is the point of it — but nothing forces that, and a
    // sink placed inside the jail would otherwise be an ordinary writable
    // file that any `file.write` could clobber.
    let sink = std::env::var_os("IRONSHELL_AUDIT_SINK")
        .map(PathBuf::from)
        .filter(|s| !s.as_os_str().is_empty())
        .map(resolve_governance_env_path);
    if sink.is_none() && log.is_none() {
        return false;
    }
    // Judged where the path resolves, not as it is spelled: `.ironshell/../x`
    // is the workspace, and matching its prefix refused it (a false refusal
    // that failed closed). A path that will not resolve is refused, because
    // nothing can then say where it lands.
    let Some(candidates) = judged_forms(path) else {
        return true;
    };
    let hit = |target: &Path| {
        let forms = audit_forms(target);
        candidates.iter().any(|c| forms.contains(c)) || same_existing_file(Path::new(path), target)
    };
    if let Some(sink) = &sink {
        if hit(sink) {
            return true;
        }
    }

    match log {
        Some(log) => {
            if hit(&log) {
                return true;
            }
            // The containing directory too, so `rm -r .ironshell` is caught — but
            // **only when that directory is ours**. The first version
            // protected the parent unconditionally, which meant an
            // `IRONSHELL_AUDIT_LOG` pointing at `/tmp/x.log` made the whole of
            // `/tmp` unwritable. A guard that swallows a shared directory
            // because a file was placed in it is a denial of service, not a
            // control.
            match log.parent() {
                Some(dir) if dir.file_name().is_some_and(|n| n == ".ironshell") => {
                    in_guarded_dir(&candidates, dir)
                }
                _ => false,
            }
        }
        None => false,
    }
}

/// Whether any of `candidates` (resolved forms, from [`judged_forms`]) is the
/// `.ironshell` directory `dir` or inside it, other than inside its `tmp/`.
///
/// `tmp/` is where `fs_tempfile` and `fs_tempdir` create things in agent mode,
/// and refusing writes there made both useless to an agent. It is matched as
/// the fixed spelling `<dir>/tmp/` under each form of `dir`, never by where
/// `tmp` itself resolves: since the candidates are resolved, a link under
/// `tmp/`, or a `tmp` replaced by a link, that leads back into `.ironshell/`
/// lands outside the exception and is still refused. `tmp` itself is not
/// inside the exception, so it cannot be removed or replaced by a guarded write.
fn in_guarded_dir(candidates: &[String], dir: &Path) -> bool {
    let dirs = audit_forms(dir);
    candidates.iter().any(|c| {
        dirs.iter().any(|d| {
            !d.is_empty()
                && (c == d || c.starts_with(&format!("{d}/")))
                && !c.starts_with(&format!("{d}/tmp/"))
        })
    })
}

/// Where `path` lands, as strings comparable with [`audit_forms`]: lowercased,
/// `/` separators, symlinks and `..` resolved. That is the reading the jail
/// judges ([`resolve_for_jail`]). On Windows the Win32 reading is judged too,
/// since it removes `..` as text before the file system sees the path, so a
/// path must stay clear of the audit directory under both. `None` when either
/// reading cannot be resolved; the callers then refuse.
fn judged_forms(path: &str) -> Option<Vec<String>> {
    let norm = |p: PathBuf| {
        p.to_string_lossy()
            .replace('\\', "/")
            .trim_end_matches('/')
            .to_ascii_lowercase()
    };
    let jail = norm(resolve_for_jail(path)?);
    #[cfg(windows)]
    let forms = vec![jail, norm(resolve_walked(win32_path(path))?)];
    #[cfg(not(windows))]
    let forms = vec![jail];
    Some(forms)
}

/// The spellings of `path` that [`is_audit_artifact`] compares: the lexical
/// form, and the form with symlinks resolved (through the nearest existing
/// ancestor, so a path that does not exist yet still resolves its directory).
/// Lowercased with `/` separators, since Windows paths compare that way.
fn audit_forms(path: &Path) -> Vec<String> {
    let norm = |s: &str| {
        s.replace('\\', "/")
            .trim_end_matches('/')
            .to_ascii_lowercase()
    };
    let mut forms = vec![norm(&path.to_string_lossy())];
    if let Some(real) = resolve_existing_prefix(path) {
        let real = norm(&real.to_string_lossy());
        if !forms.contains(&real) {
            forms.push(real);
        }
    }
    forms
}

/// `path` with symlinks resolved: canonicalised outright when it exists, else
/// its nearest existing ancestor canonicalised and the missing tail re-joined.
fn resolve_existing_prefix(path: &Path) -> Option<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else if let Some(absolute) = drive_relative_absolute(path) {
        absolute
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    let mut tail = Vec::new();
    let mut cursor = absolute.as_path();
    loop {
        if let Ok(real) = std::fs::canonicalize(cursor) {
            let mut out = real;
            for part in tail.iter().rev() {
                out.push(part);
            }
            return Some(out);
        }
        tail.push(cursor.file_name()?.to_os_string());
        cursor = cursor.parent()?;
    }
}

/// Whether `path` names a file that configures the gate itself: the RBAC
/// config (`IRONSHELL_RBAC_CONFIG`, else `<workspace>/.ironshell/rbac.toml` whether or
/// not it exists yet) or the audit chain key (`IRONSHELL_AUDIT_KEY_FILE`).
///
/// Both are read when a process starts, and the Python SDK starts one per
/// call, so a jailed write to either would govern the next call: an agent
/// could grant itself roles, or choose the key its log is chained with. The
/// default config's `.ironshell` directory is covered too, so it cannot be renamed
/// away or replaced by a link. Matched the way [`is_audit_artifact`] matches,
/// aliases included.
pub fn is_governance_file(path: &str) -> bool {
    if path.replace('\\', "/").trim_end_matches('/').is_empty() {
        return false;
    }
    // Judged where it resolves, and refused when it will not resolve (see
    // `is_audit_artifact`).
    let Some(candidates) = judged_forms(path) else {
        return true;
    };
    let names = |target: &Path| {
        let forms = audit_forms(target);
        candidates.iter().any(|c| forms.contains(c)) || same_existing_file(Path::new(path), target)
    };
    // Always protect `<workspace>/.ironshell/` (except `.ironshell/tmp/`), even
    // when `IRONSHELL_RBAC_CONFIG` or `IRONSHELL_AUDIT_LOG` point elsewhere: a
    // subsequent session without those overrides reads governance and audit
    // state from `<workspace>/.ironshell/`.
    let ws_dir = workspace_root().join(".ironshell");
    if in_guarded_dir(&candidates, &ws_dir) {
        return true;
    }
    let mut files = vec![ws_dir.join("rbac.toml")];
    if let Some(config) = std::env::var_os("IRONSHELL_RBAC_CONFIG") {
        if !config.is_empty() {
            files.push(resolve_governance_env_path(PathBuf::from(config)));
        }
    }
    if let Some(key) = std::env::var_os("IRONSHELL_AUDIT_KEY_FILE") {
        if !key.is_empty() {
            files.push(resolve_governance_env_path(PathBuf::from(key)));
        }
    }
    files.iter().any(|f| names(f))
}

/// Why a write to `path` is refused when it is one `guard` protects, for a
/// builtin whose writes `guard` never sees: `apply` writes the paths its plan
/// names, and an archive extraction writes paths only the archive names. None
/// outside the jail, as in `guard`.
pub fn protected_write_refusal(path: &str) -> Option<&'static str> {
    let mode = current_mode();
    if !jail_enforced(mode) {
        return None;
    }
    if is_audit_artifact(path) {
        Some("the audit log or its directory")
    } else if is_governance_file(path) {
        Some("a file that configures this shell's access control or audit key")
    } else if mode == Mode::Agent && is_git_control_path(path) {
        Some("inside a .git directory, whose config and hooks git runs")
    } else {
        None
    }
}

/// Extract the resolved gitdir (and optional commondir) from a `.git` regular
/// file containing `gitdir: <target>` (git worktrees and submodules).
fn dot_git_file_targets(dot_git: &Path) -> Vec<PathBuf> {
    let Ok(meta) = std::fs::metadata(dot_git) else {
        return Vec::new();
    };
    if !meta.is_file() || meta.len() > 4096 {
        return Vec::new();
    }
    let Ok(text) = std::fs::read_to_string(dot_git) else {
        return Vec::new();
    };
    let Some(first) = text.lines().next() else {
        return Vec::new();
    };
    let Some(raw) = first.trim().strip_prefix("gitdir:") else {
        return Vec::new();
    };
    let raw = raw.trim();
    if raw.is_empty() {
        return Vec::new();
    }
    let base = dot_git.parent().unwrap_or_else(|| Path::new("."));
    let gitdir = if Path::new(raw).is_absolute() {
        PathBuf::from(raw)
    } else {
        base.join(raw)
    };
    let mut out = vec![gitdir.clone()];
    // Worktrees also carry a `commondir` pointer to the shared repository's
    // config and hooks directory.
    let common_file = gitdir.join("commondir");
    if let Ok(cm) = std::fs::metadata(&common_file) {
        if cm.is_file() && cm.len() <= 4096 {
            if let Ok(ct) = std::fs::read_to_string(&common_file) {
                let raw_c = ct.lines().next().unwrap_or("").trim();
                if !raw_c.is_empty() {
                    let common = if Path::new(raw_c).is_absolute() {
                        PathBuf::from(raw_c)
                    } else {
                        gitdir.join(raw_c)
                    };
                    out.push(common);
                }
            }
        }
    }
    out
}

/// Whether `dir` looks like a git directory to git's discovery: a `HEAD` file
/// with an `objects` and a `refs` directory beside it. Over-approximates git's
/// own test (which also reads `HEAD`), so it errs toward a refusal.
fn looks_like_git_dir(dir: &Path) -> bool {
    dir.join("HEAD").is_file() && dir.join("objects").is_dir() && dir.join("refs").is_dir()
}

/// Whether the last component of `dir` is `.git` (any case on Windows).
fn is_dot_git_dir(dir: &Path) -> bool {
    dir.file_name().is_some_and(|n| {
        let n = n.to_string_lossy();
        if cfg!(windows) {
            n.eq_ignore_ascii_case(".git")
        } else {
            n == ".git"
        }
    })
}

/// The git directory that `git`, started in `start`, would discover as a bare
/// repository, when that directory is not a `.git` folder: one the agent could
/// have built itself (a `HEAD`, `objects/` and `refs/` with its own `config`,
/// whose `core.worktree` points back at the workspace). `None` when discovery
/// would find a `.git` folder or file first, or nothing inside the workspace.
///
/// Only a path named `.git`, or a `gitdir:` target, is write-protected
/// ([`is_git_control_path`]), so only those hold a config the agent cannot have
/// written. A config the agent wrote can name programs git runs on its own
/// (`diff.<x>.textconv`, `filter.<y>.clean`, `core.fsmonitor`,
/// `core.hooksPath`, `gpg.program`, ...): `git_blame` ran a textconv command
/// with no approval that way (round 87 S-H5). The walk mirrors git's: at each
/// directory up to the workspace root, a `.git` entry wins, then the directory
/// itself as a bare repository.
pub(crate) fn untrusted_git_dir(start: &Path) -> Option<PathBuf> {
    let ws = workspace_root();
    let ws = std::fs::canonicalize(&ws).unwrap_or(ws);
    let ws = strip_verbatim_prefix(&ws);
    let start = if start.is_absolute() {
        start.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(start)
    };
    let start = std::fs::canonicalize(&start).unwrap_or(start);
    let start = strip_verbatim_prefix(&start);
    let mut cursor = Some(start.as_path());
    let mut depth = 0usize;
    while let Some(dir) = cursor {
        if depth >= 64 || !dir.starts_with(&ws) {
            return None;
        }
        depth += 1;
        if is_dot_git_dir(dir) || dir.join(".git").exists() {
            return None;
        }
        if looks_like_git_dir(dir) {
            return Some(dir.to_path_buf());
        }
        if dir == ws {
            return None;
        }
        cursor = dir.parent();
    }
    None
}

/// In agent mode, refuse to run `git` where it would read a repository whose
/// config the agent could have written: see [`untrusted_git_dir`]. The `git`
/// builtins also pass `-c safe.bareRepository=explicit`, which makes git 2.38
/// and later refuse the same layout; this check does not depend on the version.
pub(crate) fn refuse_untrusted_git_dir(builtin: &str, start: &Path) -> anyhow::Result<()> {
    if current_mode() != Mode::Agent {
        return Ok(());
    }
    let Some(dir) = untrusted_git_dir(start) else {
        return Ok(());
    };
    let shown = dir
        .strip_prefix(workspace_root())
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| dir.display().to_string());
    Err(policy_deny(
        builtin,
        format!(
            "{builtin}: '{shown}' is a git directory that is not a .git folder, so its config \
             could have been written by the agent and could make git run a program; NOTHING WAS RUN"
        ),
        "run the git builtins in a work tree whose repository is its .git folder (git_init \
         makes one), not inside a bare repository or a folder laid out as one",
    ))
}

/// Whether `path` is a `.git` entry or lies under one (or under the `gitdir:`
/// target of a `.git` file), with dangling symlinks resolved.
///
/// Git runs commands named in a repository's own files: `core.fsmonitor` in
/// `.git/config` runs on `git status` and `git diff`, and `.git/hooks/*` run on
/// checkout, commit and merge. Those git builtins are ReadLocal or approved by
/// their git verb, so an agent that could write `.git/config` and then call
/// `git_status` would run a program nobody approved. A `.git` *file* is covered
/// too, since its `gitdir:` line chooses which config is read.
pub fn is_git_control_path(path: &str) -> bool {
    if path.replace('\\', "/").trim_end_matches('/').is_empty() {
        return false;
    }
    let Some(candidates) = judged_forms(path) else {
        return true;
    };
    let mut all_forms = candidates.clone();
    for f in audit_forms(Path::new(path)) {
        if !all_forms.contains(&f) {
            all_forms.push(f);
        }
    }
    if all_forms
        .iter()
        .any(|form| form.split('/').any(|part| part == ".git"))
    {
        return true;
    }
    // Check `.git` files (worktrees / submodules) in the workspace root and
    // ancestors of the target path so writes into their `gitdir:` target are
    // protected even when the target path itself has no `.git` segment.
    let mut checked_dirs: Vec<PathBuf> = Vec::new();
    let ws = workspace_root();
    checked_dirs.push(ws.clone());
    if let Some(resolved) = resolve_for_jail(path) {
        let mut cursor = resolved.parent();
        let mut depth = 0usize;
        while let Some(dir) = cursor {
            if depth >= 32 {
                break;
            }
            depth += 1;
            let owned = dir.to_path_buf();
            if !checked_dirs.contains(&owned) {
                checked_dirs.push(owned);
            }
            cursor = dir.parent();
        }
    }
    for dir in checked_dirs {
        let dot_git = dir.join(".git");
        for target_dir in dot_git_file_targets(&dot_git) {
            let mut gforms = audit_forms(&target_dir);
            if let Some(jf) = judged_forms(&target_dir.to_string_lossy()) {
                for f in jf {
                    if !gforms.contains(&f) {
                        gforms.push(f);
                    }
                }
            }
            if candidates.iter().any(|c| {
                gforms
                    .iter()
                    .any(|g| !g.is_empty() && (c == g || c.starts_with(&format!("{g}/"))))
            }) {
                return true;
            }
        }
    }
    false
}

/// Whether two existing paths are the same file, hard links included.
///
/// On Unix this compares device and inode. On Windows it compares the volume
/// serial number and the 64-bit file index, which NTFS assigns per file however
/// many names link to it. A path that cannot be opened answers false.
#[cfg(unix)]
fn same_existing_file(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (std::fs::metadata(a), std::fs::metadata(b)) {
        (Ok(x), Ok(y)) => x.dev() == y.dev() && x.ino() == y.ino(),
        _ => false,
    }
}

#[cfg(windows)]
fn same_existing_file(a: &Path, b: &Path) -> bool {
    match (windows_file_id(a), windows_file_id(b)) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

#[cfg(not(any(unix, windows)))]
fn same_existing_file(_a: &Path, _b: &Path) -> bool {
    false
}

/// Platform file identity `(device/volume, inode/file-index)` of `path`,
/// following links. Returns `None` if the file cannot be opened or queried.
#[cfg(unix)]
pub(crate) fn file_identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.dev(), meta.ino()))
}

#[cfg(windows)]
pub(crate) fn file_identity(path: &Path) -> Option<(u64, u64)> {
    windows_file_id(path).map(|(vol, idx)| (u64::from(vol), idx))
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn file_identity(_path: &Path) -> Option<(u64, u64)> {
    None
}

/// `(volume serial number, file index)` of `path`, from
/// `GetFileInformationByHandle`. Std does not expose these on stable Rust, so
/// the call is declared here rather than adding a crate for one function.
#[cfg(windows)]
fn windows_file_id(path: &Path) -> Option<(u32, u64)> {
    let info = by_handle_information(path)?;
    let index = (u64::from(info.file_index_high) << 32) | u64::from(info.file_index_low);
    Some((info.volume_serial_number, index))
}

/// `BY_HANDLE_FILE_INFORMATION` from the Windows SDK, laid out to match.
/// Every field is part of the layout; only some of them are read.
#[cfg(windows)]
#[repr(C)]
#[derive(Default)]
#[allow(dead_code)]
struct ByHandleFileInformation {
    file_attributes: u32,
    creation_time: [u32; 2],
    last_access_time: [u32; 2],
    last_write_time: [u32; 2],
    volume_serial_number: u32,
    file_size_high: u32,
    file_size_low: u32,
    number_of_links: u32,
    file_index_high: u32,
    file_index_low: u32,
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn GetFileInformationByHandle(
        h: *mut std::ffi::c_void,
        info: *mut ByHandleFileInformation,
    ) -> i32;
}

/// The `BY_HANDLE_FILE_INFORMATION` of `path`, following links. Std does not
/// expose these on stable Rust, so the call is declared here rather than adding
/// a crate for one function. Shared by [`windows_file_id`] and
/// [`hard_link_count`].
#[cfg(windows)]
fn by_handle_information(path: &Path) -> Option<ByHandleFileInformation> {
    use std::os::windows::fs::OpenOptionsExt;

    // Access 0 asks for metadata only, so a locked or read-only file still
    // opens. Sharing read, write and delete does not block its owner. The
    // backup-semantics flag lets a directory open as well as a file.
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    let file = std::fs::OpenOptions::new()
        .access_mode(0)
        .share_mode(0x7)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .ok()?;
    handle_information(&file)
}

/// The `BY_HANDLE_FILE_INFORMATION` of an open handle, or `None` when the call
/// fails.
#[cfg(windows)]
fn handle_information(file: &std::fs::File) -> Option<ByHandleFileInformation> {
    use std::os::windows::io::AsRawHandle;

    let mut info = ByHandleFileInformation::default();
    // SAFETY: `file` holds a valid open handle for the whole call, and `info`
    // is a writable value whose layout matches BY_HANDLE_FILE_INFORMATION.
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) };
    if ok == 0 {
        return None;
    }
    Some(info)
}

/// The number of hard links to `path` when it is an existing regular file, else
/// `None`. Links are followed, so a symbolic link reports its target's count.
#[cfg(unix)]
pub(crate) fn hard_link_count(path: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(path).ok()?;
    meta.is_file().then(|| meta.nlink())
}

/// The number of hard links to `path` when it is an existing regular file, else
/// `None`, from the file's `GetFileInformationByHandle` record.
#[cfg(windows)]
pub(crate) fn hard_link_count(path: &Path) -> Option<u64> {
    if !std::fs::metadata(path).ok()?.is_file() {
        return None;
    }
    by_handle_information(path).map(|info| u64::from(info.number_of_links))
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn hard_link_count(_path: &Path) -> Option<u64> {
    None
}

/// The refusal for an in-place write to a file with `links` hard links.
/// The operator setting that refuses reads through a hard link under the jail.
pub(crate) const REFUSE_LINKED_READS_ENV: &str = "IRONSHELL_REFUSE_LINKED_READS";

/// Refuse a read of a file with more than one hard link, when the jail is
/// enforced and the operator set `IRONSHELL_REFUSE_LINKED_READS=1`.
///
/// Off by default. A hard link inside the workspace to a file outside it lets a
/// read see that file, and the jail cannot tell where a file's other names are
/// (Unix keeps no list of them). But package stores such as pnpm's hard-link
/// `node_modules` into a store outside the project, so refusing every linked
/// read would break ordinary installs. An operator whose workspace holds no
/// such store, or who must not let a planted link leak a file, turns it on.
pub(crate) fn refuse_hard_linked_read(builtin: &str, path: &str) -> anyhow::Result<()> {
    if std::env::var(REFUSE_LINKED_READS_ENV).as_deref() != Ok("1")
        || !jail_enforced(current_mode())
    {
        return Ok(());
    }
    let resolved = resolve_path_str(path);
    for candidate in [path.to_string(), resolved] {
        if let Some(links) = hard_link_count(Path::new(&candidate)).filter(|n| *n > 1) {
            return Err(policy_deny(
                builtin,
                format!(
                    "'{path}' has {links} hard links, and {REFUSE_LINKED_READS_ENV} refuses reads through a hard link"
                ),
                "read a copy that is not linked, or ask the operator to unset the setting",
            ));
        }
    }
    Ok(())
}

fn hard_link_refusal(builtin: &str, path: &str, links: u64) -> anyhow::Error {
    policy_deny(
        builtin,
        format!(
            "'{path}' has {links} hard links, so writing it in place could change a file outside the workspace"
        ),
        "remove the link or write a new file",
    )
}

/// The number of hard links of an open regular file, or `None` for anything else.
#[cfg(unix)]
fn handle_link_count(file: &std::fs::File) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata().ok()?;
    meta.is_file().then(|| meta.nlink())
}

/// The number of hard links of an open regular file, from its handle.
#[cfg(windows)]
fn handle_link_count(file: &std::fs::File) -> Option<u64> {
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    handle_information(file).map(|info| u64::from(info.number_of_links))
}

#[cfg(not(any(unix, windows)))]
fn handle_link_count(_file: &std::fs::File) -> Option<u64> {
    None
}

/// Refuse an in-place write to a file with more than one hard link, when the
/// jail is enforced. The other names of such a file may lie outside the
/// workspace, and writing through one changes all of them. An atomic replace
/// (write a temporary file, rename it over the target) breaks the link instead,
/// so only in-place writers need this: a redirection, `tee`, `touch`, and the
/// builtins that open an existing file for append or truncate.
///
/// The path is judged as given and as the workspace resolves it, since a builtin
/// may open either form. Reads are not refused: a package store such as pnpm's
/// hard-links node_modules into its store, and reading through a link changes
/// nothing. This check is the fast early refusal by path. The in-place writers
/// also judge the handle they write through, in [`open_in_place`], which catches
/// a link planted after this check.
pub(crate) fn refuse_hard_linked_write(builtin: &str, path: &str) -> anyhow::Result<()> {
    if !jail_enforced(current_mode()) {
        return Ok(());
    }
    let resolved = resolve_path_str(path);
    let mut candidates = vec![path.to_string()];
    if resolved != path {
        candidates.push(resolved);
    }
    for candidate in &candidates {
        if let Some(links) = hard_link_count(Path::new(candidate)).filter(|n| *n > 1) {
            return Err(hard_link_refusal(builtin, path, links));
        }
    }
    Ok(())
}

/// Open `path` for an in-place write, judging the link count of the open handle.
///
/// The file is opened without truncation, and created when missing, so a refused
/// open leaves its contents alone. When the jail is enforced, a regular file with
/// more than one hard link is refused as [`refuse_hard_linked_write`] refuses it.
/// Only then is the file truncated (`append` false) or positioned at its end
/// (`append` true). The check and the truncation share one handle, so a link
/// planted after the path check cannot be missed. An I/O failure comes back as
/// an `io::Error` inside the `anyhow::Error`; [`in_place_error`] names it.
pub(crate) fn open_in_place(
    builtin: &str,
    path: &Path,
    append: bool,
) -> anyhow::Result<std::fs::File> {
    use std::io::{Seek, SeekFrom};
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    if builtin == "posix" {
        commit_deferred_write_audit(&path.display().to_string());
    }
    if jail_enforced(current_mode()) {
        if let Some(links) = handle_link_count(&file).filter(|n| *n > 1) {
            return Err(hard_link_refusal(
                builtin,
                &path.display().to_string(),
                links,
            ));
        }
    }
    if append {
        file.seek(SeekFrom::End(0))?;
    } else if file.metadata()?.is_file() {
        // Only a regular file is truncated: a device such as /dev/null refuses it.
        file.set_len(0)?;
    }
    Ok(file)
}

/// Name the I/O failure inside an [`open_in_place`] error as a write error for
/// `path`. A refusal passes through unchanged.
pub(crate) fn in_place_error(builtin: &str, path: &str, e: anyhow::Error) -> anyhow::Error {
    match e.downcast::<std::io::Error>() {
        Ok(io) => fs_write_error(builtin, path, &io),
        Err(other) => other,
    }
}

/// Whether the jail is enforced. Enforced in agent mode, or whenever the
/// workspace root is set explicitly (humans opting into reproducible jails).
pub(crate) fn jail_enforced(mode: Mode) -> bool {
    mode == Mode::Agent || std::env::var("IRONSHELL_WORKSPACE").is_ok()
}

/// Why the workspace jail would refuse a guarded write to `path`, judged as
/// [`guard`] judges a filesystem target: the same checks, in the same order, but
/// nothing is audited and nothing is written. `None` when the jail lets it
/// through. `path` is the path the write would go to, as
/// [`resolve_path_str`] gives it.
pub fn write_jail_refusal(path: &str) -> Option<String> {
    let mode = current_mode();
    if !jail_enforced(mode) {
        return None;
    }
    if !within_workspace(path) {
        return Some(format!("'{path}' is outside the workspace root"));
    }
    if is_audit_artifact(path) {
        return Some(format!(
            "'{path}' is the audit log or its directory, which is protected and cannot be written by a guarded builtin"
        ));
    }
    if is_governance_file(path) {
        return Some(format!(
            "'{path}' configures this shell's access control or audit key and cannot be written by a guarded builtin"
        ));
    }
    if mode == Mode::Agent && is_git_control_path(path) {
        return Some(format!(
            "'{path}' is inside a .git directory and cannot be written by an agent"
        ));
    }
    None
}

/// [`write_jail_refusal`] judged as agent mode judges it, whatever the current
/// process mode is: used by `--explain` so it predicts agent-mode denials of
/// `.git` control paths, `.ironshell/audit.log` and governance files even when
/// invoked without `--agent`.
pub fn write_jail_refusal_as_agent(path: &str) -> Option<String> {
    let p = Path::new(path);
    let resolved = if let Some(absolute) = drive_relative_absolute(p) {
        keep_trailing_separator(absolute, path)
    } else if p.is_absolute() {
        path.to_string()
    } else {
        join_native(relative_base(), path)
    };
    if !within_workspace(&resolved) {
        return Some(format!("'{path}' is outside the workspace root"));
    }
    if is_audit_artifact_as_agent(&resolved) {
        return Some(format!(
            "'{path}' is the audit log or its directory, which is protected and cannot be written by a guarded builtin"
        ));
    }
    if is_governance_file(&resolved) {
        return Some(format!(
            "'{path}' configures this shell's access control or audit key and cannot be written by a guarded builtin"
        ));
    }
    if is_git_control_path(&resolved) {
        return Some(format!(
            "'{path}' is inside a .git directory and cannot be written by an agent"
        ));
    }
    None
}

/// Resolve a user-supplied path the way an effecting builtin should operate on it.
///
/// Absolute paths are returned unchanged. In a **jailed** context (agent mode, or
/// an explicit `IRONSHELL_WORKSPACE`) a relative path is resolved against the
/// current directory (see [`relative_base`]), made absolute here so the write, the
/// `within_workspace` check and the transaction journal all name one place, and a
/// `cd` moves what a relative path means for reads and writes alike. In plain
/// human mode the path is left as-is, so the OS resolves it against the current
/// directory like any normal shell.
pub fn resolve_path_str(path: &str) -> String {
    // A verbatim, device or NT spelling of a drive path (`//?/C:/x`, `\??\C:\x`)
    // is the drive path it names (round 100a S-H1): the jail, the key checks and
    // the write all see one spelling. A share or device stays as written; every
    // caller refuses or skips it unprobed (see `names_a_remote_share`).
    let peeled = if cfg!(windows) {
        if !matches!(canonical_local_path(path), PathSpelling::Local(_)) {
            // `\??\UNC\host\s` is not root-relative: joined to the drive, it
            // read as a local path outside the workspace, not as a share.
            return path.to_string();
        }
        strip_device_prefix(path)
    } else {
        None
    };
    let path = peeled.as_deref().unwrap_or(path);
    let p = std::path::Path::new(path);
    // A Windows drive-relative path (`C:foo`, `C:..`) is the drive's current
    // directory plus the rest, whatever the mode: the OS reads it that way, so
    // the jail, the journal and the write must all be told that one place.
    if let Some(absolute) = drive_relative_absolute(p) {
        return keep_trailing_separator(absolute, path);
    }
    if p.is_absolute() || !jail_enforced(current_mode()) {
        path.to_string()
    } else {
        // A relative path means what it means to any program: the working
        // directory, which `cd` moves. The jail judges the result.
        join_native(relative_base(), path)
    }
}

/// The directory a relative path is taken against in a jailed context: the
/// working directory, so that after `cd sub`, `file.write("x")`, `file.read("x")`
/// and `ls("..")` all mean the same place, with or without `--workspace`.
///
/// With an explicit workspace the working directory counts only while it is
/// inside it (it is, from `ish --workspace`, which starts there, and a `cd` out
/// is refused by the jail). A library caller or a child process that set
/// `IRONSHELL_WORKSPACE` and runs from somewhere else has no working directory
/// the jail could call its own, so its relative paths are the workspace's.
fn relative_base() -> PathBuf {
    let cwd = std::env::current_dir().ok();
    if std::env::var_os("IRONSHELL_WORKSPACE").is_some() {
        let root = workspace_root();
        match cwd {
            Some(c) if within_root(&c.to_string_lossy(), &root) => c,
            _ => root,
        }
    } else {
        cwd.unwrap_or_else(workspace_root)
    }
}

/// Make the working directory the workspace root when the process was started
/// outside it, in a jailed context. Returns the directory entered, if it moved.
///
/// A relative write resolves against [`relative_base`] (the workspace when the
/// working directory is outside it) while a read or a listing is handed to the
/// OS, which uses the working directory, so with the two apart `file.write("x")`
/// and `file.read("x")` named different files. Starting in the workspace makes
/// both the same place. `ish --workspace` does this for a script or `-c`; a
/// long-running server (`ish agent serve`) calls this at startup as well.
pub fn enter_workspace_if_outside() -> Option<PathBuf> {
    if !jail_enforced(current_mode()) {
        return None;
    }
    let root = workspace_root();
    let cwd = std::env::current_dir().ok()?;
    if within_root(&cwd.to_string_lossy(), &root) || !root.is_dir() {
        return None;
    }
    std::env::set_current_dir(&root).ok()?;
    Some(root)
}

/// `base` joined with the relative `path` one component at a time, so the
/// result uses the platform's separator throughout (`proj\src\a.py` on
/// Windows, not `proj\src/a.py`) for the journal, the audit log and messages.
/// `.` components are dropped; `..` is kept for the jail to judge. A trailing
/// separator is kept, since it can say the path names a directory.
fn join_native(mut base: std::path::PathBuf, path: &str) -> String {
    for part in std::path::Path::new(path).components() {
        if part != std::path::Component::CurDir {
            base.push(part.as_os_str());
        }
    }
    keep_trailing_separator(base, path)
}

/// `resolved` as text, with the trailing separator `given` ended in.
fn keep_trailing_separator(resolved: std::path::PathBuf, given: &str) -> String {
    let mut text = resolved.to_string_lossy().into_owned();
    if (given.ends_with('/') || given.ends_with('\\')) && !text.ends_with(std::path::MAIN_SEPARATOR)
    {
        text.push(std::path::MAIN_SEPARATOR);
    }
    text
}

/// Whether `path` is a Windows drive-relative path: a drive prefix with no
/// root after it (`C:foo`, `C:..`, `C:`). The OS reads it against the current
/// directory of that drive, not the one the path appears to name. Always false
/// off Windows, where `C:..` is an ordinary relative name.
pub fn is_drive_relative(path: &str) -> bool {
    drive_relative_absolute(std::path::Path::new(path)).is_some()
}

/// The absolute form of a drive-relative path, `None` for any other path (and
/// always off Windows): the drive's current directory, as the OS keeps it, with
/// the remaining components appended. `..` is kept for the jail to judge, so
/// `C:../x` is the parent of that directory plus `x`, which is where Win32
/// puts it.
#[cfg(windows)]
pub(crate) fn drive_relative_absolute(path: &Path) -> Option<PathBuf> {
    use std::path::Component;
    if path.has_root() {
        return None;
    }
    let mut parts = path.components();
    let Some(Component::Prefix(prefix)) = parts.next() else {
        return None;
    };
    let mut base = std::path::absolute(prefix.as_os_str()).ok()?;
    // Only a drive's own directory is a base: a verbatim or UNC prefix with no
    // root has no current directory to name.
    if !base.has_root() {
        return None;
    }
    for part in parts {
        if part != Component::CurDir {
            base.push(part.as_os_str());
        }
    }
    Some(base)
}

#[cfg(not(windows))]
pub(crate) fn drive_relative_absolute(_path: &Path) -> Option<PathBuf> {
    None
}

/// Test whether a (possibly non-existent) path is contained in the workspace
/// root. Both sides are resolved to the same canonical form so the comparison
/// is correct across platforms (Windows verbatim `\\?\` prefixes, POSIX symlink
/// targets) and cannot be escaped by `..` traversal.
pub fn within_workspace(path: &str) -> bool {
    // `rm` of a link removes the link itself and never follows it, so inside
    // its scope a link is judged by where it sits, not by where it points.
    if LINK_LEAF_OK.with(|c| c.get()) {
        if let Some(parent) = link_leaf_parent(path) {
            return within_root(&parent, &workspace_root());
        }
    }
    within_root(path, &workspace_root())
}

thread_local! {
    /// Set while `rm` runs: a path whose last component is a link is judged by
    /// its parent folder (see [`within_workspace`]).
    static LINK_LEAF_OK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Keeps [`within_workspace`] judging a link's own place, not its target, until
/// dropped. Taken by the dispatcher for `rm`, which removes only the link.
pub struct LinkLeafScope(bool);

/// Start a [`LinkLeafScope`].
pub fn link_leaf_scope() -> LinkLeafScope {
    LinkLeafScope(LINK_LEAF_OK.with(|c| c.replace(true)))
}

impl Drop for LinkLeafScope {
    fn drop(&mut self) {
        LINK_LEAF_OK.with(|c| c.set(self.0));
    }
}

/// Whether `path` itself is a symbolic link, or on Windows a junction. The link
/// is not followed: `symlink_metadata` reads the entry. A path with a trailing
/// separator names what the link points at, so it is not a link here.
pub fn is_link(path: &str) -> bool {
    !names_a_remote_share(path)
        && std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
}

/// How many entries a blast-radius count reads before it stops.
pub const TREE_COUNT_LIMIT: usize = 10_000;

/// The files and directories under `root` (not counting `root`), without
/// following links: a link counts as one file and is not entered. Counting stops
/// once `limit` entries have been seen; the flag is then true and the counts are
/// lower bounds.
pub fn count_tree(root: &str, limit: usize) -> (usize, usize, bool) {
    let (mut files, mut dirs) = (0usize, 0usize);
    if names_a_remote_share(root) {
        return (files, dirs, false);
    }
    let mut stack = vec![std::path::PathBuf::from(root)];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if files + dirs >= limit {
                return (files, dirs, true);
            }
            match entry.file_type() {
                Ok(t) if t.is_dir() => {
                    dirs += 1;
                    stack.push(entry.path());
                }
                _ => files += 1,
            }
        }
    }
    (files, dirs, false)
}

/// The blast radius of a delete of `path` when it is a directory tree: the
/// counts of files and directories under it ("10000+" when the count was cut
/// off), with `base` kept. `"counted"` marks the counts as a description only:
/// they are left out of the approval token, which binds the action and target
/// and does not change when the tree's contents do.
pub fn tree_blast_radius(path: &str, base: Json) -> Json {
    let mut radius = base;
    let is_tree =
        !names_a_remote_share(path) && std::fs::symlink_metadata(path).is_ok_and(|m| m.is_dir());
    if !is_tree {
        return radius;
    }
    let (files, dirs, cut) = count_tree(path, TREE_COUNT_LIMIT);
    let at_most = format!("{TREE_COUNT_LIMIT}+");
    if let Some(map) = radius.as_object_mut() {
        map.insert(
            "files".to_string(),
            if cut { json!(at_most) } else { json!(files) },
        );
        map.insert(
            "dirs".to_string(),
            if cut { json!(at_most) } else { json!(dirs) },
        );
        map.insert("counted".to_string(), json!(true));
    }
    radius
}

/// Whether the last component of `path`, as written, is `.` or `..`.
pub fn path_ends_in_dot_component(path: &str) -> bool {
    let last = path.rsplit(['/', '\\']).next().unwrap_or("");
    last == "." || last == ".."
}

/// The folder a link sits in, when `path` names a link. `None` otherwise.
fn link_leaf_parent(path: &str) -> Option<String> {
    // Only a path whose last component, as written, is a name: `jx/.` and
    // `jx/..` name what the link points at, though `Path` drops the `.`.
    if path_ends_in_dot_component(path) {
        return None;
    }
    // A relative path is placed where `within_root` places it (the workspace
    // root), not against the process's working directory.
    let abs = absolute_form(path);
    if !is_link(&abs.to_string_lossy()) {
        return None;
    }
    abs.file_name()?;
    let parent = abs.parent()?;
    if parent.as_os_str().is_empty() {
        return Some(".".to_string());
    }
    Some(parent.to_string_lossy().into_owned())
}

/// `e` with a hint to use `rm` when it refused `rmdir(link, true)`: the call
/// would recurse into the link's target, which the jail does not allow; `rm`
/// removes only the link.
pub fn with_link_hint(builtin: &str, path: &str, e: anyhow::Error) -> anyhow::Error {
    if builtin != "rmdir" || !is_link(path) {
        return e;
    }
    match e.downcast::<SafetyError>() {
        Ok(mut se) => {
            if se.code == ErrorCode::OutsideWorkspace {
                se.hint = "this is a link that points outside the workspace, and rmdir would recurse into its target; remove only the link with rm(path)".to_string();
            }
            anyhow::Error::new(se)
        }
        Err(other) => other,
    }
}

/// [`within_workspace`] for an arbitrary root: whether `path` resolves inside it.
pub fn within_root(path: &str, base: &Path) -> bool {
    // A share or device is outside every root, decided on the text alone: the
    // walk below canonicalizes each ancestor, which for `//host/share/x` would
    // open an SMB session before the answer (round 100a S-M1).
    let peeled = match canonical_local_path(path) {
        PathSpelling::Local(_) => strip_device_prefix(path).filter(|_| cfg!(windows)),
        _ => return false,
    };
    let path = peeled.as_deref().unwrap_or(path);
    let root = match base.canonicalize() {
        Ok(r) => r,
        Err(_) => return false,
    };
    // On Windows the two readings of `..` can differ, so both must stay inside.
    #[cfg(windows)]
    if !matches!(resolve_walked(win32_path(path)), Some(r) if r.starts_with(&root)) {
        return false;
    }
    match resolve_for_jail(path) {
        Some(resolved) => resolved.starts_with(&root),
        None => false,
    }
}

/// Why a journalled path may not be rewritten by `undo` or `redo` here, if it
/// may not.
///
/// A journal entry's path passed the jail when it was recorded, but the journal
/// persists across processes, keyed by working directory: a step recorded in
/// human mode, where nothing is jailed, can be replayed by an agent-mode
/// session in the same directory. Rewinding rewrites or deletes that file, so
/// in a jailed context a path outside the workspace is left alone.
///
/// Round 61: a path that is, by file identity, a protected file (the audit log
/// or a governance file, also under another name such as a hard link) or that
/// has more than one hard link is left alone too, as a normal write to it is
/// refused. A hard link made outside the shell let `session_redo({force: true})`
/// overwrite the audit log under the name of an ordinary file.
pub fn rewind_refused(path: &str) -> Option<String> {
    if path.is_empty() || !jail_enforced(current_mode()) {
        return None;
    }
    if !within_workspace(path) {
        return Some(
            "outside the workspace jail, so left as it is; rewind it outside agent mode, \
             or with IRONSHELL_WORKSPACE covering it"
                .to_string(),
        );
    }
    if let Some(what) = protected_write_refusal(&resolve_path_str(path)) {
        return Some(format!(
            "is {what}, which a write may not change, so left as it is"
        ));
    }
    let resolved = resolve_path_str(path);
    let links = [path.to_string(), resolved]
        .iter()
        .find_map(|p| hard_link_count(Path::new(p)).filter(|n| *n > 1));
    links.map(|n| {
        format!(
            "has {n} hard links, so rewriting it in place could change another file, and it is left as it is"
        )
    })
}

/// Whether `path` is the workspace root itself (`.`, `sub/..`, the root's own
/// name), links resolved. A path that does not exist is not.
pub fn names_workspace_root(path: &str) -> bool {
    let Ok(target) = std::fs::canonicalize(resolve_path_str(path)) else {
        return false;
    };
    let root = workspace_root();
    let root = if root.is_absolute() {
        root
    } else {
        std::env::current_dir().unwrap_or_default().join(root)
    };
    std::fs::canonicalize(root).is_ok_and(|root| root == target)
}

/// The most symbolic links one jail check follows (Linux `SYMLOOP_MAX`). A chain
/// longer than this, or a loop, makes the path count as outside the workspace.
const MAX_LINK_HOPS: usize = 40;

/// One component of a path that [`physical_path`] is walking.
enum WalkSeg {
    Prefix(std::ffi::OsString),
    Root,
    Parent,
    Normal(std::ffi::OsString),
}

/// The components of `path`, keeping `..` (which `Path::components` does not
/// remove) and dropping only `.`.
fn walk_segments(path: &Path) -> Vec<WalkSeg> {
    use std::path::Component;
    path.components()
        .filter_map(|comp| match comp {
            Component::Prefix(p) => Some(WalkSeg::Prefix(p.as_os_str().to_os_string())),
            Component::RootDir => Some(WalkSeg::Root),
            Component::CurDir => None,
            Component::ParentDir => Some(WalkSeg::Parent),
            Component::Normal(name) => Some(WalkSeg::Normal(name.to_os_string())),
        })
        .collect()
}

/// The absolute form of a user-supplied path, without any lexical cleaning: a
/// relative path is joined to the workspace root, itself made absolute.
fn absolute_form(path: &str) -> PathBuf {
    let given = Path::new(path);
    if given.is_absolute() {
        return given.to_path_buf();
    }
    // `C:..\x` is not relative to the workspace: it is relative to the current
    // directory of drive `C`. Joined to the root it replaced the whole path,
    // and the walk then dropped the `..` against the bare prefix, so the jail
    // judged a file outside the workspace as inside it.
    if let Some(absolute) = drive_relative_absolute(given) {
        return absolute;
    }
    let root = workspace_root();
    let root = if root.is_absolute() {
        root
    } else {
        std::env::current_dir().unwrap_or_default().join(root)
    };
    root.join(given)
}

/// The place the OS would reach for `path`, with every symbolic link resolved in
/// the order the OS resolves them.
///
/// The walk runs left to right from the absolute form. A normal component is
/// appended, and if it is a link its target replaces it: a relative target is
/// taken against the directory the walk has reached, and the walk restarts on
/// the target followed by the rest of the path. A `..` pops what the walk has
/// already resolved, so after `lnk/..` it is the parent of the link's target,
/// as it is for the OS. The result holds no link in any component that exists.
///
/// A component that does not exist is appended as it is. A later `..` pops it,
/// which matches what creating it would have done. Any other error reading a
/// component, or more than [`MAX_LINK_HOPS`] links, gives `None`: the caller
/// treats the path as outside the workspace.
fn physical_path(path: &str) -> Option<PathBuf> {
    let mut pending: std::collections::VecDeque<WalkSeg> =
        walk_segments(&absolute_form(path)).into();
    let mut out = PathBuf::new();
    let mut hops = 0usize;
    while let Some(seg) = pending.pop_front() {
        match seg {
            WalkSeg::Prefix(prefix) => out = PathBuf::from(prefix),
            WalkSeg::Root => out.push(std::path::Component::RootDir.as_os_str()),
            WalkSeg::Parent => {
                out.pop();
            }
            WalkSeg::Normal(name) => {
                let next = out.join(&name);
                match std::fs::symlink_metadata(&next) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        hops += 1;
                        if hops > MAX_LINK_HOPS {
                            return None;
                        }
                        let target = std::fs::read_link(&next).ok()?;
                        let target = if target.is_absolute() {
                            target
                        } else {
                            out.join(target)
                        };
                        let mut restart: std::collections::VecDeque<WalkSeg> =
                            walk_segments(&target).into();
                        restart.append(&mut pending);
                        pending = restart;
                        out = PathBuf::new();
                    }
                    Ok(_) => out = next,
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                        ) || invalid_name_error(&e) =>
                    {
                        out = next
                    }
                    Err(_) => return None,
                }
            }
        }
    }
    Some(out)
}

/// Whether `e` says a name cannot exist at all (Windows `ERROR_INVALID_NAME`,
/// 123: a `?`, `*` or `<` in a component). Such a component is no link and no
/// file, so the walk appends it as it appends a missing one (round 100a S-L3:
/// `gzip_compress("kk.de?")` was called outside the workspace).
fn invalid_name_error(e: &std::io::Error) -> bool {
    cfg!(windows) && e.raw_os_error() == Some(123)
}

/// Resolve a path for jail comparison: walk it with [`physical_path`], then
/// canonicalize its deepest existing ancestor (resolving symlinks and the
/// Windows spellings: 8.3 names, trailing dots, verbatim prefixes) and re-append
/// the remainder, which holds no `..` and no link. This yields a path in the same
/// canonical namespace as a canonicalized workspace root, even when the leaf does
/// not yet exist. `None` when the path is outside the jail by construction (see
/// [`physical_path`]).
fn resolve_for_jail(path: &str) -> Option<PathBuf> {
    resolve_walked(physical_path(path)?)
}

/// The path with `..` removed by text, as Win32 does before the file system sees
/// it. On Windows the bytes land here, not where [`physical_path`] says: observed
/// on a Windows runner, `lnk/../f` with `lnk` pointing at `a/b` wrote `f`, not
/// `a/f`.
#[cfg(windows)]
fn win32_path(path: &str) -> PathBuf {
    let mut out = PathBuf::new();
    for seg in walk_segments(&absolute_form(path)) {
        match seg {
            WalkSeg::Prefix(prefix) => out = PathBuf::from(prefix),
            WalkSeg::Root => out.push(std::path::Component::RootDir.as_os_str()),
            WalkSeg::Parent => {
                out.pop();
            }
            WalkSeg::Normal(name) => out.push(name),
        }
    }
    out
}

fn resolve_walked(walked: PathBuf) -> Option<PathBuf> {
    for anc in walked.ancestors() {
        if let Ok(canon) = anc.canonicalize() {
            return Some(match walked.strip_prefix(anc) {
                Ok(rest) => canon.join(rest),
                Err(_) => canon,
            });
        }
    }
    Some(walked)
}

// ════════════════════════════════════════════════════════════════════════
// Approval registry (§7.2)
// ════════════════════════════════════════════════════════════════════════

lazy_static! {
    static ref GRANTED: Mutex<HashSet<String>> = Mutex::new(HashSet::new());
}

/// Grant an approval token in-process (e.g. after an interactive confirmation
/// or an A2UI prompt). The token must equal the descriptor's bound token.
pub fn grant_approval(token: &str) {
    if let Ok(mut g) = GRANTED.lock() {
        g.insert(token.to_string());
    }
}

/// Revoke a previously granted token.
pub fn revoke_approval(token: &str) {
    if let Ok(mut g) = GRANTED.lock() {
        g.remove(token);
    }
}

/// Whether `token` has been approved (via `IRONSHELL_APPROVE_ALL`, the
/// `IRONSHELL_APPROVE` list, or an in-process `grant_approval`). Public so batch
/// executors (plan/apply) can gate a whole plan on a single approval token.
pub fn is_approved(token: &str) -> bool {
    is_token_approved(token)
}

/// Whether `IRONSHELL_APPROVE` names at least one token. Only used after a call
/// has failed to match, so a set value means its tokens were tried and missed.
fn approve_env_is_set() -> bool {
    std::env::var("IRONSHELL_APPROVE")
        .is_ok_and(|list| list.split(',').any(|t| !t.trim().is_empty()))
}

/// How a refused call says its approval token is granted. In agent mode
/// `approve()` is refused for the agent's own calls (AS-2026-01), so naming it
/// would offer a dead end: the grant comes from whoever launched the agent,
/// through `IRONSHELL_APPROVE`. Outside agent mode `approve()` is the in-process
/// route and is named too.
pub fn approval_instruction(token: &str) -> String {
    if current_mode() == Mode::Agent {
        format!(
            "a human approves this token out of band: re-run with IRONSHELL_APPROVE={token} set by the operator (a comma-separated list, IRONSHELL_APPROVE=tok1,tok2, approves several calls at once); a token approves that exact action on that exact target every time it is presented, in any later run, until it is removed from IRONSHELL_APPROVE"
        )
    } else {
        format!("re-run with IRONSHELL_APPROVE={token} (or call approve(\"{token}\")); a comma-separated list, IRONSHELL_APPROVE=tok1,tok2, approves several calls at once; a token approves that exact action on that exact target every time it is presented, in any later run, until it is removed from IRONSHELL_APPROVE")
    }
}

/// The full hint for a refused call that needs `token`. `network` adds the
/// operator's allowlist route, which is the only other way a `Network` call
/// is admitted.
fn approval_refusal_hint(token: &str, network: bool) -> String {
    let mut hint = approval_instruction(token);
    if network {
        hint.push_str(
            ", or have the operator allow the destination with IRONSHELL_NET_ALLOW=<host>",
        );
    }
    // This call was not approved, so every token in a set IRONSHELL_APPROVE
    // failed to match it. Without saying so, the variable looks ignored, and a
    // retry with the same value fails the same way.
    if approve_env_is_set() {
        hint.push_str(
            "; IRONSHELL_APPROVE was set but none of its tokens approve this call; tokens are bound to the exact action and target",
        );
    }
    hint
}

/// The `E_NEEDS_APPROVAL` refusal for a batch gated on one plan token (`apl_`).
/// It has the shape the central gate gives a single call, so an agent reads one
/// error for every gated call, and `approval.token` is the plan's token.
pub fn plan_needs_approval(
    builtin: &str,
    token: &str,
    targets: Vec<String>,
    operations: usize,
) -> SafetyError {
    let what = "apply plan";
    SafetyError {
        code: ErrorCode::NeedsApproval,
        message: format!("{builtin}: requires approval ({what})"),
        builtin: builtin.to_string(),
        hint: approval_refusal_hint(token, false),
        approval: Some(ApprovalDescriptor {
            what: what.to_string(),
            builtin: builtin.to_string(),
            targets,
            blast_radius: json!({ "operations": operations }),
            // A plan is not claimed reversible as a whole: a `mkdir` is not
            // restored, and a file over the journal's capture limit is recorded
            // as irreversible.
            reversible: false,
            token: token.to_string(),
            env: None,
        }),
        did_you_mean: Vec::new(),
        expected: String::new(),
        got: String::new(),
        extra: serde_json::Map::new(),
    }
}

fn is_token_approved(token: &str) -> bool {
    if truthy_env("IRONSHELL_APPROVE_ALL") {
        return true;
    }
    // IRONSHELL_APPROVE may carry a comma-separated list of approved tokens.
    if let Ok(list) = std::env::var("IRONSHELL_APPROVE") {
        if list.split(',').map(str::trim).any(|t| t == token) {
            return true;
        }
    }
    GRANTED.lock().map(|g| g.contains(token)).unwrap_or(false)
}

// ════════════════════════════════════════════════════════════════════════
// RBAC principal authorization (§7.1) — an authenticated principal with the
// right permission bypasses the per-action approval requirement.
// ════════════════════════════════════════════════════════════════════════

lazy_static! {
    /// The RBAC manager backing principal authorization (None = RBAC disabled).
    static ref RBAC: Mutex<Option<std::sync::Arc<crate::auth::RbacManager>>> = Mutex::new(None);
    /// The current acting principal's user id (None = anonymous).
    static ref PRINCIPAL: Mutex<Option<String>> = Mutex::new(None);
}

/// Install the RBAC manager used to authorize principals against effect classes.
pub fn set_rbac_manager(mgr: std::sync::Arc<crate::auth::RbacManager>) {
    if let Ok(mut g) = RBAC.lock() {
        *g = Some(mgr);
    }
}

/// Disable RBAC authorization (revert to plain policy + approval).
pub fn clear_rbac_manager() {
    if let Ok(mut g) = RBAC.lock() {
        *g = None;
    }
}

/// Set the current acting principal (user id) for authorization decisions.
pub fn set_principal(user_id: Option<String>) {
    if let Ok(mut g) = PRINCIPAL.lock() {
        *g = user_id;
    }
}

/// The current acting principal's user id, if any.
pub fn current_principal() -> Option<String> {
    PRINCIPAL.lock().ok().and_then(|g| g.clone())
}

/// Load and install an RBAC manager from config at startup, if configured, and
/// set the acting principal. Sources, in order:
///
/// - `IRONSHELL_PRINCIPAL=<id>` sets the acting principal (independent of a config).
/// - `IRONSHELL_RBAC_CONFIG=<path>` (or `<workspace>/.ironshell/rbac.toml` if it exists)
///   is parsed as a TOML [`crate::auth::RbacConfig`], installed as the manager,
///   and its `principal` is used if `IRONSHELL_PRINCIPAL` didn't already set one.
///
/// No-op when nothing is configured, so default runs are unaffected. Parse/read
/// failures warn (security_audit) and leave RBAC disabled rather than aborting.
pub fn init_rbac_from_env() {
    if let Ok(p) = std::env::var("IRONSHELL_PRINCIPAL") {
        if !p.is_empty() {
            set_principal(Some(p));
        }
    }
    let path = match std::env::var("IRONSHELL_RBAC_CONFIG") {
        Ok(p) => PathBuf::from(p),
        Err(_) => {
            let default = workspace_root().join(".ironshell").join("rbac.toml");
            if !default.exists() {
                return;
            }
            default
        }
    };
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(target: "security_audit", "rbac config read {}: {}", path.display(), e);
            return;
        }
    };
    match crate::auth::RbacManager::from_config_str(&text) {
        Ok((mgr, principal)) => {
            set_rbac_manager(std::sync::Arc::new(mgr));
            if current_principal().is_none() {
                if let Some(p) = principal {
                    set_principal(Some(p));
                }
            }
        }
        Err(e) => {
            tracing::warn!(target: "security_audit", "rbac config parse {}: {}", path.display(), e);
        }
    }
}

/// Whether the current principal is RBAC-authorized for this effect. A grant
/// (`effect:<class>`, `effect:*`, `*:*`, or `builtin:<name>`) returns
/// `Some(true)`; the absence of a manager/principal or grant returns `None`
/// (defer to the default policy — RBAC here is additive, never a hard deny).
fn rbac_authorized(effect: Effect, builtin: &str) -> Option<bool> {
    let mgr = RBAC.lock().ok()?.clone()?;
    let user = current_principal()?;
    let by_effect = format!("effect:{}", effect.as_str());
    let by_builtin = format!("builtin:{}", builtin);
    if mgr.check_permission(&user, &by_effect) || mgr.check_permission(&user, &by_builtin) {
        Some(true)
    } else {
        None
    }
}

// ════════════════════════════════════════════════════════════════════════
// Hash-chained audit log (§7.5)
// ════════════════════════════════════════════════════════════════════════

struct AuditState {
    seq: u64,
    last_hash: String,
    /// The log path the in-memory chain (`seq`/`last_hash`) belongs to. When the
    /// active path differs, the chain is reset and the new file's tail reloaded,
    /// so switching logs never continues a stale chain into a fresh file.
    path: Option<PathBuf>,
}

lazy_static! {
    static ref AUDIT: Mutex<AuditState> = Mutex::new(AuditState {
        seq: 0,
        last_hash: GENESIS_HASH.to_string(),
        path: None,
    });
}

/// The audit log path, or `None` if auditing is disabled for this run.
/// `IRONSHELL_AUDIT_LOG` overrides; in agent mode it defaults to
/// `<workspace>/.ironshell/audit.log`. Human mode without an explicit path = no audit
/// (so the default REPL has no side effects).
pub fn audit_path() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("IRONSHELL_AUDIT_LOG") {
        return Some(resolve_governance_env_path(PathBuf::from(p)));
    }
    if current_mode() == Mode::Agent {
        return Some(workspace_root().join(".ironshell").join("audit.log"));
    }
    None
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn sha256_hex(s: &str) -> Result<String, ironcrypto::core_types::Error> {
    Ok(hex(&Sha256::digest(s.as_bytes())?))
}

// ── Chain keying (AS-2026-02) ────────────────────────────────────────────
//
// An unkeyed SHA-256 chain is evidence against corruption, not against an
// author. Anyone who can write the file can truncate it and rewrite it
// end-to-end with a fresh, internally consistent chain that `verify_audit`
// accepts. Keying the chain with HMAC-SHA256 means a rewrite requires the key,
// so tampering by anyone who has only *write* access is detectable.
//
// What this does and does not defend against, stated plainly, because the
// difference decides where the key may live:
//
//   * An approved `Exec` -- a spawned `sh`, `tar`, `git` -- that writes to the
//     log: DETECTED. The child never sees the key (see `remove_var` below), so
//     it cannot produce a valid tag.
//   * Someone editing the file later, offline: DETECTED.
//   * Code running *inside this process*: NOT detected, and cannot be. Whatever
//     key this process can append with, it can forge with. No in-process scheme
//     fixes that; it needs an append-only sink the process cannot rewrite
//     (remote syslog, a WORM mount), which is a deployment decision.
//
// The key must therefore never reach a child process. `IRONSHELL_AUDIT_KEY` is
// read exactly once and then removed from this process's environment, so every
// later `Command::spawn` -- which inherits the parent environment by default --
// starts without it.

/// Minimum accepted key material. Each entry carries a `key_id` derived from
/// the key, so a short, guessable key would be a brute-force oracle; 32 bytes
/// makes that irrelevant rather than merely inconvenient.
const AUDIT_KEY_MIN_BYTES: usize = 32;

lazy_static! {
    /// Resolved once. `None` = unkeyed chain (the pre-10.0.0 behaviour, and
    /// still the default: keying is opt-in because it needs somewhere to put a
    /// key, which only the operator can decide).
    static ref AUDIT_KEY: Option<Vec<u8>> = load_audit_key();
}

/// The variable that supplied a chain key which was set but too short to use
/// (`IRONSHELL_AUDIT_KEY` or `IRONSHELL_AUDIT_KEY_FILE`), so `audit_verify` can
/// say the key was set and rejected rather than report a plain unkeyed chain.
static AUDIT_KEY_REJECTED: Mutex<Option<&'static str>> = Mutex::new(None);

/// The variable name of a rejected (set, but too short) chain key, if any.
pub fn audit_key_rejected() -> Option<&'static str> {
    AUDIT_KEY_REJECTED.lock().ok().and_then(|g| *g)
}

/// Read the chain key from `IRONSHELL_AUDIT_KEY` (hex or raw bytes) or from the
/// file named by `IRONSHELL_AUDIT_KEY_FILE`. A key that is set but too short
/// (fewer than 32 bytes) is not used: the chain is written unkeyed, one warning
/// goes to stderr, and `audit_verify` reports the rejected key.
fn load_audit_key() -> Option<Vec<u8>> {
    let from_env = std::env::var("IRONSHELL_AUDIT_KEY").ok();
    if from_env.is_some() {
        // Before anything else can spawn a child that would inherit it.
        std::env::remove_var("IRONSHELL_AUDIT_KEY");
    }
    let (raw, var) = match from_env {
        Some(v) => (v, "IRONSHELL_AUDIT_KEY"),
        None => match std::env::var("IRONSHELL_AUDIT_KEY_FILE") {
            Ok(path) => match std::fs::read_to_string(&path) {
                Ok(c) => (c.trim().to_string(), "IRONSHELL_AUDIT_KEY_FILE"),
                Err(e) => {
                    tracing::error!(
                        target: "security_audit",
                        "IRONSHELL_AUDIT_KEY_FILE={} could not be read ({}); the audit chain is \
                         UNKEYED and a rewrite by anyone with write access will verify clean",
                        path, e
                    );
                    return None;
                }
            },
            Err(_) => return None,
        },
    };

    // Hex is the documented form; raw bytes are accepted so an operator can
    // point the file at `head -c 32 /dev/urandom` output without encoding it.
    let bytes = match hex::decode(raw.trim()) {
        Ok(b) if b.len() >= AUDIT_KEY_MIN_BYTES => b,
        _ => raw.trim().as_bytes().to_vec(),
    };
    if bytes.len() < AUDIT_KEY_MIN_BYTES {
        if let Ok(mut g) = AUDIT_KEY_REJECTED.lock() {
            *g = Some(var);
        }
        tracing::error!(
            target: "security_audit",
            "audit chain key is {} bytes, below the {}-byte minimum; the chain is UNKEYED",
            bytes.len(), AUDIT_KEY_MIN_BYTES
        );
        let subject = if var == "IRONSHELL_AUDIT_KEY" {
            "IRONSHELL_AUDIT_KEY is set but"
        } else {
            "IRONSHELL_AUDIT_KEY_FILE contents are"
        };
        crate::seprintln!(
            "{} shorter than {} characters, so the audit chain is not keyed",
            subject,
            AUDIT_KEY_MIN_BYTES
        );
        return None;
    }
    Some(bytes)
}

/// The active chain key, or `None` when the chain is unkeyed.
pub fn audit_key() -> Option<&'static [u8]> {
    AUDIT_KEY.as_deref()
}

/// A short, non-secret label for the key in use, so a verifier can tell "wrong
/// key" from "tampered" and so rotation shows up in the log rather than looking
/// like corruption. The label predates the IronShell rename and is kept, so
/// the key ids already written to audit logs still match.
fn audit_key_id(key: &[u8]) -> Result<String, ironcrypto::core_types::Error> {
    let mut h = Sha256::new();
    h.update(b"AetherShell-audit-key-id\x00");
    h.update(key);
    Ok(hex(&h.finalize()?)[..16].to_string())
}

/// The chain tag over an entry's canonical core: HMAC-SHA256 when a key is
/// configured, plain SHA-256 otherwise.
fn chain_tag(key: Option<&[u8]>, s: &str) -> Result<String, ironcrypto::core_types::Error> {
    match key {
        Some(k) => {
            use ironcrypto::core_types::traits::Mac as _;
            let tag = ironcrypto::mac::HmacSha256::mac(k, s.as_bytes())?;
            Ok(hex(&tag))
        }
        None => sha256_hex(s),
    }
}

/// Recover `seq`/`last_hash` from the tail of an existing log so the chain
/// continues across process restarts. Assumes the caller has already reset
/// `seq`/`last_hash` to genesis for a fresh file.
fn load_tail(path: &PathBuf, state: &mut AuditState) {
    if let Ok(content) = std::fs::read_to_string(path) {
        if let Some(last) = content.lines().rev().find(|l| !l.trim().is_empty()) {
            if let Ok(obj) = serde_json::from_str::<Json>(last) {
                if let Some(seq) = obj.get("seq").and_then(|v| v.as_u64()) {
                    state.seq = seq;
                }
                if let Some(h) = obj.get("entry_hash").and_then(|v| v.as_str()) {
                    state.last_hash = h.to_string();
                }
            }
        }
    }
}

/// Read the last non-empty line of a file without reading the whole file. The
/// audit log is append-only and grows without bound, so the tail check below
/// runs on every guarded operation and must not be O(size).
fn read_last_line(path: &PathBuf) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    const WINDOW: u64 = 64 * 1024;

    let mut f = std::fs::File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    if len == 0 {
        return None;
    }
    let start = len.saturating_sub(WINDOW);
    f.seek(SeekFrom::Start(start)).ok()?;
    let mut buf = Vec::with_capacity((len - start) as usize);
    f.read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf);
    // With a partial window the first line may be a fragment.
    //
    // The last one can be too. This used to say it never is, and that was
    // wrong: another process appending while this one reads can be observed
    // mid-write, and the reader then sees a truncated final line. Measured at
    // ~15% of runs with two concurrent writers under load.
    //
    // A caller that needs a *usable* tail should ask for the last line that
    // parses, not the last line; see `read_last_entry_line`.
    text.lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .map(|s| s.to_string())
}

/// The last line of the log that is a complete JSON entry.
///
/// Trailing garbage is skipped rather than read as evidence. A line that does
/// not parse is far more often another process's append caught in flight than
/// it is an attack, and the two were indistinguishable to
/// [`detect_tail_divergence`], which reported the torn read as
/// `tamper-detected`. An alarm that fires because two agents wrote at once is
/// the alarm nobody reads -- the same failure the per-process writer id was
/// added to fix, arriving by a different route.
///
/// Returns the parsed entry with its line, or `None` if the window holds no
/// complete entry at all. That case is genuinely suspicious and the caller
/// still treats it as such.
fn read_last_entry_line(path: &PathBuf) -> Option<Json> {
    use std::io::{Read, Seek, SeekFrom};
    const WINDOW: u64 = 64 * 1024;

    let mut f = std::fs::File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    if len == 0 {
        return None;
    }
    let start = len.saturating_sub(WINDOW);
    f.seek(SeekFrom::Start(start)).ok()?;
    let mut buf = Vec::with_capacity((len - start) as usize);
    f.read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf);

    text.lines()
        .rev()
        .filter(|l| !l.trim().is_empty())
        .find_map(|l| serde_json::from_str::<Json>(l).ok())
}

/// Has the log been rewritten underneath us since our last append?
///
/// The in-memory chain (`state.last_hash`) is the honest record of what this
/// process wrote. If the file's tail no longer matches it, something outside
/// this process's audit path changed the file -- a truncation, an overwrite, a
/// hand-edit. That is exactly the residual hole in AS-2026-02: an *approved*
/// `Exec` runs arbitrary code, and no jail rule can stop `sh -c '> audit.log'`.
///
/// Keying makes such a rewrite fail an offline verify. This makes it visible at
/// the next append instead of at the next audit, which is the difference
/// between catching it in minutes and catching it in months.
/// A random identifier for this process's audit writer.
///
/// The chain is per-process state — `seq` and `last_hash` live in memory — so
/// two processes appending to one log both start at `seq: 1` from genesis and
/// interleave two chains into one file. That is not exotic: in agent mode the
/// log defaults to `<workspace>/.ironshell/audit.log`, so two agents in one workspace
/// share it by default.
///
/// Recording who wrote each entry does not make the interleaving valid. What it
/// does is let the reader say so accurately — "this log has entries from 2
/// writers" rather than "broken chain link", which reads as tampering — and let
/// the tail check tell a concurrent writer apart from someone rewriting the
/// file. A tamper alarm that fires whenever two agents run is a control that
/// stops being read.
fn writer_id() -> &'static str {
    static ID: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    ID.get_or_init(|| {
        let n: u64 = rand::random();
        format!("{:016x}", n)
    })
}

fn detect_tail_divergence(path: &PathBuf, state: &AuditState) -> Option<String> {
    // Nothing written yet in this process: the tail is whatever we loaded, and
    // `load_tail` already trusted it. Nothing to compare against.
    if state.seq == 0 {
        return None;
    }
    // The last *complete* entry, not the last line. A partially written line at
    // the end of the file is another process appending, not an attacker.
    match read_last_entry_line(path) {
        None => {
            // No complete entry anywhere in the window. An empty or missing
            // file, or one whose tail is entirely unreadable -- both are worth
            // reporting, and neither is produced by ordinary concurrency.
            if read_last_line(path).is_none() {
                Some("the audit log is missing or empty".to_string())
            } else {
                Some("the audit log tail holds no complete entry".to_string())
            }
        }
        Some(entry) => {
            // Another process appending to the same log is a different thing
            // from someone rewriting it, and calling both "tamper-detected"
            // makes the alarm useless in the configuration agent mode ships
            // with. If the tail carries a different writer id, this is
            // concurrency; the log is still not a single verifiable chain, and
            // `verify_audit` says so, but it is not evidence of an attacker.
            if let Some(w) = entry.get("writer").and_then(|v| v.as_str()) {
                if w != writer_id() {
                    return None;
                }
            }
            let observed = entry
                .get("entry_hash")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            if observed == state.last_hash {
                None
            } else {
                Some(format!(
                    "the audit log tail is {} but this process last wrote {}",
                    if observed.is_empty() {
                        "an entry with no hash".to_string()
                    } else {
                        format!("entry {}", &observed[..observed.len().min(12)])
                    },
                    &state.last_hash[..state.last_hash.len().min(12)]
                ))
            }
        }
    }
}

/// Build one chained entry: the serialized line, plus the `(seq, entry_hash)`
/// the caller should commit to `AuditState` once the line is safely on disk.
/// Kept separate from the write so the tamper marker and an ordinary entry are
/// produced by exactly the same code -- a marker that chained differently from
/// a normal entry would fail verification and look like the tampering it
/// reports.
static AUDIT_PRINCIPAL: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();

/// Pin the OS user recorded in audit log entries on first read / startup so
/// runtime environment mutations (`set_env("USER", ...)`) cannot forge the
/// principal recorded in the audit trail.
fn audit_principal() -> Option<String> {
    AUDIT_PRINCIPAL
        .get_or_init(|| {
            std::env::var("USER")
                .or_else(|_| std::env::var("USERNAME"))
                .ok()
        })
        .clone()
}

fn build_entry(
    state: &AuditState,
    builtin: &str,
    effect: Effect,
    decision: &str,
    resource: &str,
    detail: Json,
) -> Result<(u64, String, String), String> {
    let seq = state.seq + 1;
    let ts = crate::clock::UtcTime::now().to_rfc3339();
    let principal = audit_principal();

    // Scrub secret shapes out of the resource string and detail metadata before
    // they are hashed and persisted — the audit log is a durable artifact, so a
    // leaked credential there would outlive the run (§7.6).
    let (resource, detail) = if redaction_enabled() {
        let (r, _) = redact_str(resource);
        let mut d = detail;
        redact_json(&mut d);
        (r, d)
    } else {
        (resource.to_string(), detail)
    };

    // Canonical core (everything but entry_hash); prev_hash chains entries.
    let key = audit_key();
    let mut core = json!({
        "seq": seq,
        "ts": ts,
        "principal": principal,
        "builtin": builtin,
        "effect": effect.as_str(),
        "decision": decision,
        "resource": resource,
        "detail": detail,
        "prev_hash": state.last_hash,
        "writer": writer_id(),
    });
    // The algorithm label lives *inside* the tagged core, so an attacker cannot
    // relabel a keyed entry as unkeyed and recompute it with a plain SHA-256
    // (AS-2026-02). `verify_audit` rejects that downgrade from the other side
    // too, by requiring a tag on every entry once a key is configured.
    if let Some(k) = key {
        core["mac"] = json!("hmac-sha256");
        core["key_id"] = json!(audit_key_id(k).map_err(|e| format!("audit chain: {e}"))?);
    }
    let entry_hash =
        chain_tag(key, &core.to_string()).map_err(|e| format!("audit chain tag refused: {e}"))?;

    let mut full = core;
    full["entry_hash"] = json!(entry_hash);
    Ok((seq, entry_hash, full.to_string()))
}

/// Append one already-built line to the log, creating the directory if needed.
fn append_line(path: &PathBuf, line: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    write_record(&mut f, line)
}

/// Write one record — content *and* newline — in a single call.
///
/// `writeln!` emits the content and the newline as separate writes, and an
/// `O_APPEND` handle only guarantees atomicity per write. Two processes
/// appending to one log could therefore interleave *within a line*, producing
/// output that is not valid JSON at all:
///
/// ```text
/// json.decoder.JSONDecodeError: Extra data: line 1 column 401
/// ```
///
/// An audit log that cannot be parsed is worse than one that fails to verify:
/// verification at least tells you something happened. Building the record with
/// its terminator and issuing one write keeps each line intact, which is what
/// makes a shared log analysable even when it is not a single chain.
fn write_record(f: &mut std::fs::File, line: &str) -> std::io::Result<()> {
    let record = format!("{}\n", line);
    f.write_all(record.as_bytes())
}

/// Mirror one entry to the append-only sink named by `IRONSHELL_AUDIT_SINK`.
///
/// Keying the chain (AS-2026-02) stops anyone who can only *write* the log
/// from forging it, but not code running inside this process: whatever key the
/// shell appends with, it can also forge with. No in-process scheme fixes
/// that. What does fix it is a sink the shell cannot rewrite, and this is the
/// hook for one — point it at a FIFO drained by a collector, a WORM mount, or
/// a file on a filesystem where the shell's user has append but not write.
///
/// Being explicit about the limit: this call opens the path in append mode and
/// writes a line. If you point it at an ordinary file the process can rewrite,
/// it buys nothing. The integrity comes from what is behind the path, not from
/// here.
fn mirror_to_sink(line: &str) -> std::io::Result<()> {
    let sink = match std::env::var_os("IRONSHELL_AUDIT_SINK") {
        Some(p) if !p.is_empty() => PathBuf::from(p),
        _ => return Ok(()),
    };
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&sink)?;
    write_record(&mut f, line)
}

/// Poison the audit lock, as a panic while holding it would.
/// Not part of the public API.
#[doc(hidden)]
pub fn __test_poison_audit_lock() {
    let _ = std::thread::spawn(|| {
        let _held = AUDIT.lock();
        panic!("poisoning the audit lock for a test");
    })
    .join();
}

/// The most audit lines one run writes before it is stopped: 100,000, or the
/// number in `IRONSHELL_AUDIT_MAX_ENTRIES` (0 = no limit). A loop that writes or
/// runs a program on every iteration adds a line per iteration (21 MB from one
/// `--timeout 10` command). The log never drops a line to stay under the limit:
/// the lines already due are written, and the run then stops with
/// `E_BUDGET_EXCEEDED` at its next check ([`run_budget_error`]).
const MAX_AUDIT_LINES: u64 = 100_000;
static AUDIT_LINES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static AUDIT_BUDGET_SPENT: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

fn note_audit_line() {
    use std::sync::atomic::Ordering::Relaxed;
    let n = AUDIT_LINES.fetch_add(1, Relaxed) + 1;
    let limit = std::env::var("IRONSHELL_AUDIT_MAX_ENTRIES")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(MAX_AUDIT_LINES);
    if limit != 0 && n > limit {
        AUDIT_BUDGET_SPENT.store(true, Relaxed);
    }
}

/// The error that ends a run whose audit budget is spent, or `None`.
pub fn run_budget_error() -> Option<anyhow::Error> {
    if !AUDIT_BUDGET_SPENT.load(std::sync::atomic::Ordering::Relaxed) {
        return None;
    }
    Some(budget_exceeded(
        "audit",
        "this run has written more audit lines than its limit; it was stopped so the log does not grow without bound".to_string(),
        "do the work in fewer steps, or raise IRONSHELL_AUDIT_MAX_ENTRIES (0 = no limit)",
    ))
}

/// Append a tamper-evident audit entry. Best-effort: a write failure logs a
/// warning but never blocks the guarded operation, unless
/// `IRONSHELL_AUDIT_REQUIRED=1`, in which case the error is returned.
pub fn audit(
    builtin: &str,
    effect: Effect,
    decision: &str,
    resource: &str,
    detail: Json,
) -> Result<(), String> {
    // A refused command leaves no trace of the writes it would have made.
    if decision == "needs_approval" || decision.starts_with("deny") {
        drop_deferred_write_audits();
    }
    // A secret entered privately never reaches the log (src/secret_input.rs).
    let (resource, detail) = crate::secret_input::scrub_audit(resource, detail);
    let resource: &str = &resource;
    let path = match audit_path() {
        Some(p) => p,
        None => return Ok(()),
    };

    // The chain state behind a poisoned lock cannot be trusted, so nothing is
    // written. That was silent even when the entry was required: audit_log said
    // "logged" and apply said "applied" with no record made.
    let mut state = match AUDIT.lock() {
        Ok(s) => s,
        Err(_) => {
            let reason =
                "the audit log is unusable: an earlier call panicked while holding its lock";
            if truthy_env("IRONSHELL_AUDIT_REQUIRED") {
                return Err(reason.to_string());
            }
            tracing::error!(target: "security_audit", "audit entry dropped: {}", reason);
            return Ok(());
        }
    };
    // If the active log path changed (multi-workspace use, tests), reset the
    // chain and reload the new file's tail rather than continuing a stale chain.
    if state.path.as_deref() != Some(path.as_path()) {
        let previous = state.path.take();
        state.seq = 0;
        state.last_hash = GENESIS_HASH.to_string();
        state.path = Some(path.clone());
        load_tail(&path, &mut state);

        // A library caller that never pinned the workspace can still move the
        // log by moving the working directory. The new chain must not start
        // silently: say, in the new log, which log this process was writing.
        // The marker chains like any entry, so `verify_audit` accepts it.
        if let (Some(old), Mode::Agent) = (previous, current_mode()) {
            let reason = format!(
                "the audit log path changed within one process, from {} to {}; this log starts a new chain here",
                old.display(),
                path.display()
            );
            if let Ok((mseq, mhash, mline)) = build_entry(
                &state,
                "audit_chain",
                Effect::Privileged,
                "log-path-changed",
                &reason,
                json!({ "previous_log": old.display().to_string() }),
            ) {
                if append_line(&path, &mline).is_ok() {
                    state.seq = mseq;
                    state.last_hash = mhash;
                }
            }
        }
    }

    // If the file no longer ends where we left it, say so *in the log itself*,
    // as its own chained entry, before appending the entry we were called for.
    // A rewrite that removed entries then leaves a permanent, chained marker at
    // the point of discovery instead of a clean-looking file.
    if let Some(reason) = detect_tail_divergence(&path, &state) {
        tracing::error!(
            target: "security_audit",
            "audit log integrity: {} — the log was modified outside the audit path", reason
        );
        let broken_from = state.last_hash.clone();
        let broken_seq = state.seq;
        // Re-anchor to what is actually on disk, so the marker chains onto the
        // file as it now stands; the marker itself records what the chain was.
        state.seq = 0;
        state.last_hash = GENESIS_HASH.to_string();
        load_tail(&path, &mut state);

        let (mseq, mhash, mline) = build_entry(
            &state,
            "audit_chain",
            Effect::Privileged,
            "tamper-detected",
            &reason,
            json!({
                "expected_prev_hash": broken_from,
                "entries_written_by_this_process": broken_seq,
            }),
        )?;
        // Best-effort: if this write fails, the tracing::error above is still
        // the record, and the caller's own entry is attempted regardless.
        if append_line(&path, &mline).is_ok() {
            state.seq = mseq;
            state.last_hash = mhash;
        }
    }

    let (seq, entry_hash, line) = build_entry(&state, builtin, effect, decision, resource, detail)?;

    match append_line(&path, &line) {
        Ok(()) => {
            state.seq = seq;
            state.last_hash = entry_hash;
            note_audit_line();
            // Mirror after the primary write succeeds, so the sink never holds
            // an entry the log itself does not.
            if let Err(e) = mirror_to_sink(&line) {
                if truthy_env("IRONSHELL_AUDIT_REQUIRED") {
                    return Err(format!("audit sink write failed: {}", e));
                }
                tracing::warn!(target: "security_audit", "audit sink write failed: {}", e);
            }
            Ok(())
        }
        Err(e) => {
            if truthy_env("IRONSHELL_AUDIT_REQUIRED") {
                Err(format!("audit write failed: {}", e))
            } else {
                tracing::warn!(target: "security_audit", "audit write failed: {}", e);
                Ok(())
            }
        }
    }
}

/// Read the most recent `n` audit entries (parsed JSON objects) from the active
/// log, oldest-to-newest. Returns empty if auditing is disabled or unreadable —
/// a read-only review of what was allowed / denied / approved.
pub fn read_audit_tail(n: usize) -> Vec<Json> {
    let path = match audit_path() {
        Some(p) => p,
        None => return Vec::new(),
    };
    let content = match std::fs::read_to_string(&path) {
        Ok(c) => c,
        Err(_) => return Vec::new(),
    };
    let lines: Vec<&str> = content.lines().filter(|l| !l.trim().is_empty()).collect();
    let start = lines.len().saturating_sub(n);
    lines[start..]
        .iter()
        .filter_map(|l| serde_json::from_str::<Json>(l).ok())
        .collect()
}

/// Verify a hash-chained audit log. Returns the number of valid entries, or an
/// error describing the first inconsistency (broken hash, bad chain link, or
/// non-monotonic sequence).
pub fn verify_audit(path: &PathBuf) -> Result<u64, String> {
    verify_audit_with(path, audit_key())
}

/// `verify_audit` against an explicit chain key. Separated so a verifier can
/// check a log it did not produce -- an operator holding the key auditing an
/// agent's log offline is the whole point of keying the chain.
pub fn verify_audit_with(path: &PathBuf, key: Option<&[u8]>) -> Result<u64, String> {
    let content = std::fs::read_to_string(path).map_err(|e| format!("read: {}", e))?;
    let mut prev = GENESIS_HASH.to_string();
    let mut expected_seq = 1u64;
    let mut count = 0u64;
    let mut writers: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();

    for (lineno, line) in content.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let mut obj: Json =
            serde_json::from_str(line).map_err(|e| format!("line {}: parse: {}", lineno + 1, e))?;

        if let Some(w) = obj.get("writer").and_then(|v| v.as_str()) {
            writers.insert(w.to_string());
        }

        let stored = obj
            .get("entry_hash")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("line {}: missing entry_hash", lineno + 1))?
            .to_string();

        // Recompute over the core (object minus entry_hash). Removing the key
        // yields the same sorted object that was hashed at append time.
        if let Json::Object(m) = &mut obj {
            m.remove("entry_hash");
        }
        // Downgrade check before the tag check, so the error names the real
        // problem. A keyed verifier must refuse an unkeyed entry: otherwise
        // truncating the log and rewriting it with plain SHA-256 -- which needs
        // no key at all -- would verify clean (AS-2026-02).
        let claims_mac = obj.get("mac").and_then(|v| v.as_str());
        match (key, claims_mac) {
            (Some(_), None) => {
                return Err(format!(
                    "line {}: entry is unkeyed but this log is verified with a key — a rewritten chain looks exactly like this",
                    lineno + 1
                ))
            }
            (Some(_), Some(alg)) if alg != "hmac-sha256" => {
                return Err(format!("line {}: unknown chain mac {:?}", lineno + 1, alg))
            }
            (None, Some(_)) => {
                return Err(format!(
                    "line {}: entry is keyed but no chain key is configured; set IRONSHELL_AUDIT_KEY or IRONSHELL_AUDIT_KEY_FILE to verify it",
                    lineno + 1
                ))
            }
            _ => {}
        }

        let recomputed = chain_tag(key, &obj.to_string())
            .map_err(|e| format!("line {}: chain tag refused: {e}", lineno + 1))?;
        if !ironcrypto::core_types::ct::verify(stored.as_bytes(), recomputed.as_bytes()) {
            // An unkeyed chain is plain SHA-256 that anyone can recompute, so
            // a mismatch there cannot be attributed to tampering.
            return Err(if key.is_some() {
                format!("line {}: entry_hash mismatch (tampered)", lineno + 1)
            } else {
                format!(
                    "line {}: entry_hash mismatch (the log was edited or corrupted; an unkeyed chain cannot tell which)",
                    lineno + 1
                )
            });
        }

        let prev_hash = obj.get("prev_hash").and_then(|v| v.as_str()).unwrap_or("");
        if prev_hash != prev {
            // Distinguish a shared log from a rewritten one. Two processes
            // appending to one file interleave two chains, each internally
            // sound; reporting that as "broken chain link" reads as tampering
            // and sends the reader looking for an attacker who is not there.
            if writers.len() > 1 {
                return Err(format!(
                    "line {}: this log interleaves entries from {} writers, so it is not a single chain; give each process its own IRONSHELL_AUDIT_LOG, or share one append-only sink via IRONSHELL_AUDIT_SINK",
                    lineno + 1,
                    writers.len()
                ));
            }
            return Err(format!("line {}: broken chain link", lineno + 1));
        }

        let seq = obj.get("seq").and_then(|v| v.as_u64()).unwrap_or(0);
        if seq != expected_seq {
            return Err(format!(
                "line {}: non-monotonic seq (expected {}, got {})",
                lineno + 1,
                expected_seq,
                seq
            ));
        }

        prev = stored;
        expected_seq += 1;
        count += 1;
    }
    Ok(count)
}

// ════════════════════════════════════════════════════════════════════════
// Resource governors (§7.6)
// ════════════════════════════════════════════════════════════════════════
//
// A per-run blast-radius envelope: an agent may perform at most a bounded number
// of effecting operations and run for a bounded wall-clock time. Enforced at the
// `guard()` chokepoint (so it covers every effecting builtin uniformly) and only
// in agent mode. All limits are opt-in via env — unset = unlimited — so existing
// runs are unaffected until a limit is configured. A breach returns the structured
// `E_BUDGET_EXCEEDED` so an agent stops rather than looping. Counters tally
// *attempts* at the guard boundary (an op that is then denied by jail/policy still
// counts — the envelope bounds what the agent may try, the strictly-safe reading).
//
// | Env var             | Bounds                                              |
// |---------------------|-----------------------------------------------------|
// | `IRONSHELL_MAX_OPS`    | total guarded operations                            |
// | `IRONSHELL_MAX_FILES`  | filesystem ops (WriteLocal + Destructive)           |
// | `IRONSHELL_MAX_PROCS`  | process/exec ops (Process + Exec)                   |
// | `IRONSHELL_MAX_NET`    | network ops (Network) — egress request count        |
// | `IRONSHELL_TIMEOUT_MS` | wall-clock ms since the first guarded op (or reset) |

#[derive(Default)]
struct GovernorState {
    start: Option<std::time::Instant>,
    total: u64,
    files: u64,
    procs: u64,
    net: u64,
}

lazy_static! {
    static ref GOVERNOR: Mutex<GovernorState> = Mutex::new(GovernorState::default());
}

fn env_u64(name: &str) -> Option<u64> {
    std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
}

/// `budget_error` as an `anyhow::Error`, for builtins that govern their own
/// work rather than going through the central op counter.
///
/// A walk that gives up partway has a partial answer, and returning that as
/// though it were the whole one is the silent-wrong-answer defect this
/// taxonomy exists to remove -- `project_loc` counting half a tree and
/// reporting an Int is indistinguishable from a small project.
pub fn budget_exceeded(builtin: &str, message: String, hint: &str) -> anyhow::Error {
    anyhow::Error::new(budget_error(builtin, message, hint))
}

fn budget_error(builtin: &str, message: String, hint: &str) -> SafetyError {
    SafetyError {
        code: ErrorCode::BudgetExceeded,
        message: format!("{}: {}", builtin, message),
        builtin: builtin.to_string(),
        hint: hint.to_string(),
        approval: None,
        did_you_mean: Vec::new(),
        expected: String::new(),
        got: String::new(),
        extra: serde_json::Map::new(),
    }
}

/// Account for one guarded operation against the resource governors and return
/// `E_BUDGET_EXCEEDED` if a configured limit is exceeded. No-op outside agent
/// mode or when no limit is set. Counts the attempt (increments before checking)
/// so the envelope bounds total attempts, not just successes.
fn governor_admit(effect: Effect, builtin: &str) -> Result<(), SafetyError> {
    if current_mode() != Mode::Agent {
        return Ok(());
    }
    let mut g = match GOVERNOR.lock() {
        Ok(g) => g,
        Err(_) => return Ok(()),
    };

    // Wall-clock: start the envelope lazily on the first guarded op.
    let now = std::time::Instant::now();
    let start = *g.start.get_or_insert(now);
    if let Some(limit_ms) = env_u64("IRONSHELL_TIMEOUT_MS") {
        let elapsed = now.duration_since(start).as_millis() as u64;
        if elapsed > limit_ms {
            return Err(budget_error(
                builtin,
                format!("wall-clock budget exhausted ({}ms > {}ms)", elapsed, limit_ms),
                "the run exceeded IRONSHELL_TIMEOUT_MS; whoever launched the agent raises the limit, or a new process starts the clock",
            ));
        }
    }

    g.total += 1;
    if let Some(max) = env_u64("IRONSHELL_MAX_OPS") {
        if g.total > max {
            return Err(budget_error(
                builtin,
                format!("operation budget exhausted ({} > {})", g.total, max),
                "whoever launched the agent raises IRONSHELL_MAX_OPS before launch",
            ));
        }
    }
    match effect {
        Effect::WriteLocal | Effect::Destructive => {
            g.files += 1;
            if let Some(max) = env_u64("IRONSHELL_MAX_FILES") {
                if g.files > max {
                    return Err(budget_error(
                        builtin,
                        format!("file-operation budget exhausted ({} > {})", g.files, max),
                        "whoever launched the agent raises IRONSHELL_MAX_FILES before launch",
                    ));
                }
            }
        }
        Effect::Process | Effect::Exec => {
            g.procs += 1;
            if let Some(max) = env_u64("IRONSHELL_MAX_PROCS") {
                if g.procs > max {
                    return Err(budget_error(
                        builtin,
                        format!("process budget exhausted ({} > {})", g.procs, max),
                        "whoever launched the agent raises IRONSHELL_MAX_PROCS before launch",
                    ));
                }
            }
        }
        Effect::Network => {
            g.net += 1;
            if let Some(max) = env_u64("IRONSHELL_MAX_NET") {
                if g.net > max {
                    return Err(budget_error(
                        builtin,
                        format!("network-egress budget exhausted ({} > {})", g.net, max),
                        "whoever launched the agent raises IRONSHELL_MAX_NET before launch",
                    ));
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// Check the network-egress budget (`IRONSHELL_MAX_NET`) without consuming a
/// slot when the caller already guards under a non-`Network` effect class (such
/// as `marketplace_install`, which is `Effect::Exec` and also fetches from a
/// remote registry).
pub fn check_net_budget(builtin: &str) -> Result<(), SafetyError> {
    if let Some(max) = env_u64("IRONSHELL_MAX_NET") {
        let g = match GOVERNOR.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        if g.net.saturating_add(1) > max {
            return Err(budget_error(
                builtin,
                format!(
                    "network-egress budget exhausted ({} > {})",
                    g.net.saturating_add(1),
                    max
                ),
                "whoever launched the agent raises IRONSHELL_MAX_NET before launch",
            ));
        }
    }
    Ok(())
}

/// Reset the resource-governor counters and wall-clock start (e.g. at a session
/// boundary or after a deliberate raise of the limits).
pub fn governor_reset() {
    if let Ok(mut g) = GOVERNOR.lock() {
        *g = GovernorState::default();
    }
}

/// Snapshot of the governors for introspection: current counts, the configured
/// limits (null = unlimited), and elapsed wall-clock ms. Lets an agent watch its
/// envelope burn down before it hits a wall.
pub fn governor_snapshot() -> Json {
    let g = match GOVERNOR.lock() {
        Ok(g) => g,
        Err(e) => e.into_inner(),
    };
    let elapsed_ms = g
        .start
        .map(|s| std::time::Instant::now().duration_since(s).as_millis() as u64)
        .unwrap_or(0);
    let lim = |n: &str| env_u64(n).map(|v| json!(v)).unwrap_or(Json::Null);
    json!({
        "active": current_mode() == Mode::Agent,
        "elapsed_ms": elapsed_ms,
        "used": { "ops": g.total, "files": g.files, "procs": g.procs, "net": g.net },
        "limits": {
            "max_ops": lim("IRONSHELL_MAX_OPS"),
            "max_files": lim("IRONSHELL_MAX_FILES"),
            "max_procs": lim("IRONSHELL_MAX_PROCS"),
            "max_net": lim("IRONSHELL_MAX_NET"),
            "timeout_ms": lim("IRONSHELL_TIMEOUT_MS"),
        }
    })
}

// ════════════════════════════════════════════════════════════════════════
// The guard (§7) — the one entry point effecting builtins call.
// ════════════════════════════════════════════════════════════════════════

/// Context describing a single effecting call.
pub struct GuardCtx<'a> {
    /// Builtin name, e.g. `"rm"`.
    pub builtin: &'a str,
    /// Effect class of this call.
    pub effect: Effect,
    /// Verb for the approval descriptor, e.g. `"delete"`, `"kill"`, `"exec"`.
    pub what: &'a str,
    /// Concrete targets (paths, pids, command) for jail + descriptor + audit.
    pub targets: Vec<String>,
    /// Estimated blast radius, e.g. `{"files": 412, "bytes": 1200000000}`.
    pub blast_radius: Json,
    /// Whether the action can be undone.
    pub reversible: bool,
    /// Whether `targets` are local filesystem paths subject to the workspace
    /// jail. True for `rm`/file ops; false for non-path targets like database
    /// rows, container names, or shell commands.
    pub fs_paths: bool,
}

impl<'a> GuardCtx<'a> {
    /// Convenience constructor for the common single-target case. `fs_paths`
    /// defaults to whether the effect is a filesystem effect.
    pub fn new(builtin: &'a str, effect: Effect, what: &'a str, target: impl Into<String>) -> Self {
        Self {
            builtin,
            effect,
            what,
            targets: vec![target.into()],
            blast_radius: Json::Null,
            reversible: false,
            fs_paths: effect.is_filesystem(),
        }
    }
}

/// Gate a builtin that runs a caller-supplied program or shell command.
///
/// Until 2026-08-04 `sh` was the only builtin that gated on [`Effect::Exec`],
/// which made the exec control a denylist of exactly one *name* rather than of
/// the *capability*. `timeout`, `xargs`, `proc.spawn`, `nohup`, `strace`,
/// `ltrace` and the `perf` builtins all hand a caller-controlled string to a
/// shell, so in agent mode — with `sh` disabled outright, the intended hardened
/// configuration — an agent could still run any command it liked, with no
/// approval prompt and no `exec`-classified audit entry.
///
/// Every builtin whose argument *is* a command must route through here, so that
/// adding another such builtin cannot silently reopen the hole.
pub fn guard_exec(builtin: &str, command: impl Into<String>) -> Result<(), SafetyError> {
    let command = command.into();
    guard(GuardCtx {
        builtin,
        effect: Effect::Exec,
        what: "exec",
        targets: vec![command.clone()],
        blast_radius: serde_json::json!({ "command": command }),
        reversible: false,
        // A command string is not a path, so it must not be jailed as one.
        fs_paths: false,
    })
}

/// [`guard_exec`] for a command whose words make the program read `reads`, the
/// files a preflight found in them (`tool_exec("curl", ["-sd@f", url])`, round
/// 92a S-M3). Each is bound by what it holds when the approval is asked for: a
/// content hash for a regular file in the workspace, and `absent`, `not-a-file`
/// or `outside-workspace` otherwise, so creating or rewriting one of them after
/// the approval needs a new one. The binding does not depend on how the word
/// spells the file (`-sd@f`, `-sTf`, `n@f`, `a=<f`): the preflight that judged
/// it named it. With no files the token is [`guard_exec`]'s.
pub fn guard_exec_reading(
    builtin: &str,
    command: impl Into<String>,
    reads: &[String],
) -> Result<(), SafetyError> {
    let command = command.into();
    if reads.is_empty() {
        return guard_exec(builtin, command);
    }
    let mut bound: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    for name in reads {
        let resolved = resolve_path_str(name);
        let p = std::path::Path::new(&resolved);
        let binding = if !p.exists() {
            "absent".to_string()
        } else if !p.is_file() {
            "not-a-file".to_string()
        } else if !within_workspace(&resolved) {
            "outside-workspace".to_string()
        } else {
            file_hash16(&resolved).unwrap_or_else(|| "unreadable".to_string())
        };
        bound.insert(name.clone(), binding);
    }
    let reads_json: Vec<Json> = bound.iter().map(|(k, v)| json!([k, v])).collect();
    guard(GuardCtx {
        builtin,
        effect: Effect::Exec,
        what: "exec",
        targets: vec![command.clone()],
        blast_radius: serde_json::json!({ "command": command, "reads": reads_json }),
        reversible: false,
        fs_paths: false,
    })
}

/// [`guard_exec`] for a command that also gets environment beyond this
/// process's own: `env` (name, value) pairs from prefix assignments and
/// exports. They are bound into the approval, sorted by name, so a change of
/// name or value gives a new token. With no pairs the descriptor, and so the
/// token, is exactly [`guard_exec`]'s. `removed` names inherited variables the
/// child does not get, and is bound the same way. `redirs` are the redirections
/// around the command (`>path`, `>>path`, `<path`, `2>path`, `&>path`, as
/// resolved paths), bound in order.
pub fn guard_exec_env(
    builtin: &str,
    command: impl Into<String>,
    argv: &[String],
    env: &[(String, String)],
    removed: &[String],
    redirs: &[String],
) -> Result<(), SafetyError> {
    let command = command.into();
    // Names that are one variable to the system are one entry, the later
    // assignment winning, as it does on the child's environment.
    let sorted: std::collections::BTreeMap<String, &str> = env
        .iter()
        .map(|(k, v)| (fold_env_name(k), v.as_str()))
        .collect();
    let mut radius = serde_json::json!({ "command": command });
    // `command` is the words joined with spaces, so `env printf %s 'a b'` and
    // `env printf %s a b` read alike. When a word is empty or holds white space
    // the join is ambiguous and the words are bound as a list, so each form has
    // its own token. A command whose words have none keeps its earlier token.
    if argv
        .iter()
        .any(|w| w.is_empty() || w.chars().any(char::is_whitespace))
    {
        if let Some(map) = radius.as_object_mut() {
            map.insert("argv".to_string(), json!(argv));
        }
    }
    if !sorted.is_empty() {
        let pairs: Vec<Json> = sorted.iter().map(|(k, v)| json!([k, v])).collect();
        if let Some(map) = radius.as_object_mut() {
            map.insert("child_env".to_string(), Json::Array(pairs));
        }
    }
    // The files the command's redirections write and read (`>/abs/f`,
    // `>>/abs/f`, `</abs/f`): `env printf x` and `env printf x > f` are two
    // actions. With none, the descriptor is unchanged.
    if !redirs.is_empty() {
        if let Some(map) = radius.as_object_mut() {
            map.insert("redirections".to_string(), json!(redirs));
        }
    }
    // Inherited variables the command's child does not get (`unset NAME`).
    if !removed.is_empty() {
        let names: Vec<Json> = removed.iter().map(|n| json!(fold_env_name(n))).collect();
        if let Some(map) = radius.as_object_mut() {
            map.insert("child_env_removed".to_string(), Json::Array(names));
        }
    }
    // The words are read by the file binding of the approval (see
    // `bind_exec_context`) and are not part of the token themselves.
    EXEC_ARGV.with(|a| *a.borrow_mut() = argv.to_vec());
    EXEC_REDIRS_CTX.with(|r| *r.borrow_mut() = redirs.to_vec());
    let result = guard(GuardCtx {
        builtin,
        effect: Effect::Exec,
        what: "exec",
        targets: vec![command.clone()],
        blast_radius: radius,
        reversible: false,
        fs_paths: false,
    });
    EXEC_ARGV.with(|a| a.borrow_mut().clear());
    EXEC_REDIRS_CTX.with(|r| r.borrow_mut().clear());
    result
}

/// The audit detail of an approved or refused exec: its token, and, redacted,
/// the words it runs and the files its redirections name, so an operator reading
/// the log sees what ran, not only a token.
fn exec_audit_detail(token: &str) -> Json {
    let redact = |s: &String| redact_str(s).0;
    let argv: Vec<String> = EXEC_ARGV.with(|a| a.borrow().iter().map(redact).collect());
    let redirs: Vec<String> = EXEC_REDIRS_CTX.with(|r| r.borrow().iter().map(redact).collect());
    let mut detail = json!({ "token": token });
    if let Some(map) = detail.as_object_mut() {
        if !argv.is_empty() {
            map.insert("argv".to_string(), json!(argv));
        }
        if !redirs.is_empty() {
            map.insert("redirections".to_string(), json!(redirs));
        }
    }
    detail
}

thread_local! {
    /// The redirections (`>path`, `<path`) of the command [`guard_exec_env`] is
    /// judging: the audit entry lists them, and the file a `<` names is bound
    /// by its content like a file named in the words.
    static EXEC_REDIRS_CTX: std::cell::RefCell<Vec<String>> =
        const { std::cell::RefCell::new(Vec::new()) };

    /// The words of the command [`guard_exec_env`] is judging, for the file
    /// binding of its approval.
    static EXEC_ARGV: std::cell::RefCell<Vec<String>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Reject caller-supplied *positional* arguments that a tool would parse as
/// options (CWE-88).
///
/// Fixing the program name is not enough when the program can be told to run a
/// command by a flag. `tar -cvf out.tar <files>` with a "file" named
/// `--use-compress-program=sh -c '…'` executes it; Info-ZIP's `-TT` sets the
/// command used to test an archive. Both turn a file list into arbitrary
/// execution while the builtin still looks like a pure archiving call.
///
/// `--` would stop option parsing in `tar` and `zip`, and is passed as well
/// where those are invoked, but support is not universal and getting it wrong is
/// silent. Refusing the argument outright is the check that does not depend on
/// the tool's parser. A path that genuinely starts with `-` is reachable as
/// `./-name`, which the hint says.
pub fn reject_option_like(builtin: &str, values: &[String]) -> anyhow::Result<()> {
    for v in values {
        if v.starts_with('-') {
            return Err(anyhow::Error::new(SafetyError {
                code: ErrorCode::BadArg,
                message: format!(
                    "{}: refusing an option-like path argument: {:?}",
                    builtin, v
                ),
                builtin: builtin.to_string(),
                hint: "this position is a file path, and a leading '-' would be parsed as \
                       an option by the underlying tool — several of which can be made to \
                       run a command that way; pass './-name' if the file really is named \
                       that"
                    .to_string(),
                approval: None,
                did_you_mean: Vec::new(),
                expected: String::new(),
                got: String::new(),
                extra: serde_json::Map::new(),
            }));
        }
    }
    Ok(())
}

/// Reject a URL that a desktop launcher would treat as something other than a
/// web address.
///
/// This is the *second* layer under `web_open_url`, and it is worth being clear
/// about which layer does what, because the obvious defence here does not work.
///
/// The first layer is structural: the Windows branch used to run
/// `cmd /C start <url>`, and `cmd` splits its command line on `&`. A URL of
/// `http://example.com&echo.>marker.txt` therefore ran `echo` — demonstrated,
/// not theorised. The tempting fix is to refuse `&`, and it is the wrong one:
/// `&` is the query-string separator, so it is *legal data* in the very values
/// this builtin exists to accept. A blocklist that refuses it breaks
/// `?a=1&b=2`; one that allows it leaves the hole open. The only fix that can be
/// both correct and complete is to stop handing the value to a shell at all,
/// which is what the call site now does.
///
/// What is left for this function is the part a shell-free launcher does not
/// solve:
///
/// * **Scheme.** `ShellExecute` and `xdg-open` dispatch on the scheme, so
///   `ms-msdt:`, `search-ms:` and friends reach registered handlers that are not
///   browsers — the Follina shape. An allowlist is right here because the set of
///   things a *web*-opening builtin should reach is small and closed.
/// * **Control characters.** A newline is a command separator in every shell,
///   so it must not survive into any future call site that has one.
/// * **A leading `-`.** The macOS and Linux branches pass the value positionally
///   to `open` and `xdg-open`; `open -a <app>` launches an arbitrary
///   application. This is the same defect [`reject_option_like`] exists for, and
///   the scheme check would catch it too — it is stated separately so the error
///   message says which problem it is.
pub fn reject_unsafe_url(builtin: &str, url: &str) -> anyhow::Result<()> {
    /// Schemes a URL-opening builtin may hand to the desktop's handler.
    ///
    /// This list may only shrink. Every addition widens the set of registered
    /// protocol handlers an agent can reach with a caller-controlled argument.
    const ALLOWED_SCHEMES: &[&str] = &["http", "https"];

    let err = |message: String, hint: &str| {
        anyhow::Error::new(SafetyError {
            code: ErrorCode::BadArg,
            message,
            builtin: builtin.to_string(),
            hint: hint.to_string(),
            approval: None,
            did_you_mean: Vec::new(),
            expected: format!(
                "a URL with one of these schemes: {}",
                ALLOWED_SCHEMES.join(", ")
            ),
            got: url.to_string(),
            extra: serde_json::Map::new(),
        })
    };

    if let Some(c) = url.chars().find(|c| c.is_ascii_control()) {
        return Err(err(
            format!(
                "{builtin}: refusing a URL containing a control character ({:#04x})",
                c as u32
            ),
            "a newline or carriage return separates commands in every shell; a URL \
             cannot legitimately contain one",
        ));
    }
    if url.starts_with('-') {
        return Err(err(
            format!("{builtin}: refusing an option-like URL: {url:?}"),
            "this position is passed positionally to `open`/`xdg-open`, and a leading \
             '-' is parsed as an option — `open -a <app>` launches an arbitrary \
             application",
        ));
    }
    let scheme = match url.split_once(':') {
        Some((s, _)) if !s.is_empty() => s.to_ascii_lowercase(),
        _ => {
            return Err(err(
                format!("{builtin}: refusing a URL with no scheme: {url:?}"),
                "give an absolute URL such as 'https://example.com'; a bare path is \
                 dispatched by the desktop handler rather than opened as a web page",
            ))
        }
    };
    if !ALLOWED_SCHEMES.contains(&scheme.as_str()) {
        return Err(err(
            format!("{builtin}: refusing the URL scheme {scheme:?}"),
            "the desktop handler dispatches on the scheme, so a non-web scheme reaches \
             whatever program is registered for it rather than a browser",
        ));
    }
    Ok(())
}

/// Quote a value for interpolation into a **single-quoted** PowerShell string
/// literal (CWE-78).
///
/// Many Windows builtins build a command with `format!("Start-Service '{}'",
/// name)`. In a single-quoted PowerShell literal the only metacharacter is `'`
/// itself, so a value containing one closes the string and everything after it
/// is executed. Verified, not assumed: a service name of
/// `x'; New-Item -ItemType File -Path '…' -Force; '` created the file.
///
/// PowerShell escapes a quote inside a single-quoted string by doubling it, so
/// that is the whole transformation. The returned string **includes** the
/// surrounding quotes — callers interpolate it with `{}`, not `'{}'`, which
/// makes a missed call site visible as a syntax error rather than silently
/// unquoted.
///
/// This is for single-quoted context only. A double-quoted PowerShell string
/// also expands `$` and backtick, and must not use this.
pub fn ps_quote(value: &str) -> PsLiteral {
    // PowerShell ends a single-quoted string at any of five quote characters,
    // not only ASCII `'`: U+2018, U+2019, U+201A and U+201B close it too. With
    // only `'` doubled, a service name containing `’` closed the literal and
    // the rest ran as a command, under a ReadLocal builtin that asks for no
    // approval. Each is escaped the same way, by doubling.
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for c in value.chars() {
        if PS_SINGLE_QUOTES.contains(&c) {
            out.push(c);
        }
        out.push(c);
    }
    out.push('\'');
    PsLiteral(out)
}

/// The characters PowerShell accepts as a single-quote delimiter.
const PS_SINGLE_QUOTES: [char; 5] = ['\'', '\u{2018}', '\u{2019}', '\u{201A}', '\u{201B}'];

/// A PowerShell string literal, quoted and escaped, that only [`ps_quote`] can
/// build.
///
/// The point is that the *type* records that quoting happened. A `String` in a
/// command builder proves nothing — findings 10a, 10c and 10d were all raw
/// strings reaching a `format!` that looked fine on review, three times. A value
/// of this type cannot be constructed except by going through the escaper,
/// because the field is private to this module.
///
/// It renders through `Display`, so `format!("Start-Service {}", ps_quote(&n))`
/// works unchanged. It deliberately does **not** implement `Deref<Target=str>`
/// or `From<String>`: either would let an unescaped value be substituted for an
/// escaped one, which is the whole thing this prevents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsLiteral(String);

impl std::fmt::Display for PsLiteral {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Build a PowerShell command string, accepting only already-escaped values.
///
/// `format!` is the hole the newtypes alone cannot close: it accepts anything
/// implementing `Display`, so `format!("Start-Service '{}'", name)` with a bare
/// `String` still compiles. That is the exact shape of findings 10a, 10c and
/// 10d, and it got past manual review three times.
///
/// This macro binds every argument to `&PsLiteral` before formatting, so a
/// `String` is a *compile* error rather than an injection:
///
/// ```
/// use ironshell::{ps_script, safety::ps_quote};
/// let name = "my service";
/// assert_eq!(
///     ps_script!("Start-Service {}", ps_quote(name)),
///     "Start-Service 'my service'"
/// );
/// ```
///
/// Note the template uses `{}`, not `'{}'` — the literal carries its own
/// quotes, so adding more would nest them.
#[macro_export]
macro_rules! ps_script {
    ($fmt:literal $(, $arg:expr)* $(,)?) => {{
        // Type-check every argument. A `String` or a borrowed `&str` fails
        // here, naming the argument, before it can reach a shell.
        $($crate::safety::ps_arg(&$arg);)*
        format!($fmt $(, $arg)*)
    }};
}

/// Argument types [`ps_script!`] will accept.
///
/// Deliberately **not** implemented for `String` or for a non-`'static` `&str`:
/// those are how caller data arrives, and letting them through is the defect
/// this whole mechanism exists to prevent. To pass one, quote it with
/// [`ps_quote`] first.
///
/// The three things that *are* safe:
///
/// - [`PsLiteral`] — escaped by construction.
/// - Integers — no PowerShell metacharacter has a numeric representation.
/// - `&'static str` — a compile-time literal, so it cannot be caller data. This
///   covers the common `match algo { "sha256" => "SHA256", … }` shape, where the
///   value is one of a fixed set chosen in-tree. (`String::leak` could forge a
///   `&'static str`, but that is a deliberate act, not an accident.)
pub trait PsArg {}

impl PsArg for PsLiteral {}
impl PsArg for &'static str {}
macro_rules! impl_ps_arg_for_numbers {
    ($($t:ty),*) => { $(impl PsArg for $t {})* };
}
impl_ps_arg_for_numbers!(i8, i16, i32, i64, i128, isize, u8, u16, u32, u64, u128, usize);

/// Type-check a [`ps_script!`] argument. Called by the macro; not useful alone.
#[doc(hidden)]
pub fn ps_arg<T: PsArg + ?Sized>(_: &T) {}

/// Validate a value that must be interpolated **unquoted** — a size or a port.
///
/// Some PowerShell parameters cannot take a quoted string: `-MemoryStartupBytes
/// '4GB'` is not the same as `-MemoryStartupBytes 4GB`, because `4GB` is a
/// numeric literal. So [`ps_quote`] is not available for them, and they were
/// interpolated bare — which the source lint cannot flag either, because it
/// looks for *quoted* placeholders.
///
/// Found by [`ps_script!`]'s type check, which is the one layer that sees an
/// unquoted interpolation: `vm.create(name, memory, disk)` and
/// `firewall.allow(port)` both put caller strings straight into a command.
/// (Both of those builtins were deleted in the 2026-08-26 dead-code pass — they
/// were never registered. The helper stays because the shape recurs, and the
/// history is kept so the next reader knows what it was written against.)
///
/// The check is a whitelist — digits, at most one decimal point, and an
/// optional size suffix — so nothing that could carry a metacharacter survives.
/// The returned [`PsLiteral`] carries no quotes; the type here means "checked
/// safe to interpolate", which for this shape is validation rather than quoting.
pub fn ps_bare_number(builtin: &str, value: &str) -> anyhow::Result<PsLiteral> {
    let v = value.trim();
    let (digits, suffix) = match v.find(|c: char| c.is_ascii_alphabetic()) {
        Some(i) => (&v[..i], &v[i..]),
        None => (v, ""),
    };

    let digits_ok = !digits.is_empty()
        && digits.chars().all(|c| c.is_ascii_digit() || c == '.')
        && digits.matches('.').count() <= 1;
    let suffix_ok = matches!(
        suffix.to_ascii_uppercase().as_str(),
        "" | "KB" | "MB" | "GB" | "TB" | "PB"
    );

    if digits_ok && suffix_ok {
        return Ok(PsLiteral(v.to_string()));
    }
    Err(anyhow::Error::new(SafetyError {
        code: ErrorCode::BadArg,
        message: format!("{}: expected a number or size, got {:?}", builtin, value),
        builtin: builtin.to_string(),
        hint: "this value is interpolated into a command unquoted, so it is \
               restricted to digits with an optional KB/MB/GB/TB/PB suffix"
            .to_string(),
        approval: None,
        did_you_mean: Vec::new(),
        expected: String::new(),
        got: String::new(),
        extra: serde_json::Map::new(),
    }))
}

/// Join already-escaped literals into one, for the `-Path a,b,c` shape.
///
/// Exists so that building a list does not require dropping to `String` and
/// thereby losing the type that says "this was escaped".
pub fn ps_join(values: impl IntoIterator<Item = PsLiteral>, sep: &str) -> PsLiteral {
    PsLiteral(
        values
            .into_iter()
            .map(|v| v.0)
            .collect::<Vec<_>>()
            .join(sep),
    )
}

/// Type-check an [`applescript!`] argument. Called by the macro.
#[doc(hidden)]
pub fn applescript_arg<T: AppleScriptArg + ?Sized>(_: &T) {}

/// Argument types [`applescript!`] accepts. See [`PsArg`].
pub trait AppleScriptArg {}
impl AppleScriptArg for AppleScriptLiteral {}
impl AppleScriptArg for &'static str {}

/// The AppleScript counterpart to [`ps_script!`].
#[macro_export]
macro_rules! applescript {
    ($fmt:literal $(, $arg:expr)* $(,)?) => {{
        $($crate::safety::applescript_arg(&$arg);)*
        format!($fmt $(, $arg)*)
    }};
}

/// An AppleScript string literal, quoted and escaped, that only
/// [`applescript_quote`] can build. See [`PsLiteral`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppleScriptLiteral(String);

impl std::fmt::Display for AppleScriptLiteral {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Quote a value for interpolation into an AppleScript string literal
/// (CWE-78, macOS).
///
/// The `osascript` counterpart to [`ps_quote`]. AppleScript string literals are
/// double-quoted and escape with a backslash, so an unescaped `"` closes the
/// literal — after which `" & (do shell script "…") & "` runs a command.
///
/// Backslash is escaped first, or escaping the quote would itself be undone.
/// As with `ps_quote`, the surrounding quotes are included so a missed call site
/// is a syntax error rather than a silently unquoted value.
pub fn applescript_quote(value: &str) -> AppleScriptLiteral {
    AppleScriptLiteral(format!(
        "\"{}\"",
        value.replace('\\', "\\\\").replace('"', "\\\"")
    ))
}

/// Reject a sqlite3 CLI *dot-command* where SQL is expected (CWE-77).
///
/// `sqlite3 <db> "<sql>"` accepts the CLI's own dot-commands in the SQL
/// position, and two of them run programs: `.system` and `.shell`. Verified —
/// `sqlite3 db ".system cmd /c echo … > file"` created the file. That turns
/// `db.sqlite_query` from "run a query" into "run anything", with no
/// `Effect::Exec` gate in front of it.
///
/// Dot-commands are a feature of the `sqlite3` shell, not of SQL, so refusing
/// them costs a caller nothing that SQL can express. The check is on the first
/// non-whitespace character: SQL statements never begin with `.`.
/// Render a value as a SQL string literal, safe to interpolate.
///
/// The sqlite builtins shell out to the `sqlite3` CLI, so there is no bound
/// parameter to use -- the SQL is a string by the time it leaves this process.
/// That made every `format!("... WHERE key = '{}'", key)` an injection point,
/// and not theoretically:
///
/// ```text
/// db_kv_get(db, "x' OR '1'='1")            -> returned another key's value
/// db_kv_delete(db, "z'; DELETE FROM kv; --") -> emptied the table (2 rows -> 0)
/// ```
///
/// SQLite escapes a quote inside a literal by doubling it, so `'` becomes `''`
/// and the value can no longer terminate its own literal. An interior NUL is
/// refused rather than escaped: the CLI takes its SQL as a C string, so a NUL
/// truncates the statement, and silently storing a shortened key would be its
/// own bug.
pub fn sql_literal(builtin: &str, value: &str) -> anyhow::Result<String> {
    if value.contains('\0') {
        return Err(anyhow::Error::new(SafetyError {
            code: ErrorCode::BadArg,
            message: format!("{builtin}: NUL byte in a SQL value"),
            builtin: builtin.to_string(),
            hint: "sqlite3 reads its SQL as a C string, so a NUL would silently truncate the statement; remove it"
                .to_string(),
            approval: None,
            did_you_mean: Vec::new(),
            expected: String::new(),
            got: String::new(),
            extra: serde_json::Map::new(),
        }));
    }
    Ok(format!("'{}'", value.replace('\'', "''")))
}

/// Quote a table or column name for interpolation: `"name"` with any embedded
/// `"` doubled, which is how SQL writes an identifier that is a reserved word or
/// holds spaces and quotes, and which cannot close the statement. Any name that
/// is non-empty and has no control character (NUL and newline included) is
/// accepted; anything else is refused naming what is allowed. The result is
/// already quoted: do not wrap it again.
pub fn sql_identifier(builtin: &str, name: &str) -> anyhow::Result<String> {
    let ok = !name.is_empty() && !name.chars().any(|c| c.is_control());
    if !ok {
        return Err(anyhow::Error::new(SafetyError {
            code: ErrorCode::BadArg,
            message: format!("{builtin}: {name:?} is not a valid table or column name: a name must be non-empty and hold no control characters"),
            builtin: builtin.to_string(),
            hint: "identifiers are interpolated into SQL and cannot be quoted as values; use any non-empty name without control characters (NUL, newline, tab and the like)"
                .to_string(),
            approval: None,
            did_you_mean: Vec::new(),
            expected: "a non-empty name without control characters".to_string(),
            got: name.to_string(),
            extra: serde_json::Map::new(),
        }));
    }
    Ok(format!("\"{}\"", name.replace('"', "\"\"")))
}

/// Validate a column *type* clause for `CREATE TABLE` — the last unvalidated
/// interpolation in the SQL family.
///
/// [`sql_identifier`] covers the name half of `"<name> <type>"`. The type half
/// was left as written, with a note saying that constraining it "means inventing
/// a grammar for SQL type expressions, which is a deliberate decision rather
/// than a drive-by one". This is that decision, taken rather than carried
/// forward again.
///
/// The grammar is a token allowlist, not a parser, because the value being
/// described is small and closed: a type name, an optional size, and a handful
/// of column constraints. Each whitespace-separated token must be one of
///
/// * a type or constraint keyword from the lists below, optionally carrying a
///   `(N)` or `(N,M)` size — `VARCHAR(255)`, `DECIMAL(10,2)`;
/// * a numeric literal, for `DEFAULT 0`;
/// * a single-quoted literal containing no quote of its own, for `DEFAULT ''`.
///
/// Anything else is refused. That is deliberately narrower than SQLite accepts —
/// SQLite's type affinity rules will take almost any word — and it refuses
/// `CHECK(…)` and `REFERENCES t(c)` along with the injections, because both
/// carry a parenthesised expression this cannot judge. A caller who genuinely
/// needs those has the raw column-definition branch, which is SQL by contract
/// and says so.
///
/// **Why now, for a builtin nothing can reach.** `db_sqlite_create_table` is in
/// the 168 unregistered implementations (§5 item 3), so this fixes nothing
/// exploitable today. It removes a *precondition*: registering it was previously
/// blocked on a security decision nobody had made, which is the kind of debt
/// that gets paid by whoever is registering builtins in a hurry.
pub fn sql_column_type(builtin: &str, spec: &str) -> anyhow::Result<String> {
    /// Type names accepted before the optional size. Covers the SQLite affinity
    /// families and the common spellings borrowed from other dialects.
    const TYPES: &[&str] = &[
        "INT",
        "INTEGER",
        "TINYINT",
        "SMALLINT",
        "MEDIUMINT",
        "BIGINT",
        "UNSIGNED",
        "BIG",
        "INT2",
        "INT8",
        "CHARACTER",
        "VARCHAR",
        "VARYING",
        "NCHAR",
        "NATIVE",
        "NVARCHAR",
        "TEXT",
        "CLOB",
        "BLOB",
        "REAL",
        "DOUBLE",
        "PRECISION",
        "FLOAT",
        "NUMERIC",
        "DECIMAL",
        "BOOLEAN",
        "DATE",
        "DATETIME",
        "TIMESTAMP",
    ];
    /// Column constraints, and the bare words that may follow `DEFAULT` or
    /// `COLLATE`. This list may only shrink.
    const KEYWORDS: &[&str] = &[
        "NOT",
        "NULL",
        "PRIMARY",
        "KEY",
        "AUTOINCREMENT",
        "UNIQUE",
        "DEFAULT",
        "COLLATE",
        "NOCASE",
        "BINARY",
        "RTRIM",
        "ASC",
        "DESC",
        "CURRENT_TIMESTAMP",
        "CURRENT_DATE",
        "CURRENT_TIME",
        "TRUE",
        "FALSE",
    ];

    let reject = |token: &str| {
        anyhow::Error::new(SafetyError {
            code: ErrorCode::BadArg,
            message: format!("{builtin}: {token:?} is not a valid column type or constraint"),
            builtin: builtin.to_string(),
            hint: "this is interpolated into a CREATE TABLE statement, which sqlite3 \
                   executes as written — use a type name with an optional size and \
                   constraints such as 'NOT NULL' or 'PRIMARY KEY'; for a CHECK or \
                   REFERENCES clause, pass the whole column definition as a string \
                   instead of a record"
                .to_string(),
            approval: None,
            did_you_mean: Vec::new(),
            expected: "a column type such as 'TEXT', 'VARCHAR(255) NOT NULL'".to_string(),
            got: spec.to_string(),
            extra: serde_json::Map::new(),
        })
    };

    /// A token stripped of a trailing `(N)` or `(N,M)`, or `None` if the
    /// parentheses are anything other than that.
    fn without_size(token: &str) -> Option<&str> {
        let Some(open) = token.find('(') else {
            return Some(token);
        };
        let rest = &token[open + 1..];
        let inner = rest.strip_suffix(')')?;
        let digits_ok = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit());
        let sized = match inner.split_once(',') {
            Some((a, b)) => digits_ok(a.trim()) && digits_ok(b.trim()),
            None => digits_ok(inner.trim()),
        };
        sized.then(|| &token[..open])
    }

    fn is_number(token: &str) -> bool {
        let t = token.strip_prefix('-').unwrap_or(token);
        match t.split_once('.') {
            Some((a, b)) => {
                !a.is_empty()
                    && !b.is_empty()
                    && a.chars().all(|c| c.is_ascii_digit())
                    && b.chars().all(|c| c.is_ascii_digit())
            }
            None => !t.is_empty() && t.chars().all(|c| c.is_ascii_digit()),
        }
    }

    /// `'literal'` with no embedded quote, so it cannot end early and start
    /// something else.
    fn is_plain_string_literal(token: &str) -> bool {
        token.len() >= 2
            && token.starts_with('\'')
            && token.ends_with('\'')
            && !token[1..token.len() - 1].contains('\'')
    }

    let spec = spec.trim();
    if spec.is_empty() {
        return Err(reject(""));
    }

    // Whitespace inside a size is not a token boundary. `DECIMAL(10, 2)` is
    // ordinary SQL and the first version of this split it into `DECIMAL(10,` and
    // `2)`, refusing both — the check has to accept what people actually write
    // or it is a ban wearing a validator's coat. Collapsing spaces *inside*
    // parentheses is safe because the parenthesised part is separately required
    // to be digits and at most one comma.
    let mut flattened = String::with_capacity(spec.len());
    let mut depth = 0i32;
    for c in spec.chars() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            _ => {}
        }
        if depth > 0 && c.is_whitespace() {
            continue;
        }
        flattened.push(c);
    }

    for token in flattened.split_whitespace() {
        if is_number(token) || is_plain_string_literal(token) {
            continue;
        }
        let Some(word) = without_size(token) else {
            return Err(reject(token));
        };
        let upper = word.to_ascii_uppercase();
        if TYPES.contains(&upper.as_str()) || KEYWORDS.contains(&upper.as_str()) {
            continue;
        }
        return Err(reject(token));
    }
    Ok(spec.to_string())
}

pub fn reject_sqlite_dot_command(builtin: &str, sql: &str) -> anyhow::Result<()> {
    if sql.trim_start().starts_with('.') {
        return Err(anyhow::Error::new(SafetyError {
            code: ErrorCode::BadArg,
            message: format!(
                "{}: refusing a sqlite3 dot-command where SQL is expected",
                builtin
            ),
            builtin: builtin.to_string(),
            hint: "`.system` and `.shell` run programs, so dot-commands are not \
                   accepted here; pass a SQL statement"
                .to_string(),
            approval: None,
            did_you_mean: Vec::new(),
            expected: String::new(),
            got: String::new(),
            extra: serde_json::Map::new(),
        }));
    }
    Ok(())
}

/// Refuse a `;` that would end a statement, in a fragment the caller wrote and
/// that is spliced into a statement of the builtin's own: a WHERE clause, or the
/// raw text of a column definition. sqlite3 runs every `;`-separated statement
/// it is handed, so a fragment carrying one can run another.
///
/// A `;` inside a string literal, a quoted identifier or a comment cannot end a
/// statement, and is accepted. The scanner follows SQLite's lexical rules:
/// `'...'` and `"..."` with a doubled quote as the escape (the close and the
/// reopen leave the scanner in the same state), `` `...` `` and `[...]` as
/// quoted identifiers, `--` to the end of the line, and `/* ... */`. A quote or
/// comment left open runs to the end of the fragment, so a `;` after it is
/// inside, which is what SQLite makes of it too.
pub fn reject_sql_batch(builtin: &str, fragment: &str) -> anyhow::Result<()> {
    #[derive(Clone, Copy, PartialEq)]
    enum Lex {
        Code,
        Single,
        Double,
        Backtick,
        Bracket,
        Line,
        Block,
    }
    let bytes = fragment.as_bytes();
    let mut state = Lex::Code;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        let next = bytes.get(i + 1).copied();
        match state {
            Lex::Code => match b {
                b'\'' => state = Lex::Single,
                b'"' => state = Lex::Double,
                b'`' => state = Lex::Backtick,
                b'[' => state = Lex::Bracket,
                b'-' if next == Some(b'-') => {
                    state = Lex::Line;
                    i += 1;
                }
                b'/' if next == Some(b'*') => {
                    state = Lex::Block;
                    i += 1;
                }
                b';' => {
                    return Err(bad_arg(
                        builtin,
                        "one SQL statement: no `;` outside a string literal, quoted identifier or comment",
                        "a `;` that would begin a second statement",
                    ));
                }
                _ => {}
            },
            Lex::Single if b == b'\'' => state = Lex::Code,
            Lex::Double if b == b'"' => state = Lex::Code,
            Lex::Backtick if b == b'`' => state = Lex::Code,
            Lex::Bracket if b == b']' => state = Lex::Code,
            Lex::Line if b == b'\n' => state = Lex::Code,
            Lex::Block if b == b'*' && next == Some(b'/') => {
                state = Lex::Code;
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }
    Ok(())
}

/// Gate an effecting call. Returns `Ok(())` if the call may proceed (and records
/// an audit entry), or a [`SafetyError`] with a stable code, an actionable hint,
/// and — for approvable actions — a bound approval token.
/// The configured egress allowlist, or `None` when `IRONSHELL_NET_ALLOW` is unset
/// or blank. `*` allows every host.
pub fn net_allowlist() -> Option<String> {
    std::env::var("IRONSHELL_NET_ALLOW")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// The refusal for a call that reaches past the egress allowlist. Shared by
/// [`guard`] (for `Effect::Network` builtins) and by [`check_egress`] and
/// [`check_egress_unknown`] (for `Exec`-class builtins that go to the network
/// through a program), so every network refusal has one shape and one audit entry.
fn egress_denied(
    builtin: &str,
    effect: Effect,
    resource: &str,
    allow: &str,
    detail: String,
) -> SafetyError {
    let _ = audit(
        builtin,
        effect,
        "deny_egress",
        resource,
        json!({ "allow": allow, "detail": detail }),
    );
    SafetyError {
        code: ErrorCode::PolicyDeny,
        message: format!("{}: egress denied: {}", builtin, detail),
        builtin: builtin.to_string(),
        hint: format!(
            "IRONSHELL_NET_ALLOW permits only: {allow}; name an allowed host, or ask the operator to add this one"
        ),
        approval: None,
        did_you_mean: Vec::new(),
        expected: format!("a destination in {allow}"),
        got: detail,
        extra: serde_json::Map::new(),
    }
}

/// `Network` builtins whose string arguments are not hosts, so the dispatcher's
/// egress step must not judge them. Each one makes the destination-unknown check
/// itself (see [`check_egress_unknown`]), the way the package fetches do. Unlike
/// `SELF_GUARDED` this skips only the egress step: the governor, audit, and
/// approval checks still run centrally.
/// The scp builtins are here because the central step would judge the string the
/// caller wrote; their bodies judge the host ssh config resolves it to.
/// The git remote commands are here because their remote is read from
/// `.git/config` by their body ([`check_git_remote_egress`]), and skopeo because
/// its local transports (`dir:`, `oci:`, ...) are not network and its body judges
/// the `docker://` references it names.
const EGRESS_JUDGED_BY_BODY: &[&str] = &[
    "pkg_changelog",
    "scp_upload",
    "scp_download",
    "git_fetch",
    "git_pull",
    "git_push",
    "skopeo_copy",
    "skopeo_inspect",
    // Their bodies refuse every call under an allowlist (the host is in configuration),
    // so the central step's reading of a dotted argument or decoy URL as a host is not wanted.
    "trivy_scan",
    "trivy_image",
    "gh_repo",
    "gh_repo_cmd",
    "gh_pr",
    "gh_issue",
    "glab_mr",
    "glab_issue",
    // Config- and loopback-addressed AI/MCP/K8s/Helm builtins: their arguments
    // are prompts, titles, or resource names (never the actual remote endpoint),
    // so judging arbitrary string args allowed a decoy URL to satisfy
    // `IRONSHELL_NET_ALLOW`. Each body checks its real configured destination.
    "mcp_detect",
    "mcp_client",
    "ai",
    "agent",
    "swarm",
    "rlm_agent",
    "ai_detect",
    "ai_backends",
    "ai-backends",
    "ai_gateway",
    "ai_local_generate",
    "k8s_apply",
    "k8s_cluster_info",
    "k8s_configmaps",
    "k8s_context",
    "k8s_contexts",
    "k8s_deployments",
    "k8s_describe",
    "k8s_events",
    "k8s_get",
    "k8s_ingresses",
    "k8s_logs",
    "k8s_namespaces",
    "k8s_nodes",
    "k8s_pods",
    "k8s_rollout_status",
    "k8s_scale",
    "k8s_secrets",
    "k8s_services",
    "k8s_top_nodes",
    "k8s_top_pods",
    "helm_list",
    "helm_search",
    "helm_status",
    // Its argument is a Record whose registry destination is configured via
    // IRONSHELL_REGISTRY_URL (default packages.nervosys.ai); its body checks
    // egress against the configured registry URL when publishing remotely.
    "marketplace_publish",
];

/// Egress allowlist for an `Exec`-class builtin whose destination is named in its
/// arguments: `targets` are judged by [`egress_permitted`], exactly as a
/// `Network` builtin's targets are in [`guard`]. A no-op unless
/// `IRONSHELL_NET_ALLOW` is set and the policy is not permissive, so with no
/// allowlist nothing changes. Call it before spawning the program.
pub fn check_egress(builtin: &str, targets: &[String]) -> Result<(), SafetyError> {
    if policy_permissive() {
        return Ok(());
    }
    let Some(allow) = net_allowlist() else {
        return Ok(());
    };
    match egress_permitted(targets, &allow) {
        Ok(()) => Ok(()),
        Err(detail) => Err(egress_denied(
            builtin,
            Effect::Exec,
            &targets.join(", "),
            &allow,
            detail,
        )),
    }
}

/// Fail closed for an `Exec`-class builtin whose destination cannot be read from
/// its arguments (a registry named by a config file, a chart repository, an
/// inventory). When `IRONSHELL_NET_ALLOW` is set and the policy is not
/// permissive, the call is refused with `reason` as its detail. Without an
/// allowlist this does nothing.
pub fn check_egress_unknown(builtin: &str, reason: &str) -> Result<(), SafetyError> {
    if policy_permissive() {
        return Ok(());
    }
    let Some(allow) = net_allowlist() else {
        return Ok(());
    };
    // `*` allows every destination, including one that cannot be read.
    if allow.split([';', ',']).any(|e| e.trim() == "*") {
        return Ok(());
    }
    Err(egress_denied(
        builtin,
        Effect::Exec,
        "",
        &allow,
        format!("{reason}; an allowlist is set, so the call is refused"),
    ))
}

/// Which container config file can name a registry mirror, and how it is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MirrorConfig {
    /// Docker's `daemon.json`: `registry-mirrors`.
    DaemonJson,
    /// containers' `registries.conf` (podman, buildah): `[[registry.mirror]]` and
    /// `unqualified-search-registries`.
    RegistriesConf,
}

/// The most `registries.conf.d` drop-in files the mirror check reads, in all.
const MIRROR_DROPIN_MAX_FILES: usize = 64;

/// The value of `name` as a path, or `None` when it is unset or empty.
fn nonempty_path(
    var: &dyn Fn(&str) -> Option<std::ffi::OsString>,
    name: &str,
) -> Option<std::path::PathBuf> {
    var(name)
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
}

/// `HOME`, falling back to `USERPROFILE` as the ssh and git readers do.
fn home_dir(var: &dyn Fn(&str) -> Option<std::ffi::OsString>) -> Option<std::path::PathBuf> {
    nonempty_path(var, "HOME").or_else(|| nonempty_path(var, "USERPROFILE"))
}

/// The user config directories the container and rootless docker tools read:
/// `$XDG_CONFIG_HOME` when it is set and non-empty, and `$HOME/.config` as well.
/// Both are read, so a mirror in either one refuses. A directory named twice is
/// listed once.
fn user_config_dirs(var: &dyn Fn(&str) -> Option<std::ffi::OsString>) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    if let Some(xdg) = nonempty_path(var, "XDG_CONFIG_HOME") {
        out.push(xdg);
    }
    if let Some(home_config) = home_dir(var).map(|h| h.join(".config")) {
        if !out.contains(&home_config) {
            out.push(home_config);
        }
    }
    out
}

/// The docker CLI's `config.json`: `$DOCKER_CONFIG` when set and non-empty, else
/// `$HOME/.docker`.
fn docker_config_json(
    var: &dyn Fn(&str) -> Option<std::ffi::OsString>,
) -> Option<std::path::PathBuf> {
    match nonempty_path(var, "DOCKER_CONFIG") {
        Some(dir) => Some(dir.join("config.json")),
        None => home_dir(var).map(|h| h.join(".docker").join("config.json")),
    }
}

/// Whether `name` is set and non-empty.
fn var_is_set(var: &dyn Fn(&str) -> Option<std::ffi::OsString>, name: &str) -> bool {
    var(name).is_some_and(|v| !v.is_empty())
}

/// The config files that can redirect the registry a pull reaches, with the
/// format each is read as, for `var` as the environment. Docker's daemon reads
/// `daemon.json` from `/etc/docker`, `%ProgramData%\docker\config`, `$HOME/.docker`
/// and, rootless, `docker/daemon.json` under `$XDG_CONFIG_HOME` and under
/// `$HOME/.config`. Containers read `registries.conf` from `/etc/containers` and
/// `containers/registries.conf` under the same two user directories; their drop-ins
/// are in [`container_dropin_dirs`]. An unset or empty variable names no location.
pub fn container_mirror_paths(
    var: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Vec<(MirrorConfig, std::path::PathBuf)> {
    container_mirror_paths_at(&var, std::path::Path::new("/"))
}

/// [`container_mirror_paths`] with `system` as the root of the system directories.
/// `/` in use; a test passes a temp directory, so no real `/etc` path is named.
fn container_mirror_paths_at(
    var: &dyn Fn(&str) -> Option<std::ffi::OsString>,
    system: &std::path::Path,
) -> Vec<(MirrorConfig, std::path::PathBuf)> {
    let mut out = vec![(
        MirrorConfig::DaemonJson,
        system.join("etc").join("docker").join("daemon.json"),
    )];
    if let Some(pd) = nonempty_path(var, "ProgramData") {
        let path = pd.join("docker").join("config").join("daemon.json");
        out.push((MirrorConfig::DaemonJson, path));
    }
    out.push((
        MirrorConfig::RegistriesConf,
        system
            .join("etc")
            .join("containers")
            .join("registries.conf"),
    ));
    if let Some(h) = home_dir(var) {
        out.push((
            MirrorConfig::DaemonJson,
            h.join(".docker").join("daemon.json"),
        ));
    }
    for c in user_config_dirs(var) {
        out.push((
            MirrorConfig::RegistriesConf,
            c.join("containers").join("registries.conf"),
        ));
        out.push((
            MirrorConfig::DaemonJson,
            c.join("docker").join("daemon.json"),
        ));
    }
    out
}

/// The `registries.conf.d` drop-in directories podman and buildah read: every
/// `*.conf` in each is read as a registries.conf, in name order.
fn container_dropin_dirs(
    var: &dyn Fn(&str) -> Option<std::ffi::OsString>,
    system: &std::path::Path,
) -> Vec<std::path::PathBuf> {
    let mut out = vec![system
        .join("etc")
        .join("containers")
        .join("registries.conf.d")];
    for c in user_config_dirs(var) {
        out.push(c.join("containers").join("registries.conf.d"));
    }
    out
}

const MIRROR_UNREADABLE: &str =
    "a docker daemon.json or containers registries.conf cannot be read, so a registry mirror in it cannot be ruled out";
const MIRROR_UNPARSED: &str =
    "a docker daemon.json or containers registries.conf does not parse, so a registry mirror in it cannot be ruled out";
const MIRROR_NAMED: &str =
    "a docker daemon.json or containers registries.conf names a registry mirror or an unqualified search list, so the registry the pull reaches cannot be read";
const MIRROR_ENV: &str =
    "CONTAINERS_REGISTRIES_CONF names a registries.conf this check does not read, so a registry mirror in it cannot be ruled out";
const MIRROR_TOO_MANY: &str =
    "a containers registries.conf.d holds more drop-in files than the check reads, so a registry mirror in them cannot be ruled out";
const MIRROR_REMOTE_DOCKER: &str =
    "DOCKER_HOST or DOCKER_CONTEXT names a daemon whose config this check does not read, so a registry mirror in it cannot be ruled out";
const MIRROR_CONTEXT_DOCKER: &str =
    "the docker config.json names a current context, which selects a daemon whose config this check does not read, so a registry mirror in it cannot be ruled out";
const MIRROR_REMOTE_PODMAN: &str =
    "CONTAINER_HOST or CONTAINER_CONNECTION names an engine whose config this check does not read, so a registry mirror in it cannot be ruled out";

/// Whether a docker `daemon.json` names a mirror: `registry-mirrors` is a
/// non-empty list. Absent or `null` is no mirror. Anything else that does not
/// parse as a JSON object, or a `registry-mirrors` that is not a list, is `Err`.
pub fn daemon_json_mirrors(text: &str) -> Result<bool, &'static str> {
    let value: serde_json::Value = serde_json::from_str(text).map_err(|_| MIRROR_UNPARSED)?;
    let object = value.as_object().ok_or(MIRROR_UNPARSED)?;
    match object.get("registry-mirrors") {
        None | Some(serde_json::Value::Null) => Ok(false),
        Some(serde_json::Value::Array(list)) => Ok(!list.is_empty()),
        Some(_) => Err(MIRROR_UNPARSED),
    }
}

/// Whether a containers `registries.conf` can redirect a pull: a non-empty
/// `unqualified-search-registries` (or the v1 `[registries.search]` list), or a
/// `[[registry.mirror]]` table under any `[[registry]]`. Text that does not parse,
/// or a key of the wrong type, is `Err`.
pub fn registries_conf_redirects(text: &str) -> Result<bool, &'static str> {
    fn in_use(v: Option<&toml::Value>) -> Result<bool, &'static str> {
        match v {
            None => Ok(false),
            Some(toml::Value::Array(list)) => Ok(!list.is_empty()),
            Some(_) => Err(MIRROR_UNPARSED),
        }
    }
    let doc: toml::Table = text.parse().map_err(|_| MIRROR_UNPARSED)?;
    if in_use(doc.get("unqualified-search-registries"))? {
        return Ok(true);
    }
    let v1_search = doc
        .get("registries")
        .and_then(|r| r.get("search"))
        .and_then(|s| s.get("registries"));
    if in_use(v1_search)? {
        return Ok(true);
    }
    match doc.get("registry") {
        None => Ok(false),
        Some(toml::Value::Array(entries)) => {
            for entry in entries {
                let table = entry.as_table().ok_or(MIRROR_UNPARSED)?;
                match table.get("mirror") {
                    None => {}
                    Some(toml::Value::Array(list)) if list.is_empty() => {}
                    Some(_) => return Ok(true),
                }
            }
            Ok(false)
        }
        Some(_) => Err(MIRROR_UNPARSED),
    }
}

/// Reads each listed file that exists and returns the refusal reason if one can
/// redirect a registry. A missing file is no mirror. An unreadable file, one over
/// 1 MiB, one on a remote share (probing it would reach a host), or one that does
/// not parse refuses. The contents are never part of the reason.
fn mirror_refusal_in(paths: &[(MirrorConfig, std::path::PathBuf)]) -> Result<(), &'static str> {
    for (format, path) in paths {
        if names_a_remote_share(&path.to_string_lossy()) {
            return Err(MIRROR_UNREADABLE);
        }
        match path.try_exists() {
            Ok(false) => continue,
            Ok(true) => {}
            Err(_) => return Err(MIRROR_UNREADABLE),
        }
        let text = read_git_file(path).ok_or(MIRROR_UNREADABLE)?;
        let names = match format {
            MirrorConfig::DaemonJson => daemon_json_mirrors(&text),
            MirrorConfig::RegistriesConf => registries_conf_redirects(&text),
        };
        if names? {
            return Err(MIRROR_NAMED);
        }
    }
    Ok(())
}

/// The `*.conf` files in the drop-in directories, each directory's in name order.
/// A missing directory holds none. A directory that exists but cannot be listed
/// refuses, and so does a listing with more than [`MIRROR_DROPIN_MAX_FILES`] files.
/// Only `*.conf` names are read, as podman reads them.
fn dropin_files(
    dirs: &[std::path::PathBuf],
) -> Result<Vec<(MirrorConfig, std::path::PathBuf)>, &'static str> {
    let mut out = Vec::new();
    for dir in dirs {
        if names_a_remote_share(&dir.to_string_lossy()) {
            return Err(MIRROR_UNREADABLE);
        }
        match dir.try_exists() {
            Ok(false) => continue,
            Ok(true) => {}
            Err(_) => return Err(MIRROR_UNREADABLE),
        }
        let mut names = Vec::new();
        for entry in std::fs::read_dir(dir).map_err(|_| MIRROR_UNREADABLE)? {
            let name = entry.map_err(|_| MIRROR_UNREADABLE)?.file_name();
            if name.to_string_lossy().ends_with(".conf") {
                names.push(name);
            }
        }
        names.sort();
        for name in names {
            if out.len() == MIRROR_DROPIN_MAX_FILES {
                return Err(MIRROR_TOO_MANY);
            }
            out.push((MirrorConfig::RegistriesConf, dir.join(name)));
        }
    }
    Ok(out)
}

/// The docker CLI's `currentContext` in `config.json`. The default (absent, null,
/// empty or `default`) is no switch. Any other context selects a daemon this check
/// does not read. A missing file is no switch; a file that cannot be read, does not
/// parse as a JSON object, or has a non-string context refuses.
fn docker_context_refusal(
    var: &dyn Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<(), &'static str> {
    let Some(path) = docker_config_json(var) else {
        return Ok(());
    };
    if names_a_remote_share(&path.to_string_lossy()) {
        return Err(MIRROR_UNREADABLE);
    }
    match path.try_exists() {
        Ok(false) => return Ok(()),
        Ok(true) => {}
        Err(_) => return Err(MIRROR_UNREADABLE),
    }
    let text = read_git_file(&path).ok_or(MIRROR_UNREADABLE)?;
    let value: serde_json::Value = serde_json::from_str(&text).map_err(|_| MIRROR_UNPARSED)?;
    let object = value.as_object().ok_or(MIRROR_UNPARSED)?;
    match object.get("currentContext") {
        None | Some(serde_json::Value::Null) => Ok(()),
        Some(serde_json::Value::String(c)) if c.is_empty() || c == "default" => Ok(()),
        Some(serde_json::Value::String(_)) => Err(MIRROR_CONTEXT_DOCKER),
        Some(_) => Err(MIRROR_UNPARSED),
    }
}

/// Whether the container config can redirect a pull, for `var` as the environment.
/// `CONTAINERS_REGISTRIES_CONF` set (podman's own override) names a file this does
/// not read, so it refuses without reading anything. Otherwise the files of
/// [`container_mirror_paths`] and the drop-ins are read.
pub fn container_mirror_refusal(
    var: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<(), &'static str> {
    let env: &dyn Fn(&str) -> Option<std::ffi::OsString> = &var;
    if var_is_set(env, "CONTAINERS_REGISTRIES_CONF") {
        return Err(MIRROR_ENV);
    }
    let system = std::path::Path::new("/");
    mirror_refusal_in(&container_mirror_paths_at(env, system))?;
    mirror_refusal_in(&dropin_files(&container_dropin_dirs(env, system))?)
}

/// [`container_mirror_refusal`] for one runtime, with `system` as the root of the
/// system directories. Docker reads only `daemon.json` and the `currentContext` of
/// its `config.json`; podman reads only `registries.conf` and its drop-ins, so the
/// other runtime's files say nothing about where this call connects. A remote
/// daemon or engine named by the environment is not one whose config is read, so
/// it refuses before any file is read.
pub fn runtime_mirror_refusal_at(
    builtin: &str,
    var: impl Fn(&str) -> Option<std::ffi::OsString>,
    system: &std::path::Path,
) -> Result<(), &'static str> {
    let env: &dyn Fn(&str) -> Option<std::ffi::OsString> = &var;
    if builtin.starts_with("docker") {
        if var_is_set(env, "DOCKER_HOST") || var_is_set(env, "DOCKER_CONTEXT") {
            return Err(MIRROR_REMOTE_DOCKER);
        }
        docker_context_refusal(env)?;
        let mut paths = container_mirror_paths_at(env, system);
        paths.retain(|(format, _)| *format == MirrorConfig::DaemonJson);
        return mirror_refusal_in(&paths);
    }
    if var_is_set(env, "CONTAINER_HOST") || var_is_set(env, "CONTAINER_CONNECTION") {
        return Err(MIRROR_REMOTE_PODMAN);
    }
    if var_is_set(env, "CONTAINERS_REGISTRIES_CONF") {
        return Err(MIRROR_ENV);
    }
    let mut paths = container_mirror_paths_at(env, system);
    paths.retain(|(format, _)| *format == MirrorConfig::RegistriesConf);
    mirror_refusal_in(&paths)?;
    mirror_refusal_in(&dropin_files(&container_dropin_dirs(env, system))?)
}

/// [`runtime_mirror_refusal_at`] with the real system root.
pub fn runtime_mirror_refusal(
    builtin: &str,
    var: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<(), &'static str> {
    runtime_mirror_refusal_at(builtin, var, std::path::Path::new("/"))
}

/// The egress check for the container commands that pull an image (`docker_run`,
/// `podman_run`, `docker_pull`, `docker_push`, `podman_pull`, `podman_push`). The
/// registry the reference names is judged by the caller; a daemon or
/// registries.conf mirror redirects the request to a registry nobody judged, so
/// under an allowlist such a mirror makes the destination unknown and the call is
/// refused through [`check_egress_unknown`]. Without an allowlist, or under the
/// permissive policy or a `*` allowlist, nothing is read.
pub fn check_container_mirror_egress(builtin: &str) -> Result<(), SafetyError> {
    if policy_permissive() {
        return Ok(());
    }
    let Some(allow) = net_allowlist() else {
        return Ok(());
    };
    if allow.split([';', ',']).any(|e| e.trim() == "*") {
        return Ok(());
    }
    match runtime_mirror_refusal(builtin, |name| std::env::var_os(name)) {
        Ok(()) => Ok(()),
        Err(reason) => check_egress_unknown(builtin, reason),
    }
}

/// The most of `~/.ssh/config` the egress check reads. A larger file is refused
/// under an allowlist, since its destinations cannot be read in full.
const SSH_CONFIG_MAX_BYTES: u64 = 1024 * 1024;

/// The host an ssh-family call connects to, as the allowlist must judge it.
///
/// ssh takes the destination from `~/.ssh/config` when the name the caller wrote
/// is a `Host` alias with a `HostName`, so the allowlist judges the HostName. The
/// result has no `user@` prefix. Without an allowlist (or under the permissive
/// policy) the config is not read and the name comes back as written. Under an
/// allowlist, a destination the config cannot show refuses the call through
/// [`check_egress_unknown`].
pub fn ssh_egress_host(builtin: &str, host: &str) -> Result<String, SafetyError> {
    let name = host.rsplit('@').next().unwrap_or(host);
    if policy_permissive() || net_allowlist().is_none() {
        return Ok(name.to_string());
    }
    let config = match read_ssh_config() {
        Ok(Some(text)) => text,
        Ok(None) => return Ok(name.to_string()),
        Err(reason) => {
            check_egress_unknown(builtin, reason)?;
            return Ok(name.to_string());
        }
    };
    match ssh_config_destination(&config, name) {
        Ok(Some(resolved)) => Ok(resolved),
        Ok(None) => Ok(name.to_string()),
        Err(reason) => {
            check_egress_unknown(builtin, reason)?;
            Ok(name.to_string())
        }
    }
}

/// `~/.ssh/config` for the current user, found as `bi_ssh_config` finds it: `HOME`,
/// then `USERPROFILE`. `Ok(None)` means there is no file. The error is a reason
/// for the refusal; the file's content is never part of it.
fn read_ssh_config() -> Result<Option<String>, &'static str> {
    use std::io::Read;
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .map_err(|_| "no home directory is set, so ~/.ssh/config cannot be found")?;
    let path = std::path::Path::new(&home).join(".ssh").join("config");
    let file = match std::fs::File::open(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => {
            return Err("~/.ssh/config cannot be opened, so the host it reaches cannot be read")
        }
    };
    let mut buf = Vec::new();
    if file
        .take(SSH_CONFIG_MAX_BYTES + 1)
        .read_to_end(&mut buf)
        .is_err()
    {
        return Err("~/.ssh/config cannot be read, so the host it reaches cannot be read");
    }
    if buf.len() as u64 > SSH_CONFIG_MAX_BYTES {
        return Err("~/.ssh/config is over 1 MiB, so the host it reaches cannot be read");
    }
    Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
}

/// What `~/.ssh/config` makes `name` connect to. A `Host` block counts only when
/// it applies to `name`: a pattern matches it and no negated pattern excludes it.
/// `Ok(Some(host))` is the first HostName that applies; `Ok(None)` means ssh
/// judges the name as written (no applying block sets a HostName). `Err` says why
/// the destination cannot be read from this text: an `Include` or `Match` anywhere
/// in the file (either can change what applies); a `ProxyJump` or `ProxyCommand`
/// in an applying block; a HostName in an applying wildcard block; or a HostName
/// with a `%` token. Options that do not change the destination (User,
/// ServerAliveInterval) are ignored. Keywords are case-insensitive, `key value`
/// and `key=value` both parse, and a line starting with `#` is a comment. The
/// text is pure input, so tests can pass strings, and it is never echoed back.
pub fn ssh_config_destination(config: &str, name: &str) -> Result<Option<String>, &'static str> {
    const INCLUDE: &str = "~/.ssh/config has an Include, so the host it reaches cannot be read";
    const MATCH: &str = "~/.ssh/config has a Match block, so the host it reaches cannot be read";
    const PROXY: &str =
        "~/.ssh/config has a ProxyJump or ProxyCommand that applies to this host, so the host it reaches cannot be read";
    const WILDCARD: &str =
        "~/.ssh/config sets HostName in a wildcard Host block that applies to this host, so the host it reaches cannot be read";
    const TOKEN: &str =
        "the HostName in ~/.ssh/config is empty or uses a % token, so the host it reaches cannot be read";

    let name = name.trim().to_ascii_lowercase();
    // Options before the first `Host` line apply to every name, so the block
    // starts out applying.
    let mut applies = true;
    // Whether the current block applies to `name` through a wildcard pattern.
    let mut block_wildcard = false;
    let mut resolved: Option<String> = None;
    for raw in config.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let end = line
            .find(|c: char| c.is_whitespace() || c == '=')
            .unwrap_or(line.len());
        let key = line[..end].to_ascii_lowercase();
        let value = line[end..]
            .trim_start_matches(|c: char| c.is_whitespace() || c == '=')
            .trim();
        match key.as_str() {
            "include" => return Err(INCLUDE),
            "match" => return Err(MATCH),
            "proxyjump" | "proxycommand" if applies => return Err(PROXY),
            "host" => {
                let mut positive = false;
                let mut negated = false;
                let mut wildcard = false;
                for pattern in value.split_whitespace().map(str::to_ascii_lowercase) {
                    match pattern.strip_prefix('!') {
                        Some(not) => negated |= ssh_glob(not, &name),
                        None => {
                            if ssh_glob(&pattern, &name) {
                                positive = true;
                                wildcard |= pattern.contains(['*', '?']);
                            }
                        }
                    }
                }
                applies = positive && !negated;
                block_wildcard = applies && wildcard;
            }
            "hostname" if applies => {
                if block_wildcard {
                    return Err(WILDCARD);
                }
                let host = value.trim_matches('"').trim();
                if host.is_empty() || host.contains('%') {
                    return Err(TOKEN);
                }
                resolved.get_or_insert_with(|| host.to_string());
            }
            _ => {}
        }
    }
    Ok(resolved)
}

/// ssh's host pattern match: `*` any run, `?` one character, both case-insensitive
/// (the caller lower-cases both sides).
fn ssh_glob(pattern: &str, name: &str) -> bool {
    fn go(p: &[u8], n: &[u8]) -> bool {
        match p.split_first() {
            None => n.is_empty(),
            Some((b'*', rest)) => (0..=n.len()).any(|i| go(rest, &n[i..])),
            Some((b'?', rest)) => !n.is_empty() && go(rest, &n[1..]),
            Some((c, rest)) => n.first() == Some(c) && go(rest, &n[1..]),
        }
    }
    go(pattern.as_bytes(), name.as_bytes())
}

/// The lower-cased host a string names, if it names one: a URL's authority,
/// the host of an scp-style `user@host:path`, or a bare hostname or address.
/// Anything else (a path, a query, a flag) names no host and returns `None`.
pub fn destination_host(s: &str) -> Option<String> {
    let s = s.trim();
    if let Some(rest) = s.split_once("://").map(|(_, r)| r) {
        let authority = rest.split(['/', '?', '#']).next()?;
        let host_port = authority.rsplit('@').next()?;
        let host = if let Some(v6) = host_port.strip_prefix('[') {
            v6.split(']').next()?
        } else {
            host_port.split(':').next()?
        };
        return (!host.is_empty()).then(|| host.to_ascii_lowercase());
    }
    let hostish = |h: &str| {
        !h.is_empty()
            && h.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
            && (h.contains('.') || h.eq_ignore_ascii_case("localhost"))
            && !h.starts_with('.')
            && !h.starts_with('-')
    };
    // `user@host` and scp-style `user@host:path` (git@github.com:org/repo).
    if let Some((_, after)) = s.split_once('@') {
        let host = after.split(':').next().unwrap_or("");
        return hostish(host).then(|| host.to_ascii_lowercase());
    }
    // A bare host, optionally with a port. A dotted word with no slash is how
    // ping, dig and ssh take their destination; a file name like `notes.txt`
    // also matches, which errs toward asking rather than toward allowing.
    let host = s.rsplit_once(':').map_or(s, |(h, p)| {
        if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() {
            h
        } else {
            s
        }
    });
    hostish(host).then(|| host.to_ascii_lowercase())
}

/// Whether `host` is `entry` or a subdomain of it. `*` matches everything; a
/// leading `*.` or `.` on the entry is accepted and means the same thing.
fn host_matches(host: &str, entry: &str) -> bool {
    let entry = entry
        .trim()
        .trim_start_matches("*.")
        .trim_start_matches('.');
    entry == "*" || host == entry || host.ends_with(&format!(".{entry}"))
}

/// Extract an explicit port from a URL or bare `host:port` / `[v6]:port` string.
fn target_port(s: &str, is_url: bool) -> Option<u16> {
    let s = s.trim();
    if is_url {
        if let Ok(u) = url::Url::parse(s) {
            if let Some(p) = u.port_or_known_default() {
                return Some(p);
            }
        }
        // Fallback for non-standard schemes with explicit `:port`.
        let rest = s.split_once("://").map(|(_, r)| r)?;
        let authority = rest.split(['/', '?', '#']).next()?;
        let host_port = authority.rsplit('@').next()?;
        return entry_port(host_port).map(|(_, p)| p);
    }
    entry_port(s).map(|(_, p)| p)
}

/// Judge a network call's string arguments against an allowlist (`;`- or
/// `,`-separated). Every `(host, port)` target the arguments name must match an
/// allowlist entry individually, and a call that names none is refused: under
/// an allowlist, a destination that cannot be read is not one that can be
/// trusted.
pub fn egress_permitted(targets: &[String], allow: &str) -> Result<(), String> {
    let raw_entries: Vec<String> = allow
        .split([';', ','])
        .map(|e| e.trim().to_ascii_lowercase())
        .filter(|e| !e.is_empty())
        .collect();
    if raw_entries.iter().any(|e| e == "*") {
        return Ok(());
    }
    // Parse each allowlist entry into `(normalized_host, optional_port)`.
    // Matching happens per target URL/host so a decoy URL on port 443 cannot
    // unlock port 9999 on another URL in the same call.
    let parsed_entries: Vec<(String, Option<u16>)> = raw_entries
        .into_iter()
        .map(|e| match entry_port(&e) {
            Some((host, port)) => (
                host.trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_string(),
                Some(port),
            ),
            None => (
                e.trim_start_matches('[').trim_end_matches(']').to_string(),
                None,
            ),
        })
        .collect();
    // A URL states its destination outright, so when one is present the other
    // arguments are payload (an output file, a body) and are not read as hosts
    // -- `web_download(url, "out.json")` must not be refused for `out.json`.
    // Without a URL, a string that exists on disk is a path, not a host. A
    // remote share is never asked about: probing `\\host\x` is itself traffic
    // to `host`, which is what this check decides about.
    let urls: Vec<&String> = targets.iter().filter(|t| t.contains("://")).collect();
    // A URL whose host two parsers read differently names no host the
    // allowlist can admit (round 94a S-M1): `http://allowed\@other/` is
    // `allowed` to one client and `other` to another.
    for u in &urls {
        if let Some(reason) = crate::security::url_authority_ambiguity(u) {
            return Err(format!(
                "the URL has {reason}, so its host cannot be read unambiguously"
            ));
        }
    }
    let has_urls = !urls.is_empty();
    let destinations: Vec<(String, Option<u16>)> = if has_urls {
        urls.iter()
            .filter_map(|t| destination_host(t).map(|h| (h, target_port(t, true))))
            .collect()
    } else {
        targets
            .iter()
            .filter(|t| names_a_remote_share(t) || !std::path::Path::new(t.as_str()).exists())
            .filter_map(|t| destination_host(t).map(|h| (h, target_port(t, false))))
            .collect()
    };
    if destinations.is_empty() {
        return Err("the destination host could not be determined from the arguments".to_string());
    }
    let entry_allows =
        |entry_host: &str, entry_port: Option<u16>, host: &str, port: Option<u16>| {
            if !host_matches(host, entry_host) {
                return false;
            }
            match (entry_port, port) {
                (Some(ep), Some(tp)) => ep == tp,
                // For a URL, an entry pinned to a port never allows an unknown port;
                // for a bare host without a port (`ping("example.com")`), no port
                // exists to compare so the entry admits its host.
                (Some(_), None) => !has_urls,
                (None, _) => true,
            }
        };
    match destinations.iter().find(|(h, p)| {
        !parsed_entries
            .iter()
            .any(|(eh, ep)| entry_allows(eh, *ep, h, *p))
    }) {
        Some((h, Some(p))) => Err(format!("'{h}:{p}' is not in the allowlist")),
        Some((h, None)) => Err(format!("'{h}' is not in the allowlist")),
        None => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// git remotes. `git fetch`, `git pull` and `git push` take no remote name or URL:
// they contact the remote the repository's `.git/config` names. The reader below
// is pure (it is fed text), so tests pass it strings.
//
// READ: the repository's config (for a worktree, its common directory's) and the
// lower levels `git_config_layers` names: the system files, then the global files
// (`$XDG_CONFIG_HOME/git/config` or `$HOME/.config/git/config`, then
// `$HOME/.gitconfig`). The repository's value wins; rewrites from every level are
// combined. Setting GIT_CONFIG_GLOBAL, GIT_CONFIG_SYSTEM, GIT_CONFIG,
// GIT_CONFIG_PARAMETERS, GIT_CONFIG_COUNT or GIT_DIR in the environment changes
// what git reads, so those refuse as unknown.
// ---------------------------------------------------------------------------

/// The host and port of an allowlist entry written `host:port` or
/// `[v6]:port`, or `None` for an entry with no port (an IPv6 address without
/// brackets has several colons and is not a `host:port`).
fn entry_port(entry: &str) -> Option<(String, u16)> {
    if let Some(rest) = entry.strip_prefix('[') {
        let (inner, tail) = rest.split_once(']')?;
        let port = tail.strip_prefix(':')?.parse::<u16>().ok()?;
        return Some((format!("[{inner}]"), port));
    }
    if entry.matches(':').count() != 1 {
        return None;
    }
    let (host, port) = entry.split_once(':')?;
    Some((host.to_string(), port.parse::<u16>().ok()?))
}

/// What one git remote URL contacts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitRemote {
    /// A path on this machine, or `file://`: no network.
    Local,
    /// A host. `ssh` means the transport is ssh, so the host is an ssh destination
    /// that `~/.ssh/config` may rewrite (see [`ssh_egress_host`]).
    Host { host: String, ssh: bool },
    /// Not determinable from the text. The reason is the refusal's detail.
    Unknown(&'static str),
}

const GIT_TRANSPORT_UNKNOWN: &str =
    "the remote URL uses an ext:: or fd:: transport, which runs a program";
const GIT_SCHEME_UNKNOWN: &str = "the remote URL uses a scheme this check does not read";
const GIT_NO_HOST: &str = "the remote URL names no host";
const GIT_SHARE_UNKNOWN: &str = "the remote is a Windows share path, which opens a host";
const GIT_ENV_OVERRIDE: &str = "a GIT_CONFIG*, GIT_DIR setting is in the environment, so the remote cannot be read from .git/config";
const GIT_NO_REPO: &str =
    "no git repository is found from the working directory, so the remote cannot be read";
const GIT_POINTER_MALFORMED: &str = "the .git here is a worktree or submodule file, or its commondir, that does not point to a readable git directory, so the remote cannot be read";
const GIT_CONFIG_UNREADABLE: &str = ".git/config cannot be read, so the remote cannot be read";
const GIT_HEAD_UNREADABLE: &str =
    ".git/HEAD cannot be read, so the branch and its remote cannot be read";
const GIT_CONFIG_UNPARSED: &str =
    ".git/config has a line this reader does not parse, so the remote cannot be read";
const GIT_CONFIG_ESCAPE: &str =
    ".git/config has a backslash in a value or name, so the remote cannot be read";
const GIT_CONFIG_INCLUDE: &str = ".git/config has an include, so the remote cannot be read";
const GIT_REMOTE_VCS: &str =
    "the remote sets remote.<name>.vcs, a remote helper, so the transport cannot be read";
const GIT_REMOTE_MISSING: &str =
    "the remote the command uses has no [remote] section in .git/config";
const GIT_REMOTE_NO_URL: &str = "the remote the command uses has no URL in .git/config";

/// Classify one remote URL, as git would read it after `insteadOf` rewriting.
/// Forms: `scheme://` URLs (`file`, `ssh`, `git+ssh`, `ssh+git`, `http`, `https`,
/// `git`), scp-style `[user@]host:path`, and plain paths (relative or absolute,
/// Windows drive paths included). An `ext::` or `fd::` transport, an unknown
/// scheme, a UNC share, and a URL with no host are `Unknown`.
pub fn git_remote_target(url: &str) -> GitRemote {
    let url = url.trim();
    if url.starts_with("ext::") || url.starts_with("fd::") {
        return GitRemote::Unknown(GIT_TRANSPORT_UNKNOWN);
    }
    if names_a_remote_share(url) {
        return GitRemote::Unknown(GIT_SHARE_UNKNOWN);
    }
    if let Some((scheme, _)) = url.split_once("://") {
        return match scheme.to_ascii_lowercase().as_str() {
            "file" => GitRemote::Local,
            "ssh" | "git+ssh" | "ssh+git" => match destination_host(url) {
                Some(host) => GitRemote::Host { host, ssh: true },
                None => GitRemote::Unknown(GIT_NO_HOST),
            },
            "http" | "https" | "git" => match destination_host(url) {
                Some(host) => GitRemote::Host { host, ssh: false },
                None => GitRemote::Unknown(GIT_NO_HOST),
            },
            _ => GitRemote::Unknown(GIT_SCHEME_UNKNOWN),
        };
    }
    // scp-style `[user@]host:path`. A colon after a slash, or a single letter
    // before it (a Windows drive), makes the text a local path.
    if let Some((before, _)) = url.split_once(':') {
        let is_drive = before.len() == 1 && before.chars().all(|c| c.is_ascii_alphabetic());
        if is_drive || before.contains('/') || before.contains('\\') {
            return GitRemote::Local;
        }
        let host = before.rsplit('@').next().unwrap_or("").trim();
        if host.is_empty() || host.contains('[') {
            return GitRemote::Unknown(GIT_NO_HOST);
        }
        return GitRemote::Host {
            host: host.to_ascii_lowercase(),
            ssh: true,
        };
    }
    GitRemote::Local
}

/// One `[section]`, `[section "sub"]` or `key = value` line of a git config file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitConfigEntry {
    pub section: String,
    pub subsection: Option<String>,
    pub key: String,
    pub value: String,
}

/// Parse a git config file's text. Section and key names are lower-cased; a
/// subsection keeps its case. An inline `#` or `;` outside quotes starts a
/// comment, and quotes are removed from values. A backslash in a value of a
/// section that names a destination, in a subsection name, or ending any value
/// is refused (git's escape rules are not read), as is an
/// `include` or `includeIf` section and any line this reader does not understand.
pub fn git_config_entries(text: &str) -> Result<Vec<GitConfigEntry>, &'static str> {
    let mut out = Vec::new();
    let mut current: Option<(String, Option<String>)> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            let end = rest.find(']').ok_or(GIT_CONFIG_UNPARSED)?;
            let inner = &rest[..end];
            let after = rest[end + 1..].trim();
            if !after.is_empty() && !after.starts_with('#') && !after.starts_with(';') {
                return Err(GIT_CONFIG_UNPARSED);
            }
            let header = git_config_header(inner)?;
            if header.0 == "include" || header.0 == "includeif" {
                return Err(GIT_CONFIG_INCLUDE);
            }
            current = Some(header);
            continue;
        }
        let Some((section, subsection)) = current.clone() else {
            return Err(GIT_CONFIG_UNPARSED);
        };
        let mut value = String::new();
        let mut in_quote = false;
        for c in line.chars() {
            match c {
                '"' => {
                    in_quote = !in_quote;
                    value.push(c);
                }
                '#' | ';' if !in_quote => break,
                _ => value.push(c),
            }
        }
        let value = value.trim();
        let (key, val) = match value.split_once('=') {
            Some((k, v)) => (k.trim(), v.trim()),
            None => (value, "true"),
        };
        if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(GIT_CONFIG_UNPARSED);
        }
        // A trailing backslash continues the line, so it can hide a key. Elsewhere
        // only the sections that name a destination need their escapes read: a
        // Windows path in `http.sslCAInfo` says nothing about where git connects.
        let names_a_destination = matches!(section.as_str(), "remote" | "url" | "branch");
        if val.ends_with('\\') || (names_a_destination && val.contains('\\')) {
            return Err(GIT_CONFIG_ESCAPE);
        }
        out.push(GitConfigEntry {
            section,
            subsection,
            key: key.to_ascii_lowercase(),
            value: val.replace('"', "").trim().to_string(),
        });
    }
    Ok(out)
}

/// The name and subsection of a section header's inside: `remote "origin"`,
/// `url "https://x/"` or the old `remote.origin` form.
fn git_config_header(inner: &str) -> Result<(String, Option<String>), &'static str> {
    if let Some(q) = inner.find('"') {
        let name = inner[..q].trim().to_ascii_lowercase();
        let sub = inner[q + 1..]
            .strip_suffix('"')
            .ok_or(GIT_CONFIG_UNPARSED)?;
        if sub.contains('\\') {
            return Err(GIT_CONFIG_ESCAPE);
        }
        if name.is_empty() || sub.contains('"') {
            return Err(GIT_CONFIG_UNPARSED);
        }
        return Ok((name, Some(sub.to_string())));
    }
    let inner = inner.trim();
    match inner.split_once('.') {
        Some((name, sub)) => Ok((name.to_ascii_lowercase(), Some(sub.to_string()))),
        None if !inner.is_empty() => Ok((inner.to_ascii_lowercase(), None)),
        None => Err(GIT_CONFIG_UNPARSED),
    }
}

/// The branch `HEAD` names: `Some(name)` on a branch, `None` when detached.
fn git_head_branch(head: &str) -> Result<Option<String>, &'static str> {
    let head = head.trim();
    if let Some(r) = head.strip_prefix("ref: ") {
        return Ok(r.trim().strip_prefix("refs/heads/").map(str::to_string));
    }
    if head.len() >= 40 && head.chars().all(|c| c.is_ascii_hexdigit()) {
        return Ok(None);
    }
    Err(GIT_HEAD_UNREADABLE)
}

/// The URLs the command would contact, from the config and HEAD text.
///
/// `lower` is the config text of the levels git reads below the repository,
/// lowest precedence first: the system files, then the global files (see
/// [`git_config_layers`]). `config` is the repository's own config and `head`
/// its HEAD. A single value (the remote, its URLs, the branch's remote) comes
/// from the repository when the repository sets it, else from the lower levels,
/// the later file winning, as git reads them. Rewrites (`url.<base>.insteadOf`,
/// and `pushInsteadOf` for push) are combined across every level, and the
/// longest matching prefix wins.
///
/// The remote is the current branch's `branch.<b>.remote` (for push,
/// `branch.<b>.pushRemote` then `remote.pushDefault` first), else `origin`. A
/// remote named `.` is local and yields no URL. The URL is `remote.<n>.pushurl`
/// for push when set, else `remote.<n>.url`. Returns `Err` when the remote cannot
/// be determined from this text: an include at any level, a `vcs` helper, no
/// such remote, no URL, or an unreadable HEAD.
pub fn git_contact_urls(
    lower: &[&str],
    config: &str,
    head: &str,
    push: bool,
) -> Result<Vec<String>, &'static str> {
    let mut lower_entries = Vec::new();
    for text in lower {
        lower_entries.extend(git_config_entries(text)?);
    }
    let repo_entries = git_config_entries(config)?;
    let branch = git_head_branch(head)?;
    let all = || repo_entries.iter().chain(lower_entries.iter());
    let values = |section: &str, sub: Option<&str>, key: &str| -> Vec<String> {
        let pick = |entries: &[GitConfigEntry]| -> Vec<String> {
            entries
                .iter()
                .filter(|e| e.section == section && e.subsection.as_deref() == sub && e.key == key)
                .map(|e| e.value.clone())
                .collect()
        };
        let own = pick(&repo_entries);
        if own.is_empty() {
            pick(&lower_entries)
        } else {
            own
        }
    };
    let mut remote: Option<String> = None;
    if push {
        if let Some(b) = &branch {
            remote = values("branch", Some(b), "pushremote").pop();
        }
        if remote.is_none() {
            remote = values("remote", None, "pushdefault").pop();
        }
    }
    if remote.is_none() {
        if let Some(b) = &branch {
            remote = values("branch", Some(b), "remote").pop();
        }
    }
    let remote = remote.unwrap_or_else(|| "origin".to_string());
    if remote == "." {
        return Ok(Vec::new());
    }
    if !all().any(|e| e.section == "remote" && e.subsection.as_deref() == Some(remote.as_str())) {
        return Err(GIT_REMOTE_MISSING);
    }
    if all().any(|e| {
        e.section == "remote" && e.subsection.as_deref() == Some(remote.as_str()) && e.key == "vcs"
    }) {
        return Err(GIT_REMOTE_VCS);
    }
    let mut urls = if push {
        values("remote", Some(&remote), "pushurl")
    } else {
        Vec::new()
    };
    if urls.is_empty() {
        urls = values("remote", Some(&remote), "url");
    }
    if urls.is_empty() {
        return Err(GIT_REMOTE_NO_URL);
    }
    // (base, prefix) pairs: `[url "base"] insteadOf = prefix`, from every level.
    let rules = |key: &str| -> Vec<(String, String)> {
        all()
            .filter(|e| e.section == "url" && e.key == key)
            .filter_map(|e| e.subsection.clone().map(|b| (b, e.value.clone())))
            .filter(|(_, prefix)| !prefix.is_empty())
            .collect()
    };
    let instead = rules("insteadof");
    let push_instead = rules("pushinsteadof");
    let rewrite = |url: &str, rules: &[(String, String)]| -> Option<String> {
        rules
            .iter()
            .filter(|(_, p)| url.starts_with(p.as_str()))
            .max_by_key(|(_, p)| p.len())
            .map(|(base, p)| format!("{base}{}", &url[p.len()..]))
    };
    Ok(urls
        .iter()
        .map(|u| {
            if push {
                if let Some(r) = rewrite(u, &push_instead) {
                    return r;
                }
            }
            rewrite(u, &instead).unwrap_or_else(|| u.clone())
        })
        .collect())
}

/// `GIT_*` variables that change which config git reads or where the repository
/// is. Any of them set refuses the remote check as unknown.
const GIT_OVERRIDE_VARS: &[&str] = &[
    "GIT_DIR",
    "GIT_CONFIG",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
];

/// The egress check for `git fetch` (`push` false), `git pull` (false) and
/// `git push` (true), which contact the remote `.git/config` names (see
/// [`git_contact_urls`]). A no-op without an allowlist or under the permissive
/// policy. Under a `*` allowlist every host is allowed. Any remote that cannot
/// be determined refuses through [`check_egress_unknown`]. An ssh remote's host
/// is resolved through `~/.ssh/config` as ssh would. Call it before spawning git.
pub fn check_git_remote_egress(builtin: &str, push: bool) -> Result<(), SafetyError> {
    if policy_permissive() {
        return Ok(());
    }
    let Some(allow) = net_allowlist() else {
        return Ok(());
    };
    if allow.split([';', ',']).any(|e| e.trim() == "*") {
        return Ok(());
    }
    let urls = match git_urls_in_working_repo(push) {
        Ok(urls) => urls,
        Err(reason) => return check_egress_unknown(builtin, reason),
    };
    let mut targets = Vec::new();
    for url in urls {
        match git_remote_target(&url) {
            GitRemote::Local => {}
            GitRemote::Host { host, ssh } => {
                let host = if ssh {
                    ssh_egress_host(builtin, &host)?
                } else {
                    host
                };
                targets.push(format!("https://{host}"));
            }
            GitRemote::Unknown(reason) => return check_egress_unknown(builtin, reason),
        }
    }
    if targets.is_empty() {
        return Ok(());
    }
    check_egress(builtin, &targets)
}

/// The URLs the working repository's remote resolves to. The `.git` is found by
/// walking up from the working directory. A worktree's `.git` file is followed
/// once to its gitdir (which holds `HEAD`), and that gitdir's `commondir` once
/// to the common directory (which holds `config`). The lower levels come from
/// [`git_config_layers`].
fn git_urls_in_working_repo(push: bool) -> Result<Vec<String>, &'static str> {
    if GIT_OVERRIDE_VARS
        .iter()
        .any(|v| std::env::var_os(v).is_some())
    {
        return Err(GIT_ENV_OVERRIDE);
    }
    let cwd = std::env::current_dir().map_err(|_| GIT_NO_REPO)?;
    let dot_git = cwd
        .ancestors()
        .map(|d| d.join(".git"))
        .find(|p| p.exists())
        .ok_or(GIT_NO_REPO)?;
    let (git_dir, common_dir) = git_dirs_of(&dot_git)?;
    let config = read_git_file(&common_dir.join("config")).ok_or(GIT_CONFIG_UNREADABLE)?;
    let head = read_git_file(&git_dir.join("HEAD")).ok_or(GIT_HEAD_UNREADABLE)?;
    let layers = git_config_layers()?;
    let lower: Vec<&str> = layers.iter().map(String::as_str).collect();
    git_contact_urls(&lower, &config, &head, push)
}

/// The gitdir and the common directory of the `.git` at `dot_git`. A directory is
/// both. A file must read `gitdir: <path>`, relative to the file's directory or
/// absolute. A malformed pointer, a remote share path (probing it would reach a
/// host, see [`names_a_remote_share`]), or a target that is not a directory
/// refuses as unknown.
fn git_dirs_of(
    dot_git: &std::path::Path,
) -> Result<(std::path::PathBuf, std::path::PathBuf), &'static str> {
    if dot_git.is_dir() {
        let common = common_dir_of(dot_git)?;
        return Ok((dot_git.to_path_buf(), common));
    }
    if !dot_git.is_file() {
        return Err(GIT_NO_REPO);
    }
    let text = read_git_file(dot_git).ok_or(GIT_POINTER_MALFORMED)?;
    let target = text
        .lines()
        .next()
        .and_then(|l| l.trim().strip_prefix("gitdir:"))
        .map(str::trim)
        .filter(|t| !t.is_empty() && !names_a_remote_share(t))
        .ok_or(GIT_POINTER_MALFORMED)?;
    let base = dot_git.parent().ok_or(GIT_POINTER_MALFORMED)?;
    let git_dir = base.join(target);
    if !git_dir.is_dir() {
        return Err(GIT_POINTER_MALFORMED);
    }
    let common = common_dir_of(&git_dir)?;
    Ok((git_dir, common))
}

/// The common directory of a gitdir: the path its `commondir` file names,
/// relative to the gitdir, or the gitdir itself when there is no such file. The
/// file is read once and not followed.
fn common_dir_of(git_dir: &std::path::Path) -> Result<std::path::PathBuf, &'static str> {
    let file = git_dir.join("commondir");
    if !file.try_exists().map_err(|_| GIT_POINTER_MALFORMED)? {
        return Ok(git_dir.to_path_buf());
    }
    let text = read_git_file(&file).ok_or(GIT_POINTER_MALFORMED)?;
    let rel = text.lines().next().unwrap_or("").trim();
    if rel.is_empty() || names_a_remote_share(rel) {
        return Err(GIT_POINTER_MALFORMED);
    }
    let common = git_dir.join(rel);
    if !common.is_dir() {
        return Err(GIT_POINTER_MALFORMED);
    }
    Ok(common)
}

/// The config text git reads below the repository, lowest precedence first: the
/// system files, then the global files. See [`git_config_paths`] for which files.
fn git_config_layers() -> Result<Vec<String>, &'static str> {
    read_config_layers(&git_config_paths(|name| std::env::var_os(name)))
}

/// The config files git reads below the repository, lowest precedence first,
/// with `var` as the environment.
///
/// System: `/etc/gitconfig` and `%ProgramData%\Git\config`. On Windows, Git for
/// Windows also reads `etc\gitconfig` and `mingw64\etc\gitconfig` under its
/// install directory, which [`git_install_dir`] finds from the `git.exe` on
/// `PATH`. `GIT_CONFIG_NOSYSTEM`, which git honours, drops the system files.
///
/// Global, as git reads them: `$XDG_CONFIG_HOME/git/config` when that is set and
/// not empty, else `$HOME/.config/git/config`; then `$HOME/.gitconfig`. `HOME`
/// falls back to `USERPROFILE`, as git on Windows does.
pub fn git_config_paths(
    var: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Vec<std::path::PathBuf> {
    use std::path::PathBuf;
    let set = |name: &str| var(name).filter(|v| !v.is_empty());
    let truthy = |name: &str| {
        set(name).is_some_and(|v| {
            let v = v.to_string_lossy().trim().to_ascii_lowercase();
            !matches!(v.as_str(), "0" | "false" | "no" | "off")
        })
    };
    let mut paths: Vec<PathBuf> = Vec::new();
    if !truthy("GIT_CONFIG_NOSYSTEM") {
        paths.push(PathBuf::from("/etc/gitconfig"));
        if let Some(pd) = set("ProgramData") {
            paths.push(PathBuf::from(pd).join("Git").join("config"));
        }
        if let Some(install) = set("PATH").and_then(|p| git_install_dir(&p)) {
            paths.push(install.join("etc").join("gitconfig"));
            paths.push(install.join("mingw64").join("etc").join("gitconfig"));
        }
    }
    let home = set("HOME")
        .or_else(|| set("USERPROFILE"))
        .map(PathBuf::from);
    match set("XDG_CONFIG_HOME") {
        Some(xdg) => paths.push(PathBuf::from(xdg).join("git").join("config")),
        None => {
            if let Some(h) = &home {
                paths.push(h.join(".config").join("git").join("config"));
            }
        }
    }
    if let Some(h) = &home {
        paths.push(h.join(".gitconfig"));
    }
    paths
}

/// The directory a Git for Windows install lives in, derived from the path of a
/// `git` program. The wrapper is `<install>\cmd\git.exe` and the program itself is
/// `<install>\mingw64\bin\git.exe`; `<install>\bin\git.exe` is read the same way.
/// The string is the only input: nothing is run and nothing is probed. `None`
/// when the name is not git or the directory is not one of those shapes.
pub fn git_install_dir_of(git_exe: &str) -> Option<String> {
    let parts: Vec<&str> = git_exe.split(['\\', '/']).collect();
    let (name, dirs) = parts.split_last()?;
    if !name.eq_ignore_ascii_case("git.exe") && !name.eq_ignore_ascii_case("git") {
        return None;
    }
    let last = dirs.last()?.to_ascii_lowercase();
    let keep = match last.as_str() {
        "cmd" => dirs.len() - 1,
        "bin" if dirs.len() >= 2 && dirs[dirs.len() - 2].eq_ignore_ascii_case("mingw64") => {
            dirs.len() - 2
        }
        "bin" => dirs.len() - 1,
        _ => return None,
    };
    if keep == 0 {
        return None;
    }
    Some(dirs[..keep].join("\\"))
}

/// The Git for Windows install directory, from the first `git.exe` on `path_var`
/// (the program is located, never run). Windows only: elsewhere git's system
/// config is not under the install. A PATH entry on a remote share is skipped,
/// since testing for a file there would reach a host.
fn git_install_dir(path_var: &std::ffi::OsStr) -> Option<std::path::PathBuf> {
    if !cfg!(windows) {
        return None;
    }
    let git = std::env::split_paths(path_var)
        .filter(|dir| !names_a_remote_share(&dir.to_string_lossy()))
        .map(|dir| dir.join("git.exe"))
        .find(|p| p.is_file())?;
    git_install_dir_of(&git.to_string_lossy()).map(std::path::PathBuf::from)
}

/// The text of each file in `paths` that exists, in order. A missing file is
/// skipped. A file that cannot be read, is over 1 MiB, or names a remote share
/// (probing it would reach a host) refuses as unknown. The parser refuses an
/// include at any level.
fn read_config_layers(paths: &[std::path::PathBuf]) -> Result<Vec<String>, &'static str> {
    let mut out = Vec::new();
    for path in paths {
        if names_a_remote_share(&path.to_string_lossy()) {
            return Err(GIT_CONFIG_UNREADABLE);
        }
        match path.try_exists() {
            Ok(false) => continue,
            Ok(true) => {}
            Err(_) => return Err(GIT_CONFIG_UNREADABLE),
        }
        out.push(read_git_file(path).ok_or(GIT_CONFIG_UNREADABLE)?);
    }
    Ok(out)
}

/// A git file's text, at most 1 MiB. `None` when it cannot be read.
fn read_git_file(path: &std::path::Path) -> Option<String> {
    use std::io::Read;
    let file = std::fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(SSH_CONFIG_MAX_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > SSH_CONFIG_MAX_BYTES {
        return None;
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

/// Judge one redirect hop of a request the gate already admitted.
///
/// `guard` sees only the URL a builtin was called with. When curl followed
/// redirects itself (`-L`), every later hop reached a host nobody checked, so
/// an allowed host could send the request anywhere. The hop is not a new call
/// and asks for no new approval; it must stay inside the allowlist, and a hop
/// from a public host may not land on this machine or a private network, the
/// classic SSRF bounce. Every hop is judged, including one that began on a
/// local address: the first URL is refused before any request is made, so
/// no hop starts there.
pub fn guard_redirect(
    builtin: &str,
    from: &str,
    to: &str,
) -> anyhow::Result<crate::security::CheckedHttpUrl> {
    let scheme = url::Url::parse(to).map(|u| u.scheme().to_string());
    if !matches!(scheme.as_deref(), Ok("http" | "https")) || to.chars().any(char::is_control) {
        let _ = audit(
            builtin,
            Effect::Network,
            "deny_redirect_scheme",
            to,
            json!({ "from": from }),
        );
        return Err(policy_deny(
            builtin,
            format!("{builtin}: {from} redirected to {to:?}, which is not an http or https URL"),
            "only http and https redirects are followed; a file: or other target would reach past the network guards",
        ));
    }
    if !policy_permissive() {
        if let Some(allow) = net_allowlist() {
            if let Err(detail) = egress_permitted(&[to.to_string()], &allow) {
                let _ = audit(
                    builtin,
                    Effect::Network,
                    "deny_egress_redirect",
                    to,
                    json!({ "from": from, "allow": allow, "detail": detail }),
                );
                return Err(policy_deny(
                    builtin,
                    format!("{builtin}: redirect to {to} denied: {detail}"),
                    format!("IRONSHELL_NET_ALLOW permits only: {allow}; the server redirected outside it"),
                ));
            }
        }
    }
    // A hop from a public host never lands on this machine or a private
    // network, in any mode (human mode may request such a host itself, but a
    // remote server does not get to send the request there).
    if crate::security::reach_of_url(from) == crate::security::Reach::Public
        && crate::security::reach_of_url(to) != crate::security::Reach::Public
    {
        let _ = audit(
            builtin,
            Effect::Network,
            "deny_redirect_ssrf",
            to,
            json!({ "from": from, "detail": "public to internal" }),
        );
        return Err(policy_deny(
            builtin,
            format!("{builtin}: {from} redirected to {to}, which is this machine, a private network or a metadata address"),
            "a public server may not redirect a request onto this machine or a private network",
        ));
    }
    match crate::security::check_http_url(builtin, to) {
        Ok(checked) => Ok(checked),
        Err(e) => {
            let _ = audit(
                builtin,
                Effect::Network,
                "deny_redirect_ssrf",
                to,
                json!({ "from": from, "detail": e.to_string() }),
            );
            Err(policy_deny(
                builtin,
                format!("{builtin}: {from} redirected to {to}, which is refused: {e}"),
                "a public server may not redirect a request onto this machine or a private network",
            ))
        }
    }
}

/// The first component of `path` whose stem (the text before its first `.`,
/// trailing spaces ignored) is a Windows reserved device name: `CON`, `PRN`,
/// `AUX`, `NUL`, `COM1`-`COM9`, `LPT1`-`LPT9`, in any case, with or without an
/// extension. Returns the stem as written. `/` and `\` both separate
/// components. Platform-independent; callers decide whether it applies.
pub fn reserved_device_name(path: &str) -> Option<String> {
    for part in path.split(['/', '\\']) {
        let stem = part.split('.').next().unwrap_or("").trim_end_matches(' ');
        let up = stem.to_ascii_uppercase();
        let device = matches!(
            up.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        ) || (up.len() == 4
            && (up.starts_with("COM") || up.starts_with("LPT"))
            && up.as_bytes()[3].is_ascii_digit()
            && up.as_bytes()[3] != b'0');
        if device {
            return Some(stem.to_string());
        }
    }
    None
}

/// `E_BAD_ARG` for a path with a reserved device-name component (Windows).
pub fn reserved_device_error(builtin: &str, name: &str) -> SafetyError {
    SafetyError {
        code: ErrorCode::BadArg,
        message: format!("{builtin}: `{name}` is a reserved device name on Windows"),
        builtin: builtin.to_string(),
        hint: "Windows treats CON, PRN, AUX, NUL, COM1-COM9 and LPT1-LPT9 (with or without an extension) as devices, and a file with such a name cannot be removed; choose another name".to_string(),
        approval: None,
        did_you_mean: Vec::new(),
        expected: "a name that is not a Windows device name".to_string(),
        got: name.to_string(),
        extra: serde_json::Map::new(),
    }
}

/// The first reason Windows would not keep the path a write names as written,
/// as `E_BAD_ARG`: a reserved device name (`CON`, `NUL`, ...), a component that
/// ends in a dot or a space (the OS strips it, so `a.txt.` is `a.txt`), or a `:`
/// in a component after the drive prefix (`f.txt:stream` is an alternate data
/// stream, not a file of that name). Platform-independent; callers decide
/// whether it applies. `/` and `\` both separate components, and a `\\?\`,
/// `\\.\` or drive prefix is skipped. A component with a character Windows
/// forbids in a name (`<`, `>`, `"`, `|` or a control character) is refused too,
/// naming the character.
pub fn windows_name_refusal(builtin: &str, path: &str) -> Option<SafetyError> {
    windows_name_problem(builtin, path, true, "write")
}

/// [`windows_name_refusal`] for a read: the same device names, forbidden
/// characters and trailing dot or space (a read of `a.txt.` opens `a.txt`, so
/// it is refused as a write to it is), but a `:` is let through, since
/// `name:stream` is a stream a read may name.
pub fn windows_read_name_refusal(builtin: &str, path: &str) -> Option<SafetyError> {
    windows_name_problem(builtin, path, false, "read")
}

/// [`windows_read_name_refusal`] as the dispatcher applies it to a path
/// parameter of a builtin: a `:` stream name is let through (the write guard
/// judges that), but the message says "write" when the builtin writes, so
/// `file.write("a.txt.")` is not told its read would land on another name.
pub fn windows_param_name_refusal(builtin: &str, path: &str, writes: bool) -> Option<SafetyError> {
    windows_name_problem_ex(
        builtin,
        path,
        false,
        if writes { "write" } else { "read" },
        true,
    )
}

/// Whether `part` (one path component) names an NTFS alternate data stream:
/// `name:stream`, with text on both sides of a `:`. A scheme (`https:`) or a
/// bare drive has nothing after the colon, so it is not one.
fn names_a_stream(part: &str) -> bool {
    match part.split_once(':') {
        Some((name, stream)) => !name.is_empty() && !stream.is_empty(),
        None => false,
    }
}

/// `E_BAD_ARG` for a path that names an existing file and then carries a
/// separator, or a `.` component, after its name: `a.txt\`, `a.txt/` and
/// `a.txt\.`. Windows opens `a.txt` for those, so a read through such a spelling
/// reads a file the name does not say. A directory may end in a separator, so
/// only a path whose name is a file (not a directory) is refused; a name that
/// does not exist is left to the open, which fails on it. Platform-independent;
/// callers decide whether it applies. A share (`\\host\share`) is not probed.
pub fn windows_trailing_separator_refusal(builtin: &str, path: &str) -> Option<SafetyError> {
    let mut base = path;
    let mut changed = false;
    loop {
        if base.ends_with(['/', '\\']) {
            base = &base[..base.len() - 1];
        } else if base.ends_with("/.") || base.ends_with("\\.") {
            base = &base[..base.len() - 1];
        } else {
            break;
        }
        changed = true;
    }
    if !changed || base.is_empty() || names_a_remote_share(base) {
        return None;
    }
    // Round 102a S-M2: the jail decides first. A name outside the workspace is
    // left to it, so the answer (E_OUTSIDE_WORKSPACE) is the same whether a
    // file, a folder or nothing lies there: this probe told them apart.
    if crate::security::outside_read_jail(&resolve_path_str(base))
        || crate::security::outside_read_jail(&resolve_path_str(path))
    {
        return None;
    }
    if !Path::new(base).is_file() {
        return None;
    }
    Some(SafetyError {
        code: ErrorCode::BadArg,
        message: format!(
            "{builtin}: `{}` puts a separator after the file name `{base}`, which Windows would read as `{base}`",
            path.escape_debug()
        ),
        builtin: builtin.to_string(),
        hint: "Windows opens `a.txt` for `a.txt\\` and `a.txt\\.`; write the file's name without the trailing separator".to_string(),
        approval: None,
        did_you_mean: Vec::new(),
        expected: "a file name with no separator after it".to_string(),
        got: path.escape_debug().to_string(),
        extra: serde_json::Map::new(),
    })
}

fn windows_name_problem(builtin: &str, path: &str, write: bool, verb: &str) -> Option<SafetyError> {
    windows_name_problem_ex(builtin, path, write, verb, false)
}

/// [`windows_name_problem`]; `streams` also refuses a `name:stream` component
/// when `write` is false, so a read cannot name a hidden stream either.
fn windows_name_problem_ex(
    builtin: &str,
    path: &str,
    write: bool,
    verb: &str,
    streams: bool,
) -> Option<SafetyError> {
    if let Some(name) = reserved_device_name(path) {
        return Some(reserved_device_error(builtin, &name));
    }
    let mut rest = path;
    for prefix in ["\\\\?\\", "\\\\.\\", "//?/", "//./"] {
        if let Some(r) = rest.strip_prefix(prefix) {
            rest = r;
            break;
        }
    }
    let bytes = rest.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        rest = &rest[2..];
    }
    for part in rest.split(['/', '\\']) {
        if part.is_empty() || part == "." || part == ".." {
            continue;
        }
        if let Some(c) = part
            .chars()
            .find(|c| matches!(*c, '<' | '>' | '"' | '|') || c.is_control())
        {
            let shown = if c.is_control() {
                format!("U+{:04X}", c as u32)
            } else {
                format!("`{c}`")
            };
            return Some(SafetyError {
                code: ErrorCode::BadArg,
                message: format!(
                    "{builtin}: `{}` has the character {shown}, which Windows does not allow in a name",
                    part.escape_debug()
                ),
                builtin: builtin.to_string(),
                // A tab, newline or carriage return is most often a backslash
                // escape the writer did not mean (`"..\proj\r11b"`): say so.
                hint: control_char_path_hint(part)
                    .unwrap_or("Windows forbids the characters < > | and a double quote, and control characters, in file names; choose a name without them")
                    .to_string(),
                approval: None,
                did_you_mean: Vec::new(),
                expected: "a name without < > | a double quote or control characters".to_string(),
                got: part.escape_debug().to_string(),
                extra: serde_json::Map::new(),
            });
        }
        if (write && part.contains(':')) || (streams && names_a_stream(part)) {
            return Some(SafetyError {
                code: ErrorCode::BadArg,
                message: format!(
                    "{builtin}: `{part}` names an alternate data stream on Windows (a `:` after the drive)"
                ),
                builtin: builtin.to_string(),
                hint: "Windows reads `name:stream` as a hidden stream of the file `name`, not as a file called that; choose a name without a colon".to_string(),
                approval: None,
                did_you_mean: Vec::new(),
                expected: "a name without a `:`".to_string(),
                got: part.to_string(),
                extra: serde_json::Map::new(),
            });
        }
        if part.ends_with('.') || part.ends_with(' ') {
            return Some(SafetyError {
                code: ErrorCode::BadArg,
                message: format!(
                    "{builtin}: `{part}` ends in a dot or a space, which Windows would strip, so the {verb} would land on a different name"
                ),
                builtin: builtin.to_string(),
                hint: "Windows silently drops a trailing dot or space from a name, so `a.txt.` is `a.txt`; remove it from the name".to_string(),
                approval: None,
                did_you_mean: Vec::new(),
                expected: "a name that does not end in a dot or a space".to_string(),
                got: part.to_string(),
                extra: serde_json::Map::new(),
            });
        }
    }
    None
}

thread_local! {
    /// Whether the shell's write guard now running holds its `allow` audit entry
    /// back until the file is opened.
    static DEFER_WRITE_AUDIT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The write targets the shell judged and allowed whose audit entry waits for
    /// the write: the resource and its effect.
    static DEFERRED_WRITE_AUDITS: std::cell::RefCell<Vec<(String, Effect)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Run `f`, which calls [`guard`] for a redirection's target, so that the `allow`
/// audit entry of a write is written when the file is opened ([`open_in_place`]),
/// and dropped when a command is refused or needs approval. Without it the
/// target was audited as an allowed write before the command's own gate ran, and
/// a command that was then refused left `write_local allow` in the trail for a
/// write that never happened.
pub(crate) fn defer_write_audit<T>(f: impl FnOnce() -> T) -> T {
    let prev = DEFER_WRITE_AUDIT.with(|c| c.replace(true));
    let out = f();
    DEFER_WRITE_AUDIT.with(|c| c.set(prev));
    out
}

/// Write the held `allow` entries for `path`: the file is being opened.
fn commit_deferred_write_audit(path: &str) {
    let norm = |s: &str| s.replace('\\', "/");
    let want = norm(path);
    let due: Vec<(String, Effect)> = DEFERRED_WRITE_AUDITS.with(|d| {
        let mut d = d.borrow_mut();
        let (hit, keep): (Vec<_>, Vec<_>) = d.drain(..).partition(|(r, _)| norm(r) == want);
        *d = keep;
        hit
    });
    for (resource, effect) in due {
        let _ = audit("posix", effect, "allow", &resource, json!({}));
    }
}

/// Write the held `allow` entries for `path`, which a guarded writer changes
/// in place without [`open_in_place`] (`touch DIR` sets a directory's times;
/// round 108c).
pub(crate) fn note_in_place_open(path: &str) {
    commit_deferred_write_audit(path);
}

/// Forget the held entries: the command they belong to was refused.
fn drop_deferred_write_audits() {
    DEFERRED_WRITE_AUDITS.with(|d| d.borrow_mut().clear());
}

pub fn guard(ctx: GuardCtx) -> Result<(), SafetyError> {
    // An exec or network approval binds the environment changes (see
    // `bind_env_changes`), so the operator saw them; a child started after one
    // keeps them. Any other call is not shown them (see `strip_ironshell_env`).
    let binds_env = matches!(ctx.effect, Effect::Exec | Effect::Network);
    let result = guard_inner(ctx);
    if binds_env && result.is_ok() {
        ENV_BOUND.with(|c| c.set(true));
    }
    result
}

thread_local! {
    /// Whether the builtin now running passed an exec or network gate whose
    /// approval binds the environment the agent changed.
    static ENV_BOUND: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Single-use tool name approved at the outer `guard_dispatch` gate for an
    /// in-flight `mcp_call` / `mcp_call_tool` call so `McpServer::execute_tool`
    /// does not double-gate or double-charge the same OS tool invocation (L-1).
    static MCP_CALL_OUTER_APPROVED: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
}

/// Clear [`ENV_BOUND`] for a new builtin call, returning the earlier value so
/// the caller can put it back when a nested call ends.
pub(crate) fn begin_builtin_call() -> bool {
    ENV_BOUND.with(|c| c.replace(false))
}

/// Put back the value [`begin_builtin_call`] returned.
pub(crate) fn end_builtin_call(prev: bool) {
    ENV_BOUND.with(|c| c.set(prev));
    MCP_CALL_OUTER_APPROVED.with(|slot| *slot.borrow_mut() = None);
}

/// Variables an agent may set that a child started without an approval still
/// gets: locale, terminal and logging names that change no behaviour.
fn env_name_is_inert(name: &str) -> bool {
    let u = name.to_ascii_uppercase();
    u.starts_with("LC_")
        || matches!(
            u.as_str(),
            "LANG"
                | "LANGUAGE"
                | "TZ"
                | "TERM"
                | "NO_COLOR"
                | "FORCE_COLOR"
                | "CLICOLOR"
                | "CLICOLOR_FORCE"
                | "CI"
                | "RUST_BACKTRACE"
                | "RUST_LOG"
        )
}

/// Enforce the workspace write jail on a single resolved target path: workspace
/// containment, audit-log protection, governance-file protection (`.ironshell/`,
/// `IRONSHELL_RBAC_CONFIG`, `IRONSHELL_AUDIT_KEY_FILE`), and `.git` control path
/// protection in agent mode. Runs even when `target` does not yet exist on disk.
pub fn check_write_jail_target(
    builtin: &str,
    effect: Effect,
    target: &str,
) -> Result<(), SafetyError> {
    let mode = current_mode();
    if !jail_enforced(mode) {
        return Ok(());
    }
    if let Some(e) = share_or_device_refusal(builtin, target, mode == Mode::Agent) {
        return Err(e);
    }
    let resource = target.to_string();
    if !within_workspace(target) {
        let _ = audit(
            builtin,
            effect,
            "deny_outside_workspace",
            &resource,
            json!({ "target": target }),
        );
        return Err(SafetyError {
            code: ErrorCode::OutsideWorkspace,
            message: format!("{builtin}: '{target}' is outside the workspace root"),
            builtin: builtin.to_string(),
            hint: outside_workspace_hint(),
            approval: None,
            did_you_mean: Vec::new(),
            expected: String::new(),
            got: String::new(),
            extra: serde_json::Map::new(),
        });
    }
    if is_audit_artifact(target) {
        let _ = audit(
            builtin,
            effect,
            "deny_audit_tamper",
            &resource,
            json!({ "target": target }),
        );
        return Err(SafetyError {
            code: ErrorCode::PolicyDeny,
            message: format!(
                "{builtin}: '{target}' is the audit log or its directory, which is protected and cannot be written by a guarded builtin"
            ),
            builtin: builtin.to_string(),
            hint: "the audit trail is evidence about this session, so the session \
                   may not edit it; point IRONSHELL_AUDIT_LOG elsewhere if you need a \
                   different location"
                .to_string(),
            approval: None,
            did_you_mean: Vec::new(),
            expected: String::new(),
            got: String::new(),
            extra: serde_json::Map::new(),
        });
    }
    if is_governance_file(target) {
        let _ = audit(
            builtin,
            effect,
            "deny_governance_tamper",
            &resource,
            json!({ "target": target }),
        );
        return Err(SafetyError {
            code: ErrorCode::OutsideWorkspace,
            message: format!(
                "{builtin}: '{target}' configures this shell's access control or audit key and cannot be written by a guarded builtin"
            ),
            builtin: builtin.to_string(),
            hint: "the RBAC config and the audit key are read at startup and govern \
                   later calls, so the session may not edit them; set \
                   IRONSHELL_RBAC_CONFIG or IRONSHELL_AUDIT_KEY_FILE to a path outside the \
                   workspace"
                .to_string(),
            approval: None,
            did_you_mean: Vec::new(),
            expected: String::new(),
            got: String::new(),
            extra: serde_json::Map::new(),
        });
    }
    if mode == Mode::Agent && is_git_control_path(target) {
        let _ = audit(
            builtin,
            effect,
            "deny_git_control",
            &resource,
            json!({ "target": target }),
        );
        return Err(SafetyError {
            code: ErrorCode::OutsideWorkspace,
            message: format!(
                "{builtin}: '{target}' is inside a .git directory and cannot be written by an agent"
            ),
            builtin: builtin.to_string(),
            hint: "git runs programs named in .git/config and .git/hooks, so a write \
                   there would run code on the next git call; use the git_* builtins \
                   to change a repository"
                .to_string(),
            approval: None,
            did_you_mean: Vec::new(),
            expected: String::new(),
            got: String::new(),
            extra: serde_json::Map::new(),
        });
    }
    Ok(())
}

fn guard_inner(ctx: GuardCtx) -> Result<(), SafetyError> {
    let mode = current_mode();
    let resource = ctx.targets.join(", ");

    // Single-use handoff from `guard_dispatch` for `mcp_call` / `mcp_call_tool`
    // so the inner `McpServer::execute_tool` call does not demand a second
    // approval or double-charge governors once the outer call was approved.
    if ctx.effect == Effect::Exec {
        let already_approved = MCP_CALL_OUTER_APPROVED.with(|slot| {
            let mut b = slot.borrow_mut();
            if b.as_deref() == Some(ctx.builtin) {
                *b = None;
                true
            } else {
                false
            }
        });
        if already_approved {
            return Ok(());
        }
    }

    // Windows names that are not what they say: a device name (a file made under
    // one cannot be deleted), a trailing dot or space the OS strips, and an
    // alternate data stream. Refused for every write, in either mode, before the
    // jail is consulted.
    if cfg!(windows) && ctx.effect.is_filesystem() && ctx.fs_paths {
        for t in &ctx.targets {
            // A read keeps `name:stream` and a trailing dot as they are; only a
            // write or a delete is refused for them.
            let refusal = if matches!(ctx.effect, Effect::WriteLocal | Effect::Destructive) {
                windows_name_refusal(ctx.builtin, t)
            } else {
                reserved_device_name(t).map(|name| reserved_device_error(ctx.builtin, &name))
            };
            if let Some(e) = refusal {
                return Err(e);
            }
        }
    }

    // 0. Resource governors (§7.6): bound the per-run blast radius before any
    //    other check, so a runaway loop is stopped even if every op is allowed.
    if let Err(e) = governor_admit(ctx.effect, ctx.builtin) {
        let _ = audit(
            ctx.builtin,
            ctx.effect,
            "deny_budget",
            &resource,
            json!({ "governor": governor_snapshot() }),
        );
        return Err(e);
    }

    // 1. Workspace jail for filesystem path targets.
    if jail_enforced(mode) && ctx.effect.is_filesystem() && ctx.fs_paths {
        for t in &ctx.targets {
            if !within_workspace(t) {
                let _ = audit(
                    ctx.builtin,
                    ctx.effect,
                    "deny_outside_workspace",
                    &resource,
                    json!({ "target": t }),
                );
                return Err(SafetyError {
                    code: ErrorCode::OutsideWorkspace,
                    message: format!("{}: '{}' is outside the workspace root", ctx.builtin, t),
                    builtin: ctx.builtin.to_string(),
                    hint: outside_workspace_hint(),
                    approval: None,
                    did_you_mean: Vec::new(),
                    expected: String::new(),
                    got: String::new(),
                    extra: serde_json::Map::new(),
                });
            }
            // The audited party must not own the evidence (AS-2026-02).
            //
            // `audit_path()` defaults to `<workspace>/.ironshell/audit.log`, which is
            // inside the jail — the one region a jailed builtin may write. So an
            // ordinary `file.write` to it was allowed, and since the hash chain
            // is unkeyed, the log could be rewritten end-to-end with a fresh,
            // internally consistent chain that `audit_verify()` accepts.
            //
            // This is defence in depth, not a complete fix, and the limit is
            // worth stating: it stops a *jailed filesystem* builtin. An approved
            // `Exec` call can still reach the file, and the chain is still
            // unkeyed. Keying it needs key management, which is a design
            // decision rather than a patch. What this closes is the cheap path.
            if is_audit_artifact(t) {
                let _ = audit(
                    ctx.builtin,
                    ctx.effect,
                    "deny_audit_tamper",
                    &resource,
                    json!({ "target": t }),
                );
                // The path is inside the workspace, so the refusal is a policy
                // decision about protected evidence, not a containment failure.
                return Err(SafetyError {
                    code: ErrorCode::PolicyDeny,
                    message: format!(
                        "{}: '{}' is the audit log or its directory, which is protected and cannot be written by a guarded builtin",
                        ctx.builtin, t
                    ),
                    builtin: ctx.builtin.to_string(),
                    hint: "the audit trail is evidence about this session, so the session \
                           may not edit it; point IRONSHELL_AUDIT_LOG elsewhere if you need a \
                           different location"
                        .to_string(),
                    approval: None,
                    did_you_mean: Vec::new(),
                    expected: String::new(),
                    got: String::new(),
                    extra: serde_json::Map::new(),
                });
            }
            // The gate's own configuration, for the same reason: what the
            // audited party may not edit is what decides what it may do.
            if is_governance_file(t) {
                let _ = audit(
                    ctx.builtin,
                    ctx.effect,
                    "deny_governance_tamper",
                    &resource,
                    json!({ "target": t }),
                );
                return Err(SafetyError {
                    code: ErrorCode::OutsideWorkspace,
                    message: format!(
                        "{}: '{}' configures this shell's access control or audit key and cannot be written by a guarded builtin",
                        ctx.builtin, t
                    ),
                    builtin: ctx.builtin.to_string(),
                    hint: "the RBAC config and the audit key are read at startup and govern \
                           later calls, so the session may not edit them; set \
                           IRONSHELL_RBAC_CONFIG or IRONSHELL_AUDIT_KEY_FILE to a path outside the \
                           workspace"
                        .to_string(),
                    approval: None,
                    did_you_mean: Vec::new(),
                    expected: String::new(),
                    got: String::new(),
                    extra: serde_json::Map::new(),
                });
            }
            if mode == Mode::Agent && is_git_control_path(t) {
                let _ = audit(
                    ctx.builtin,
                    ctx.effect,
                    "deny_git_control",
                    &resource,
                    json!({ "target": t }),
                );
                return Err(SafetyError {
                    code: ErrorCode::OutsideWorkspace,
                    message: format!(
                        "{}: '{}' is inside a .git directory and cannot be written by an agent",
                        ctx.builtin, t
                    ),
                    builtin: ctx.builtin.to_string(),
                    hint: "git runs programs named in .git/config and .git/hooks, so a write \
                           there would run code on the next git call; use the git_* builtins \
                           to change a repository"
                        .to_string(),
                    approval: None,
                    did_you_mean: Vec::new(),
                    expected: String::new(),
                    got: String::new(),
                    extra: serde_json::Map::new(),
                });
            }
        }
    }

    // 1a. A file that holds a private key is not edited in place, copied,
    //     compressed or transformed in agent mode (round 75), judged here on
    //     the path the write resolves to (round 77), so no spelling of the
    //     argument escapes it. A builtin that replaces, moves or removes a file
    //     without reading it is not judged. Before RBAC and the approval step:
    //     no token is issued for a call that is refused.
    if ctx.fs_paths && matches!(ctx.effect, Effect::WriteLocal | Effect::Destructive) {
        for t in &ctx.targets {
            if let Some(e) = crate::security::key_edit_refusal_at(ctx.builtin, t) {
                let _ = audit(
                    ctx.builtin,
                    ctx.effect,
                    "deny_private_key",
                    &resource,
                    json!({ "target": t }),
                );
                return Err(e);
            }
        }
    }

    // 1b. Egress allowlist. Before RBAC for the same reason as the jail: an
    //     operator-configured boundary is not something a role escapes.
    //     A builtin in `EGRESS_JUDGED_BY_BODY` is exempt: its argument is not a
    //     host (a package name), and its body makes the destination-unknown check.
    if ctx.effect == Effect::Network
        && !policy_permissive()
        && !EGRESS_JUDGED_BY_BODY.contains(&ctx.builtin)
    {
        if let Some(allow) = net_allowlist() {
            if let Err(detail) = egress_permitted(&ctx.targets, &allow) {
                return Err(egress_denied(
                    ctx.builtin,
                    ctx.effect,
                    &resource,
                    &allow,
                    detail,
                ));
            }
        }
    }

    // 2. RBAC: an authorized principal bypasses the approval requirement.
    //    (The workspace jail above is intentionally NOT bypassed — defense in
    //    depth: authorization grants capabilities, not an escape from the jail.)
    if let Some(true) = rbac_authorized(ctx.effect, ctx.builtin) {
        let _ = audit(
            ctx.builtin,
            ctx.effect,
            "rbac_allow",
            &resource,
            json!({ "principal": current_principal() }),
        );
        return Ok(());
    }

    // 3. Policy decision, with the egress rule `effective_decision` adds.
    //    `Network` is `Allow` in the policy table; the rule that makes it ask in
    //    agent mode is there, not here.
    // `exit` is a process-lifecycle call, so it stays `Process` for the audit and
    // the governor. What it ends is this ish process alone: nothing outside it
    // changes, and agent mode had been asking for approval to do that. The
    // transaction refusal for it is separate and still applies.
    let decision = match ctx.builtin {
        "exit" => Decision::Allow,
        _ => effective_decision(ctx.effect, mode),
    };
    match decision {
        Decision::Allow => {
            // A write the shell judges for a redirection is audited when the file
            // is opened (see `defer_write_audit`), not here: the command that owns
            // it may still be refused, and the trail must not say a write was
            // allowed that never happened.
            if ctx.builtin == "posix"
                && ctx.effect == Effect::WriteLocal
                && DEFER_WRITE_AUDIT.with(std::cell::Cell::get)
            {
                DEFERRED_WRITE_AUDITS.with(|d| {
                    let mut d = d.borrow_mut();
                    d.retain(|(r, _)| *r != resource);
                    if d.len() >= 256 {
                        d.remove(0);
                    }
                    d.push((resource.clone(), ctx.effect));
                });
            } else {
                let _ = audit(ctx.builtin, ctx.effect, "allow", &resource, json!({}));
            }
            Ok(())
        }
        Decision::Deny => {
            let _ = audit(ctx.builtin, ctx.effect, "deny", &resource, json!({}));
            Err(SafetyError {
                code: ErrorCode::PolicyDeny,
                message: format!(
                    "{}: {} operations are denied by policy in agent mode",
                    ctx.builtin,
                    ctx.effect.as_str()
                ),
                builtin: ctx.builtin.to_string(),
                hint: "this effect class has no approval path; perform it outside agent mode"
                    .to_string(),
                approval: None,
                did_you_mean: Vec::new(),
                expected: String::new(),
                got: String::new(),
                extra: serde_json::Map::new(),
            })
        }
        Decision::Approve => {
            // A command's approval also binds what it will run on: the bytes of
            // each workspace file it names, and the environment this process
            // changed, so rewriting a script or a `set_env` after the approval
            // needs a new one.
            let mut blast_radius = ctx.blast_radius.clone();
            if ctx.effect == Effect::Exec {
                bind_exec_context(ctx.builtin, &ctx.targets, &mut blast_radius)?;
            } else if ctx.effect == Effect::Network {
                // A network builtin may run a child program (`gh.pr()` runs
                // `gh`), which reads the environment this process changed, so
                // the approval binds the changes as an exec approval does, and
                // the files it sends by their content (round 90a S-M3).
                bind_network_context(ctx.builtin, &ctx.targets, &mut blast_radius)?;
            }
            let mut descriptor = ApprovalDescriptor::new(
                ctx.what,
                ctx.builtin,
                ctx.targets.clone(),
                blast_radius,
                ctx.reversible,
            )
            .map_err(|e| ic_refusal(ctx.builtin, e))?;
            hide_outside_stamps(&mut descriptor.blast_radius);
            descriptor.env = env_summary(&descriptor.blast_radius);
            if is_token_approved(&descriptor.token) {
                let _ = audit(
                    ctx.builtin,
                    ctx.effect,
                    "approved",
                    &resource,
                    if ctx.effect == Effect::Exec {
                        exec_audit_detail(&descriptor.token)
                    } else {
                        json!({ "token": descriptor.token })
                    },
                );
                Ok(())
            } else {
                let _ = audit(
                    ctx.builtin,
                    ctx.effect,
                    "needs_approval",
                    &resource,
                    if ctx.effect == Effect::Exec {
                        exec_audit_detail(&descriptor.token)
                    } else {
                        json!({ "token": descriptor.token })
                    },
                );
                let token = descriptor.token.clone();
                let mut hint = approval_refusal_hint(&token, ctx.effect == Effect::Network);
                if ctx.effect == Effect::Exec {
                    hint.push_str(
                        "; the token also binds the contents of workspace files the command names and the environment set_env changed, so editing a script or changing the environment needs a new approval",
                    );
                }
                if let Some(env) = &descriptor.env {
                    hint.push_str(&format!("; environment the token binds: {env}"));
                }
                if matches!(ctx.builtin, "db_sqlite_exec" | "sqlite_exec") {
                    hint.push_str(
                        "; build a database with db.csv_to_sqlite(db, csv, table) or db.json_to_sqlite(db, json, table), which need no approval",
                    );
                }
                Err(SafetyError {
                    code: ErrorCode::NeedsApproval,
                    message: format!("{}: requires approval ({})", ctx.builtin, ctx.what),
                    builtin: ctx.builtin.to_string(),
                    hint,
                    approval: Some(descriptor),
                    did_you_mean: Vec::new(),
                    expected: String::new(),
                    got: String::new(),
                    extra: serde_json::Map::new(),
                })
            }
        }
    }
}

// ════════════════════════════════════════════════════════════════════════
// Central enforcement
// ════════════════════════════════════════════════════════════════════════
//
// `effect_of` is an *advertisement*; `guard` is the *control*. Until 7.1.0 only
// 51 of ~1,300 builtins reached the control, so 6.0.0's classification of 306
// process-spawning builtins improved what the ontology told an agent without
// changing what the shell would let one do. An agent that reads `x-effect` and
// respects it was protected; an agent that simply called the tool was not.
//
// `guard_dispatch` closes that at the dispatcher, which is the one place every
// builtin already passes through.

/// Builtins that enforce policy themselves. They are skipped centrally so a
/// single action is not admitted twice — double-guarding would charge the
/// resource governor twice and write two audit entries for one call.
///
/// "Enforces itself" means calling a `guard_*` helper **or** consulting the
/// approval system directly. That second form is not a technicality: `apply`
/// gates a whole plan on one plan-derived token, checks the jail per operation,
/// and snapshots into a transaction. Guarding it centrally as a generic `Exec`
/// demanded a *second*, unrelated token and pre-empted the `needs_approval`
/// response that carries the plan token — turning a working approval flow into
/// a dead end. Found by `tests/transactions.rs`, which is why the detector reads
/// for approval checks and not merely for the word `guard`.
///
/// Hand-written, and verified against the source by
/// `tests/guard_enforcement.rs`, so it cannot drift as call sites are added or
/// removed.
pub const SELF_GUARDED: &[&str] = &[
    "age_decrypt",
    "age_encrypt",
    "age_keygen",
    "agent_with_mcp",
    "apply",
    "at_remove",
    "at_schedule",
    "bat_view",
    "bzip2_compress",
    "bzip2_decompress",
    "cd",
    "cloud_instance_destroy",
    "code_format",
    "config_edit",
    "cron_add",
    "cron_disable",
    "cron_enable",
    "cron_remove",
    "db_csv_to_sqlite",
    "db_kv_delete",
    "db_sqlite_backup",
    "db_sqlite_create",
    "db_sqlite_delete",
    "db_sqlite_drop_table",
    "db_sqlite_to_csv",
    "docker_compose_down",
    "docker_exec",
    "docker_rm",
    "file_append",
    "file_backup",
    "file_copy",
    "file_delete_lines",
    "file_diff",
    "file_edit",
    "file_insert",
    "file_mkdir",
    "file_move",
    "file_patch",
    "file_write",
    "fs_chmod",
    "fs_chown",
    "fs_link",
    "fs_symlink",
    "git_ignore",
    "gpg_decrypt",
    "gpg_encrypt",
    "gui_ocr",
    "gui_screenshot",
    "gui_screenshot_window",
    "gzip_compress",
    "gzip_decompress",
    "http_get",
    "json_set",
    "k8s_delete",
    "k8s_exec",
    "ltrace_cmd",
    "marketplace_info",
    "marketplace_search",
    "marketplace_update",
    "monitor_perf_record",
    "monitor_perf_stat",
    "nc_listen",
    "net_close",
    "net_connect",
    "net_listen",
    "net_recv",
    "net_send",
    "openssl_genrsa",
    "pager",
    "perm_set",
    "platform_db_delete",
    "platform_db_export",
    "podman_exec",
    "podman_rm",
    "proc_kill",
    "proc_spawn",
    "project_scripts",
    "rbac_principal",
    "refactor_rename_file",
    "repl_connect",
    "repl_serve",
    "rlm_spawn",
    "rm",
    "rmdir",
    "save_json",
    "scp_download",
    "sed_replace",
    "session_export",
    "sh",
    "ssh_exec",
    "ssh_keygen",
    "strace_cmd",
    "tar_create",
    "tar_extract",
    "tee_output",
    "terraform_destroy",
    "timeout_cmd",
    "tmux_new",
    "tmux_send",
    "tool_exec",
    "touch",
    "web_check_url",
    "web_cookies",
    "web_download",
    "web_fetch",
    "web_form_submit",
    "web_graphql",
    "web_headers",
    "web_json_get",
    "web_json_post",
    "web_open_url",
    "web_post",
    "web_rest_api",
    "web_scrape",
    "web_upload_file",
    "wget_download",
    "xargs_exec",
    "xz_compress",
    "xz_decompress",
    "zip_add",
    "zip_create",
    "zip_extract",
    "zstd_compress",
    "zstd_decompress",
];

/// Whether an effect is one the policy table can refuse.
///
/// Only these are enforced centrally. In agent mode `WriteLocal` and `Network`
/// already decide to `Allow`, so guarding them here would change no decision
/// while doubling their audit and governor accounting — cost without safety.
/// They stay with the hand-written call sites, which know their real targets.
fn centrally_enforced(effect: Effect) -> bool {
    matches!(
        effect,
        Effect::Process
            | Effect::Destructive
            | Effect::Exec
            | Effect::Privileged
            // `Network` was not here, and `IRONSHELL_MAX_NET` therefore governed
            // only the builtins that happened to call `guard_network`
            // themselves. Measured on 2026-09-22: of 57 builtins classified
            // `Network`, 53 were never charged. Under `--agent --policy strict`
            // with `IRONSHELL_MAX_NET=0`, `scp_upload` invoked `scp` (it failed
            // only because the local file was absent), `git_fetch` ran, and
            // `host_lookup` resolved. `http_get` was refused, which is why the
            // hole was invisible: the builtin everyone tests was the one that
            // worked.
            //
            // Safe to add because `Network` decides `Allow` in agent mode, so
            // this changes no policy outcome -- it only routes the call through
            // `guard`, which charges the governor and audits. The 19 builtins
            // that call `guard_network` are all in `SELF_GUARDED`, which
            // `guard_dispatch` checks *first*, so none is charged twice.
            | Effect::Network
    )
}

/// Declared parameter names whose argument names a path or a host. Only these
/// reach the audit log for a call the gate does not judge.
const TARGET_PARAMS: &[&str] = &[
    "path",
    "file",
    "filename",
    "file_path",
    "source",
    "destination",
    "dest",
    "target",
    "url",
    "host",
    "hostname",
];

/// The audit resource for a call the gate does not judge: the arguments that
/// the signature declares as paths or hosts, with a count in place of the rest.
/// Content arguments (the text a write puts in a file, a request body) are never
/// named, because the log outlives the call and would keep its secrets.
fn target_resource(builtin: &str, args: &[crate::value::Value]) -> String {
    // An environment change is logged by the variable's name, never its value.
    if matches!(builtin, "set_env" | "env_set" | "env_unset") {
        if let Some(crate::value::Value::Str(name)) = args.first() {
            return name.clone();
        }
    }
    let named: Vec<&str> = crate::signature::signature_of(builtin)
        .map(|sig| {
            sig.params
                .iter()
                .enumerate()
                .filter(|(_, p)| !p.variadic && TARGET_PARAMS.contains(&p.name))
                .filter_map(|(i, _)| match args.get(i) {
                    Some(crate::value::Value::Str(s)) => Some(s.as_str()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    let rest = args.len() - named.len();
    match (named.is_empty(), rest) {
        (true, 0) => String::new(),
        (true, n) => format!("<{n} arguments>"),
        (false, 0) => named.join(", "),
        (false, n) => format!("{}, <{n} more arguments>", named.join(", ")),
    }
}

/// Enforce policy for a builtin that does not guard itself. Called from the
/// dispatcher immediately before a builtin runs.
///
/// The targets are the call's string arguments, which is the best a central
/// point can do: it cannot know which of them are paths.
///
/// The jail is applied to the subset it *can* be sure about — arguments that
/// name a path which already exists on disk. A string that resolves to a real
/// file or directory is a path by observation rather than by guesswork, and a
/// mutating call naming one outside the workspace is exactly what the jail is
/// for. Anything else (a subcommand, a container name, a SQL fragment, a path
/// that does not yet exist) is left to the hand-written call sites, which know
/// their arguments' meaning. That asymmetry is deliberate: a missed jail check
/// is a gap the call sites still cover, while a false one rejects a legitimate
/// call and has no workaround.
pub fn existing_paths(args: &[String]) -> Vec<String> {
    args.iter()
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 4096
                && !s.contains('\n')
                && !names_a_remote_share(s)
                && std::path::Path::new(s).exists()
        })
        .cloned()
        .collect()
}

/// Whether asking if `s` exists would reach another machine. On Windows a
/// string that begins with two separators is a UNC or device path, and
/// `exists()` on `\\host\share` opens an SMB session to `host`: a 48 s stall
/// for an XPath such as `//p/text()`, and for `\\attacker\x` an NTLM
/// handshake offered to whoever runs `attacker`, before any policy decision.
/// Such a string is not evidence of a local path, so it is never probed; the
/// call sites that know an argument is a path still jail it.
///
/// Round 100a: decided by [`canonical_local_path`], so a device spelling of a
/// drive path (`//?/C:/x`, `\\.\C:\x`, `\??\C:\x`) is local, and judged as the
/// file it names, while `\??\UNC\host\x` and `\\?\GLOBALROOT\...` are not.
pub fn names_a_remote_share(s: &str) -> bool {
    !matches!(canonical_local_path(s), PathSpelling::Local(_))
}

/// The refusal of a path that names a network share or a device (see
/// [`canonical_local_path`]) when `agent` is set: E_POLICY_DENY, decided on the
/// text before anything is opened or looked up (round 100a S-M1). `None` for a
/// local path, and outside agent mode (where the jail calls such a path outside
/// the workspace, also without probing it).
pub fn share_or_device_refusal(builtin: &str, path: &str, agent: bool) -> Option<SafetyError> {
    if !agent {
        return None;
    }
    let what = match canonical_local_path(path) {
        PathSpelling::Local(_) => return None,
        PathSpelling::Remote => {
            "a network share (two leading separators, or a UNC prefix, reach another machine)"
        }
        PathSpelling::Device => "a device of the Windows object namespace, not a file of a drive",
    };
    let shown = crate::secret_input::head(path, 120).text;
    Some(SafetyError {
        code: ErrorCode::PolicyDeny,
        message: format!(
            "{builtin}: access denied: '{shown}' names {what}, which agent mode does not reach"
        ),
        builtin: builtin.to_string(),
        hint: "this is a security policy, not a malformed call; name a file in the workspace"
            .to_string(),
        approval: None,
        did_you_mean: Vec::new(),
        expected: String::new(),
        got: String::new(),
        extra: serde_json::Map::new(),
    })
}

/// `path` with a verbatim, device or NT prefix that names a drive peeled (see
/// [`canonical_local_path`]), or as written: on Windows only.
pub fn peel_device_prefix(path: &str) -> std::borrow::Cow<'_, str> {
    if !cfg!(windows) {
        return std::borrow::Cow::Borrowed(path);
    }
    match strip_device_prefix(path) {
        Some(p) => std::borrow::Cow::Owned(p),
        None => std::borrow::Cow::Borrowed(path),
    }
}

/// What a path names, as the platform reads it (round 100a S-H1, S-M1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathSpelling {
    /// A path on this machine, in its plain spelling: a verbatim, device or NT
    /// prefix that names a drive is peeled, and `::$DATA` (the file's own
    /// stream) is dropped.
    Local(String),
    /// A network share: `\\host\share`, `//host/share`, `\\?\UNC\host\share`,
    /// `\??\UNC\host\share`. Opening one reaches another machine.
    Remote,
    /// A device of the object namespace that is no file of a drive:
    /// `\\.\pipe\x`, `\\.\C:` (the raw volume), `\\?\GLOBALROOT\Device\...`,
    /// `\\?\Volume{...}\`, `\\.\PhysicalDrive0`.
    Device,
}

/// The one reading of a Windows path spelling that every judging site uses
/// (round 100a S-H1, S-M1): the read and write jails ([`within_root`],
/// [`resolve_path_str`]), the key-file refusals, the approval file binding,
/// `--explain` and the program words of `ish -b`.
///
/// It is pure text: nothing is opened, looked up or resolved, so a share is
/// classified before any SMB session could start. Peeled, repeatedly: `\\?\`,
/// `\\.\`, `//?/`, `//./` and the NT prefix `\??\` (in any mix of separators).
/// What follows decides: a drive with a separator (`C:\x`) is local; `UNC\` is
/// a share; anything else (`GLOBALROOT`, `Volume{...}`, `pipe`, a bare `C:`,
/// which opens the raw volume) is a device. Without a prefix, two leading
/// separators are a share (`//host/x`, `\\host\x`, and `///x`, which Win32
/// reads as a share with an empty host). Off Windows every path is local and
/// returned as written.
pub fn canonical_local_path(s: &str) -> PathSpelling {
    if !cfg!(windows) {
        return PathSpelling::Local(s.to_string());
    }
    windows_path_spelling(s)
}

/// The reading of `s` by a program that takes its command line in the ANSI
/// code page (round 102a S-M5): Windows converts the UTF-16 command line with
/// `WideCharToMultiByte(CP_ACP)` and its best-fit table, so `kk．der` (U+FF0E)
/// opens `kk.der` and `sub＼..＼x` (U+FF3C) is `sub\..\x` to Git's `bzip2` or
/// `openssl`. `None` when the reading is `s` itself, and always off Windows
/// (and on a Windows whose ANSI code page is UTF-8, where nothing is folded).
///
/// Each character is converted as Windows converts it; one that the code page
/// folds to an ASCII character (`．` to `.`, `＼` to `\`, `∕` to `/`, a no-break
/// space to a space) takes that character, and every other one is kept as
/// written (a character the code page holds reads as itself, and one it cannot
/// hold becomes `?`, which no program can open: keeping it keeps a workspace
/// under such a name judged as it is).
pub fn ansi_reading(s: &str) -> Option<String> {
    if s.is_ascii() {
        return None;
    }
    let mut out = String::with_capacity(s.len());
    let mut changed = false;
    let mut buf = [0u8; 4];
    for c in s.chars() {
        if c.is_ascii() {
            out.push(c);
            continue;
        }
        match ansi_round_trip(c.encode_utf8(&mut buf)) {
            Some(a) if a.len() == 1 && a.is_ascii() && a != "?" => {
                out.push_str(&a);
                changed = true;
            }
            _ => out.push(c),
        }
    }
    changed.then_some(out)
}

#[cfg(windows)]
fn ansi_round_trip(s: &str) -> Option<String> {
    #[link(name = "kernel32")]
    extern "system" {
        fn WideCharToMultiByte(
            code_page: u32,
            flags: u32,
            wide: *const u16,
            wide_len: i32,
            out: *mut u8,
            out_len: i32,
            default_char: *const u8,
            used_default: *mut i32,
        ) -> i32;
        fn MultiByteToWideChar(
            code_page: u32,
            flags: u32,
            mb: *const u8,
            mb_len: i32,
            out: *mut u16,
            out_len: i32,
        ) -> i32;
    }
    const CP_ACP: u32 = 0;
    let wide: Vec<u16> = s.encode_utf16().collect();
    let wlen = i32::try_from(wide.len()).ok()?;
    if wlen == 0 {
        return None;
    }
    // SAFETY: each buffer is sized by the call that asks for its length, and
    // every pointer is valid for the length passed with it.
    unsafe {
        let n = WideCharToMultiByte(
            CP_ACP,
            0,
            wide.as_ptr(),
            wlen,
            std::ptr::null_mut(),
            0,
            std::ptr::null(),
            std::ptr::null_mut(),
        );
        if n <= 0 {
            return None;
        }
        let mut mb = vec![0u8; n as usize];
        let n = WideCharToMultiByte(
            CP_ACP,
            0,
            wide.as_ptr(),
            wlen,
            mb.as_mut_ptr(),
            n,
            std::ptr::null(),
            std::ptr::null_mut(),
        );
        if n <= 0 {
            return None;
        }
        let m = MultiByteToWideChar(CP_ACP, 0, mb.as_ptr(), n, std::ptr::null_mut(), 0);
        if m <= 0 {
            return None;
        }
        let mut back = vec![0u16; m as usize];
        let m = MultiByteToWideChar(CP_ACP, 0, mb.as_ptr(), n, back.as_mut_ptr(), m);
        if m <= 0 {
            return None;
        }
        back.truncate(m as usize);
        Some(String::from_utf16_lossy(&back))
    }
}

#[cfg(not(windows))]
fn ansi_round_trip(_s: &str) -> Option<String> {
    None
}

/// [`canonical_local_path`] on Windows rules, whatever the platform (so its
/// table can be tested everywhere).
pub fn windows_path_spelling(s: &str) -> PathSpelling {
    let sep = |c: u8| c == b'/' || c == b'\\';
    let prefix_len = |t: &str| -> usize {
        let b = t.as_bytes();
        if b.len() >= 4 && sep(b[0]) && sep(b[1]) && matches!(b[2], b'?' | b'.') && sep(b[3]) {
            return 4;
        }
        if b.len() >= 4 && sep(b[0]) && b[1] == b'?' && b[2] == b'?' && sep(b[3]) {
            return 4;
        }
        0
    };
    let mut cur = s;
    let mut peeled = false;
    let mut verbatim = false;
    for _ in 0..16 {
        let n = prefix_len(cur);
        if n == 0 {
            break;
        }
        // `\\.\` is normalized by Win32 (`..`, trailing dots); `\\?\` and `\??\`
        // are passed to the object manager as written.
        verbatim |= cur.as_bytes()[2] == b'?';
        peeled = true;
        cur = &cur[n..];
    }
    if peeled {
        let b = cur.as_bytes();
        if b.len() >= 3 && b[..3].eq_ignore_ascii_case(b"UNC") && (b.len() == 3 || sep(b[3])) {
            return PathSpelling::Remote;
        }
        let drive = b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && sep(b[2]);
        if !drive {
            return PathSpelling::Device;
        }
        return PathSpelling::Local(plain_local_spelling(cur, !verbatim));
    }
    let b = s.as_bytes();
    if b.len() >= 2 && sep(b[0]) && sep(b[1]) {
        return PathSpelling::Remote;
    }
    PathSpelling::Local(plain_local_spelling(s, false))
}

/// `path` without a trailing `::$DATA` (the unnamed stream, which is the file),
/// and, when `win32` (a `\\.\` path, which Win32 normalizes), without the
/// trailing dots and spaces Win32 drops from each component.
fn plain_local_spelling(path: &str, win32: bool) -> String {
    let mut out = path.to_string();
    let lower = out.to_ascii_lowercase();
    if lower.ends_with("::$data") {
        out.truncate(out.len() - "::$data".len());
    }
    if !win32 {
        return out;
    }
    // Separators are kept as written unless a component changes.
    if !out
        .split(['/', '\\'])
        .any(|c| c.ends_with(['.', ' ']) && !c.trim_end_matches(['.', ' ']).is_empty())
    {
        return out;
    }
    let mut parts: Vec<String> = Vec::new();
    for comp in out.split(['/', '\\']) {
        let trimmed = comp.trim_end_matches(['.', ' ']);
        if comp.is_empty() || trimmed.is_empty() {
            parts.push(comp.to_string());
        } else {
            parts.push(trimmed.to_string());
        }
    }
    parts.join("\\")
}

/// Declared parameter names whose argument is a credential.
const CREDENTIAL_PARAMS: &[&str] = &["password", "private_key", "token"];

/// `args` with every argument in a credential position replaced by
/// [`REDACTION_MARKER`], or `None` when the builtin declares no such position
/// or the call does not reach one.
fn without_credentials(
    builtin: &str,
    args: &[crate::value::Value],
) -> Option<Vec<crate::value::Value>> {
    let sig = crate::signature::signature_of(builtin)?;
    let mut out: Option<Vec<crate::value::Value>> = None;
    for (i, p) in sig.params.iter().enumerate() {
        if i < args.len() && CREDENTIAL_PARAMS.contains(&p.name) {
            out.get_or_insert_with(|| args.to_vec())[i] =
                crate::value::Value::Str(REDACTION_MARKER.to_string());
        }
    }
    out
}

lazy_static! {
    /// Every alias that reaches a self-guarding implementation under another
    /// spelling, mapped to the spelling the body guards under.
    ///
    /// The dispatcher used to judge `mv` as `mv`, while the body it reached
    /// (`file_move`, same dispatch index) judged as `file_move`. The approval
    /// token names the builtin, so the refusal's token could never admit the
    /// retry, and the jail was only checked by the body, after the central
    /// approval had already issued a token for an outside target. Judging the
    /// alias under the name its body guards under makes the two agree by
    /// construction. Built from `builtins::alias_groups`, like `INHERITED_EFFECT`,
    /// so a new alias cannot drift from its implementation.
    static ref GUARDED_UNDER: std::collections::HashMap<&'static str, &'static str> = {
        let mut map = std::collections::HashMap::new();
        for group in crate::builtins::alias_groups() {
            let Some(canonical) = group.iter().copied().find(|n| SELF_GUARDED.contains(n)) else {
                continue;
            };
            for name in group {
                if !SELF_GUARDED.contains(&name) {
                    map.insert(name, canonical);
                }
            }
        }
        map
    };
}

pub fn guard_dispatch(builtin: &str, args: &[crate::value::Value]) -> Result<(), SafetyError> {
    // An alias whose implementation guards itself is judged under the body's own
    // name, so the token the dispatcher would name is the one the body demands.
    let builtin = GUARDED_UNDER.get(builtin).copied().unwrap_or(builtin);
    let effect = effect_of(builtin);
    // `Pure` and `ReadLocal` are neither centrally enforced nor audited, so
    // every path below ends in `Ok(())` for them. They are most calls, and
    // this used to copy every string argument first -- a piped document
    // included -- before finding out.
    if matches!(effect, Effect::Pure | Effect::ReadLocal) {
        return Ok(());
    }
    // A credential passed by position must not become an audit target or part
    // of the logged descriptor: `rbac_login(user, password)` wrote the password
    // into the hash-chained audit log. `redact_str` catches secret *shapes*, and
    // a password has none; the declared parameter name is the evidence.
    let redacted = without_credentials(builtin, args);
    let args = redacted.as_deref().unwrap_or(args);
    let args_as_strings: Vec<String> = args
        .iter()
        .filter_map(|a| match a {
            crate::value::Value::Str(s) => Some(s.clone()),
            _ => None,
        })
        .collect();
    if SELF_GUARDED.contains(&builtin) {
        // Still refuse literal cloud-metadata SSRF hosts/URLs pre-approval for
        // self-guarded network/remote tools such as `ssh_exec`.
        preflight_metadata_refusal(builtin, args, &args_as_strings)?;
        return Ok(());
    }
    preflight_metadata_refusal(builtin, args, &args_as_strings)?;
    // `iperf3_server`: refuse non-loopback bind addresses pre-approval in agent mode.
    if builtin == "iperf3_server" {
        if let Some(crate::value::Value::Record(opts)) = args.first() {
            if let Some(crate::value::Value::Str(bind)) = opts.get("bind") {
                if let Err(e) = refuse_remote_bind_host(builtin, bind) {
                    return Err(anyhow_to_policy_deny(builtin, e));
                }
            }
        }
    }
    // The cargo test builtins refuse a directory that is no Cargo project
    // before a token is asked for, so no approval is spent on a call that
    // could never run.
    if matches!(
        builtin,
        "test_run" | "test_run_file" | "test_run_function" | "test_list" | "test_bench"
    ) {
        if let Err(e) = crate::builtins::test_project_preflight(builtin, args) {
            if let Ok(se) = e.downcast::<SafetyError>() {
                return Err(se);
            }
        }
    }
    // Round 110b S-L3: `npm.run`, `pnpm.run`, `yarn.run` and `bun.run` refuse
    // a `cwd` outside the workspace, or one that is no directory, before a
    // token is asked for: the call could never run.
    if matches!(builtin, "npm_run" | "pnpm_run" | "yarn_run" | "bun_run") {
        if let Err(e) = crate::builtins::pkg_cwd(builtin, args) {
            if let Ok(se) = e.downcast::<SafetyError>() {
                return Err(se);
            }
        }
    }
    // Round 118: an acting `im_*` call refuses a state folder outside the
    // workspace, and `im_call` a person-only operation or a second `--state`,
    // before a token is asked for: the call could never run.
    if let Err(e) = crate::ironmanager::exec_preflight(builtin, args) {
        if let Ok(se) = e.downcast::<SafetyError>() {
            return Err(se);
        }
    }
    // These web builtins are gated here, by name, and do not call
    // `guard_network` (which would charge them twice), so the literal internal
    // address check that `guard_network` runs before the gate runs here for
    // them: `web_get`, `web_robots_txt`, `web_sitemap`, `web_websocket`, and
    // `web_browser_open` must refuse internal/metadata URLs before issuing any
    // approval token. A `ws://` or `wss://` address is checked as `http`/`https`.
    // An alias (`curl` is `web_get`) is judged as its implementation: `curl`
    // of a metadata URL was given a token before the refusal (round 90a S-L2).
    let url_checked_here = [
        "web_get",
        "web_robots_txt",
        "web_sitemap",
        "web_websocket",
        "web_browser_open",
    ]
    .iter()
    .any(|n| crate::builtins::same_implementation(builtin, n));
    if url_checked_here {
        if let Some(text) = args_as_strings.first() {
            // A scheme these builtins never fetch (`gopher:`, `ftp:`, `file:`)
            // is E_BAD_ARG before the gate, so no token is issued for a call
            // that cannot succeed (round 102a S-L4).
            if !crate::builtins::same_implementation(builtin, "web_browser_open") {
                if let Err(e) = crate::builtins::refuse_non_web_scheme(builtin, text) {
                    if let Ok(se) = e.downcast::<SafetyError>() {
                        return Err(se);
                    }
                }
            }
            let as_http = if let Some(rest) = text.strip_prefix("wss://") {
                format!("https://{rest}")
            } else if let Some(rest) = text.strip_prefix("ws://") {
                format!("http://{rest}")
            } else {
                text.clone()
            };
            if let Err(e) = crate::security::refuse_literal_internal_url(builtin, &as_http) {
                return Err(anyhow_to_policy_deny(builtin, e));
            }
        }
    }
    // `scp_upload` is gated here too, so a link-local or metadata host in its
    // remote operand is refused before the token is issued. (`scp_download` is
    // self-guarded and checks in its body.)
    if builtin == "scp_upload" {
        if let Some(remote) = args_as_strings.get(1) {
            refuse_metadata_host(builtin, crate::builtins::scp_remote_host(remote))
                .map_err(|e| anyhow_to_policy_deny(builtin, e))?;
        }
    }
    // `rsync_sync` remote operands (both `host:path` and `host::module`) must
    // refuse cloud metadata / link-local hosts before any approval token.
    if builtin == "rsync_sync" {
        for operand in args_as_strings.iter().take(2) {
            if let Some(host) = crate::builtins::rsync_remote_host(operand) {
                refuse_metadata_host(builtin, host)
                    .map_err(|e| anyhow_to_policy_deny(builtin, e))?;
            }
        }
    }
    // `mcp_call(tool, {...})` runs an OS tool through MCP; refuse SSRF
    // metadata/internal URLs, disallowed `IRONSHELL_NET_ALLOW` hosts, outside-
    // workspace paths, protected governance/audit/`.git` writes, and private-key
    // reads/uploads before issuing any approval token.
    if matches!(builtin, "mcp_call" | "mcp_call_tool") {
        if let Some(crate::value::Value::Str(tool)) = args.first() {
            if tool == "curl" {
                let mut curl_args = std::collections::HashMap::new();
                if let Some(crate::value::Value::Record(rec)) = args.get(1) {
                    for (k, v) in rec {
                        curl_args.insert(k.clone(), v.to_json());
                    }
                }
                if let Err(e) = crate::mcp::preflight_curl_args(&curl_args) {
                    return Err(anyhow_to_policy_deny(builtin, e));
                }
            } else if let Some(crate::value::Value::Record(rec)) = args.get(1) {
                preflight_mcp_os_tool_args(builtin, tool, rec)?;
            }
        }
    }
    if !centrally_enforced(effect) {
        // Containment is not the policy decision, and conflating the two left the
        // jail reaching 8 of the 119 `WriteLocal` builtins.
        //
        // The original reasoning here was that `WriteLocal` and `Network` decide
        // `Allow`, so there is no decision to make and nothing to do but audit.
        // That is true about the *policy* and beside the point about the *jail*,
        // which lives inside `guard` and is therefore skipped by this early
        // return. §5.3 promises `WriteLocal` is "jailed to workspace"; in
        // practice only the eight builtins that guard themselves were, and
        // `copy_file` would overwrite a file outside the workspace that
        // `file_write` was refused for — demonstrated, then fixed here.
        //
        // Scope, stated precisely because the restriction is load-bearing: this
        // judges only arguments naming a path that *already exists*, exactly as
        // the centrally-enforced branch below does. A string that resolves to a
        // real file is a path by observation; one that does not may be a
        // container name, a subcommand or a SQL fragment, and refusing those
        // would break legitimate calls with no workaround. So creating a *new*
        // file outside the workspace is still the call site's job — what this
        // catches is overwriting something already there, which is the half that
        // can damage a system rather than litter it.
        // A central jail for `WriteLocal` was tried here and reverted, and the
        // reason is worth keeping so it is not tried again.
        //
        // The gap is real: `guard` holds the jail, this early return skips it, and
        // §5.3 promises `WriteLocal` is "jailed to workspace" — so `copy_file`
        // would overwrite a file outside the workspace that `file_write` was
        // refused for. Demonstrated in `tests/writelocal_jail.rs`.
        //
        // The obvious fix — run the jail over `existing_paths(&args)` here, as the
        // centrally-enforced branch does — was implemented, and then measured:
        // it refuses `copy_file <outside-source> <inside-destination>`, which is
        // copying a file *into* the workspace. That is a legitimate call. Reading
        // from outside is allowed by policy (`ReadLocal` is unjailed) and the
        // write lands inside the jail, so refusing it is a false positive with no
        // workaround — precisely what the comment below warns about.
        //
        // The two cases are indistinguishable from here: both are "a `WriteLocal`
        // call naming an existing path outside the workspace". Only the call site
        // knows which of its arguments is the destination. So the jail stays at
        // call sites, and `tests/writelocal_jail.rs` measures how many builtins
        // have one rather than assuming they all do.
        //
        // "Allowed" and "unobserved" are different things, and until this these
        // left no trace at all. Record them so an agent session can be
        // reconstructed afterwards, which is most of what an audit log is for.
        //
        // Agent surface only: a human REPL should not pay a log write per file
        // write, and its actions were never gated to begin with.
        if matches!(effect, Effect::WriteLocal | Effect::Network) && current_mode() == Mode::Agent {
            let _ = audit(
                builtin,
                effect,
                "allow_unguarded",
                &target_resource(builtin, args),
                json!({ "central": true }),
            );
        }
        return Ok(());
    }
    // Jail only what is demonstrably a path. `guard` applies the workspace
    // check when `fs_paths` is set, so the targets handed to it in that case
    // must all be real paths — otherwise a container name or a subcommand would
    // be judged "outside the workspace" and the call refused for no reason.
    let real_paths = existing_paths(&args_as_strings);
    let jailable = effect.is_filesystem() && !real_paths.is_empty();
    let targets = if jailable {
        real_paths
    } else {
        args_as_strings
    };
    // The approval token is a hash of the descriptor, so whatever distinguishes
    // two calls must appear in it. Passing only the *string* arguments meant
    // `git_clean(true)` (dry run) and `git_clean(false)` (deletes untracked
    // files) produced an identical token: approving the harmless preview
    // silently authorised the destructive call, which is the exact opposite of
    // what content-binding is for. Every argument goes in, typed.
    let argv = serde_json::to_value(args).unwrap_or(Json::Null);
    // The approval named only the prompt. An `ai` call also sends the gateway key
    // to a destination, so the descriptor (and therefore the token) carries it.
    let mut blast_radius = json!({ "args": argv });
    if builtin == "ai" {
        if let Some(destination) = crate::ai::ai_gate_destination() {
            blast_radius["destination"] = json!(destination);
        }
    }
    guard(GuardCtx {
        builtin,
        effect,
        what: effect.as_str(),
        targets,
        blast_radius,
        // Honest rather than optimistic: a journalled file write can be rewound,
        // but this path covers process/exec/destructive classes whose effects
        // reach outside the filesystem, and claiming reversibility would make an
        // approval prompt read as safer than it is.
        reversible: false,
        fs_paths: jailable,
    })?;
    if matches!(builtin, "mcp_call" | "mcp_call_tool") {
        if let Some(crate::value::Value::Str(tool)) = args.first() {
            MCP_CALL_OUTER_APPROVED.with(|slot| *slot.borrow_mut() = Some(tool.clone()));
        }
    }
    Ok(())
}

fn anyhow_to_policy_deny(builtin: &str, e: anyhow::Error) -> SafetyError {
    match e.downcast::<SafetyError>() {
        Ok(se) => se,
        Err(other) => SafetyError {
            code: ErrorCode::PolicyDeny,
            message: other.to_string(),
            builtin: builtin.to_string(),
            hint: String::new(),
            approval: None,
            did_you_mean: Vec::new(),
            expected: String::new(),
            got: String::new(),
            extra: serde_json::Map::new(),
        },
    }
}

fn as_policy_deny(builtin: &str, e: anyhow::Error) -> SafetyError {
    let mut se = anyhow_to_policy_deny(builtin, e);
    se.code = ErrorCode::PolicyDeny;
    se
}

/// Extract candidate hostnames / IP literals from a URL, `user@host:path`,
/// `socat` address (`TCP:host:port`, `TCP6:[v6]:port`), container registry ref
/// (`host:port/repo:tag`), or bare host string for cloud-metadata SSRF checks.
pub(crate) fn extract_metadata_hosts(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return out;
    }
    if let Some(h) = destination_host(trimmed) {
        out.push(h);
    }
    // Strip optional scheme/transport prefix (`docker://`, `ssh://`, `oci://`, etc.).
    let no_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    let authority = no_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let host_part = authority.rsplit('@').next().unwrap_or(authority);
    if let Some(v6) = host_part.strip_prefix('[') {
        if let Some(inner) = v6.split(']').next() {
            if !inner.is_empty() {
                out.push(inner.to_string());
            }
        }
    } else if !host_part.is_empty() {
        out.push(host_part.to_string());
        if let Some((h, p)) = host_part.rsplit_once(':') {
            if !h.is_empty() && !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) {
                out.push(h.to_string());
            }
        }
    }
    // Bracketed IPv6 anywhere inside a socat/tunnel spec (`TCP6:[fe80::1]:80`).
    let mut scan = trimmed;
    while let Some(open) = scan.find('[') {
        let after = &scan[open + 1..];
        if let Some(close) = after.find(']') {
            let inner = &after[..close];
            if !inner.is_empty() {
                out.push(inner.to_string());
            }
            scan = &after[close + 1..];
        } else {
            break;
        }
    }
    // Colon-separated socat / ssh tunnel specs (`TCP:169.254.169.254:80`,
    // `8080:169.254.169.254:80`, `OPENSSL:metadata.google.internal:443`).
    for seg in trimmed.split([',', ':']) {
        let seg = seg.trim().trim_start_matches('[').trim_end_matches(']');
        if !seg.is_empty() && (host_literal_ip(seg).is_some() || seg.contains('.')) {
            out.push(seg.to_string());
        }
    }
    // Also consider the whole string bare (covers unbracketed IPv6 like `fe80::1`).
    out.push(trimmed.to_string());
    // Every word of the text, cut at quotes, brackets, parentheses, white space,
    // `=` and the URL delimiters, for a host inside code or an option
    // (`fetch("http://169.254.169.254")`, `ProxyCommand=nc 169.254.169.254 80`),
    // after curl's globbing is expanded (`169.254.169.{254}`,
    // `169.254.169.[250-254]`), which curl applies to a URL by default
    // (round 94a S-L4).
    for word in trimmed.split(|c: char| {
        !(c.is_ascii_alphanumeric()
            || matches!(c, '.' | ':' | '[' | ']' | '{' | '}' | ',' | '%' | '-' | '_'))
    }) {
        let texts = if word.len() <= 512 {
            expand_curl_glob(word)
        } else {
            vec![word.to_string()]
        };
        for tok in texts.iter().flat_map(|t| t.split([',', '{', '}'])) {
            let tok = tok.trim_matches(|c| matches!(c, '[' | ']' | '.' | ':' | '-'));
            if tok.is_empty() {
                continue;
            }
            if host_literal_ip(tok).is_some() || tok.contains('.') {
                out.push(tok.to_string());
            }
            if tok.matches(':').count() == 1 {
                if let Some((h, _)) = tok.split_once(':') {
                    if !h.is_empty() {
                        out.push(h.to_string());
                    }
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// The texts curl's URL globbing makes of `s`: each `{a,b,c}` set and each
/// `[N-M]` or `[a-z]` range (with an optional `:step`) is expanded, at most
/// 256 texts in all. A `[...]` that is no range (an IPv6 address) is kept as
/// written. `s` itself is always the first text.
pub(crate) fn expand_curl_glob(s: &str) -> Vec<String> {
    const CAP: usize = 256;
    let mut out = vec![s.to_string()];
    if !s.contains(['{', '[']) {
        return out;
    }
    let mut texts: Vec<String> = vec![String::new()];
    let mut rest = s;
    while !rest.is_empty() {
        let Some(open) = rest.find(['{', '[']) else {
            for t in &mut texts {
                t.push_str(rest);
            }
            break;
        };
        let (lit, tail) = rest.split_at(open);
        for t in &mut texts {
            t.push_str(lit);
        }
        let close_ch = if tail.starts_with('{') { '}' } else { ']' };
        let Some(close) = tail.find(close_ch) else {
            for t in &mut texts {
                t.push_str(tail);
            }
            break;
        };
        let inner = &tail[1..close];
        let alts: Vec<String> = if close_ch == '}' {
            inner.split(',').map(str::to_string).collect()
        } else {
            glob_range(inner).unwrap_or_else(|| vec![format!("[{inner}]")])
        };
        let mut next = Vec::new();
        'outer: for t in &texts {
            for a in &alts {
                if next.len() >= CAP {
                    break 'outer;
                }
                next.push(format!("{t}{a}"));
            }
        }
        texts = next;
        rest = &tail[close + 1..];
    }
    for t in texts {
        if t != s {
            out.push(t);
        }
    }
    out
}

/// The values of a curl glob range `N-M` or `a-z` (optionally `:step`), or
/// `None` when `inner` is no range.
fn glob_range(inner: &str) -> Option<Vec<String>> {
    let (range, step) = match inner.split_once(':') {
        Some((r, s)) => (r, s.parse::<u64>().ok().filter(|s| *s > 0)?),
        None => (inner, 1),
    };
    let (a, b) = range.split_once('-')?;
    if let (Ok(x), Ok(y)) = (a.parse::<u64>(), b.parse::<u64>()) {
        let width = if a.len() > 1 && a.starts_with('0') {
            a.len()
        } else {
            0
        };
        let (lo, hi) = (x.min(y), x.max(y));
        return Some(
            (lo..=hi)
                .step_by(step as usize)
                .take(256)
                .map(|n| format!("{n:0width$}"))
                .collect(),
        );
    }
    let (ca, cb) = (a.chars().next()?, b.chars().next()?);
    if a.chars().count() == 1
        && b.chars().count() == 1
        && ca.is_ascii_alphabetic()
        && cb.is_ascii_alphabetic()
    {
        let (lo, hi) = (ca.min(cb) as u8, ca.max(cb) as u8);
        return Some(
            (lo..=hi)
                .step_by(step as usize)
                .map(|c| (c as char).to_string())
                .collect(),
        );
    }
    None
}

/// Collect every string leaf from a `Value` (recursing into Arrays and Records).
fn collect_value_strings(v: &crate::value::Value, out: &mut Vec<String>, depth: usize) {
    use crate::value::Value;
    if depth > 8 {
        return;
    }
    match v {
        Value::Str(s) => out.push(s.clone()),
        Value::Array(items) => {
            for item in items {
                collect_value_strings(item, out, depth + 1);
            }
        }
        Value::Record(map) => {
            for val in map.values() {
                collect_value_strings(val, out, depth + 1);
            }
        }
        _ => {}
    }
}

/// Refuse literal cloud-metadata / link-local addresses before issuing an
/// approval token for remote/network/container/git builtins (H-16).
fn preflight_metadata_refusal(
    builtin: &str,
    args: &[crate::value::Value],
    args_as_strings: &[String],
) -> Result<(), SafetyError> {
    if current_mode() != Mode::Agent {
        return Ok(());
    }
    let checks_args = matches!(
        builtin,
        // Round 110b S-L3: `mcp_connect` never connects to an address the
        // caller gives, and a metadata host is refused, not approved.
        "mcp_connect"
            | "skopeo_copy"
            | "skopeo_inspect"
            | "ssh_exec"
            | "ssh_tunnel"
            | "ssh_copy_id"
            | "nc_connect"
            | "socat_relay"
            | "iperf3_client"
            | "git_fetch"
            | "git_pull"
            | "git_push"
            | "trivy_image"
    ) || builtin.starts_with("nmap_")
        || builtin.starts_with("docker_")
        || builtin.starts_with("podman_")
        || builtin.starts_with("helm_");
    if !checks_args {
        return Ok(());
    }
    let mut strings = args_as_strings.to_vec();
    for a in args {
        if matches!(
            a,
            crate::value::Value::Record(_) | crate::value::Value::Array(_)
        ) {
            collect_value_strings(a, &mut strings, 0);
        }
    }
    for s in &strings {
        for host in extract_metadata_hosts(s) {
            if let Err(e) = refuse_metadata_host(builtin, &host) {
                return Err(anyhow_to_policy_deny(builtin, e));
            }
        }
    }
    // For git_fetch/pull/push, also inspect the working repo's configured remote
    // URLs so a metadata remote in `.git/config` is refused pre-approval.
    if matches!(builtin, "git_fetch" | "git_pull" | "git_push") {
        if let Ok(urls) = git_urls_in_working_repo(builtin == "git_push") {
            for url in urls {
                if let GitRemote::Host { host, .. } = git_remote_target(&url) {
                    if let Err(e) = refuse_metadata_host(builtin, &host) {
                        return Err(anyhow_to_policy_deny(builtin, e));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Pre-approval workspace jail, governance/git-control protection, private-key
/// refusal, SSRF, and `IRONSHELL_NET_ALLOW` checks for non-`curl` MCP OS tools
/// called through `mcp_call` / `mcp_call_tool` (H-8). Returns `E_POLICY_DENY`
/// on every refusal.
fn preflight_mcp_os_tool_args(
    builtin: &str,
    tool: &str,
    rec: &std::collections::BTreeMap<String, crate::value::Value>,
) -> Result<(), SafetyError> {
    use crate::value::Value;
    let mode = current_mode();
    let jailed = jail_enforced(mode);
    if !jailed && mode != Mode::Agent {
        return Ok(());
    }
    let t = tool.to_ascii_lowercase();
    let is_net_tool = matches!(
        t.as_str(),
        "wget"
            | "httpie"
            | "xh"
            | "http"
            | "ssh"
            | "scp"
            | "rsync"
            | "nc"
            | "ncat"
            | "socat"
            | "nmap"
            | "ping"
            | "dig"
            | "nslookup"
            | "whois"
            | "telnet"
            | "ftp"
            | "sftp"
            | "gh"
            | "glab"
            | "git"
            | "docker"
            | "podman"
            | "skopeo"
            | "kubectl"
            | "helm"
            | "npm"
            | "pip"
            | "cargo"
            | "go"
    );
    let is_write_tool = matches!(
        t.as_str(),
        "cp" | "mv"
            | "rm"
            | "rmdir"
            | "mkdir"
            | "touch"
            | "tee"
            | "sed"
            | "chmod"
            | "chown"
            | "ln"
            | "unzip"
            | "tar"
            | "zip"
            | "wget"
            | "httpie"
            | "xh"
            | "dd"
            | "truncate"
            | "install"
            | "patch"
    );
    let is_key_read_tool = matches!(
        t.as_str(),
        "scp"
            | "rsync"
            | "cp"
            | "mv"
            | "tar"
            | "zip"
            | "gzip"
            | "bzip2"
            | "xz"
            | "zstd"
            | "grep"
            | "rg"
            | "awk"
            | "sed"
            | "cat"
            | "head"
            | "tail"
            | "less"
            | "more"
            | "tee"
            | "base64"
            | "xxd"
            | "hexdump"
            | "strings"
            | "diff"
            | "python"
            | "python3"
            | "node"
            | "bash"
            | "sh"
            | "pwsh"
            | "powershell"
            | "wget"
            | "httpie"
            | "xh"
            | "docker"
            | "podman"
    );
    let allow = (!policy_permissive()).then(net_allowlist).flatten();

    let judge_path = |raw: &str, is_write: bool| -> Result<(), SafetyError> {
        let raw = raw.trim();
        if raw.is_empty() || raw.contains('\0') {
            return Ok(());
        }
        // Skip URLs or remote specs on network tools (judged by the network check below).
        if is_net_tool && (raw.contains("://") || raw.contains('@')) {
            return Ok(());
        }
        let resolved = resolve_path_str(raw);
        if jailed {
            if !within_workspace(&resolved) {
                return Err(SafetyError {
                    code: ErrorCode::PolicyDeny,
                    message: format!("{builtin}({tool}): '{raw}' is outside the workspace root"),
                    builtin: builtin.to_string(),
                    hint: outside_workspace_hint(),
                    approval: None,
                    did_you_mean: Vec::new(),
                    expected: String::new(),
                    got: String::new(),
                    extra: serde_json::Map::new(),
                });
            }
            if let Err(e) = crate::security::check_read_jail(builtin, &resolved) {
                return Err(as_policy_deny(builtin, e));
            }
            if is_key_read_tool {
                if let Err(e) =
                    crate::security::refuse_private_key_in_path_or_dir(builtin, &resolved)
                {
                    return Err(as_policy_deny(builtin, e));
                }
            }
            if is_write || is_write_tool {
                if is_audit_artifact(&resolved)
                    || is_governance_file(&resolved)
                    || (mode == Mode::Agent && is_git_control_path(&resolved))
                {
                    return Err(SafetyError {
                        code: ErrorCode::PolicyDeny,
                        message: format!(
                            "{builtin}({tool}): '{raw}' targets a protected audit, governance, or .git control path"
                        ),
                        builtin: builtin.to_string(),
                        hint: "protected paths cannot be written by MCP OS tools in agent mode".to_string(),
                        approval: None,
                        did_you_mean: Vec::new(),
                        expected: String::new(),
                        got: String::new(),
                        extra: serde_json::Map::new(),
                    });
                }
                if let Some(e) = crate::security::key_edit_refusal_at(builtin, &resolved) {
                    return Err(e);
                }
            }
        }
        Ok(())
    };

    for (key, val) in rec {
        let kl = key.to_ascii_lowercase();
        let is_url_key = matches!(
            kl.as_str(),
            "url"
                | "uri"
                | "endpoint"
                | "host"
                | "hostname"
                | "remote"
                | "repo"
                | "repository"
                | "registry"
                | "proxy"
                | "server"
                | "address"
        );
        let is_write_key = matches!(
            kl.as_str(),
            "dest"
                | "destination"
                | "output"
                | "out"
                | "to"
                | "archive"
                | "outfile"
                | "out_file"
                | "output_file"
                | "log"
                | "logfile"
        );
        let is_path_key = is_write_key
            || matches!(
                kl.as_str(),
                "path"
                    | "paths"
                    | "file"
                    | "files"
                    | "src"
                    | "source"
                    | "sources"
                    | "input"
                    | "inputs"
                    | "dir"
                    | "directory"
                    | "cwd"
                    | "workdir"
                    | "working_dir"
                    | "script"
                    | "config"
                    | "manifest"
                    | "pattern_file"
                    | "from"
                    | "member"
                    | "members"
                    | "target"
            );
        let mut strings = Vec::new();
        match val {
            Value::Str(s) => strings.push(s.clone()),
            Value::Array(items) => {
                for item in items {
                    if let Value::Str(s) = item {
                        strings.push(s.clone());
                    }
                }
            }
            _ => {}
        }
        let mut expect_flag_path = false;
        for s in &strings {
            // 1. Network / SSRF / IRONSHELL_NET_ALLOW checks.
            if s.contains("://") {
                let as_http = if let Some(rest) = s.strip_prefix("wss://") {
                    format!("https://{rest}")
                } else if let Some(rest) = s.strip_prefix("ws://") {
                    format!("http://{rest}")
                } else {
                    s.clone()
                };
                if is_net_tool || is_url_key {
                    if let Err(e) = crate::security::refuse_literal_internal_url(builtin, &as_http)
                    {
                        return Err(as_policy_deny(builtin, e));
                    }
                    if let Some(ref a) = allow {
                        if let Err(detail) = egress_permitted(&[s.clone()], a) {
                            return Err(egress_denied(builtin, Effect::Exec, s, a, detail));
                        }
                    }
                } else {
                    for host in extract_metadata_hosts(s) {
                        if let Err(e) = refuse_metadata_host(builtin, &host) {
                            return Err(as_policy_deny(builtin, e));
                        }
                    }
                }
            } else if is_url_key
                || (is_net_tool && (s.contains('@') || host_literal_ip(s).is_some()))
            {
                for host in extract_metadata_hosts(s) {
                    if let Err(e) = refuse_metadata_host(builtin, &host) {
                        return Err(as_policy_deny(builtin, e));
                    }
                }
                if let Some(ref a) = allow {
                    if let Some(h) = destination_host(s) {
                        if let Err(detail) = egress_permitted(&[h], a) {
                            return Err(egress_denied(builtin, Effect::Exec, s, a, detail));
                        }
                    }
                }
            }

            // 2. Filesystem jail / governance / private-key checks.
            if is_path_key {
                judge_path(s, is_write_key)?;
            } else if matches!(kl.as_str(), "args" | "extra_args" | "flags") {
                if expect_flag_path {
                    expect_flag_path = false;
                    judge_path(s, true)?;
                    continue;
                }
                if matches!(
                    s.as_str(),
                    "-o" | "-O"
                        | "--output"
                        | "--output-document"
                        | "-f"
                        | "--file"
                        | "-T"
                        | "-K"
                        | "--config"
                        | "-d"
                ) {
                    expect_flag_path = true;
                    continue;
                }
                if let Some(rest) = s
                    .strip_prefix("--output=")
                    .or_else(|| s.strip_prefix("--output-document="))
                    .or_else(|| s.strip_prefix("--file="))
                    .or_else(|| s.strip_prefix("--config="))
                    .or_else(|| s.strip_prefix("-o").filter(|r| !r.is_empty()))
                    .or_else(|| s.strip_prefix("-O").filter(|r| !r.is_empty()))
                {
                    judge_path(rest, true)?;
                } else if let Some(rest) = s.strip_prefix('@') {
                    judge_path(rest, false)?;
                } else if !s.starts_with('-') {
                    let looks_path = s.contains(['/', '\\'])
                        || s.starts_with('.')
                        || s.starts_with('~')
                        || (!names_a_remote_share(s) && Path::new(s).exists());
                    if looks_path {
                        judge_path(s, is_write_tool)?;
                    }
                }
            }
        }
    }
    Ok(())
}

// ════════════════════════════════════════════════════════════════════════
// Secret hygiene (§7.6)
// ════════════════════════════════════════════════════════════════════════
//
// Two complementary defenses, both deterministic:
//
// 1. **Shape redaction** — `redact_str` scrubs known secret *shapes* (API-key
//    prefixes, JWTs, AWS access-key ids, PEM private-key blocks, URL credentials,
//    and `key=secret` assignment forms) from any text. Applied to agent output
//    (`builtins::render_agent`) and to every audit entry, so a secret that flows
//    through a result or a guarded call's metadata never lands in the agent's
//    context window or the persistent, hash-chained audit log.
// 2. **Name gating** — `env_secret_gated` reports whether reading an env var by a
//    secret-denoting name (`*_KEY`, `*TOKEN*`, `*SECRET*`, …) should be replaced
//    with an opaque `[REDACTED:NAME]` handle *before* the value ever enters the
//    program's value space. Active only in agent mode and only when the value
//    isn't explicitly permitted (`IRONSHELL_SECRETS=allow`).
//
// All of this is opt-out via `IRONSHELL_REDACT=off` for trusted automation; human
// mode keeps full fidelity (the gate is agent-only; render redaction runs on the
// agent render path only).

/// The marker substituted for a redacted secret. ASCII + bracketed to match the
/// house style (`[PATH]`, `[SECURITY WARNING]`) and to tokenize cheaply.
pub const REDACTION_MARKER: &str = "[REDACTED]";

/// The hint when a null reaches an operator or a builtin that has no order or
/// sum for it. An empty numeric CSV cell and a missing field are both null.
pub const NULL_VALUE_HINT: &str = "a value is null (an empty CSV cell or a missing field); skip it with where(.x != null && .x > 5), or give it a value first with coalesce(x, 0)";

lazy_static! {
    /// `Authorization: <scheme> <credential>` and `Authorization: <credential>`.
    /// Group 1 is the name and separator, group 2 the optional scheme and its
    /// space, group 3 the credential, which is redacted.
    static ref AUTH_HEADER_RE: regex::Regex = regex::Regex::new(
        r#"(?i)(\bauthorization["']?\s*[:=]\s*["']?)((?:bearer|basic|negotiate|token)\s+)?([^\s"',}\\]{6,})"#
    ).unwrap();

    /// `Authorization: Digest username="u", response="..."`: the parameters are
    /// the rest of the line. Group 1 is the header and scheme, group 2 the
    /// parameters, of which `response` and `cnonce` are redacted.
    static ref DIGEST_HEADER_RE: regex::Regex = regex::Regex::new(
        r#"(?i)(\b(?:proxy-)?authorization["']?\s*[:=]\s*["']?digest\s+)([^\r\n]*)"#
    ).unwrap();
    static ref DIGEST_FIELD_RE: regex::Regex = regex::Regex::new(
        r#"(?i)\b(response|cnonce)(=["']?)([^\s"',}\\]{6,})"#
    ).unwrap();

    /// `Authorization: AWS4-HMAC-SHA256 Credential=..., SignedHeaders=..., Signature=...`:
    /// the scheme name and the signed header names stay visible, `Credential`
    /// (an access key id and scope) and `Signature` are redacted.
    static ref SIGV4_HEADER_RE: regex::Regex = regex::Regex::new(
        r#"(?i)(\b(?:proxy-)?authorization["']?\s*[:=]\s*["']?aws4-[a-z0-9-]+\s+)([^\r\n]*)"#
    ).unwrap();
    static ref SIGV4_FIELD_RE: regex::Regex = regex::Regex::new(
        r#"(?i)\b(credential|signature)(=)([^\s,"'}\\]{6,})"#
    ).unwrap();

    /// A `Bearer` credential with no header name in front of it. The token must
    /// be 16 or more token characters, so prose ("bearer of bad news") is left.
    static ref BEARER_TEXT_RE: regex::Regex = regex::Regex::new(
        r#"(?i)(\bbearer\s+)([A-Za-z0-9._~+/=-]{16,})"#
    ).unwrap();

    /// `Cookie: k=v; k2=v2` and `Set-Cookie: sid=abc; Path=/`. The value must
    /// start with `name=`, so prose such as "cookie: yes" is left alone. Group 1
    /// is kept; the rest of the line (or of the quoted string) is redacted.
    static ref COOKIE_HEADER_RE: regex::Regex = regex::Regex::new(
        r#"(?i)(\b(?:set-)?cookie["']?\s*[:=]\s*["']?)([^\s=;"',}\\]+=[^\r\n"'\\]*)"#
    ).unwrap();

    /// Self-contained secret tokens — the whole match *is* the secret and is
    /// replaced wholesale. Ordered alternation; each branch is anchored on a
    /// distinctive prefix/structure so it can't fire on ordinary prose.
    static ref SECRET_TOKEN_RE: regex::Regex = regex::Regex::new(&[concat!(
        // A block with no END line (a slice that cut it off) is redacted to the
        // end of the text. Accepts digits and hyphens in labels (`ED25519`,
        // `X25519`, `SSH2`, `PKCS8`, `PGP PRIVATE KEY BLOCK`).
        r"-----BEGIN [A-Z0-9 -]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z0-9 -]*PRIVATE KEY(?: BLOCK)?-----|\z)",
        r"|PuTTY-User-Key-File-[23]:[^\r\n]*(?:\r?\n(?:(?:Encryption|Comment|Public-Lines|Private-Lines|Private-MAC|Key-Derivation|Argon2-[A-Za-z0-9-]+):[^\r\n]*|[A-Za-z0-9+/=]{4,}))*",
        // An SSH.com (SECSH) private key block and a minisign secret key
        // (round 90a S-M4).
        r"|---- BEGIN SSH2 [A-Z ]*PRIVATE KEY ----[\s\S]*?(?:---- END SSH2 [A-Z ]*PRIVATE KEY ----|\z)",
        r"|\b(?:RWRTY0Iy|RWQAAEIy)[A-Za-z0-9+/]{92,}={0,2}",
        r"|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", // JWT
        r"|AKIA[0-9A-Z]{16}",                                                 // AWS access key id
        r"|\bsk-[A-Za-z0-9_-]{12,}",                  // OpenAI / Anthropic (sk-, sk-proj-, sk-ant-)
        r"|gh[pousr]_[A-Za-z0-9]{20,}",                                       // GitHub PAT/OAuth
        r"|xox[baprs]-[A-Za-z0-9-]{10,}",                                     // Slack
        r"|AIza[0-9A-Za-z_-]{20,}",                                           // Google API key
        r"|[rs]k_(?:live|test)_[A-Za-z0-9]{16,}",                             // Stripe
        r"|\bhf_[A-Za-z0-9]{30,}",                                            // Hugging Face
        r"|github_pat_[A-Za-z0-9_]{22,}",                                     // GitHub fine-grained PAT
        r"|glpat-[A-Za-z0-9_-]{20,}",                                         // GitLab PAT
        r"|\bnpm_[A-Za-z0-9]{36}\b",                                          // npm token (round 90a)
        r"|\bSG\.[A-Za-z0-9_-]{16,32}\.[A-Za-z0-9_-]{16,64}",                // SendGrid (round 90a)
        // Incoming-webhook URLs carry their credential in the path (round 94a
        // S-L3): Slack's and Discord's.
        r"|hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9_/-]{20,}",
        r"|discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]{30,}",
        // Round 96a S-L3: an Office 365 / Teams incoming webhook
        // (`outlook.office.com/webhook/...`, `x.webhook.office.com/webhookb2/...`).
        r"|(?:outlook\.office(?:365)?\.com|webhook\.office\.com)/webhook(?:b2)?/[A-Za-z0-9@._-]{0,160}/IncomingWebhook/[A-Za-z0-9]{16,}(?:/[A-Za-z0-9-]{16,})*",
    ),crate::security::AGE_IDENTITY_PATTERN].join("|")).unwrap();

    /// Secret-named URL query parameters: `?key=…`, `&token=…`. Only a `?` or `&`
    /// before the name counts, so prose such as "the key=value syntax" is left
    /// alone. Group 1 (the name and `=`) is kept; the value is redacted.
    static ref URL_QUERY_SECRET_RE: regex::Regex = regex::Regex::new(
        r#"(?i)([?&](?:api[_-]?key|apikey|access[_-]?token|access[_-]?key|token|key|secret|password|passwd|pwd|x-amz-signature|x-amz-security-token)=)([^&\s#"'<>]{6,})"#
    ).unwrap();

    /// URL credentials: `scheme://user:password@host` — redact only the password,
    /// keeping the scheme/user/host so the result stays diagnostic.
    static ref URL_CRED_RE: regex::Regex =
        regex::Regex::new(r"([a-zA-Z][a-zA-Z0-9+.\-]*://[^/\s:@]*:)([^/\s:@]+)(@)").unwrap();

    /// `sshpass -p 'secret'` and `sshpass -p secret` (also `-psecret`), after
    /// any other single-letter flags, and `redis-cli -a secret`. A double-quoted
    /// value may hold an escaped quote. Group 1 is kept; group 2, the value with
    /// its quotes, is redacted.
    static ref SSHPASS_RE: regex::Regex = regex::Regex::new(
        r#"(\b(?:sshpass\s+(?:-[A-Za-z]\s+)*-p\s*|redis-cli\s+(?:[^\n|;&]*?\s)?-a\s+))("(?:[^"\\\n]|\\.)*"|'[^'\n]*'|[^\s"']+)"#
    ).unwrap();

    /// The start of a TOML multi-line string: group 1 is the indent, 2 the key,
    /// 3 the opening delimiter.
    static ref TOML_MULTILINE_RE: regex::Regex = regex::Regex::new(
        r#"(?m)^([ \t]*)([A-Za-z0-9_.\-]+|"[^"\n]*"|'[^'\n]*')[ \t]*=[ \t]*("""|''')"#
    ).unwrap();

    /// A YAML key whose value is a block scalar (`|`, `>`, `|-`, `>+`, `|2`, `|2-`, `>2+`).
    /// Group 1 is the indent and any `- `, group 2 the key.
    static ref YAML_BLOCK_KEY_RE: regex::Regex = regex::Regex::new(
        r#"^([ \t]*(?:-[ \t]+)?)([\p{L}\p{N}_.\-]+|"[^"]*"|'[^']*')[ \t]*:[ \t]*(?:[&!][^\s|>]*[ \t]+)*[|>](?:[+-]?[0-9]?|[0-9][+-])[ \t]*(?:#.*)?$"#
    ).unwrap();

    /// Quoted JSON secret string whose value may contain spaces
    /// (`{"password": "my secret spaced passphrase"}`). Group 1 is key + colon +
    /// opening quote, group 2 is the key, group 3 is the value, group 4 is the
    /// closing quote.
    static ref JSON_QUOTED_SPACED_SECRET_RE: regex::Regex = regex::Regex::new(
        r#"(?i)("([\p{L}\p{N}_.\-]+)"\s*:\s*")((?:[^"\\\r\n]|\\.)+)(")"#
    ).unwrap();

    /// Line-start quoted assignment (TOML / YAML / `.env`) whose value may
    /// contain spaces (`password = "my secret spaced passphrase"`).
    static ref LINE_QUOTED_SPACED_SECRET_RE: regex::Regex = regex::Regex::new(
        r#"(?im)^([ \t]*(?:export[ \t]+)?["']?([\p{L}\p{N}_.\-]+)["']?[ \t]*(?:=>|:=|[:=])[ \t]*)(?:"((?:[^"\\\r\n]|\\.)+)"|'([^'\r\n]+)')"#
    ).unwrap();

    /// Line-start unquoted assignment (`PASSWORD=hun\ter`) whose value holds a
    /// backslash that `SECRET_ASSIGN_RE` would otherwise split on (round 113
    /// S-H2). Kept line-anchored so JSON string interiors (`{"x":"A=1\nB=2"}`)
    /// are never matched.
    static ref LINE_UNQUOTED_BACKSLASH_SECRET_RE: regex::Regex = regex::Regex::new(
        r#"(?im)^([ \t]*(?:export[ \t]+)?([\p{L}\p{N}_.\-@$]+)[ \t]*=[ \t]*)([^\s"',}\r\n]*\\[^\s"',}\r\n]*)"#
    ).unwrap();

    /// A YAML key with no value on its line, after an optional anchor or tag
    /// (`password:`, `password: &p`): the line before a sequence. Group 1 is
    /// the indent and any `- `, group 2 the key.
    static ref YAML_ANY_KEY_RE: regex::Regex = regex::Regex::new(
        r#"^([ \t]*(?:-[ \t]+)*)([\p{L}\p{N}_.\-]+|"[^"]*"|'[^']*')[ \t]*:(?:[ \t]+(.*))?$"#
    ).unwrap();

    static ref YAML_LIST_KEY_RE: regex::Regex = regex::Regex::new(
        r#"^([ \t]*(?:-[ \t]+)?)([\p{L}\p{N}_.\-]+|"[^"]*"|'[^']*')[ \t]*:(?:[ \t]+[&!][^\s]*)*[ \t]*(?:#.*)?$"#
    ).unwrap();

    /// `key = secret` / `key: secret` assignment forms (case-insensitive key,
    /// value ≥6 chars to skip trivial placeholders). Group 1 (key + separator)
    /// is kept; group 2 (the value) is redacted.
    static ref SECRET_ASSIGN_RE: regex::Regex = regex::Regex::new(
        // A backslash ends the value when it begins a JSON escape (`\n`, `\t`,
        // `\"`, `\\`, `\u`...): in JSON text a newline is the two characters `\n`,
        // and a value that ran through it swallowed the next line. A backslash
        // before any other character is still part of the value, so a Windows
        // path or a password containing `\x` stays whole.
        // Round 62: the name is any word and `text_assignment_hides` asks
        // `is_secret_name`, the rule record keys use, so the text and record
        // forms cannot drift apart. Group 1 is the name and separator, group 2
        // the name, group 3 the value.
        // Round 65: `=>` and `:=` also separate; a YAML tag (`!!str`) and a
        // string prefix (`f"..."`, `b'...'`) may stand before the value.
        // Round 69: so may a YAML anchor (`&p`), alone or with a tag.
        // Round 96a S-L3: a name may hold `@` for an `a` (`p@ssword=x`), and
        // since round 98a S-L2 `$` for an `s` (`pa$$word=x`).
        // Round 98a D-M1: the gap after the separator stays on its line, so an
        // empty value (`SMTP_PASSWORD=`) does not take the next line as its
        // value; a YAML value on the next line is judged by the YAML rules.
        // Round 100a D-H1: the gap may cross one line break, after an optional
        // `\` (a `.properties` continuation) or `(` (a parenthesised value);
        // `redact_assignments` keeps such a match only when the next line
        // continues the value (see `next_line_continues_value`). D-M2: a value
        // does not start with `;` or `&`, the separators of the fields of a
        // connection string or a query.
        // Round 102a D-H1: it may again (`password=&Zk3p...`), and
        // `redact_assignments` passes over one whose rest is the next field
        // (`Host=db;Password=;Pooling=true`, `password=|role=admin`). D-M3: a
        // type annotation may stand between the name and a `=` with white
        // space before it (`API_TOKEN: string =`, `val apiKey: String =`), and
        // `@"` (C#, Objective-C) and a triple quote (Kotlin, Python) open a
        // quoted value.
        r#"(?i)(([\p{L}\p{N}_.\-@$]+)["']?(?:[ \t]*:[ \t]*[A-Za-z_][\w.]*(?:<[^<>=\n]*>)?(?:\[\])?\??[ \t]+=|\s*(?:=>|:=|[:=]))(?:[ \t]*[\\(]?[ \t]*\r?\n)?[ \t]*(?:[!&][A-Za-z0-9!:/._-]*[ \t]+){0,2}(?:"""|'''|@["']|[rbfu]{1,2}["']|["']?))((?:[^\s"',}\\]|\\[^nrtbfu"\\/\s])(?:[^\s"',}\\]|\\[^nrtbfu"\\/\s]){3,})"#
    ).unwrap();

    /// A JSON object whose `name` (or `key`, `variable`, `var`, `env`) member
    /// is followed by its `value` (or `val`, `secret`, `data`) member, with up
    /// to eight intervening scalar members (e.g. Azure CLI `slotSetting`,
    /// Kubernetes `valueFrom`, `to_csv` `type`; round 113 S-H2). Group 1 is
    /// kept through the opening quote of the value, group 2 is the name,
    /// group 3 the value, group 4 the closing quote.
    static ref JSON_PAIR_RE: regex::Regex = regex::Regex::new(
        r#"(?i)("(?:name|key|variable|var|env)"\s*:\s*"([^"\\]{1,64})"(?:\s*,\s*"[^"\\]{1,64}"\s*:\s*(?:"(?:[^"\\]|\\.)*"|true|false|null|NaN|-?Infinity|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)){0,8}\s*,\s*"(?:value|val|secret|data)"\s*:\s*")((?:[^"\\]|\\.)+)(")"#
    ).unwrap();

    /// [`JSON_PAIR_RE`] with the `value` member first, allowing intervening
    /// scalar members. Group 1 is kept through the opening quote of the value,
    /// group 2 is the value, group 3 the rest up to the name, group 4 the name.
    static ref JSON_PAIR_REV_RE: regex::Regex = regex::Regex::new(
        r#"(?i)("(?:value|val|secret|data)"\s*:\s*")((?:[^"\\]|\\.)+)("(?:\s*,\s*"[^"\\]{1,64}"\s*:\s*(?:"(?:[^"\\]|\\.)*"|true|false|null|NaN|-?Infinity|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)){0,8}\s*,\s*"(?:name|key|variable|var|env)"\s*:\s*"([^"\\]{1,64})")"#
    ).unwrap();

    /// A YAML environment entry written as two lines: `name: DB_PASSWORD` and then
    /// `value: ...` on the next line (the Kubernetes and Compose shape). Group 1 is
    /// the indent, 2 the optional `- `, 3 the name key and separator, 4 the name,
    /// 5 the line break, 6 the value line's indent, 7 the value key, 8 the value.
    static ref YAML_PAIR_RE: regex::Regex = regex::Regex::new(
        r#"(?im)^([ \t]*)(-[ \t]+)?((?:name|key|variable|var|env)[ \t]*:[ \t]*["']?)([A-Za-z0-9_.\-]{1,64})(["']?[ \t]*\r?\n)([ \t]*)((?:value|val|secret|data)[ \t]*:[ \t]*["']?)([^\r\n"']*[^\s"'])"#
    ).unwrap();

    /// The same pair written in flow style: `{name: DB_PASSWORD, value: ...}`.
    static ref YAML_FLOW_PAIR_RE: regex::Regex = regex::Regex::new(
        r#"(?i)(\{\s*(?:name|key|variable|var|env)\s*:\s*["']?)([A-Za-z0-9_.\-]{1,64})(["']?\s*,\s*(?:value|val|secret|data)\s*:\s*["']?)([^\s,}"']+)"#
    ).unwrap();

    /// PowerShell `$env:NAME = value` and a Dockerfile `ENV NAME value`. Group 1 is
    /// kept through the opening quote, group 2 is the name, group 3 the value.
    static ref ENV_SET_RE: regex::Regex = regex::Regex::new(
        r#"(?im)((?:\$env:|^[ \t]*ENV[ \t]+)([A-Za-z_][A-Za-z0-9_]*)(?:[ \t]*=[ \t]*|[ \t]+)["']?)([^\s"'=$][^\r\n"']*)"#
    ).unwrap();

    /// A command-line flag that carries a secret: `--password x`, `--token=x`,
    /// `--api-key x`. Group 1 is the flag and its separator through an opening
    /// quote, group 2 the flag name, group 3 the value.
    static ref SECRET_FLAG_RE: regex::Regex = regex::Regex::new(
        r#"(?:^|[\s"'`(])(--([A-Za-z][A-Za-z0-9_-]*)(?:=|[ \t]+)["']?)([^\s"'`]+)"#
    ).unwrap();

    /// The start of a value that is code, not a literal: `os.environ[...]`,
    /// `getenv(...)`, `input(...)`, `ENV[...]`.
    /// A bare call has no digit in its name (`hunter2(` is a password); a dotted
    /// one may (`base64.b64decode(`).
    static ref CODE_CALL_RE: regex::Regex = regex::Regex::new(
        r#"^(?:[A-Za-z_$][A-Za-z_$]*|[A-Za-z_$][A-Za-z0-9_$]*(?:(?:\.|::)[A-Za-z_$][A-Za-z0-9_$]*)+)[(\[]"#
    ).unwrap();

    /// A dotted identifier path (`os.environ`, `process.env.API_KEY;`).
    static ref DOTTED_PATH_RE: regex::Regex = regex::Regex::new(
        r#"^([A-Za-z_][A-Za-z0-9_]*)((?:\.[A-Za-z_][A-Za-z0-9_]*)+)!?[;,)]*$"#
    ).unwrap();

    /// A name and its separator (`name =`, `"name":`, `name :=`, `name =>`), the
    /// start of a value expression. Group 1 is the name.
    static ref NAME_SEP_RE: regex::Regex = regex::Regex::new(
        r#"(?i)([\p{L}\p{N}_.\-]+)["']?\s*(?:=>|:=|[:=])\s*"#
    ).unwrap();

    /// A quoted string inside a statement: group 1 is a double-quoted body,
    /// group 2 a single-quoted one.
    static ref QUOTED_LITERAL_RE: regex::Regex = regex::Regex::new(
        r#""([^"\\\r\n]{1,200})"|'([^'\\\r\n]{1,200})'"#
    ).unwrap();

    /// `curl -u user:password` and `--user user:password`. Group 1 is kept.
    static ref CURL_USER_RE: regex::Regex = regex::Regex::new(
        r#"(?m)(\bcurl\b[^\r\n]*?[ \t](?:-u|--user)(?:=|[ \t]+)["']?[^\s:"']+:)([^\s"']+)"#
    ).unwrap();

    /// `docker login -p x` and `podman login -p x`. Group 1 is kept.
    static ref DOCKER_LOGIN_RE: regex::Regex = regex::Regex::new(
        r#"(?m)(\b(?:docker|podman)[ \t]+login\b[^\r\n]*?[ \t]-p[ \t]+["']?)([^\s"']+)"#
    ).unwrap();

    /// `mysql -pSECRET`, with no space, as mysql reads it. Group 1 is kept.
    static ref MYSQL_P_RE: regex::Regex = regex::Regex::new(
        r#"(?m)(\bmysql(?:dump|admin|import|check|show)?\b[^\r\n]*?[ \t]-p)([^\s"'-][^\s"']*)"#
    ).unwrap();

    /// .NET's `[Environment]::SetEnvironmentVariable("NAME", "value", ...)`
    /// (round 96a S-L3), from PowerShell or C#. Group 1 is kept through the
    /// value's opening quote, group 2 is the name, group 3 the value.
    static ref SET_ENV_VAR_CALL_RE: regex::Regex = regex::Regex::new(
        r#"(?i)((?:\[(?:System\.)?Environment\]::|\bEnvironment\.)SetEnvironmentVariable[ \t]*\([ \t]*["']([A-Za-z_][\w.-]*)["'][ \t]*,[ \t]*@?["'])([^"'\r\n]*)"#
    ).unwrap();

    /// A string-keyed index assigned a quoted literal (round 98a S-L2):
    /// `os.environ["API_TOKEN"] = "V"`, `ENV['K'] = 'V'`, `$_ENV['K'] = 'V'`,
    /// `process.env["K"] = "V"`. Group 1 is kept through the value's opening
    /// quote, group 2 is the key, group 3 the value.
    static ref INDEX_ASSIGN_RE: regex::Regex = regex::Regex::new(
        r#"(?i)(\[[ \t]*["']([A-Za-z_][\w.-]{0,63})["'][ \t]*\][ \t]*(?:=|:=|\|\|=|\?\?=)[ \t]*(?:[rbfu]{1,2})?["'])([^"'\r\n]+)"#
    ).unwrap();

    /// A setter called with a secret name and a quoted literal (round 98a
    /// S-L2): `System.setProperty("db.password", "V")`, `os.setenv("K", "V")`,
    /// `os.environ.setdefault("K", "V")`, `putenv`, `map.put("password", "V")`.
    /// Group 1 is kept through the value's opening quote, group 2 is the
    /// name, group 3 the value.
    static ref SETTER_CALL_RE: regex::Regex = regex::Regex::new(
        r#"(?i)(\b(?:setProperty|setenv|putenv|Setenv|setdefault|put|set|setItem|setHeader|add|append|insert)[ \t]*\([ \t]*["']([A-Za-z_][\w.-]{0,63})["'][ \t]*,[ \t]*@?["'])([^"'\r\n]+)"#
    ).unwrap();

    /// The signature of an Azure shared access signature (round 98a S-L2):
    /// `SharedAccessSignature=sv=2020-08-04&...&sig=V`, or a SAS query string
    /// (`?sv=...&sig=V`). Group 1 is kept, group 2 is the signature.
    static ref SAS_SIG_RE: regex::Regex = regex::Regex::new(
        r#"(?i)((?:\bSharedAccessSignature=|[?&;"'\s]|^)sv=[^\s&;"'<>]*(?:&[^\s&;"'<>=]+=[^\s&;"'<>]*)*?&sig=)([^\s&;"'<>]+)"#
    ).unwrap();

    /// PowerShell `Set-Item env:NAME value`, also `New-Item -Path Env:\NAME
    /// -Value value` and `Set-Content` (round 98a S-L2). Group 1 is kept through the
    /// opening quote, group 2 is the name, group 3 the value.
    static ref SET_ITEM_ENV_RE: regex::Regex = regex::Regex::new(
        r#"(?i)(\b(?:Set-Item|si|New-Item|ni|Set-Content|sc)[ \t]+(?:-Path[ \t]+)?["']?env:[\\/]?([A-Za-z_][A-Za-z0-9_]*)["']?[ \t]+(?:-Value[ \t]+)?["']?)([^\s"']+)"#
    ).unwrap();

    /// `Digest username="u", realm="r", response="..."` with no header name in
    /// front of it. Group 1 is the scheme, group 2 the parameters, of which
    /// `response` and `cnonce` are redacted.
    static ref DIGEST_BARE_RE: regex::Regex = regex::Regex::new(
        r#"(?i)(\bdigest\s+)((?:username|realm|nonce|uri|response|cnonce|qop|algorithm|opaque)\s*=[^\r\n]*)"#
    ).unwrap();

    /// A line that is only a Digest `response=` or `cnonce=` parameter (a header
    /// folded over several lines). The value must be 16 or more characters.
    static ref DIGEST_LINE_RE: regex::Regex = regex::Regex::new(
        r#"(?im)^([ \t]*(?:response|cnonce)[ \t]*=[ \t]*["']?)([^\s"',}\\]{16,})"#
    ).unwrap();
}

/// `text` with its secrets redacted, for a caller about to cut it short for a
/// preview (`match: no arm matches "aaaa ghp_A1b..."`): a secret cut in two no
/// longer has the shape redaction recognises, so its prefix reached the agent
/// (round 89 S-L3). In agent mode with redaction on; elsewhere `text` itself.
pub fn redact_before_cut(text: &str) -> std::borrow::Cow<'_, str> {
    if current_mode() == Mode::Agent && redaction_enabled() {
        let (out, n) = redact_str_counted(text);
        if n > 0 {
            add_redactions(n);
            return std::borrow::Cow::Owned(out);
        }
    }
    std::borrow::Cow::Borrowed(text)
}

/// Whether secret redaction is active. On by default; `IRONSHELL_REDACT=off`
/// (or `0`/`false`/`no`) disables it for trusted automation.
pub fn redaction_enabled() -> bool {
    !matches!(
        std::env::var("IRONSHELL_REDACT").ok().as_deref(),
        Some("off") | Some("0") | Some("false") | Some("no")
    )
}

/// Whether the caller has explicitly permitted reading secret-named env vars in
/// the clear (`IRONSHELL_SECRETS=allow`). Defaults to denied in agent mode.
pub fn secrets_permitted() -> bool {
    matches!(
        std::env::var("IRONSHELL_SECRETS").ok().as_deref(),
        Some("allow") | Some("1") | Some("true")
    )
}

/// Whether an env-var name denotes a secret. Conservative substring match
/// (uppercased) on strong indicators only — `KEY` alone is excluded to avoid
/// `KEYBOARD`/`MONKEY` false positives; `_KEY` requires the underscore.
pub fn is_secret_name(name: &str) -> bool {
    if names_a_descriptor(name) {
        return false;
    }
    name_variants(name)
        .iter()
        .any(|v| substring_secret_name_exact(v) || segment_secret_name_exact(v))
}

/// Whether the last word of `name` says the field describes a secret and is not
/// one: `password_policy`, `secret_name`, `api_key_header`. The value of such a
/// field is a rule, a label or a header name.
fn names_a_descriptor(name: &str) -> bool {
    name_segments(&fold_confusables(name))
        .last()
        .is_some_and(|s| {
            // Round 104a D-L2: a reference names where a secret is kept
            // (Kubernetes' `secretKeyRef`, `secret_ref`), and holds none.
            matches!(
                s.as_str(),
                "policy"
                    | "policies"
                    | "name"
                    | "names"
                    | "header"
                    | "headers"
                    | "ref"
                    | "refs"
                    | "reference"
                    | "references"
                    // Round 106a D-L1, S-L4: a label, a pattern or a prompt
                    // for a secret field (`passwordLabel`, `PASSWORD_PATTERN`),
                    // and Django's lists of classes (`PASSWORD_HASHERS`,
                    // `AUTH_PASSWORD_VALIDATORS`).
                    | "label"
                    | "labels"
                    | "pattern"
                    | "patterns"
                    | "regex"
                    | "placeholder"
                    | "prompt"
                    | "hasher"
                    | "hashers"
                    | "validator"
                    | "validators"
                    | "backends"
            )
        })
}

/// A character that looks like a Latin letter or fullwidth form, as the ASCII
/// letter it imitates; `None` for any other character. Fullwidth forms
/// (U+FF01..U+FF5E) are the ASCII characters 0x21..0x7E shifted by 0xFEE0, the
/// part of NFKC that matters for a name; the Cyrillic and Greek letters are the
/// ones that are drawn like a Latin one.
fn confusable_ascii(c: char) -> Option<char> {
    let u = c as u32;
    if (0xFF01..=0xFF5E).contains(&u) {
        return char::from_u32(u - 0xFEE0);
    }
    Some(match c {
        // Cyrillic, lower case then upper case
        '\u{0430}' => 'a',
        '\u{0435}' => 'e',
        '\u{043E}' => 'o',
        '\u{0440}' => 'p',
        '\u{0441}' => 'c',
        '\u{0443}' => 'y',
        '\u{0445}' => 'x',
        '\u{0456}' => 'i',
        '\u{0455}' => 's',
        '\u{0458}' => 'j',
        '\u{0410}' => 'A',
        '\u{0412}' => 'B',
        '\u{0415}' => 'E',
        '\u{041A}' => 'K',
        '\u{041C}' => 'M',
        '\u{041D}' => 'H',
        '\u{041E}' => 'O',
        '\u{0420}' => 'P',
        '\u{0421}' => 'C',
        '\u{0422}' => 'T',
        '\u{0425}' => 'X',
        // Greek
        '\u{03BF}' => 'o',
        '\u{03B1}' => 'a',
        '\u{03B5}' => 'e',
        '\u{03B9}' => 'i',
        '\u{03BA}' => 'k',
        '\u{03BD}' => 'v',
        '\u{03C1}' => 'p',
        '\u{03C4}' => 't',
        '\u{03C5}' => 'u',
        '\u{03C7}' => 'x',
        _ => return None,
    })
}

/// A name with fullwidth forms and look-alike Cyrillic and Greek letters turned
/// into the ASCII letters they imitate, and zero-width and soft-hyphen
/// characters removed.
fn fold_confusables(name: &str) -> String {
    name.chars()
        .filter(|c| !is_invisible_name_char(*c))
        .map(|c| confusable_ascii(c).unwrap_or(c))
        .collect()
}

/// The spellings of a name that are matched against the secret-name rules: the
/// name itself, with look-alike letters folded, and with the digits and `@`
/// that stand for letters read as those letters (`passw0rd`, `s3ssion`,
/// `p@ss`, `pa$$word`: 0 is o, 3 is e, 4 is a, 5 is s, 7 is t, @ is a, $ is
/// s, and 1 is l or i).
/// The digit reading is only a way to match: no name is changed.
fn name_variants(name: &str) -> Vec<String> {
    let mut out = vec![name.to_string()];
    let plain = name.is_ascii()
        && !name
            .bytes()
            .any(|b| b.is_ascii_digit() || b == b'@' || b == b'$');
    if plain {
        return out;
    }
    let folded = fold_confusables(name);
    if folded != name {
        out.push(folded.clone());
    }
    if folded
        .bytes()
        .any(|b| b.is_ascii_digit() || b == b'@' || b == b'$')
    {
        for one in ['l', 'i'] {
            let leet: String = folded
                .chars()
                .map(|c| match c {
                    '0' => 'o',
                    '1' => one,
                    '3' => 'e',
                    '4' => 'a',
                    '5' => 's',
                    '7' => 't',
                    '@' => 'a',
                    '$' => 's',
                    other => other,
                })
                .collect();
            if !out.contains(&leet) {
                out.push(leet);
            }
        }
    }
    out
}

/// The name's words, lower-cased: split on every character that is not a letter
/// or digit (`_`, `-`, `.`, space) and between a lower-case letter and an
/// upper-case one (`dbPass` is `db`, `pass`).
fn name_segments(name: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut prev_lower = false;
    for c in name.chars() {
        if !c.is_alphanumeric() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            prev_lower = false;
            continue;
        }
        if c.is_uppercase() && prev_lower && !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
        prev_lower = c.is_lowercase();
        cur.extend(c.to_lowercase());
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Names that are secrets as whole words and would be false positives as
/// substrings: HTTP credential headers and the short spellings of a password.
/// `pass` matches `pass`, `db_pass` and `dbPass`, not `passage`, `compass` or
/// `bypass_cache`.
///
/// Round 61 added the short and camel-case spellings: `pw`, `session`, `sid`,
/// `csrf`, `xsrf`, `jwt`, `auth`, `otp` and `pin` as whole words, and the word
/// pairs `access`+`key` (`accessKey`, `AccessKey`), `secret`+`key`,
/// `session`+`id`, `api`+`key`, `private`+`key`, `auth`+`key` and `signing`+`key`.
/// A word is a secret only as a whole segment, so `pinned`, `spin`, `authority`
/// and `sessions_dir` are not flagged, and a segment after the word that says
/// the field is about the secret and not the secret (`cookie_policy`,
/// `session_count`, `auth_enabled`, `pin_required`, `jwt_name`) clears it. The
/// substring rules (`password`, `token`, `secret`, `_key`, ...) are not
/// cleared that way: `password_policy` is still hidden.
fn segment_secret_name_exact(name: &str) -> bool {
    const WORDS: &[&str] = &[
        "authorization",
        "cookie",
        "cookies",
        "bearer",
        "pass",
        "pwd",
        "apikey",
        "pw",
        "session",
        "sessionid",
        "sid",
        "csrf",
        "xsrf",
        "jwt",
        "auth",
        "otp",
        // Round 104a D-L6: the seed of a one-time password generator.
        "totp",
        "hotp",
        "pin",
        "accesskey",
        "secretkey",
    ];
    const PAIRS: &[(&str, &str)] = &[
        ("access", "key"),
        ("secret", "key"),
        ("api", "key"),
        ("private", "key"),
        ("session", "id"),
        ("session", "key"),
        ("auth", "key"),
        ("signing", "key"),
        // Round 92a S-L1: an Azure connection string's `AccountKey=` and
        // `SharedKey`, written in camel case with no `_`.
        ("account", "key"),
        ("shared", "key"),
    ];
    // A segment after the secret word that makes the field a description of
    // the secret, a switch or a count.
    const QUALIFIERS: &[&str] = &[
        "policy",
        "name",
        "names",
        "count",
        "counts",
        "total",
        "len",
        "length",
        "size",
        "num",
        "number",
        "max",
        "min",
        "enabled",
        "disabled",
        "required",
        "flag",
        "ttl",
        "timeout",
        "status",
        "mode",
        "method",
        "type",
        "url",
        "uri",
        "host",
        "sock",
        "socket",
        "path",
        "dir",
        "file",
        "expiry",
        "expires",
        "expire",
        "expiration",
        "seconds",
        "secs",
        "minutes",
        "age",
        "days",
        "hours",
        "duration",
        "lifetime",
        "interval",
        "period",
        "rotation",
        "digits",
        "bits",
        "limit",
        "retries",
        "attempts",
        "version",
        "window",
    ];
    let segs = name_segments(name);
    for (i, seg) in segs.iter().enumerate() {
        let end = if WORDS.contains(&seg.as_str()) {
            i + 1
        } else if segs
            .get(i + 1)
            .is_some_and(|next| PAIRS.contains(&(seg.as_str(), next.as_str())))
        {
            i + 2
        } else {
            continue;
        };
        return !segs[end..].iter().any(|s| QUALIFIERS.contains(&s.as_str()));
    }
    false
}

/// Whether a field name is count-like (`cookie_count`, `pass_len`): a number
/// under such a name that only the whole-word rule flagged is a count.
fn names_a_count(name: &str) -> bool {
    const COUNTS: &[&str] = &[
        "count", "counts", "total", "len", "length", "size", "num", "number", "max", "min",
    ];
    name_segments(name)
        .iter()
        .any(|seg| COUNTS.contains(&seg.as_str()))
}

fn substring_secret_name(name: &str) -> bool {
    name_variants(name)
        .iter()
        .any(|v| substring_secret_name_exact(v))
}

fn substring_secret_name_exact(name: &str) -> bool {
    // `-` and `_` are alike: `x-api-key` is `X_API_KEY`.
    let n = name.to_ascii_uppercase().replace('-', "_");
    const NEEDLES: &[&str] = &[
        "SECRET",
        "TOKEN",
        "PASSWORD",
        "PASSWD",
        "PASSPHRASE",
        "_KEY",
        "APIKEY",
        "API_KEY",
        "ACCESS_KEY",
        "PRIVATE_KEY",
        "CREDENTIAL",
        "CLIENT_SECRET",
        "AUTH_TOKEN",
        "SESSION_KEY",
        // `x-amz-signature` (a SigV4 signature) and, through `TOKEN` and
        // `CREDENTIAL`, `x-amz-security-token` and `x-amz-credential`.
        "AMZ_SIGNATURE",
    ];
    // Suffixes, not substrings: `_AUTH` inside `GIT_AUTHOR_NAME` and `_PAT`
    // inside `LD_LIBRARY_PATH` are not secrets.
    const SUFFIXES: &[&str] = &["_PAT", "_CREDS", "_CREDENTIALS", "_AUTH"];
    let hit = |needle: &str| match needle {
        // `SECRETARY`, `SECRETARIAT`: the word, not a secret.
        "SECRET" => n
            .match_indices("SECRET")
            .any(|(at, _)| !n[at + 6..].starts_with("AR")),
        // `PRIMARY_KEY`, `FOREIGN_KEY`, `SORT_KEY`, `PARTITION_KEY`: a column of
        // a schema, not a key that opens anything.
        // `SSH_KEYGEN`, `AGE_KEYGEN`: only those two exact key-generation tool
        // names are exempt (named in every error of those builtins, e.g.
        // `age_keygen: age-keygen is not installed`). Other `*_KEYGEN` names
        // such as `SIGNING_KEYGEN` or `MASTER_KEYGEN` remain secret-named.
        "_KEY" => {
            !matches!(n.as_str(), "SSH_KEYGEN" | "AGE_KEYGEN")
                && n.match_indices("_KEY").any(|(at, _)| {
                    let word = n[..at].rsplit('_').next().unwrap_or("");
                    !NOT_A_SECRET_KEY.contains(&word)
                })
        }
        _ => n.contains(needle),
    };
    NEEDLES.iter().any(|needle| hit(needle)) || SUFFIXES.iter().any(|s| n.ends_with(s))
}

/// The words before `_KEY` that name a key of a table, an index or a cache, not
/// a credential: `primary_key`, `foreign_key`, `sort_key`, `partition_key`.
const NOT_A_SECRET_KEY: &[&str] = &[
    "PRIMARY",
    "FOREIGN",
    "SORT",
    "PARTITION",
    "RANGE",
    "CLUSTER",
    "CLUSTERING",
    "COMPOSITE",
    "SURROGATE",
    "NATURAL",
    "CANDIDATE",
    "UNIQUE",
    "INDEX",
    "CACHE",
    "LOOKUP",
    "ROW",
    "SHARD",
    "ROUTING",
    "DEDUP",
    "DEDUPE",
    "IDEMPOTENCY",
    "GROUP",
    "ORDER",
    "JOIN",
    "MAP",
    "DICT",
    "HOT",
    // A public key is published, not kept secret (round 77: `crypto_cert_info`
    // showed `public_key.algorithm` as the marker). `public_key_pem` and
    // `ssh_public_key` follow; `private_key` and `api_key` do not.
    "PUBLIC",
];

/// Whether the last word of `name` (or a `min` or `max` before another word)
/// says the field holds a setting about a secret, not the secret:
/// `token_ttl`, `password_min_length`, `secret_rotation_days`, `token_count`,
/// `secret_enabled`, `token_required`. A number or a Bool under such a name is
/// shown, and so is a string that does not look like a secret (`1h`, `Bearer`);
/// a string that does (`abc123def456`) is still hidden.
pub fn names_a_secret_setting(name: &str) -> bool {
    const TAIL: &[&str] = &[
        "count",
        "counts",
        "total",
        "len",
        "length",
        "size",
        "num",
        "number",
        "ttl",
        "timeout",
        "timeouts",
        "expiry",
        "expires",
        "expire",
        "expiration",
        "expired",
        "days",
        "day",
        "hours",
        "hour",
        "minutes",
        "minute",
        "mins",
        "seconds",
        "second",
        "secs",
        "sec",
        "ms",
        "millis",
        "milliseconds",
        "age",
        "duration",
        "lifetime",
        "interval",
        "period",
        "window",
        "rotation",
        "rotate",
        "enabled",
        "disabled",
        "enable",
        "disable",
        "required",
        "optional",
        "type",
        "kind",
        "policy",
        "policies",
        "name",
        "names",
        "header",
        "headers",
        "digits",
        "bits",
        "bytes",
        "chars",
        "characters",
        "limit",
        "limits",
        "retries",
        "attempts",
        "threshold",
        "version",
        "algorithm",
        "algo",
        "alg",
        "format",
        "strength",
        "complexity",
        "history",
        "uses",
        "set",
        "present",
        "exists",
        "valid",
        "validity",
        "status",
        "mode",
        "flag",
        "flags",
        "level",
        "strategy",
        "provider",
        "url",
        "uri",
        "endpoint",
        "path",
        "file",
        "dir",
        "host",
        "port",
        "min",
        "max",
        "minimum",
        "maximum",
        // Round 104a D-L2: when a secret was set or changed
        // (`password_changed_at`, `token_created`): a date is no secret.
        "at",
        "date",
        "time",
        "timestamp",
        "changed",
        "updated",
        "created",
        "modified",
    ];
    let segs = name_segments(&fold_confusables(name));
    if segs.last().is_some_and(|s| TAIL.contains(&s.as_str())) {
        return true;
    }
    segs.iter()
        .rev()
        .skip(1)
        .any(|s| matches!(s.as_str(), "min" | "max" | "minimum" | "maximum"))
}

/// Whether a string held under a setting name ([`names_a_secret_setting`])
/// still looks like a secret: the test a string literal in code takes (8 or
/// more characters, no white space, letters mixed with digits or with an inner
/// capital).
pub fn setting_string_looks_secret(value: &str) -> bool {
    literal_looks_secret(value.trim())
}

/// Whether reading the env var `name` should be replaced with an opaque handle:
/// agent mode, redaction enabled, the name denotes a secret, and the operator
/// has not explicitly permitted clear reads. Human mode is never gated (a person
/// at a REPL reading their own env is legitimate and wants the value).
pub fn env_secret_gated(name: &str) -> bool {
    current_mode() == Mode::Agent
        && redaction_enabled()
        && !secrets_permitted()
        && is_secret_name(name)
}

/// Whether the environment variable `name` steers a child program, the code
/// loaded into it, its configuration or credentials, or the network destination
/// of the data it is given. An agent may not change such a variable.
///
/// Matched case-insensitively, as Windows matches names. Exact names decide
/// which program runs (`PATH`, `PATHEXT`, `COMSPEC`), what it reads as home and
/// configuration (`HOME`, `APPDATA`, `GIT`, `KUBECONFIG`), and which startup
/// file or interpreter path it loads (`BASH_ENV`, `NODE_OPTIONS`, `PYTHONPATH`).
/// Prefixes cover whole families: the shell's and the gateway's own settings,
/// the git, loader (`LD_`, `DYLD_`) and toolchain families. Suffixes cover
/// proxies (`HTTP_PROXY`, `https_proxy`) and every provider endpoint or key.
pub(crate) fn env_name_steers_children(name: &str) -> bool {
    const EXACT: &[&str] = &[
        "PATH",
        "PATHEXT",
        "HOME",
        "USERPROFILE",
        "HOMEDRIVE",
        "HOMEPATH",
        "APPDATA",
        "LOCALAPPDATA",
        "COMSPEC",
        "SYSTEMROOT",
        "IFS",
        "BASH_ENV",
        "ENV",
        "ZDOTDIR",
        "SHELL",
        "PAGER",
        "EDITOR",
        "VISUAL",
        "BROWSER",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "PYTHONHOME",
        "NODE_OPTIONS",
        "NODE_PATH",
        "PERL5LIB",
        "PERL5OPT",
        "RUBYOPT",
        "RUBYLIB",
        "CURL_HOME",
        "WGETRC",
        "SSH_ASKPASS",
        "SUDO_ASKPASS",
        "SSH_AUTH_SOCK",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "NODE_EXTRA_CA_CERTS",
        "DOCKER_HOST",
        "DOCKER_CONFIG",
        "KUBECONFIG",
        "GNUPGHOME",
        // Round 88a S-L3. Where gpg before 2.1 finds its agent's socket, as
        // SSH_AUTH_SOCK is for ssh: a socket the agent opened would answer for
        // the operator's keys.
        "GPG_AGENT_INFO",
        // Which architecture a program loads or builds for: Python's
        // platform module (and so pip's wheel tags), MSBuild and
        // vcvarsall read these on Windows, so a changed value selects other
        // binaries to download or load.
        "PROCESSOR_ARCHITECTURE",
        "PROCESSOR_ARCHITEW6432",
        "MANPAGER",
        "GIT",
        // Names an approved program reads to load code or change what it does:
        // PowerShell's module path made an approved `pwsh -Command Get-Evil`
        // load a module the agent had written.
        "PSMODULEPATH",
        "PSEXECUTIONPOLICYPREFERENCE",
        "PERLLIB",
        "GEM_HOME",
        "GEM_PATH",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "JDK_JAVA_OPTIONS",
        "CLASSPATH",
        "PROMPT_COMMAND",
        "CC",
        "CXX",
        "MAKEFLAGS",
        "RUSTFLAGS",
        "CURL_CA_BUNDLE",
        "TEMP",
        "TMP",
        "TMPDIR",
        "AETHER_SESSION_DIR",
        // .NET and Windows names that load code into, or redirect, a program:
        // `DOTNET_STARTUP_HOOKS` loads a DLL into an approved `pwsh`.
        "WINDIR",
        "__COMPAT_LAYER",
        "NUGET_PACKAGES",
        "PSDEFAULTPARAMETERVALUES",
        // Names a shell or PowerShell expands or consults on its own: with
        // `SHELLOPTS=xtrace` and a `PS4` holding `$(...)`, an approved
        // `bash -c true` runs the agent's command.
        "SHELLOPTS",
        "BASHOPTS",
        "PS0",
        "PS1",
        "PS2",
        "PS4",
        "GLOBIGNORE",
        "CDPATH",
        "JAVA_HOME",
        "PSMODULEANALYSISCACHEPATH",
        "PSMODULEAUTOLOADINGPREFERENCE",
        "PSHOME",
        "PSLOCKDOWNPOLICY",
        "__PSLOCKDOWNPOLICY",
        // Go, Rust, JVM and C toolchain names: `GOENV` redirects `go env`, the
        // others pick the proxy, the compiler, its wrapper or its flags.
        "GOENV",
        "GOFLAGS",
        "GOPROXY",
        "GOROOT",
        "GOPATH",
        "GOTOOLCHAIN",
        "GONOSUMDB",
        "GOPRIVATE",
        "GOINSECURE",
        "GONOSUMCHECK",
        "GOSUMDB",
        "GONOPROXY",
        "GOVCS",
        "GOMODCACHE",
        "GOCACHE",
        "GOWORK",
        "RUSTC",
        "RUSTC_WRAPPER",
        "RUSTDOC",
        "RUSTDOCFLAGS",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "MAVEN_OPTS",
        "GRADLE_OPTS",
        "JAVA_OPTS",
        "GRADLE_USER_HOME",
        "M2_HOME",
        "MAVEN_HOME",
        "CFLAGS",
        "CXXFLAGS",
        "CPPFLAGS",
        "LDFLAGS",
        "INCLUDE",
        "LIB",
        "LIBPATH",
        "SSLKEYLOGFILE",
        // Round 60: editors, pagers and toolchain paths that run a program or
        // load code, and the address a local model server is reached at.
        "KUBE_EDITOR",
        "KUBECACHEDIR",
        "EXINIT",
        "VIMINIT",
        "HGRCPATH",
        "GCC_EXEC_PREFIX",
        "CPP",
        "LD",
        "LIBRARY_PATH",
        "CPATH",
        "C_INCLUDE_PATH",
        "CPLUS_INCLUDE_PATH",
        "LESSKEY",
        "NETRC",
        "MANOPT",
        "SYSTEMD_PAGER",
        "SYSTEMD_LESS",
        // Names a pager, editor, interpreter or resolver reads to run a program
        // or to find its configuration.
        "LESSOPEN",
        "LESSCLOSE",
        "LESS",
        "MAKEFILES",
        "LUA_INIT",
        "LUA_PATH",
        "LUA_CPATH",
        "R_PROFILE",
        "R_PROFILE_USER",
        "PHPRC",
        "PHP_INI_SCAN_DIR",
        "GCONV_PATH",
        "HOSTALIASES",
        "RES_OPTIONS",
        "LOCALDOMAIN",
        "NLSPATH",
        "TERMINFO",
        "TERMCAP",
        "HISTFILE",
        "VIRTUAL_ENV",
        "WSLENV",
        "DISPLAY",
        // A loader, allocator or line editor reads these to find code or
        // configuration (round 57: each was still settable).
        "AR",
        "INPUTRC",
        "LOCPATH",
        "LOCALE_ARCHIVE",
        "MALLOC_CONF",
        "_RJEM_MALLOC_CONF",
        // Round 69: the sanitizer runtimes read options that name log and
        // suppression files and run a symbolizer; Hugging Face tools load
        // models and code from `HF_HOME`; a shell reads `MAILPATH`.
        "ASAN_OPTIONS",
        "MSAN_OPTIONS",
        "UBSAN_OPTIONS",
        "LSAN_OPTIONS",
        "TSAN_OPTIONS",
        "HF_HOME",
        "MAILPATH",
        // Round 71: the Hugging Face caches next to `HF_HOME` (models and
        // code are loaded from them).
        "HUGGINGFACE_HUB_CACHE",
        "TRANSFORMERS_CACHE",
        "TCLLIBPATH",
        "TCL_LIBRARY",
        "TK_LIBRARY",
        // Round 59: tar runs the program `--use-compress-program` names, rsync
        // runs `RSYNC_RSH` as its remote shell, Electron runs as plain Node,
        // R and Maven read a home or an argument file, and grep, fzf and
        // Windows' shared data folder load options, a command or a config.
        "TAR_OPTIONS",
        "RSYNC_RSH",
        "ELECTRON_RUN_AS_NODE",
        "R_HOME",
        "MAVEN_ARGS",
        "GREP_OPTIONS",
        "FZF_DEFAULT_COMMAND",
        "PROGRAMDATA",
        // Round 61: `RIPGREP_CONFIG_PATH` names a file of flags for `rg`, and
        // `--pre=PROGRAM` in it ran a program the agent wrote on every
        // `rg_search`, with no approval. The others are the same kind: a
        // config file, an option string, a pager or a socket a tool reads.
        "RIPGREP_CONFIG_PATH",
        "GNUMAKEFLAGS",
        "MFLAGS",
        "FZF_DEFAULT_OPTS",
        "BAT_CONFIG_PATH",
        "DELTA_PAGER",
        "PERL_MM_OPT",
        "PERL_MB_OPT",
        "CONTAINER_HOST",
        "KUBE_CONFIG_PATH",
        "TERRAFORM_CONFIG",
        "SOPS_AGE_KEY_FILE",
        "PASSWORD_STORE_DIR",
        "MYVIMRC",
        "VIM",
        "VIMRUNTIME",
        "EMACSLOADPATH",
        "ZSH_CUSTOM",
        "TMUX",
        "TMUX_TMPDIR",
        "GEMRC",
        "IRBRC",
        "R_ENVIRON_USER",
        "MYPYPATH",
        "PIPX_HOME",
        "WINEPREFIX",
        "TEXINPUTS",
        "GODEBUG",
        "TERMINFO_DIRS",
        "MORE",
        "XAUTHORITY",
        // Round 62: names a shell, an archiver, a typesetter, a font or image
        // library or a runtime reads for options, a trace file, a config or a
        // data directory, and Windows' folder names.
        "ZSH_ENV",
        "BASH_XTRACEFD",
        "GZIP",
        "XZ_OPT",
        "XZ_DEFAULTS",
        "ZIPOPT",
        // Round 106a S-L1: Info-ZIP's `zip` reads `ZIP` as `ZIPOPT` (its
        // `-TT cmd` runs a command), GNU tar's `TAPE` names the archive it
        // reads or writes, GHC's `GHCRTS` takes RTS options that write
        // profile and statistics files, and `SEVENZIP_PATH` and
        // `DUNE_CACHE_ROOT` name a program and a folder that is written.
        "ZIP",
        "TAPE",
        "GHCRTS",
        "SEVENZIP_PATH",
        "DUNE_CACHE_ROOT",
        "UNZIP",
        "UNZIPOPT",
        "BZIP2",
        "BZIP",
        "TEXMFCNF",
        "TEXMFHOME",
        "FONTCONFIG_FILE",
        "FONTCONFIG_PATH",
        "TZDIR",
        "ICU_DATA",
        "MSYS",
        "MSYS2_ENV_CONV_EXCL",
        "CYGWIN",
        "BAT_PAGER",
        "MANPATH",
        "HGEDITOR",
        "SVN_EDITOR",
        "LS_OPTIONS",
        "GOBIN",
        "SYSTEMDRIVE",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "PROGRAMW6432",
        "COMMONPROGRAMFILES",
        "ALLUSERSPROFILE",
        // Round 63: a trace file, a compose file, an API endpoint, a hook home,
        // an editor and a plugin path that a tool reads on start.
        "GCM_TRACE",
        "COMPOSE_FILE",
        "GITHUB_API_URL",
        "GITHUB_SERVER_URL",
        "GITHUB_GRAPHQL_URL",
        "PRE_COMMIT_HOME",
        "TRIVY_CACHE_DIR",
        "PACKER_PLUGIN_PATH",
        "FCEDIT",
        "MOZ_PLUGIN_PATH",
        // Round 68: names that redirect a database client or a secrets client to
        // a server or a config the agent picks, the zsh function path, and the
        // remote shell of Subversion and CVS.
        "FPATH",
        "SVN_SSH",
        "CVS_RSH",
        "PGHOST",
        "PGHOSTADDR",
        "PGPORT",
        "PGSERVICE",
        "PGSERVICEFILE",
        "PGPASSFILE",
        "PGPASSWORD",
        "PGSYSCONFDIR",
        "PGOPTIONS",
        "PGDATABASE",
        "PGUSER",
        // Round 82a: command allowlist and self-hosted AI backend URL/model overrides.
        "AGENT_ALLOW_CMDS",
        "IRONWORKS_URL",
        "IRONWORKS_HOST",
        "IRONWORKS_MODEL",
        "IRONWORKS_KEY",
        "IRONWORKS_API_KEY",
        "VLLM_URL",
        "LLAMACPP_URL",
        "LLAMA_CPP_URL",
        "TGI_URL",
        "OPENAI_MODEL",
        // Round 84a: child-steering wrappers, debugger/browser/registry hooks,
        // SDK path steering (`platform_sdk_version`), display, and AI models.
        "RSYNC_CONNECT_PROG",
        "SOPS_AGE_KEY_CMD",
        "GOCACHEPROG",
        "CCACHE_PREFIX",
        "AWKLIBPATH",
        "AWKPATH",
        "LLDB_DEBUGSERVER_PATH",
        "GDBINIT",
        "DEBUGINFOD_URLS",
        "PLAYWRIGHT_BROWSERS_PATH",
        "PUPPETEER_EXECUTABLE_PATH",
        "SKOPEO_AUTH_FILE",
        "REGISTRY_AUTH_FILE",
        "BUILDKIT_HOST",
        "ANDROID_HOME",
        "ANDROID_SDK_ROOT",
        "CUDNN_PATH",
        "VSINSTALLDIR",
        "WINDOWSSDKDIR",
        "ANTHROPIC_MODEL",
        "GEMINI_MODEL",
        "DEEPSEEK_MODEL",
        "MISTRAL_MODEL",
        "WAYLAND_DISPLAY",
        // Round 86a1: audit principal spoofing and additional child-steering vars.
        "USER",
        "USERNAME",
        "LOGNAME",
        "SUDO_USER",
        "SUDO_UID",
        "WINDOWSSDKVERSION",
        "GOAUTH",
        "SOPS_AGE_KEY",
        "SOPS_GPG_EXEC",
        "CCACHE_COMPILERCHECK",
        "CCACHE_CONFIGPATH",
        "PERL5DB",
        "PERL5SHELL",
        "RUBYSHELL",
        "RUBYPATH",
        "RESTIC_PASSWORD_COMMAND",
        "RCLONE_PASSWORD_COMMAND",
        "BORG_PASSCOMMAND",
        "BORG_RSH",
        "MESON_EXE_WRAPPER",
        "MAKE",
        "BASH_LOADABLES_PATH",
        "WINEDLLOVERRIDES",
        "GLIBC_TUNABLES",
        "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH",
        "RESOLV_HOST_CONF",
        "_NT_SYMBOL_PATH",
        // Round 90a: rc files, startup and plugin directories, the compiler
        // driver's extra flags, the MSYS2 runtime's path conversion, editors a
        // tool launches, binutils a build runs, and jq's module path.
        "CONDARC",
        "MAMBARC",
        "R_ENVIRON",
        "RUBYGEMS_GEMDEPS",
        "IPYTHONDIR",
        "MPLCONFIGDIR",
        "NMAPDIR",
        "JUSTFILE",
        "MSYSTEM",
        "CHERE_INVOKING",
        "EMACS",
        "AS",
        "RANLIB",
        "NM",
        "OBJCOPY",
        "STRIP",
        "OBJDUMP",
        "READELF",
        "LESSSECURE",
        // Round 104a S-L4: ksh's start-up file (as `ENV` and `BASH_ENV`);
        // kpathsea's settings, which TeX reads from the environment before
        // texmf.cnf (`shell_escape=t` turns on `\write18`, which runs
        // commands; the font and format paths load files); the TeX engines
        // and tools a Makefile or latexmk runs by these names; and the
        // database clients a script runs by name, with sqlplus's start-up
        // script path (`login.sql`).
        "KSH_ENV",
        "SHELL_ESCAPE",
        "SHELL_ESCAPE_COMMANDS",
        "OPENOUT_ANY",
        "OPENIN_ANY",
        "TEXFORMATS",
        "TEXPOOL",
        "MFBASES",
        "MPMEMS",
        "TEXCONFIG",
        "TEXPSHEADERS",
        "TEXSOURCES",
        "TEXDOCS",
        "OSFONTDIR",
        "WEB2C",
        "TEX",
        "LATEX",
        "PDFLATEX",
        "XELATEX",
        "LUALATEX",
        "PDFTEX",
        "XETEX",
        "LUATEX",
        "BIBTEX",
        "BIBER",
        "MAKEINDEX",
        "XINDY",
        "DVIPS",
        "DVIPDF",
        "DVIPDFM",
        "DVIPDFMX",
        "PS2PDF",
        "SQLPLUS",
        "SQLPATH",
        "PSQL",
        "MYSQL",
        "ISQL",
        "SQLITE3",
        "MAILCAPS",
        // Round 102a S-L3: a module or plugin a program imports at start
        // (`COVERAGE_PROCESS_START`, Django's and Flask's app), a pixbuf loader
        // list, a backup repository, Ant's home and flags, Clink's scripts,
        // pyenv's version (its shim picks the program), m4's include path,
        // install prefixes a build writes under, and bash's command and host
        // completion files.
        "COVERAGE_PROCESS_START",
        "DJANGO_SETTINGS_MODULE",
        "FLASK_APP",
        "GDK_PIXBUF_MODULE_FILE",
        "GDK_PIXBUF_MODULEDIR",
        "RESTIC_REPOSITORY",
        "RESTIC_REPOSITORY_FILE",
        "ANT_HOME",
        "ANT_ARGS",
        "CLINK_PATH",
        "PYENV_VERSION",
        "M4PATH",
        "PREFIX",
        "DESTDIR",
        "EXECIGNORE",
        "HOSTFILE",
        // Round 102a S-L3: an init command, a socket or trust-store
        // folder, a TLS backend, a history file a client writes, and folders
        // tools load from or install into.
        "GVIMINIT",
        "SCREENDIR",
        "PSQL_HISTORY",
        "NSS_DB_DIR",
        "CURL_SSL_BACKEND",
        "CONEMUDIR",
        "POSH_THEME",
        "RLWRAP_HOME",
        "GNUPG_HOME",
        "BERRY_BIN_FOLDER",
        "INFOPATH",
        // Round 92a S-L4: libmagic's database path, which `file(1)` and every
        // libmagic consumer read; a crafted database has been a parser
        // memory-corruption vector.
        "MAGIC",
        // Round 94a S-L1: program and library paths, and tool homes whose
        // hooks or configuration run code.
        "CHROME_PATH",
        "GETCONF_DIR",
        "TNS_ADMIN",
        "GHC_ENVIRONMENT",
        "GHC_PACKAGE_PATH",
        "STACK_ROOT",
        "STACK_YAML",
        "CABAL_DIR",
        "CABAL_CONFIG",
        "LDAPCONF",
        "LDAPNOINIT",
        // Round 96a S-L1: options MSVC's `cl.exe` and `link.exe` read from the
        // environment (`CL=/B1 x.dll` loads another front end), sqlcmd's
        // start-up script, version-manager and SDK homes whose shims or
        // libraries run, toolchain and compiler selection, and runtime
        // switches of MSYS, WSL, Neovim and age.
        "CL",
        "_CL_",
        "LINK",
        "_LINK_",
        "FC",
        "COMPOSER",
        "TOOLCHAINS",
        "SWIFTPM_CUSTOM_BIN_DIR",
        "NVM_DIR",
        "NVM_BIN",
        "FNM_DIR",
        "SDKMAN_DIR",
        "HEX_HOME",
        "PDM_HOME",
        "HATCH_ENV",
        "DART_SDK",
        "FLUTTER_ROOT",
        "PUB_CACHE",
        "NDK_HOME",
        "MATLABPATH",
        "OCTAVE_HOME",
        "CHROMIUM_PATH",
        "VCINSTALLDIR",
        "VSINSTALLDIR",
        "VCTOOLSINSTALLDIR",
        "WINDOWSSDKDIR",
        "MSYS_NO_PATHCONV",
        "WSL_INTEROP",
        "NVIM_APPNAME",
        "AGE_IDENTITY",
        // Round 98a S-L1: the shell Bazel runs genrules with and the Bazel
        // binary bazelisk fetches, build tools a build runs (`M4`, `YACC`,
        // `LEX`) and their data paths, the script runners pnpm and yarn use,
        // compiler options, browser drivers, toolchain homes whose binaries
        // run, and the program pinentry and gpg are pointed at.
        "BAZEL_SH",
        "USE_BAZEL_VERSION",
        "BAZELISK_HOME",
        "BAZELISK_BASE_URL",
        "SCONSFLAGS",
        "M4",
        "YACC",
        "LEX",
        "BISON",
        "FLEX",
        "ACLOCAL_PATH",
        "BISON_PKGDATADIR",
        "DISTCC_HOSTS",
        "NPM_EXECPATH",
        "NPM_NODE_EXECPATH",
        "TS_NODE_COMPILER_OPTIONS",
        "TS_NODE_PROJECT",
        "BABEL_ENV",
        "WEBDRIVER_CHROME_DRIVER",
        "WEBDRIVER_GECKO_DRIVER",
        "WEBDRIVER_EDGE_DRIVER",
        "SELENIUM_SERVER_JAR",
        "OPAMROOT",
        "KOTLIN_HOME",
        "SCALA_HOME",
        "CLOJURE_HOME",
        "LEIN_HOME",
        "EMSDK",
        "EM_CONFIG",
        "WASMTIME_HOME",
        "WASMER_DIR",
        "SPARK_HOME",
        "HADOOP_HOME",
        "HADOOP_CONF_DIR",
        "MOZ_CRASHREPORTER",
        "PINENTRY_USER_DATA",
        "GPG_TTY",
        // Round 100a S-L1: library roots, link and loader commands, toolchain
        // and SDK selection, installer roots whose shims run, where a tool
        // publishes or connects, and bash's idle timeout.
        "RAKULIB",
        "LDSHARED",
        "WINEPATH",
        "DEVELOPER_DIR",
        "SDKROOT",
        "GRADLE_HOME",
        "RYE_HOME",
        "PIXI_HOME",
        "SCOOP",
        "CHOCOLATEYINSTALL",
        "NIMBLE_DIR",
        "OPAMSWITCH",
        "GEMRC_PATH",
        "DATABASE_URL",
        "TMOUT",
        // Round 110b S-L2: autoconf sources `CONFIG_SITE` as a shell script and
        // runs `CONFIG_SHELL`; the programs a configure script or Makefile
        // runs by these names (`MAKEINFO`, the Fortran compilers, `WINDRES`,
        // `DLLTOOL`, `LIPO`); lzop's default options; and the CUDA toolkit's
        // root, whose `bin` a build runs.
        "CONFIG_SITE",
        "CONFIG_SHELL",
        "MAKEINFO",
        "TEXI2DVI",
        "F77",
        "F90",
        "F95",
        "GFORTRAN",
        "WINDRES",
        "DLLTOOL",
        "LIPO",
        "LZOP",
        "CUDA_PATH",
        "CUDA_HOME",
        "CUDA_ROOT",
        "IRONMANAGER",
    ];
    const PREFIXES: &[&str] = &[
        "IRONSHELL_",
        "IRONGATE_",
        "IRONVAULT_",
        "IRONWORKS_",
        "IRONMANAGER_",
        "RODEO_IRONMANAGER_",
        "VLLM_",
        "LLAMACPP_",
        "LLAMA_CPP_",
        "LMSTUDIO_",
        "SGLANG_",
        "TENSORRT_LLM_",
        // Round 71: `HF_HUB_CACHE`, `HF_MODULES_CACHE`, `HF_ENDPOINT` and the
        // rest of the Hugging Face family pick where models and remote code
        // are loaded from.
        "HF_",
        "HUGGINGFACE_",
        "TRANSFORMERS_",
        // `KUBECTL_EXTERNAL_DIFF` and `KUBECTL_PLUGINS_PATH` run a program.
        "KUBECTL_",
        "OLLAMA_",
        "GIT_",
        "LD_",
        "DYLD_",
        "XDG_",
        "CARGO_",
        "RUSTC_",
        "NPM_CONFIG_",
        "PIP_",
        "POWERSHELL_",
        "BUNDLE_",
        "PYTHON",
        "UV_",
        "DOTNET_",
        "COMPLUS_",
        "CORECLR_",
        "COR_",
        "NODE_",
        "MSBUILD",
        "NUGET_",
        "PWSH_",
        // Cloud, infrastructure, package-manager and build families.
        "RUSTUP_",
        "AWS_",
        "AZURE_",
        "CLOUDSDK_",
        "TF_",
        "ANSIBLE_",
        "YARN_",
        "COREPACK_",
        "CMAKE_",
        "PKG_CONFIG",
        "OPENSSL_",
        "R_LIBS",
        "CONDA_",
        "POETRY_",
        "DENO_",
        "BUN_",
        "PNPM_",
        "VOLTA_",
        "SSH_",
        // Plugin and module paths of GUI and media toolkits, Go's cgo flags,
        // the session bus, more package managers, and bash's exported
        // functions (`BASH_FUNC_name%%` defines `name` in every child bash).
        "CGO_",
        "GIO_",
        "GTK_",
        "QT_",
        "GST_PLUGIN",
        "DBUS_",
        "JULIA_",
        "HELM_",
        "COMPOSER_",
        "VAGRANT_",
        "BASH_FUNC_",
        // Round 62: the .NET host's trace and path variables, Docker's context
        // and daemon settings, ImageMagick's configuration and Lua's init code.
        "COREHOST_",
        "DOCKER_",
        "MAGICK_",
        "LUA_INIT",
        // Round 59: `gh` takes its host, repository, config directory and
        // token from `GH_*`; the version managers, direnv, virtualenv, pipenv
        // and PHP read their configuration or plugin paths from these.
        "GH_",
        "MISE_",
        "ASDF_",
        "DIRENV_",
        "VIRTUALENV_",
        "PIPENV_",
        "PHP_",
        // Round 61: tools that read their configuration, plugins or runtime
        // from a family of variables.
        "PYTEST_",
        "PODMAN_",
        "BUILDAH_",
        "CONTAINERS_",
        "GLAB_",
        "STARSHIP_",
        "ZELLIJ_",
        "TOX_",
        "SCCACHE_",
        "HOMEBREW_",
        "JUST_",
        // Round 63: Docker Compose, Git Credential Manager, pre-commit, Packer
        // and Trivy read files, hooks, plugins and endpoints from these.
        "COMPOSE_",
        "GCM_",
        "PRE_COMMIT_",
        "PACKER_",
        "TRIVY_",
        // Round 68: the database and secret-store clients read their server,
        // config file, TLS roots or token from these.
        "PGSSL",
        "MYSQL_",
        "SQLITE_",
        "VAULT_",
        "CONSUL_",
        "REDISCLI_",
        // Round 86a1: SOPS, ccache, and resolver steering families.
        "SOPS_",
        "CCACHE_",
        "RESOLV_",
        // Round 90a: CUDA's compiler driver flags, Jupyter and IPython paths,
        // Pulumi's home and backend, Valgrind's tool directory, and the MSYS2
        // runtime's settings.
        "NVCC_",
        "JUPYTER_",
        "IPYTHON",
        "PULUMI_",
        "VALGRIND_",
        "MSYS2_",
        // Round 94a S-L1: Erlang and Elixir (`ERL_AFLAGS=-eval ...` runs code
        // at every start), Cypress, Electron, Puppeteer and Playwright (the
        // browser or binary they run), the SASL, ODBC, LDAP and Kerberos
        // libraries (plugin paths and config files), Oracle's client, OCaml,
        // Nix, Guix, Conan (hooks run code) and vcpkg.
        "ERL_",
        "ELIXIR_",
        "MIX_",
        "CYPRESS_",
        "ELECTRON_",
        "PUPPETEER_",
        "PLAYWRIGHT_",
        "SASL_",
        "ODBC",
        "LDAPTLS_",
        "KRB5",
        "ORACLE_",
        "OCAML",
        "NIX_",
        "GUIX_",
        "CONAN_",
        "VCPKG_",
        // Round 96a S-L1: sqlcmd (`SQLCMDINI` runs a script at start), Zig's
        // library and cache directories, and the Hatch and PDM homes.
        "SQLCMD",
        "ZIG_",
        "HATCH_",
        "PDM_",
        // Round 102a S-L3: Vulkan, Mesa and EGL driver and layer paths, the
        // GCE metadata server's address, and Wine's prefix, DLL path and
        // settings: each loads code or picks a host.
        "VK_",
        "LIBGL_",
        "__EGL_",
        "GCE_METADATA_",
        "WINE",
        // Terraform's Azure credentials (as `AZURE_*`) and rclone's remotes.
        "ARM_",
        "RCLONE_",
        // Round 104a S-L4: kpathsea's trees and its own switches.
        "TEXMF",
        "KPATHSEA_",
        "SELFAUTO",
        // Round 110b S-L2: Ghostscript's init and font search paths and
        // options (`GS_LIB`, `GS_OPTIONS`), Perl's I/O layers (`PERLIO` loads
        // a `:via` module) and its `PERL5LIB`, `PERL5OPT` and `PERL5DB` (code
        // run by the debugger), Emacs's paths (`EMACSPATH`, `EMACSLOADPATH`),
        // Dart's and Flutter's package host and cache (`PUB_HOSTED_URL`, a
        // sibling of `PIP_INDEX_URL`), and the Android NDK and SDK roots, whose
        // tools a build runs.
        "GS_",
        "PERLIO",
        "PERL5",
        "EMACS",
        "PUB_",
        "FLUTTER_",
        "NDK_",
        "ANDROID_",
    ];
    const SUFFIXES: &[&str] = &[
        "_PROXY",
        // Round 96a S-L1: a version manager's home (`PYENV_ROOT`,
        // `RBENV_ROOT`, `NODENV_ROOT`, `JENV_ROOT`), whose shims run.
        "ENV_ROOT",
        // Round 90a: the editor a tool launches (`SUDO_EDITOR`,
        // `SYSTEMD_EDITOR`) and a module search path (`JQ_LIBRARY_PATH`).
        "_EDITOR",
        "_LIBRARY_PATH",
        "_API_KEY",
        "_TOKEN",
        "_BASE_URL",
        "_API_BASE",
        "_ENDPOINT",
        // Round 61, generic rules: a program reads `<NAME>_CONFIG_PATH`,
        // `<NAME>_CONFIG_FILE`, `<NAME>_CONFIG_DIR`, `<NAME>_CONFIG` or
        // `<NAME>_CONF` for its settings, and `<NAME>_OPTS` or `<NAME>_ADDOPTS`
        // for extra flags. Settings and flags can name a program to run, so an
        // agent may not set any of them, whatever the tool is called.
        "_CONFIG_PATH",
        "_CONFIG_FILE",
        "_CONFIG_DIR",
        "_CONFIG_HOME",
        "_CONFIG",
        "_CONF",
        "_OPTS",
        "_ADDOPTS",
        // Round 63: a plugin path loads code, and an API URL is an endpoint.
        "_PLUGIN_PATH",
        "_PLUGIN_DIR",
        "_API_URL",
        // Round 84a: program-wrapper, key-command, auth-file and SDK-root suffixes.
        "_CONNECT_PROG",
        "_KEY_CMD",
        "_AUTH_FILE",
        "_SDK_ROOT",
        // Round 86a1: command/passcommand/rsh/emulator/wrapper steering suffixes.
        "_COMMAND",
        "_PASSCOMMAND",
        "_RSH",
        "_EMULATOR_HOST",
        "_WRAPPER",
        // Round 94a S-L1: the program a tool runs (`SWIFT_EXEC`,
        // `CYPRESS_RUN_BINARY`, `CHROME_BIN`, `PUPPETEER_EXECUTABLE_PATH`), a
        // distribution or package path it loads (`ELECTRON_OVERRIDE_DIST_PATH`,
        // `GUIX_PACKAGE_PATH`) and a library search list (`ERL_LIBS`).
        "_EXEC",
        "_EXECUTABLE",
        "_EXECUTABLE_PATH",
        "_BINARY",
        "_BINARY_PATH",
        "_BIN",
        "_DIST_PATH",
        "_PACKAGE_PATH",
        "_LIBS",
        // Round 100a S-L1, generic rules: a module search path
        // (`GUILE_LOAD_PATH`), a local library root (`PERL_LOCAL_LIB_ROOT`),
        // option strings (`JAVA_OPTIONS`, `CPANM_OPT`), an install or loader
        // prefix (`QEMU_LD_PREFIX`, `GCOV_PREFIX`, `MAMBA_ROOT_PREFIX`,
        // `GHCUP_INSTALL_BASE_PREFIX`) and a repository a tool publishes to
        // (`TWINE_REPOSITORY_URL`).
        "_LOAD_PATH",
        "_LIB_ROOT",
        "_OPTIONS",
        "_OPT",
        "_PREFIX",
        "_REPOSITORY_URL",
        "_INDEX_URL",
        // Round 104a S-L4: kpathsea's search paths, each a list of folders
        // TeX loads files from (`TEXINPUTS`, `BIBINPUTS`, `BSTINPUTS`,
        // `MFINPUTS`, `LUAINPUTS`; `TFMFONTS`, `T1FONTS`, `ENCFONTS`;
        // `TEXFONTMAPS`).
        "INPUTS",
        "FONTS",
        "FONTMAPS",
    ];
    // Round 90a: a name that is not plain ASCII is refused whatever it spells.
    // Python on Windows builds `os.environ` with `str.upper()`, which folds
    // `ı` (U+0131) to `I` and `ſ` (U+017F) to `S`, so `PıP_INDEX_URL` reached a
    // child as `PIP_INDEX_URL`; other runtimes fold ligatures and compatibility
    // forms. No list can name every look-alike, and no real variable needs one.
    if !name.is_ascii() {
        return true;
    }
    let upper = name.trim().to_ascii_uppercase();
    // Names the generic rules and prefixes would block that only select a mode
    // or hold a return code: `NODE_ENV` picks production or development, and
    // `LAST_RC` is the status of a command.
    const ALLOWED: &[&str] = &["NODE_ENV", "EXITRC", "LASTRC"];
    if ALLOWED.contains(&upper.as_str()) {
        return false;
    }
    EXACT.contains(&upper.as_str())
        || PREFIXES.iter().any(|p| upper.starts_with(p))
        || SUFFIXES.iter().any(|s| upper.ends_with(s))
        || names_a_run_control_file(&upper)
}

/// Whether the upper-cased name is a program's run-control file (`GEMRC`,
/// `NPMRC`, `WGETRC`, `MYVIMRC`, `FOO_RC`): a name ending in `RC`. `SRC`, `ARC`
/// and `ORC` are common words and stay allowed alone or after `_` (`MY_SRC`), but
/// not glued to a name (`CONDARC`, `MAMBARC`), and a name must be at least five
/// characters long unless it ends in `_RC`.
fn names_a_run_control_file(upper: &str) -> bool {
    if !upper.ends_with("RC") {
        return false;
    }
    if let Some(stem) = upper.strip_suffix("_RC") {
        // `LAST_RC` and `EXIT_RC` hold the status of a command, not a file name.
        const STATUS_WORDS: &[&str] = &[
            "LAST", "EXIT", "RET", "RETURN", "PREV", "CMD", "CHILD", "STEP", "TEST", "BUILD",
            "SCRIPT", "PIPE", "PROC", "JOB",
        ];
        let last = stem.rsplit('_').next().unwrap_or(stem);
        return !STATUS_WORDS.contains(&last);
    }
    // Round 90a: the words themselves, alone or as the last word after an
    // underscore (`MY_SRC`), and nothing else: `CONDARC` and `MAMBARC` are rc
    // files that merely end in `ARC`.
    let word = matches!(upper, "SRC" | "ARC" | "ORC")
        || upper.ends_with("_SRC")
        || upper.ends_with("_ARC")
        || upper.ends_with("_ORC");
    upper.len() >= 5 && !word
}

/// Whether `value` makes the variable `name` name a file: a `TZ` that starts
/// with `:`, `/` or `.`, or holds `..` or a backslash (or a drive letter), makes the
/// C library read that file as the zone; a `TERM` with a path separator or `..`
/// makes a terminal library look for its description there; `LANG`, `LANGUAGE`
/// and `LC_*` with a separator or `..` make it load locale data from there. A
/// zone name such as `America/New_York` is fine. Other names are judged by name.
pub(crate) fn env_value_names_a_path(name: &str, value: &str) -> bool {
    let upper = name.trim().to_ascii_uppercase();
    match upper.as_str() {
        "TZ" => {
            value.starts_with([':', '/', '\u{5c}', '.'])
                || value.contains("..")
                || value.contains('\u{5c}')
                || value.chars().nth(1) == Some(':')
        }
        "TERM" => value.contains(['/', '\u{5c}']) || value.contains(".."),
        n if n == "LANG" || n == "LANGUAGE" || n.starts_with("LC_") => {
            value.contains(['/', '\u{5c}']) || value.contains("..")
        }
        _ => false,
    }
}

/// Why an agent may not set the variable `name` (to `value`, when it is known):
/// the one rule behind `set_env`, `env_set` and the shell's `export` and
/// `X=v cmd`. `None` outside agent mode and when the change is allowed.
pub(crate) fn env_set_refusal(name: &str, value: Option<&str>) -> Option<EnvRefusal> {
    if current_mode() != Mode::Agent {
        return None;
    }
    env_set_refusal_as_agent(name, value)
}

/// [`env_set_refusal`] as agent mode decides it, whatever the current mode:
/// `--explain` predicts agent mode's decision from a human session, and must
/// reach it by the same rule the run applies, not a copy of it.
pub(crate) fn env_set_refusal_as_agent(name: &str, value: Option<&str>) -> Option<EnvRefusal> {
    if env_name_steers_children(name) {
        return Some(EnvRefusal::Name);
    }
    if value.is_some_and(|v| env_value_names_a_path(name, v)) {
        return Some(EnvRefusal::PathValue);
    }
    None
}

/// The reason [`env_set_refusal`] gives.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum EnvRefusal {
    /// The name steers a child program or the destination of data.
    Name,
    /// The value names a file the C library or a terminal library would read.
    PathValue,
}

/// Refuse to read the clipboard's contents in agent mode unless the operator
/// permits clear secret reads (`IRONSHELL_SECRETS=allow`) or the policy is
/// permissive. A clipboard often holds a password copied from a password
/// manager, and a bare password has no shape for redaction to recognise.
/// Listing the clipboard's types reads no contents and is not gated.
pub fn clipboard_read_gate(builtin: &str) -> anyhow::Result<()> {
    if current_mode() == Mode::Agent && !policy_permissive() && !secrets_permitted() {
        return Err(policy_deny(
            builtin,
            "agent mode does not read the clipboard, which often holds a password \
             that redaction cannot recognise; NOTHING WAS READ",
            "set IRONSHELL_SECRETS=allow to permit it, or pass the text as an argument",
        ));
    }
    Ok(())
}

/// Redact known secret shapes from a string. Returns the scrubbed string and
/// whether anything changed. Deterministic; each pass only ever *replaces* a
/// secret with [`REDACTION_MARKER`], never inflates non-secret text.
pub fn redact_str(s: &str) -> (String, bool) {
    let (cur, n) = redact_str_counted(s);
    add_redactions(n);
    (cur, n > 0)
}

thread_local! {
    /// Scalars known to be secrets wherever they appear: the values of YAML
    /// anchors defined under a secret name (see `yaml`), so an alias that
    /// copies one under another name is redacted too. At most
    /// [`SECRET_VALUES_MAX`] are kept.
    static SECRET_VALUES: std::cell::RefCell<HashSet<String>> =
        std::cell::RefCell::new(HashSet::new());
}

/// How many known secret scalars a thread keeps.
const SECRET_VALUES_MAX: usize = 4096;

/// Remember `value` as a secret: output redaction replaces a string (or a
/// number) equal to it wherever it appears. Empty values and the marker are
/// not kept.
pub fn register_secret_value(value: &str) {
    if value.is_empty() || value == REDACTION_MARKER {
        return;
    }
    SECRET_VALUES.with(|s| {
        let mut s = s.borrow_mut();
        if s.len() < SECRET_VALUES_MAX {
            s.insert(value.to_string());
        }
    });
}

/// Whether `value` is a secret remembered by [`register_secret_value`].
pub fn is_registered_secret(value: &str) -> bool {
    SECRET_VALUES.with(|s| {
        let s = s.borrow();
        !s.is_empty() && s.contains(value)
    })
}

/// Whether [`redact_str`] would replace anything in `s`; nothing is counted.
pub fn text_holds_secret(s: &str) -> bool {
    redact_str_counted(s).1 > 0
}

thread_local! {
    /// Secrets replaced on this thread since the count was last taken.
    static REDACTION_TOTAL: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

thread_local! {
    /// Secrets a display encoding (`aecon`, a `budget` page) hid in a value
    /// before it wrote the value as text (round 110b S-H5). The output path
    /// clears [`REDACTION_TOTAL`] before it redacts what it prints, and finds
    /// only markers in such text, so these are kept apart and added to the
    /// next note on stderr.
    static SHOWN_REDACTED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Count `n` secrets a display encoding hid before it wrote its text, for the
/// next note on stderr.
pub fn add_display_redactions(n: usize) {
    if n > 0 {
        SHOWN_REDACTED.with(|c| c.set(c.get().saturating_add(n)));
    }
}

/// Add `n` replaced secrets to this thread's count.
pub fn add_redactions(n: usize) {
    if n > 0 {
        REDACTION_TOTAL.with(|c| c.set(c.get() + n));
    }
}

/// The secrets replaced on this thread since the last call, and reset the count.
pub fn take_redaction_count() -> usize {
    REDACTION_TOTAL.with(|c| c.replace(0))
}

/// Say on stderr how many secrets were replaced since the count was last taken
/// (nothing when none), so a `[REDACTED]` is not mistaken for the text's own.
pub fn note_redactions_on_stderr() {
    let n = take_redaction_count() + SHOWN_REDACTED.with(|c| c.replace(0));
    if n > 0 {
        crate::seprintln!(
            "ish: {n} secret{} redacted from the output as [REDACTED]; IRONSHELL_REDACT=off shows raw values",
            if n == 1 { "" } else { "s" }
        );
    }
}

/// Whether a `-----BEGIN ... PRIVATE KEY-----` match is only the marker, with
/// no key body after it (round 77): a runbook or template that shows the line,
/// with nothing, a placeholder (`<your key here>`, `...`) or prose under it.
/// The file rule ([`crate::security::pem_body_follows`]) decides, and a run of
/// 16 or more base64 characters anywhere in the match (a body written with
/// `\n` escapes, or after a `|`, on one line) still counts as a body, which
/// errs toward redacting.
fn pem_marker_without_body(m: &str) -> bool {
    if !m.starts_with("-----BEGIN ") {
        return false;
    }
    let Some(head_end) = m[11..].find("-----").map(|i| 11 + i + 5) else {
        return false;
    };
    let rest = &m.as_bytes()[head_end..];
    if crate::security::pem_body_follows(rest, true) != Some(false) {
        return false;
    }
    let mut run = 0usize;
    for c in rest {
        if c.is_ascii_alphanumeric() || matches!(*c, b'+' | b'/' | b'=') {
            run += 1;
            if run >= 16 {
                return false;
            }
        } else {
            run = 0;
        }
    }
    true
}

/// Whether the value after `sshpass -p` is a literal password: not already
/// redacted and not a variable reference (`"$PASS"`).
fn sshpass_value_is_secret(value: &str) -> bool {
    let inner = value.trim_matches(['"', '\'']);
    !inner.is_empty() && inner != REDACTION_MARKER && !inner.starts_with('$')
}

/// Redact the private members of JSON Web Keys in text: JSON, YAML and TOML
/// mappings, each object judged on its own (see
/// `security::jwk_private_indices`). The value of each private member is
/// replaced; the rest of the text stays.
fn redact_jwk_text(text: &str) -> (String, usize) {
    let spans = crate::security::jwk_private_spans(text);
    if spans.is_empty() {
        return (text.to_string(), 0);
    }
    let mut out = String::with_capacity(text.len());
    let mut at = 0usize;
    let mut count = 0usize;
    for (s, e) in spans {
        if s < at || !text.is_char_boundary(s) || !text.is_char_boundary(e) {
            continue;
        }
        out.push_str(&text[at..s]);
        push_marker_lines(&mut out, &text[s..e]);
        at = e;
        count += 1;
    }
    out.push_str(&text[at..]);
    (out, count)
}

/// Write the marker for `hidden`, a secret that may run over several lines:
/// one marker for its first line and one at the indent of each later line that
/// is not blank, so the text keeps its line count.
fn push_marker_lines(out: &mut String, hidden: &str) {
    for (n, piece) in hidden.split('\n').enumerate() {
        let body = piece.trim_end_matches('\r');
        let cr = &piece[body.len()..];
        if n == 0 {
            out.push_str(REDACTION_MARKER);
            out.push_str(cr);
            continue;
        }
        out.push('\n');
        if body.trim().is_empty() {
            out.push_str(piece);
        } else {
            out.push_str(&body[..indent_of(body)]);
            out.push_str(REDACTION_MARKER);
            out.push_str(cr);
        }
    }
}

/// A YAML (or JSON) key line: its indent and `- ` marks, the key, and what
/// follows the `:`.
fn yaml_key_line(body: &str) -> Option<(usize, &str, &str)> {
    let caps = YAML_ANY_KEY_RE.captures(body)?;
    let key_col = caps.get(1)?.end();
    let name = caps.get(2)?.as_str().trim_matches(['"', '\'']);
    let rest = caps.get(3).map_or("", |m| m.as_str());
    Some((key_col, name, rest))
}

/// Where the flow collection that opens at `text[start]` (`[` or `{`) closes,
/// past quoted text, within 64 lines: the index just after its closing bracket.
fn flow_end(text: &str, start: usize) -> Option<usize> {
    let b = text.as_bytes();
    let mut depth = 0usize;
    let mut lines = 0usize;
    let mut i = start;
    while i < b.len() && lines <= 64 {
        match b[i] {
            b'[' | b'{' => depth += 1,
            b']' | b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            b'"' | b'\'' => {
                let q = b[i];
                i += 1;
                while i < b.len() && b[i] != q {
                    if b[i] == b'\\' && q == b'"' {
                        i += 1;
                    }
                    if i < b.len() && b[i] == b'\n' {
                        lines += 1;
                    }
                    i += 1;
                }
            }
            b'\n' => lines += 1,
            _ => {}
        }
        i += 1;
    }
    None
}

/// Where the quoted scalar whose opening quote is `text[start]` closes, within
/// 64 lines: the index of the closing quote.
fn quoted_end(text: &str, start: usize) -> Option<usize> {
    let b = text.as_bytes();
    let q = b[start];
    let mut i = start + 1;
    let mut lines = 0usize;
    while i < b.len() && lines <= 64 {
        match b[i] {
            b'\\' if q == b'"' => i += 1,
            b'\n' => lines += 1,
            c if c == q => {
                if q == b'\'' && b.get(i + 1) == Some(&b'\'') {
                    i += 1;
                } else {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Whether a scalar under a secret name stays readable: empty, already the
/// marker, an alias, a block-scalar header, a null or a Bool, or a reference.
fn yaml_value_stays(name: &str, v: &str) -> bool {
    let t = v.trim().trim_matches(['"', '\'']);
    t.is_empty()
        || t == REDACTION_MARKER
        || v.trim().starts_with(['*', '|', '>'])
        || matches!(t, "~" | "null" | "true" | "false")
        || value_is_no_secret_reference(name, t)
}

/// Where the value of a YAML line starts in `rest` (the text after the `:`):
/// past blanks, an anchor and a tag.
fn yaml_value_offset(rest: &str) -> usize {
    let mut v = rest.trim_start();
    while v.starts_with(['&', '!']) {
        v = v.find([' ', '\t']).map_or("", |p| v[p..].trim_start());
    }
    rest.len() - v.len()
}

/// The value of a YAML line after its anchor and tag (`&a`, `!!str`), with a
/// trailing comment dropped.
fn yaml_bare_value(rest: &str) -> &str {
    let mut v = rest.trim_start();
    while v.starts_with(['&', '!']) {
        v = v.find([' ', '\t']).map_or("", |p| v[p..].trim_start());
    }
    if !v.starts_with(['"', '\'']) {
        if let Some(p) = v.find(" #") {
            v = &v[..p];
        }
    }
    v.trim_end()
}

/// The keys of a schema (OpenAPI, JSON Schema) that describe a field without
/// holding its value; `default`, `example`, `examples` and `const` are not
/// among them, as they may hold one.
const SCHEMA_KEYS: &[&str] = &[
    "type",
    "format",
    "minLength",
    "maxLength",
    "pattern",
    "description",
    "title",
    "nullable",
    "readOnly",
    "writeOnly",
    "deprecated",
    "$ref",
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "exclusiveMaximum",
    "multipleOf",
    "items",
    "properties",
    "required",
    "additionalProperties",
    "oneOf",
    "anyOf",
    "allOf",
    "uniqueItems",
    "minItems",
    "maxItems",
    "contentEncoding",
    "contentMediaType",
    "x-nullable",
];

/// Whether the keys of a schema are all schema keys, and one says what the
/// field is (`type`, `$ref`, `format`, `properties`, `items`, `oneOf`,
/// `anyOf`, `allOf`).
fn keys_are_schema<'a>(keys: impl Iterator<Item = &'a str>) -> bool {
    let mut any = false;
    let mut typed = false;
    for k in keys {
        let k = k.trim_matches(['"', '\'']);
        if !SCHEMA_KEYS.contains(&k) {
            return false;
        }
        any = true;
        typed |= matches!(
            k,
            "type" | "$ref" | "format" | "properties" | "items" | "oneOf" | "anyOf" | "allOf"
        );
    }
    any && typed
}

/// Whether the lines of a YAML block are a schema: every line at the block's
/// own indent is a `key:` line of a schema key ([`keys_are_schema`]).
fn yaml_block_is_schema(lines: &[&str]) -> bool {
    let bodies: Vec<&str> = lines
        .iter()
        .map(|l| l.trim_end_matches(['\r', '\n']))
        .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .collect();
    let Some(ind) = bodies.iter().map(|l| indent_of(l)).min() else {
        return false;
    };
    let mut keys = Vec::new();
    for l in &bodies {
        if indent_of(l) != ind {
            continue;
        }
        match yaml_key_line(l) {
            Some((_, name, _)) => keys.push(name),
            None => return false,
        }
    }
    keys_are_schema(keys.into_iter())
}

/// Whether the inside of a flow mapping (`"type": "string", "minLength": 8`)
/// is a schema: its keys at the top level are schema keys.
fn flow_is_schema(inner: &str) -> bool {
    let mut keys: Vec<&str> = Vec::new();
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut item_start = 0usize;
    let b = inner.as_bytes();
    let mut i = 0usize;
    let mut items: Vec<(usize, usize)> = Vec::new();
    while i < b.len() {
        let c = b[i] as char;
        match quote {
            Some(q) => {
                if c == '\\' {
                    i += 1;
                } else if c == q {
                    quote = None;
                }
            }
            None => match c {
                '"' | '\'' => quote = Some(c),
                '{' | '[' => depth += 1,
                '}' | ']' => depth -= 1,
                ',' if depth == 0 => {
                    items.push((item_start, i));
                    item_start = i + 1;
                }
                _ => {}
            },
        }
        i += 1;
    }
    items.push((item_start, b.len()));
    for (s, e) in items {
        let item = inner[s..e].trim();
        if item.is_empty() {
            continue;
        }
        let Some(colon) = item.find(':') else {
            return false;
        };
        keys.push(item[..colon].trim());
    }
    keys_are_schema(keys.into_iter())
}

/// Whether a YAML-looking key is the header of a code block: a compound
/// statement's keyword, then more words (`except TokenError`, `if
/// self.credentials`, `def token`, `class ApiKey(Base)`).
fn code_block_header(key: &str) -> bool {
    let mut words = key.split_whitespace();
    let first = words.next().unwrap_or("");
    words.next().is_some()
        && matches!(
            first,
            "except"
                | "if"
                | "elif"
                | "while"
                | "for"
                | "with"
                | "def"
                | "class"
                | "async"
                | "case"
                | "match"
                | "lambda"
                | "return"
                | "else"
                | "try"
                | "finally"
        )
}

/// Redact the whole value node under a YAML secret name, as `open` redacts
/// every string under such a key: a plain or quoted scalar that runs over
/// several lines, a flow collection (`password: [a, b]`, `{a: x}`, also over
/// lines), and a nested block (`password:` then `user: x` lines, items that are
/// mappings): each value becomes the marker, and the keys, dashes and line
/// count stay. A one-line scalar is left to the other rules.
fn redact_yaml_secret_nodes(text: &str) -> (String, usize) {
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let mut starts = Vec::with_capacity(lines.len());
    let mut acc = 0usize;
    for l in &lines {
        starts.push(acc);
        acc += l.len();
    }
    let body_of = |l: &str| l.trim_end_matches(['\r', '\n']).len();
    let mut out = String::with_capacity(text.len());
    let mut count = 0usize;
    let mut i = 0usize;
    // Write line `k` with its value from byte `from` (within the line) hidden.
    let hide_from = |out: &mut String, k: usize, from: usize| {
        let l = lines[k];
        let b = body_of(l);
        out.push_str(&l[..from]);
        out.push_str(REDACTION_MARKER);
        out.push_str(&l[b..]);
    };
    while i < lines.len() {
        let line = lines[i];
        let body = &line[..body_of(line)];
        let Some((key_col, name, rest)) = yaml_key_line(body) else {
            out.push_str(line);
            i += 1;
            continue;
        };
        // Round 106a D-L1: a Python block header (`except TokenError:`, `if
        // self.credentials:`) is code, not a key whose node is below it.
        if !is_secret_name(name) || code_block_header(name) {
            out.push_str(line);
            i += 1;
            continue;
        }
        let value = yaml_bare_value(rest);
        let value_at = body.len() - rest.len() + yaml_value_offset(rest);
        // The lines of the node below the key: deeper than the key, or a
        // sequence at the key's own indent under a key with no value.
        let mut end = i + 1;
        let mut last = i;
        while end < lines.len() {
            let nb = &lines[end][..body_of(lines[end])];
            if nb.trim().is_empty() {
                end += 1;
                continue;
            }
            let ind = indent_of(nb);
            let seq_here = value.is_empty() && ind == key_col && nb[ind..].starts_with('-');
            if ind > key_col || seq_here {
                last = end;
                end += 1;
            } else {
                break;
            }
        }
        let node_end = last + 1;
        // Round 104a D-L2: a schema of a secret field (OpenAPI, JSON Schema:
        // `password:` then `type: string`, `"password": {"type": "string"}`)
        // describes it and holds none: it prints as written.
        let schema = if value.is_empty() {
            yaml_block_is_schema(&lines[i + 1..node_end])
        } else if value.starts_with('{') {
            flow_end(text, starts[i] + value_at)
                .is_some_and(|close| flow_is_schema(&text[starts[i] + value_at + 1..close - 1]))
        } else {
            false
        };
        if schema {
            let k = if value.starts_with('{') {
                let close = flow_end(text, starts[i] + value_at).unwrap_or(starts[i]);
                starts
                    .partition_point(|s| *s < close)
                    .saturating_sub(1)
                    .max(i)
            } else {
                node_end - 1
            };
            for l in &lines[i..=k] {
                out.push_str(l);
            }
            i = k + 1;
            continue;
        }
        if value.starts_with(['|', '>', '*']) {
            out.push_str(line);
            i += 1;
            continue;
        }
        if value.starts_with(['[', '{']) && !value.starts_with(REDACTION_MARKER) {
            // A flow collection: from its bracket to its closing bracket.
            let open = starts[i] + value_at;
            let Some(close) = flow_end(text, open) else {
                out.push_str(line);
                i += 1;
                continue;
            };
            let inner = &text[open + 1..close - 1];
            if inner.trim().is_empty() || inner.trim() == REDACTION_MARKER {
                out.push_str(line);
                i += 1;
                continue;
            }
            out.push_str(&text[starts[i]..open]);
            push_marker_lines(&mut out, &text[open..close]);
            let k = starts.partition_point(|s| *s <= close) - 1;
            let tail_end = starts[k] + lines[k].len();
            out.push_str(&text[close..tail_end]);
            count += 1;
            i = k + 1;
            continue;
        }
        if value.starts_with(['"', '\'']) {
            let open = starts[i] + value_at;
            match quoted_end(text, open) {
                Some(close) if close >= starts[i] + body.len() => {
                    // A quoted scalar that runs over lines.
                    out.push_str(&text[starts[i]..open + 1]);
                    push_marker_lines(&mut out, &text[open + 1..close]);
                    let k = starts.partition_point(|s| *s <= close) - 1;
                    let tail_end = starts[k] + lines[k].len();
                    out.push_str(&text[close..tail_end]);
                    count += 1;
                    i = k + 1;
                    continue;
                }
                // A quoted scalar closed on its line has no more lines (round
                // 98a D-M1: `client_secret: ''` took the deeper line after a
                // blank one as its value).
                Some(_) => {
                    out.push_str(line);
                    i += 1;
                    continue;
                }
                None => {}
            }
        }
        // A plain scalar does not go on over a `key: value` line (PyYAML
        // refuses one there): such a line starts a mapping of its own, and the
        // value is the one on the key's line (round 98a D-M1: `"secret":
        // null,` then `  timeout: 30`).
        if !value.is_empty()
            && !value.starts_with(['"', '\''])
            && (i + 1..node_end).any(|k| yaml_key_line(&lines[k][..body_of(lines[k])]).is_some())
        {
            out.push_str(line);
            i += 1;
            continue;
        }
        if node_end == i + 1 {
            // A one-line value: the other rules judge it.
            out.push_str(line);
            i += 1;
            continue;
        }
        let mut hid = false;
        if !value.is_empty() {
            // A plain scalar whose deeper lines continue it.
            if yaml_value_stays(name, value) {
                out.push_str(line);
            } else {
                hide_from(&mut out, i, value_at);
                hid = true;
            }
            for k in i + 1..node_end {
                let nb = &lines[k][..body_of(lines[k])];
                if nb.trim().is_empty() || nb.trim() == REDACTION_MARKER {
                    out.push_str(lines[k]);
                } else {
                    hide_from(&mut out, k, indent_of(nb));
                    hid = true;
                }
            }
        } else {
            out.push_str(line);
            let mut k = i + 1;
            while k < node_end {
                let l = lines[k];
                let nb = &l[..body_of(l)];
                let ind = indent_of(nb);
                let mut at = ind;
                while nb[at..].starts_with("- ") || &nb[at..] == "-" {
                    at = (at + 1..=nb.len())
                        .find(|p| *p == nb.len() || !nb[*p..].starts_with([' ', '\t']))
                        .unwrap_or(nb.len());
                }
                let item = &nb[at..];
                if item.trim().is_empty()
                    || item.trim() == REDACTION_MARKER
                    || item.starts_with('#')
                {
                    out.push_str(l);
                    k += 1;
                    continue;
                }
                let (inner_name, v, v_at) = match yaml_key_line(item) {
                    Some((_, n, r)) => (
                        n,
                        yaml_bare_value(r),
                        at + item.len() - r.len() + yaml_value_offset(r),
                    ),
                    None => (name, item.trim_end(), at),
                };
                // Round 102a D-L1: a lone scalar on the deeper line after
                // `name:` (not a list item, and the node's only line) is the
                // value the same line would hold, and is judged as that line
                // is: a number under a setting name, code (`process.env.K`,
                // `os.environ.get(...)`) and a URL stay.
                if std::ptr::eq(inner_name, name)
                    && at == ind
                    && node_end == i + 2
                    && !same_line_value_hides(name, v)
                {
                    out.push_str(l);
                    k += 1;
                    continue;
                }
                if v.starts_with(['[', '{']) && !v.starts_with(REDACTION_MARKER) {
                    let open = starts[k] + v_at;
                    if let Some(close) = flow_end(text, open) {
                        out.push_str(&text[starts[k]..open]);
                        push_marker_lines(&mut out, &text[open..close]);
                        let k2 = starts.partition_point(|s| *s <= close) - 1;
                        let tail_end = starts[k2] + lines[k2].len();
                        out.push_str(&text[close..tail_end]);
                        hid = true;
                        k = k2 + 1;
                        continue;
                    }
                }
                let own_number = !std::ptr::eq(inner_name, name)
                    && !v.is_empty()
                    && v.chars()
                        .all(|c| c.is_ascii_digit() || c == '.' || c == '-')
                    && !secret_name_hides_number(inner_name);
                if v.is_empty() || yaml_value_stays(inner_name, v) || own_number {
                    out.push_str(l);
                } else {
                    hide_from(&mut out, k, v_at);
                    hid = true;
                }
                k += 1;
            }
        }
        if hid {
            count += 1;
        }
        i = node_end;
    }
    (out, count)
}

/// The leading spaces and tabs of a line.
fn indent_of(line: &str) -> usize {
    line.len() - line.trim_start_matches([' ', '\t']).len()
}

/// Redact a YAML block scalar (`|`, `>`, `|-`, `>+`) under a secret name: each
/// non-blank line of the block becomes the marker at its indent, so the line
/// count stays.
fn redact_yaml_block_scalars(text: &str) -> (String, usize) {
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let mut out = String::with_capacity(text.len());
    let mut count = 0usize;
    let mut i = 0usize;
    while i < lines.len() {
        let line = lines[i];
        out.push_str(line);
        i += 1;
        let body = line.trim_end_matches(['\r', '\n']);
        let Some(caps) = YAML_BLOCK_KEY_RE.captures(body) else {
            continue;
        };
        let name = caps[2].trim_matches(['"', '\'']);
        if !is_secret_name(name) {
            continue;
        }
        let key_indent = indent_of(body);
        let mut hid = false;
        while i < lines.len() {
            let next = lines[i];
            let nb = next.trim_end_matches(['\r', '\n']);
            if nb.trim().is_empty() {
                out.push_str(next);
                i += 1;
                continue;
            }
            if indent_of(nb) <= key_indent {
                break;
            }
            let eol = &next[nb.len()..];
            out.push_str(&nb[..indent_of(nb)]);
            out.push_str(REDACTION_MARKER);
            out.push_str(eol);
            hid = true;
            i += 1;
        }
        if hid {
            count += 1;
        }
    }
    (out, count)
}

/// Redact a YAML sequence of scalars under a secret name (`password:`, also
/// after an anchor or a tag, `password: &p`, then `- value` lines): each item's
/// text becomes the marker. An item that is a mapping (`- name: x`) or a nested
/// collection is left to the other rules.
fn redact_yaml_secret_lists(text: &str) -> (String, usize) {
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let mut out = String::with_capacity(text.len());
    let mut count = 0usize;
    let mut i = 0usize;
    while i < lines.len() {
        let line = lines[i];
        out.push_str(line);
        i += 1;
        let body = line.trim_end_matches(['\r', '\n']);
        let Some(caps) = YAML_LIST_KEY_RE.captures(body) else {
            continue;
        };
        let name = caps[2].trim_matches(['"', '\'']);
        if !is_secret_name(name) {
            continue;
        }
        let key_indent = indent_of(body);
        while i < lines.len() {
            let next = lines[i];
            let nb = next.trim_end_matches(['\r', '\n']);
            if nb.trim().is_empty() {
                out.push_str(next);
                i += 1;
                continue;
            }
            let ind = indent_of(nb);
            let rest = &nb[ind..];
            // YAML lets a sequence sit at its key's indent.
            if ind < key_indent || !(rest.starts_with("- ") || rest == "-") {
                break;
            }
            let item = rest[1..].trim_start();
            let start = nb.len() - item.len();
            let scalar = !item.is_empty()
                && !item.starts_with(['[', '{', '|', '>', '*'])
                && !item.contains(": ")
                && !item.ends_with(':')
                && item != REDACTION_MARKER
                && !value_is_no_secret_reference(name, item.trim_matches(['"', '\'']));
            if scalar {
                out.push_str(&nb[..start]);
                out.push_str(REDACTION_MARKER);
                out.push_str(&next[nb.len()..]);
                count += 1;
            } else {
                out.push_str(next);
            }
            i += 1;
        }
    }
    (out, count)
}

/// Redact a TOML multi-line string (triple double or single quotes) under a
/// secret name: each non-blank line of its text becomes the marker.
fn redact_toml_multiline(text: &str) -> (String, usize) {
    let mut out = String::with_capacity(text.len());
    let mut at = 0usize;
    let mut count = 0usize;
    for caps in TOML_MULTILINE_RE.captures_iter(text) {
        let (Some(whole), Some(key), Some(delim)) = (caps.get(0), caps.get(2), caps.get(3)) else {
            continue;
        };
        if whole.start() < at || !is_secret_name(key.as_str().trim_matches(['"', '\''])) {
            continue;
        }
        let start = whole.end();
        let end = if delim.as_str() == "\"\"\"" {
            // Escape-aware scan for closing `"""` so `"""abc\"""secret"""`
            // does not terminate prematurely at the escaped quote.
            let bytes = text.as_bytes();
            let mut j = start;
            let mut found = text.len();
            while j < bytes.len() {
                if bytes[j] == b'\\' {
                    j = (j + 2).min(bytes.len());
                    continue;
                }
                if bytes[j..].starts_with(b"\"\"\"") {
                    // TOML allows up to 2 literal quotes right before closing `"""`.
                    let mut extra = 0usize;
                    while extra < 2 && j + 3 + extra < bytes.len() && bytes[j + 3 + extra] == b'"' {
                        extra += 1;
                    }
                    found = j + extra;
                    break;
                }
                j += 1;
            }
            found
        } else {
            text[start..]
                .find(delim.as_str())
                .map_or(text.len(), |i| start + i)
        };
        let content = &text[start..end];
        if content.trim().is_empty() || content.trim() == REDACTION_MARKER {
            continue;
        }
        out.push_str(&text[at..start]);
        let segments: Vec<String> = content
            .split('\n')
            .map(|seg| {
                let body = seg.trim_end_matches('\r');
                if body.trim().is_empty() {
                    seg.to_string()
                } else {
                    format!(
                        "{}{}{}",
                        &body[..indent_of(body)],
                        REDACTION_MARKER,
                        &seg[body.len()..]
                    )
                }
            })
            .collect();
        out.push_str(&segments.join("\n"));
        at = end;
        count += 1;
    }
    out.push_str(&text[at..]);
    (out, count)
}

/// Whether `value` is a reference to a variable, not a value: `${NAME}`,
/// `${NAME:-x}` (the text may stop at the `}`) or `$NAME` in upper case.
fn is_variable_reference(value: &str) -> bool {
    if let Some(rest) = value.strip_prefix("${") {
        return rest
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
    }
    value.strip_prefix('$').is_some_and(|n| {
        n.starts_with(|c: char| c.is_ascii_uppercase() || c == '_')
            && n.chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
    })
}

/// Whether a value under a name that ends in `type` is a label (`token_type:
/// Identifier`, `Bearer`): one plain word or identifier. The field says what
/// kind of token it is, not what the token is.
pub fn is_type_label(name: &str, value: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let last = lower.rsplit(['_', '-', '.']).next().unwrap_or("");
    last == "type"
        && lower.len() > 4
        && !value.is_empty()
        && value.len() <= 32
        && value.chars().all(|c| c.is_ascii_alphabetic() || c == '_')
}

/// A value that is a variable reference, or a type label under `name`: it stays
/// readable under a secret name.
pub fn value_is_no_secret_reference(name: &str, value: &str) -> bool {
    is_variable_reference(value) || is_type_label(name, value)
}

/// Decode escapes (`\uXXXX`, `\u{...}`, `\xHH`, `\UXXXXXXXX`, `\NNN`, `\\`,
/// `\/`, `%HH`, `&#NN;`, `&#xHH;`, `&dash;`, `&hyphen;`, and zero-width UTF-8
/// characters) once while recording, for each decoded byte, the byte offset in
/// `buf` where its source sequence began.
fn decode_age_escapes_with_offsets(buf: &[u8]) -> (Vec<u8>, Vec<usize>, bool) {
    fn hex_u32(s: &[u8]) -> Option<u32> {
        if !s.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        u32::from_str_radix(std::str::from_utf8(s).ok()?, 16).ok()
    }
    let hexval = |c: u8| (c as char).to_digit(16);
    let mut out = Vec::with_capacity(buf.len());
    let mut offsets = Vec::with_capacity(buf.len() + 1);
    let mut changed = false;
    let mut i = 0usize;
    let push_char = |out: &mut Vec<u8>, offsets: &mut Vec<usize>, ch: char, start: usize| {
        let mut tmp = [0u8; 4];
        for &b in ch.encode_utf8(&mut tmp).as_bytes() {
            out.push(b);
            offsets.push(start);
        }
    };
    while i < buf.len() {
        let c = buf[i];
        let rest = &buf[i..];
        if c == b'\\' && i + 1 < buf.len() {
            let n = buf[i + 1];
            if n == b'\\' || n == b'/' {
                out.push(n);
                offsets.push(i);
                i += 2;
                changed = true;
                continue;
            }
            if n == b'u' && buf.get(i + 2) == Some(&b'{') {
                if let Some(close) = buf[i + 3..buf.len().min(i + 11)]
                    .iter()
                    .position(|b| *b == b'}')
                {
                    if close > 0 {
                        if let Some(ch) =
                            hex_u32(&buf[i + 3..i + 3 + close]).and_then(char::from_u32)
                        {
                            push_char(&mut out, &mut offsets, ch, i);
                            i += close + 4;
                            changed = true;
                            continue;
                        }
                    }
                }
            } else if n == b'u' && i + 6 <= buf.len() {
                if let Some(ch) = hex_u32(&buf[i + 2..i + 6]).and_then(char::from_u32) {
                    push_char(&mut out, &mut offsets, ch, i);
                    i += 6;
                    changed = true;
                    continue;
                }
            } else if n == b'x' && i + 4 <= buf.len() {
                if let Some(v) = hex_u32(&buf[i + 2..i + 4]) {
                    out.push(v as u8);
                    offsets.push(i);
                    i += 4;
                    changed = true;
                    continue;
                }
            } else if n == b'U' && i + 10 <= buf.len() {
                if let Some(ch) = hex_u32(&buf[i + 2..i + 10]).and_then(char::from_u32) {
                    push_char(&mut out, &mut offsets, ch, i);
                    i += 10;
                    changed = true;
                    continue;
                }
            } else if (b'0'..=b'3').contains(&n)
                && i + 4 <= buf.len()
                && buf[i + 2..i + 4].iter().all(|d| (b'0'..=b'7').contains(d))
            {
                let v = u32::from(n - b'0') * 64
                    + u32::from(buf[i + 2] - b'0') * 8
                    + u32::from(buf[i + 3] - b'0');
                out.push(v as u8);
                offsets.push(i);
                i += 4;
                changed = true;
                continue;
            }
        } else if c == b'%' {
            if let (Some(h), Some(l)) = (
                rest.get(1).and_then(|b| hexval(*b)),
                rest.get(2).and_then(|b| hexval(*b)),
            ) {
                out.push((h * 16 + l) as u8);
                offsets.push(i);
                i += 3;
                changed = true;
                continue;
            }
        } else if c == b'&' {
            if rest.starts_with(b"&dash;") {
                out.push(b'-');
                offsets.push(i);
                i += 6;
                changed = true;
                continue;
            }
            if rest.starts_with(b"&hyphen;") {
                out.push(b'-');
                offsets.push(i);
                i += 8;
                changed = true;
                continue;
            }
            if rest.starts_with(b"&#") {
                let (radix, digits_at) = if matches!(rest.get(2), Some(b'x' | b'X')) {
                    (16, 3)
                } else {
                    (10, 2)
                };
                let digits = rest[digits_at..]
                    .iter()
                    .take(8)
                    .take_while(|b| (**b as char).is_digit(radix))
                    .count();
                if digits > 0 && rest.get(digits_at + digits) == Some(&b';') {
                    let s = std::str::from_utf8(&rest[digits_at..digits_at + digits]).unwrap_or("");
                    if let Some(ch) = u32::from_str_radix(s, radix).ok().and_then(char::from_u32) {
                        push_char(&mut out, &mut offsets, ch, i);
                        i += digits_at + digits + 1;
                        changed = true;
                        continue;
                    }
                }
            }
        } else if c == 0xE2 || c == 0xEF {
            let zero_width = rest.starts_with(&[0xE2, 0x80, 0x8B])
                || rest.starts_with(&[0xE2, 0x80, 0x8C])
                || rest.starts_with(&[0xE2, 0x80, 0x8D])
                || rest.starts_with(&[0xE2, 0x81, 0xA0])
                || rest.starts_with(&[0xEF, 0xBB, 0xBF]);
            if zero_width {
                i += 3;
                changed = true;
                continue;
            }
        }
        out.push(c);
        offsets.push(i);
        i += 1;
    }
    offsets.push(buf.len());
    (out, offsets, changed)
}

/// Redact JSON `\u`-escaped, hex-escaped (`\xHH`), octal-escaped (`\NNN`),
/// URL-escaped (`%HH`), HTML-entity-escaped (`&#NN;`), or zero-width-interleaved
/// native `age` secret identities and self-contained secret tokens in `text`,
/// mapping each decoded match back to its exact span in `text`.
fn redact_escaped_age_keys(text: &str) -> (String, usize) {
    if !text.contains([
        '\\', '%', '&', '\u{200B}', '\u{200C}', '\u{200D}', '\u{FEFF}', '\u{2060}',
    ]) {
        return (text.to_string(), 0);
    }
    let bytes = text.as_bytes();
    let (d1, o1, c1) = decode_age_escapes_with_offsets(bytes);
    if !c1 {
        return (text.to_string(), 0);
    }
    let (decoded, offsets) = if d1.contains(&b'\\') || d1.contains(&b'%') || d1.contains(&b'&') {
        let (d2, o2, c2) = decode_age_escapes_with_offsets(&d1);
        if c2 {
            let composed: Vec<usize> = o2.into_iter().map(|idx| o1[idx]).collect();
            (d2, composed)
        } else {
            (d1, o1)
        }
    } else {
        (d1, o1)
    };
    let re = crate::security::age_identity_bytes_regex();
    let mut spans: Vec<(usize, usize)> = Vec::new();
    for m in re.find_iter(&decoded) {
        let start = offsets[m.start()];
        let end = offsets[m.end()];
        if start < end && text.is_char_boundary(start) && text.is_char_boundary(end) {
            spans.push((start, end));
        }
    }
    if let Ok(decoded_str) = std::str::from_utf8(&decoded) {
        for m in SECRET_TOKEN_RE.find_iter(decoded_str) {
            if pem_marker_without_body(m.as_str()) {
                continue;
            }
            let start = offsets[m.start()];
            let end = offsets[m.end()];
            if start < end && text.is_char_boundary(start) && text.is_char_boundary(end) {
                spans.push((start, end));
            }
        }
    }
    if spans.is_empty() {
        return (text.to_string(), 0);
    }
    spans.sort_unstable();
    let mut out = String::with_capacity(text.len());
    let mut at = 0usize;
    let mut replaced = 0usize;
    for (start, end) in spans {
        if start < at {
            continue;
        }
        out.push_str(&text[at..start]);
        out.push_str(REDACTION_MARKER);
        at = end;
        replaced += 1;
    }
    out.push_str(&text[at..]);
    (out, replaced)
}

/// Whether `c` is a character that draws nothing and joins or splits no word
/// for a reader. A name is matched with them removed.
///
/// The set is Unicode's `Default_Ignorable_Code_Point` property, read from the
/// Unicode data ICU compiles in (the zero-width spaces and joiners, direction
/// marks and isolates, the word joiner and invisible operators, the soft
/// hyphen, the combining grapheme joiner, the Arabic letter mark, the Hangul
/// fillers, the Khmer inherent vowels, the Mongolian and the other variation
/// selectors, the musical format characters, the tag characters and the
/// byte-order mark), and three blank characters that property leaves out: the
/// braille blank U+2800 and the interlinear annotation marks U+FFF9 to U+FFFB.
/// It was a short list made by hand, and the 15 or so characters it missed
/// hid a name (round 94a S-M4).
pub(crate) fn is_invisible_name_char(c: char) -> bool {
    if c.is_ascii() {
        return false;
    }
    matches!(c as u32, 0x2800 | 0xFFF9..=0xFFFB)
        || icu_properties::CodePointSetData::new::<
            icu_properties::props::DefaultIgnorableCodePoint,
        >()
        .contains(c)
}

/// A text made from another by decoding escapes and dropping characters
/// (round 96a D-M2), with, when `track` is set, the range of the source each
/// of its bytes came from, so that a secret found in it can be replaced in the
/// source and nothing else changed.
struct MappedView {
    text: String,
    from: Vec<(u32, u32)>,
    track: bool,
}

impl MappedView {
    fn new(cap: usize, track: bool) -> Self {
        MappedView {
            text: String::with_capacity(cap),
            from: if track {
                Vec::with_capacity(cap)
            } else {
                Vec::new()
            },
            track,
        }
    }

    /// Append `c`, which stands for the source bytes `start..end`.
    fn push(&mut self, c: char, start: usize, end: usize) {
        self.text.push(c);
        if self.track {
            for _ in 0..c.len_utf8() {
                self.from.push((start as u32, end as u32));
            }
        }
    }

    /// This view read through `inner`, the view its source is: each byte's
    /// range in the source of `inner`.
    fn through(mut self, inner: &MappedView) -> MappedView {
        if self.track && inner.track {
            for r in &mut self.from {
                let (a, b) = (r.0 as usize, r.1 as usize);
                *r = (inner.from[a].0, inner.from[b.max(a + 1) - 1].1);
            }
        }
        self
    }
}

/// `s` with each invisible character (see [`is_invisible_name_char`]) that
/// stands next to a letter, a digit, `_` or `-` removed (`pa\u{200B}ssword`
/// is `password`), or `None` when there is none. One between two emoji (a
/// zero-width joiner of an emoji sequence) stays.
fn invisible_folded_view(s: &str, track: bool) -> Option<MappedView> {
    if !s.chars().any(is_invisible_name_char) {
        return None;
    }
    let chars: Vec<(usize, char)> = s.char_indices().collect();
    let wordish = |c: char| c.is_alphanumeric() || matches!(c, '_' | '-');
    let mut out = MappedView::new(s.len(), track);
    let mut changed = false;
    for (i, &(at, c)) in chars.iter().enumerate() {
        if is_invisible_name_char(c) {
            let prev = chars[..i]
                .iter()
                .rev()
                .map(|&(_, p)| p)
                .find(|&p| !is_invisible_name_char(p));
            let next = chars[i + 1..]
                .iter()
                .map(|&(_, n)| n)
                .find(|&n| !is_invisible_name_char(n));
            if prev.is_some_and(wordish) || next.is_some_and(wordish) {
                changed = true;
                continue;
            }
        }
        out.push(c, at, at + c.len_utf8());
    }
    changed.then_some(out)
}

/// A redaction marker in redacted text: `[REDACTED]` and its labelled forms
/// (`[REDACTED: private key file]`, `[REDACTED:NAME]`).
static MARKER_RE: std::sync::LazyLock<regex::Regex> =
    std::sync::LazyLock::new(|| regex::Regex::new(r"\[REDACTED[^\]\n]{0,80}\]").unwrap());

/// `s` with the secrets that redacting a view of it found replaced, and
/// nothing else changed (round 96a D-M2). `redacted` is `view` redacted: the
/// view's text with some spans replaced by markers. The text between the
/// markers is found in the view in order, and each span between two such
/// pieces is replaced in `s`, through the view's map, by the marker. Where a
/// piece could sit at more than one place, the span replaced runs from the
/// earliest end of the piece before it to the latest start of the piece after
/// it, so a secret is never shown in part; spans that then meet are one
/// marker. Every byte of the view outside the pieces is replaced, so what is
/// shown of `s` is text the redacted view shows too, in its original
/// spelling. `None` when the pieces are not found, which leaves the caller
/// with the redacted view.
fn splice_view_redactions(s: &str, view: &MappedView, redacted: &str) -> Option<String> {
    let v = view.text.as_str();
    if !view.track || view.from.len() != v.len() {
        return None;
    }
    let mut pieces: Vec<&str> = Vec::new();
    let mut markers: Vec<&str> = Vec::new();
    let mut last = 0usize;
    for m in MARKER_RE.find_iter(redacted) {
        pieces.push(&redacted[last..m.start()]);
        markers.push(m.as_str());
        last = m.end();
    }
    pieces.push(&redacted[last..]);
    let k = markers.len();
    if k == 0 {
        return None;
    }
    let first = pieces[0];
    let tail = pieces[k];
    if !v.starts_with(first) || !v.ends_with(tail) || first.len() + tail.len() > v.len() {
        return None;
    }
    // The earliest place of each piece, from the left.
    let mut early = vec![0usize; k + 1];
    let mut pos = first.len();
    for i in 1..k {
        let at = pos + v[pos..].find(pieces[i])?;
        early[i] = at;
        pos = at + pieces[i].len();
    }
    early[k] = v.len() - tail.len();
    if early[k] < pos {
        return None;
    }
    // The latest place of each piece, from the right.
    let mut late = vec![0usize; k + 1];
    late[k] = early[k];
    let mut end = late[k];
    for i in (1..k).rev() {
        let at = v[..end].rfind(pieces[i])?;
        late[i] = at;
        end = at;
    }
    if end < first.len() {
        return None;
    }
    // The view spans to replace, merged where they meet.
    let mut spans: Vec<(usize, usize, &str)> = Vec::new();
    for i in 1..=k {
        let a = early[i - 1] + pieces[i - 1].len();
        let b = late[i].max(a);
        match spans.last_mut() {
            Some(last) if a <= last.1 => last.1 = last.1.max(b),
            _ => spans.push((a, b, markers[i - 1])),
        }
    }
    let mut out = String::with_capacity(s.len());
    let mut done = 0usize;
    for (a, b, marker) in spans {
        let (sa, sb) = if a < b {
            (view.from[a].0 as usize, view.from[b - 1].1 as usize)
        } else {
            let at = view.from.get(a).map_or(s.len(), |r| r.0 as usize);
            (at, at)
        };
        if sa < done || sb < sa || !s.is_char_boundary(sa) || !s.is_char_boundary(sb) {
            return None;
        }
        out.push_str(&s[done..sa]);
        out.push_str(marker);
        done = sb;
    }
    out.push_str(&s[done..]);
    Some(out)
}

/// [`redact_str`] that reports how many secrets it replaced, not whether any.
///
/// The text is also judged with its escaped quotes decoded and with the
/// invisible characters inside its words removed (round 92a S-M5:
/// `pa\u{200B}ssword=x` was shown, because the name was cut at the zero-width
/// space before it was folded; round 94a S-M4: `{&quot;password&quot;: ...}`).
/// When such a reading finds more secrets, the secrets it found are replaced
/// in the text as written (round 96a D-M2): the rest of it, its escaped quotes
/// and invisible characters included, is left byte for byte.
fn redact_str_counted(s: &str) -> (String, usize) {
    let (plain, n) = redact_str_counted_plain(s);
    // The text with its escaped quotes written as quotes (round 94a S-M4):
    // `{"password":"x"}` as System.Text.Json writes it,
    // `{&quot;password&quot;: ...}` in an HTML attribute, `{\'password\': ...}`
    // and `{\\"password\\": ...}`.
    let quoted = quote_escape_view(s, false);
    let mut best: Option<(u8, String, usize)> = None;
    let mut best_m = n;
    let mut consider = |kind: u8, view: &str| {
        let (text, m) = redact_str_counted_plain(view);
        if m > best_m {
            best_m = m;
            best = Some((kind, text, m));
        }
    };
    if let Some(q) = &quoted {
        if let Some(v) = invisible_folded_view(&q.text, false) {
            consider(0, &v.text);
        }
    }
    if let Some(v) = invisible_folded_view(s, false) {
        consider(1, &v.text);
    }
    if let Some(q) = &quoted {
        consider(2, &q.text);
    }
    // The text with HTML character references and percent escapes decoded
    // (round 98a S-L2): an entity inside a name (`p&#97;ssword=x`), as the
    // separator (`password&#61;x`, `password%3Dx`) or encoded twice
    // (`&amp;quot;`).
    if let Some(v) = encoded_markup_view_deep(s, false) {
        consider(3, &v.text);
    }
    let Some((kind, redacted, m)) = best else {
        return (plain, n);
    };
    // The winning view again, with where each of its bytes came from.
    let mapped = match kind {
        0 => quote_escape_view(s, true)
            .and_then(|q| invisible_folded_view(&q.text, true).map(|v| v.through(&q))),
        1 => invisible_folded_view(s, true),
        3 => encoded_markup_view_deep(s, true),
        _ => quote_escape_view(s, true),
    };
    let Some(spliced) = mapped.and_then(|v| splice_view_redactions(s, &v, &redacted)) else {
        return (redacted, m);
    };
    // A secret the plain reading found that the view did not is replaced too.
    let (out, _) = redact_str_counted_plain(&spliced);
    let added = MARKER_RE
        .find_iter(&out)
        .count()
        .saturating_sub(MARKER_RE.find_iter(s).count());
    (out, added.max(1))
}

/// The character an HTML character reference or a percent escape at `b[i..]`
/// stands for, as `(length, char)`: `&#N;` and `&#xH;` of a printable ASCII
/// character, `&amp;`, `&quot;`, `&apos;`, `&colon;`, `&equals;`, `&lowbar;`,
/// `&period;`, `&hyphen;`, `&dash;`, `&lt;`, `&gt;`, and `%HH` of a letter, a
/// digit or one of `= : " ' _ - .`.
fn encoded_markup_at(b: &[u8], i: usize) -> Option<(usize, char)> {
    let rest = &b[i..];
    match rest.first()? {
        b'&' => {
            const NAMED: [(&[u8], char); 11] = [
                (b"&amp;", '&'),
                (b"&quot;", '"'),
                (b"&apos;", '\''),
                (b"&colon;", ':'),
                (b"&equals;", '='),
                (b"&lowbar;", '_'),
                (b"&period;", '.'),
                (b"&hyphen;", '-'),
                (b"&dash;", '-'),
                (b"&lt;", '<'),
                (b"&gt;", '>'),
            ];
            if let Some(hit) = NAMED.iter().find_map(|(e, c)| {
                rest.get(..e.len())
                    .filter(|s| s.eq_ignore_ascii_case(e))
                    .map(|_| (e.len(), *c))
            }) {
                return Some(hit);
            }
            if rest.get(1) != Some(&b'#') {
                return None;
            }
            let (hex, start) = match rest.get(2) {
                Some(b'x' | b'X') => (true, 3),
                _ => (false, 2),
            };
            let digits = rest[start..]
                .iter()
                .take(8)
                .take_while(|c| {
                    if hex {
                        c.is_ascii_hexdigit()
                    } else {
                        c.is_ascii_digit()
                    }
                })
                .count();
            if digits == 0 || rest.get(start + digits) != Some(&b';') {
                return None;
            }
            let text = std::str::from_utf8(&rest[start..start + digits]).ok()?;
            let cp = u32::from_str_radix(text, if hex { 16 } else { 10 }).ok()?;
            let c = char::from_u32(cp).filter(|c| c.is_ascii_graphic() || *c == ' ')?;
            Some((start + digits + 1, c))
        }
        b'%' => {
            let h = std::str::from_utf8(rest.get(1..3)?).ok()?;
            let v = u8::from_str_radix(h, 16).ok()?;
            let c = v as char;
            (c.is_ascii_alphanumeric() || matches!(c, '=' | ':' | '"' | '\'' | '_' | '-' | '.'))
                .then_some((3, c))
        }
        _ => None,
    }
}

/// `s` with each reference [`encoded_markup_at`] reads decoded, or `None`
/// when it holds none that names a character of a name or a separator.
fn encoded_markup_view(s: &str, track: bool) -> Option<MappedView> {
    let b = s.as_bytes();
    if !b.iter().any(|&c| c == b'&' || c == b'%') {
        return None;
    }
    let mut out = MappedView::new(s.len(), track);
    let mut changed = false;
    let mut next = 0usize;
    for (i, c) in s.char_indices() {
        if i < next {
            continue;
        }
        match encoded_markup_at(b, i) {
            Some((len, d)) => {
                out.push(d, i, i + len);
                next = i + len;
                changed = true;
            }
            None => out.push(c, i, i + c.len_utf8()),
        }
    }
    changed.then_some(out)
}

/// [`encoded_markup_view`] applied up to three times, for text encoded more
/// than once (`&amp;quot;`, `&amp;#61;`).
fn encoded_markup_view_deep(s: &str, track: bool) -> Option<MappedView> {
    let mut view = encoded_markup_view(s, track)?;
    for _ in 0..2 {
        match encoded_markup_view(&view.text, track) {
            Some(next) => view = next.through(&view),
            None => break,
        }
    }
    Some(view)
}

/// The escape of a quote or a backslash at `b[i..]`, as `(length, char)`:
/// `"`, `'`, `\` (any case), `\x22`, `\x27`, `\x5c`, and the
/// HTML entities `&quot;`, `&#34;`, `&#x22;`, `&apos;`, `&#39;`, `&#x27;`.
fn quote_escape_at(b: &[u8], i: usize) -> Option<(usize, char)> {
    const ESCAPES: [(&[u8], char); 12] = [
        (b"\\u0022", '"'),
        (b"\\u0027", '\''),
        (b"\\u005c", '\\'),
        (b"\\x22", '"'),
        (b"\\x27", '\''),
        (b"\\x5c", '\\'),
        (b"&quot;", '"'),
        (b"&#34;", '"'),
        (b"&#x22;", '"'),
        (b"&apos;", '\''),
        (b"&#39;", '\''),
        (b"&#x27;", '\''),
    ];
    let rest = &b[i..];
    if !matches!(rest.first(), Some(b'\\' | b'&')) {
        return None;
    }
    ESCAPES.iter().find_map(|(e, c)| {
        rest.get(..e.len())
            .filter(|s| s.eq_ignore_ascii_case(e))
            .map(|_| (e.len(), *c))
    })
}

/// The HTML entities for `<`, `>` and `&` at `b[i..]`, decoded in the quote
/// view (round 96a D-M2) so that `&lt;your password&gt;` reads as the
/// placeholder it is. They do not make a view on their own.
fn markup_entity_at(b: &[u8], i: usize) -> Option<(usize, char)> {
    const ENTITIES: [(&[u8], char); 3] = [(b"&lt;", '<'), (b"&gt;", '>'), (b"&amp;", '&')];
    let rest = &b[i..];
    if rest.first() != Some(&b'&') {
        return None;
    }
    ENTITIES.iter().find_map(|(e, c)| {
        rest.get(..e.len())
            .filter(|s| s.eq_ignore_ascii_case(e))
            .map(|_| (e.len(), *c))
    })
}

/// `s` with each escaped quote written as the quote (see [`quote_escape_at`]),
/// `&lt;`, `&gt;` and `&amp;` decoded, and each run of backslashes before a
/// quote removed, when `s` holds a quote escape, a backslash before a single
/// quote, or two or more backslashes before a double quote; `None` otherwise
/// (a plain `\"` is decoded by [`redact_escaped_json_strings`] and
/// [`redact_bare_escaped_pairs`]).
fn quote_escape_view(s: &str, track: bool) -> Option<MappedView> {
    let b = s.as_bytes();
    let trigger = (0..b.len()).any(|i| {
        quote_escape_at(b, i).is_some()
            || (b[i] == b'\\' && b.get(i + 1) == Some(&b'\''))
            || (b[i] == b'\\' && b.get(i + 1) == Some(&b'\\') && b.get(i + 2) == Some(&b'"'))
    });
    if !trigger {
        return None;
    }
    // First the escapes, then the backslashes before a quote.
    let mut decoded = MappedView::new(s.len(), track);
    let mut next = 0usize;
    for (i, c) in s.char_indices() {
        if i < next {
            continue;
        }
        match quote_escape_at(b, i).or_else(|| markup_entity_at(b, i)) {
            Some((len, d)) => {
                decoded.push(d, i, i + len);
                next = i + len;
            }
            None => decoded.push(c, i, i + c.len_utf8()),
        }
    }
    let d = decoded.text.as_str();
    let db = d.as_bytes();
    let mut out = MappedView::new(d.len(), track);
    let mut skip_to = 0usize;
    for (i, c) in d.char_indices() {
        if i < skip_to {
            continue;
        }
        if c == '\\' {
            let mut j = i;
            while j < db.len() && db[j] == b'\\' {
                j += 1;
            }
            if j < db.len() && matches!(db[j], b'"' | b'\'') {
                skip_to = j;
                continue;
            }
        }
        out.push(c, i, i + c.len_utf8());
    }
    if out.text == s {
        return None;
    }
    Some(out.through(&decoded))
}

thread_local! {
    /// How deep [`redact_escaped_json_strings`] has recursed into JSON strings
    /// held in JSON strings.
    static ESCAPED_JSON_DEPTH: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
}

/// The most levels of JSON string inside JSON string that are decoded.
const ESCAPED_JSON_MAX_DEPTH: u8 = 4;

/// The body of a JSON string (the text between its quotes) decoded as JSON
/// decodes it, with, for each byte of the decoded text, the range of `body`
/// it came from. A surrogate pair (`\ud83d\ude00`) is one
/// character; an escape JSON does not have, or a lone surrogate, is kept as
/// written.
fn decode_json_string_body_mapped(body: &str) -> MappedView {
    let b = body.as_bytes();
    let mut out = MappedView::new(body.len(), true);
    let hex4 = |at: usize| -> Option<u32> {
        let h = body.get(at..at + 4)?;
        if !h.bytes().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        u32::from_str_radix(h, 16).ok()
    };
    let mut i = 0usize;
    while i < b.len() {
        let c = body[i..].chars().next().unwrap_or('\u{fffd}');
        if c != '\\' || i + 1 >= b.len() {
            out.push(c, i, i + c.len_utf8());
            i += c.len_utf8();
            continue;
        }
        let simple = match b[i + 1] {
            b'"' => Some('"'),
            b'\\' => Some('\\'),
            b'/' => Some('/'),
            b'n' => Some('\n'),
            b't' => Some('\t'),
            b'r' => Some('\r'),
            b'b' => Some('\u{8}'),
            b'f' => Some('\u{c}'),
            _ => None,
        };
        if let Some(d) = simple {
            out.push(d, i, i + 2);
            i += 2;
            continue;
        }
        if b[i + 1] == b'u' {
            if let Some(hi) = hex4(i + 2) {
                if (0xD800..0xDC00).contains(&hi) && body.get(i + 6..i + 8) == Some("\\u") {
                    if let Some(lo) = hex4(i + 8).filter(|lo| (0xDC00..0xE000).contains(lo)) {
                        let cp = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                        if let Some(ch) = char::from_u32(cp) {
                            out.push(ch, i, i + 12);
                            i += 12;
                            continue;
                        }
                    }
                }
                if let Some(ch) = char::from_u32(hi) {
                    out.push(ch, i, i + 6);
                    i += 6;
                    continue;
                }
            }
        }
        // Kept as written: the backslash, then the next character on its own.
        out.push('\\', i, i + 1);
        i += 1;
    }
    out
}

/// Secrets inside JSON written into a JSON string (round 92a S-M5): `to_json`
/// of a record that holds a JSON string, a log line `{"msg":"{\"password\":
/// \"x\"}"}` or a logfmt `body="{\"api_key\": \"x\"}"`. Each double-quoted
/// string of one line whose body holds an escaped quote (`\"`) is decoded as
/// JSON decodes it and the decoded text is judged by every redaction rule (so a
/// string in a string in a string is decoded too, up to
/// [`ESCAPED_JSON_MAX_DEPTH`] levels); when anything was replaced, the string
/// is written back with JSON's escapes. A string with nothing to hide is left
/// exactly as it was written.
fn redact_escaped_json_strings(text: &str) -> (String, usize) {
    // `\u0022` is an escaped quote too: System.Text.Json writes `"` inside a
    // string that way (round 94a S-M4).
    if !text.contains("\\\"") && !has_unicode_escaped_quote(text) {
        return (text.to_string(), 0);
    }
    let depth = ESCAPED_JSON_DEPTH.with(|d| d.get());
    if depth >= ESCAPED_JSON_MAX_DEPTH {
        return (text.to_string(), 0);
    }
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut last = 0usize;
    let mut count = 0usize;
    let mut i = 0usize;
    while i < b.len() {
        // A quote that a backslash escapes outside a string opens none.
        if b[i] != b'"' || (i > 0 && b[i - 1] == b'\\') {
            i += 1;
            continue;
        }
        // Find the closing quote on this line.
        let start = i + 1;
        let mut j = start;
        let mut escaped_quote = false;
        let mut close = None;
        while j < b.len() {
            match b[j] {
                b'\\' if j + 1 < b.len() => {
                    if b[j + 1] == b'"' || unicode_escaped_quote_at(b, j) {
                        escaped_quote = true;
                    }
                    if b[j + 1] == b'\n' {
                        break;
                    }
                    j += 2;
                }
                b'"' => {
                    close = Some(j);
                    break;
                }
                b'\n' => break,
                _ => j += 1,
            }
        }
        let Some(end) = close else {
            // No closing quote on the line: go on after this quote.
            i = start;
            continue;
        };
        if escaped_quote {
            let body = &text[start..end];
            // The body decoded with where each byte came from, so that only
            // the secret's span of the string as written is replaced (round
            // 98a D-L3: the whole string was written again with `\"`).
            let mapped = decode_json_string_body_mapped(body);
            let decoded = mapped.text.clone();
            ESCAPED_JSON_DEPTH.with(|d| d.set(depth + 1));
            let (redacted, n) = redact_str_counted(&decoded);
            ESCAPED_JSON_DEPTH.with(|d| d.set(depth));
            if n > 0 {
                out.push_str(&text[last..start]);
                match splice_view_redactions(body, &mapped, &redacted) {
                    Some(spliced) => out.push_str(&spliced),
                    None => {
                        let encoded = serde_json::to_string(&redacted).unwrap_or_default();
                        let inner = encoded
                            .strip_prefix('"')
                            .and_then(|e| e.strip_suffix('"'))
                            .unwrap_or(&encoded);
                        out.push_str(inner);
                    }
                }
                last = end;
                count += n;
            }
        }
        i = end + 1;
    }
    out.push_str(&text[last..]);
    (out, count)
}

/// Whether `b[i..]` starts with `\u0022` or `\u0027` (a JSON escape of a
/// quote).
fn unicode_escaped_quote_at(b: &[u8], i: usize) -> bool {
    b.get(i..i + 6)
        .is_some_and(|s| s == b"\\u0022" || s == b"\\u0027")
}

/// Whether `text` holds `\u0022` or `\u0027`.
fn has_unicode_escaped_quote(text: &str) -> bool {
    text.contains("\\u0022") || text.contains("\\u0027")
}

/// Escaped name/value pairs that stand outside any whole string on their line
/// (`msg={\"password\":\"x\"}`, or a string whose opening quote is missing): the
/// name and value written between `\"` (or `\\\"`, one level deeper).
fn redact_bare_escaped_pairs(text: &str) -> (String, usize) {
    if !text.contains("\\\"") {
        return (text.to_string(), 0);
    }
    let mut cur = text.to_string();
    let mut count = 0usize;
    for re in [&*ESCAPED_PAIR_L1_RE, &*ESCAPED_PAIR_L2_RE] {
        if !re.is_match(&cur) {
            continue;
        }
        let mut hits = 0usize;
        cur = re
            .replace_all(&cur, |c: &regex::Captures| {
                let name = fold_confusables(&c[2]);
                let value = &c[4];
                if value.is_empty() || !assignment_value_hides(&name, value) {
                    return c[0].to_string();
                }
                hits += 1;
                format!("{}{REDACTION_MARKER}{}", &c[1], &c[5])
            })
            .into_owned();
        count += hits;
    }
    (cur, count)
}

lazy_static::lazy_static! {
    /// `\"name\": \"value\"`: a name and a value in escaped quotes, one level.
    static ref ESCAPED_PAIR_L1_RE: regex::Regex = regex::Regex::new(
        r#"((?:^|[^\\])\\"([^"\\\n]{1,128})\\"\s*[:=]\s*(\\"))([^"\\\n]*)(\\")"#
    ).unwrap();
    /// `\\\"name\\\": \\\"value\\\"`: the same, one level deeper.
    static ref ESCAPED_PAIR_L2_RE: regex::Regex = regex::Regex::new(
        r#"(\\\\\\"([^"\\\n]{1,128})\\\\\\"\s*[:=]\s*(\\\\\\"))([^"\\\n]*)(\\\\\\")"#
    ).unwrap();
}

/// [`redact_str_counted`] without the reading that removes invisible
/// characters.
fn redact_str_counted_plain(s: &str) -> (String, usize) {
    let mut cur = s.to_string();
    let mut count = 0usize;
    {
        let (text, n) = redact_escaped_json_strings(&cur);
        if n > 0 {
            cur = text;
            count += n;
        }
        let (text, n) = redact_bare_escaped_pairs(&cur);
        if n > 0 {
            cur = text;
            count += n;
        }
    }
    // Escaped native `age` identities (`AGE\u002dSECRET-KEY-1...`, `%2d`, etc.).
    {
        let (text, n) = redact_escaped_age_keys(&cur);
        if n > 0 {
            cur = text;
            count += n;
        }
    }
    // Base64 of a private key (a Kubernetes `tls.key`, a `.env` blob).
    // The marker text may be cut by separators (spaces, commas, quotes), so the
    // text is judged whole, whatever its content.
    if cur.len() >= 20 {
        let spans = crate::security::base64_pem_spans(&cur);
        if !spans.is_empty() {
            let mut out = String::with_capacity(cur.len());
            let mut at = 0usize;
            for (start, end) in &spans {
                out.push_str(&cur[at..*start]);
                out.push_str(REDACTION_MARKER);
                at = *end;
            }
            out.push_str(&cur[at..]);
            count += spans.len();
            cur = out;
        }
    }
    if crate::security::jwk_text_hint(&cur) {
        let (text, n) = redact_jwk_text(&cur);
        cur = text;
        count += n;
    }
    if cur.contains(':') && (cur.contains('|') || cur.contains('>')) {
        let (text, n) = redact_yaml_block_scalars(&cur);
        cur = text;
        count += n;
    }
    if cur.contains(':') && cur.contains("- ") {
        let (text, n) = redact_yaml_secret_lists(&cur);
        cur = text;
        count += n;
    }
    if cur.contains(':') && (cur.contains('\n') || cur.contains('[') || cur.contains('{')) {
        let (text, n) = redact_yaml_secret_nodes(&cur);
        cur = text;
        count += n;
    }
    if cur.contains("\"\"\"") || cur.contains("'''") {
        let (text, n) = redact_toml_multiline(&cur);
        cur = text;
        count += n;
    }
    if cur.contains("sshpass") || cur.contains("redis-cli") {
        let hits = SSHPASS_RE
            .captures_iter(&cur)
            .filter(|c| sshpass_value_is_secret(&c[2]))
            .count();
        if hits > 0 {
            cur = SSHPASS_RE
                .replace_all(&cur, |caps: &regex::Captures| {
                    if sshpass_value_is_secret(&caps[2]) {
                        format!("{}{}", &caps[1], REDACTION_MARKER)
                    } else {
                        caps[0].to_string()
                    }
                })
                .into_owned();
            count += hits;
        }
    }
    // AECON table text with column directives (round 110b S-H5): read with
    // the shell's own AECON reader and redacted by each field's path.
    if cur.contains("\n@") {
        if let Some((text, n)) = crate::builtins::redact_aecon_text(&cur) {
            cur = text;
            count += n;
        }
    }
    // JSON written inside a quoted CSV cell, its quotes doubled (round 110b
    // S-H6: `to_csv` of a nested record).
    if cur.contains("\"\"") && (cur.contains("\"{") || cur.contains("\"[")) {
        if let Some((text, n)) = redact_json_cells(&cur) {
            cur = text;
            count += n;
        }
    }
    if let Some((text, n)) = redact_delimited(&cur) {
        cur = text;
        count += n;
    }
    // JSON documents and JSONL lines redacted structurally while preserving
    // original formatting byte-for-byte (round 113 S-H1, S-H2): handles
    // non-adjacent name/value pairs, one-line arrays and nested objects under
    // secret names, numbers, short strings and backslash-escaped values.
    if cur.contains(['{', '[']) {
        if let Some((text, n)) = redact_json_text_spans(&cur) {
            cur = text;
            count += n;
        }
    }
    if cur.contains('<') && cur.contains('>') {
        let (text, n) = redact_xml_secrets(&cur);
        cur = text;
        count += n;
    }
    if cur.contains("\\u") || cur.contains("\\x") {
        let (text, n) = redact_escaped_key_pairs(&cur);
        cur = text;
        count += n;
    }
    if SECRET_TOKEN_RE.is_match(&cur) {
        let mut hits = 0usize;
        cur = SECRET_TOKEN_RE
            .replace_all(&cur, |caps: &regex::Captures| {
                let m = &caps[0];
                if pem_marker_without_body(m) {
                    return m.to_string();
                }
                hits += 1;
                REDACTION_MARKER.to_string()
            })
            .into_owned();
        count += hits;
    }
    let mut hits = 0usize;
    if URL_CRED_RE.is_match(&cur) {
        cur = URL_CRED_RE
            .replace_all(&cur, |caps: &regex::Captures| {
                // `u:${PW}@host` holds a reference, not a password.
                if &caps[2] == REDACTION_MARKER || is_variable_reference(&caps[2]) {
                    return caps[0].to_string();
                }
                hits += 1;
                format!("{}{}{}", &caps[1], REDACTION_MARKER, &caps[3])
            })
            .into_owned();
        count += hits;
    }
    if cur.contains(['"', '\'', '`']) {
        let (text, replaced) = redact_secret_expressions(&cur);
        cur = text;
        count += replaced;
    }
    // Quoted spaced or backslash-escaped values under secret keys in JSON
    // (`{"password": "my secret spaced passphrase"}`, `{"password": "a\"b"}`)
    // and line-start TOML/YAML/dotenv assignments (`password = "hun\\ter"`).
    if cur.contains('"') && cur.contains(':') && JSON_QUOTED_SPACED_SECRET_RE.is_match(&cur) {
        let mut hits = 0usize;
        cur = JSON_QUOTED_SPACED_SECRET_RE
            .replace_all(&cur, |caps: &regex::Captures| {
                let name = &caps[2];
                let val = &caps[3];
                if val.contains([' ', '\t', '\\'])
                    && !val.contains(REDACTION_MARKER)
                    && assignment_value_hides(name, val)
                {
                    hits += 1;
                    format!("{}{}{}", &caps[1], REDACTION_MARKER, &caps[4])
                } else {
                    caps[0].to_string()
                }
            })
            .into_owned();
        count += hits;
    }
    if cur.contains(['"', '\''])
        && cur.contains([':', '='])
        && LINE_QUOTED_SPACED_SECRET_RE.is_match(&cur)
    {
        let mut hits = 0usize;
        cur = LINE_QUOTED_SPACED_SECRET_RE
            .replace_all(&cur, |caps: &regex::Captures| {
                let name = &caps[2];
                let (quote, val) = if let Some(m) = caps.get(3) {
                    ('"', m.as_str())
                } else if let Some(m) = caps.get(4) {
                    ('\'', m.as_str())
                } else {
                    return caps[0].to_string();
                };
                if val.contains([' ', '\t', '\\'])
                    && !val.contains(REDACTION_MARKER)
                    && assignment_value_hides(name, val)
                {
                    hits += 1;
                    format!("{}{quote}{REDACTION_MARKER}{quote}", &caps[1])
                } else {
                    caps[0].to_string()
                }
            })
            .into_owned();
        count += hits;
    }
    if cur.contains('\\') && cur.contains('=') && LINE_UNQUOTED_BACKSLASH_SECRET_RE.is_match(&cur) {
        let mut hits = 0usize;
        cur = LINE_UNQUOTED_BACKSLASH_SECRET_RE
            .replace_all(&cur, |caps: &regex::Captures| {
                let name = &caps[2];
                let val = &caps[3];
                if !val.contains(REDACTION_MARKER)
                    && !value_is_code(val)
                    && assignment_value_hides(name, val)
                {
                    hits += 1;
                    format!("{}{REDACTION_MARKER}", &caps[1])
                } else {
                    caps[0].to_string()
                }
            })
            .into_owned();
        count += hits;
    }
    {
        let (text, replaced) = redact_declarations(&cur);
        if replaced > 0 {
            cur = text;
            count += replaced;
        }
    }
    if SECRET_ASSIGN_RE.is_match(&cur) {
        let (text, replaced) = redact_assignments(&cur);
        cur = text;
        count += replaced;
    }
    {
        let (text, replaced) = redact_setx_properties_tables(&cur);
        cur = text;
        count += replaced;
    }
    if JSON_PAIR_RE.is_match(&cur) || JSON_PAIR_REV_RE.is_match(&cur) {
        let (text, replaced) = redact_json_pairs(&cur);
        cur = text;
        count += replaced;
    }
    if cur.contains(':') || cur.contains("ENV") || cur.contains("env") {
        let (text, replaced) = redact_yaml_pairs(&cur);
        cur = text;
        count += replaced;
    }
    if cur.contains("--")
        || cur.contains("$env:")
        || cur.contains("ENV")
        || cur.contains("env")
        || cur.contains("Environment")
        || cur.contains("curl")
        || cur.contains("login")
        || cur.contains("mysql")
        || cur.contains("Env")
        || cur.contains("-Item")
        || cur.contains("-Content")
        || (cur.contains('[') && cur.contains(']'))
        || (cur.contains('(') && cur.contains(','))
        || cur.contains("sig=")
        || cur.contains("Sig=")
        || cur.contains("SIG=")
    {
        let (text, replaced) = redact_env_and_flags(&cur);
        cur = text;
        count += replaced;
    }
    if AUTH_HEADER_RE.is_match(&cur) {
        let mut replaced = 0usize;
        cur = AUTH_HEADER_RE
            .replace_all(&cur, |caps: &regex::Captures| {
                let value = &caps[3];
                let scheme = caps.get(2).map_or("", |m| m.as_str());
                let word = value.trim_end_matches(')');
                if word == REDACTION_MARKER
                    || is_capability_token(word)
                    || crate::signature::Ty::is_type_name(word)
                {
                    return caps[0].to_string();
                }
                // `AWS4-HMAC-SHA256` is a scheme name; its Credential and
                // Signature are redacted by `SIGV4_HEADER_RE`.
                if scheme.is_empty() && value.to_ascii_lowercase().starts_with("aws4-") {
                    return caps[0].to_string();
                }
                // With no scheme the value is prose ("authorization: required")
                // unless it is long or holds a digit.
                if scheme.is_empty()
                    && value.len() < 12
                    && !value.chars().any(|c| c.is_ascii_digit())
                {
                    return caps[0].to_string();
                }
                replaced += 1;
                format!("{}{}[REDACTED]{}", &caps[1], scheme, &value[word.len()..])
            })
            .into_owned();
        count += replaced;
    }
    for (header, field) in [
        (&*DIGEST_HEADER_RE, &*DIGEST_FIELD_RE),
        (&*DIGEST_BARE_RE, &*DIGEST_FIELD_RE),
        (&*SIGV4_HEADER_RE, &*SIGV4_FIELD_RE),
    ] {
        if !header.is_match(&cur) {
            continue;
        }
        let mut replaced = 0usize;
        cur = header
            .replace_all(&cur, |caps: &regex::Captures| {
                let params = field.replace_all(&caps[2], |f: &regex::Captures| {
                    if &f[3] == REDACTION_MARKER {
                        return f[0].to_string();
                    }
                    replaced += 1;
                    format!("{}{}{}", &f[1], &f[2], REDACTION_MARKER)
                });
                format!("{}{}", &caps[1], params)
            })
            .into_owned();
        count += replaced;
    }
    let hits = DIGEST_LINE_RE
        .captures_iter(&cur)
        .filter(|c| &c[2] != REDACTION_MARKER)
        .count();
    if hits > 0 {
        cur = DIGEST_LINE_RE
            .replace_all(&cur, concat!("${1}", "[REDACTED]"))
            .into_owned();
        count += hits;
    }
    let hits = BEARER_TEXT_RE
        .captures_iter(&cur)
        .filter(|c| !is_capability_token(&c[2]))
        .count();
    if hits > 0 {
        cur = BEARER_TEXT_RE
            .replace_all(&cur, |caps: &regex::Captures| {
                if is_capability_token(&caps[2]) {
                    caps[0].to_string()
                } else {
                    format!("{}{}", &caps[1], REDACTION_MARKER)
                }
            })
            .into_owned();
        count += hits;
    }
    let hits = COOKIE_HEADER_RE
        .captures_iter(&cur)
        .filter(|c| !c[2].contains(REDACTION_MARKER))
        .count();
    if hits > 0 {
        cur = COOKIE_HEADER_RE
            .replace_all(&cur, concat!("${1}", "[REDACTED]"))
            .into_owned();
        count += hits;
    }
    let hits = URL_QUERY_SECRET_RE.find_iter(&cur).count();
    if hits > 0 {
        cur = URL_QUERY_SECRET_RE
            .replace_all(&cur, concat!("${1}", "[REDACTED]"))
            .into_owned();
        count += hits;
    }
    (cur, count)
}

/// Whether `s` is written as a path: absolute, home-relative, `./`, `../`, or
/// with a drive letter (`C:\x`, `C:/x`).
fn looks_like_a_path(s: &str) -> bool {
    // An error message quotes a path in backticks, and shortens one to `[...]/x`.
    let s = s.trim_start_matches('`');
    let b = s.as_bytes();
    s.starts_with("[...]/")
        || s.starts_with(['/', '~'])
        || s.starts_with("./")
        || s.starts_with("../")
        || (b.len() >= 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && (b[2] == b'/' || b[2] == b'\\'))
}

lazy_static::lazy_static! {
    /// An XML element with text and nothing else inside: `<password>x</password>`,
    /// `<Setting Name="ClientSecret">x</Setting>`. Group 1 is the open tag's
    /// name, 2 its attributes, 3 the text, 4 the close tag's name.
    static ref XML_ELEMENT_RE: regex::Regex = regex::Regex::new(
        r#"<((?:[A-Za-z_][\w.-]*:)?[A-Za-z_][\w.-]*)(\s[^<>]*?)?>([^<>]*)</((?:[A-Za-z_][\w.-]*:)?[A-Za-z_][\w.-]*)\s*>"#
    ).unwrap();
    /// [`XML_ELEMENT_RE`] whose text is one CDATA section: group 3 is the
    /// section's content.
    static ref XML_CDATA_ELEMENT_RE: regex::Regex = regex::Regex::new(
        r#"<((?:[A-Za-z_][\w.-]*:)?[A-Za-z_][\w.-]*)(\s[^<>]*?)?>\s*<!\[CDATA\[((?s:.*?))\]\]>\s*</((?:[A-Za-z_][\w.-]*:)?[A-Za-z_][\w.-]*)\s*>"#
    ).unwrap();
    /// A `<key>NAME</key>` (or `<name>`) element followed by `<value>X</value>`
    /// (or `<val>`, the text plain or one CDATA section), and a property list's
    /// `<key>NAME</key><string>X</string>` and `<string>NAME</string>
    /// <string>X</string>` (round 96a S-L3): group 1 is the name's element,
    /// group 2 the name, group 3 the value's element, group 4 the value.
    static ref XML_KEY_VALUE_RE: regex::Regex = regex::Regex::new(
        r#"(?i)<(key|name|string)>\s*([^<>]{1,128}?)\s*</(?:key|name|string)>\s*<(value|val|string|data)>(?:<!\[CDATA\[)?([^<>\]]*)(?:\]\]>)?</(?:value|val|string|data)>"#
    ).unwrap();
    /// An XML start or empty-element tag.
    static ref XML_TAG_RE: regex::Regex = regex::Regex::new(r#"<[A-Za-z_][^<>]*>"#).unwrap();
    /// One attribute of a tag: its name, and its value in double or single quotes.
    static ref XML_ATTR_RE: regex::Regex = regex::Regex::new(
        r#"([A-Za-z_][\w:.-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')"#
    ).unwrap();
    /// A quoted key that holds a `\uXXXX` or `\xHH` escape, then `:` or `=`
    /// and its value: `{"pass\u0077ord": "x"}`, `"pass\u0077ord" = "x"`.
    static ref ESCAPED_KEY_PAIR_RE: regex::Regex = regex::Regex::new(
        r#""((?:[^"\\\n]|\\.)*\\[ux][0-9A-Fa-f]{2}(?:[^"\\\n]|\\.)*)"([ \t]*[:=][ \t]*)(?:"((?:[^"\\\n]|\\.)*)"|'([^'\n]*)'|([^\s,}\]"']+))"#
    ).unwrap();
}

/// The local name of an XML name: `ns:password` is `password`.
fn xml_local_name(name: &str) -> &str {
    name.rsplit_once(':').map_or(name, |(_, local)| local)
}

/// The attribute of a tag that names the setting it holds: `key`, `name` or
/// `id` (`<add key="ApiKey" value="x"/>`, `<Setting Name="ClientSecret">`).
fn xml_setting_name(attrs: &str) -> Option<String> {
    XML_ATTR_RE.captures_iter(attrs).find_map(|c| {
        let attr = xml_local_name(&c[1]).to_ascii_lowercase();
        matches!(attr.as_str(), "key" | "name" | "id")
            .then(|| c.get(2).or(c.get(3)).map(|m| m.as_str().to_string()))
            .flatten()
    })
}

/// Secrets in XML (round 89 S-L3): the text of an element whose name is a
/// secret name (`<password>x</password>`) or whose `key`, `name` or `id`
/// attribute is one (`<Setting Name="ClientSecret">x</Setting>`), and the
/// `value` attribute of a tag whose `key` or `name` is one (`<add key="ApiKey"
/// value="x"/>`, as .NET `appSettings` write it). A secret-named attribute
/// itself (`password="x"`) is a `name="value"` pair, which the assignment pass
/// already hides.
fn redact_xml_secrets(s: &str) -> (String, usize) {
    let mut count = 0usize;
    // Round 92a S-L1: the text of a secret-named element written as CDATA
    // (`<password><![CDATA[x]]></password>`), and a `<key>password</key>`
    // element followed by its `<value>x</value>`.
    let cdata = XML_CDATA_ELEMENT_RE.replace_all(s, |c: &regex::Captures| {
        let (Some(whole), Some(text)) = (c.get(0), c.get(3)) else {
            return c[0].to_string();
        };
        let value = text.as_str().trim();
        if c[1] != c[4] || value.is_empty() || value.contains(REDACTION_MARKER) {
            return c[0].to_string();
        }
        let attrs = c.get(2).map_or("", |m| m.as_str());
        let hides = assignment_value_hides(xml_local_name(&c[1]), value)
            || xml_setting_name(attrs).is_some_and(|n| assignment_value_hides(&n, value));
        if !hides {
            return c[0].to_string();
        }
        count += 1;
        format!(
            "{}{REDACTION_MARKER}{}",
            &whole.as_str()[..text.start() - whole.start()],
            &whole.as_str()[text.end() - whole.start()..]
        )
    });
    let pairs = XML_KEY_VALUE_RE.replace_all(&cdata, |c: &regex::Captures| {
        let (Some(whole), Some(text)) = (c.get(0), c.get(4)) else {
            return c[0].to_string();
        };
        let value = text.as_str().trim();
        if value.is_empty() || !assignment_value_hides(c[2].trim(), value) {
            return c[0].to_string();
        }
        // Two `<string>` elements in a row are a list as often as a name and
        // its value, so the second is hidden only when it looks like a secret.
        if c[1].eq_ignore_ascii_case("string") && !literal_looks_secret(value) {
            return c[0].to_string();
        }
        count += 1;
        format!(
            "{}{REDACTION_MARKER}{}",
            &whole.as_str()[..text.start() - whole.start()],
            &whole.as_str()[text.end() - whole.start()..]
        )
    });
    let s: &str = &pairs;
    let out = XML_ELEMENT_RE
        .replace_all(s, |c: &regex::Captures| {
            let (Some(whole), Some(text)) = (c.get(0), c.get(3)) else {
                return c[0].to_string();
            };
            let value = text.as_str().trim();
            if c[1] != c[4] || value.is_empty() || value.contains(REDACTION_MARKER) {
                return c[0].to_string();
            }
            let attrs = c.get(2).map_or("", |m| m.as_str());
            let hides = assignment_value_hides(xml_local_name(&c[1]), value)
                || xml_setting_name(attrs).is_some_and(|n| assignment_value_hides(&n, value));
            if !hides {
                return c[0].to_string();
            }
            count += 1;
            format!(
                "{}{REDACTION_MARKER}{}",
                &s[whole.start()..text.start()],
                &s[text.end()..whole.end()]
            )
        })
        .into_owned();
    let out = XML_TAG_RE
        .replace_all(&out, |t: &regex::Captures| {
            let tag = &t[0];
            let Some(setting) = xml_setting_name(tag) else {
                return tag.to_string();
            };
            let mut changed = String::with_capacity(tag.len());
            let mut at = 0usize;
            for a in XML_ATTR_RE.captures_iter(tag) {
                if !xml_local_name(&a[1]).eq_ignore_ascii_case("value") {
                    continue;
                }
                let Some(v) = a.get(2).or(a.get(3)) else {
                    continue;
                };
                if v.as_str().is_empty() || !assignment_value_hides(&setting, v.as_str()) {
                    continue;
                }
                count += 1;
                changed.push_str(&tag[at..v.start()]);
                changed.push_str(REDACTION_MARKER);
                at = v.end();
            }
            changed.push_str(&tag[at..]);
            changed
        })
        .into_owned();
    (out, count)
}

/// Decode the `\uXXXX` and `\xHH` escapes of a quoted key (JSON, TOML, YAML)
/// so its name can be judged: `pass\u0077ord` is `password`.
fn decode_key_escapes(key: &str) -> String {
    let mut out = String::with_capacity(key.len());
    let mut chars = key.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        let width = match chars.peek() {
            Some('u') => 4,
            Some('x') => 2,
            Some(&other) => {
                chars.next();
                out.push(other);
                continue;
            }
            None => break,
        };
        chars.next();
        let digits: String = chars.clone().take(width).collect();
        match u32::from_str_radix(&digits, 16)
            .ok()
            .and_then(char::from_u32)
        {
            Some(ch) if digits.len() == width => {
                out.push(ch);
                for _ in 0..width {
                    chars.next();
                }
            }
            _ => out.push('\\'),
        }
    }
    out
}

/// The value under a quoted key written with escapes (`{"pass\u0077ord": "x"}`
/// in `cat` of a JSON or TOML file; `open` decodes the key and hides the value
/// already) is judged by the decoded name (round 89 S-L3).
fn redact_escaped_key_pairs(s: &str) -> (String, usize) {
    let mut count = 0usize;
    let out = ESCAPED_KEY_PAIR_RE
        .replace_all(s, |c: &regex::Captures| {
            let name = decode_key_escapes(&c[1]);
            let (value, quote) = if let Some(m) = c.get(3) {
                (m.as_str(), "\"")
            } else if let Some(m) = c.get(4) {
                (m.as_str(), "'")
            } else {
                (c.get(5).map_or("", |m| m.as_str()), "")
            };
            if value.is_empty() || !assignment_value_hides(&name, value) {
                return c[0].to_string();
            }
            count += 1;
            format!("\"{}\"{}{quote}{REDACTION_MARKER}{quote}", &c[1], &c[2])
        })
        .into_owned();
    (out, count)
}

/// Whether the assignment `name` `:`/`=` `value` is one whose value is a secret.
fn assignment_value_hides(name: &str, value: &str) -> bool {
    let word = value.trim_end_matches(')');
    // A value an earlier pass already replaced is one secret, not two.
    if word == REDACTION_MARKER {
        return false;
    }
    // `pwd=/home/me` is the working directory (`PWD`, `OLDPWD`), not a password:
    // under those names a value that is a path stays. `pwd=hunter2` does not.
    if matches!(name.to_ascii_lowercase().as_str(), "pwd" | "oldpwd") && looks_like_a_path(word) {
        return false;
    }
    if !text_assignment_hides(name, word) {
        return false;
    }
    if value_is_no_secret_reference(name, word) {
        return false;
    }
    // Round 106a D-L1: an enum's string, the name's own last word in lower
    // case after another word (`GrantPassword = "password"`, `AUTH_TYPE_TOKEN
    // = "token"`); `password = "password"` alone is still a value.
    {
        let segs = name_segments(name);
        if segs.len() >= 2
            && word.len() >= 4
            && word.bytes().all(|c| c.is_ascii_lowercase() || c == b'_')
            && segs.last().is_some_and(|l| l.eq_ignore_ascii_case(word))
        {
            return false;
        }
    }
    // Round 106a D-L1: an object identifier or a version (`SERVER_AUTH =
    // '1.3.6.1.5.5.7.3.1'`): digits and two or more dots.
    if word.matches('.').count() >= 2
        && word.chars().all(|c| c.is_ascii_digit() || c == '.')
        && !word.contains("..")
    {
        return false;
    }
    // `token: String) -> Record` is a signature, which describes a
    // secret without holding one. The shape cannot tell the two
    // apart, so a value that is a signature type name is left.
    if crate::signature::Ty::is_type_name(word) {
        return false;
    }
    // Round 106a D-L1: a type alias (`type Token = string;`, `typealias
    // ApiKey = String`) names a type.
    if is_primitive_type_name(word.trim_end_matches(';')) {
        return false;
    }
    // An approval handle must be echoed back, and is no secret
    // (see `is_capability_token`); hiding it made the approval
    // `ish -b` prints unusable.
    if is_capability_token(word) {
        return false;
    }
    // `DEPLOY_TOKEN: DEPLOY_TOKEN must be set` names a variable
    // that holds a secret; the name itself is not one.
    !names_secret_variable(word)
}

/// Whether an unquoted value after `=` or `:` is a code expression, not a
/// literal: it starts with `$` (`$VAR`, `${VAR}`), or is an identifier path
/// followed by `(` or `[` (`getenv(`, `input(`, `os.environ[`, `ENV[`), or is a
/// dotted identifier path (`os.environ`, `process.env.API_KEY;`). A value with
/// none of those (`abc123def456`, `hunter2`, `sk-...`) is a literal, as a `.env`
/// file writes it.
fn value_is_code(value: &str) -> bool {
    if value.starts_with('$') {
        return true;
    }
    // Round 106a D-L1: the default of a shell expansion that is itself an
    // expansion (`${DB_PASSWORD:-${FALLBACK}}`, `:=${X}`).
    if value.len() > 3 && value.starts_with(['-', '=', '+', '?']) && value[1..].starts_with("${") {
        return true;
    }
    if CODE_CALL_RE.is_match(value) {
        // A call ends its first bracket and goes on as code (`)`, `;`, `.m()`).
        // `pa(ss)wordLEAK` has a word right after the bracket: a literal.
        let after = value
            .find([')', ']'])
            .and_then(|i| value[i + 1..].chars().next());
        return !after.is_some_and(|c| c.is_alphanumeric() || c == '_');
    }
    // A dotted path is code when it starts at a name code reads values from
    // (`os.environ`, `process.env.K`, `config.db.password`); a password that
    // is dotted words (`abcd.efgh.ijkl`) is not.
    if let Some(c) = DOTTED_PATH_RE.captures(value) {
        const ROOTS: &[&str] = &[
            "os",
            "process",
            "env",
            "self",
            "this",
            "config",
            "settings",
            "request",
            "req",
            "std",
            "system",
            "environment",
            "secrets",
            "credentials",
            "creds",
            "cfg",
            "conf",
            "options",
            "opts",
            "args",
            "params",
            "context",
            "ctx",
            "state",
            "props",
            "vault",
            "rails",
            "app",
            "window",
            "global",
            "globalthis",
            "sys",
            "data",
            "row",
            "user",
            "form",
            // Round 102a D-L1: Terraform's variables, locals and module outputs.
            "var",
            "local",
            "module",
        ];
        // Round 106a D-L1: a module's constant (`token.ERRORTOKEN`,
        // `errno.EACCES`): the last name is an upper-case identifier.
        let last = c[2].rsplit('.').next().unwrap_or("");
        let constant = last.len() >= 3
            && last.starts_with(|ch: char| ch.is_ascii_uppercase())
            && last
                .chars()
                .all(|ch| ch.is_ascii_uppercase() || ch == '_' || ch.is_ascii_digit())
            && !last.chars().any(|ch| ch.is_ascii_digit());
        return constant || ROOTS.contains(&c[1].to_ascii_lowercase().as_str());
    }
    false
}

/// Whether a quoted string in code is a secret literal: 8 or more characters,
/// no white space, a mix of letters and digits or of upper and lower case, and
/// no environment variable name (`API_KEY`), path or word list (`Content-Type`).
fn literal_looks_secret(lit: &str) -> bool {
    if lit.chars().count() < 8
        || lit.contains(char::is_whitespace)
        || lit == REDACTION_MARKER
        || looks_like_a_path(lit)
        || is_capability_token(lit)
        || angle_placeholder(lit)
    {
        return false;
    }
    // `API_KEY`, `DATABASE_URL2`: an environment variable name. Capitals and
    // digits with no underscore (`AKIAIOSFODNN7LEAK3X`) read as a key.
    if lit
        .chars()
        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        && (lit.contains('_') || !lit.chars().any(|c| c.is_ascii_digit()))
    {
        return false;
    }
    let letters_only_words = lit
        .split(['-', '_', '.', ':'])
        .all(|w| !w.is_empty() && w.chars().all(|c| c.is_ascii_alphabetic()));
    if letters_only_words && lit.contains(['-', '_', '.', ':']) {
        return false;
    }
    let digit = lit.chars().any(|c| c.is_ascii_digit());
    let lower = lit.chars().any(|c| c.is_lowercase());
    // A capital after the first character: `Authorization` is one word, and
    // `ZkAbQw` is not.
    let inner_upper = lit.chars().skip(1).any(|c| c.is_uppercase());
    let upper = lit.chars().any(|c| c.is_uppercase());
    (digit && (upper || lower)) || (inner_upper && lower)
}

/// Whether the text of a literal, with its interpolations (`${x}`, `{x}`, `{}`,
/// `%s`, `%d`) removed, looks like a secret.
fn literal_text_looks_secret(lit: &str) -> bool {
    let mut plain = String::with_capacity(lit.len());
    let mut chars = lit.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '$' if chars.peek() == Some(&'{') => {
                chars.next();
                for d in chars.by_ref() {
                    if d == '}' {
                        break;
                    }
                }
            }
            '{' => {
                for d in chars.by_ref() {
                    if d == '}' {
                        break;
                    }
                }
            }
            '%' if chars.peek().is_some_and(|d| d.is_ascii_alphabetic()) => {
                chars.next();
            }
            _ => plain.push(c),
        }
    }
    literal_looks_secret(&plain)
}

/// One string literal found in a value expression: the byte range of its body,
/// and the range of the whole literal with its quotes.
struct ExprLiteral {
    body: std::ops::Range<usize>,
    whole: std::ops::Range<usize>,
}

/// The string literals of a value expression (the part of a line after `name =`),
/// in order, and the byte offset at which the expression ends: an unquoted `;`
/// or `,` at bracket depth 0, a closing bracket the expression did not open, or
/// the end of the line. Handles `'`, `"`, backtick and triple-quoted literals.
fn expression_literals(expr: &str) -> (Vec<ExprLiteral>, usize) {
    let b = expr.as_bytes();
    let mut lits = Vec::new();
    let mut depth = 0i32;
    let mut i = 0usize;
    while i < b.len() {
        let c = b[i];
        match c {
            b'"' | b'\'' | b'`' => {
                let q = c;
                let triple = q != b'`' && b[i..].starts_with(&[q, q, q]);
                let open = if triple { 3 } else { 1 };
                let start = i + open;
                let mut j = start;
                let mut end = None;
                while j < b.len() {
                    if b[j] == b'\\' {
                        j += 2;
                        continue;
                    }
                    if b[j] == q && (!triple || b[j..].starts_with(&[q, q, q])) {
                        end = Some(j);
                        break;
                    }
                    j += 1;
                }
                let Some(end) = end else {
                    break;
                };
                lits.push(ExprLiteral {
                    body: start..end,
                    whole: i..end + open,
                });
                i = end + open;
                continue;
            }
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth -= 1;
                if depth < 0 {
                    return (lits, i);
                }
            }
            b';' | b',' if depth == 0 => return (lits, i),
            _ => {}
        }
        i += 1;
    }
    (lits, b.len().min(i))
}

/// Round 66: redact every secret-looking string literal in the value expression
/// of a secret-named assignment, not only the first one. Covers triple-quoted
/// strings, list and array elements, template literals, format macro arguments,
/// `%` operands, and `+` concatenation, whose parts are judged as one literal
/// (`"Zk3p9Q" + "w2Lm..."`). A concatenation that holds a secret is replaced
/// whole by one redacted literal.
fn redact_secret_expressions(text: &str) -> (String, usize) {
    let mut out = String::with_capacity(text.len());
    let mut count = 0usize;
    for line in text.split_inclusive('\n') {
        if !line.contains(['"', '\'', '`']) || line.len() > 100_000 {
            out.push_str(line);
            continue;
        }
        let body_end = line.trim_end_matches(['\r', '\n']).len();
        let (body, eol) = line.split_at(body_end);
        let mut edits: Vec<(std::ops::Range<usize>, String)> = Vec::new();
        let mut covered = 0usize;
        for m in NAME_SEP_RE.captures_iter(body) {
            let (Some(whole), Some(name)) = (m.get(0), m.get(1)) else {
                continue;
            };
            if whole.start() < covered || !is_secret_name(name.as_str()) {
                continue;
            }
            let base = whole.end();
            let (lits, expr_len) = expression_literals(&body[base..]);
            covered = base + expr_len;
            let mut k = 0usize;
            while k < lits.len() {
                // A chain: literals joined by `+` (or placed side by side).
                let mut e = k;
                while e + 1 < lits.len() {
                    let gap = body[base + lits[e].whole.end..base + lits[e + 1].whole.start].trim();
                    if gap == "+" || gap.is_empty() {
                        e += 1;
                    } else {
                        break;
                    }
                }
                let parts: Vec<&str> = (k..=e)
                    .map(|n| &body[base + lits[n].body.start..base + lits[n].body.end])
                    .collect();
                if parts.iter().all(|p| *p == REDACTION_MARKER) {
                    k = e + 1;
                    continue;
                }
                // Round 106a D-L1: a literal in a key's place (after `{` or
                // `,`, before `:`) is the key of a mapping (`{"type":
                // "string", "minLength": 8}`), not a value.
                let before = body[..base + lits[k].whole.start].trim_end();
                let after = body[base + lits[e].whole.end..].trim_start();
                if before.ends_with(['{', ','])
                    && after.starts_with(':')
                    && !after.starts_with("::")
                {
                    k = e + 1;
                    continue;
                }
                let joined: String = parts.concat();
                let secret = if parts.len() > 1 {
                    parts.contains(&REDACTION_MARKER)
                        || literal_text_looks_secret(&joined)
                        || parts.iter().any(|p| literal_text_looks_secret(p))
                } else {
                    literal_text_looks_secret(&joined)
                };
                if secret {
                    let first = &lits[k];
                    let last = &lits[e];
                    let q = &body[base + first.whole.start..base + first.body.start];
                    let qc = q.chars().next().unwrap_or('"');
                    let rep = format!("{q}{REDACTION_MARKER}{}", qc.to_string().repeat(q.len()));
                    edits.push((base + first.whole.start..base + last.whole.end, rep));
                    count += 1;
                }
                k = e + 1;
            }
        }
        if edits.is_empty() {
            out.push_str(line);
            continue;
        }
        let mut at = 0usize;
        for (r, rep) in &edits {
            out.push_str(&body[at..r.start]);
            out.push_str(rep);
            at = r.end;
        }
        out.push_str(&body[at..]);
        out.push_str(eol);
    }
    (out, count)
}

/// The quoted literals of `rest` (the part of a line after a code value) that
/// look like secrets, as byte ranges of their bodies.
fn secret_literals_in(rest: &str) -> Vec<std::ops::Range<usize>> {
    QUOTED_LITERAL_RE
        .captures_iter(rest)
        .filter_map(|c| c.get(1).or_else(|| c.get(2)))
        .filter(|m| literal_looks_secret(m.as_str()))
        .map(|m| m.range())
        .collect()
}

/// Redact the secret values of `name=value` and `name: value` forms in text.
///
/// A match whose name is no secret is searched again from the start of its
/// value, because the value may itself begin with a secret assignment after a
/// separator: `./.env:2:DB_PASSWORD=x` (the shape `search_code` and `grep -n`
/// return) first matches the name `.env` with the value `2:DB_PASSWORD=x`, and a
/// scan that moved past that match never saw `DB_PASSWORD`. The re-search is
/// bounded (4 MB of matched text per call), so a long run of separators cannot
/// make it quadratic.
/// Whether `lead` (a name and the separator after it) and the `value` that
/// follows read as the start of a grep line: a file name with an extension
/// (`auth.py`), a colon, and a line number and colon (`12:`).
/// Whether `line` (after `passwd:` and an optional `N:` line number) is a
/// line of passwd(5) with no password in it: seven fields, the second `x`,
/// `*`, `!`, `!!`, `!*` or empty, and numeric user and group ids.
fn is_passwd_file_line(line: &str) -> bool {
    let digits = line.bytes().take_while(u8::is_ascii_digit).count();
    let line = if digits > 0 && line.as_bytes().get(digits) == Some(&b':') {
        &line[digits + 1..]
    } else {
        line
    };
    let f: Vec<&str> = line.split(':').collect();
    f.len() == 7
        && !f[0].is_empty()
        && !f[0].contains([' ', '\t', '='])
        && matches!(f[1], "x" | "*" | "!" | "!!" | "!*" | "")
        && [f[2], f[3]]
            .iter()
            .all(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
}

fn is_grep_output_prefix(lead: &str, name: &str, value: &str, in_path: bool) -> bool {
    let digits = value.bytes().take_while(u8::is_ascii_digit).count();
    let ext = name.rsplit_once('.').map(|(_, e)| e);
    // Round 110b (R109 D-L5): the last component of a path (`etc/passwd`,
    // as `grep -H` and `grep -r` write it) is a file name whatever its
    // extension, or with none.
    let file_name = lead.len() == name.len() + 1
        && lead.ends_with(':')
        && (in_path
            || ext.is_some_and(|e| {
                (1..=6).contains(&e.len()) && e.bytes().all(|c| c.is_ascii_alphanumeric())
            }));
    if !file_name {
        return false;
    }
    if digits > 0 && value.as_bytes().get(digits) == Some(&b':') {
        return true;
    }
    // Round 108 D-L5: `grep -H` without `-n` writes the file name and the
    // line (`passwd_like.txt:root:x:0:0:root:/root:/bin/bash`), and every
    // line of a file whose name held `passwd` was hidden. A line whose text
    // has fields of its own (a `:` or white space in it) is a line, judged on
    // its own as the scan goes on; a single word after the name is still read
    // as its value (`token.txt:abc123def456`).
    value.contains([':', ' ', '\t'])
}

/// Whether `name: value ...` is a filename-prefixed diagnostic or error message
/// such as `sed: .../outside_secret.txt: outside the workspace` or
/// `cat: secret.txt: Permission denied`, rather than a `secret: value` pair.
/// Only skips unquoted `filename.ext: <plain-word> <plain-word>...` so real
/// `secret.key: myValue123`, quoted `"secret.txt": "..."`, single-token values,
/// and later `KEY=val` pairs on the same line are still redacted.
fn is_filename_prose_prefix(
    text: &str,
    whole_start: usize,
    lead: &str,
    name: &str,
    val_end: usize,
    value: &str,
) -> bool {
    if !lead.starts_with(name) {
        return false;
    }
    let after_name = &lead[name.len()..];
    if !after_name.starts_with(':') || after_name.contains(['=', '"', '\'']) {
        return false;
    }
    if whole_start > 0 && matches!(text.as_bytes()[whole_start - 1], b'"' | b'\'') {
        return false;
    }
    let Some((_, ext)) = name.rsplit_once('.') else {
        return false;
    };
    const FILE_EXTS: &[&str] = &[
        "txt", "rs", "py", "js", "ts", "jsx", "tsx", "go", "java", "c", "h", "cpp", "hpp", "cs",
        "rb", "php", "sh", "bash", "zsh", "ps1", "bat", "cmd", "ish", "json", "toml", "yaml",
        "yml", "xml", "ini", "cfg", "conf", "md", "csv", "tsv", "log", "sql", "html", "css", "env",
        "pem", "key", "crt", "cer", "der", "p12", "pfx", "tar", "gz", "zip", "bz2", "xz", "zst",
        "7z", "bin", "exe", "dll", "so", "dylib", "png", "jpg", "jpeg", "gif", "pdf", "lock",
        "bak", "tmp",
    ];
    if !FILE_EXTS.contains(&ext.to_ascii_lowercase().as_str()) {
        return false;
    }
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_alphabetic() || !chars.all(|c| c.is_ascii_lowercase()) {
        return false;
    }
    let Some(after_space) = text[val_end..].strip_prefix(' ') else {
        return false;
    };
    let next_word = after_space
        .split(|c: char| !c.is_ascii_alphabetic())
        .next()
        .unwrap_or("");
    !next_word.is_empty()
        && after_space.as_bytes().get(next_word.len()).is_none_or(|b| {
            matches!(
                *b,
                b' ' | b'\t' | b'\r' | b'\n' | b',' | b'.' | b';' | b')' | b':'
            )
        })
}

/// The part of an assignment's value that HTML markup around it does not
/// hold (round 98a D-L2), or `None` when the value has no such markup.
/// `Some(None)` is a placeholder in escaped angle brackets
/// (`&lt;your password&gt;`, the rest of the line closing it), which holds no
/// secret. `Some(Some((a, b)))` is the value's span between an opening quote
/// entity (`&quot;`, `&#34;`, `&#x22;`, `&apos;`, `&#39;`, `&#x27;`) and the same
/// entity closing it, or before a closing tag (`</`).
fn html_value_span(text: &str, at: usize, value: &str) -> Option<Option<(usize, usize)>> {
    const QUOTES: [&str; 6] = ["&quot;", "&#34;", "&#x22;", "&apos;", "&#39;", "&#x27;"];
    let lower = value.to_ascii_lowercase();
    if lower.starts_with("&lt;") {
        let line_end = text[at..].find(['\n', '\r']).map_or(text.len(), |i| at + i);
        let rest = text[at + 4..line_end].to_ascii_lowercase();
        return rest.contains("&gt;").then_some(None);
    }
    if let Some(q) = QUOTES.iter().find(|q| lower.starts_with(**q)) {
        let a = q.len();
        let b = lower[a..]
            .find(q)
            .map(|i| a + i)
            .or_else(|| lower[a..].find("</").map(|i| a + i))?;
        return Some(Some((a, b)));
    }
    let b = lower.find("</")?;
    Some(Some((0, b)))
}

/// Whether the line after an assignment whose value starts on the next line
/// continues that value (round 100a D-H1): `head` is the match up to the
/// value (name, separator and gap, with the line break). A `\` before the
/// break is a continuation; otherwise the next line must not be a new
/// `key=`/`key:` line, a `[section]`, an `export`, or a comment, and must
/// open with a quote, be indented deeper than the line of the name, or be
/// one word with a secret's shape.
fn next_line_continues_value(text: &str, start: usize, head: &str) -> bool {
    let Some(nl) = head.rfind('\n') else {
        return true;
    };
    let before_break = head[..nl].trim_end_matches(['\r', ' ', '\t']);
    if before_break.ends_with('\\') {
        return true;
    }
    let line_start = text[..start + nl].rfind('\n').map_or(0, |i| i + 1);
    // Round 106a D-L1: the line of a Python block header (`except
    // TokenError:`, `if self.credentials:`) opens a block of code.
    if let Some(header) = text[line_start..start + nl].trim().strip_suffix(':') {
        if code_block_header(header) {
            return false;
        }
    }
    let indent = |s: &str| s.len() - s.trim_start_matches([' ', '\t']).len();
    let name_indent = indent(&text[line_start..]);
    let next_at = start + nl + 1;
    let next_end = text[next_at..]
        .find('\n')
        .map_or(text.len(), |i| next_at + i);
    let next = &text[next_at..next_end];
    let body = next.trim_start_matches([' ', '\t']);
    if body.is_empty()
        || body.starts_with(['[', '#', ';'])
        || body.starts_with("//")
        || body.to_ascii_lowercase().starts_with("export ")
        || NEXT_KEY_LINE_RE.is_match(body)
    {
        return false;
    }
    // A lone word at the name's own indent that has a secret's shape
    // (`API_TOKEN =` then `Zk3p9Qw2...`): no entry of the file's syntax, so
    // the value carried down; an ordinary word there (`END`) is not.
    let lone_word = !body.trim_end().contains([' ', '\t']) && literal_looks_secret(body.trim_end());
    // Round 102a D-M3: a string literal with a prefix opens the value too
    // (`@"..."` in C# and Objective-C, `r"..."`, `b'...'`, `f"..."`, `u8"..."`).
    let prefixed_literal = {
        let p = body.trim_start_matches(|c: char| {
            matches!(c, '@' | 'r' | 'b' | 'f' | 'u' | 'R' | 'B' | 'F' | 'U' | '8')
        });
        p.len() + 3 >= body.len() && p.len() < body.len() && p.starts_with(['"', '\''])
    };
    body.starts_with(['"', '\'', '`'])
        || prefixed_literal
        || indent(next) > name_indent
        || lone_word
}

/// Whether `value`, written on the line of `name` after its separator, would
/// be hidden by [`redact_assignments`]: a quoted literal, or an unquoted value
/// that is not code, that [`assignment_value_hides`] hides (round 102a D-L1:
/// the next-line form of a value is judged as its same-line form).
fn same_line_value_hides(name: &str, value: &str) -> bool {
    let v = value.trim();
    let quoted = v.len() >= 2
        && ((v.starts_with('"') && v.ends_with('"')) || (v.starts_with('\'') && v.ends_with('\'')));
    if quoted {
        return assignment_value_hides(name, &v[1..v.len() - 1]);
    }
    if v.starts_with(['"', '\'']) {
        return true;
    }
    let v = v.trim_end_matches([',', ';']);
    !value_is_code(v) && assignment_value_hides(name, v)
}

/// Whether an unquoted value is itself a field (`role=admin`, `--user=x`,
/// `status=200`): the next field of a line whose own value was empty.
///
/// Round 102a D-H1: only a real field counts: a name that is a plain
/// identifier (a letter or `_` first, then letters, digits, `_`, `.` or `-`,
/// at most 64 characters, without a secret's shape: digits with capitals, or
/// digits in a word of 8 or more characters that [`literal_looks_secret`]
/// takes), up to two dashes before it, then `=` and a value that does not
/// open with another `=`. A value that holds `=` itself, as base64 padding
/// (`c2VjcmV0cGFzc3dvcmQ=`, `Zk3p...==`) or inside a token
/// (`Zk3p9Qw2=Lm8Rt5Yx`), is the value, not a field.
fn value_is_next_field(value: &str) -> bool {
    if !NEXT_FIELD_RE.is_match(value) {
        return false;
    }
    let v = value
        .strip_prefix("--")
        .or_else(|| value.strip_prefix('-'))
        .unwrap_or(value);
    let Some((name, rest)) = v.split_once('=') else {
        return false;
    };
    let digit = name.chars().any(|c| c.is_ascii_digit());
    let upper = name.chars().any(char::is_uppercase);
    let field_like = !name.is_empty()
        && name.len() <= 64
        && name.starts_with(|c: char| c.is_alphabetic() || c == '_')
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | '-'))
        && !(digit && (upper || literal_looks_secret(name)));
    field_like && !rest.is_empty() && !rest.starts_with('=')
}

/// Whether the separator of an assignment (`caps[1]` of the pattern, the name
/// and the gap included) has white space before its `=` (`name = value`,
/// `name\t=\tvalue`). Such a line is written for a value: an empty one is
/// never followed by another field on it (round 102a D-H1).
fn blank_before_equals(head: &str) -> bool {
    // Round 104a D-L1: `name := value` too.
    head.trim_end()
        .strip_suffix('=')
        .map(|h| h.strip_suffix(':').unwrap_or(h))
        .is_some_and(|h| h.ends_with([' ', '\t']))
}

/// Whether an unquoted value that opens with a field separator (`;`, `&`,
/// `|`) is the next field of a line whose own value was empty
/// (`Host=db;Password=;Pooling=true`, `a=1&password=&b=2`,
/// `password=|role=admin`), or a run of separators: not a value (round 102a
/// D-H1, D-L4). `password=&Zk3p9Qw2Lm8Rt5Yx`, whose rest is no field, is a
/// value.
fn separator_then_next_field(value: &str) -> bool {
    let Some(rest) = value.strip_prefix([';', '&', '|']) else {
        return false;
    };
    // Round 104a D-L1: a run of separators is passed over whole, and what
    // follows it is a value unless it is the next field (`token=&&Zk3p...`
    // was taken for an empty value).
    let rest = rest.trim_start_matches([';', '&', '|']);
    rest.is_empty() || value_is_next_field(rest)
}

/// Whether the would-be next field after an empty value (`password=
/// abcdefgh=xyz9Q`) holds a value with a secret's shape under a name that is
/// no secret name (round 104a D-L1): then it is the value, holding `=`, and
/// not a field. `role=admin`, `status=401` and `token=...` (whose own match
/// judges it) stay fields.
fn next_field_value_looks_secret(value: &str) -> bool {
    let v = value.trim_start_matches('-');
    let Some((name, rest)) = v.split_once('=') else {
        return false;
    };
    if is_secret_name(name) {
        return false;
    }
    let rest = rest.trim_end_matches([',', ';', ')']);
    let digit = rest.chars().any(|c| c.is_ascii_digit());
    let upper = rest.chars().any(|c| c.is_ascii_uppercase());
    let lower = rest.chars().any(|c| c.is_ascii_lowercase());
    (rest.len() >= 4 && digit && upper && lower) || literal_looks_secret(rest)
}

/// The type names a declaration's annotation may be made of on its own
/// (round 104a D-L2): the primitive types of TypeScript, Rust, Go, Python,
/// Java, C#, Kotlin and Swift.
fn is_primitive_type_name(word: &str) -> bool {
    const NAMES: &[&str] = &[
        "string",
        "String",
        "str",
        "number",
        "Number",
        "int",
        "Int",
        "integer",
        "Integer",
        "long",
        "Long",
        "short",
        "Short",
        "byte",
        "Byte",
        "char",
        "Char",
        "float",
        "Float",
        "double",
        "Double",
        "bool",
        "Bool",
        "boolean",
        "Boolean",
        "any",
        "unknown",
        "object",
        "Object",
        "void",
        "null",
        "undefined",
        "never",
        "bytes",
        "Bytes",
        "bytearray",
        "rune",
        "uint",
        "UInt",
        "i8",
        "i16",
        "i32",
        "i64",
        "i128",
        "isize",
        "u8",
        "u16",
        "u32",
        "u64",
        "u128",
        "usize",
        "f32",
        "f64",
        "int8",
        "int16",
        "int32",
        "int64",
        "uint8",
        "uint16",
        "uint32",
        "uint64",
        "float32",
        "float64",
        "Int32",
        "Int64",
        "UInt32",
        "UInt64",
        "decimal",
        "Decimal",
        "dynamic",
        "Any",
        "None",
        "NoneType",
        "Data",
        "Date",
        "bigint",
        "symbol",
        "SecretStr",
        "SecretBytes",
        "SecureString",
        "CharArray",
        "ByteArray",
    ];
    NAMES.contains(&word)
}

/// Where a type annotation that starts at `text[at..]` ends (round 104a
/// D-L2), when it is one: atoms joined by `|` or `&`, each an optional `&`,
/// `&'a`, `&mut`, `*` or `[]` prefix, a type name (a primitive, a PascalCase
/// name, or a path with `::` or `.`), generic arguments in `<...>` or
/// `[...]`, array brackets and a `?` or `!`. It must then be followed, on its
/// line, by `;`, `,`, `)`, `}`, `=`, `{` (C#'s `{ get; set; }`) or `>`; at the
/// end of the line it counts when it is a primitive, or holds generics, `?`,
/// `|`, `&`, `*` or brackets. `None` for anything else: `hunter22`, a quoted
/// value, `Zk3p9Qw2...`, a YAML word that is no type.
fn type_annotation_end(text: &str, at: usize) -> Option<usize> {
    let b = text.as_bytes();
    let line_end = text[at..].find(['\n', '\r']).map_or(text.len(), |i| at + i);
    let mut i = at;
    let mut atoms = 0usize;
    let mut decorated = false;
    let mut only_primitive = true;
    let skip_ws = |i: &mut usize| {
        while *i < line_end && matches!(b[*i], b' ' | b'\t') {
            *i += 1;
        }
    };
    loop {
        skip_ws(&mut i);
        // Prefixes.
        loop {
            if text[i..line_end].starts_with("&'") {
                decorated = true;
                i += 2;
                while i < line_end && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                    i += 1;
                }
                skip_ws(&mut i);
            } else if text[i..line_end].starts_with("&mut ") {
                decorated = true;
                i += 5;
            } else if i < line_end && matches!(b[i], b'&' | b'*') {
                decorated = true;
                i += 1;
            } else if text[i..line_end].starts_with("[]") {
                decorated = true;
                i += 2;
            } else {
                break;
            }
        }
        // The name, a path of words.
        let start = i;
        while i < line_end && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
            i += 1;
        }
        let word = &text[start..i];
        if word.is_empty()
            || !word.as_bytes()[0].is_ascii_alphabetic() && word.as_bytes()[0] != b'_'
        {
            return None;
        }
        let mut path = false;
        while text[i..line_end].starts_with("::")
            || (i < line_end
                && b[i] == b'.'
                && b.get(i + 1).is_some_and(|c| c.is_ascii_alphabetic()))
        {
            path = true;
            i += if b[i] == b':' { 2 } else { 1 };
            while i < line_end && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
        }
        let pascal = word.as_bytes()[0].is_ascii_uppercase()
            && word.bytes().all(|c| c.is_ascii_alphabetic())
            && word.bytes().any(|c| c.is_ascii_lowercase());
        let primitive = is_primitive_type_name(word);
        if !(primitive || pascal || path) {
            return None;
        }
        if !primitive {
            only_primitive = false;
        }
        atoms += 1;
        // Generic arguments and brackets, balanced, on the line.
        loop {
            if i < line_end && matches!(b[i], b'<' | b'[') {
                decorated = true;
                let mut depth = 0i32;
                while i < line_end {
                    match b[i] {
                        b'<' | b'[' | b'(' => depth += 1,
                        b'>' | b']' | b')' => {
                            depth -= 1;
                            if depth == 0 {
                                i += 1;
                                break;
                            }
                        }
                        // A lifetime (`&'static`) is no quote.
                        b'\'' if i > 0 && b[i - 1] == b'&' => {}
                        b'"' | b'\'' | b'=' | b';' => return None,
                        _ => {}
                    }
                    i += 1;
                }
                if depth != 0 {
                    return None;
                }
            } else if i < line_end && matches!(b[i], b'?' | b'!') {
                decorated = true;
                i += 1;
            } else {
                break;
            }
        }
        skip_ws(&mut i);
        if i < line_end && matches!(b[i], b'|' | b'&') && b.get(i + 1) != Some(&b[i]) {
            decorated = true;
            i += 1;
            continue;
        }
        break;
    }
    if atoms == 0 {
        return None;
    }
    if i >= line_end {
        return (decorated || only_primitive).then_some(i);
    }
    match b[i] {
        b';' | b',' | b')' | b'}' | b'{' | b'>' => Some(i),
        b'=' if b.get(i + 1) != Some(&b'=') => Some(i),
        _ => None,
    }
}

/// Round 106a S-M2/D-M5: the forms that carry a secret by position, each with
/// the secret name (`name`, judged by [`is_secret_name`]) and the opening
/// quote of its literal (`q`) or a bare value (`v`); a form that names no
/// secret (`kw`) is a keyword whose value is a password. Each is compiled on
/// first use, and only for a text that holds one of its literal words (the
/// first list), so ordinary output pays a substring search, not a regex.
/// C `#define`, `-DNAME=`, C++ brace initialization, CMake `set`/`option`,
/// make `?=`/`+=`, R `<-`, an Elixir attribute, Erlang `-define`, Kotlin
/// `to`, an HCL variable's default, redis.conf, Cisco `username`/`enable`,
/// MySQL `SET PASSWORD FOR`, `CREATE|ALTER USER ... PASSWORD "..."`,
/// Oracle's unquoted `IDENTIFIED BY`, PHP's `new PDO` and `mysqli_connect`.
const POSITIONAL_FORMS: &[(&[&str], &str)] = &[
    (
        &["define"],
        r#"(?m)^[ \t]*#[ \t]*define[ \t]+(?P<name>[A-Za-z_][A-Za-z0-9_]*)[ \t]+\(?[ \t]*(?:L|u8|u|U)?(?P<q>")"#,
    ),
    (
        &["-D"],
        r#"(?:^|[ \t'"])-D(?P<name>[A-Za-z_][A-Za-z0-9_]*)=(?P<v>\\?"[^"\s\\]+\\?"|[^\s"'\\]+)"#,
    ),
    (
        &["set", "SET", "Set", "option", "OPTION"],
        r#"(?i)(?-u:\b)(?:set|option)[ \t]*\([ \t]*(?P<name>[A-Za-z_][A-Za-z0-9_]*)[ \t]+(?P<q>")"#,
    ),
    (
        &["?=", "+="],
        r#"(?m)^[ \t]*(?:export[ \t]+|override[ \t]+)?(?P<name>[A-Z_][A-Z0-9_]*)[ \t]*(?:\?=|\+=)[ \t]*(?P<v>\S+)[ \t]*\r?$"#,
    ),
    (
        &["<-"],
        r#"(?m)^[ \t]*(?P<name>[A-Za-z_.][A-Za-z0-9_.]*)[ \t]*<<?-[ \t]*(?P<q>["'])"#,
    ),
    (
        &["@"],
        r#"(?m)^[ \t]*@(?P<name>[a-z_][A-Za-z0-9_]*)[ \t]+(?P<q>")"#,
    ),
    (
        &["-define"],
        r#"-define[ \t]*\([ \t]*(?P<name>[A-Za-z_][A-Za-z0-9_]*)[ \t]*,[ \t]*(?P<q>")"#,
    ),
    (
        &["\" to \"", "\"\tto\t\""],
        r#""(?P<name>[A-Za-z_][A-Za-z0-9_.\-]{0,63})"[ \t]+to[ \t]+(?P<q>")"#,
    ),
    (
        &["variable"],
        r#"(?s)(?-u:\b)variable[ \t]+"(?P<name>[A-Za-z_][A-Za-z0-9_\-]{0,63})"[ \t]*\{[^{}]{0,400}?(?-u:\b)default[ \t]*=[ \t]*(?P<q>")"#,
    ),
    (
        &["requirepass", "masterauth", "masteruser-password"],
        r#"(?m)^[ \t]*(?P<kw>requirepass|masterauth|masteruser-password)[ \t]+(?P<v>\S+)"#,
    ),
    (
        &["username"],
        r#"(?m)^[ \t]*username[ \t]+\S+[ \t]+(?:privilege[ \t]+[0-9]+[ \t]+)?(?P<kw>password|secret)[ \t]+(?:[0-9][ \t]+)?(?P<v>\S+)"#,
    ),
    (
        &["enable"],
        r#"(?m)^[ \t]*enable[ \t]+(?P<kw>password|secret)[ \t]+(?:level[ \t]+[0-9]+[ \t]+)?(?:[0-9][ \t]+)?(?P<v>\S+)"#,
    ),
    (
        &["set", "SET", "Set"],
        r#"(?i)(?-u:\b)SET[ \t]+(?P<kw>PASSWORD)[ \t]+FOR[ \t]+\S+[ \t]*=[ \t]*(?:PASSWORD[ \t]*\([ \t]*)?(?P<q>['"])"#,
    ),
    (
        &[
            "USER", "user", "User", "ROLE", "role", "Role", "LOGIN", "login", "Login",
        ],
        r#"(?i)(?-u:\b)(?:CREATE|ALTER)[ \t]+(?:USER|ROLE|LOGIN)(?-u:\b)[^;\n]*?(?-u:\b)(?P<kw>PASSWORD|IDENTIFIED[ \t]+BY)[ \t]*(?:=[ \t]*)?N?(?P<q>")"#,
    ),
    (
        &["IDENTIFIED", "identified", "Identified"],
        r#"(?i)(?-u:\b)(?P<kw>IDENTIFIED)[ \t]+BY[ \t]+(?P<v>[A-Za-z0-9_#$!%^*+\-.]+)"#,
    ),
    (
        // JSON `{"api": {"key": "..."}}`: the name is the pair of keys.
        &["\"key\""],
        r#"(?i)"(?P<kw>api|secret|access|private|auth|signing|account|shared|client|master|encryption)"[ \t]*:[ \t]*\{[ \t\r\n]*"key"[ \t]*:[ \t]*(?P<q>")"#,
    ),
    (
        // wpa_supplicant and hostapd: `psk="..."`, `wpa_passphrase=...`,
        // written as their parsers read them: the name, `=` with no space
        // before it, and the value. Round 108 D-L1: a statement of code
        // (`psk = make([]byte, hashLen)` in Go) is none, and was cut at its
        // first space.
        //
        // Round 110b (R109 D-L1, D-L2): hostapd's raw `wpa_psk=`, and white
        // space around `=` as an INI file or a script writes it (`psk =
        // "..."`); a statement of code is still none (`value_is_code`).
        &["psk", "wpa_passphrase", "sae_password"],
        r#"(?m)^[ \t]*(?P<kw>wpa_psk|psk|wpa_passphrase|sae_password)[ \t]*=[ \t]*(?P<q>["'])"#,
    ),
    (
        // A bare value is the rest of the line (a raw PSK is 64 hex digits;
        // a hostapd passphrase may hold spaces).
        &["psk", "wpa_passphrase", "sae_password"],
        r#"(?m)^[ \t]*(?P<kw>wpa_psk|psk|wpa_passphrase|sae_password)[ \t]*=[ \t]*(?P<line>[^\s"'][^\r\n]*?)[ \t]*\r?$"#,
    ),
    (
        // R's right assignment: `"..." -> api_token`.
        &["->"],
        r#"(?P<q>["'])(?:[^"'\\\r\n]|\\.)*["'][ \t]*->>?[ \t]*(?P<name>[A-Za-z_.][A-Za-z0-9_.]*)"#,
    ),
    (
        &["PDO"],
        r#"(?-u:\b)new[ \t]+(?P<kw>PDO)[ \t]*\([^,()]+,[ \t]*(?:'[^'\n]*'|"[^"\n]*"|\$[A-Za-z0-9_]+)[ \t]*,[ \t]*(?P<q>['"])"#,
    ),
    (
        &["mysql"],
        r#"(?-u:\b)(?P<kw>mysqli_connect|mysql_connect|new[ \t]+mysqli)[ \t]*\([^,()]+,[ \t]*(?:'[^'\n]*'|"[^"\n]*"|\$[A-Za-z0-9_]+)[ \t]*,[ \t]*(?P<q>['"])"#,
    ),
];

/// The compiled [`POSITIONAL_FORMS`], each built when it is first needed.
static POSITIONAL_FORM_RES: [std::sync::OnceLock<regex::Regex>; POSITIONAL_FORMS.len()] =
    [const { std::sync::OnceLock::new() }; POSITIONAL_FORMS.len()];

lazy_static::lazy_static! {
    /// A call whose first argument is a quoted secret name and whose second is
    /// a quoted literal, on its line or the next (round 104a D-M2): PHP's
    /// `define('DB_PASSWORD', '...')`, and every setter of the same shape.
    /// Group 1 is the name, group 2 the opening quote of the value.
    static ref KEYWORD_CALL_RE: regex::Regex = regex::Regex::new(
        r#"(?:(?-u:\b)[A-Za-z_][A-Za-z0-9_.:>-]*|\$[A-Za-z_][A-Za-z0-9_]*)[ \t]*\([ \t]*["']([A-Za-z_][A-Za-z0-9_.\-]{0,63})["'][ \t]*,\s*(?:[rbfuRBFU]{1,2}|@)?(["'`])"#
    ).unwrap();
    /// PowerShell's `ConvertTo-SecureString "..." -AsPlainText` (also with
    /// `-String`). Group 1 is the opening quote of the value.
    static ref SECURE_STRING_RE: regex::Regex = regex::Regex::new(
        r#"(?i)(?-u:\b)ConvertTo-SecureString[ \t]+(?:-String[ \t]+)?(["'])"#
    ).unwrap();
    /// A placeholder with a default, `${NAME:default}` (Spring, Docker
    /// Compose's `${NAME:-default}`): group 1 is the name, group 2 the
    /// default.
    static ref PLACEHOLDER_DEFAULT_RE: regex::Regex = regex::Regex::new(
        r#"\$\{([A-Za-z_][A-Za-z0-9_.\-]{0,63}):-?([^}\s$-][^}\r\n]*)\}"#
    ).unwrap();
    /// SQL that sets a password: `CREATE USER ... PASSWORD '...'`, `ALTER
    /// ROLE ... WITH PASSWORD '...'`, `IDENTIFIED BY '...'` (also `BY
    /// PASSWORD` and `WITH plugin BY`), `SET PASSWORD ... = '...'` and
    /// `PASSWORD('...')`. Group 1 is the opening quote.
    static ref SQL_PASSWORD_RE: regex::Regex = regex::Regex::new(
        r#"(?i)(?:(?-u:\b)(?:ENCRYPTED[ \t]+|UNENCRYPTED[ \t]+)?PASSWORD[ \t]*(?:=[ \t]*)?(?:PASSWORD[ \t]*)?(?:\([ \t]*)?|(?-u:\b)IDENTIFIED[ \t]+(?:WITH[ \t]+[A-Za-z0-9_]+[ \t]+)?(?:BY|AS)[ \t]+(?:PASSWORD[ \t]+)?)(')"#
    ).unwrap();
    /// The word `INSERT`, where [`sql_insert_spans`] reads a statement.
    /// The words that open an SQL statement whose columns are named before
    /// its values: `INSERT`, `REPLACE` (round 110b) and `COPY`.
    static ref SQL_STATEMENT_WORD_RE: regex::Regex =
        regex::Regex::new(r#"(?i)(?-u:\b)(?:INSERT|REPLACE|COPY)(?-u:\b)"#).unwrap();
    /// `SELECT`, whose list may name a literal by its alias (round 110b).
    static ref SQL_SELECT_WORD_RE: regex::Regex =
        regex::Regex::new(r#"(?i)(?-u:\b)SELECT(?-u:\b)"#).unwrap();
    /// A password hash in the formats `crypt(3)`, `htpasswd` and LDAP write
    /// (round 106a B-H4: the marker names what it is; the `user:secret` line
    /// shape it replaces hid `f.txt:line` grep output and `img:tag` lists).
    /// Group 1 is the hash after its marker.
    static ref CRYPT_HASH_RE: regex::Regex = regex::Regex::new(
        r#"(?:\$(?:apr1|1|5|6|md5)\$[./A-Za-z0-9]{1,16}\$|\$2[abxy]?\$[0-9]{2}\$|\$y\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{1,64}\$|\{(?:SHA|SSHA|SHA256|SSHA256|SHA512|SSHA512|SMD5|MD5|CRYPT|PBKDF2(?:-SHA256|-SHA512)?)\})([./A-Za-z0-9+=$]{8,})"#
    ).unwrap();
}

/// The body of the quoted literal whose opening quote is at `text[q]`, as a
/// byte range (a backslash escapes the next character); `None` when it is not
/// closed on its line, or is empty.
fn literal_body_at(text: &str, q: usize) -> Option<std::ops::Range<usize>> {
    let b = text.as_bytes();
    let quote = *b.get(q)?;
    let mut j = q + 1;
    while j < b.len() {
        match b[j] {
            b'\\' => j += 2,
            b'\n' | b'\r' => return None,
            c if c == quote => return (j > q + 1).then_some(q + 1..j),
            _ => j += 1,
        }
    }
    None
}

/// Whether a literal that code passes beside a secret name is hidden (round
/// 106a, CI on round 104: a call's second argument, `define('DB_PASSWORD',
/// '...')`, `os.environ.get("DB_PASSWORD", "changeit_not_here")`, and a
/// placeholder's default, `${DB_PASSWORD:-changeme}`): by the documented rule
/// for the quoted literals of a code value, only when it looks like a secret
/// (8 or more characters, no white space, letters mixed with digits or case).
/// A default, a label (`form.addField("password", "Password")`) or a
/// placeholder word shows.
fn code_literal_hides(name: &str, body: &str) -> bool {
    body != REDACTION_MARKER
        && !body.contains(REDACTION_MARKER)
        && !is_variable_reference(body)
        && assignment_value_hides(name, body)
        && literal_looks_secret(body)
}

/// Whether a literal found by a keyword form under `name` is hidden: as a
/// quoted value under that name is, and with no white space unless it looks
/// like a secret (a phrase is a label: `__('password', 'Your password')`).
fn keyword_literal_hides(name: &str, body: &str) -> bool {
    body != REDACTION_MARKER
        && !body.contains(REDACTION_MARKER)
        && !is_variable_reference(body)
        && assignment_value_hides(name, body)
        && (literal_looks_secret(body) || !body.contains(char::is_whitespace))
}

/// The literals of [`POSITIONAL_FORMS`] and of the secret columns of an SQL
/// `INSERT` (round 106a S-M2/D-M5).
fn positional_spans(text: &str, spans: &mut Vec<std::ops::Range<usize>>) {
    let bare = |r: std::ops::Range<usize>| {
        let v = &text[r.clone()];
        let lead = v.len() - v.trim_start_matches(['"', '\'', '\\']).len();
        let trail = v.len() - v.trim_end_matches(['"', '\'', '\\', ';', ',']).len();
        (r.start + lead)..r.end.saturating_sub(trail).max(r.start + lead)
    };
    for (k, (words, pattern)) in POSITIONAL_FORMS.iter().enumerate() {
        if !words.iter().any(|w| text.contains(w)) {
            continue;
        }
        let re = POSITIONAL_FORM_RES[k].get_or_init(|| regex::Regex::new(pattern).unwrap());
        for c in re.captures_iter(text) {
            let name = match (c.name("name"), c.name("kw")) {
                (Some(n), _) => {
                    if !is_secret_name(n.as_str()) {
                        continue;
                    }
                    n.as_str()
                }
                (None, Some(_)) => "password",
                (None, None) => continue,
            };
            let r = if let Some(q) = c.name("q") {
                match literal_body_at(text, q.start()) {
                    Some(r) => r,
                    None => continue,
                }
            } else if let Some(v) = c.name("v") {
                bare(v.range())
            } else if let Some(line) = c.name("line") {
                // A value that is code is no literal (round 108 D-L1).
                if value_is_code(line.as_str()) {
                    continue;
                }
                line.range()
            } else {
                continue;
            };
            let body = &text[r.clone()];
            if body.is_empty()
                || body.eq_ignore_ascii_case("values")
                || body.starts_with([':', '&', '$', '@', '?'])
            {
                continue;
            }
            // Round 108 D-L1: a C `#define` is judged as a literal that code
            // passes is (`#define FM_KEY_SBI "SBI\032"` and `#define
            // X_KEYGEN_ML_DSA "ML-DSA"` in system headers are constants, not
            // secrets); a value that looks like a secret is hidden.
            //
            // Round 110b S-L1: that looks-like rule is for a name that only
            // might be a secret's (`KEY` in `FM_KEY_SBI`); under a name that
            // is a secret's (`DB_PASSWORD`, `SECRET_KEY`, `AUTH_TOKEN`) the
            // literal is judged as the value of an assignment to that name
            // is, so `#define WIFI_PASSWORD "sunshine"` is hidden as
            // `password = "sunshine"` is.
            let hides = if k == DEFINE_FORM {
                if strong_secret_name(name) {
                    body != REDACTION_MARKER
                        && !body.contains(REDACTION_MARKER)
                        && !is_variable_reference(body)
                        && assignment_value_hides(name, body)
                } else {
                    code_literal_hides(name, body)
                }
            } else {
                keyword_literal_hides(name, body)
            };
            if hides {
                spans.push(r);
            }
        }
    }
    brace_init_spans(text, spans);
    sql_insert_spans(text, spans);
}

/// Whether `name` is a secret's name by the words it ends with, not only by a
/// `KEY` in it (round 110b S-L1): a word `password`, `passwd`, `passphrase`,
/// `pass`, `pwd`, `secret`, `token`, `apikey`, `credential`,
/// `credentials` or `psk`, or a pair `api key`, `private key`, `secret key`, `access
/// key`, `auth key` or `signing key`, last in a name [`is_secret_name`] takes
/// (a number after it is passed over). `FM_KEY_SBI`, `X_KEYGEN_ML_DSA` and
/// `TOKEN_KIND_IDENT` are not such names; `DB_PASSWORD`, `SECRET_KEY` and
/// `AUTH_TOKEN` are.
fn strong_secret_name(name: &str) -> bool {
    const WORDS: &[&str] = &[
        "password",
        "passwords",
        "passwd",
        "passphrase",
        "pass",
        "pwd",
        "secret",
        "secrets",
        "token",
        "apikey",
        "credential",
        "credentials",
        "psk",
    ];
    const PAIRS: &[(&str, &str)] = &[
        ("api", "key"),
        ("private", "key"),
        ("secret", "key"),
        ("access", "key"),
        ("auth", "key"),
        ("signing", "key"),
    ];
    if !is_secret_name(name) {
        return false;
    }
    let mut segs = name_segments(&fold_confusables(name));
    // `PASSWORD_2` is the second password.
    while segs.len() > 1
        && segs
            .last()
            .is_some_and(|s| s.bytes().all(|c| c.is_ascii_digit()))
    {
        segs.pop();
    }
    // The word ends the name: after it, a word says what the constant is
    // about the secret (`TOKEN_KIND_IDENT`, `PASSWORD_PROMPT`).
    let n = segs.len();
    segs.last().is_some_and(|s| WORDS.contains(&s.as_str()))
        || (n >= 2 && PAIRS.contains(&(segs[n - 2].as_str(), segs[n - 1].as_str())))
}

/// The index of the C `#define` form in [`POSITIONAL_FORMS`].
const DEFINE_FORM: usize = 0;

/// C++ brace initialization of a secret name with a literal (round 106a
/// S-M2), read as a declaration is (round 108 D-M2: the form fit one line's
/// shape, so `api_key { "..." }`, with a space inside the braces as
/// clang-format writes it, printed): the name is the word before `{`, after
/// a type (a word or `>`, then white space, `*` or `&`), and the literal is
/// the first token inside the braces, after white space, line breaks,
/// comments and an encoding prefix (`L`, `u8`, `u`, `U`, `@`).
///
/// Round 110b S-M2, the other ways C++ writes the same declaration: direct
/// initialization, `std::string password("...")` and `QString
/// password("...")`, whose literal is the only argument; an array, `const
/// char password[] = {"..."}`; a comment between the name and the brace
/// (`api_key /* prod */ { ... }`); braces or a constructor around the
/// literal (`{{"..."}}`, `{ std::string("...") }`); a raw string
/// (`R"(...)"`, `u8R"x(...)x"`); and adjacent literals, which the compiler
/// joins (`{ "Zk3p" "9Qw2..." }`), judged joined and hidden whole. A brace
/// list whose first literal is a secret's name (`{{"password", "..."}}`, a
/// map's initializer) has the literal after it judged under that name.
fn brace_init_spans(text: &str, spans: &mut Vec<std::ops::Range<usize>>) {
    let b = text.as_bytes();
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    for open in memchr::memchr2_iter(b'{', b'(', b) {
        let paren = b[open] == b'(';
        if !paren {
            secret_pair_in_braces(text, open, spans);
        }
        // Back from the opener over white space and comments, then (for a
        // brace) an `=` and an array's dimensions, to the name.
        let mut i = skip_back_space_comments(b, open);
        let mut assigned = false;
        if !paren && i > 0 && b[i - 1] == b'=' {
            if i >= 2 && matches!(b[i - 2], b'=' | b'!' | b'<' | b'>' | b'+' | b'-') {
                continue;
            }
            assigned = true;
            i = skip_back_space_comments(b, i - 1);
        }
        let mut dims = false;
        if !paren {
            while i > 0 && b[i - 1] == b']' {
                let Some(o) = b[..i - 1].iter().rposition(|&c| c == b'[') else {
                    break;
                };
                if i - 1 - o > 64 || b[o + 1..i - 1].contains(&b'\n') {
                    break;
                }
                dims = true;
                i = skip_back_space_comments(b, o);
            }
        }
        let name_end = i;
        while i > 0 && word(b[i - 1]) {
            i -= 1;
        }
        let name_start = i;
        if name_start == name_end || b[name_start].is_ascii_digit() {
            continue;
        }
        let mut j = name_start;
        while j > 0 && matches!(b[j - 1], b' ' | b'\t' | b'*' | b'&') {
            j -= 1;
        }
        if j == name_start || j == 0 || !(word(b[j - 1]) || b[j - 1] == b'>') {
            continue;
        }
        let mut t = j;
        while t > 0 && word(b[t - 1]) {
            t -= 1;
        }
        // A keyword before the word makes no declaration.
        if matches!(
            &text[t..j],
            "return"
                | "else"
                | "do"
                | "case"
                | "namespace"
                | "struct"
                | "class"
                | "enum"
                | "union"
                | "throw"
                | "new"
                | "goto"
                | "typedef"
                | "using"
                | "operator"
                | "co_return"
                | "co_yield"
                // A function or module header in other languages (Perl's
                // `sub product_tokens {` then `"libwww-perl/..."`).
                | "sub"
                | "fn"
                | "func"
                | "fun"
                | "function"
                | "def"
                | "proc"
                | "package"
                | "module"
                | "interface"
                | "trait"
                | "impl"
                | "mod"
                | "object"
                | "record"
                | "extends"
                | "implements"
                // A statement or an expression, not a type (`if
                // password("x")`, `print token("x")`).
                | "if"
                | "elif"
                | "while"
                | "for"
                | "switch"
                | "catch"
                | "sizeof"
                | "await"
                | "yield"
                | "assert"
                | "print"
                | "echo"
                | "not"
                | "and"
                | "or"
                | "in"
                | "is"
                | "when"
                | "unless"
                | "until"
                | "call"
                | "async"
                | "static_assert"
                | "decltype"
                | "typeof"
        ) {
            continue;
        }
        let name = &text[name_start..name_end];
        if !is_secret_name(name) {
            continue;
        }
        let Some(lit) = first_initializer_literal(text, open + 1) else {
            continue;
        };
        // Direct initialization, an `=` and an array take the literal as the
        // whole initializer: `password("x")` and `= {"x"}`, not a call's
        // first argument or a list's first element of many.
        let strict = paren || assigned || dims;
        if strict {
            let closes = next_code_token(b, lit.end).map(|k| b[k]);
            let ok = if paren {
                closes == Some(b')')
            } else {
                matches!(closes, Some(b'}' | b','))
            };
            if !ok {
                continue;
            }
        }
        if keyword_literal_hides(name, &lit.joined) {
            spans.push(lit.span);
        }
    }
}

/// The literal a declaration's initializer opens with, read from `from`
/// (just after the opening brace or parenthesis): inner braces and
/// parentheses and a constructor's name (`std::string(`, `QString{`) are
/// passed over, then an encoding prefix, then a string literal, a raw string
/// (`R"delim(...)delim"`) or adjacent literals the compiler joins. `span` is
/// what is hidden (from the first body to the last), `joined` the text the
/// literals spell, and `end` the byte after the last closing quote.
struct InitLiteral {
    span: std::ops::Range<usize>,
    joined: String,
    end: usize,
}

fn first_initializer_literal(text: &str, from: usize) -> Option<InitLiteral> {
    let b = text.as_bytes();
    let mut q = next_code_token(b, from)?;
    for _ in 0..4 {
        match b[q] {
            b'{' | b'(' => {
                q = next_code_token(b, q + 1)?;
                continue;
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                // A constructor's name: a path of words joined by `::` or `.`,
                // with template arguments, then `(` or `{`.
                let mut k = q;
                while k < b.len()
                    && k - q < 128
                    && (b[k].is_ascii_alphanumeric()
                        || matches!(b[k], b'_' | b':' | b'.' | b'<' | b'>'))
                {
                    k += 1;
                }
                // An encoding or raw prefix is no constructor.
                if b.get(k) == Some(&b'"') {
                    break;
                }
                let after = next_code_token(b, k)?;
                if matches!(b[after], b'(' | b'{') {
                    q = next_code_token(b, after + 1)?;
                    continue;
                }
                return None;
            }
            _ => break,
        }
    }
    let mut pieces: Vec<std::ops::Range<usize>> = Vec::new();
    let mut end = q;
    let mut at = q;
    while let Some((body, close)) = c_literal_at(text, at) {
        pieces.push(body);
        end = close + 1;
        match next_code_token(b, end) {
            Some(n) if c_literal_at(text, n).is_some() => at = n,
            _ => break,
        }
    }
    let first = pieces.first()?.start;
    let last = pieces.last()?.end;
    let joined: String = pieces.iter().map(|r| &text[r.clone()]).collect();
    Some(InitLiteral {
        span: first..last,
        joined,
        end,
    })
}

/// A C or C++ string literal at `text[at..]`, with its encoding prefix (`L`,
/// `u8`, `u`, `U`, `@`): the byte range of its body and the index of its
/// closing quote. A raw string (`R"delim(body)delim"`, also after a prefix)
/// may span lines; an ordinary literal ends on its line.
fn c_literal_at(text: &str, at: usize) -> Option<(std::ops::Range<usize>, usize)> {
    let b = text.as_bytes();
    let mut q = at;
    for prefix in ["u8", "L", "u", "U", "@"] {
        if text[q..].starts_with(prefix)
            && matches!(b.get(q + prefix.len()), Some(b'"') | Some(b'R'))
        {
            q += prefix.len();
            break;
        }
    }
    if b.get(q) == Some(&b'R') && b.get(q + 1) == Some(&b'"') {
        let open = q + 2;
        let paren = open
            + b[open..b.len().min(open + 17)]
                .iter()
                .position(|&c| c == b'(')?;
        let delim = &text[open..paren];
        if delim.contains([' ', '\\', ')', '\t', '\n']) {
            return None;
        }
        let closing = format!("){delim}\"");
        let limit = b.len().min(paren + 1 + 4096);
        let rel = memchr::memmem::find(&b[paren + 1..limit], closing.as_bytes())?;
        let body = paren + 1..paren + 1 + rel;
        return (!body.is_empty()).then(|| (body.clone(), body.end + closing.len() - 1));
    }
    if b.get(q) != Some(&b'"') {
        return None;
    }
    let body = literal_body_at(text, q)?;
    let close = body.end;
    Some((body, close))
}

/// Back from `i` over white space, line breaks and `/* ... */` comments; the
/// index just after the code before them.
fn skip_back_space_comments(b: &[u8], mut i: usize) -> usize {
    for _ in 0..16 {
        while i > 0 && matches!(b[i - 1], b' ' | b'\t' | b'\r' | b'\n') {
            i -= 1;
        }
        if i >= 2 && b[i - 2] == b'*' && b[i - 1] == b'/' {
            let lo = i.saturating_sub(4096);
            match memchr::memmem::rfind(&b[lo..i - 2], b"/*") {
                Some(o) => i = lo + o,
                None => return i,
            }
        } else {
            break;
        }
    }
    i
}

/// A brace list whose first element is a literal naming a secret and whose
/// second is a literal (`{"password", "..."}`, an entry of a map's
/// initializer): the second is judged under that name.
fn secret_pair_in_braces(text: &str, open: usize, spans: &mut Vec<std::ops::Range<usize>>) {
    let b = text.as_bytes();
    let Some(k) = next_code_token(b, open + 1) else {
        return;
    };
    if b[k] != b'"' {
        return;
    }
    let Some(key) = literal_body_at(text, k) else {
        return;
    };
    let name = &text[key.clone()];
    if name.len() > 64 || !is_secret_name(name) {
        return;
    }
    let Some(comma) = next_code_token(b, key.end + 1) else {
        return;
    };
    if b[comma] != b',' {
        return;
    }
    let Some(v) = next_code_token(b, comma + 1) else {
        return;
    };
    let Some(lit) = first_initializer_literal(text, v) else {
        return;
    };
    // A label that spells the name (`{"password", "Password"}`) is no secret.
    if next_code_token(b, lit.end).map(|e| b[e]) == Some(b'}')
        && !lit.joined.eq_ignore_ascii_case(name)
        && keyword_literal_hides(name, &lit.joined)
    {
        spans.push(lit.span);
    }
}

/// Where the next token of C-like or SQL code starts at or after `i`: white
/// space, line breaks and comments (`/* */`, `//` and `--` to the end of the
/// line) are passed over, for at most 4 KiB. Every search stays inside those
/// 4 KiB (round 110b, R109 D-L3: a `/*` never closed was searched to the end
/// of the text from each declaration, which made a file of such lines
/// quadratic).
fn next_code_token(b: &[u8], mut i: usize) -> Option<usize> {
    let limit = i.saturating_add(4096).min(b.len());
    while i < limit {
        match b[i] {
            b' ' | b'\t' | b'\r' | b'\n' => i += 1,
            b'/' if b.get(i + 1) == Some(&b'*') => {
                let from = (i + 2).min(limit);
                i = memchr::memmem::find(&b[from..limit], b"*/").map(|e| from + e + 2)?;
            }
            b'/' if b.get(i + 1) == Some(&b'/') => {
                i = memchr::memchr(b'\n', &b[i..limit]).map_or(limit, |e| i + e);
            }
            b'-' if b.get(i + 1) == Some(&b'-') => {
                i = memchr::memchr(b'\n', &b[i..limit]).map_or(limit, |e| i + e);
            }
            _ => return Some(i),
        }
    }
    None
}

/// The body of the SQL string literal whose opening quote is at `b[q]` (`'`
/// or `"`; a doubled quote or a backslash escapes), as a byte range; `None`
/// when it is not closed within 4 KiB.
fn sql_literal_at(b: &[u8], q: usize) -> Option<std::ops::Range<usize>> {
    let quote = *b.get(q)?;
    let limit = q.saturating_add(4096).min(b.len());
    let mut j = q + 1;
    while j < limit {
        match b[j] {
            b'\\' => j += 2,
            c if c == quote && b.get(j + 1) == Some(&quote) => j += 2,
            c if c == quote => return Some(q + 1..j),
            _ => j += 1,
        }
    }
    None
}

/// The secret columns of an SQL `INSERT INTO t (cols) VALUES (...), (...)`,
/// paired with each row by position (round 106a D-M5), read as a statement
/// is (round 108 D-M2: the form had to fit one line, so a seed file's
/// `INSERT` over several lines printed): line breaks and comments may come
/// between any two tokens, every row is read, and a value that is an
/// expression (`crypt('...', gen_salt('bf'))`) has each of its literals
/// judged under its column.
///
/// Round 110b S-M2, the statements beside it, read by the same tokeniser:
/// `REPLACE INTO` and `INSERT OR REPLACE`/`INSERT IGNORE` (the same shape),
/// `INSERT INTO t (cols) SELECT ...` (the select list paired with the
/// columns), a literal named by its alias anywhere a select list is read
/// (`SELECT '...' AS password`, as a `MERGE ... USING (SELECT ...)` source
/// writes it), PostgreSQL's dollar-quoted literals (`$$...$$`,
/// `$tag$...$tag$`), literals joined by `||` (judged joined, and hidden
/// whole), and the rows of `COPY t (cols) FROM stdin`, paired with the
/// columns by position up to `\.`.
fn sql_insert_spans(text: &str, spans: &mut Vec<std::ops::Range<usize>>) {
    let b = text.as_bytes();
    let has = |w: &str| {
        memchr::memmem::find(b, w.as_bytes()).is_some()
            || memchr::memmem::find(b, w.to_ascii_lowercase().as_bytes()).is_some()
    };
    let (insert, select, copy) = (has("INSERT") || has("REPLACE"), has("SELECT"), has("COPY"));
    if !(insert || select || copy) {
        return;
    }
    let keyword_at = |i: usize, kw: &str| sql_keyword_at(b, i, kw);
    if insert || copy {
        for m in SQL_STATEMENT_WORD_RE.find_iter(text) {
            let is_copy = m.as_str().eq_ignore_ascii_case("copy");
            let Some(mut i) = next_code_token(b, m.end()) else {
                continue;
            };
            if !is_copy {
                // `INSERT OR REPLACE`, `INSERT IGNORE`, `INSERT LOW_PRIORITY`.
                for _ in 0..3 {
                    let skip = [
                        "or replace",
                        "or ignore",
                        "or abort",
                        "or rollback",
                        "or fail",
                    ]
                    .iter()
                    .find(|kw| {
                        let (a, z) = kw.split_once(' ').unwrap_or((kw, ""));
                        keyword_at(i, a)
                            && next_code_token(b, i + a.len()).is_some_and(|n| keyword_at(n, z))
                    })
                    .map(|kw| {
                        let (a, z) = kw.split_once(' ').unwrap_or((kw, ""));
                        next_code_token(b, i + a.len()).map_or(i, |n| n + z.len())
                    })
                    .or_else(|| {
                        ["ignore", "low_priority", "delayed", "high_priority"]
                            .iter()
                            .find(|kw| keyword_at(i, kw))
                            .map(|kw| i + kw.len())
                    });
                    match skip.and_then(|e| next_code_token(b, e)) {
                        Some(n) => i = n,
                        None => break,
                    }
                }
                if !keyword_at(i, "into") {
                    continue;
                }
                let Some(t) = next_code_token(b, i + 4) else {
                    continue;
                };
                i = t;
            }
            let table = i;
            while i < b.len()
                && (b[i].is_ascii_alphanumeric()
                    || matches!(b[i], b'_' | b'.' | b'$' | b'"' | b'`' | b'[' | b']'))
            {
                i += 1;
            }
            if i == table {
                continue;
            }
            let Some(open) = next_code_token(b, i) else {
                continue;
            };
            if b[open] != b'(' {
                continue;
            }
            let Some(close) = b[open + 1..b.len().min(open + 1 + 4096)]
                .iter()
                .position(|&c| c == b')' || c == b'(')
                .map(|e| open + 1 + e)
            else {
                continue;
            };
            if b[close] != b')' {
                continue;
            }
            let cols: Vec<&str> = text[open + 1..close]
                .split(',')
                .map(|w| w.trim().trim_matches(['`', '"', '[', ']']))
                .collect();
            if !cols.iter().any(|w| is_secret_name(w)) {
                continue;
            }
            let Some(v) = next_code_token(b, close + 1) else {
                continue;
            };
            if is_copy {
                copy_rows_spans(text, v, &cols, spans);
                continue;
            }
            if keyword_at(v, "select") {
                let (items, _) = sql_list_items(text, v + 6, false);
                for (col, item) in items.iter().enumerate() {
                    let name = item
                        .alias
                        .as_deref()
                        .filter(|a| is_secret_name(a))
                        .or_else(|| cols.get(col).copied().filter(|w| is_secret_name(w)));
                    if let Some(name) = name {
                        sql_item_spans(text, name, item, spans);
                    }
                }
                continue;
            }
            i = if keyword_at(v, "values") {
                v + 6
            } else if keyword_at(v, "value") {
                v + 5
            } else {
                continue;
            };
            // Each row.
            for _ in 0..100_000 {
                let Some(row) = next_code_token(b, i) else {
                    break;
                };
                if b[row] != b'(' {
                    break;
                }
                let (items, end) = sql_list_items(text, row + 1, true);
                let Some(end) = end else {
                    break;
                };
                for (col, item) in items.iter().enumerate() {
                    if let Some(name) = cols.get(col).filter(|w| is_secret_name(w)) {
                        sql_item_spans(text, name, item, spans);
                    }
                }
                i = end;
                match next_code_token(b, i) {
                    Some(c) if b[c] == b',' => i = c + 1,
                    _ => break,
                }
            }
        }
    }
    // A literal named by its alias in any select list: `SELECT 'x' AS
    // password`, `USING (SELECT ... AS api_key)`.
    if select {
        for m in SQL_SELECT_WORD_RE.find_iter(text) {
            let (items, _) = sql_list_items(text, m.end(), false);
            for item in &items {
                if let Some(name) = item.alias.as_deref().filter(|a| is_secret_name(a)) {
                    sql_item_spans(text, name, item, spans);
                }
            }
        }
    }
}

/// Whether the SQL keyword `kw` (any case) starts at `b[i]` and ends there.
fn sql_keyword_at(b: &[u8], i: usize, kw: &str) -> bool {
    b.len() >= i + kw.len()
        && b[i..i + kw.len()].eq_ignore_ascii_case(kw.as_bytes())
        && !b
            .get(i + kw.len())
            .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
        && !(i > 0 && (b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_'))
}

/// One item of an SQL value or select list: its literals, as chains (a chain
/// is literals joined by `||`, which SQL concatenates), and its alias (`AS
/// name`, or a name written right after a literal).
#[derive(Default)]
struct SqlItem {
    chains: Vec<Vec<std::ops::Range<usize>>>,
    alias: Option<String>,
}

/// The items of an SQL list from `i`: a row's values up to its closing `)`
/// (`in_parens`, read for at most 64 KiB), or a select list (at most 16 KiB) up to a clause keyword (`FROM`, `WHERE`,
/// ...), a `;` or a `)` that closes an enclosing parenthesis. Items are split
/// at commas outside parentheses. Returns the items and, for a row, the index
/// just past its `)` (`None` when it never closes).
fn sql_list_items(text: &str, mut i: usize, in_parens: bool) -> (Vec<SqlItem>, Option<usize>) {
    const CLAUSES: &[&str] = &[
        "from",
        "where",
        "union",
        "group",
        "order",
        "limit",
        "on",
        "returning",
        "into",
        "having",
        "window",
        "except",
        "intersect",
        "when",
        "then",
        "using",
        "values",
    ];
    let b = text.as_bytes();
    let mut items: Vec<SqlItem> = vec![SqlItem::default()];
    let mut depth = 0usize;
    // The chain being built, and whether the last token was a literal.
    let mut chain: Vec<std::ops::Range<usize>> = Vec::new();
    let mut after_literal = false;
    let mut want_alias = false;
    // A row is read to its end; a select list is short, and prose that says
    // "select" with no clause after it is not read for long.
    let limit = b
        .len()
        .min(i.saturating_add(if in_parens { 64 << 10 } else { 16 << 10 }));
    let flush = |items: &mut Vec<SqlItem>, chain: &mut Vec<std::ops::Range<usize>>| {
        if !chain.is_empty() {
            if let Some(it) = items.last_mut() {
                it.chains.push(std::mem::take(chain));
            }
        }
    };
    while i < limit {
        match b[i] {
            b'\'' | b'"' => {
                let Some(r) = sql_literal_at(b, i) else {
                    break;
                };
                i = r.end + 1;
                chain.push(r);
                after_literal = true;
                want_alias = false;
                continue;
            }
            b'$' => {
                if let Some((r, end)) = sql_dollar_literal_at(b, i) {
                    i = end;
                    chain.push(r);
                    after_literal = true;
                    want_alias = false;
                    continue;
                }
                i += 1;
            }
            b'|' if b.get(i + 1) == Some(&b'|') && after_literal => {
                // The chain goes on through the operator.
                i += 2;
                after_literal = false;
                continue;
            }
            b' ' | b'\t' | b'\r' | b'\n' => {
                i += 1;
                continue;
            }
            b'-' if b.get(i + 1) == Some(&b'-') => {
                i = memchr::memchr(b'\n', &b[i..limit]).map_or(limit, |e| i + e);
                continue;
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                // A comment is looked for within 4 KiB; one never closed
                // ends the list (round 110b, R109 D-L3).
                let from = (i + 2).min(limit);
                let to = limit.min(from + 4096);
                match memchr::memmem::find(&b[from..to], b"*/") {
                    Some(e) => i = from + e + 2,
                    None => break,
                }
                continue;
            }
            b'(' => {
                depth += 1;
                i += 1;
            }
            b')' if depth > 0 => {
                depth -= 1;
                i += 1;
            }
            b')' => {
                flush(&mut items, &mut chain);
                return (items, in_parens.then_some(i + 1));
            }
            b',' if depth == 0 => {
                flush(&mut items, &mut chain);
                items.push(SqlItem::default());
                i += 1;
            }
            b';' => break,
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let start = i;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || matches!(b[i], b'_' | b'.')) {
                    i += 1;
                }
                let w = &text[start..i];
                if depth == 0 && !in_parens && CLAUSES.iter().any(|k| w.eq_ignore_ascii_case(k)) {
                    break;
                }
                if depth == 0 && w.eq_ignore_ascii_case("as") {
                    want_alias = true;
                    after_literal = false;
                    continue;
                }
                // A prefix of a literal (`E'..'`, `N'..'`) is no alias.
                let prefix = matches!(b.get(i), Some(b'\''));
                if depth == 0 && (want_alias || (after_literal && !prefix)) {
                    if let Some(it) = items.last_mut() {
                        it.alias = Some(w.to_string());
                    }
                }
                want_alias = false;
                if !prefix {
                    flush(&mut items, &mut chain);
                }
                after_literal = false;
                continue;
            }
            _ => i += 1,
        }
        flush(&mut items, &mut chain);
        after_literal = false;
        want_alias = false;
    }
    flush(&mut items, &mut chain);
    (items, None)
}

/// The spans hidden in one SQL item under `name`: a chain of literals joined
/// by `||` is judged as the text it spells and hidden whole; any literal that
/// is a secret alone is hidden too.
fn sql_item_spans(text: &str, name: &str, item: &SqlItem, spans: &mut Vec<std::ops::Range<usize>>) {
    for chain in &item.chains {
        if chain.len() > 1 {
            let joined: String = chain.iter().map(|r| &text[r.clone()]).collect();
            if keyword_literal_hides(name, &joined) {
                spans.extend(chain.iter().filter(|r| !r.is_empty()).cloned());
                continue;
            }
        }
        for r in chain {
            if !r.is_empty() && keyword_literal_hides(name, &text[r.clone()]) {
                spans.push(r.clone());
            }
        }
    }
}

/// A PostgreSQL dollar-quoted literal at `b[i]` (`$$body$$` or
/// `$tag$body$tag$`): the byte range of its body and the index just past its
/// closing delimiter. A positional parameter (`$1`) is none.
fn sql_dollar_literal_at(b: &[u8], i: usize) -> Option<(std::ops::Range<usize>, usize)> {
    let mut j = i + 1;
    while j < b.len() && j - i <= 64 && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
        j += 1;
    }
    if b.get(j) != Some(&b'$') || b.get(i + 1).is_some_and(u8::is_ascii_digit) {
        return None;
    }
    let delim = &b[i..=j];
    let start = j + 1;
    let limit = b.len().min(start + 4096);
    let rel = memchr::memmem::find(&b[start..limit], delim)?;
    Some((start..start + rel, start + rel + delim.len()))
}

/// The rows of `COPY t (cols) FROM stdin`, from `at` (just after the column
/// list): each line after the statement's `;`, its fields split at tabs and
/// paired with the columns by position, up to a line `\.`.
fn copy_rows_spans(text: &str, at: usize, cols: &[&str], spans: &mut Vec<std::ops::Range<usize>>) {
    let b = text.as_bytes();
    if !sql_keyword_at(b, at, "from") {
        return;
    }
    let Some(src) = next_code_token(b, at + 4) else {
        return;
    };
    if !sql_keyword_at(b, src, "stdin") {
        return;
    }
    let Some(nl) = memchr::memchr(b'\n', &b[src..]).map(|e| src + e + 1) else {
        return;
    };
    let mut line_start = nl;
    // The data ends at `\.`; without one it is read for at most 1 MiB.
    let end = b.len().min(nl.saturating_add(1 << 20));
    while line_start < end {
        let line_end = memchr::memchr(b'\n', &b[line_start..]).map_or(b.len(), |e| line_start + e);
        let line = text[line_start..line_end].trim_end_matches('\r');
        if line == "\\." {
            break;
        }
        let mut field_start = line_start;
        for (col, field) in line.split('\t').enumerate() {
            let r = field_start..field_start + field.len();
            field_start = r.end + 1;
            if let Some(name) = cols.get(col).filter(|w| is_secret_name(w)) {
                if field != "\\N" && keyword_literal_hides(name, field) {
                    spans.push(r);
                }
            }
        }
        line_start = line_end + 1;
    }
}

/// The values of the `password` (also `passwd`) and `account` tokens of the
/// `.netrc` entries in `text` (round 106a B-H4): an entry is the word
/// `machine` and a host name, or the word `default`, at the start of a line,
/// and goes on over the netrc tokens after it (`login X`, `password X`,
/// `account X`, `port X`, another `machine X`), on that line and the next,
/// until a word that is none of them. Prose that only names the tokens ("the
/// netrc file uses machine, login and password tokens", "password expired")
/// is no entry.
fn netrc_entry_spans(text: &str, spans: &mut Vec<std::ops::Range<usize>>) {
    let b = text.as_bytes();
    // The words of the text, with whether each starts its line.
    let mut words: Vec<(std::ops::Range<usize>, bool)> = Vec::new();
    let mut i = 0usize;
    let mut line_start = true;
    while i < b.len() {
        match b[i] {
            b'\n' => {
                line_start = true;
                i += 1;
            }
            c if c.is_ascii_whitespace() => i += 1,
            _ => {
                let start = i;
                while i < b.len() && !b[i].is_ascii_whitespace() {
                    i += 1;
                }
                words.push((start..i, line_start));
                line_start = false;
            }
        }
    }
    let word = |k: usize| words.get(k).map(|(r, _)| &text[r.clone()]);
    let mut in_entry = false;
    let mut k = 0usize;
    while k < words.len() {
        let w = word(k).unwrap_or("");
        let at_line_start = words[k].1;
        if (at_line_start || in_entry) && w == "machine" && k + 1 < words.len() {
            in_entry = true;
            k += 2;
            continue;
        }
        if (at_line_start || in_entry) && w == "default" {
            in_entry = true;
            k += 1;
            continue;
        }
        if in_entry {
            match w {
                "login" | "port" if k + 1 < words.len() => {
                    k += 2;
                    continue;
                }
                "password" | "passwd" | "account" if k + 1 < words.len() => {
                    let r = words[k + 1].0.clone();
                    let v = &text[r.clone()];
                    let (lead, trail) = (
                        v.len() - v.trim_start_matches(['"', '\'']).len(),
                        v.len() - v.trim_end_matches(['"', '\'']).len(),
                    );
                    let r = r.start + lead..r.end.saturating_sub(trail).max(r.start + lead);
                    if !r.is_empty() && !text[r.clone()].contains(REDACTION_MARKER) {
                        spans.push(r);
                    }
                    k += 2;
                    continue;
                }
                _ => in_entry = false,
            }
        }
        k += 1;
    }
}

/// A plain assignment of a secret name whose value is on a later line, past
/// comment lines (round 108, D-M2 of round 107: `API_KEY = \` or `API_KEY =`,
/// then `# prod key`, then the literal, printed): the name and where its value
/// would start. Only a line that ends at its `=` (or `:=`), or at a line
/// continuation after it, is taken; the value must then be a quoted literal.
fn bare_head_value_below(line: &str) -> Option<(String, usize)> {
    let t = line.trim_end_matches(['\r', ' ', '\t']);
    let t = t
        .strip_suffix('\\')
        .unwrap_or(t)
        .trim_end_matches([' ', '\t']);
    let body = t.strip_suffix('=')?;
    let body = body
        .strip_suffix(':')
        .unwrap_or(body)
        .trim_end_matches([' ', '\t']);
    let start = body.len() - body.trim_start_matches([' ', '\t']).len();
    let name = &body[start..];
    let mut chars = name.chars();
    if !chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
        || !is_secret_name(name)
    {
        return None;
    }
    Some((name.to_string(), t.len()))
}

/// Round 104a D-M2: the declarations of every language in one grammar, and
/// the keyword forms that carry a secret by position. A line is a declaration
/// when what stands before its `=` (or `:=`) is only modifiers, type words, a
/// type annotation (`: T`, generics, `?`, `|`, `&'static`, `[]`), C#'s
/// `{ get; set; }` and names, one of them a secret name: Go's `var password
/// string =`, C#'s `public string Password { get; set; } =`, Rust's `const
/// API_KEY: &str =`, TypeScript's `let token: string | undefined =`. Its value
/// is the quoted literal after the `=`, on its line or, when the line ends
/// there (or at `(`), on the next. Then the keyword forms: a call whose first
/// argument is a quoted secret name and whose second a literal (`define('DB_PASSWORD',
/// '...')`), `ConvertTo-SecureString "..."`, a placeholder's default
/// (`${DB_PASSWORD:literal}`), SQL that sets a password, a `.netrc` entry by
/// its grammar ([`netrc_entry_spans`]) and a password hash by its marker.
/// Round 106a B-H4: the `.pgpass` and `user:secret` line shapes are gone (they
/// hid `f.txt:match` grep output, `nginx:1.25-alpine` and MAC addresses); the
/// text of a file with such a name is read by its format when it is read
/// ([`crate::security::register_credential_file_secrets`]).
fn redact_declarations(text: &str) -> (String, usize) {
    let mut spans: Vec<std::ops::Range<usize>> = Vec::new();
    let b = text.as_bytes();
    // Declarations.
    if text.contains('=') {
        let mut line_start = 0usize;
        while line_start < text.len() {
            let line_end = text[line_start..]
                .find('\n')
                .map_or(text.len(), |i| line_start + i);
            let line = &text[line_start..line_end];
            // Round 106a D-M5: C# attributes before the declaration on its
            // line (`[JsonProperty("x")] public string Secret { get; set; }`).
            let attrs = leading_attributes_len(line);
            if line.len() <= 4096 {
                let head = declaration_head(&line[attrs..])
                    .or_else(|| bare_head_value_below(&line[attrs..]));
                if let Some((name, value_at)) = head {
                    let value_at = attrs + value_at;
                    let rest_at = line_start + value_at;
                    let rest = text[rest_at..line_end].trim_start_matches([' ', '\t', '(']);
                    let rest = rest.trim_end_matches(['\r', ' ', '\t']);
                    // Round 108 (D-M2 of round 107): a line continuation
                    // (`API_KEY = \`) puts the value on the next line too.
                    let rest = if rest == "\\" { "" } else { rest };
                    let q = if rest.is_empty() {
                        // The value on the next line (round 106a D-M5: past
                        // comment lines).
                        let mut next = line_end + 1;
                        while next < text.len() {
                            let n_end = text[next..].find('\n').map_or(text.len(), |i| next + i);
                            let t = text[next..n_end].trim();
                            if t.starts_with("//")
                                || t.starts_with('#')
                                || t.starts_with("--")
                                || t.starts_with("/*")
                                || t.starts_with('*')
                            {
                                next = n_end + 1;
                            } else {
                                break;
                            }
                        }
                        if next < text.len() {
                            let n_end = text[next..].find('\n').map_or(text.len(), |i| next + i);
                            let body = &text[next..n_end];
                            let lead = body.len() - body.trim_start_matches([' ', '\t', '(']).len();
                            Some(next + lead)
                        } else {
                            None
                        }
                    } else {
                        // Round 106a D-M5: `user, password = "admin", "..."`
                        // pairs the names and the values by position.
                        let head = &line[attrs..value_at - 1];
                        let at = multi_assignment_value(text, &name, head, rest_at, line_end);
                        Some(
                            at.unwrap_or(
                                line_end
                                    - text[rest_at..line_end]
                                        .trim_start_matches([' ', '\t', '('])
                                        .len(),
                            ),
                        )
                    };
                    if let Some(mut q) = q {
                        // A string prefix: `@"`, `r"`, `b'`, `f"`, `u8"`, `L"`.
                        let mut k = q;
                        while k < text.len()
                            && k < q + 2
                            && matches!(
                                b[k],
                                b'@' | b'r'
                                    | b'b'
                                    | b'f'
                                    | b'u'
                                    | b'R'
                                    | b'B'
                                    | b'F'
                                    | b'U'
                                    | b'L'
                                    | b'8'
                            )
                        {
                            k += 1;
                        }
                        if k < text.len() && matches!(b[k], b'"' | b'\'' | b'`') {
                            q = k;
                            if let Some(r) = literal_body_at(text, q) {
                                if keyword_literal_hides(&name, &text[r.clone()]) {
                                    spans.push(r);
                                }
                            }
                        }
                    }
                }
            }
            line_start = line_end + 1;
        }
    }
    // A call with a secret name, then a literal.
    if text.contains('(') && text.contains(',') {
        for c in KEYWORD_CALL_RE.captures_iter(text) {
            let (Some(name), Some(q)) = (c.get(1), c.get(2)) else {
                continue;
            };
            if !is_secret_name(name.as_str()) {
                continue;
            }
            if let Some(r) = literal_body_at(text, q.start()) {
                if code_literal_hides(name.as_str(), &text[r.clone()]) {
                    spans.push(r);
                }
            }
        }
    }
    if text.contains("ecureString") || text.contains("ECURESTRING") || text.contains("ecurestring")
    {
        for c in SECURE_STRING_RE.captures_iter(text) {
            let Some(q) = c.get(1) else { continue };
            if let Some(r) = literal_body_at(text, q.start()) {
                if keyword_literal_hides("password", &text[r.clone()]) {
                    spans.push(r);
                }
            }
        }
    }
    if text.contains("${") {
        for c in PLACEHOLDER_DEFAULT_RE.captures_iter(text) {
            let (Some(name), Some(v)) = (c.get(1), c.get(2)) else {
                continue;
            };
            let body = v.as_str().trim_matches(['"', '\'']);
            if is_secret_name(name.as_str()) && code_literal_hides(name.as_str(), body) {
                spans.push(v.range());
            }
        }
    }
    let lower_has = |w: &str| text.contains(w) || text.contains(&w.to_ascii_uppercase());
    if lower_has("password") || lower_has("identified") {
        for c in SQL_PASSWORD_RE.captures_iter(text) {
            let Some(q) = c.get(1) else { continue };
            if let Some(r) = literal_body_at(text, q.start()) {
                if keyword_literal_hides("password", &text[r.clone()]) {
                    spans.push(r);
                }
            }
        }
    }
    positional_spans(text, &mut spans);
    if (text.contains("machine") || text.contains("default"))
        && (text.contains("password") || text.contains("passwd") || text.contains("account"))
    {
        netrc_entry_spans(text, &mut spans);
    }
    if [
        "$apr1$", "$1$", "$2", "$5$", "$6$", "$y$", "$md5$", "{S", "{MD5}", "{CRYPT}", "{PBKDF2",
    ]
    .iter()
    .any(|m| text.contains(m))
    {
        for c in CRYPT_HASH_RE.captures_iter(text) {
            if let Some(v) = c.get(1) {
                if !v.as_str().contains(REDACTION_MARKER) {
                    spans.push(v.range());
                }
            }
        }
    }
    if spans.is_empty() {
        return (text.to_string(), 0);
    }
    spans.sort_by_key(|r| (r.start, std::cmp::Reverse(r.end)));
    let mut out = String::with_capacity(text.len());
    let mut at = 0usize;
    let mut n = 0usize;
    for r in spans {
        if r.start < at {
            continue;
        }
        out.push_str(&text[at..r.start]);
        out.push_str(REDACTION_MARKER);
        at = r.end;
        n += 1;
    }
    out.push_str(&text[at..]);
    (out, n)
}

/// The length of the C# attribute lists (`[Required] [JsonProperty("x")] `)
/// that open `line`, quotes inside them skipped; 0 when there are none.
fn leading_attributes_len(line: &str) -> usize {
    let b = line.as_bytes();
    let mut i = 0usize;
    let mut end = 0usize;
    loop {
        while i < b.len() && matches!(b[i], b' ' | b'\t') {
            i += 1;
        }
        if i >= b.len() || b[i] != b'[' {
            return end;
        }
        let mut depth = 0i32;
        let mut quote = 0u8;
        while i < b.len() {
            let c = b[i];
            if quote != 0 {
                if c == b'\\' {
                    i += 1;
                } else if c == quote {
                    quote = 0;
                }
            } else if c == b'"' || c == b'\'' {
                quote = c;
            } else if c == b'[' {
                depth += 1;
            } else if c == b']' {
                depth -= 1;
                if depth == 0 {
                    i += 1;
                    break;
                }
            }
            i += 1;
        }
        if depth != 0 {
            return end;
        }
        end = i;
    }
}

/// Where the value paired with `name` starts in a multiple assignment
/// (`a, password = 1, "x"`, Go's `var user, password = "a", "x"`): the
/// names before the `=` and the values after it, split at their top-level
/// commas, are paired by position. `None` when `head` names one target.
fn multi_assignment_value(
    text: &str,
    name: &str,
    head: &str,
    rest_at: usize,
    line_end: usize,
) -> Option<usize> {
    let names: Vec<&str> = head.split(',').collect();
    if names.len() < 2 {
        return None;
    }
    let index = names.iter().position(|part| {
        part.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$' || c == '@'))
            .rfind(|w| !w.is_empty())
            .is_some_and(|w| w.trim_start_matches(['$', '@']) == name)
    })?;
    let b = text.as_bytes();
    let mut i = rest_at;
    let mut k = 0usize;
    let mut start = rest_at;
    let mut quote = 0u8;
    let mut depth = 0i32;
    while i < line_end {
        let c = b[i];
        if quote != 0 {
            if c == b'\\' {
                i += 1;
            } else if c == quote {
                quote = 0;
            }
        } else {
            match c {
                b'"' | b'\'' | b'`' => quote = c,
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth -= 1,
                b',' if depth == 0 => {
                    if k == index {
                        break;
                    }
                    k += 1;
                    start = i + 1;
                }
                _ => {}
            }
        }
        i += 1;
    }
    if k != index {
        return None;
    }
    let part = &text[start..i.min(line_end)];
    Some(start + (part.len() - part.trim_start().len()))
}

/// The secret name a declaration line declares and where its value starts
/// (after the `=` or `:=`), when the line is one (see
/// [`redact_declarations`]): the part before the `=` holds only words,
/// type-annotation punctuation and C#'s accessor block, and one of its words
/// (not inside generics, not a type) is a secret name.
fn declaration_head(line: &str) -> Option<(String, usize)> {
    let b = line.as_bytes();
    // The first `=` that assigns: not `==`, `!=`, `<=`, `>=` or `=>`.
    let mut eq = None;
    let mut i = 0usize;
    while i < b.len() {
        match b[i] {
            // A lifetime (`&'static`, `&'a`) is no quote.
            b'\'' if i > 0 && b[i - 1] == b'&' => {}
            b'"' | b'\'' | b'`' | b'#' => return None,
            b'/' if b.get(i + 1) == Some(&b'/') => return None,
            b'=' => {
                let prev = if i > 0 { b[i - 1] } else { b' ' };
                let next = b.get(i + 1).copied().unwrap_or(b' ');
                if next == b'=' || next == b'>' || matches!(prev, b'=' | b'!' | b'<' | b'>') {
                    return None;
                }
                eq = Some(i);
                break;
            }
            _ => {}
        }
        i += 1;
    }
    let eq = eq?;
    let mut head = line[..eq].trim_end();
    head = head.strip_suffix(':').unwrap_or(head).trim_end();
    // C#'s accessor block: `{ get; set; }`, `{ get; init; }`, `{ get; private set; }`.
    if let Some(open) = head.rfind('{') {
        let block = &head[open + 1..];
        let inner = block.strip_suffix('}')?;
        if !inner.split(';').all(|w| {
            matches!(
                w.trim(),
                "" | "get" | "set" | "init" | "private set" | "protected set" | "internal set"
            )
        }) {
            return None;
        }
        head = head[..open].trim_end();
    }
    if head.is_empty()
        || !head.bytes().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(
                    c,
                    b'_' | b'$'
                        | b'@'
                        | b'.'
                        | b'&'
                        | b'\''
                        | b'<'
                        | b'>'
                        | b'['
                        | b']'
                        | b'?'
                        | b'|'
                        | b','
                        | b'*'
                        | b':'
                        | b' '
                        | b'\t'
                        | b'!'
                )
        })
    {
        return None;
    }
    // A declaration has words, the name among them; a lone name (`password =`)
    // is left to the assignment rules, as is a dotted target.
    let words: Vec<&str> = head
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$' || c == '@'))
        .filter(|w| !w.is_empty())
        .collect();
    if words.len() < 2 {
        return None;
    }
    // The name: the word before a top-level `:` (an annotation), else any
    // word that is no type and no keyword.
    let colon = {
        let mut depth = 0i32;
        let mut at = None;
        let hb = head.as_bytes();
        let mut j = 0usize;
        while j < hb.len() {
            match hb[j] {
                b'<' | b'[' => depth += 1,
                b'>' | b']' => depth -= 1,
                b':' if depth == 0
                    && hb.get(j + 1) != Some(&b':')
                    && (j == 0 || hb[j - 1] != b':') =>
                {
                    at = Some(j);
                    break;
                }
                _ => {}
            }
            j += 1;
        }
        at
    };
    let name = match colon {
        Some(c) => head[..c]
            .rsplit(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_' || ch == '$' || ch == '@'))
            .find(|w| !w.is_empty())?
            .to_string(),
        None => {
            // Outside generics.
            let mut depth = 0i32;
            let mut plain = String::new();
            for ch in head.chars() {
                match ch {
                    '<' | '[' => depth += 1,
                    '>' | ']' => depth -= 1,
                    _ if depth == 0 => plain.push(ch),
                    _ => {}
                }
            }
            plain
                .split(|ch: char| {
                    !(ch.is_ascii_alphanumeric() || ch == '_' || ch == '$' || ch == '@')
                })
                .filter(|w| !w.is_empty() && !is_primitive_type_name(w))
                .find(|w| is_secret_name(w.trim_start_matches(['$', '@'])))?
                .to_string()
        }
    };
    let name = name.trim_start_matches(['$', '@']).to_string();
    if !is_secret_name(&name) {
        return None;
    }
    let value_at = if b.get(eq + 1).is_some() {
        eq + 1
    } else {
        eq + 1
    };
    Some((name, value_at))
}

lazy_static::lazy_static! {
    /// A line that opens with a key and its separator (`key=`, `key:`,
    /// `"key":`, `key =>`): the next entry, never a value.
    static ref NEXT_KEY_LINE_RE: regex::Regex =
        regex::Regex::new(r#"^(?:"[^"\n]*"|'[^'\n]*'|[\p{L}\p{N}_.\-@$]+)[ \t]*(?:=>|:=|[:=])"#).unwrap();
    /// A field written `name=...`, with up to two leading dashes.
    static ref NEXT_FIELD_RE: regex::Regex =
        regex::Regex::new(r#"^-{0,2}[\p{L}\p{N}_.\-@$]+="#).unwrap();
}

fn redact_assignments(text: &str) -> (String, usize) {
    let mut out = String::with_capacity(text.len());
    let mut last = 0usize;
    let mut pos = 0usize;
    let mut replaced = 0usize;
    let mut budget = 4_000_000usize;
    while pos <= text.len() {
        let Some(caps) = SECRET_ASSIGN_RE.captures_at(text, pos) else {
            break;
        };
        let (Some(whole), Some(val)) = (caps.get(0), caps.get(3)) else {
            break;
        };
        let value = val.as_str();
        // Round 113: never eat the opening `[` of a JSON/YAML array (`"key": [24893, ...]`).
        if !caps[1].ends_with(['"', '\''])
            && value.starts_with('[')
            && caps[1].trim_end().ends_with(':')
        {
            pos = val.start() + 1;
            continue;
        }
        // Round 102a D-H1, D-L4: an empty value before the next field of a
        // connection string, a query or a `|` record (`Password=;Pooling=true`,
        // `token=&page=2`, `password=|role=admin`) is empty; that field is
        // judged on its own.
        if !caps[1].ends_with(['"', '\'']) && separator_then_next_field(value) {
            pos = val.start() + 1;
            continue;
        }
        // A value written in HTML (round 98a D-L2): `api_key=&quot;V&quot;</pre>`
        // ends at its closing `&quot;`, and `password=&lt;your password&gt;` is
        // a placeholder. Only the value is judged and replaced; the markup
        // around it is kept.
        if let Some(html) = html_value_span(text, val.start(), value) {
            match html {
                None => pos = val.end(),
                Some((a, b)) => {
                    let core = &value[a..b];
                    if assignment_value_hides(&caps[2], core) {
                        out.push_str(&text[last..val.start() + a]);
                        out.push_str(REDACTION_MARKER);
                        last = val.start() + b;
                        replaced += 1;
                    }
                    pos = val.end();
                }
            }
            continue;
        }
        // A connection string (`AccountName=a;AccountKey=K==;EndpointSuffix=x`)
        // ends each value at the `;` before the next `Name=` (round 92a S-L1:
        // the value ran on to the end of the string and was not judged a secret).
        if let Some(cut) = connection_string_value_end(value) {
            if assignment_value_hides(&caps[2], &value[..cut]) {
                out.push_str(&text[last..val.start()]);
                out.push_str(REDACTION_MARKER);
                last = val.start() + cut;
                pos = last;
                replaced += 1;
                continue;
            }
        }
        // A value written in quotes is a literal. Unquoted, one that is code
        // (`os.environ['K']`, `input(...)`, `$VAR`, `process.env.K`) holds no
        // secret.
        let quoted = caps[1].ends_with(['"', '\'']);
        // `auth.py:12:import x` is the shape of grep output (file, line number,
        // text): the name is a file name, and what follows is a line.
        let in_path = caps
            .get(2)
            .is_some_and(|n| text[..n.start()].ends_with(['/', '\\']));
        if !quoted && is_grep_output_prefix(&caps[1], &caps[2], value, in_path) {
            pos = val.start();
            continue;
        }
        // Round 110b (R109 D-L5): `grep -H` (or `-Hn`) of a file named
        // `passwd` in the current folder writes `passwd:root:x:0:0:...`; a
        // line in passwd(5)'s form, with no password in it, is that file's
        // line, not a value.
        if !quoted && caps[1].len() == caps[2].len() + 1 && &caps[2] == "passwd" && {
            let start = whole.start();
            let line_end = text[val.start()..]
                .find(['\n', '\r'])
                .map_or(text.len(), |e| val.start() + e);
            (start == 0 || text[..start].ends_with('\n'))
                && is_passwd_file_line(&text[val.start()..line_end])
        } {
            pos = val.start();
            continue;
        }
        // Round 106a D-L1: a configuration key path inside a subscript
        // (`Configuration["Jwt:Secret"]`, `cfg['Auth:Token']`) is a lookup.
        if !quoted && caps[1].ends_with(':') && {
            let pre = text[..whole.start()].trim_end_matches(['"', '\'']);
            let post = &text[val.end()..];
            pre.ends_with('[')
                && text[..whole.start()].ends_with(['"', '\''])
                && (post.starts_with("\"]") || post.starts_with("']"))
                && !value.contains(char::is_whitespace)
        } {
            pos = val.end();
            continue;
        }
        // `outside_secret.txt: outside the workspace` is a filename-prefixed
        // diagnostic message, not a secret assignment. Advance to `val.start()`
        // so any real `KEY=val` later on the line is still scanned.
        if !quoted
            && is_filename_prose_prefix(text, whole.start(), &caps[1], &caps[2], val.end(), value)
        {
            pos = val.start();
            continue;
        }
        // `session:` then `  max_age: 3600` on the next line: what follows the
        // line break is the next key, not the value of `session` (a key name is
        // never redacted).
        if !quoted && caps[1].contains('\n') && value.ends_with(':') {
            pos = val.start();
            continue;
        }
        // Round 100a D-H1: a value on the line after an empty `NAME =` is taken
        // only when that line continues it (a quoted literal, a line indented
        // deeper, a `\` continuation), never a new `key=` line, a section, an
        // `export`, a comment or a blank line (round 98a D-M1).
        if caps[1].contains('\n') && !next_line_continues_value(text, whole.start(), &caps[1]) {
            pos = val.start();
            continue;
        }
        // Round 100a D-M2: an empty value never takes the next field of its
        // line: after a gap, `role=admin` (or `--user=x`) is that field.
        // Round 102a D-H1: only a real field (see `value_is_next_field`), and
        // never after `name = ` (white space before the `=`).
        if !quoted
            && !caps[1].contains('\n')
            && caps[1].ends_with([' ', '\t'])
            && caps[1].trim_end().ends_with('=')
            && !blank_before_equals(&caps[1])
            && value_is_next_field(value)
            && !next_field_value_looks_secret(value)
        {
            pos = val.start();
            continue;
        }
        // Round 104a D-L2: after a `:`, a type annotation is no value
        // (`password: string;`, `api_key: Option<String>,`, `var token:
        // String?`, `tokens: Map<string, number> = new Map()`): one
        // declaration grammar (see `type_annotation_end`) decides, and the
        // value of a declaration that has one is judged after its `=`.
        if !quoted
            && caps[1].trim_end().ends_with(':')
            && type_annotation_end(text, val.start()).is_some()
        {
            pos = val.start();
            continue;
        }
        let is_code = !quoted && value_is_code(value);
        // The value is code under a secret name: a string literal later in the
        // statement (`os.getenv("S", "Zk3p...")`, `get() or "..."`) may still be
        // the secret, and is redacted when it looks like one.
        if is_code && is_secret_name(&caps[2]) {
            let line_end = text[val.end()..]
                .find(['\n', '\r'])
                .map_or(text.len(), |i| val.end() + i);
            let spans = secret_literals_in(&text[val.end()..line_end]);
            if !spans.is_empty() {
                out.push_str(&text[last..val.end()]);
                let mut at = val.end();
                for r in &spans {
                    out.push_str(&text[at..val.end() + r.start]);
                    out.push_str(REDACTION_MARKER);
                    at = val.end() + r.end;
                }
                out.push_str(&text[at..line_end]);
                last = line_end;
                pos = line_end;
                replaced += spans.len();
                continue;
            }
        }
        if (quoted || !is_code) && assignment_value_hides(&caps[2], value) {
            let word_len = value.trim_end_matches(')').len();
            out.push_str(&text[last..val.start()]);
            out.push_str(REDACTION_MARKER);
            // The pattern swallows a closing paren after the value; put it back.
            out.push_str(&value[word_len..]);
            last = whole.end();
            pos = whole.end();
            replaced += 1;
        } else if !is_variable_reference(value)
            && budget > whole.len()
            && value.contains([':', '='])
        {
            budget -= whole.len();
            pos = val.start();
        } else {
            pos = whole.end();
        }
    }
    out.push_str(&text[last..]);
    (out, replaced)
}

lazy_static::lazy_static! {
    /// Windows `setx NAME value` (also `setx.exe`, the value quoted or bare),
    /// with any of setx's options before the name (`setx /M NAME value`,
    /// `setx /S host /U user NAME value`; round 94a S-L3), written with `/` or
    /// with `-` (`setx -m NAME value`; round 96a S-L3).
    /// Group 1 is kept, group 2 is the name, group 3 a quoted value, group 4 a
    /// bare one.
    static ref SETX_RE: regex::Regex = regex::Regex::new(
        r#"(?im)(\bsetx(?:\.exe)?[ \t]+(?:(?:[/-][SUPsup][ \t]+[^\s/-]\S*|[/-][A-Za-z])[ \t]+)*"?([A-Za-z_][\w.-]*)"?[ \t]+)(?:"([^"\r\n]*)"|([^\s"]+))"#
    ).unwrap();
    /// A Java properties line whose separator is white space
    /// (`key.store.password value`): a dotted name at the start of the line,
    /// then one word to the end of it. Group 1 is kept, group 2 is the name,
    /// group 3 the value.
    static ref PROPERTY_SPACE_RE: regex::Regex = regex::Regex::new(
        r#"(?m)^([ \t]*([A-Za-z_][\w-]*(?:\.[\w-]+)+)[ \t]+)([^\s=:]\S*)[ \t]*\r?$"#
    ).unwrap();
    /// A Clojure definition (`(def api-key "V")`, `(def ^:private token\n  "V")`):
    /// round 102a D-M3. Group 1 is kept through the opening quote, group 2 is
    /// the name, group 3 the value.
    static ref CLOJURE_DEF_RE: regex::Regex = regex::Regex::new(
        r#"(\(def(?:once)?[ \t]+(?:\^\S+[ \t]+)*([\p{L}\p{N}_.\-*+!?<>]+)\s+")((?:[^"\\\n]|\\.)+)""#
    ).unwrap();
}

/// Round 92a S-L1: `setx NAME value`, a properties line with a space for its
/// separator, and the cells of a Markdown table under a secret-named column
/// (`| user | password |`, then `|---|---|`, then rows).
fn redact_setx_properties_tables(text: &str) -> (String, usize) {
    let mut cur = text.to_string();
    let mut count = 0usize;
    if cur.to_ascii_lowercase().contains("setx") {
        let mut hits = 0usize;
        cur = SETX_RE
            .replace_all(&cur, |c: &regex::Captures| {
                let (value, quote) = match (c.get(3), c.get(4)) {
                    (Some(q), _) => (q.as_str(), "\""),
                    (None, Some(b)) => (b.as_str(), ""),
                    _ => return c[0].to_string(),
                };
                if value.is_empty() || !assignment_value_hides(&c[2], value) {
                    return c[0].to_string();
                }
                hits += 1;
                format!("{}{quote}{REDACTION_MARKER}{quote}", &c[1])
            })
            .into_owned();
        count += hits;
    }
    if cur.contains('.') && PROPERTY_SPACE_RE.is_match(&cur) {
        let mut hits = 0usize;
        cur = PROPERTY_SPACE_RE
            .replace_all(&cur, |c: &regex::Captures| {
                let (Some(whole), Some(v)) = (c.get(0), c.get(3)) else {
                    return c[0].to_string();
                };
                if !assignment_value_hides(&c[2], v.as_str()) {
                    return c[0].to_string();
                }
                hits += 1;
                format!(
                    "{}{REDACTION_MARKER}{}",
                    &c[1],
                    &whole.as_str()[v.end() - whole.start()..]
                )
            })
            .into_owned();
        count += hits;
    }
    if cur.contains("(def") {
        let mut hits = 0usize;
        cur = CLOJURE_DEF_RE
            .replace_all(&cur, |c: &regex::Captures| {
                if !assignment_value_hides(&c[2], &c[3]) {
                    return c[0].to_string();
                }
                hits += 1;
                format!("{}{REDACTION_MARKER}\"", &c[1])
            })
            .into_owned();
        count += hits;
    }
    if cur.contains('|') && cur.contains("--") {
        let (text, n) = redact_markdown_tables(&cur);
        cur = text;
        count += n;
    }
    (cur, count)
}

/// The byte offsets of the unescaped `|` of a Markdown table row.
fn markdown_pipes(line: &str) -> Vec<usize> {
    let b = line.as_bytes();
    (0..b.len())
        .filter(|&i| b[i] == b'|' && (i == 0 || b[i - 1] != b'\\'))
        .collect()
}

/// Whether `line` is a Markdown table's separator row (`|---|:--:|`).
fn markdown_separator(line: &str) -> bool {
    let t = line.trim();
    t.starts_with('|')
        && t.contains("---")
        && t.chars().all(|c| matches!(c, '|' | '-' | ':' | ' ' | '\t'))
}

/// The cells of a Markdown table whose header names a secret.
fn redact_markdown_tables(text: &str) -> (String, usize) {
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let mut out = String::with_capacity(text.len());
    let mut count = 0usize;
    let mut i = 0usize;
    while i < lines.len() {
        let header = lines[i];
        out.push_str(header);
        i += 1;
        if !header.trim_start().starts_with('|')
            || i >= lines.len()
            || !markdown_separator(lines[i])
        {
            continue;
        }
        let hp = markdown_pipes(header);
        let names: Vec<String> = hp
            .windows(2)
            .map(|w| header[w[0] + 1..w[1]].trim().to_string())
            .collect();
        if !names.iter().any(|n| is_secret_name(n)) {
            continue;
        }
        out.push_str(lines[i]);
        i += 1;
        while i < lines.len() && lines[i].trim_start().starts_with('|') {
            let row = lines[i];
            let rp = markdown_pipes(row);
            let mut new_row = String::with_capacity(row.len());
            let mut at = 0usize;
            for (col, w) in rp.windows(2).enumerate() {
                let Some(name) = names.get(col) else {
                    break;
                };
                let cell = &row[w[0] + 1..w[1]];
                let value = cell.trim();
                if value.is_empty() || !assignment_value_hides(name, value) {
                    continue;
                }
                let lead = cell.len() - cell.trim_start().len();
                let start = w[0] + 1 + lead;
                new_row.push_str(&row[at..start]);
                new_row.push_str(REDACTION_MARKER);
                at = start + value.len();
                count += 1;
            }
            new_row.push_str(&row[at..]);
            out.push_str(&new_row);
            i += 1;
        }
    }
    (out, count)
}

/// Where the value of a `Name=value` member of a connection string ends: at the
/// first `;` that the next member's `Name=` follows (`K==;EndpointSuffix=x`
/// ends after `K==`). `None` when the value holds no such `;`.
fn connection_string_value_end(value: &str) -> Option<usize> {
    value.match_indices(';').map(|(i, _)| i).find(|&i| {
        if i == 0 {
            return false;
        }
        let rest = &value[i + 1..];
        let name_len = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')))
            .unwrap_or(rest.len());
        name_len > 0
            && rest.as_bytes()[0].is_ascii_alphabetic()
            && rest[name_len..].starts_with('=')
    })
}

/// Whether the value of a name/value pair (`{name: DB_PASSWORD, value: x}`) is a
/// secret: the name is a secret name and the value passes the same tests as a
/// `name: value` text line (the length floor, a count under a count-like name,
/// a state word such as `required`).
pub fn pair_value_hides(name: &str, value: &str) -> bool {
    value != REDACTION_MARKER
        && !is_capability_token(value)
        && !names_secret_variable(value)
        && !(names_a_count(name) && value.chars().all(|c| c.is_ascii_digit() || c == '.'))
        && text_assignment_hides(name, value)
}

/// Redact the value of a YAML name/value pair in text: `name: DB_PASSWORD` and
/// `value: ...` on the next line (the value's indent at least the name's), or
/// the flow form `{name: DB_PASSWORD, value: ...}`.
fn redact_yaml_pairs(text: &str) -> (String, usize) {
    let mut count = 0usize;
    let mut cur = text.to_string();
    if YAML_PAIR_RE.is_match(&cur) {
        cur = YAML_PAIR_RE
            .replace_all(&cur, |caps: &regex::Captures| {
                // `value:` sits on the next line at the name key's column or
                // deeper (the key is after the `- ` when there is one).
                let key_col =
                    caps[1].chars().count() + caps.get(2).map_or(0, |m| m.as_str().chars().count());
                if caps[6].chars().count() < key_col {
                    return caps[0].to_string();
                }
                if !pair_value_hides(&caps[4], &caps[8]) {
                    return caps[0].to_string();
                }
                count += 1;
                format!(
                    "{}{}{}{}{}{}{}{}",
                    &caps[1],
                    caps.get(2).map_or("", |m| m.as_str()),
                    &caps[3],
                    &caps[4],
                    &caps[5],
                    &caps[6],
                    &caps[7],
                    REDACTION_MARKER
                )
            })
            .into_owned();
    }
    if YAML_FLOW_PAIR_RE.is_match(&cur) {
        cur = YAML_FLOW_PAIR_RE
            .replace_all(&cur, |caps: &regex::Captures| {
                if !pair_value_hides(&caps[2], &caps[4]) {
                    return caps[0].to_string();
                }
                count += 1;
                format!("{}{}{}{}", &caps[1], &caps[2], &caps[3], REDACTION_MARKER)
            })
            .into_owned();
    }
    (cur, count)
}

/// Whether a value written after a secret name in an explicit setting
/// (`$env:NAME = v`, `ENV NAME v`, `--flag v`) is placeholder or code rather
/// than a secret: a variable reference, a `<placeholder>`, an all-capitals word,
/// a state word, or a run of mask characters.
fn setting_value_is_no_secret(value: &str) -> bool {
    let v = value.trim_end_matches([';', ',', ')']);
    v.is_empty()
        || v == REDACTION_MARKER
        || is_capability_token(v)
        || v.starts_with(['$', '<', '[', '{', '(', '%', '-'])
        || v.chars().all(|c| matches!(c, '*' | '•' | '.' | '#'))
        || (v.len() > 1 && v.chars().all(|c| c.is_ascii_uppercase() || c == '_'))
        || PLACEHOLDER_WORDS.contains(&v.to_ascii_lowercase().as_str())
        || crate::signature::Ty::is_type_name(v)
}

/// Whether the value of an explicit setting (`$env:TOKEN_TTL = 3600`,
/// `Set-Item env:API_KEY_COUNT 3`) is shown by the rule `key = value` text and
/// `--flag value` share (round 100a D-L1): a number under a name whose numbers
/// are no secret, or, under a name that describes a setting about a secret,
/// a string that does not look like one.
fn setting_value_is_shown(name: &str, value: &str) -> bool {
    let v = value.trim_end_matches([';', ',', ')']);
    let number = !v.is_empty() && v.chars().all(|c| c.is_ascii_digit() || c == '.');
    (number && !secret_name_hides_number(name))
        || (names_a_secret_setting(name) && !setting_string_looks_secret(v))
}

/// Flag names that say where a secret comes from, not the secret
/// (`--password-stdin`, `--token-from-env`). Round 75: a setting word
/// (`length`, `ttl`, `count`, `file`, `header`, ...) no longer exempts a flag
/// wherever it sits; such a flag is judged as the `--flag=value` and
/// `key = value` forms are, by [`names_a_secret_setting`] and the shape of the
/// value, so `--password-length Zk3p9Qw2Lm` and `--token-ttl-secret Zk3p9Qw2Lm`
/// are hidden as their `=` forms are, and `--password-length 12` is shown.
fn flag_names_no_secret(name: &str) -> bool {
    name_segments(name)
        .iter()
        .any(|s| matches!(s.as_str(), "stdin" | "prompt" | "env" | "from"))
}

/// Redact the value of `$env:NAME = v` (PowerShell), `ENV NAME v` (Dockerfile)
/// and of `--password v`, `--token=v`, `--api-key v` flags, when the name is a
/// secret name. `-p v` is not covered: the letter is a port or a path as often
/// as a password.
fn redact_env_and_flags(text: &str) -> (String, usize) {
    let mut count = 0usize;
    let mut cur = text.to_string();
    if ENV_SET_RE.is_match(&cur) {
        cur = ENV_SET_RE
            .replace_all(&cur, |caps: &regex::Captures| {
                let value = caps[3].trim_end();
                if !is_secret_name(&caps[2])
                    || setting_value_is_no_secret(value)
                    || setting_value_is_shown(&caps[2], value)
                {
                    return caps[0].to_string();
                }
                count += 1;
                format!("{}{}", &caps[1], REDACTION_MARKER)
            })
            .into_owned();
    }
    if cur.contains("curl")
        || cur.contains("login")
        || cur.contains("mysql")
        || cur.contains("-Item")
        || cur.contains("si ")
        || cur.contains("ni ")
        || cur.contains("-Content")
        || cur.contains("sc ")
        || (cur.contains('[') && cur.contains(']'))
        || (cur.contains('(') && cur.contains(','))
        || cur.contains("sig=")
        || cur.contains("Sig=")
        || cur.contains("SIG=")
        || SET_ENV_VAR_CALL_RE.is_match(&cur)
    {
        let (text, n) = redact_cli_passwords(&cur);
        cur = text;
        count += n;
    }
    if SECRET_FLAG_RE.is_match(&cur) {
        cur = SECRET_FLAG_RE
            .replace_all(&cur, |caps: &regex::Captures| {
                let name = &caps[2];
                let value = &caps[3];
                let number = value
                    .trim_end_matches([';', ',', ')'])
                    .chars()
                    .all(|c| c.is_ascii_digit() || c == '.');
                if !is_secret_name(name)
                    || flag_names_no_secret(name)
                    || setting_value_is_no_secret(value)
                    || text_assignment_stoplisted(value)
                    // `--max-tokens 100`, `--token-ttl=3600`: a count or a
                    // setting, not a token.
                    || (number && !secret_name_hides_number(name))
                    || (names_a_secret_setting(name) && !setting_string_looks_secret(value))
                {
                    return caps[0].to_string();
                }
                count += 1;
                let whole = &caps[0];
                let keep = whole.len() - value.len();
                format!("{}{}", &whole[..keep], REDACTION_MARKER)
            })
            .into_owned();
    }
    (cur, count)
}

/// Redact the password of the command lines whose option is not `--password`:
/// `curl -u user:pass`, `docker login -p x`, `mysql -pX`, PowerShell
/// `Set-Item env:NAME x` and .NET's `SetEnvironmentVariable("NAME", "x")`.
fn redact_cli_passwords(text: &str) -> (String, usize) {
    let mut count = 0usize;
    let mut cur = text.to_string();
    for re in [&*CURL_USER_RE, &*DOCKER_LOGIN_RE, &*MYSQL_P_RE] {
        if !re.is_match(&cur) {
            continue;
        }
        cur = re
            .replace_all(&cur, |caps: &regex::Captures| {
                if setting_value_is_no_secret(&caps[2]) {
                    return caps[0].to_string();
                }
                count += 1;
                format!("{}{}", &caps[1], REDACTION_MARKER)
            })
            .into_owned();
    }
    if SET_ENV_VAR_CALL_RE.is_match(&cur) {
        cur = SET_ENV_VAR_CALL_RE
            .replace_all(&cur, |caps: &regex::Captures| {
                let value = &caps[3];
                if value.is_empty()
                    || !is_secret_name(&caps[2])
                    || setting_value_is_no_secret(value)
                    || setting_value_is_shown(&caps[2], value)
                {
                    return caps[0].to_string();
                }
                count += 1;
                format!("{}{}", &caps[1], REDACTION_MARKER)
            })
            .into_owned();
    }
    for re in [&*INDEX_ASSIGN_RE, &*SETTER_CALL_RE] {
        if !re.is_match(&cur) {
            continue;
        }
        cur = re
            .replace_all(&cur, |caps: &regex::Captures| {
                if !assignment_value_hides(&caps[2], &caps[3]) {
                    return caps[0].to_string();
                }
                count += 1;
                format!("{}{}", &caps[1], REDACTION_MARKER)
            })
            .into_owned();
    }
    if cur.to_ascii_lowercase().contains("sig=") && SAS_SIG_RE.is_match(&cur) {
        cur = SAS_SIG_RE
            .replace_all(&cur, |caps: &regex::Captures| {
                if &caps[2] == REDACTION_MARKER {
                    return caps[0].to_string();
                }
                count += 1;
                format!("{}{}", &caps[1], REDACTION_MARKER)
            })
            .into_owned();
    }
    if SET_ITEM_ENV_RE.is_match(&cur) {
        cur = SET_ITEM_ENV_RE
            .replace_all(&cur, |caps: &regex::Captures| {
                if !is_secret_name(&caps[2])
                    || setting_value_is_no_secret(&caps[3])
                    || setting_value_is_shown(&caps[2], &caps[3])
                {
                    return caps[0].to_string();
                }
                count += 1;
                format!("{}{}", &caps[1], REDACTION_MARKER)
            })
            .into_owned();
    }
    (cur, count)
}

/// Prose words that follow a flag name in a sentence (`use --token to ...`).
fn text_assignment_stoplisted(value: &str) -> bool {
    const PROSE: &[&str] = &[
        "to", "for", "the", "a", "an", "is", "in", "of", "or", "and", "with", "when", "if", "on",
        "as", "at", "by", "be", "it", "this", "that", "flag", "option", "instead", "from", "can",
        "will", "must", "not", "your", "you", "set", "are", "was", "which", "so", "but", "then",
    ];
    PROSE.contains(
        &value
            .trim_end_matches(['.', ',', ';', ')'])
            .to_ascii_lowercase()
            .as_str(),
    )
}

/// Redact the value of a JSON `{"name":"DB_PASSWORD","value":"..."}` pair: an
/// environment list in the shape Kubernetes, ECS and GitHub return. Both orders
/// of the two members are covered, inside one object.
fn redact_json_pairs(text: &str) -> (String, usize) {
    let mut count = 0usize;
    let mut cur = text.to_string();
    for (re, name_group) in [(&*JSON_PAIR_RE, 2usize), (&*JSON_PAIR_REV_RE, 4usize)] {
        let value_group = if name_group == 2 { 3 } else { 2 };
        cur = re
            .replace_all(&cur, |caps: &regex::Captures| {
                let name = &caps[name_group];
                let value = &caps[value_group];
                if !pair_value_hides(name, value) {
                    return caps[0].to_string();
                }
                count += 1;
                if name_group == 2 {
                    format!("{}{}{}", &caps[1], REDACTION_MARKER, &caps[4])
                } else {
                    format!("{}{}{}", &caps[1], REDACTION_MARKER, &caps[3])
                }
            })
            .into_owned();
    }
    (cur, count)
}

/// Whether the value `word` after `name` and a `:` or `=` in text is a secret.
/// The name decides, by [`is_secret_name`] (the rule record keys use), with the
/// same qualifier exemptions. On top of that: a name whose last word is
/// `authorization`, `cookie` or `bearer` has its own header rules; a value under
/// the length floor (6 characters, 4 under `pin` and `otp`) is a placeholder; a
/// number under a name that only the whole-word rule flagged and that is
/// count-like stays; and `auth` and `session` are ordinary words in prose, so
/// under them a short value with no digit (`session: active`) stays.
/// Whether `word` is a placeholder in angle brackets (`<your-password>`),
/// also with the brackets escaped as JSON, C or HTML write them
/// (`\u003c...\u003e`, `\x3c...\x3e`, `&lt;...&gt;`, `%3C...%3E`; round 98a
/// D-L1).
fn angle_placeholder(word: &str) -> bool {
    const OPEN: [&str; 5] = ["<", "\\u003c", "\\x3c", "&lt;", "%3c"];
    const CLOSE: [&str; 5] = [">", "\\u003e", "\\x3e", "&gt;", "%3e"];
    let lower = word.to_ascii_lowercase();
    OPEN.iter().any(|o| {
        lower.strip_prefix(o).is_some_and(|rest| {
            CLOSE
                .iter()
                .any(|c| rest.strip_suffix(c).is_some_and(|inner| !inner.is_empty()))
        })
    })
}

fn text_assignment_hides(name: &str, word: &str) -> bool {
    if !is_secret_name(name) {
        return false;
    }
    if names_a_secret_setting(name) && !setting_string_looks_secret(word) {
        return false;
    }
    let segs = name_segments(&fold_confusables(name));
    // Round 104a D-L6: under `bearer` (a `.env` line `bearer=...`), a value
    // with a token's shape is the token; the header rules read the scheme
    // word form (`Bearer xyz...`).
    if segs.last().is_some_and(|s| s == "bearer") {
        return literal_looks_secret(word);
    }
    if segs
        .last()
        .is_some_and(|s| matches!(s.as_str(), "authorization" | "cookie" | "cookies"))
    {
        return false;
    }
    let floor = if segs.iter().any(|s| s == "pin" || s == "otp") {
        4
    } else {
        6
    };
    if word.chars().count() < floor {
        return false;
    }
    if word.chars().all(|c| c.is_ascii_digit() || c == '.') && !secret_name_hides_number(name) {
        return false;
    }
    // `password: required`, `password: <your-password>`, `password: ******`
    // describe a setting; they hold no secret. `changeme` is a real password
    // and is not on the list.
    // Round 108 D-L5: also in parentheses (`Password: (hidden)`), which the
    // value was cut inside, leaving a stray `)`.
    let bracketed = word
        .trim_start_matches(['(', '['])
        .trim_end_matches([')', ']']);
    if PLACEHOLDER_WORDS.contains(&word.to_ascii_lowercase().as_str())
        || (bracketed.len() < word.len()
            && PLACEHOLDER_WORDS.contains(&bracketed.to_ascii_lowercase().as_str()))
        || angle_placeholder(word)
        || word
            .chars()
            .all(|c| matches!(c, '*' | '\u{2022}' | '.' | '#'))
    {
        return false;
    }
    // `session: active` is a state, not an id. Under `session` any other
    // value of six characters or more is redacted (round 63), whatever its
    // letters; a short word the text uses for a state is left.
    if segs.iter().any(|s| s == "session") && !substring_secret_name(name) {
        // `session_export: C:/work/x is outside the workspace` is a builtin's
        // name and a path, not a session id.
        if looks_like_a_path(word) {
            return false;
        }
        return !SESSION_STATE_WORDS.contains(&word.to_ascii_lowercase().as_str());
    }
    let prose_word = segs.iter().any(|s| s == "auth");
    !(prose_word
        && !substring_secret_name(name)
        && word.len() < 12
        && !word.chars().any(|c| c.is_ascii_digit()))
}

/// Words a secret-named field holds as a state or a placeholder, not a secret.
const PLACEHOLDER_WORDS: &[&str] = &[
    "required", "optional", "strong", "weak", "none", "set", "unset", "enabled", "disabled",
    "true", "false", "null", "nil", "hidden", "redacted", "masked", "empty", "unknown", "missing",
    "n/a",
    // Round 90a: the verb of the shell's own messages, `input_read_password:
    // requires approval (exec)`, read as the value of a `password:` pair.
    "requires", "needs",
];

/// Words a `session` field holds as a state, not as an id.
const SESSION_STATE_WORDS: &[&str] = &[
    "active",
    "expired",
    "closed",
    "opened",
    "started",
    "stopped",
    "ended",
    "idle",
    "pending",
    "valid",
    "invalid",
    "missing",
    "created",
    "deleted",
    "running",
    "unknown",
    "default",
    "current",
    "enabled",
    "disabled",
    "required",
    "restored",
    "saved",
    "timeout",
    "timed",
    "ongoing",
    "finished",
    "resumed",
    "paused",
    "stateless",
    "anonymous",
    "none",
    "null",
    "true",
    "false",
    "open",
    "new",
];

/// One field of a delimited text: its byte range, and whether it was quoted.
struct DelimCell {
    start: usize,
    end: usize,
    quoted: bool,
}

/// The records of delimited text (CSV with `,` or `;`, TSV with a tab), with the
/// byte range of each field. A quoted field may hold the delimiter, a doubled
/// quote and a newline. `None` when a quote is never closed.
fn delimited_records(text: &str, delim: u8) -> Option<Vec<Vec<DelimCell>>> {
    let b = text.as_bytes();
    let mut records: Vec<Vec<DelimCell>> = Vec::new();
    let mut row: Vec<DelimCell> = Vec::new();
    let mut i = 0usize;
    let n = b.len();
    while i < n {
        let start = i;
        let mut quoted = false;
        if b[i] == b'"' {
            quoted = true;
            i += 1;
            loop {
                if i >= n {
                    return None;
                }
                if b[i] == b'"' {
                    if b.get(i + 1) == Some(&b'"') {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
        }
        while i < n && b[i] != delim && b[i] != b'\n' {
            i += 1;
        }
        let mut end = i;
        if end > start && b[end - 1] == b'\r' && (i >= n || b[i] == b'\n') {
            end -= 1;
        }
        row.push(DelimCell { start, end, quoted });
        if i >= n {
            break;
        }
        if b[i] == delim {
            i += 1;
            if i >= n {
                row.push(DelimCell {
                    start: n,
                    end: n,
                    quoted: false,
                });
            }
        } else {
            i += 1;
            records.push(std::mem::take(&mut row));
        }
    }
    if !row.is_empty() {
        records.push(row);
    }
    Some(records)
}

/// A header cell's text: trimmed, with the quotes of a quoted cell removed.
fn delim_cell_text<'a>(text: &'a str, cell: &DelimCell) -> &'a str {
    let raw = text[cell.start..cell.end].trim();
    if cell.quoted && raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
        &raw[1..raw.len() - 1]
    } else {
        raw
    }
}

/// Redact the cells of secret-named columns in CSV or TSV text: the first line
/// is a header of two or more columns, at least one column name is a secret name
/// ([`is_secret_name`]), and every later non-blank record has as many fields as
/// the header. Text that does not fit is left alone, so prose and JSON are never
/// touched. The column count and each cell's quoting are kept. `None` when
/// nothing was replaced.
fn redact_delimited(text: &str) -> Option<(String, usize)> {
    let first = text.lines().find(|l| !l.trim().is_empty())?;
    for &delim in b",\t;" {
        if !first.as_bytes().contains(&delim) {
            continue;
        }
        let Some(records) = delimited_records(text, delim) else {
            continue;
        };
        let mut rows = records
            .iter()
            .filter(|r| !(r.len() == 1 && text[r[0].start..r[0].end].trim().is_empty()));
        let Some(header) = rows.next() else {
            continue;
        };
        if header.len() < 2 {
            continue;
        }
        let names: Vec<&str> = header.iter().map(|c| delim_cell_text(text, c)).collect();
        // Round 104a D-L2: a header has two or more named columns. A line of
        // code that ends in `;` (`private String password;`) is one name and
        // an empty one, and the statement under it no record.
        if names.iter().filter(|n| !n.is_empty()).count() < 2 {
            continue;
        }
        if names.iter().any(|n| {
            n.len() > 64
                || n.contains(['{', '}', '[', ']', '=', ':', '<', '>', '(', ')', '/', '\\'])
        }) {
            continue;
        }
        let secret_cols: Vec<usize> = names
            .iter()
            .enumerate()
            .filter(|(_, n)| is_secret_name(n))
            .map(|(i, _)| i)
            .collect();
        // A name column and a value column (round 98a S-L2): an environment
        // list written as a table (`name,value` then `DB_PASSWORD,V`), as
        // `to_csv` writes `[{name, value}]`. The value of a row whose name is a
        // secret name is judged as that name's value.
        let col_of = |words: &[&str]| {
            names
                .iter()
                .position(|n| words.contains(&n.trim().to_ascii_lowercase().as_str()))
        };
        let pair = col_of(&["name", "key", "variable", "var", "env"])
            .zip(col_of(&["value", "val", "secret", "data"]));
        if secret_cols.is_empty() && pair.is_none() {
            continue;
        }
        let body: Vec<&Vec<DelimCell>> = rows.collect();
        if body.iter().any(|r| r.len() != header.len()) {
            continue;
        }
        let mut out = String::with_capacity(text.len());
        let mut at = 0usize;
        let mut count = 0usize;
        for row in body {
            let mut cols = secret_cols.clone();
            if let Some((nc, vc)) = pair {
                let name = delim_cell_text(text, &row[nc]);
                let value = delim_cell_text(text, &row[vc]);
                if !cols.contains(&vc) && value != REDACTION_MARKER && pair_value_hides(name, value)
                {
                    cols.push(vc);
                    cols.sort_unstable();
                }
            }
            for &col in &cols {
                let cell = &row[col];
                let value = delim_cell_text(text, cell);
                if value.is_empty()
                    || value == REDACTION_MARKER
                    || is_capability_token(value)
                    || (value.chars().all(|c| c.is_ascii_digit() || c == '.')
                        && !secret_name_hides_number(names[col]))
                    || (names_a_secret_setting(names[col]) && !setting_string_looks_secret(value))
                {
                    continue;
                }
                out.push_str(&text[at..cell.start]);
                out.push_str(if cell.quoted {
                    "\"[REDACTED]\""
                } else {
                    REDACTION_MARKER
                });
                at = cell.end;
                count += 1;
            }
        }
        if count == 0 {
            continue;
        }
        out.push_str(&text[at..]);
        return Some((out, count));
    }
    // Single-column CSV (`[{password: "singleColCsvSecret123"}] | to_csv`):
    // line 1 is one bare/quoted secret-named column header followed by 1+ rows.
    if let Some(records) = delimited_records(text, b',') {
        let mut rows = records
            .iter()
            .filter(|r| !(r.len() == 1 && text[r[0].start..r[0].end].trim().is_empty()));
        if let Some(header) = rows.next() {
            if header.len() == 1 {
                let col_name = delim_cell_text(text, &header[0]);
                let valid_header = !col_name.is_empty()
                    && col_name.len() <= 64
                    && col_name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
                    && is_secret_name(col_name);
                if valid_header {
                    let body: Vec<&Vec<DelimCell>> = rows.collect();
                    if !body.is_empty() && body.iter().all(|r| r.len() == 1) {
                        let mut out = String::with_capacity(text.len());
                        let mut at = 0usize;
                        let mut count = 0usize;
                        for row in body {
                            let cell = &row[0];
                            let value = delim_cell_text(text, cell);
                            if value.is_empty()
                                || value == REDACTION_MARKER
                                || is_capability_token(value)
                                || value.starts_with(['-', '{', '['])
                                // A statement of code is no cell (round 104a
                                // D-L2: `password` then `int x = foo(1);`).
                                || (value.contains(char::is_whitespace)
                                    && value.contains(['=', '(', ';', '{', '}']))
                                || value_is_no_secret_reference(col_name, value)
                                || (value.chars().all(|c| c.is_ascii_digit() || c == '.')
                                    && !secret_name_hides_number(col_name))
                                || (names_a_secret_setting(col_name)
                                    && !setting_string_looks_secret(value))
                            {
                                continue;
                            }
                            out.push_str(&text[at..cell.start]);
                            out.push_str(if cell.quoted {
                                "\"[REDACTED]\""
                            } else {
                                REDACTION_MARKER
                            });
                            at = cell.end;
                            count += 1;
                        }
                        if count > 0 {
                            out.push_str(&text[at..]);
                            return Some((out, count));
                        }
                    }
                }
            }
        }
    }
    None
}

/// The JSON objects and arrays written in the quoted cells of CSV or TSV text,
/// redacted as JSON values are (round 110b S-H6). `to_csv` writes a nested
/// record as JSON in a quoted cell, each quote doubled
/// (`"{""password"":""x""}"`), and neither the column's name (`db`) nor the
/// JSON pair reading of the text, which looks for `"password":"x"`, saw the
/// secret. A quoted cell is read as a CSV reader reads it (the doubled quotes
/// undone) and parsed as JSON; a cell whose JSON had a secret hidden is
/// written again, quoted and doubled as before. `None` when nothing was
/// hidden.
fn redact_json_cells(text: &str) -> Option<(String, usize)> {
    let mut cur: Option<String> = None;
    let mut total = 0usize;
    for &delim in b",\t;" {
        let src = cur.as_deref().unwrap_or(text);
        let Some(records) = delimited_records(src, delim) else {
            continue;
        };
        let mut out = String::with_capacity(src.len());
        let mut at = 0usize;
        let mut hidden = 0usize;
        for cell in records.iter().flatten().filter(|c| c.quoted) {
            let raw = &src[cell.start..cell.end];
            let lead = raw.len() - raw.trim_start().len();
            let body = raw.trim();
            if body.len() < 2 || !body.starts_with('"') || !body.ends_with('"') {
                continue;
            }
            let inner = &body[1..body.len() - 1];
            if !inner.trim_start().starts_with(['{', '[']) {
                continue;
            }
            let json_text = inner.replace("\"\"", "\"");
            // Redact the cell as JSON text (which runs `redact_json_text_spans`
            // — covering both strict JSON and loose JSON with `NaN`/trailing
            // commas, non-adjacent name/value pairs, arrays, nested objects,
            // short strings, numbers and escaped strings while keeping exact
            // formatting — followed by the full text/escape rules). Only if
            // `redact_json_text_spans` could not parse the cell (e.g. nesting
            // deeper than its cap) do we fall back to `serde_json` + `redact_json`
            // and take the union (round 113 S-H1).
            let span_parsed = json_span_parses(&json_text);
            let (by_text, n_text) = redact_str_counted(&json_text);
            let written = if span_parsed {
                by_text
            } else if let Ok(mut json) = serde_json::from_str::<Json>(&json_text) {
                let before_count = take_redaction_count();
                redact_json(&mut json);
                let _ = take_redaction_count();
                add_redactions(before_count);
                match serde_json::to_string(&json) {
                    Ok(strict) if n_text > 0 => redact_str_counted(&strict).0,
                    Ok(strict) => strict,
                    Err(_) => by_text,
                }
            } else if n_text > 0 {
                by_text
            } else {
                continue;
            };
            let added = MARKER_RE
                .find_iter(&written)
                .count()
                .saturating_sub(MARKER_RE.find_iter(&json_text).count());
            if added == 0 {
                continue;
            }
            let start = cell.start + lead;
            out.push_str(&src[at..start]);
            out.push('"');
            out.push_str(&written.replace('"', "\"\""));
            out.push('"');
            at = start + body.len();
            hidden += added;
        }
        if hidden > 0 {
            out.push_str(&src[at..]);
            total += hidden;
            cur = Some(out);
        }
    }
    cur.map(|t| (t, total))
}

/// Whether `word` is the name of a variable that holds a secret (`GITHUB_TOKEN`,
/// `$DB_PASSWORD`), as opposed to a secret: upper-case words joined by `_`,
/// with a secret-sounding name. A credential is not spelled that way.
fn names_secret_variable(word: &str) -> bool {
    let name = word.strip_prefix('$').unwrap_or(word);
    name.contains('_')
        && name.starts_with(|c: char| c.is_ascii_uppercase())
        && name
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        && is_secret_name(name)
}

/// Recursively redact secret shapes from a JSON value in place: every string
/// leaf is shape-scrubbed, and any object member whose *key* denotes a secret
/// is replaced with the marker even if its value isn't shape-matched. Used to
/// keep secrets out of the persistent audit log.
/// Whether a string is an approval or plan **capability handle** rather than a
/// credential.
///
/// `apv_…`/`apl_…` are content hashes the caller is required to echo back. They
/// are not secret — anyone who knows the action can recompute one — and hiding
/// them breaks the flows that depend on them: `plan()` returned an unusable
/// `token` field, and an audit entry saying `needs_approval` with the token
/// blanked cannot be correlated with the grant that followed it.
///
/// Shared by both redaction layers (`redact_json` here, `redact_field_map` in
/// `builtins`) so the two cannot drift apart.
pub fn is_capability_token(s: &str) -> bool {
    s.starts_with("apv_") || s.starts_with("apl_")
}

/// Whether a number under the field name `name` is a secret: the name denotes
/// one and is not a count. `TOKEN` matches `full_tokens`, `page_tokens` and
/// `max_tokens`, which hold counts the token-economy surface must report, so a
/// name with the plural `tokens` keeps its number. A string under such a name
/// is still redacted.
pub fn secret_name_hides_number(name: &str) -> bool {
    is_secret_name(name)
        && !name.to_ascii_lowercase().contains("tokens")
        // `token_ttl: 3600`, `password_min_length: 12`: a setting about one.
        && !names_a_secret_setting(name)
        // `cookie_count` and `pass_len` hold numbers about a secret, not one.
        && !(names_a_count(name) && !substring_secret_name(name))
}

/// Field names that identify the setting name in a JSON name/value object
/// (matching `PAIR_NAME_FIELDS` in `builtins.rs`).
const JSON_PAIR_NAME_FIELDS: &[&str] = &["name", "key", "variable", "var", "env", "path", "field"];

/// Field names that hold the value in a JSON name/value object (matching
/// `PAIR_VALUE_FIELDS` in `builtins.rs`).
const JSON_PAIR_VALUE_FIELDS: &[&str] = &[
    "value",
    "val",
    "secret",
    "data",
    "old",
    "new",
    "before",
    "after",
    "old_value",
    "new_value",
];

fn json_pair_path_leaf(s: &str) -> &str {
    s.rsplit(['.', '/', '\\', '[', ']'])
        .find(|seg| !seg.is_empty() && !seg.bytes().all(|c| c.is_ascii_digit()))
        .unwrap_or(s)
}

fn json_pair_secret_from<'a>(
    members: impl IntoIterator<Item = (&'a str, Option<&'a str>)>,
) -> Option<&'a str> {
    members.into_iter().find_map(|(k, v)| {
        let s = v?;
        let kl = k.to_ascii_lowercase();
        if !JSON_PAIR_NAME_FIELDS.contains(&kl.as_str()) {
            return None;
        }
        let name = if matches!(kl.as_str(), "path" | "field") {
            json_pair_path_leaf(s)
        } else {
            s
        };
        (is_secret_name(name) && secret_name_hides_number(name)).then_some(name)
    })
}

/// A parsed JSON value retaining exact source byte spans for scalar leaves, so
/// secrets can be replaced in-place without altering whitespace, numeric
/// notation (`1e5`, `NaN`), duplicate keys or non-ASCII escapes (round 113
/// S-H1, S-H2).
enum SpanJson<'a> {
    Str {
        start: usize,
        end: usize,
        val: std::borrow::Cow<'a, str>,
    },
    Num {
        start: usize,
        end: usize,
        raw: &'a str,
    },
    Bool,
    Null,
    Arr(Vec<SpanJson<'a>>),
    Obj(Vec<(std::borrow::Cow<'a, str>, SpanJson<'a>)>),
}

struct JsonSpanParser<'a> {
    s: &'a str,
    b: &'a [u8],
    i: usize,
}

impl<'a> JsonSpanParser<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            s,
            b: s.as_bytes(),
            i: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\r' | b'\n') {
            self.i += 1;
        }
    }

    fn parse_whole(s: &'a str) -> Option<SpanJson<'a>> {
        let mut p = Self::new(s);
        p.skip_ws();
        if !matches!(p.b.get(p.i), Some(b'{' | b'[')) {
            return None;
        }
        let v = p.parse_value(0)?;
        p.skip_ws();
        (p.i == p.b.len()).then_some(v)
    }

    fn parse_value(&mut self, depth: usize) -> Option<SpanJson<'a>> {
        if depth > 128 {
            return None;
        }
        self.skip_ws();
        match *self.b.get(self.i)? {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => {
                let (start, end, val) = self.parse_string()?;
                Some(SpanJson::Str { start, end, val })
            }
            b't' if self.b[self.i..].starts_with(b"true") => {
                self.i += 4;
                Some(SpanJson::Bool)
            }
            b'f' if self.b[self.i..].starts_with(b"false") => {
                self.i += 5;
                Some(SpanJson::Bool)
            }
            b'n' if self.b[self.i..].starts_with(b"null") => {
                self.i += 4;
                Some(SpanJson::Null)
            }
            b'N' if self.b[self.i..].starts_with(b"NaN") => {
                let start = self.i;
                self.i += 3;
                Some(SpanJson::Num {
                    start,
                    end: self.i,
                    raw: &self.s[start..self.i],
                })
            }
            b'I' if self.b[self.i..].starts_with(b"Infinity") => {
                let start = self.i;
                self.i += 8;
                Some(SpanJson::Num {
                    start,
                    end: self.i,
                    raw: &self.s[start..self.i],
                })
            }
            b'-' if self.b[self.i..].starts_with(b"-Infinity") => {
                let start = self.i;
                self.i += 9;
                Some(SpanJson::Num {
                    start,
                    end: self.i,
                    raw: &self.s[start..self.i],
                })
            }
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => None,
        }
    }

    fn parse_object(&mut self, depth: usize) -> Option<SpanJson<'a>> {
        self.i += 1; // '{'
        let mut members = Vec::new();
        self.skip_ws();
        if self.b.get(self.i) == Some(&b'}') {
            self.i += 1;
            return Some(SpanJson::Obj(members));
        }
        loop {
            self.skip_ws();
            if self.b.get(self.i) == Some(&b'}') {
                // Allow trailing comma in loose JSON cells.
                self.i += 1;
                return Some(SpanJson::Obj(members));
            }
            let (_, _, key) = self.parse_string()?;
            self.skip_ws();
            if self.b.get(self.i) != Some(&b':') {
                return None;
            }
            self.i += 1;
            let val = self.parse_value(depth)?;
            members.push((key, val));
            self.skip_ws();
            match self.b.get(self.i) {
                Some(&b',') => self.i += 1,
                Some(&b'}') => {
                    self.i += 1;
                    return Some(SpanJson::Obj(members));
                }
                _ => return None,
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Option<SpanJson<'a>> {
        self.i += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.b.get(self.i) == Some(&b']') {
            self.i += 1;
            return Some(SpanJson::Arr(items));
        }
        loop {
            self.skip_ws();
            if self.b.get(self.i) == Some(&b']') {
                // Allow trailing comma in loose JSON cells.
                self.i += 1;
                return Some(SpanJson::Arr(items));
            }
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.b.get(self.i) {
                Some(&b',') => self.i += 1,
                Some(&b']') => {
                    self.i += 1;
                    return Some(SpanJson::Arr(items));
                }
                _ => return None,
            }
        }
    }

    fn parse_string(&mut self) -> Option<(usize, usize, std::borrow::Cow<'a, str>)> {
        if self.b.get(self.i) != Some(&b'"') {
            return None;
        }
        let start = self.i;
        self.i += 1;
        let body_start = self.i;
        let mut has_escape = false;
        while self.i < self.b.len() {
            match self.b[self.i] {
                b'"' => {
                    let body_end = self.i;
                    self.i += 1;
                    let raw = &self.s[body_start..body_end];
                    let val = if has_escape {
                        std::borrow::Cow::Owned(decode_json_string_escapes(raw)?)
                    } else {
                        std::borrow::Cow::Borrowed(raw)
                    };
                    return Some((start, self.i, val));
                }
                b'\\' => {
                    has_escape = true;
                    self.i += 2;
                    if self.i > self.b.len() {
                        return None;
                    }
                }
                0x00..=0x1f => return None,
                _ => self.i += 1,
            }
        }
        None
    }

    fn parse_number(&mut self) -> Option<SpanJson<'a>> {
        let start = self.i;
        if self.b.get(self.i) == Some(&b'-') {
            self.i += 1;
        }
        match self.b.get(self.i)? {
            b'0' => self.i += 1,
            b'1'..=b'9' => {
                self.i += 1;
                while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                    self.i += 1;
                }
            }
            _ => return None,
        }
        if self.b.get(self.i) == Some(&b'.') {
            self.i += 1;
            if !self.b.get(self.i).is_some_and(u8::is_ascii_digit) {
                return None;
            }
            while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                self.i += 1;
            }
        }
        if matches!(self.b.get(self.i), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.b.get(self.i), Some(b'+' | b'-')) {
                self.i += 1;
            }
            if !self.b.get(self.i).is_some_and(u8::is_ascii_digit) {
                return None;
            }
            while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                self.i += 1;
            }
        }
        Some(SpanJson::Num {
            start,
            end: self.i,
            raw: &self.s[start..self.i],
        })
    }
}

fn decode_json_string_escapes(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    let b = raw.as_bytes();
    let mut i = 0usize;
    let hex4 = |at: usize| -> Option<u16> {
        let slice = raw.get(at..at + 4)?;
        u16::from_str_radix(slice, 16).ok()
    };
    while i < b.len() {
        if b[i] != b'\\' {
            let ch = raw[i..].chars().next()?;
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        i += 1;
        match *b.get(i)? {
            b'"' => {
                out.push('"');
                i += 1;
            }
            b'\\' => {
                out.push('\\');
                i += 1;
            }
            b'/' => {
                out.push('/');
                i += 1;
            }
            b'b' => {
                out.push('\u{0008}');
                i += 1;
            }
            b'f' => {
                out.push('\u{000C}');
                i += 1;
            }
            b'n' => {
                out.push('\n');
                i += 1;
            }
            b'r' => {
                out.push('\r');
                i += 1;
            }
            b't' => {
                out.push('\t');
                i += 1;
            }
            b'u' => {
                let code = hex4(i + 1)?;
                i += 5;
                if (0xD800..=0xDBFF).contains(&code)
                    && b.get(i..i + 2) == Some(b"\\u")
                    && hex4(i + 2).is_some_and(|lo| (0xDC00..=0xDFFF).contains(&lo))
                {
                    let lo = hex4(i + 2)?;
                    i += 6;
                    let cp = 0x10000 + (((code as u32 - 0xD800) << 10) | (lo as u32 - 0xDC00));
                    out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                } else {
                    out.push(char::from_u32(code as u32).unwrap_or('\u{FFFD}'));
                }
            }
            _ => return None,
        }
    }
    Some(out)
}

fn json_key_str_hides(k: &str, val: &str) -> bool {
    if val.is_empty()
        || val == REDACTION_MARKER
        || is_capability_token(val)
        || value_is_no_secret_reference(k, val)
        || (names_a_secret_setting(k) && !setting_string_looks_secret(val))
        || angle_placeholder(val)
        || val
            .chars()
            .all(|c| matches!(c, '*' | '\u{2022}' | '.' | '#'))
        || (matches!(k.to_ascii_lowercase().as_str(), "pwd" | "oldpwd") && looks_like_a_path(val))
    {
        return false;
    }
    let lower = val.to_ascii_lowercase();
    if PLACEHOLDER_WORDS.contains(&lower.as_str()) {
        return false;
    }
    let segs = name_segments(&fold_confusables(k));
    !(segs.iter().any(|s| s == "session")
        && !substring_secret_name(k)
        && (looks_like_a_path(val) || SESSION_STATE_WORDS.contains(&lower.as_str())))
}

fn json_under_secret_str_hides(val: &str) -> bool {
    !val.is_empty()
        && val != REDACTION_MARKER
        && !is_capability_token(val)
        && !angle_placeholder(val)
}

fn is_json_schema_object(members: &[(std::borrow::Cow<'_, str>, SpanJson<'_>)]) -> bool {
    const SCHEMA_TYPES: &[&str] = &[
        "string", "number", "integer", "boolean", "object", "array", "null",
    ];
    const SCHEMA_KEYS: &[&str] = &[
        "type",
        "title",
        "description",
        "format",
        "pattern",
        "minLength",
        "maxLength",
        "minimum",
        "maximum",
        "exclusiveMinimum",
        "exclusiveMaximum",
        "multipleOf",
        "minItems",
        "maxItems",
        "uniqueItems",
        "nullable",
        "readOnly",
        "writeOnly",
        "deprecated",
        "required",
        "items",
        "properties",
        "additionalProperties",
        "$ref",
        "$schema",
        "$id",
        "enum",
        "const",
        "allOf",
        "anyOf",
        "oneOf",
        "not",
    ];
    let has_schema_type = members.iter().any(|(k, v)| {
        k == "type"
            && matches!(v, SpanJson::Str { val, .. } if SCHEMA_TYPES.contains(&val.as_ref()))
    });
    has_schema_type
        && members
            .iter()
            .all(|(k, _)| SCHEMA_KEYS.contains(&k.as_ref()))
}

fn collect_json_span_redactions(
    node: &SpanJson<'_>,
    under_secret: Option<&str>,
    out: &mut Vec<(usize, usize)>,
) {
    match node {
        SpanJson::Str { start, end, val } => {
            if is_registered_secret(val)
                || (under_secret.is_some() && json_under_secret_str_hides(val))
            {
                out.push((*start, *end));
            }
        }
        SpanJson::Num { start, end, raw } => {
            if is_registered_secret(raw) || under_secret.is_some_and(secret_name_hides_number) {
                out.push((*start, *end));
            }
        }
        SpanJson::Bool | SpanJson::Null => {}
        SpanJson::Arr(items) => {
            for it in items {
                collect_json_span_redactions(it, under_secret, out);
            }
        }
        SpanJson::Obj(members) => {
            if under_secret.is_some() {
                if is_json_schema_object(members) {
                    return;
                }
                for (k, val) in members {
                    match val {
                        SpanJson::Num { start, end, raw } => {
                            if secret_name_hides_number(k) || is_registered_secret(raw) {
                                out.push((*start, *end));
                            }
                        }
                        SpanJson::Str { start, end, val: s } => {
                            if json_under_secret_str_hides(s) || is_registered_secret(s) {
                                out.push((*start, *end));
                            }
                        }
                        _ => collect_json_span_redactions(val, Some(k.as_ref()), out),
                    }
                }
                return;
            }
            // Private JSON Web Key members.
            let jwk_members: Vec<(&str, Option<&str>)> = members
                .iter()
                .map(|(k, v)| {
                    (
                        k.as_ref(),
                        match v {
                            SpanJson::Str { val, .. } => Some(val.as_ref()),
                            _ => None,
                        },
                    )
                })
                .collect();
            let jwk_private: Vec<usize> = crate::security::jwk_private_indices(&jwk_members);
            let multi_prime = members
                .iter()
                .any(|(k, v)| k == "kty" && matches!(v, SpanJson::Str { .. }))
                && members.iter().any(|(k, _)| k == "oth");
            let pair_secret = json_pair_secret_from(jwk_members.iter().copied());
            for (idx, (k, val)) in members.iter().enumerate() {
                if jwk_private.contains(&idx) {
                    if let SpanJson::Str { start, end, val: s } = val {
                        if s != REDACTION_MARKER {
                            out.push((*start, *end));
                        }
                    }
                    continue;
                }
                if multi_prime && k == "oth" {
                    if let SpanJson::Arr(items) = val {
                        for item in items {
                            if let SpanJson::Obj(o) = item {
                                for (ok, ov) in o {
                                    if matches!(ok.as_ref(), "d" | "r" | "t") {
                                        if let SpanJson::Str { start, end, val: s } = ov {
                                            if !s.is_empty() && s != REDACTION_MARKER {
                                                out.push((*start, *end));
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    continue;
                }
                if let Some(pair_name) = pair_secret {
                    if JSON_PAIR_VALUE_FIELDS.contains(&k.to_ascii_lowercase().as_str()) {
                        match val {
                            SpanJson::Str { start, end, val: s } => {
                                if pair_value_hides(pair_name, s) || is_registered_secret(s) {
                                    out.push((*start, *end));
                                }
                                continue;
                            }
                            SpanJson::Num { start, end, raw } => {
                                if pair_value_hides(pair_name, raw) || is_registered_secret(raw) {
                                    out.push((*start, *end));
                                }
                                continue;
                            }
                            SpanJson::Arr(_) | SpanJson::Obj(_) => {
                                collect_json_span_redactions(val, Some(pair_name), out);
                                continue;
                            }
                            _ => {}
                        }
                    }
                }
                if is_secret_name(k) {
                    match val {
                        SpanJson::Str { start, end, val: s } => {
                            if is_registered_secret(s) || json_key_str_hides(k, s) {
                                out.push((*start, *end));
                            }
                        }
                        SpanJson::Num { start, end, raw } => {
                            if secret_name_hides_number(k) || is_registered_secret(raw) {
                                out.push((*start, *end));
                            }
                        }
                        SpanJson::Arr(_) | SpanJson::Obj(_) => {
                            collect_json_span_redactions(val, Some(k.as_ref()), out);
                        }
                        _ => {}
                    }
                } else {
                    collect_json_span_redactions(val, None, out);
                }
            }
        }
    }
}

fn json_span_parses(text: &str) -> bool {
    JsonSpanParser::parse_whole(text).is_some()
}

/// Structurally redact a JSON document or JSONL lines in-place, replacing only
/// hidden scalar value spans with `"[REDACTED]"` so formatting, whitespace,
/// numeric literals (`1e5`, `NaN`), duplicate keys and untouched escapes stay
/// byte-for-byte identical (round 113 S-H1, S-H2).
fn redact_json_text_spans(text: &str) -> Option<(String, usize)> {
    let mut spans: Vec<(usize, usize)> = Vec::new();
    if let Some(root) = JsonSpanParser::parse_whole(text) {
        collect_json_span_redactions(&root, None, &mut spans);
    } else if text.contains('\n') {
        let mut offset = 0usize;
        for line in text.split_inclusive('\n') {
            let trimmed = line.trim_start();
            if trimmed.starts_with(['{', '[']) {
                let lead = line.len() - trimmed.len();
                let line_body = trimmed.trim_end_matches(['\r', '\n']);
                if let Some(root) = JsonSpanParser::parse_whole(line_body) {
                    let base = offset + lead;
                    let before = spans.len();
                    collect_json_span_redactions(&root, None, &mut spans);
                    for span in &mut spans[before..] {
                        span.0 += base;
                        span.1 += base;
                    }
                }
            }
            offset += line.len();
        }
    } else {
        return None;
    }
    if spans.is_empty() {
        return None;
    }
    spans.sort_unstable_by_key(|&(s, e)| (s, e));
    let mut out = String::with_capacity(text.len());
    let mut at = 0usize;
    let mut count = 0usize;
    for (s, e) in spans {
        if s < at || e > text.len() {
            continue;
        }
        out.push_str(&text[at..s]);
        out.push('"');
        out.push_str(REDACTION_MARKER);
        out.push('"');
        at = e;
        count += 1;
    }
    if count == 0 {
        return None;
    }
    out.push_str(&text[at..]);
    Some((out, count))
}

/// Redact a value held under a secret-named key: each non-empty string (an
/// approval or plan token stays) and each number directly in an array becomes
/// the marker, at any depth of arrays and records. Bools and null stay.
fn redact_json_under_secret(v: &mut Json, name: &str) {
    match v {
        Json::String(s) => {
            if !s.is_empty() && s != REDACTION_MARKER && !is_capability_token(s) {
                *v = Json::String(REDACTION_MARKER.to_string());
            }
        }
        Json::Number(_) => {
            if secret_name_hides_number(name) {
                *v = Json::String(REDACTION_MARKER.to_string());
            }
        }
        Json::Array(items) => {
            for it in items.iter_mut() {
                redact_json_under_secret(it, name);
            }
        }
        Json::Object(map) => {
            for (k, val) in map.iter_mut() {
                // A nested number is the nested name's to judge.
                if matches!(val, Json::Number(_)) {
                    if secret_name_hides_number(k) {
                        *val = Json::String(REDACTION_MARKER.to_string());
                    }
                } else {
                    redact_json_under_secret(val, k);
                }
            }
            redact_json_object_keys(map);
        }
        _ => {}
    }
}

pub fn redact_json(v: &mut Json) {
    match v {
        Json::String(s) if is_registered_secret(s) => {
            add_redactions(1);
            *v = Json::String(REDACTION_MARKER.to_string());
        }
        Json::Number(n) if is_registered_secret(&n.to_string()) => {
            add_redactions(1);
            *v = Json::String(REDACTION_MARKER.to_string());
        }
        Json::String(s) => {
            let (r, changed) = redact_str(s);
            if changed {
                *s = r;
            }
        }
        Json::Array(items) => {
            for it in items.iter_mut() {
                redact_json(it);
            }
        }
        Json::Object(map) => {
            // A private JSON Web Key: its private members are secrets, whatever
            // their names (each object is judged on its own).
            let private: Vec<String> = {
                let members: Vec<(&str, Option<&str>)> =
                    map.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
                crate::security::jwk_private_indices(&members)
                    .into_iter()
                    .map(|i| members[i].0.to_string())
                    .collect()
            };
            let multi_prime =
                matches!(map.get("kty"), Some(Json::String(_))) && map.contains_key("oth");
            if !private.is_empty() || multi_prime {
                for (k, val) in map.iter_mut() {
                    if private.contains(k) {
                        *val = Json::String(REDACTION_MARKER.to_string());
                    } else if k == "oth" {
                        if let Json::Array(items) = val {
                            for item in items.iter_mut() {
                                if let Json::Object(o) = item {
                                    for (ok, ov) in o.iter_mut() {
                                        if matches!(ok.as_str(), "d" | "r" | "t")
                                            && matches!(ov, Json::String(s) if !s.is_empty())
                                        {
                                            *ov = Json::String(REDACTION_MARKER.to_string());
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            let pair_secret: Option<String> =
                json_pair_secret_from(map.iter().map(|(k, v)| (k.as_str(), v.as_str())))
                    .map(str::to_string);
            for (k, val) in map.iter_mut() {
                if let Some(pair_name) = pair_secret.as_deref() {
                    if JSON_PAIR_VALUE_FIELDS.contains(&k.to_ascii_lowercase().as_str()) {
                        let hide_scalar = match val {
                            Json::String(s) => pair_value_hides(pair_name, s),
                            Json::Number(n) => pair_value_hides(pair_name, &n.to_string()),
                            _ => false,
                        };
                        if hide_scalar {
                            *val = Json::String(REDACTION_MARKER.to_string());
                            continue;
                        }
                        if matches!(val, Json::Array(_) | Json::Object(_)) {
                            redact_json_under_secret(val, pair_name);
                            redact_json(val);
                            continue;
                        }
                    }
                }
                // A label under a name ending in `type`, or a variable
                // reference, is no secret; nor is a short word under a setting
                // name (`token_ttl: "1h"`).
                if let Json::String(sv) = val {
                    if is_secret_name(k)
                        && (value_is_no_secret_reference(k, sv)
                            || (names_a_secret_setting(k) && !setting_string_looks_secret(sv)))
                    {
                        redact_json(val);
                        continue;
                    }
                }
                // Only a *string* under a secret-sounding name can be a secret.
                // `TOKEN` matches `full_tokens`/`page_tokens`, which are counts,
                // and blanking a number destroys information for no gain.
                if is_secret_name(k)
                    && matches!(val, Json::String(_) | Json::Array(_) | Json::Object(_))
                {
                    redact_json_under_secret(val, k);
                    redact_json(val);
                } else if secret_name_hides_number(k) && matches!(val, Json::Number(_)) {
                    *val = Json::String(REDACTION_MARKER.to_string());
                } else {
                    redact_json(val);
                }
            }
            redact_json_object_keys(map);
        }
        _ => {}
    }
}

/// Redact secret shapes embedded inside JSON object keys (e.g.
/// `{"GITHUB_TOKEN=ghp_...": "..."}`), leaving ordinary bare key names like
/// `"password"` or `"token"` untouched.
fn redact_json_object_keys(map: &mut serde_json::Map<String, Json>) {
    let any_secret_key = map
        .keys()
        .any(|k| is_registered_secret(k) || redact_str_counted(k).1 > 0);
    if !any_secret_key {
        return;
    }
    let old = std::mem::take(map);
    for (k, val) in old {
        let new_key = if is_registered_secret(&k) {
            add_redactions(1);
            REDACTION_MARKER.to_string()
        } else {
            let (rk, changed) = redact_str(&k);
            if changed {
                rk
            } else {
                k
            }
        };
        map.insert(new_key, val);
    }
}

// ============================================================================
// Evaluation deadline
// ============================================================================
//
// Closes the residual left by finding 6a. The Agent API's request deadline
// frees the connection and the async worker, but it cannot stop the
// evaluation: dropping a `spawn_blocking` handle does not cancel the closure,
// so a wedged evaluation keeps a blocking-pool thread until it returns on its
// own. Stopping it needs cooperation from the interpreter, which is here.
//
// The language has no loop constructs — unbounded work arrives as recursion or
// as very large data — so a check at the top of `eval_expr` covers it.
//
// **What this bounds and what it does not.** It interrupts *evaluation*:
// runaway recursion and large computations. It cannot interrupt a builtin that
// is already blocking inside a syscall — `sleep 3600`, a subprocess wait, a
// network read — because those never return to the interpreter to be asked.
// That is a real remaining gap and it is the honest statement of it.

thread_local! {
    /// When evaluation must stop, if a limit is in force.
    static DEADLINE: std::cell::Cell<Option<std::time::Instant>> =
        const { std::cell::Cell::new(None) };
    /// Steps since the clock was last read.
    ///
    /// Sampling rather than reading `Instant::now()` per AST node is a
    /// precaution, not a measured optimisation — no before/after benchmark was
    /// run, and this comment previously implied one had been. A clock read is
    /// on the order of tens of nanoseconds and `eval_expr` is the interpreter's
    /// hot path, so the cost seemed worth avoiding for a deadline that does not
    /// need per-node resolution. If it ever matters, measure before tuning
    /// `DEADLINE_CHECK_INTERVAL`.
    static STEPS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// The limit, in seconds, the command line (`--timeout`, `IRONSHELL_TIMEOUT`)
/// put on this process; 0 when none. Only used to word the expiry message.
static CLI_TIMEOUT_SECS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Bound the whole run of this thread to `secs` seconds, until the guard drops.
/// The expiry message names `secs`.
pub fn enter_cli_deadline(secs: u64) -> DeadlineGuard {
    CLI_TIMEOUT_SECS.store(secs, std::sync::atomic::Ordering::Relaxed);
    enter_deadline(std::time::Duration::from_secs(secs))
}

/// How many `eval_expr` entries pass between clock reads.
const DEADLINE_CHECK_INTERVAL: u32 = 1024;

/// Clears the deadline when it goes out of scope.
///
/// A bare setter would leave the deadline set on a pooled thread, so the *next*
/// piece of work on that thread would inherit an already-expired limit and fail
/// immediately. Tying it to a scope is what makes it safe to use from a thread
/// pool at all.
pub struct DeadlineGuard {
    previous: Option<std::time::Instant>,
}

impl Drop for DeadlineGuard {
    fn drop(&mut self) {
        DEADLINE.with(|d| d.set(self.previous));
        STEPS.with(|s| s.set(0));
    }
}

/// Bound evaluation on this thread to `limit`, until the returned guard drops.
///
/// Nested calls restore the outer deadline rather than clearing it.
pub fn enter_deadline(limit: std::time::Duration) -> DeadlineGuard {
    let previous = DEADLINE.with(|d| d.get());
    DEADLINE.with(|d| d.set(Some(std::time::Instant::now() + limit)));
    STEPS.with(|s| s.set(0));
    DeadlineGuard { previous }
}

/// Limit blocking native I/O to the remaining evaluation deadline.
/// Unlike the amortized evaluator check, this checks the clock on every call.
#[cfg(feature = "native")]
pub(crate) fn bounded_io_timeout(
    builtin: &str,
    requested: std::time::Duration,
) -> anyhow::Result<std::time::Duration> {
    DEADLINE.with(|d| match d.get() {
        None => Ok(requested),
        Some(at) => {
            let remaining = at.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                Err(budget_exceeded(
                    builtin,
                    "evaluation deadline expired before socket I/O".into(),
                    "use a sufficient evaluation time limit",
                ))
            } else {
                Ok(requested.min(remaining))
            }
        }
    })
}

/// The time left before this thread's evaluation deadline, or `None` when no
/// deadline is in force. Unlike `bounded_io_timeout` this is not tied to socket
/// I/O, so it is available on every build.
pub(crate) fn remaining_deadline() -> Option<std::time::Duration> {
    DEADLINE.with(|d| {
        d.get()
            .map(|at| at.saturating_duration_since(std::time::Instant::now()))
    })
}

/// Fail if this thread's evaluation deadline has passed.
///
/// Called from `eval_expr`. Cheap by design: with no deadline set — the REPL,
/// scripts, every test — this is one thread-local read and a `None` check.
#[inline]
pub fn check_deadline() -> anyhow::Result<()> {
    // The memory budget is read at every step: one allocation can double the
    // live bytes, so the amortized clock interval below would be too coarse.
    crate::memory::check()?;
    if let Some(e) = run_budget_error() {
        return Err(e);
    }
    let n = STEPS.with(|s| {
        let n = s.get().wrapping_add(1);
        s.set(n);
        n
    });
    if !n.is_multiple_of(DEADLINE_CHECK_INTERVAL) {
        return Ok(());
    }
    check_deadline_now()
}

/// [`check_deadline`] without the amortisation: the clock is read on every call.
/// For the per-entry loops of a builtin that can run long on its own (archive
/// extraction and creation, glob and directory walks), where one evaluator step
/// covers the whole loop and the sampled check would never fire.
pub fn check_deadline_now() -> anyhow::Result<()> {
    DEADLINE.with(|d| match d.get() {
        Some(at) if std::time::Instant::now() >= at => Err(budget_exceeded(
            "eval",
            match CLI_TIMEOUT_SECS.load(std::sync::atomic::Ordering::Relaxed) {
                0 => "evaluation exceeded its time limit and was cancelled".to_string(),
                n => format!("evaluation exceeded the {n} s deadline"),
            },
            "make the evaluation shorter, or give it a longer time limit (--timeout SECONDS)",
        )),
        _ => Ok(()),
    })
}

/// The coded budget error for a child process the run's own deadline killed:
/// it names `--timeout` (and its length when the command line set one).
pub(crate) fn run_deadline_error(builtin: &str, command: &str) -> anyhow::Error {
    let limit = match CLI_TIMEOUT_SECS.load(std::sync::atomic::Ordering::Relaxed) {
        0 => String::new(),
        n => format!(" of {n} s"),
    };
    budget_exceeded(
        builtin,
        format!("`{command}` was killed: the run's --timeout{limit} expired"),
        "the child and its process tree were stopped and its result discarded; it can have left work half done, so check the state before retrying, or give the run a longer --timeout SECONDS",
    )
}

/// Whether this thread's evaluation deadline has passed (false when none is set).
pub fn deadline_passed() -> bool {
    DEADLINE.with(|d| d.get().is_some_and(|at| std::time::Instant::now() >= at))
}

// ============================================================================
// Recursion depth
// ============================================================================
//
// Finding 13: `let f = fn(x) => f(x)` overflowed the stack and *aborted the
// process*. The evaluation deadline above cannot catch that — a stack overflow
// is not a `Result`, so nothing unwinds.
//
// Two halves, and the order matters. A depth limit on its own is not a fix:
// measured on Windows debug builds the stack died at ~35 frames, so a limit low
// enough to fire (~25) would reject ordinary recursive programs, while a usable
// limit (~1000) would never fire before the stack did. So the stack is enlarged
// first (`EVAL_STACK_SIZE`, applied at the process entry point and to the
// runtime's worker threads), which is what makes `MAX_CALL_DEPTH` meaningful.

/// Stack for threads that evaluate IronShell code.
///
/// This is *reserved* address space, not committed memory — pages are backed
/// only as they are touched — so a large value costs essentially nothing on a
/// 64-bit host. Sized so that `MAX_CALL_DEPTH` is reached with a wide margin
/// even in a debug build, where frames were measured at roughly 30 KB.
pub const EVAL_STACK_SIZE: usize = 256 * 1024 * 1024;

/// Maximum nested lambda calls before evaluation is refused.
///
/// Chosen against the measured worst case rather than a round number:
/// 256 MB / ~30 KB per debug frame ≈ 8,500 frames available, so firing at 2,000
/// leaves roughly a 4× margin. Release frames are smaller, so the margin there
/// is larger still. Deep enough that realistic recursive programs are
/// unaffected; shallow enough to fire long before the stack does.
pub const MAX_CALL_DEPTH: u32 = 2_000;

thread_local! {
    static CALL_DEPTH: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// Decrements the call depth however the call exits, including on `?`.
pub struct CallDepthGuard;

impl Drop for CallDepthGuard {
    fn drop(&mut self) {
        CALL_DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
    }
}

/// Enter one level of lambda nesting, or fail if that would go too deep.
///
/// Hold the returned guard for the duration of the call — the depth is released
/// when it drops, so an error propagating out of a nested call still unwinds
/// the count correctly.
pub fn enter_call() -> anyhow::Result<CallDepthGuard> {
    let depth = CALL_DEPTH.with(|d| {
        let n = d.get() + 1;
        d.set(n);
        n
    });
    if depth > MAX_CALL_DEPTH {
        // Release immediately; the caller gets an error, not a guard.
        CALL_DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
        return Err(budget_exceeded(
            "call",
            format!(
                "recursion too deep (limit {MAX_CALL_DEPTH}) — a function is most \
                 likely calling itself without a base case"
            ),
            &format!(
                "calls nest at most {MAX_CALL_DEPTH} deep; if the recursion is intended, \
                 iterate instead with reduce over arr.range(n), or check the base case"
            ),
        ));
    }
    Ok(CallDepthGuard)
}

/// Current nesting depth. Test/diagnostic use.
pub fn current_call_depth() -> u32 {
    CALL_DEPTH.with(|d| d.get())
}

/// Run `f` on a thread with a stack large enough for deep evaluation.
///
/// Used at the process entry point so the REPL, scripts and `-c` all evaluate
/// with room for `MAX_CALL_DEPTH`. Panics are propagated so behaviour matches
/// running `f` directly — swallowing them here would turn a crash into a silent
/// wrong answer.
pub fn with_eval_stack<T, F>(f: F) -> T
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    // No inline fallback: the closure is moved into `spawn`, so it cannot be
    // reused if that fails. Spawning the first thread failing means the process
    // is out of memory or handles, where a clear abort beats limping on with a
    // small stack and overflowing later somewhere less obvious.
    let handle = std::thread::Builder::new()
        .name("ironshell-eval".into())
        .stack_size(EVAL_STACK_SIZE)
        .spawn(f)
        .expect("failed to spawn the evaluation thread");

    match handle.join() {
        Ok(v) => v,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

#[cfg(test)]
mod not_found_tests {
    use super::*;

    #[test]
    fn the_hint_names_the_kind_in_the_plural() {
        for (kind, plural) in [
            ("process", "processes"),
            ("job", "jobs"),
            ("log file", "log files"),
        ] {
            let e = not_found("x", kind, "1");
            let hint = &e.downcast_ref::<SafetyError>().unwrap().hint;
            assert!(hint.contains(&format!("available {plural} and")), "{hint}");
        }
    }
}

#[cfg(test)]
mod depth_tests {
    use super::*;

    #[test]
    fn depth_is_released_when_the_guard_drops() {
        let before = current_call_depth();
        {
            let _g = enter_call().expect("first level must be allowed");
            assert_eq!(current_call_depth(), before + 1);
        }
        assert_eq!(
            current_call_depth(),
            before,
            "depth must unwind, or a long-lived thread would drift to the limit"
        );
    }

    #[test]
    fn exceeding_the_limit_is_an_error_not_a_crash() {
        let mut guards = Vec::new();
        let mut refused = false;
        for _ in 0..(MAX_CALL_DEPTH + 10) {
            match enter_call() {
                Ok(g) => guards.push(g),
                Err(e) => {
                    assert!(e.to_string().contains("recursion too deep"), "got {e}");
                    refused = true;
                    break;
                }
            }
        }
        assert!(refused, "the limit must be enforced");
        drop(guards);
        assert_eq!(current_call_depth(), 0, "depth must return to zero");
    }

    /// A refused call must not consume a level, or repeated failures would
    /// ratchet the counter down and reject progressively shallower calls.
    #[test]
    fn a_refused_call_does_not_leak_depth() {
        let mut guards = Vec::new();
        while let Ok(g) = enter_call() {
            guards.push(g);
        }
        let at_limit = current_call_depth();
        for _ in 0..5 {
            assert!(enter_call().is_err());
        }
        assert_eq!(
            current_call_depth(),
            at_limit,
            "a rejected call must leave the depth unchanged"
        );
    }
}

#[cfg(test)]
mod deadline_tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn no_deadline_means_no_interruption() {
        for _ in 0..(DEADLINE_CHECK_INTERVAL * 4) {
            check_deadline().expect("must not fail when no deadline is set");
        }
    }

    #[test]
    fn an_expired_deadline_is_reported() {
        let _g = enter_deadline(Duration::from_millis(1));
        std::thread::sleep(Duration::from_millis(20));
        // Only sampled every DEADLINE_CHECK_INTERVAL steps, so drive it there.
        let mut hit = false;
        for _ in 0..(DEADLINE_CHECK_INTERVAL * 2) {
            if check_deadline().is_err() {
                hit = true;
                break;
            }
        }
        assert!(hit, "an expired deadline must eventually stop evaluation");
    }

    #[test]
    fn a_live_deadline_does_not_fire() {
        let _g = enter_deadline(Duration::from_secs(60));
        for _ in 0..(DEADLINE_CHECK_INTERVAL * 4) {
            check_deadline().expect("a deadline far in the future must not fire");
        }
    }

    /// The guard must restore, not clear — otherwise the next task on a pooled
    /// thread inherits an expired deadline and fails for no reason.
    #[test]
    fn the_guard_restores_state_so_pooled_threads_are_not_poisoned() {
        {
            let _g = enter_deadline(Duration::from_millis(1));
            std::thread::sleep(Duration::from_millis(20));
        }
        for _ in 0..(DEADLINE_CHECK_INTERVAL * 4) {
            check_deadline().expect("deadline must not outlive its guard");
        }
    }

    #[test]
    fn nesting_restores_the_outer_deadline() {
        let _outer = enter_deadline(Duration::from_secs(60));
        {
            let _inner = enter_deadline(Duration::from_millis(1));
            std::thread::sleep(Duration::from_millis(20));
        }
        for _ in 0..(DEADLINE_CHECK_INTERVAL * 4) {
            check_deadline().expect("the outer deadline is still live and must not fire");
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn verbatim_prefix_is_stripped_only_for_a_drive_path() {
        // String-only: nothing here touches the filesystem.
        use std::path::{Path, PathBuf};
        let strip = |s: &str| super::strip_verbatim_prefix(Path::new(s));
        assert_eq!(
            strip(r"\\?\C:\Users\x\f.txt"),
            PathBuf::from(r"C:\Users\x\f.txt")
        );
        assert_eq!(strip(r"\\?\d:\x"), PathBuf::from(r"d:\x"));
        assert_eq!(strip(r"C:\Users\x"), PathBuf::from(r"C:\Users\x"));
        assert_eq!(strip(r"relative\f"), PathBuf::from(r"relative\f"));
    }

    #[test]
    fn existing_paths_never_probes_a_remote_share() {
        // Each of these, probed, opens an SMB session on Windows (about 48 s to
        // time out for a host that does not answer); none is a local path.
        let args: Vec<String> = [
            "//p/text()",
            "\\\\ae-no-such-host.invalid\\share",
            "/\\ae-no-such-host.invalid/share",
            "\\\\?\\UNC\\ae-no-such-host.invalid\\share",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        for a in &args {
            assert_eq!(names_a_remote_share(a), cfg!(windows), "{a}");
        }
        let started = std::time::Instant::now();
        let found = existing_paths(&args);
        if cfg!(windows) {
            assert!(found.is_empty(), "{found:?}");
            assert!(
                started.elapsed().as_secs() < 5,
                "probed: {:?}",
                started.elapsed()
            );
        }
        // Under an allowlist, a share is judged as a destination, not probed.
        let started = std::time::Instant::now();
        assert!(egress_permitted(&args[1..2], "example.com").is_err());
        if cfg!(windows) {
            assert!(
                started.elapsed().as_secs() < 5,
                "probed: {:?}",
                started.elapsed()
            );
        }
        // A local path is still found, and a single leading slash is not a share.
        let here = std::env::current_dir().unwrap().display().to_string();
        assert_eq!(existing_paths(&[here.clone()]), [here]);
        assert!(!names_a_remote_share("/tmp"));
        assert!(!names_a_remote_share("C:\\x"));
    }

    use super::*;

    // Env mutation in these tests is process-global; serialize them via the
    // crate-wide lock (defined at module scope, since tests in other modules
    // read `IRONSHELL_MODE` too and must take the same lock).
    use super::ENV_LOCK;

    fn clear_env() {
        for k in [
            "IRONSHELL_MODE",
            "IRONSHELL_AGENT",
            "IRONSHELL_POLICY",
            "IRONSHELL_APPROVE",
            "IRONSHELL_APPROVE_ALL",
            "IRONSHELL_WORKSPACE",
            "IRONSHELL_AUDIT_LOG",
            "IRONSHELL_AUDIT_REQUIRED",
            "IRONSHELL_MAX_OPS",
            "IRONSHELL_MAX_FILES",
            "IRONSHELL_MAX_PROCS",
            "IRONSHELL_MAX_NET",
            "IRONSHELL_NET_ALLOW",
            "IRONSHELL_ALLOW_REMOTE_BIND",
            "IRONSHELL_TIMEOUT_MS",
        ] {
            std::env::remove_var(k);
        }
        if let Ok(mut g) = GRANTED.lock() {
            g.clear();
        }
        set_principal(None);
        clear_rbac_manager();
        governor_reset();
    }

    /// Point auditing at a unique throwaway file and reset the in-memory chain,
    /// so tests that exercise agent mode don't share or inherit chain state.
    fn isolate_audit(tag: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("ae_audit_{}_{}.log", tag, std::process::id()));
        let _ = std::fs::remove_file(&p);
        std::env::set_var("IRONSHELL_AUDIT_LOG", p.to_string_lossy().to_string());
        // The audit layer resets its chain automatically when the log path
        // changes, so no manual state reset is needed here.
        p
    }

    #[test]
    fn agent_mode_refuses_a_remote_bind_unless_allowed() {
        use std::net::{IpAddr, Ipv4Addr};
        let _l = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear_env();
        std::env::remove_var("IRONSHELL_ALLOW_REMOTE_BIND");
        // TEST-NET-1: never assigned to a host, and nothing here is bound.
        let remote = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
        // Human mode is unchanged: any address may be bound.
        assert!(refuse_remote_bind("nc_listen", remote).is_ok());
        std::env::set_var("IRONSHELL_MODE", "agent");
        assert!(refuse_remote_bind("nc_listen", loopback).is_ok());
        let err = refuse_remote_bind("nc_listen", remote).expect_err("agent mode refuses");
        assert!(format!("{err}").contains("in agent mode"), "{err}");
        std::env::set_var("IRONSHELL_ALLOW_REMOTE_BIND", "true");
        assert!(refuse_remote_bind("nc_listen", remote).is_ok());
        clear_env();
        std::env::remove_var("IRONSHELL_ALLOW_REMOTE_BIND");
    }

    #[test]
    fn human_mode_allows_everything() {
        let _l = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear_env();
        assert_eq!(decide(Effect::Destructive, Mode::Human), Decision::Allow);
        assert_eq!(decide(Effect::Exec, Mode::Human), Decision::Allow);
        assert_eq!(decide(Effect::Privileged, Mode::Human), Decision::Allow);
    }

    #[test]
    fn fips_mode_rejects_non_approved_hashes() {
        // Pure classifier (no env).
        assert!(is_weak_hash("md5") && is_weak_hash("MD5") && is_weak_hash("sha-1"));
        assert!(!is_weak_hash("sha256") && !is_weak_hash("sha512"));

        let _l = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear_env();
        // FIPS off (default) → all algorithms pass through.
        assert!(require_fips_hash("md5").is_ok());
        // FIPS on → md5/sha1 refused, SHA-2 family allowed.
        std::env::set_var("IRONSHELL_FIPS", "1");
        assert!(require_fips_hash("md5").is_err());
        assert!(require_fips_hash("sha1").is_err());
        assert!(require_fips_hash("sha256").is_ok());
        std::env::remove_var("IRONSHELL_FIPS");
    }

    #[test]
    fn destination_hosts_are_read_from_urls_scp_and_bare_names() {
        assert_eq!(
            destination_host("https://api.example.com/v1/x?q=1").as_deref(),
            Some("api.example.com")
        );
        assert_eq!(
            destination_host("http://user:pw@Host.COM:8080/p").as_deref(),
            Some("host.com")
        );
        assert_eq!(destination_host("http://[::1]:80/").as_deref(), Some("::1"));
        assert_eq!(
            destination_host("git@github.com:org/repo.git").as_deref(),
            Some("github.com")
        );
        assert_eq!(
            destination_host("example.org:22").as_deref(),
            Some("example.org")
        );
        assert_eq!(destination_host("localhost").as_deref(), Some("localhost"));
        assert_eq!(destination_host("not a url"), None);
        assert_eq!(destination_host("--flag"), None);
        assert_eq!(destination_host("./dir/file"), None);
    }

    #[test]
    fn egress_allowlist_policy() {
        let t = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // Exact host and subdomain match, with either separator.
        assert!(egress_permitted(&t(&["https://example.com/x"]), "example.com").is_ok());
        assert!(egress_permitted(&t(&["https://api.example.com/x"]), "example.com").is_ok());
        assert!(
            egress_permitted(&t(&["https://a.b.example.com/x"]), "foo.org; example.com").is_ok()
        );
        assert!(
            egress_permitted(&t(&["https://a.b.example.com/x"]), "foo.org,example.com").is_ok()
        );
        assert!(egress_permitted(&t(&["https://anything.test/x"]), "*").is_ok());
        // A lookalike suffix is not a subdomain.
        assert!(egress_permitted(&t(&["https://evil.com/x"]), "example.com").is_err());
        assert!(egress_permitted(&t(&["https://notexample.com/x"]), "example.com").is_err());
        // No readable destination under an allowlist is refused.
        assert!(egress_permitted(&t(&["garbage words"]), "example.com").is_err());
        // With a URL present, other arguments are payload, not hosts.
        assert!(
            egress_permitted(&t(&["https://example.com/f", "out.json"]), "example.com").is_ok()
        );
    }

    #[test]
    fn agent_mode_gates_dangerous() {
        let _l = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear_env();
        assert_eq!(decide(Effect::ReadLocal, Mode::Agent), Decision::Allow);
        assert_eq!(decide(Effect::Destructive, Mode::Agent), Decision::Approve);
        assert_eq!(decide(Effect::Exec, Mode::Agent), Decision::Approve);
        assert_eq!(decide(Effect::Privileged, Mode::Agent), Decision::Deny);
    }

    #[test]
    fn network_is_allow_in_the_table_and_approve_for_guard() {
        let _l = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear_env();
        // The table says Allow; the decision guard applies asks first.
        assert_eq!(decide(Effect::Network, Mode::Agent), Decision::Allow);
        assert_eq!(
            effective_decision(Effect::Network, Mode::Agent),
            Decision::Approve
        );
        assert_eq!(
            effective_decision(Effect::Network, Mode::Human),
            Decision::Allow
        );
        std::env::set_var("IRONSHELL_NET_ALLOW", "example.com");
        assert_eq!(
            effective_decision(Effect::Network, Mode::Agent),
            Decision::Allow
        );
        clear_env();
        std::env::set_var("IRONSHELL_POLICY", "permissive");
        assert_eq!(
            effective_decision(Effect::Network, Mode::Agent),
            Decision::Allow
        );
        clear_env();
    }

    #[test]
    fn permissive_policy_allows_all_in_agent() {
        let _l = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear_env();
        std::env::set_var("IRONSHELL_POLICY", "permissive");
        assert_eq!(decide(Effect::Destructive, Mode::Agent), Decision::Allow);
        assert_eq!(decide(Effect::Privileged, Mode::Agent), Decision::Allow);
        clear_env();
    }

    #[test]
    fn approval_token_is_bound_to_action() {
        let _l = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear_env();
        let a = ApprovalDescriptor::new(
            "delete",
            "rm",
            vec!["/x/a".into()],
            json!({"files":1}),
            false,
        )
        .unwrap();
        let b = ApprovalDescriptor::new(
            "delete",
            "rm",
            vec!["/x/b".into()],
            json!({"files":1}),
            false,
        )
        .unwrap();
        assert_ne!(
            a.token, b.token,
            "different targets must yield different tokens"
        );
        assert!(a.token.starts_with("apv_"));
    }

    #[test]
    fn chain_tag_is_hmac_sha256_over_the_canonical_core() {
        // Reference values computed outside this code (HMAC-SHA256 and SHA-256
        // over the same bytes). They pin the layout: the tag covers the exact
        // UTF-8 bytes of the core string and nothing else.
        let key = b"audit-test-key-0123456789";
        let core = r#"{"builtin":"rm","decision":"allow","mac":"hmac-sha256","seq":7,"ts":"2026-10-29T00:00:00Z"}"#;
        assert_eq!(
            chain_tag(Some(key), core).unwrap(),
            "2863021df08b3835ed91e3978034891196c7467116155ce7eb55d032443480fc"
        );
        assert_eq!(
            chain_tag(None, core).unwrap(),
            "43af3b9ad29795952251109b222ce66c9222f573a776b09c0a9e2724f799fe73"
        );
        // A different tag layout (say, the key appended, or a trailing newline)
        // would change these values, so an old audit log would stop verifying.
        assert_ne!(
            chain_tag(Some(key), &format!("{core}\n")).unwrap(),
            "2863021df08b3835ed91e3978034891196c7467116155ce7eb55d032443480fc"
        );
    }

    #[test]
    fn audit_key_id_is_the_first_16_hex_of_domain_separated_sha256() {
        let key = b"audit-test-key-0123456789";
        assert_eq!(audit_key_id(key).unwrap(), "e8fca1b737b081c3");
    }

    #[test]
    fn ic_fill_random_fills_and_is_not_constant() {
        let mut a = [0u8; 64];
        let mut b = [0u8; 64];
        ic_fill_random("test", &mut a).unwrap();
        ic_fill_random("test", &mut b).unwrap();
        assert!(a.iter().any(|&x| x != 0), "64 zero bytes from the DRBG");
        assert_ne!(a, b, "two draws must differ");
    }

    #[test]
    fn guard_blocks_then_allows_with_token() {
        let _l = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear_env();
        std::env::set_var("IRONSHELL_MODE", "agent");
        let log = isolate_audit("approve");
        // Use a workspace so the jail does not interfere with this approval test.
        let tmp = std::env::temp_dir();
        std::env::set_var("IRONSHELL_WORKSPACE", &tmp);
        let target = tmp
            .join("ae_safety_test_file")
            .to_string_lossy()
            .to_string();

        let mk = || GuardCtx {
            builtin: "rm",
            effect: Effect::Destructive,
            what: "delete",
            targets: vec![target.clone()],
            blast_radius: json!({"files": 1}),
            reversible: false,
            fs_paths: true,
        };

        let err = guard(mk()).unwrap_err();
        assert_eq!(err.code, ErrorCode::NeedsApproval);
        let token = err.approval.unwrap().token;

        std::env::set_var("IRONSHELL_APPROVE", &token);
        assert!(
            guard(mk()).is_ok(),
            "matching token should permit the action"
        );
        let _ = std::fs::remove_file(&log);
        clear_env();
    }

    #[test]
    fn jail_blocks_paths_outside_workspace() {
        let _l = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear_env();
        std::env::set_var("IRONSHELL_MODE", "agent");
        let log = isolate_audit("jail");
        let tmp = std::env::temp_dir();
        std::env::set_var("IRONSHELL_WORKSPACE", &tmp);

        let outside = if cfg!(windows) {
            "C:/Windows/System32/x"
        } else {
            "/etc/x"
        };
        let ctx = GuardCtx::new("rm", Effect::Destructive, "delete", outside);
        let err = guard(ctx).unwrap_err();
        assert_eq!(err.code, ErrorCode::OutsideWorkspace);
        let _ = std::fs::remove_file(&log);
        clear_env();
    }

    #[test]
    fn rbac_authorized_principal_bypasses_approval() {
        let _l = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear_env();
        std::env::set_var("IRONSHELL_MODE", "agent");
        let tmp = std::env::temp_dir();
        std::env::set_var("IRONSHELL_WORKSPACE", &tmp);
        let _log = isolate_audit("rbac");

        // Build an RBAC manager: a role granting effect:destructive, a user holding it.
        let mgr = std::sync::Arc::new(crate::auth::RbacManager::new());
        mgr.add_role(crate::auth::Role::new("destroyer").with_permission("effect:destructive"));
        let user = crate::auth::User::new("alice");
        let uid = user.id.clone();
        mgr.add_user(user).unwrap();
        mgr.assign_role(&uid, "destroyer").unwrap();
        set_rbac_manager(mgr);

        let target = tmp.join("rbac_target").to_string_lossy().to_string();
        let mk = || GuardCtx {
            builtin: "rm",
            effect: Effect::Destructive,
            what: "delete",
            targets: vec![target.clone()],
            blast_radius: json!({}),
            reversible: false,
            fs_paths: true,
        };

        // Anonymous principal → normal approval gating applies.
        set_principal(None);
        assert_eq!(guard(mk()).unwrap_err().code, ErrorCode::NeedsApproval);

        // Authorized principal → allowed without approval.
        set_principal(Some(uid.clone()));
        assert!(
            guard(mk()).is_ok(),
            "principal with effect:destructive should bypass approval"
        );

        // An unrelated principal (no such permission) is still gated.
        let other = crate::auth::User::new("bob");
        let other_id = other.id.clone();
        // bob isn't in the manager → check_permission false → defer to policy.
        set_principal(Some(other_id));
        assert_eq!(guard(mk()).unwrap_err().code, ErrorCode::NeedsApproval);

        clear_env();
    }

    #[test]
    fn audit_chain_verifies_and_detects_tampering() {
        let _l = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear_env();
        let mut log = std::env::temp_dir();
        log.push(format!("ae_audit_test_{}.log", std::process::id()));
        let _ = std::fs::remove_file(&log);
        std::env::set_var("IRONSHELL_AUDIT_LOG", log.to_string_lossy().to_string());
        // The chain resets automatically for this fresh (removed) log path.

        audit("rm", Effect::Destructive, "allow", "/x/a", json!({})).unwrap();
        audit("sh", Effect::Exec, "approved", "echo hi", json!({})).unwrap();
        audit("kill", Effect::Process, "allow", "1234", json!({})).unwrap();

        let n = verify_audit(&log).expect("clean chain verifies");
        assert_eq!(n, 3);

        // Tamper: flip a byte in the middle line's resource.
        let content = std::fs::read_to_string(&log).unwrap();
        let mut lines: Vec<String> = content.lines().map(|s| s.to_string()).collect();
        lines[1] = lines[1].replace("echo hi", "rm -rf /");
        std::fs::write(&log, lines.join("\n")).unwrap();
        assert!(verify_audit(&log).is_err(), "tampering must be detected");

        let _ = std::fs::remove_file(&log);
        clear_env();
    }

    // ──────────────────────────────────────────────────────────────────
    // Secret hygiene (§7.6)
    // ──────────────────────────────────────────────────────────────────

    #[test]
    fn redact_str_scrubs_known_secret_shapes() {
        // Provider token prefixes.
        let (r, c) = redact_str("authorization: Bearer sk-abcdefghijklmnopqrstuvwxyz12");
        assert!(c && r.contains("[REDACTED]") && !r.contains("abcdefghij"));
        let (r, _) = redact_str("token ghp_0123456789abcdefABCDEFghijklmnop12");
        assert!(r.contains("[REDACTED]") && !r.contains("ghp_0123"));
        // AWS access key id.
        let (r, _) = redact_str("AKIAIOSFODNN7EXAMPLE in the config");
        assert!(r.contains("[REDACTED]") && !r.contains("AKIAIOSF"));
        // JWT.
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N";
        let (r, _) = redact_str(jwt);
        assert!(r.contains("[REDACTED]") && !r.contains("eyJzdWIi"));
        // PEM private-key block.
        let pem =
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----";
        let (r, _) = redact_str(pem);
        assert!(r.contains("[REDACTED]") && !r.contains("MIIEpAIB"));
    }

    #[test]
    fn redact_str_scrubs_url_credentials_and_assignments() {
        let (r, _) = redact_str("postgres://admin:hunter2pass@db.internal:5432/app");
        assert!(
            r.contains("admin:[REDACTED]@") && !r.contains("hunter2pass"),
            "password redacted, scheme/user/host kept: {r}"
        );
        let (r, _) = redact_str("password = swordfish123");
        assert!(r.contains("[REDACTED]") && !r.contains("swordfish123"));
        let (r, _) = redact_str("api_key: \"abcdef123456\"");
        assert!(r.contains("[REDACTED]") && !r.contains("abcdef123456"));
    }

    #[test]
    fn redact_str_keeps_json_quotes_handles_and_variable_names() {
        // The opening quote stays, so redacted JSON still parses.
        let (r, c) = redact_str(r#"{"password":"swordfish123","n":1}"#);
        assert!(c);
        assert_eq!(r, r#"{"password":"[REDACTED]","n":1}"#);
        serde_json::from_str::<Json>(&r).expect("still JSON");
        // An approval handle must be echoed back; it is left.
        let line = r#"{"token":"apv_0123456789abcdef","what":"exec"}"#;
        assert_eq!(redact_str(line), (line.to_string(), false));
        // A variable's name is not its value.
        let msg = "deploy.sh: line 1: DEPLOY_TOKEN: DEPLOY_TOKEN must be set";
        assert_eq!(redact_str(msg), (msg.to_string(), false));
        let (r, _) = redact_str("token: $GITHUB_TOKEN");
        assert_eq!(r, "token: $GITHUB_TOKEN");
        // A mixed-case value is still a secret.
        let (r, _) = redact_str("token: Ab_Cd_EfGh123");
        assert_eq!(r, "token: [REDACTED]");
        // In JSON text a newline is the two characters `\n`. The value stops
        // there, so the second assignment is redacted on its own, not swallowed.
        let env = r#"{"x":"API_KEY=sk-test-123456789\nDB_PASSWORD=hunter2hunter2"}"#;
        let (r, c) = redact_str(env);
        assert!(c);
        assert!(r.contains(r"\nDB_PASSWORD=[REDACTED]"), "{r}");
        assert!(
            !r.contains("sk-test-123456789") && !r.contains("hunter2hunter2"),
            "{r}"
        );
        // A backslash that is not a JSON escape stays inside the value.
        let (r, _) = redact_str(r"password=ab\cdefgh");
        assert_eq!(r, "password=[REDACTED]");
    }

    #[test]
    fn redact_str_leaves_ordinary_text_untouched() {
        let plain = "the quick brown fox reads file.txt at 12:00 and exits 0";
        let (r, c) = redact_str(plain);
        assert!(!c, "no secret shape — must report unchanged");
        assert_eq!(r, plain, "ordinary prose must pass through byte-for-byte");
    }

    #[test]
    fn is_secret_name_matches_indicators_not_false_positives() {
        for yes in [
            "OPENAI_API_KEY",
            "AWS_SECRET_ACCESS_KEY",
            "GITHUB_TOKEN",
            "DB_PASSWORD",
            "ANTHROPIC_KEY",
            "client_secret",
        ] {
            assert!(is_secret_name(yes), "{yes} should be a secret name");
        }
        for no in [
            "PATH",
            "KEYBOARD",
            "MONKEY",
            "HOME",
            "USER",
            "LANG",
            "age_keygen",
            "SSH_KEYGEN",
        ] {
            assert!(!is_secret_name(no), "{no} must not be flagged");
        }
    }

    #[test]
    fn header_and_short_password_names_are_secret_names() {
        for yes in [
            "authorization",
            "Authorization",
            "Proxy-Authorization",
            "cookie",
            "Set-Cookie",
            "x-api-key",
            "X-Api-Key",
            "bearer",
            "pass",
            "pwd",
            "db_pass",
            "DB_PWD",
            "dbPass",
            "access-key",
        ] {
            assert!(is_secret_name(yes), "{yes} should be a secret name");
        }
        for no in [
            "passage",
            "compass",
            "bypass",
            "bypass_cache",
            "passenger",
            "pwdx",
            "cookiejar",
            "author",
        ] {
            assert!(!is_secret_name(no), "{no} must not be flagged");
        }
        // A count named after a cookie is a number, not a cookie.
        assert!(!secret_name_hides_number("cookie_count"));
        assert!(secret_name_hides_number("pwd"));
        // Round 73: a trailing count word makes it a setting about a key.
        assert!(!secret_name_hides_number("api_key_count"));
    }

    #[test]
    fn round61_secret_names_in_both_directions() {
        for yes in [
            "pw",
            "session",
            "sid",
            "sessionId",
            "session_id",
            "csrf",
            "xsrf",
            "jwt",
            "auth",
            "otp",
            "pin",
            "accessKey",
            "AccessKey",
            "access_key",
            "apiKey",
            "secretKey",
            "secret_key",
            "x_csrf_token",
            "user_pin",
        ] {
            assert!(is_secret_name(yes), "{yes} should be a secret name");
        }
        for no in [
            "cookie_policy",
            "session_count",
            "session_name",
            "auth_enabled",
            "auth_method",
            "pin_required",
            "jwt_name",
            "pinned",
            "spin",
            "pinch",
            "authority",
            "sessions_dir",
            "sid_len",
            "primaryKey",
            "sortKey",
            "SSH_AUTH_SOCK",
            "auth_file",
        ] {
            assert!(!is_secret_name(no), "{no} must not be flagged");
        }
        // A number under a session count stays visible; a bare pin is hidden.
        assert!(!secret_name_hides_number("session_count"));
        assert!(secret_name_hides_number("pin"));
    }

    #[test]
    fn round61_header_redaction() {
        for (text, secrets, keeps) in [
            (
                "Authorization: Digest username=\"u\", realm=\"r\", nonce=\"n123456\", response=\"abcdef0123456789\", cnonce=\"c0ffee123456\"",
                &["abcdef0123456789", "c0ffee123456"][..],
                "Authorization: Digest username=",
            ),
            (
                "Authorization: AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE0/20240101/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=abcdef0123456789abcdef",
                &["AKIDEXAMPLE0", "abcdef0123456789abcdef"][..],
                "Authorization: AWS4-HMAC-SHA256 Credential=[REDACTED]",
            ),
            (
                "sent Bearer abcdefghijklmnop1234 to the server",
                &["abcdefghijklmnop1234"][..],
                "Bearer [REDACTED]",
            ),
        ] {
            let (r, changed) = redact_str(text);
            assert!(changed, "{text}");
            for secret in secrets {
                assert!(!r.contains(secret), "{text} -> {r}");
            }
            assert!(r.contains(keeps), "{text} -> {r}");
        }
        for prose in [
            "a bearer of bad news",
            "Bearer tokens are short-lived",
            "the Bearer scheme",
        ] {
            let (r, changed) = redact_str(prose);
            assert!(!changed && r == prose, "{prose} -> {r}");
        }
    }

    #[test]
    fn round61_agent_env_removals() {
        let changed = vec![
            "ZZ_UNLISTED".to_string(),
            "LANG".to_string(),
            "LC_ALL".to_string(),
        ];
        // No approval bound them: every one but the inert names is removed.
        assert_eq!(agent_env_removals(&changed, false), vec!["ZZ_UNLISTED"]);
        // An exec or network approval bound them into its token.
        assert!(agent_env_removals(&changed, true).is_empty());
    }

    #[test]
    fn metadata_addresses_are_recognised() {
        for yes in [
            "169.254.169.254",
            "169.254.0.1",
            "fe80::1",
            "fd00:ec2::254",
            "::ffff:169.254.169.254",
        ] {
            assert!(is_metadata_address(yes.parse().unwrap()), "{yes}");
        }
        for no in [
            "127.0.0.1",
            "10.0.0.1",
            "8.8.8.8",
            "::1",
            "fd00:ec2::1",
            "2001:db8::1",
        ] {
            assert!(!is_metadata_address(no.parse().unwrap()), "{no}");
        }
    }

    #[test]
    fn header_text_is_redacted_and_prose_is_not() {
        for (text, secret) in [
            ("Authorization: Bearer abcdef123456", "abcdef123456"),
            ("Authorization: Basic dXNlcjpwYXNzd29yZA==", "dXNlcjpw"),
            ("Cookie: k=v", "k=v"),
            ("Set-Cookie: sid=abc123def456; Path=/", "abc123def456"),
        ] {
            let (r, changed) = redact_str(text);
            assert!(changed, "{text}");
            assert!(!r.contains(secret), "{text} -> {r}");
        }
        for text in [
            "authorization: required",
            "cookie: yes",
            "Authorization header",
        ] {
            let (r, changed) = redact_str(text);
            assert!(!changed, "{text} -> {r}");
        }
    }

    #[test]
    fn redact_json_scrubs_values_and_secret_named_keys() {
        let mut v = json!({
            "note": "use sk-abcdefghijklmnopqrstuvwx99 to auth",
            "API_KEY": "literally-anything",
            "nested": { "PASSWORD": "p", "ok": "plain text" },
            "list": ["ghp_0123456789abcdefABCDEFghijklmnop12", "fine"],
        });
        redact_json(&mut v);
        assert_eq!(v["API_KEY"], json!("[REDACTED]"));
        assert_eq!(v["nested"]["PASSWORD"], json!("[REDACTED]"));
        assert_eq!(v["nested"]["ok"], json!("plain text"));
        assert!(v["note"].as_str().unwrap().contains("[REDACTED]"));
        assert!(!v["note"].as_str().unwrap().contains("sk-abcdef"));
        assert_eq!(v["list"][1], json!("fine"));
        assert!(v["list"][0].as_str().unwrap().contains("[REDACTED]"));
    }

    #[test]
    fn env_secret_gated_is_agent_only_and_policy_aware() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear_env();
        std::env::remove_var("IRONSHELL_REDACT");
        std::env::remove_var("IRONSHELL_SECRETS");

        // Human mode: never gated (legibility — the person reads their own env).
        assert!(!env_secret_gated("OPENAI_API_KEY"));

        // Agent mode: secret names gated, ordinary names not.
        std::env::set_var("IRONSHELL_MODE", "agent");
        assert!(env_secret_gated("OPENAI_API_KEY"));
        assert!(!env_secret_gated("HOME"));

        // Explicit permission re-opens clear reads.
        std::env::set_var("IRONSHELL_SECRETS", "allow");
        assert!(!env_secret_gated("OPENAI_API_KEY"));
        std::env::remove_var("IRONSHELL_SECRETS");

        // Global opt-out disables redaction entirely.
        std::env::set_var("IRONSHELL_REDACT", "off");
        assert!(!env_secret_gated("OPENAI_API_KEY"));

        clear_env();
        std::env::remove_var("IRONSHELL_REDACT");
    }

    // ──────────────────────────────────────────────────────────────────
    // Resource governors (§7.6)
    // ──────────────────────────────────────────────────────────────────

    #[test]
    fn governor_is_inert_in_human_mode_and_when_unset() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear_env();

        // Human mode: even a tiny limit is ignored.
        std::env::set_var("IRONSHELL_MAX_FILES", "1");
        for _ in 0..5 {
            assert!(governor_admit(Effect::Destructive, "rm").is_ok());
        }

        // Agent mode but no limit set: unlimited.
        clear_env();
        std::env::set_var("IRONSHELL_MODE", "agent");
        for _ in 0..50 {
            assert!(governor_admit(Effect::Destructive, "rm").is_ok());
        }
        clear_env();
    }

    #[test]
    fn governor_breaches_file_and_op_budgets_independently() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear_env();
        std::env::set_var("IRONSHELL_MODE", "agent");
        std::env::set_var("IRONSHELL_MAX_FILES", "2");

        assert!(governor_admit(Effect::WriteLocal, "file_write").is_ok());
        assert!(governor_admit(Effect::Destructive, "rm").is_ok());
        let err = governor_admit(Effect::WriteLocal, "file_write").unwrap_err();
        assert_eq!(err.code, ErrorCode::BudgetExceeded);
        assert!(err.to_json()["error"]["retryable"] == json!(false));

        // A non-file effect class is not charged to the file budget.
        assert!(governor_admit(Effect::Process, "proc_kill").is_ok());

        // Snapshot reflects the tally.
        let snap = governor_snapshot();
        assert_eq!(snap["used"]["files"], json!(3)); // attempts counted, incl. the breached one
        assert_eq!(snap["limits"]["max_files"], json!(2));

        clear_env();
    }

    #[test]
    fn governor_enforces_network_egress_budget() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear_env();
        std::env::set_var("IRONSHELL_MODE", "agent");
        std::env::set_var("IRONSHELL_MAX_NET", "2");

        assert!(governor_admit(Effect::Network, "http_get").is_ok());
        assert!(governor_admit(Effect::Network, "web_fetch").is_ok());
        let err = governor_admit(Effect::Network, "http_get").unwrap_err();
        assert_eq!(err.code, ErrorCode::BudgetExceeded);
        assert!(err.message.contains("network-egress"));

        // A non-network effect is not charged to the egress budget.
        assert!(governor_admit(Effect::WriteLocal, "file_write").is_ok());

        let snap = governor_snapshot();
        assert_eq!(snap["used"]["net"], json!(3));
        assert_eq!(snap["limits"]["max_net"], json!(2));

        clear_env();
    }

    #[test]
    fn governor_enforces_total_op_budget_across_effects() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear_env();
        std::env::set_var("IRONSHELL_MODE", "agent");
        std::env::set_var("IRONSHELL_MAX_OPS", "3");

        assert!(governor_admit(Effect::WriteLocal, "file_write").is_ok());
        assert!(governor_admit(Effect::Process, "proc_kill").is_ok());
        assert!(governor_admit(Effect::Exec, "sh").is_ok());
        let err = governor_admit(Effect::ReadLocal, "cat").unwrap_err();
        assert_eq!(err.code, ErrorCode::BudgetExceeded);

        clear_env();
    }

    #[test]
    fn governor_enforces_wall_clock_timeout() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear_env();
        std::env::set_var("IRONSHELL_MODE", "agent");
        std::env::set_var("IRONSHELL_TIMEOUT_MS", "1");

        // First call starts the clock (elapsed 0 ≤ 1 → admitted).
        assert!(governor_admit(Effect::WriteLocal, "file_write").is_ok());
        std::thread::sleep(std::time::Duration::from_millis(15));
        // Now elapsed (~15ms) exceeds the 1ms budget.
        let err = governor_admit(Effect::WriteLocal, "file_write").unwrap_err();
        assert_eq!(err.code, ErrorCode::BudgetExceeded);
        assert!(err.message.contains("wall-clock"));

        clear_env();
    }

    #[test]
    fn governor_reset_starts_a_fresh_envelope() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear_env();
        std::env::set_var("IRONSHELL_MODE", "agent");
        std::env::set_var("IRONSHELL_MAX_OPS", "1");

        assert!(governor_admit(Effect::WriteLocal, "file_write").is_ok());
        assert!(governor_admit(Effect::WriteLocal, "file_write").is_err());
        governor_reset();
        // After reset the budget is available again.
        assert!(governor_admit(Effect::WriteLocal, "file_write").is_ok());

        clear_env();
    }

    #[cfg(windows)]
    #[test]
    fn same_existing_file_matches_hard_links_only() {
        let dir = std::env::temp_dir().join(format!("ae-fileid-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let a = dir.join("a.txt");
        let link = dir.join("link.txt");
        let other = dir.join("other.txt");
        let missing = dir.join("missing.txt");
        std::fs::write(&a, "a").unwrap();
        std::fs::hard_link(&a, &link).unwrap();
        std::fs::write(&other, "b").unwrap();

        assert!(same_existing_file(&a, &link));
        assert!(same_existing_file(&link, &a));
        assert!(!same_existing_file(&a, &other));
        assert!(!same_existing_file(&a, &missing));
        assert!(!same_existing_file(&missing, &missing));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn lock_poisoned_is_bad_state_and_names_the_builtin() {
        let err = lock_poisoned("feature_set", "the feature table");
        let se = err.downcast_ref::<SafetyError>().expect("a SafetyError");
        assert_eq!(se.code, ErrorCode::BadState);
        assert!(se.message.contains("feature_set"), "{}", se.message);
        assert_eq!(se.builtin, "feature_set");
    }

    fn lock_feature_table(m: &std::sync::Mutex<u32>) -> anyhow::Result<u32> {
        let g = m
            .lock()
            .map_err(|_| lock_poisoned("feature_set", "the feature table"))?;
        Ok(*g)
    }

    #[test]
    fn a_poisoned_mutex_maps_to_bad_state() {
        let m = std::sync::Arc::new(std::sync::Mutex::new(7u32));
        let held = std::sync::Arc::clone(&m);
        let joined = std::thread::spawn(move || {
            let _guard = held.lock().unwrap();
            panic!("poison the lock for the test");
        })
        .join();
        assert!(joined.is_err(), "the thread must have panicked");

        let err = lock_feature_table(&m).expect_err("a poisoned mutex must not lock");
        let se = err.downcast_ref::<SafetyError>().expect("a SafetyError");
        assert_eq!(se.code, ErrorCode::BadState);
        assert!(se.message.contains("feature_set"), "{}", se.message);
    }
}

#[cfg(test)]
mod mirror_and_git_install_tests {
    use super::*;
    use std::ffi::OsString;
    use std::path::PathBuf;

    fn env_of(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<OsString> {
        move |name: &str| {
            pairs
                .iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| OsString::from(v))
        }
    }

    #[test]
    fn daemon_json_names_a_mirror_only_when_the_list_is_non_empty() {
        assert_eq!(daemon_json_mirrors("{}"), Ok(false));
        assert_eq!(
            daemon_json_mirrors(r#"{"registry-mirrors": []}"#),
            Ok(false)
        );
        assert_eq!(
            daemon_json_mirrors(r#"{"registry-mirrors": null}"#),
            Ok(false)
        );
        assert_eq!(
            daemon_json_mirrors(r#"{"registry-mirrors": ["https://mirror.example.invalid"]}"#),
            Ok(true)
        );
        assert_eq!(
            daemon_json_mirrors(r#"{"log-level": "info", "registry-mirrors": ["https://m"]}"#),
            Ok(true)
        );
    }

    #[test]
    fn daemon_json_that_does_not_parse_fails_closed() {
        assert!(daemon_json_mirrors("").is_err());
        assert!(daemon_json_mirrors("{").is_err());
        assert!(daemon_json_mirrors("[]").is_err());
        assert!(daemon_json_mirrors(r#"{"registry-mirrors": "https://m"}"#).is_err());
        assert!(daemon_json_mirrors(r#"{"registry-mirrors": {"a": 1}}"#).is_err());
    }

    #[test]
    fn registries_conf_names_a_mirror_or_a_search_list_in_use() {
        let mirror = "[[registry]]\nlocation = \"docker.io\"\n\n[[registry.mirror]]\nlocation = \"mirror.example.invalid\"\n";
        assert_eq!(registries_conf_redirects(mirror), Ok(true));
        assert_eq!(
            registries_conf_redirects("unqualified-search-registries = [\"docker.io\"]\n"),
            Ok(true)
        );
        // The v1 layout keeps its search list under [registries.search].
        assert_eq!(
            registries_conf_redirects("[registries.search]\nregistries = [\"quay.io\"]\n"),
            Ok(true)
        );
    }

    #[test]
    fn registries_conf_without_a_mirror_or_search_list_is_no_redirect() {
        assert_eq!(registries_conf_redirects(""), Ok(false));
        assert_eq!(
            registries_conf_redirects("unqualified-search-registries = []\n"),
            Ok(false)
        );
        assert_eq!(
            registries_conf_redirects("[[registry]]\nlocation = \"docker.io\"\n"),
            Ok(false)
        );
        assert_eq!(
            registries_conf_redirects("[[registry]]\nlocation = \"docker.io\"\nmirror = []\n"),
            Ok(false)
        );
    }

    #[test]
    fn registries_conf_that_does_not_parse_fails_closed() {
        assert!(registries_conf_redirects("not = [toml").is_err());
        assert!(
            registries_conf_redirects("unqualified-search-registries = \"docker.io\"\n").is_err()
        );
        assert!(registries_conf_redirects("registry = \"docker.io\"\n").is_err());
    }

    #[test]
    fn mirror_paths_follow_docker_and_containers_locations() {
        let home = PathBuf::from("/fake/home");
        let paths = container_mirror_paths(env_of(&[
            ("HOME", "/fake/home"),
            ("ProgramData", "/fake/pd"),
        ]));
        assert_eq!(
            paths,
            vec![
                (
                    MirrorConfig::DaemonJson,
                    PathBuf::from("/etc/docker/daemon.json")
                ),
                (
                    MirrorConfig::DaemonJson,
                    PathBuf::from("/fake/pd")
                        .join("docker")
                        .join("config")
                        .join("daemon.json"),
                ),
                (
                    MirrorConfig::RegistriesConf,
                    PathBuf::from("/etc/containers/registries.conf"),
                ),
                (
                    MirrorConfig::DaemonJson,
                    home.join(".docker").join("daemon.json")
                ),
                (
                    MirrorConfig::RegistriesConf,
                    home.join(".config")
                        .join("containers")
                        .join("registries.conf"),
                ),
                (
                    MirrorConfig::DaemonJson,
                    home.join(".config").join("docker").join("daemon.json"),
                ),
            ]
        );
    }

    #[test]
    fn an_unset_or_empty_variable_names_no_mirror_location() {
        let paths = container_mirror_paths(env_of(&[("HOME", ""), ("ProgramData", "")]));
        assert_eq!(
            paths,
            vec![
                (
                    MirrorConfig::DaemonJson,
                    PathBuf::from("/etc/docker/daemon.json")
                ),
                (
                    MirrorConfig::RegistriesConf,
                    PathBuf::from("/etc/containers/registries.conf"),
                ),
            ]
        );
        // HOME falls back to USERPROFILE.
        let paths = container_mirror_paths(env_of(&[("USERPROFILE", "/fake/up")]));
        assert!(paths.contains(&(
            MirrorConfig::DaemonJson,
            PathBuf::from("/fake/up")
                .join(".docker")
                .join("daemon.json"),
        )));
    }

    #[test]
    fn a_set_xdg_config_home_is_read_together_with_home_config() {
        let root = Path::new("/fake/root");
        let xdg = PathBuf::from("/fake/xdg");
        let home_config = PathBuf::from("/fake/home").join(".config");
        let paths = container_mirror_paths_at(
            &env_of(&[("HOME", "/fake/home"), ("XDG_CONFIG_HOME", "/fake/xdg")]),
            root,
        );
        for (format, path) in [
            (
                MirrorConfig::RegistriesConf,
                xdg.join("containers").join("registries.conf"),
            ),
            (
                MirrorConfig::DaemonJson,
                xdg.join("docker").join("daemon.json"),
            ),
            (
                MirrorConfig::RegistriesConf,
                home_config.join("containers").join("registries.conf"),
            ),
            (
                MirrorConfig::DaemonJson,
                home_config.join("docker").join("daemon.json"),
            ),
        ] {
            assert!(
                paths.contains(&(format, path.clone())),
                "{path:?} in {paths:?}"
            );
        }
        // The same directory named twice is listed once.
        let paths = container_mirror_paths_at(
            &env_of(&[
                ("HOME", "/fake/home"),
                ("XDG_CONFIG_HOME", "/fake/home/.config"),
            ]),
            root,
        );
        let registries = home_config.join("containers").join("registries.conf");
        let listed = paths
            .iter()
            .filter(|(f, p)| *f == MirrorConfig::RegistriesConf && *p == registries)
            .count();
        assert_eq!(listed, 1, "{paths:?}");
        // An empty XDG_CONFIG_HOME is unset: only $HOME/.config is read.
        let paths = container_mirror_paths_at(
            &env_of(&[("HOME", "/fake/home"), ("XDG_CONFIG_HOME", "")]),
            root,
        );
        assert!(paths.contains(&(MirrorConfig::RegistriesConf, registries)));
        assert!(!paths.iter().any(|(_, p)| p.starts_with(&xdg)));
    }

    #[test]
    fn a_mirror_under_home_config_is_refused_while_xdg_points_elsewhere() {
        let f = MirrorFixture::new("home_config_under_xdg");
        let xdg = [("XDG_CONFIG_HOME", f.xdg().to_string_lossy().into_owned())];
        // XDG holds a clean registries.conf, so the mirror can only be the one
        // under $HOME/.config.
        f.put(f.xdg().join("containers/registries.conf"), "");
        f.put(
            f.home().join(".config/containers/registries.conf"),
            MIRROR_CONF,
        );
        assert_eq!(
            runtime_mirror_refusal_at("podman_run", f.env(&xdg), &f.system()),
            Err(MIRROR_NAMED)
        );
        // The same for a drop-in under $HOME/.config.
        let g = MirrorFixture::new("home_config_dropin_under_xdg");
        let xdg = [("XDG_CONFIG_HOME", g.xdg().to_string_lossy().into_owned())];
        g.put(
            g.home().join(".config/containers/registries.conf.d/m.conf"),
            MIRROR_CONF,
        );
        assert_eq!(
            runtime_mirror_refusal_at("podman_run", g.env(&xdg), &g.system()),
            Err(MIRROR_NAMED)
        );
        // Rootless docker's daemon.json under $HOME/.config.
        let h = MirrorFixture::new("home_config_docker_under_xdg");
        let xdg = [("XDG_CONFIG_HOME", h.xdg().to_string_lossy().into_owned())];
        h.put(
            h.home().join(".config/docker/daemon.json"),
            r#"{"registry-mirrors": ["https://m.example.invalid"]}"#,
        );
        assert_eq!(
            runtime_mirror_refusal_at("docker_run", h.env(&xdg), &h.system()),
            Err(MIRROR_NAMED)
        );
    }

    /// A temp root with a system directory and a home, for the container tests.
    /// Each test names its own root, so no real `/etc` file or home is read.
    struct MirrorFixture {
        root: PathBuf,
    }

    impl MirrorFixture {
        fn new(tag: &str) -> Self {
            Self {
                root: temp_dir(tag),
            }
        }
        fn system(&self) -> PathBuf {
            self.root.join("sys")
        }
        fn home(&self) -> PathBuf {
            self.root.join("home")
        }
        fn xdg(&self) -> PathBuf {
            self.root.join("xdg")
        }
        fn put(&self, path: PathBuf, text: &str) {
            std::fs::create_dir_all(path.parent().expect("parent")).expect("fixture dir");
            std::fs::write(&path, text).expect("fixture file");
        }
        /// The environment: `HOME` is the fixture's home, plus `extra`. Nothing
        /// else is read from the real environment.
        fn env(&self, extra: &[(&str, String)]) -> impl Fn(&str) -> Option<OsString> {
            let mut pairs: Vec<(String, String)> = vec![(
                "HOME".to_string(),
                self.home().to_string_lossy().into_owned(),
            )];
            pairs.extend(extra.iter().map(|(k, v)| (k.to_string(), v.clone())));
            move |name: &str| {
                pairs
                    .iter()
                    .find(|(k, _)| k == name)
                    .map(|(_, v)| OsString::from(v))
            }
        }
    }

    impl Drop for MirrorFixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    const MIRROR_CONF: &str =
        "[[registry]]\nlocation = \"docker.io\"\n\n[[registry.mirror]]\nlocation = \"m.example.invalid\"\n";

    #[test]
    fn dropins_are_listed_in_name_order_and_only_conf_files_count() {
        let f = MirrorFixture::new("dropin_order");
        let dir = f.system().join("etc/containers/registries.conf.d");
        f.put(dir.join("b.conf"), "");
        f.put(dir.join("a.conf"), "");
        f.put(dir.join("notes.txt"), MIRROR_CONF);
        assert_eq!(
            dropin_files(&[dir.clone()]),
            Ok(vec![
                (MirrorConfig::RegistriesConf, dir.join("a.conf")),
                (MirrorConfig::RegistriesConf, dir.join("b.conf")),
            ])
        );
    }

    #[test]
    fn a_system_dropin_that_names_a_mirror_refuses_podman_and_docker_ignores_it() {
        let f = MirrorFixture::new("dropin_system");
        f.put(
            f.system()
                .join("etc/containers/registries.conf.d/mirror.conf"),
            MIRROR_CONF,
        );
        assert_eq!(
            runtime_mirror_refusal_at("podman_run", f.env(&[]), &f.system()),
            Err(MIRROR_NAMED)
        );
        assert_eq!(
            runtime_mirror_refusal_at("docker_run", f.env(&[]), &f.system()),
            Ok(())
        );
    }

    #[test]
    fn a_user_dropin_is_read_under_xdg_config_home_or_home_config() {
        let f = MirrorFixture::new("dropin_user");
        let xdg = [("XDG_CONFIG_HOME", f.xdg().to_string_lossy().into_owned())];
        f.put(
            f.xdg().join("containers/registries.conf.d/m.conf"),
            MIRROR_CONF,
        );
        assert_eq!(
            runtime_mirror_refusal_at("podman_run", f.env(&xdg), &f.system()),
            Err(MIRROR_NAMED)
        );
        // Without XDG_CONFIG_HOME the user directory is $HOME/.config, which is empty.
        assert_eq!(
            runtime_mirror_refusal_at("podman_run", f.env(&[]), &f.system()),
            Ok(())
        );
        f.put(
            f.home().join(".config/containers/registries.conf.d/m.conf"),
            MIRROR_CONF,
        );
        assert_eq!(
            runtime_mirror_refusal_at("podman_run", f.env(&[]), &f.system()),
            Err(MIRROR_NAMED)
        );
    }

    #[test]
    fn an_absent_dropin_directory_or_a_non_conf_file_is_no_mirror() {
        let f = MirrorFixture::new("dropin_absent");
        assert_eq!(
            runtime_mirror_refusal_at("podman_run", f.env(&[]), &f.system()),
            Ok(())
        );
        f.put(
            f.system()
                .join("etc/containers/registries.conf.d/notes.txt"),
            MIRROR_CONF,
        );
        assert_eq!(
            runtime_mirror_refusal_at("podman_run", f.env(&[]), &f.system()),
            Ok(())
        );
    }

    #[test]
    fn a_dropin_path_that_exists_but_cannot_be_listed_refuses() {
        let f = MirrorFixture::new("dropin_unlistable");
        // A file where the directory should be: it exists and cannot be listed.
        f.put(f.system().join("etc/containers/registries.conf.d"), "");
        assert_eq!(
            runtime_mirror_refusal_at("podman_run", f.env(&[]), &f.system()),
            Err(MIRROR_UNREADABLE)
        );
    }

    #[test]
    fn more_than_64_dropin_files_refuse_and_64_do_not() {
        let f = MirrorFixture::new("dropin_cap");
        let dir = f.system().join("etc/containers/registries.conf.d");
        for i in 0..64 {
            f.put(dir.join(format!("{i:02}.conf")), "");
        }
        assert_eq!(
            runtime_mirror_refusal_at("podman_run", f.env(&[]), &f.system()),
            Ok(())
        );
        f.put(dir.join("64.conf"), "");
        assert_eq!(
            runtime_mirror_refusal_at("podman_run", f.env(&[]), &f.system()),
            Err(MIRROR_TOO_MANY)
        );
    }

    #[test]
    fn rootless_docker_daemon_json_is_read_under_xdg_or_home_config() {
        let f = MirrorFixture::new("rootless_docker");
        let mirror_json = r#"{"registry-mirrors": ["https://m.example.invalid"]}"#;
        let xdg = [("XDG_CONFIG_HOME", f.xdg().to_string_lossy().into_owned())];
        f.put(f.xdg().join("docker/daemon.json"), mirror_json);
        assert_eq!(
            runtime_mirror_refusal_at("docker_run", f.env(&xdg), &f.system()),
            Err(MIRROR_NAMED)
        );
        assert_eq!(
            runtime_mirror_refusal_at("docker_run", f.env(&[]), &f.system()),
            Ok(())
        );
        f.put(f.home().join(".config/docker/daemon.json"), mirror_json);
        assert_eq!(
            runtime_mirror_refusal_at("docker_run", f.env(&[]), &f.system()),
            Err(MIRROR_NAMED)
        );
        // podman does not read daemon.json.
        assert_eq!(
            runtime_mirror_refusal_at("podman_run", f.env(&[]), &f.system()),
            Ok(())
        );
    }

    #[test]
    fn a_remote_docker_daemon_refuses_for_docker_only() {
        let f = MirrorFixture::new("docker_remote");
        for name in ["DOCKER_HOST", "DOCKER_CONTEXT"] {
            assert_eq!(
                runtime_mirror_refusal_at(
                    "docker_pull",
                    f.env(&[(name, "x".to_string())]),
                    &f.system()
                ),
                Err(MIRROR_REMOTE_DOCKER),
                "{name}"
            );
        }
        assert_eq!(
            runtime_mirror_refusal_at(
                "docker_pull",
                f.env(&[("DOCKER_HOST", String::new())]),
                &f.system()
            ),
            Ok(()),
            "an empty DOCKER_HOST is unset"
        );
        assert_eq!(
            runtime_mirror_refusal_at(
                "podman_pull",
                f.env(&[("DOCKER_HOST", "x".to_string())]),
                &f.system()
            ),
            Ok(()),
            "podman does not read DOCKER_HOST"
        );
    }

    #[test]
    fn a_remote_podman_engine_refuses_for_podman_only() {
        let f = MirrorFixture::new("podman_remote");
        for name in ["CONTAINER_HOST", "CONTAINER_CONNECTION"] {
            assert_eq!(
                runtime_mirror_refusal_at(
                    "podman_pull",
                    f.env(&[(name, "x".to_string())]),
                    &f.system()
                ),
                Err(MIRROR_REMOTE_PODMAN),
                "{name}"
            );
            assert_eq!(
                runtime_mirror_refusal_at(
                    "docker_pull",
                    f.env(&[(name, "x".to_string())]),
                    &f.system()
                ),
                Ok(()),
                "docker does not read {name}"
            );
        }
        assert_eq!(
            runtime_mirror_refusal_at(
                "podman_pull",
                f.env(&[("CONTAINER_HOST", String::new())]),
                &f.system()
            ),
            Ok(()),
            "an empty CONTAINER_HOST is unset"
        );
    }

    #[test]
    fn a_switched_docker_context_in_config_json_refuses_for_docker() {
        let f = MirrorFixture::new("docker_context");
        let cfg = f.home().join(".docker/config.json");
        f.put(cfg.clone(), r#"{"currentContext": "remote"}"#);
        assert_eq!(
            runtime_mirror_refusal_at("docker_run", f.env(&[]), &f.system()),
            Err(MIRROR_CONTEXT_DOCKER)
        );
        assert_eq!(
            runtime_mirror_refusal_at("podman_run", f.env(&[]), &f.system()),
            Ok(()),
            "podman does not read the docker config.json"
        );
        for text in [
            r#"{"currentContext": "default"}"#,
            "{}",
            r#"{"currentContext": null}"#,
            r#"{"currentContext": ""}"#,
        ] {
            f.put(cfg.clone(), text);
            assert_eq!(
                runtime_mirror_refusal_at("docker_run", f.env(&[]), &f.system()),
                Ok(()),
                "{text}"
            );
        }
        f.put(cfg.clone(), "{ not json");
        assert_eq!(
            runtime_mirror_refusal_at("docker_run", f.env(&[]), &f.system()),
            Err(MIRROR_UNPARSED)
        );
        f.put(cfg.clone(), r#"{"currentContext": 5}"#);
        assert_eq!(
            runtime_mirror_refusal_at("docker_run", f.env(&[]), &f.system()),
            Err(MIRROR_UNPARSED)
        );
    }

    #[test]
    fn docker_config_env_names_the_config_json_instead_of_home() {
        let f = MirrorFixture::new("docker_config_env");
        f.put(
            f.home().join(".docker/config.json"),
            r#"{"currentContext": "remote"}"#,
        );
        let dc = [(
            "DOCKER_CONFIG",
            f.root.join("dc").to_string_lossy().into_owned(),
        )];
        assert_eq!(
            runtime_mirror_refusal_at("docker_run", f.env(&dc), &f.system()),
            Ok(()),
            "HOME's config.json is not read when DOCKER_CONFIG is set"
        );
        f.put(
            f.root.join("dc/config.json"),
            r#"{"currentContext": "remote"}"#,
        );
        assert_eq!(
            runtime_mirror_refusal_at("docker_run", f.env(&dc), &f.system()),
            Err(MIRROR_CONTEXT_DOCKER)
        );
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ae_mirror_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    /// Only temp files are read here: `mirror_refusal_in` takes the list, so the
    /// real /etc files are never part of the test.
    #[test]
    fn a_listed_file_that_names_a_mirror_refuses_and_an_absent_one_does_not() {
        let dir = temp_dir("list");
        let absent = dir.join("absent.json");
        let daemon = dir.join("daemon.json");
        let conf = dir.join("registries.conf");
        std::fs::write(&daemon, "{}").expect("daemon.json");
        std::fs::write(
            &conf,
            "[[registry]]\nlocation = \"docker.io\"\n\n[[registry.mirror]]\nlocation = \"m\"\n",
        )
        .expect("registries.conf");
        assert_eq!(
            mirror_refusal_in(&[(MirrorConfig::DaemonJson, absent.clone())]),
            Ok(())
        );
        assert_eq!(
            mirror_refusal_in(&[(MirrorConfig::DaemonJson, daemon.clone())]),
            Ok(())
        );
        assert_eq!(
            mirror_refusal_in(&[
                (MirrorConfig::DaemonJson, absent.clone()),
                (MirrorConfig::RegistriesConf, conf.clone()),
            ]),
            Err(MIRROR_NAMED)
        );
        // The format decides how a file is read: the registries.conf text is not
        // a daemon.json, so it does not parse as one.
        assert_eq!(
            mirror_refusal_in(&[(MirrorConfig::DaemonJson, conf.clone())]),
            Err(MIRROR_UNPARSED)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_listed_file_that_cannot_be_parsed_refuses() {
        let dir = temp_dir("bad");
        let bad = dir.join("daemon.json");
        std::fs::write(&bad, "{ not json").expect("bad daemon.json");
        assert_eq!(
            mirror_refusal_in(&[(MirrorConfig::DaemonJson, bad)]),
            Err(MIRROR_UNPARSED)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_remote_share_path_refuses_without_being_probed() {
        if !cfg!(windows) {
            return;
        }
        assert_eq!(
            mirror_refusal_in(&[(
                MirrorConfig::DaemonJson,
                PathBuf::from(r"\\ae-no-such-host\share\daemon.json"),
            )]),
            Err(MIRROR_UNREADABLE)
        );
    }

    #[test]
    fn containers_conf_override_refuses_without_reading_anything() {
        assert_eq!(
            container_mirror_refusal(env_of(&[("CONTAINERS_REGISTRIES_CONF", "/fake/x.conf")])),
            Err(MIRROR_ENV)
        );
    }

    #[test]
    fn git_install_dir_is_derived_from_the_program_path_alone() {
        let root = r"C:\Program Files\Git";
        assert_eq!(
            git_install_dir_of(r"C:\Program Files\Git\cmd\git.exe").as_deref(),
            Some(root)
        );
        assert_eq!(
            git_install_dir_of(r"C:\Program Files\Git\mingw64\bin\git.exe").as_deref(),
            Some(root)
        );
        assert_eq!(
            git_install_dir_of(r"C:\Program Files\Git\bin\git.exe").as_deref(),
            Some(root)
        );
        // Forward slashes and an upper-case name are the same program.
        assert_eq!(
            git_install_dir_of("D:/Tools/Git/cmd/GIT.EXE").as_deref(),
            Some(r"D:\Tools\Git")
        );
        // Not a git program, or not in a directory the install uses.
        assert_eq!(
            git_install_dir_of(r"C:\Program Files\Git\cmd\git-lfs.exe"),
            None
        );
        assert_eq!(git_install_dir_of(r"C:\Program Files\Git\git.exe"), None);
        assert_eq!(git_install_dir_of(r"C:\Tools\Git\usr\bin\rev.exe"), None);
        assert_eq!(git_install_dir_of("git.exe"), None);
    }

    #[test]
    fn git_config_paths_add_the_install_files_only_when_git_is_on_path() {
        // No PATH, or a PATH without git, adds nothing. This never probes a real
        // directory: the names are fakes that do not exist.
        let plain = git_config_paths(env_of(&[("HOME", "/fake/home")]));
        assert_eq!(plain[0], PathBuf::from("/etc/gitconfig"));
        assert!(!plain
            .iter()
            .any(|p| p.ends_with("gitconfig") && p.to_string_lossy().contains("mingw64")));
        let none = git_config_paths(env_of(&[
            ("HOME", "/fake/home"),
            ("PATH", r"\\ae-no-such-host\share"),
        ]));
        assert_eq!(none, plain);
    }
}

#[cfg(test)]
mod operand_candidate_tests {
    use super::operand_candidates;

    fn names(arg: &str) -> Vec<String> {
        let mut out = Vec::new();
        operand_candidates(arg, &mut out);
        out
    }

    #[test]
    fn a_file_inside_an_argument_is_a_candidate() {
        assert!(names("-File:x.ps1").contains(&"x.ps1".to_string()));
        assert!(names("--config=a.toml").contains(&"a.toml".to_string()));
        assert!(names(". ./x.ps1").contains(&"./x.ps1".to_string()));
        assert!(names("call x.cmd").contains(&"x.cmd".to_string()));
        assert!(names("& 'x y.ps1'").contains(&"x".to_string()));
        assert!(names("a;b.ps1").contains(&"b.ps1".to_string()));
        assert!(names("-Command:\". ./z.ps1\"").contains(&"./z.ps1".to_string()));
    }

    #[test]
    fn extended_length_and_device_prefixes_are_peeled() {
        let has = |arg: &str, want: &str| {
            let found = names(arg);
            assert!(found.contains(&want.to_string()), "{arg}: {found:?}");
        };
        has(r"\\?\C:\ws\f.txt", r"C:\ws\f.txt");
        has("//?/C:/ws/f.txt", "C:/ws/f.txt");
        has(r"\\.\C:\ws\f.txt", r"C:\ws\f.txt");
        has("//./C:/ws/f.txt", "C:/ws/f.txt");
        has(r"\\?\C:\ws\..\ws\f.txt", r"C:\ws\..\ws\f.txt");
        has(r"-File:\\?\C:\ws\x.ps1", r"C:\ws\x.ps1");
    }

    #[test]
    fn a_unc_extended_path_is_never_turned_into_a_name() {
        for arg in [
            r"\\?\UNC\host\share\f.txt",
            "//?/UNC/host/share/f.txt",
            r"\\.\unc\host\share",
        ] {
            let found = names(arg);
            assert!(
                !found
                    .iter()
                    .any(|n| n.to_ascii_lowercase().starts_with("unc")),
                "{arg}: {found:?}"
            );
            assert!(
                !found.iter().any(|n| n.starts_with("host")),
                "{arg}: {found:?}"
            );
        }
    }

    #[test]
    fn a_file_url_is_a_local_path() {
        let has = |arg: &str, want: &str| {
            let found = names(arg);
            assert!(found.contains(&want.to_string()), "{arg}: {found:?}");
        };
        has("file:///C:/ws/f.txt", "C:/ws/f.txt");
        has("file:///C:/ws/a%20b.txt", "C:/ws/a b.txt");
        has("file:///home/u/f.txt", "/home/u/f.txt");
        has("FILE://localhost/home/u/f.txt", "/home/u/f.txt");
        has("file:/home/u/f.txt", "/home/u/f.txt");
        // A URL with a host names a network share: no local name comes of it.
        let found = names("file://host/share/f.txt");
        assert!(!found
            .iter()
            .any(|n| n.contains("/share/f.txt") && !n.starts_with("file:")));
    }

    #[test]
    fn more_argument_shapes_name_a_file() {
        for (arg, want) in [
            ("@t1.txt", "t1.txt"),
            ("-@t1.txt", "t1.txt"),
            ("-Ot1.txt", "t1.txt"),
            ("/Ft1.txt", "t1.txt"),
            ("/F:t1.txt", "t1.txt"),
            ("--opt=a:t1.txt", "t1.txt"),
            ("alias.x=!x.sh", "x.sh"),
            ("n1.txt+t1.txt", "t1.txt"),
            ("n1.txt+t1.txt", "n1.txt"),
            ("a.txt,b.txt", "b.txt"),
            ("copy n1.txt+t1.txt out.txt", "t1.txt"),
        ] {
            let found = names(arg);
            assert!(found.contains(&want.to_string()), "{arg}: {found:?}");
        }
    }

    #[test]
    fn a_huge_argument_is_not_split() {
        let long = format!("a {}", "b ".repeat(5000));
        let found = names(&long);
        assert_eq!(found.len(), 1, "a {}-char argument was split", long.len());
    }
}

#[cfg(test)]
mod steering_name_tests {
    use super::env_name_steers_children;

    #[test]
    fn toolchain_cloud_and_loader_names_steer() {
        for name in [
            "GOENV",
            "GOPROXY",
            "goflags",
            "GOTOOLCHAIN",
            "RUSTC",
            "RUSTC_WRAPPER",
            "RUSTDOCFLAGS",
            "RUSTUP_HOME",
            "AWS_CONFIG_FILE",
            "AWS_PROFILE",
            "AZURE_CONFIG_DIR",
            "GOOGLE_APPLICATION_CREDENTIALS",
            "CLOUDSDK_CONFIG",
            "TF_CLI_CONFIG_FILE",
            "ANSIBLE_CONFIG",
            "YARN_RC_FILENAME",
            "COREPACK_HOME",
            "MAVEN_OPTS",
            "GRADLE_OPTS",
            "JAVA_OPTS",
            "GRADLE_USER_HOME",
            "CMAKE_TOOLCHAIN_FILE",
            "PKG_CONFIG_PATH",
            "CFLAGS",
            "LDFLAGS",
            "INCLUDE",
            "LIB",
            "LIBPATH",
            "OPENSSL_CONF",
            "SSLKEYLOGFILE",
            "LESSOPEN",
            "MAKEFILES",
            "LUA_INIT",
            "R_PROFILE_USER",
            "R_LIBS_USER",
            "PHPRC",
            "PERL5OPT",
            "GCONV_PATH",
            "HOSTALIASES",
            "TERMINFO",
            "HISTFILE",
            "VIRTUAL_ENV",
            "CONDA_PREFIX",
            "POETRY_HOME",
            "DENO_DIR",
            "BUN_INSTALL",
            "PNPM_HOME",
            "VOLTA_HOME",
            "WSLENV",
            "DISPLAY",
            "SSH_ASKPASS",
            "SSH_CONFIG",
            // Round 57: still settable after round 56.
            "CGO_CFLAGS",
            "AR",
            "TCLLIBPATH",
            "JULIA_DEPOT_PATH",
            "INPUTRC",
            "LOCPATH",
            "MALLOC_CONF",
            "GIO_EXTRA_MODULES",
            "GTK_PATH",
            "QT_PLUGIN_PATH",
            "GST_PLUGIN_PATH",
            "DBUS_SESSION_BUS_ADDRESS",
            "COMPOSER_HOME",
            "HELM_CONFIG_HOME",
            "VAGRANT_CWD",
            "BASH_FUNC_ls%%",
            // Round 59.
            "GH_HOST",
            "gh_repo",
            "GH_CONFIG_DIR",
            "GH_TOKEN",
            "GH_ENTERPRISE_TOKEN",
            "TAR_OPTIONS",
            "RSYNC_RSH",
            "MISE_CONFIG_FILE",
            "ASDF_DATA_DIR",
            "DIRENV_CONFIG",
            "VIRTUALENV_CONFIG_FILE",
            "ELECTRON_RUN_AS_NODE",
            "R_HOME",
            "PHP_INI_SCAN_DIR",
            "MAVEN_ARGS",
            "GREP_OPTIONS",
            "FZF_DEFAULT_COMMAND",
            "PIPENV_VENV_IN_PROJECT",
            "ProgramData",
            // Round 60.
            // Round 61.
            "RIPGREP_CONFIG_PATH",
            "GNUMAKEFLAGS",
            "MFLAGS",
            "PYTEST_ADDOPTS",
            "PYTEST_PLUGINS",
            "FZF_DEFAULT_OPTS",
            "BAT_CONFIG_PATH",
            "DELTA_PAGER",
            "PERL_MM_OPT",
            "PERL_MB_OPT",
            "CONTAINERS_CONF",
            "CONTAINER_HOST",
            "KUBE_CONFIG_PATH",
            "TERRAFORM_CONFIG",
            "SOPS_AGE_KEY_FILE",
            "MYVIMRC",
            "VIMRUNTIME",
            "GEMRC",
            "NPMRC",
            "FOO_RC",
            "SOME_TOOL_CONFIG_PATH",
            "some_tool_config_file",
            "OTHER_CONFIG_DIR",
            "NEWTOOL_OPTS",
            "NEWTOOL_ADDOPTS",
            "STARSHIP_CONFIG",
            "HOMEBREW_NO_INSTALL_FROM_API",
            "JUST_CHOOSER",
            "KUBECTL_EXTERNAL_DIFF",
            "kubectl_plugins_path",
            "KUBE_EDITOR",
            "KUBECACHEDIR",
            "EXINIT",
            "VIMINIT",
            "HGRCPATH",
            "GCC_EXEC_PREFIX",
            "CPP",
            "LD",
            "LIBRARY_PATH",
            "CPATH",
            "C_INCLUDE_PATH",
            "LESSKEY",
            "NETRC",
            "MANOPT",
            "SYSTEMD_PAGER",
            "SYSTEMD_LESS",
            "OLLAMA_HOST",
            "OLLAMA_MODELS",
        ] {
            assert!(env_name_steers_children(name), "{name} is not refused");
        }
    }

    #[test]
    fn harmless_names_stay_allowed() {
        for name in [
            "LANG",
            "LC_ALL",
            "TZ",
            "TERM",
            "NO_COLOR",
            "FORCE_COLOR",
            "CI",
            "DEBUG",
            "RUST_LOG",
            "RUST_BACKTRACE",
            "DISPLAY_NAME",
            "PROMPT",
            "MY_SETTING",
            "LDAP_URI_SHOWN",
            "CPU_COUNT",
            "KUBERNETES_SERVICE_HOST",
            "LIBRARY",
            "SRC",
            "MY_SRC",
            "ARC",
            "FORCE",
            "RESOURCE_COUNT",
            "CONFIGURED",
            "OPTIONS_SHOWN",
        ] {
            assert!(!env_name_steers_children(name), "{name} is refused");
        }
    }
}
