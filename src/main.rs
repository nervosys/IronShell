use anyhow::{Context, Result};
use std::env;
use std::fs;
use std::io::{self, Read};

use clap::{Parser, Subcommand};
use ironshell::{env::Env, modules, transpile};

/// Create an environment with all builtin modules pre-registered
fn create_env_with_modules() -> Env {
    modules::env_with_modules()
}

/// Counts live heap bytes so the evaluator can enforce the memory budget.
#[global_allocator]
static ALLOCATOR: ironshell::memory::CountingAlloc = ironshell::memory::CountingAlloc;

#[derive(Parser)]
#[command(name = "ish")]
#[command(about = "IronShell Shell - A typed functional shell with multi-modal AI")]
#[command(version = env!("CARGO_PKG_VERSION"))]
#[command(args_conflicts_with_subcommands = true)]
#[command(
    after_help = "Builtins: help(\"name\") or ontology_describe(\"name\") gives one builtin's signature, effect and examples; ontology_manifest() lists the categories."
)]
struct Cli {
    #[command(subcommand)]
    subcommand: Option<Commands>,

    /// Bash compatibility mode
    #[arg(long, short = 'b')]
    bash: bool,

    /// Zsh compatibility mode
    #[arg(long, short = 'z')]
    zsh: bool,

    /// PowerShell compatibility mode
    #[arg(long, short = 'p')]
    pwsh: bool,

    /// Agentic syntax mode (token-minimized for AI agents)
    #[arg(long, short = 'a')]
    agentic: bool,

    /// Execute a command string
    #[arg(long, short = 'c', allow_hyphen_values = true)]
    command: Option<String>,

    /// Token budget for output: results over N estimated tokens are paged/truncated
    #[arg(long, value_name = "N")]
    budget: Option<usize>,

    /// Stop the evaluation after SECONDS (E_BUDGET_EXCEEDED); env IRONSHELL_TIMEOUT.
    /// No limit by default, and 0 for none (as with --memory-limit).
    #[arg(long, value_name = "SECONDS")]
    timeout: Option<u64>,

    /// Memory budget in MB (E_BUDGET_EXCEEDED past it, 0 for none); env
    /// IRONSHELL_MEMORY_LIMIT_MB. Default: the smaller of 2048 and half of memory
    #[arg(long, value_name = "MB")]
    memory_limit: Option<usize>,

    /// Agent mode: default-deny dangerous effect classes (gate behind approval)
    #[arg(long)]
    agent: bool,

    /// Workspace root that confines destructive/write operations (the jail)
    #[arg(long, value_name = "DIR")]
    workspace: Option<String>,

    /// Safety policy: "strict" (default) or "permissive" (allow-all in agent mode)
    #[arg(long, value_name = "POLICY", value_parser = ["strict", "permissive"], ignore_case = true)]
    policy: Option<String>,

    /// Report what a program would do -- every call, its effect class and the
    /// agent-mode decision -- without running it. Use with -c or a file. A decision
    /// of "approve" means the call needs approval and would stop with
    /// E_NEEDS_APPROVAL (exit 75).
    #[arg(long)]
    explain: bool,

    /// Deterministic output: render results as canonical, byte-stable JSON
    /// (sorted keys, stable floats) for snapshot tests, caching, and diffs
    #[arg(long)]
    deterministic: bool,

    /// Script file to execute, then the arguments the script receives (read
    /// with `args()`). Everything after the file is passed on, flags included.
    #[arg(value_name = "FILE", trailing_var_arg = true)]
    file_and_args: Vec<String>,
}

#[derive(Subcommand)]
enum Commands {
    /// Start terminal GUI (TUI) mode
    Tui,

    /// AI model management (list, download, serve API, etc.)
    #[command(alias = "model")]
    Ai {
        #[command(subcommand)]
        command: AiCommands,
    },

    /// Start MCP (Model Context Protocol) server mode
    #[command(visible_alias = "mcp-server")]
    Mcp {
        #[command(subcommand)]
        command: McpCommands,
    },

    /// Agent API mode - AI-callable interface for ChatGPT, Claude, Gemini
    #[command(visible_alias = "agent-api")]
    Agent {
        #[command(subcommand)]
        command: AgentApiCommands,
    },

    /// AI assistant - natural language to IronShell transpilation
    #[command(visible_alias = "ai-assist")]
    Assist {
        /// Natural language query (reads from stdin if not provided)
        query: Option<String>,

        /// Execute the generated code immediately (default: show only)
        #[arg(long, short = 'x')]
        execute: bool,

        /// Interactive mode - continuous assistant session
        #[arg(long, short = 'i')]
        interactive: bool,

        /// Context-aware mode - include system info in prompts
        #[arg(long, short = 'c')]
        context: bool,

        /// Suggest useful commands based on current directory
        #[arg(long, short = 's')]
        suggest: bool,
    },
}
#[derive(Subcommand)]
enum AiCommands {
    /// Start the AI model API server
    Serve {
        /// Server host
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        /// Server port
        #[arg(long, default_value = "8080")]
        port: u16,
        /// Enable CORS
        #[arg(long)]
        cors: bool,
    },
    /// List available AI models
    #[command(alias = "ls")]
    List {
        /// Filter by provider
        #[arg(long)]
        provider: Option<String>,
        /// Show only local models
        #[arg(long)]
        local: bool,
    },
    /// Download a model
    Download {
        /// Model identifier or URL
        model: String,
    },
    /// Show AI model configuration
    Config,
    /// Manage API keys securely
    #[command(alias = "key")]
    Keys {
        #[command(subcommand)]
        action: KeysAction,
    },
}

#[derive(Subcommand)]
enum KeysAction {
    /// Store an API key securely
    Store {
        /// Provider name (openai, anthropic, google, etc.)
        provider: String,
        /// API key (reads from stdin if not provided)
        #[arg(long)]
        key: Option<String>,
    },
    /// Get an API key
    Get {
        /// Provider name
        provider: String,
    },
    /// Delete an API key
    Delete {
        /// Provider name
        provider: String,
    },
    /// List stored API key providers
    List,
}

#[derive(Subcommand)]
enum McpCommands {
    /// Start the MCP server
    Serve {
        /// Server host
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        /// Server port
        #[arg(long, default_value = "3001")]
        port: u16,
        /// Enable CORS for browser access
        #[arg(long)]
        cors: bool,
        /// Safety level (safe, caution, dangerous, critical)
        #[arg(long, default_value = "caution")]
        safety: String,
        /// Allow admin tools
        #[arg(long)]
        admin: bool,
    },
    /// List available MCP tools
    Tools {
        /// Filter by category
        #[arg(long)]
        category: Option<String>,
    },
    /// Serve over stdio as a strict JSON-RPC 2.0 MCP server (the canonical MCP
    /// transport). Every builtin is callable, through three advertised tools
    /// rather than as several hundred schemas: `ontology_manifest` indexes the
    /// categories, `ontology_describe` expands one, and `ironshell` invokes a
    /// builtin by name. Every call is routed through the safety model, in
    /// agent mode unless `IRONSHELL_MODE` says otherwise.
    Stdio,
}

#[derive(Subcommand)]
enum AgentApiCommands {
    /// Start the Agent API HTTP server (for AI integrations)
    Serve {
        /// Server host
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        /// Server port
        #[arg(long, default_value = "3002")]
        port: u16,
        /// Enable CORS for browser/API access
        #[arg(long)]
        cors: bool,
        /// Bearer token required by every endpoint except /health. Omit to have
        /// one generated and printed at startup. Prefer IRONSHELL_API_TOKEN over
        /// this flag, so the token stays out of the process list.
        #[arg(long)]
        token: Option<String>,
        /// Seconds a single request/response route may run before it is
        /// cancelled. The evaluation stops itself at 90% of this and the
        /// answer is 400 E_BUDGET_EXCEEDED; a request that cannot be
        /// interrupted (a builtin blocked in a system call) is cut off at the
        /// full value with 408. Does not apply to the SSE stream or WebSocket
        /// routes, which are long-lived by design. 0 disables the deadline,
        /// which lets one caller hold a worker indefinitely.
        #[arg(long, default_value = "300")]
        request_timeout: u64,
    },
    /// Execute a JSON request (read from stdin or argument)
    #[command(alias = "exec")]
    Execute {
        /// JSON request (reads from stdin if not provided)
        request: Option<String>,
    },
    /// Get the language schema for AI agents. The full schema is large: pass
    /// --module <name> for one module's builtins (`ish agent schema --module file`).
    Schema {
        // The same list the error for an unknown format prints.
        #[arg(
            long,
            short = 'f',
            default_value = "compact",
            help = format!("Output format: {}", ironshell::agent_api::SCHEMA_FORMATS_HINT)
        )]
        format: String,
        /// Output to file
        #[arg(long, short = 'o')]
        output: Option<String>,
        /// Only the builtins in this module (for example `file`)
        #[arg(long)]
        module: Option<String>,
        /// Only the builtins whose name or description contains this text
        #[arg(long, short = 'q')]
        q: Option<String>,
    },
    /// List all available builtins
    #[command(alias = "ls")]
    Builtins {
        /// Filter by category
        #[arg(long, short = 'c')]
        category: Option<String>,
        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Interactive agent mode (process requests from stdin continuously)
    Interactive,
}

/// An `--explain` report as text: indented for a person at a terminal, one
/// compact line when stdout is a pipe or file, or in agent mode, where the
/// reader is a program and the whitespace is tokens.
fn explain_text(report: &serde_json::Value) -> Result<String> {
    use std::io::IsTerminal as _;
    // A secret entered privately is never shown (src/secret_input.rs).
    let mut report = report.clone();
    ironshell::secret_input::scrub_json(&mut report);
    let report = &report;
    let agent = ironshell::safety::current_mode() == ironshell::safety::Mode::Agent;
    if agent || !io::stdout().is_terminal() {
        Ok(serde_json::to_string(report)?)
    } else {
        Ok(serde_json::to_string_pretty(report)?)
    }
}

fn main() -> Result<()> {
    ironshell::tls::install_provider();
    // Everything runs on a thread with a large stack (finding 13). The
    // interpreter recurses through `eval_expr` for nested calls, and on the
    // default main-thread stack — 1 MB on Windows — that overflowed and aborted
    // the process at roughly 35 frames. The stack is reserved address space,
    // not committed memory, so this costs nothing until it is used, and it is
    // what makes `safety::MAX_CALL_DEPTH` able to fire first.
    //
    // Parsing argv here rather than inside the closure keeps `--help` and
    // argument errors on the real main thread, so their exit codes and output
    // are unchanged.
    let cli = parse_cli();
    ironshell::safety::with_eval_stack(move || run(cli))
}

impl Cli {
    /// The global flags that came before the subcommand, applied to it.
    fn with_leading_globals(mut self, leading: Cli) -> Cli {
        self.bash |= leading.bash;
        self.zsh |= leading.zsh;
        self.pwsh |= leading.pwsh;
        self.agentic |= leading.agentic;
        self.agent |= leading.agent;
        self.explain |= leading.explain;
        self.deterministic |= leading.deterministic;
        self.budget = leading.budget.or(self.budget);
        self.timeout = leading.timeout.or(self.timeout);
        self.memory_limit = leading.memory_limit.or(self.memory_limit);
        self.workspace = leading.workspace.or(self.workspace);
        self.policy = leading.policy.or(self.policy);
        self.command = leading.command.or(self.command);
        self
    }
}

/// Global flags that take no value.
const GLOBAL_SWITCHES: &[&str] = &[
    "-b",
    "--bash",
    "-z",
    "--zsh",
    "-p",
    "--pwsh",
    "-a",
    "--agentic",
    "--agent",
    "--explain",
    "--deterministic",
];

/// Global flags that take a value, as `--flag VALUE` or `--flag=VALUE`.
const GLOBAL_VALUED: &[&str] = &[
    "--budget",
    "--workspace",
    "--policy",
    "--timeout",
    "--memory-limit",
];

/// The subcommand names and aliases `Commands` declares.
const SUBCOMMANDS: &[&str] = &[
    "tui",
    "ai",
    "model",
    "mcp",
    "mcp-server",
    "agent",
    "agent-api",
    "assist",
    "ai-assist",
];

/// Parse the command line. Clap takes a word as a subcommand only when no
/// argument before it is a value, so `ish --agent agent execute` would read
/// `agent` as a script path. The global flags that come before a subcommand
/// are split off and parsed beside the subcommand, and applied to it.
fn parse_cli() -> Cli {
    let argv: Vec<std::ffi::OsString> = env::args_os().collect();
    let parsed = match split_leading_globals(&argv) {
        None => Cli::try_parse_from(argv.iter().cloned()),
        Some((leading, rest)) => Cli::try_parse_from(leading)
            .and_then(|leading| Cli::try_parse_from(rest).map(|c| c.with_leading_globals(leading))),
    };
    parsed.unwrap_or_else(|e| exit_on_cli_error(e, &argv))
}

/// Whether the command line or the environment asks for the machine-readable
/// form: `--agent` or `--deterministic`, or IRONSHELL_MODE=agent or
/// IRONSHELL_DETERMINISTIC set. Read from the raw words, because clap has not
/// produced a `Cli` when it fails.
fn machine_output_requested(argv: &[std::ffi::OsString]) -> bool {
    let flagged = argv
        .iter()
        .skip(1)
        .any(|a| a == "--agent" || a == "--deterministic");
    let mode_agent =
        env::var("IRONSHELL_MODE").is_ok_and(|v| v.trim().eq_ignore_ascii_case("agent"));
    let deterministic = env::var("IRONSHELL_DETERMINISTIC").is_ok_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "on" | "yes"
        )
    });
    flagged || mode_agent || deterministic
}

/// End the process for a command line clap refused. A person gets clap's text
/// and status 2, unchanged. When agent mode or deterministic output is asked
/// for, an argument error is the JSON `E_BAD_ARG` an agent parses everywhere
/// else, on stderr, with that code's exit status (64). `--help` and `--version`
/// are not errors and keep clap's output.
fn exit_on_cli_error(e: clap::Error, argv: &[std::ffi::OsString]) -> ! {
    if !e.use_stderr() || !machine_output_requested(argv) {
        e.exit();
    }
    let text = e.render().to_string();
    let message = text
        .lines()
        .take_while(|l| !l.trim().is_empty())
        .map(|l| l.trim().trim_start_matches("error: "))
        .collect::<Vec<_>>()
        .join(" ");
    let error = ironshell::safety::SafetyError {
        code: ironshell::safety::ErrorCode::BadArg,
        message,
        builtin: String::new(),
        hint: "run `ish --help` for the options and the values they take".to_string(),
        approval: None,
        did_you_mean: Vec::new(),
        expected: String::new(),
        got: String::new(),
        extra: serde_json::Map::new(),
    };
    ironshell::seprintln!("{}", error.to_json());
    std::process::exit(error.code.exit_code());
}

/// Split `argv` into the global flags before its first subcommand, and the
/// command line from the subcommand on (with the program name in front). None
/// unless a global flag comes before a subcommand: a command string (`-c`), a
/// script, or any other word leaves the command line to clap as it was.
fn split_leading_globals(
    argv: &[std::ffi::OsString],
) -> Option<(Vec<std::ffi::OsString>, Vec<std::ffi::OsString>)> {
    let program = argv.first()?;
    let mut leading = vec![program.clone()];
    let mut i = 1;
    while i < argv.len() {
        let word = argv[i].to_str()?;
        if SUBCOMMANDS.contains(&word) {
            if i == 1 {
                return None;
            }
            let mut rest = vec![program.clone()];
            rest.extend(argv[i..].iter().cloned());
            return Some((leading, rest));
        }
        if GLOBAL_SWITCHES.contains(&word) {
            leading.push(argv[i].clone());
            i += 1;
        } else if GLOBAL_VALUED.contains(&word) {
            let value = argv.get(i + 1)?;
            leading.push(argv[i].clone());
            leading.push(value.clone());
            i += 2;
        } else if GLOBAL_VALUED
            .iter()
            .any(|flag| word.starts_with(&format!("{flag}=")))
        {
            leading.push(argv[i].clone());
            i += 1;
        } else {
            return None;
        }
    }
    None
}

/// Whether this invocation exists to serve an AI agent rather than a person.
///
/// The subcommands whose only caller is an agent qualify: the two HTTP
/// servers, the MCP stdio transport (what an MCP client such as a desktop
/// assistant launches), and the agent API's `execute` and `interactive`, which
/// read agent requests as JSON. `ish mcp stdio` was left out when the servers
/// were covered, so the canonical MCP transport kept the permissive profile.
///
/// A one-shot `ish -c` may well be run *by* an agent, but it is equally the way
/// a person and every shell script invoke the shell, so it keeps the human
/// profile and `--agent` stays the way to ask for the other one.
fn serves_an_agent(cmd: &Option<Commands>) -> bool {
    matches!(
        cmd,
        Some(Commands::Agent {
            command: AgentApiCommands::Serve { .. }
                | AgentApiCommands::Execute { .. }
                | AgentApiCommands::Interactive
        }) | Some(Commands::Mcp {
            command: McpCommands::Serve { .. } | McpCommands::Stdio
        })
    )
}

fn run(mut cli: Cli) -> Result<()> {
    // The memory budget: `--memory-limit`, else IRONSHELL_MEMORY_LIMIT_MB, else
    // the default. The allocator that counts is installed below.
    if let Some(mb) = cli.memory_limit {
        std::env::set_var("IRONSHELL_MEMORY_LIMIT_MB", mb.to_string());
    }
    ironshell::memory::init_from_env();
    // The evaluation deadline: `--timeout`, else IRONSHELL_TIMEOUT (seconds).
    // None by default. The guard bounds this thread until `run` returns.
    let timeout = match cli.timeout {
        Some(n) => Some(n),
        None => match env::var("IRONSHELL_TIMEOUT") {
            Ok(v) => match v.trim().parse::<u64>() {
                Ok(n) => Some(n),
                Err(_) => {
                    ironshell::seprintln!(
                        "ish: IRONSHELL_TIMEOUT must be a whole number of seconds, not {v:?}"
                    );
                    std::process::exit(2);
                }
            },
            Err(_) => None,
        },
    };
    let _deadline = timeout
        .filter(|n| *n > 0)
        .map(ironshell::safety::enter_cli_deadline);
    // An output token budget applies to all eval/print paths via the REPL.
    if let Some(n) = cli.budget {
        std::env::set_var("IRONSHELL_TOKEN_BUDGET", n.to_string());
    }
    // Safety flags set the env vars the safety layer reads (see src/safety.rs).
    if cli.agent {
        std::env::set_var("IRONSHELL_MODE", "agent");
    }
    if let Some(ws) = &cli.workspace {
        // A workspace that does not exist is refused before anything runs. It
        // used to be created, with an audit log inside, so a mistyped path
        // quietly made a new jail. A UNC path is not probed: `is_dir` on it
        // opens an SMB session (see `names_a_remote_share`).
        let given = std::path::Path::new(ws);
        if !ironshell::safety::names_a_remote_share(ws) && !given.is_dir() {
            ironshell::seprintln!("ish: --workspace {ws} does not exist");
            ironshell::seprintln!(
                "hint: create the directory first (for example: mkdir {ws}), then run again"
            );
            std::process::exit(2);
        }
        // Fixed as an absolute path now, so a later `cd` does not move the jail
        // and a child `ish` inherits the same root.
        let ws = given;
        let ws = std::path::absolute(ws).unwrap_or_else(|_| ws.to_path_buf());
        std::env::set_var("IRONSHELL_WORKSPACE", &ws);
        // Run from outside the workspace (`ish --workspace proj -c ...` from
        // proj's parent), a write's relative path was the workspace's while a
        // read's was the working directory's, so `file_write("x")` and
        // `open("x")` named different files. Start in the workspace instead,
        // with the script file, if any, made absolute first. Run from inside
        // it, as with `--workspace .`, nothing changes.
        let inside = match (std::env::current_dir(), ws.canonicalize()) {
            (Ok(cwd), Ok(root)) => cwd.canonicalize().is_ok_and(|c| c.starts_with(&root)),
            _ => true,
        };
        if !inside && cli.subcommand.is_none() {
            if let Some(file) = cli.file_and_args.first_mut().filter(|f| f.as_str() != "-") {
                if let Ok(abs) = std::path::absolute(&*file) {
                    *file = abs.to_string_lossy().into_owned();
                }
            }
            if let Err(e) = std::env::set_current_dir(&ws) {
                ironshell::seprintln!("ish: cannot enter the workspace {ws:?}: {e}");
                std::process::exit(2);
            }
        }
    } else if cli.subcommand.is_none() {
        // The same for a workspace set in the environment (round 102a D-L2):
        // started outside it, `cd("g8")` and a write took a relative path as
        // the workspace's while `head("x")` took it as the working
        // directory's, and the not-found hint named the working directory.
        // An existing workspace is entered, with the script file made
        // absolute first; one that does not exist is left to the jail.
        let ws = std::env::var_os("IRONSHELL_WORKSPACE")
            .filter(|w| !w.is_empty())
            .map(std::path::PathBuf::from)
            .filter(|w| {
                !ironshell::safety::names_a_remote_share(&w.to_string_lossy()) && w.is_dir()
            });
        if let Some(ws) = ws {
            let inside = match (std::env::current_dir(), ws.canonicalize()) {
                (Ok(cwd), Ok(root)) => cwd.canonicalize().is_ok_and(|c| c.starts_with(&root)),
                _ => true,
            };
            if !inside {
                if let Some(file) = cli.file_and_args.first_mut().filter(|f| f.as_str() != "-") {
                    if let Ok(abs) = std::path::absolute(&*file) {
                        *file = abs.to_string_lossy().into_owned();
                    }
                }
                let _ = std::env::set_current_dir(&ws);
            }
        }
    }
    // `ish agent serve` and `ish mcp serve` exist for one purpose: to let an AI
    // agent drive this shell. They ran with the *human* safety profile unless
    // the operator also remembered `--agent`, which meant the default posture
    // of the two agent-facing surfaces was the permissive one.
    //
    // That was masked for as long as `POST /api/v1/eval` could not resolve a
    // module namespace at all (see `modules::env_with_modules`): a probe that
    // tried to write outside the server's directory came back "contained",
    // because the call had never run. With the namespaces bound, the same probe
    // writes the file. Containment that depends on a second bug is not
    // containment.
    //
    // So serving an agent now implies agent mode — default-deny on dangerous
    // effect classes, and the workspace jail rooted at the server's working
    // directory. This changes nothing for `ish -c`, `ish script.ish` or the REPL;
    // a human shell that refused to write outside its cwd would not be a shell.
    // An operator who wants the old posture sets `IRONSHELL_MODE` explicitly,
    // which is honoured here and announced at startup either way.
    if serves_an_agent(&cli.subcommand) && std::env::var_os("IRONSHELL_MODE").is_none() {
        std::env::set_var("IRONSHELL_MODE", "agent");
    }
    // The mode is now final for every route below (`--agent`, IRONSHELL_MODE,
    // the serving subcommands, `-b`, `-c`, the REPL). Fix the workspace root
    // before anything reads it: `cd` must not move the jail or the audit log.
    ironshell::safety::pin_workspace_root();
    if let Some(p) = &cli.policy {
        std::env::set_var("IRONSHELL_POLICY", p);
    }
    if cli.deterministic {
        std::env::set_var("IRONSHELL_DETERMINISTIC", "1");
    }
    // Load the RBAC manager + acting principal from config at startup, if
    // configured (IRONSHELL_RBAC_CONFIG / <workspace>/.ironshell/rbac.toml / IRONSHELL_PRINCIPAL).
    ironshell::safety::init_rbac_from_env();

    // `ish script.ish a b`: the first word is the script and the rest are its
    // arguments. Under -c there is no script, so the words after -c are not
    // arguments, and the REPL has none either.
    let mut file_and_args = cli.file_and_args;
    // Under -c the words are the command's positional parameters for `-b`
    // (`ish -b -c 'echo $1' a` prints a), so keep a copy before the first word
    // is taken as the file.
    let c_args = file_and_args.clone();
    let file = (!file_and_args.is_empty()).then(|| file_and_args.remove(0));
    let script_args = if cli.command.is_some() {
        Vec::new()
    } else {
        file_and_args
    };
    ironshell::builtins::set_script_args(script_args);
    if cli.command.is_some() {
        ironshell::builtins::set_run_under_c();
        // Under -b the words are positional parameters; under plain -c nothing
        // reads them, so say so instead of dropping them without a word.
        if !cli.bash && !c_args.is_empty() {
            ironshell::seprintln!(
                "ish: arguments after -c are ignored (args() is empty under -c); use a script file. \
                 If you meant them as part of the code, the shell probably split it at a quote: \
                 put the code in a .ish file, or quote it as one argument"
            );
        }
    }

    // Handle subcommands
    if let Some(cmd) = cli.subcommand {
        return match cmd {
            Commands::Tui => {
                ironshell::tui::run()?;
                Ok(())
            }
            Commands::Ai { command } => ironshell::serve::run_then_release(
                tokio::runtime::Runtime::new()?,
                handle_ai_command(command),
            ),
            Commands::Mcp { command } => ironshell::serve::run_then_release(
                tokio::runtime::Runtime::new()?,
                handle_mcp_command(command),
            ),
            Commands::Agent { command } => handle_agent_api_command(command),
            Commands::Assist {
                query,
                execute,
                interactive,
                context,
                suggest,
            } => handle_assist(query, execute, interactive, context, suggest),
        };
    }

    // Handle bash mode with stdin
    if cli.bash && file.is_none() && cli.command.is_none() {
        let mut buf = String::new();
        io::stdin().read_to_string(&mut buf)?;
        let buf = strip_bom(buf);
        run_posix_or_fall_back(&buf, None, &[]);
        let code = transpile::bash::transpile_bash_to_ae(&buf)?;
        return run_code(&code);
    }
    // Handle zsh mode with stdin
    if cli.zsh && file.is_none() && cli.command.is_none() {
        let mut buf = String::new();
        io::stdin().read_to_string(&mut buf)?;
        let buf = strip_bom(buf);
        run_zsh_or_fall_back(&buf, None, &[]);
        let code = transpile_zsh_checked(&buf)?;
        return run_code(&code);
    }
    // Handle pwsh mode with stdin
    if cli.pwsh && file.is_none() && cli.command.is_none() {
        let mut buf = String::new();
        io::stdin().read_to_string(&mut buf)?;
        let buf = strip_bom(buf);
        let code = transpile_pwsh_checked(&buf)?;
        return run_code(&code);
    }
    // Handle agentic mode with stdin
    if cli.agentic && file.is_none() && cli.command.is_none() {
        let mut buf = String::new();
        io::stdin().read_to_string(&mut buf)?;
        let code = transpile::agentic::transpile_agentic_to_ae(&buf)?;
        return run_code(&code);
    }

    // `--explain`: the static effect set, instead of running anything.
    if cli.explain {
        if let (None, Some(f)) = (&cli.command, &file) {
            refuse_key_script("explain", f);
        }
        let code = match (&cli.command, &file) {
            (Some(c), _) => c.clone(),
            (None, Some(f)) => match fs::read_to_string(f) {
                Ok(code) => code,
                // As a run reports a missing script: E_NOT_FOUND, exit 66, the
                // JSON error shape under --agent.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    let err = ironshell::safety::script_not_found("explain", f);
                    ironshell::repl::report_error(&err);
                    std::process::exit(ironshell::repl::exit_status_for(&err));
                }
                Err(e) => return Err(e).with_context(|| format!("failed to read {f}")),
            },
            (None, None) => {
                let mut buf = String::new();
                io::stdin().read_to_string(&mut buf)?;
                buf
            }
        };
        // `-b` runs the source as the POSIX subset does, not as IronShell, so it
        // is explained as the subset runs it: a program is an exec, and the
        // decision is the one the run gets.
        if cli.bash {
            let report = ironshell::explain::explain_posix(&code)?;
            println!("{}", explain_text(&report.to_json())?);
            return Ok(());
        }
        // A file that does not parse is reported as a run reports it: the
        // parser's own `E_PARSE` JSON on stderr and exit status 2. Going through
        // `explain`, which wraps the message as a builtin argument error, nested
        // that JSON inside a string and exited 1.
        if let Err(e) = ironshell::parser::parse_program(&code) {
            ironshell::seprintln!("{e}");
            std::process::exit(ironshell::repl::exit_status_for(&e));
        }
        // A file's imports are read relative to the file, as a run reads them.
        let _entry = match (&cli.command, &file) {
            (None, Some(f)) => Some(ironshell::module_loader::enter_entry_file(
                std::path::Path::new(f),
            )),
            _ => None,
        };
        let report = ironshell::explain::explain(&code)?;
        println!("{}", explain_text(&report.to_json())?);
        return Ok(());
    }

    // Handle -c/--command flag
    if let Some(cmd) = cli.command {
        let code = if cli.bash {
            let (script, args) = match c_args.split_first() {
                Some((name, rest)) => (Some(name.as_str()), rest),
                None => (None, &[][..]),
            };
            run_posix_or_fall_back(&cmd, script, args);
            transpile::bash::transpile_bash_to_ae(&cmd)?
        } else if cli.zsh {
            run_zsh_or_fall_back(&cmd, None, &c_args);
            transpile_zsh_checked(&cmd)?
        } else if cli.pwsh {
            transpile_pwsh_checked(&cmd)?
        } else if cli.agentic {
            transpile::agentic::transpile_agentic_to_ae(&cmd)?
        } else {
            cmd
        };
        return run_code(&code);
    }

    // Determine transpile mode from flags
    let transpile_mode = if cli.bash {
        Some(TranspileMode::Bash)
    } else if cli.zsh {
        Some(TranspileMode::Zsh)
    } else if cli.pwsh {
        Some(TranspileMode::PowerShell)
    } else if cli.agentic {
        Some(TranspileMode::Agentic)
    } else {
        None
    };

    // Handle file execution or REPL
    match file {
        Some(file) => run_file(&file, transpile_mode)?,
        None => repl()?,
    }

    Ok(())
}

async fn handle_ai_command(command: AiCommands) -> Result<()> {
    use ironshell::ai_api::*;

    match command {
        AiCommands::Serve { host, port, cors } => {
            let config_manager = ConfigManager::new()?;
            let mut config = config_manager.load_config()?;
            config.server.host = host.clone();
            config.server.port = port;
            config.server.enable_cors = cors;

            println!("Starting AI Model API server on {}:{}", host, port);
            println!(
                "OpenAPI docs: http://{}:{}{}",
                host, port, config.server.openapi_path
            );

            start_server(config).await
        }
        AiCommands::List { provider, local } => {
            let config_manager = ConfigManager::new()?;
            let config = config_manager.load_config()?;
            let api = AIModelAPI::new(config)?;
            let mut models = api.list_models().await?;

            if let Some(p) = provider {
                models.retain(|m| m.provider == p);
            }
            if local {
                models.retain(|m| m.local_path.is_some());
            }

            println!("{:<30} {:<15} {:<10}", "Model ID", "Provider", "Format");
            println!("{}", "-".repeat(55));
            for model in models {
                println!(
                    "{:<30} {:<15} {:<10}",
                    model.id,
                    model.provider,
                    format!("{:?}", model.format)
                );
            }
            Ok(())
        }
        AiCommands::Download { model } => {
            let config_manager = ConfigManager::new()?;
            let config = config_manager.load_config()?;
            let storage = ModelStorage::new(&config.storage)?;
            let mut downloader = ModelDownloader::new(storage)?;

            println!("Downloading model: {}", model);

            let request = DownloadRequest {
                model_id: model.clone(),
                source: ModelSource {
                    origin: "huggingface".to_string(),
                    url: None,
                    repository: Some(model.clone()),
                    commit: None,
                    license: None,
                },
                format_preference: None,
                quantization: None,
                validate_checksum: true,
            };

            let metadata = downloader.download_model(request).await?;
            println!("✓ Download complete: {}", metadata.file_path);
            Ok(())
        }
        AiCommands::Config => {
            let config_manager = ConfigManager::new()?;
            let config = config_manager.load_config()?;
            println!("{}", serde_json::to_string_pretty(&config)?);
            Ok(())
        }
        AiCommands::Keys { action } => handle_keys_action(action).await,
    }
}

async fn handle_keys_action(action: KeysAction) -> Result<()> {
    use ironshell::secure_config::SecureApiConfig;
    use std::io::Write;

    match action {
        KeysAction::Store { provider, key } => {
            let api_key = if let Some(k) = key {
                k
            } else {
                print!("Enter API key for '{}': ", provider);
                io::stdout().flush()?;
                let mut buffer = String::new();
                io::stdin().read_line(&mut buffer)?;
                buffer.trim().to_string()
            };

            SecureApiConfig::store_in_keyring(&provider, &api_key)?;
            println!("✓ API key for '{}' stored securely", provider);
            Ok(())
        }
        KeysAction::Get { provider } => {
            let _config = SecureApiConfig::from_keyring(
                &provider,
                String::new(),
                String::new(),
                provider.clone(),
            )?;
            println!("API key for '{}': {}", provider, "*".repeat(20));
            println!("(Key is stored securely in OS credential store)");
            Ok(())
        }
        KeysAction::Delete { provider } => {
            SecureApiConfig::delete_from_keyring(&provider)?;
            println!("✓ API key for '{}' deleted", provider);
            Ok(())
        }
        KeysAction::List => {
            println!("Stored API key providers:");
            println!("(Use 'ae ai keys get <provider>' to verify a key exists)");
            println!("  - openai");
            println!("  - anthropic");
            println!("  - google");
            Ok(())
        }
    }
}

async fn handle_mcp_command(command: McpCommands) -> Result<()> {
    use ironshell::mcp::{server::*, McpServer};
    use ironshell::os_tools::SafetyLevel;

    match command {
        McpCommands::Serve {
            host,
            port,
            cors,
            safety,
            admin,
        } => {
            let safety_level = match safety.to_lowercase().as_str() {
                "safe" => SafetyLevel::Safe,
                "caution" => SafetyLevel::Caution,
                "dangerous" => SafetyLevel::Dangerous,
                "critical" => SafetyLevel::Critical,
                _ => {
                    ironshell::seprintln!("Invalid safety level: {}. Using 'caution'", safety);
                    SafetyLevel::Caution
                }
            };

            let config = McpServerConfig {
                host,
                port,
                enable_cors: cors,
                // Same source as the agent API's token, so one env var covers
                // both servers; `None` mints one and prints it at startup.
                auth_token: std::env::var("IRONSHELL_API_TOKEN")
                    .ok()
                    .filter(|t| !t.trim().is_empty()),
                safety_level,
                allow_admin: admin,
            };

            start_mcp_server(config).await
        }
        McpCommands::Tools { category } => {
            let server = McpServer::new();
            let tools = server.list_tools();

            let filtered_tools: Vec<_> = if let Some(cat) = category {
                tools
                    .into_iter()
                    .filter(|t| t.name.contains(&cat) || t.description.contains(&cat))
                    .collect()
            } else {
                tools
            };

            println!("{:<25} Description", "Tool Name");
            println!("{}", "-".repeat(80));
            for tool in filtered_tools {
                let desc = if tool.description.chars().count() > 50 {
                    let prefix: String = tool.description.chars().take(50).collect();
                    format!("{prefix}...")
                } else {
                    tool.description.clone()
                };
                println!("{:<25} {}", tool.name, desc);
            }
            Ok(())
        }
        McpCommands::Stdio => {
            let server = McpServer::new();
            server.serve_stdio()?;
            Ok(())
        }
    }
}

fn handle_agent_api_command(command: AgentApiCommands) -> Result<()> {
    use ironshell::agent_api::{self, AgentRequest};
    use std::io::{BufRead, Write};

    match command {
        AgentApiCommands::Serve {
            host,
            port,
            cors,
            token,
            request_timeout,
        } => {
            #[cfg(feature = "native")]
            {
                // The flag wins, but IRONSHELL_API_TOKEN is the documented path:
                // an argv token is visible to every other process on the box.
                let auth_token = token.or_else(|| {
                    std::env::var("IRONSHELL_API_TOKEN")
                        .ok()
                        .filter(|t| !t.trim().is_empty())
                });

                let config = agent_api::server::AgentApiConfig {
                    host,
                    port,
                    enable_cors: cors,
                    auth_token,
                    request_timeout_secs: request_timeout,
                };

                // `with_eval_stack` in `main` covers this thread, but tokio
                // spawns its own workers — and evaluation happens on those, via
                // `spawn_blocking`. Without this they would get the default
                // stack and overflow at a few dozen frames, long before
                // `safety::MAX_CALL_DEPTH` could refuse the call. This is the
                // path that matters for finding 13: it is the one an
                // unauthenticated-adjacent caller can reach.
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .thread_stack_size(ironshell::safety::EVAL_STACK_SIZE)
                    .build()?;
                ironshell::serve::run_then_release(
                    rt,
                    agent_api::server::start_agent_api_server(config),
                )
            }

            #[cfg(not(feature = "native"))]
            {
                Err(anyhow::anyhow!("Agent API server requires native feature"))
            }
        }
        AgentApiCommands::Execute { request } => {
            let json_str = if let Some(req) = request {
                req
            } else {
                // Read from stdin
                let mut buffer = String::new();
                io::stdin().read_to_string(&mut buffer)?;
                buffer
            };

            // Every input gets one JSON response on stdout. Input that is not a
            // request is answered with its failure, and the exit status is 1.
            match agent_api::parse_request(&json_str) {
                Ok(parsed) => {
                    let response = agent_api::process_request(&parsed);
                    println!("{}", serde_json::to_string_pretty(&response)?);
                    // A failed call exits with the status the CLI gives the same
                    // error code (75 needs approval, 127 unknown builtin, ...),
                    // so a shell `&&` or a caller's exit check sees the failure.
                    // A malformed request below still exits 1.
                    if !response.success {
                        io::stdout().flush()?;
                        let status = response
                            .code
                            .as_deref()
                            .map_or(1, ironshell::safety::ErrorCode::exit_code_for_wire);
                        std::process::exit(status);
                    }
                    Ok(())
                }
                Err(response) => {
                    println!("{}", serde_json::to_string_pretty(&response)?);
                    io::stdout().flush()?;
                    std::process::exit(1);
                }
            }
        }
        AgentApiCommands::Schema {
            format,
            output,
            module,
            q,
        } => {
            let schema =
                agent_api::generate_schema_filtered(&format, module.as_deref(), q.as_deref())?;

            if let Some(path) = output {
                fs::write(&path, &schema)?;
                println!("✓ Schema written to {}", path);
            } else {
                println!("{}", schema);
            }
            Ok(())
        }
        AgentApiCommands::Builtins {
            category,
            json: json_output,
        } => {
            let request = AgentRequest::ListBuiltins { category };
            let response = agent_api::process_request(&request);

            if json_output {
                println!("{}", serde_json::to_string_pretty(&response)?);
            } else if response.success {
                if let Some(result) = &response.result {
                    if let Some(builtins) = result.get("builtins") {
                        if let Some(arr) = builtins.as_array() {
                            println!("{:<20} {:<12} Description", "Name", "Category");
                            println!("{}", "-".repeat(80));
                            for b in arr {
                                let name = b.get("name").and_then(|v| v.as_str()).unwrap_or("");
                                let cat = b.get("category").and_then(|v| v.as_str()).unwrap_or("");
                                let desc =
                                    b.get("description").and_then(|v| v.as_str()).unwrap_or("");
                                let desc_short = if desc.len() > 45 {
                                    format!("{}...", &desc[..45])
                                } else {
                                    desc.to_string()
                                };
                                println!("{:<20} {:<12} {}", name, cat, desc_short);
                            }
                        }
                    }
                }
            } else {
                ironshell::seprintln!("Error: {}", response.error.unwrap_or_default());
            }
            Ok(())
        }
        AgentApiCommands::Interactive => {
            // The banner goes to stderr, so stdout carries only responses: one
            // compact JSON line per request line.
            ironshell::seprintln!("🤖 IronShell Agent API - Interactive Mode");
            ironshell::seprintln!("Send JSON requests (one per line), receive JSON responses");
            ironshell::seprintln!("Press Ctrl+D to exit\n");

            let stdin = io::stdin();
            let mut stdout = io::stdout();

            for line in stdin.lock().lines() {
                match line {
                    Ok(json_str) if !json_str.trim().is_empty() => {
                        let response = agent_api::process_json_response(&json_str);
                        println!("{}", serde_json::to_string(&response)?);
                        stdout.flush()?;
                    }
                    Ok(_) => {} // Empty line, skip
                    Err(e) => {
                        ironshell::seprintln!("Read error: {}", e);
                        break;
                    }
                }
            }
            Ok(())
        }
    }
}
fn handle_assist(
    query: Option<String>,
    execute: bool,
    interactive: bool,
    context: bool,
    suggest: bool,
) -> Result<()> {
    use std::io::{BufRead, Write};

    let system_prompt = build_assist_prompt();
    let ctx = if context {
        gather_system_context()
    } else {
        String::new()
    };

    // Suggest mode: analyze cwd and suggest useful commands
    if suggest {
        let suggest_prompt = format!(
            "{}\n\n{}\n\nBased on the context above, suggest 3-5 useful IronShell commands \
             the user could run in this directory. Format each as a one-line comment explaining \
             what it does, followed by the code on the next line. Separate suggestions with blank lines.",
            system_prompt, ctx
        );
        let suggestions = ironshell::ai::complete_sync_router(&suggest_prompt)
            .context("AI completion failed — is IRONSHELL_AI configured?")?;
        println!("{}", clean_ai_output(&suggestions));
        return Ok(());
    }

    if interactive {
        println!("IronShell Assist — natural language → IronShell");
        println!("Type your request, press Enter. Type 'exit' or Ctrl-D to quit.");
        if context {
            println!("Context-aware mode: system info included in prompts.");
        }
        println!();

        let stdin = io::stdin();
        let mut stdout = io::stdout();
        let mut history: Vec<String> = Vec::new();

        loop {
            print!("assist> ");
            stdout.flush().ok();

            let mut line = String::new();
            if stdin.lock().read_line(&mut line)? == 0 {
                println!();
                break;
            }

            let input = line.trim();
            if input.is_empty() {
                continue;
            }
            if input == "exit" || input == "quit" {
                break;
            }

            // Build context-aware prompt with conversation history
            let history_context = if !history.is_empty() {
                let recent: Vec<String> = history
                    .iter()
                    .rev()
                    .take(5)
                    .cloned()
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect();
                format!("\nRecent conversation:\n{}\n", recent.join("\n"))
            } else {
                String::new()
            };

            match assist_once(&system_prompt, &ctx, &history_context, input, execute) {
                Ok(code) => {
                    history.push(format!("User: {}", input));
                    history.push(format!("Assistant: {}", code));
                }
                Err(e) => ironshell::seprintln!("error: {e}"),
            }
            println!();
        }
        return Ok(());
    }

    // Single query mode
    let input = if let Some(q) = query {
        q
    } else {
        let mut buf = String::new();
        io::stdin().read_to_string(&mut buf)?;
        buf
    };

    assist_once(&system_prompt, &ctx, "", input.trim(), execute)?;
    Ok(())
}
/// Build the comprehensive system prompt for NL -> IronShell transpilation
fn build_assist_prompt() -> String {
    "You are an IronShell assistant. Convert natural language into IronShell code.\n\n\
IronShell is a typed functional shell where data flows as structured values through pipelines.\n\n\
## Core Syntax\n\
- Variables: x = 42, name = \"hello\", items = [1,2,3], config = {key: \"val\"}\n\
- Lambdas: fn(x) => x * 2, fn(a, b) => a + b\n\
- Pipelines: data | where(fn(x) => x > 0) | map(fn(x) => x * 2) | take(5)\n\
- Pattern matching: match val { 1 => \"one\", 2 => \"two\", _ => \"other\" }\n\
- Error handling: try { risky() } catch e { fallback }\n\
- String interpolation: \"Hello ${name}, you have ${count} items\"\n\
- Async: await http.get(url)\n\n\
## Module System (38 modules, 215+ builtins)\n\
### File & System\n\
- file.read(path), file.write(path, data), file.exists(path), file.copy(src, dst)\n\
- file.replace(path, old, new), file.patch(path, line_start, line_end, content)\n\
- file.insert(path, {after: pattern}, content), file.backup(path)\n\
- ls(path), cd(path), pwd(), cat(path), mkdir(path), rm(path)\n\
- sys.hostname(), sys.uptime(), sys.cpu_info(), sys.mem_info()\n\
- proc.list(), proc.kill(pid)\n\
- platform.os(), platform.arch(), platform.gpus(), platform.hardware_summary()\n\n\
### Data & Text\n\
- str.upper(s), str.lower(s), str.split(s, delim), str.trim(s), str.replace(s, old, new)\n\
- arr.range(n), arr.flatten(a), arr.unique(a), arr.sort(a), arr.reverse(a)\n\
- json.parse(s), json.stringify(v)\n\
- math.sqrt(x), math.pow(a, b), math.abs(x), math.ceil(x), math.floor(x)\n\n\
### Pipeline Operations\n\
- map(fn), where(fn), reduce(fn, init), sort(fn), reverse()\n\
- take(n), skip(n), head(n), tail(n), flatten(), unique()\n\
- select(field1, field2), get(key), keys(), values()\n\
- length(), enumerate(), zip(other)\n\n\
### Network & HTTP\n\
- net.ping(host), net.dns_lookup(host), net.interfaces()\n\
- http.get(url), http.post(url, body), http.put(url, body), http.delete(url)\n\n\
### Crypto & Database\n\
- crypto.uuid(), crypto.hash(algo, data), crypto.jwt_decode(token)\n\
- db.sqlite_open(path), db.sqlite_query(path, sql)\n\n\
### AI & Agents\n\
- ai(prompt), ai(prompt, {context: data}), ai(prompt, {images: [path]})\n\
- agent(goal, tools), agent(goal, tools, {model: \"openai:gpt-4o\", max_steps: 10})\n\
- swarm({coordinator: goal, agents: [...], tools: [...]})\n\n\
### Protocols\n\
- mcp.tools(), mcp.call(tool, args)\n\
- a2a.send(agent, msg)\n\
- a2ui.notify(msg, level), a2ui.progress(label, fraction)\n\n\
### Enterprise\n\
- rbac.create(role, perms), rbac.grant(user, role)\n\
- audit.log(action, target, meta)\n\
- sso.init(provider, config)\n\n\
### Other Modules\n\
- shell.exec(cmd), env(key), which(cmd)\n\
- clip.read(), clip.write(text)\n\
- archive.compress(path, format), archive.extract(path)\n\
- cron.schedule(expr, cmd), svc.list(), pkg.list()\n\n\
## AI Model URIs\n\
- openai:gpt-4o, openai:gpt-4o-mini\n\
- ollama:llama3, ollama:codellama\n\
- anthropic:claude-3-opus\n\n\
RULES:\n\
1. Output ONLY valid IronShell code — no markdown fences, no explanations.\n\
2. Use pipelines for data transformation chains.\n\
3. Prefer module builtins (file.read, sys.hostname) over raw shell commands.\n\
4. One complete program per response.\n\
5. Use the most appropriate module for each task."
        .to_string()
}
/// Gather system context for context-aware suggestions
fn gather_system_context() -> String {
    let mut ctx = String::from("## System Context\n");

    // Working directory
    if let Ok(cwd) = std::env::current_dir() {
        ctx.push_str(&format!("- Working directory: {}\n", cwd.display()));

        // List files in cwd (first 20)
        if let Ok(entries) = std::fs::read_dir(&cwd) {
            let mut files: Vec<String> = Vec::new();
            for entry in entries.flatten().take(20) {
                let name = entry.file_name().to_string_lossy().to_string();
                let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
                if is_dir {
                    files.push(format!("{}/", name));
                } else {
                    files.push(name);
                }
            }
            ctx.push_str(&format!("- Directory contents: {}\n", files.join(", ")));
        }
    }

    // OS and platform
    ctx.push_str(&format!("- OS: {}\n", std::env::consts::OS));
    ctx.push_str(&format!("- Arch: {}\n", std::env::consts::ARCH));

    // Detect project type from files
    let project_indicators = [
        ("Cargo.toml", "Rust project"),
        ("package.json", "Node.js project"),
        ("pyproject.toml", "Python project"),
        ("go.mod", "Go project"),
        ("pom.xml", "Java/Maven project"),
        ("build.gradle", "Java/Gradle project"),
        ("Makefile", "Make-based project"),
        ("Dockerfile", "Docker containerized"),
        (".git", "Git repository"),
        ("docker-compose.yml", "Docker Compose setup"),
    ];

    let mut detected: Vec<&str> = Vec::new();
    for (file, label) in &project_indicators {
        if std::path::Path::new(file).exists() {
            detected.push(label);
        }
    }
    if !detected.is_empty() {
        ctx.push_str(&format!("- Project type: {}\n", detected.join(", ")));
    }

    // Relevant env vars (without values for security)
    let relevant_vars = [
        "IRONSHELL_AI",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "OLLAMA_HOST",
        "EDITOR",
        "SHELL",
        "TERM",
    ];
    let set_vars: Vec<&str> = relevant_vars
        .iter()
        .filter(|v| std::env::var(v).is_ok())
        .copied()
        .collect();
    if !set_vars.is_empty() {
        ctx.push_str(&format!("- Available env vars: {}\n", set_vars.join(", ")));
    }

    ctx
}
/// Clean AI output: strip markdown fences and whitespace
fn clean_ai_output(raw: &str) -> String {
    let cleaned = raw.trim();
    let cleaned = cleaned
        .strip_prefix("```ironshell")
        .or_else(|| cleaned.strip_prefix("```ish"))
        .or_else(|| cleaned.strip_prefix("```"))
        .unwrap_or(cleaned);
    let cleaned = cleaned.strip_suffix("```").unwrap_or(cleaned).trim();
    cleaned.to_string()
}

fn assist_once(
    system_prompt: &str,
    system_context: &str,
    history: &str,
    query: &str,
    execute: bool,
) -> Result<String> {
    use ironshell::ai;

    let prompt = format!(
        "{}\n\n{}{}\nUser request: {}",
        system_prompt, system_context, history, query
    );
    let code = ai::complete_sync_router(&prompt)
        .context("AI completion failed — is IRONSHELL_AI configured?")?;

    let cleaned = clean_ai_output(&code);

    if execute {
        println!("# Generated code:");
        for line in cleaned.lines() {
            println!("  {}", line);
        }
        println!("# Running...\n");
        run_code(&cleaned)?;
    } else {
        println!("{}", cleaned);
    }
    Ok(cleaned.to_string())
}
fn repl() -> Result<()> {
    // Delegates to `repl.rs`, which owns prompt rendering (fish / powerline /
    // pure styles), fish-style line editing, and history persistence.
    //
    // This used to be a second, inline REPL that printed a hard-coded `ae> `
    // and `{:?}`-formatted values — added "to avoid extra wires" — which meant
    // the real REPL was never reached interactively and none of the prompt or
    // history configuration had any effect.
    let mut env = create_env_with_modules();
    ironshell::repl::run(&mut env)
}

/// Transpilation mode for legacy shell compatibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TranspileMode {
    Bash,
    Zsh,
    PowerShell,
    Agentic,
}

/// Detect transpile mode from file extension (when no explicit flag is given).
fn detect_transpile_mode(path: &str) -> Option<TranspileMode> {
    let lower = path.to_lowercase();
    if lower.ends_with(".sh") || lower.ends_with(".bash") {
        Some(TranspileMode::Bash)
    } else if lower.ends_with(".zsh") {
        Some(TranspileMode::Zsh)
    } else if lower.ends_with(".ps1") || lower.ends_with(".psm1") || lower.ends_with(".psd1") {
        Some(TranspileMode::PowerShell)
    } else if lower.ends_with(".ishg") {
        Some(TranspileMode::Agentic)
    } else {
        None
    }
}

/// `text` without a leading UTF-8 byte-order mark, which an editor on Windows
/// may put before `#!/bin/sh` and which is no part of the script.
fn strip_bom(text: String) -> String {
    match text.strip_prefix('\u{feff}') {
        Some(rest) => rest.to_string(),
        None => text,
    }
}

/// Refuse, in agent mode, to run or explain a script file that holds a private
/// key, by the content rule `cat` applies (E_POLICY_DENY, exit 77), before any
/// of it is parsed: each line of a key run as a script became a command whose
/// error quoted the line.
fn refuse_key_script(builtin: &str, path: &str) {
    if let Err(err) = ironshell::security::refuse_private_key_read(builtin, path) {
        ironshell::repl::report_error(&err);
        std::process::exit(ironshell::repl::exit_status_for(&err));
    }
}

fn run_file(path: &str, explicit_mode: Option<TranspileMode>) -> Result<()> {
    refuse_key_script("ish", path);
    let mut code = match fs::read_to_string(path).map(strip_bom) {
        Ok(code) => code,
        // A script that does not exist is E_NOT_FOUND (exit 66), as a missing
        // file is anywhere else in the language; under --agent it is the JSON
        // error shape.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let err = ironshell::safety::script_not_found("ish", path);
            ironshell::repl::report_error(&err);
            std::process::exit(ironshell::repl::exit_status_for(&err));
        }
        Err(e) => return Err(e).with_context(|| format!("failed to read {}", path)),
    };

    // Explicit flag takes priority; otherwise auto-detect from extension
    let mode = explicit_mode.or_else(|| detect_transpile_mode(path));

    if let Some(m) = mode {
        code = match m {
            TranspileMode::Bash => {
                run_posix_or_fall_back(&code, Some(path), ironshell::builtins::script_args());
                transpile::bash::transpile_bash_to_ae(&code).with_context(|| {
                    format!("bash\u{2192}ironshell transpile failed for {}", path)
                })?
            }
            TranspileMode::Zsh => {
                run_zsh_or_fall_back(&code, Some(path), ironshell::builtins::script_args());
                transpile_zsh_checked(&code).with_context(|| {
                    format!("zsh\u{2192}ironshell transpile failed for {}", path)
                })?
            }
            TranspileMode::PowerShell => transpile_pwsh_checked(&code).with_context(|| {
                format!("powershell\u{2192}ironshell transpile failed for {}", path)
            })?,
            TranspileMode::Agentic => transpile::agentic::transpile_agentic_to_ae(&code)
                .with_context(|| {
                    format!("agentic\u{2192}ironshell transpile failed for {}", path)
                })?,
        };
    }

    // `import` paths in this file resolve against its own directory.
    let _entry = ironshell::module_loader::enter_entry_file(std::path::Path::new(path));
    run_code_as(&code, ironshell::record::Surface::File)
}

/// Run shell source natively when it is inside the POSIX subset
/// (`src/posix.rs`), exiting with its status. Returns only when the source is
/// outside the subset, before anything has run, so the caller falls back to
/// the transpiler exactly as it did before the subset existed. `args` are the
/// script's arguments, which become its positional parameters `$1`..`$9`.
/// Run `src` in the POSIX subset. `script` is the file's path, which is `$0`;
/// `None` (stdin, `-c`) makes `$0` `ish`.
fn run_posix_or_fall_back(src: &str, script: Option<&str>, args: &[String]) {
    let started = std::time::Instant::now();
    let ran = match script {
        Some(path) => ironshell::posix::run_script(src, path, args),
        None => ironshell::posix::run_with_args(src, args),
    };
    if let Some(status) = ran {
        ironshell::record::note_status(
            ironshell::record::Surface::Sh,
            src,
            ironshell::posix::heads,
            status,
            started.elapsed(),
        );
        std::process::exit(status);
    }
    // Outside the subset, and nothing has run. The transpiler below turns the
    // unsupported parts into `sh(...)` calls: with IRONSHELL_ALLOW_SH they run
    // through `bash -lc`, and without it each refuses at run time, after the
    // lines before it have already run. Without the opt-in, refuse here, naming
    // the construct and where it starts.
    if let Some(r) = ironshell::posix::refusal(src) {
        // A syntax error is wrong in every shell, so it is reported as one
        // (E_PARSE, exit 2) whether or not the transpiler fallback is allowed.
        if r.syntax {
            let e = anyhow::Error::new(ironshell::parser::ParseError::with_hint(
                format!("{} at line {}, column {}", r.construct, r.line, r.column),
                r.hint,
            ));
            ironshell::repl::report_error(&e);
            std::process::exit(ironshell::repl::exit_status_for(&e));
        }
        if ironshell::security::validate_sh_allowed().is_err() {
            let e = ironshell::safety::policy_deny(
                "posix",
                format!(
                    "{} at line {}, column {} is not in the in-process POSIX subset, so nothing in this script was run",
                    r.construct, r.line, r.column
                ),
                r.hint,
            );
            ironshell::repl::report_error(&e);
            std::process::exit(ironshell::repl::exit_status_for(&e));
        }
    }
}

fn run_code(code: &str) -> Result<()> {
    run_code_as(code, ironshell::record::Surface::C)
}

fn run_code_as(code: &str, surface: ironshell::record::Surface) -> Result<()> {
    let mut env = create_env_with_modules();
    let exit_code = ironshell::repl::run_one_as(&mut env, code, surface)?;
    // The process ends here, and freeing the environment -- ~120 module
    // records, a few thousand small allocations -- was 14% of the
    // instructions `ish -c 1` executes. Neither `Env` nor `Value` has a `Drop`
    // with side effects; output has already been written by `run_one`.
    std::mem::forget(env);
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
    Ok(())
}

/// Run zsh source natively when it is plain POSIX once zsh's own words are
/// rewritten (`src/transpile/zsh.rs`), exiting with its status. Returns only
/// for source that is not run that way (a lone `**` command, or source outside
/// the POSIX subset when `IRONSHELL_ALLOW_SH` lets the transpiler take it);
/// otherwise a refusal names the construct and line, and nothing has run.
fn run_zsh_or_fall_back(src: &str, script: Option<&str>, args: &[String]) {
    match transpile::zsh::route(src) {
        Ok(transpile::zsh::Route::Posix(posix)) => run_posix_or_fall_back(&posix, script, args),
        Ok(transpile::zsh::Route::Transpile) => {}
        Err(r) => {
            let e = ironshell::safety::policy_deny(
                "zsh",
                format!(
                    "{} at line {} is not translated, so nothing in this script was run",
                    r.construct, r.line
                ),
                r.hint,
            );
            ironshell::repl::report_error(&e);
            std::process::exit(ironshell::repl::exit_status_for(&e));
        }
    }
}

/// Transpile zsh for the evaluator. A construct handed to `sh(...)` is refused
/// here, by name and line and before anything runs, unless `sh` is allowed.
fn transpile_zsh_checked(src: &str) -> Result<String> {
    let (code, fallbacks) = transpile::zsh::transpile_zsh_with_report(src)?;
    refuse_sh_fallbacks("zsh", &fallbacks);
    Ok(code)
}

/// A transpile-time refusal, `powershell line N: WHAT; nothing was run`, in the
/// form every other refusal takes: `WHAT at line N, so nothing in this script
/// was run`.
fn pwsh_refusal_wording(message: &str) -> String {
    let Some(rest) = message.strip_prefix("powershell line ") else {
        return message.to_string();
    };
    let Some((n, what)) = rest.split_once(": ") else {
        return message.to_string();
    };
    if n.is_empty() || !n.chars().all(|c| c.is_ascii_digit()) {
        return message.to_string();
    }
    let what = what.strip_suffix("; nothing was run").unwrap_or(what);
    format!("{what} at line {n}, so nothing in this script was run")
}

/// [`transpile_zsh_checked`] for PowerShell.
fn transpile_pwsh_checked(src: &str) -> Result<String> {
    let (code, fallbacks) = match transpile::powershell::transpile_powershell_with_report(src) {
        Ok(r) => r,
        // Every transpile-time refusal has one shape: E_POLICY_DENY, exit 77,
        // with a hint, as a construct handed to `sh` is refused below.
        Err(why) => {
            // A syntax error in the PowerShell is wrong in every shell: E_PARSE.
            if why
                .downcast_ref::<ironshell::parser::ParseError>()
                .is_some()
            {
                ironshell::repl::report_error(&why);
                std::process::exit(ironshell::repl::exit_status_for(&why));
            }
            let e = ironshell::safety::policy_deny(
                "powershell",
                pwsh_refusal_wording(&why.to_string()),
                "rewrite it with commands and expressions the powershell transpiler translates, or write it in ish",
            );
            ironshell::repl::report_error(&e);
            std::process::exit(ironshell::repl::exit_status_for(&e));
        }
    };
    refuse_sh_fallbacks("powershell", &fallbacks);
    // The translation has no line map: a runtime error would name its line, not
    // the PowerShell source's.
    ironshell::repl::set_source_lines_unknown();
    Ok(code)
}

fn refuse_sh_fallbacks(shell: &str, fallbacks: &[transpile::Fallback]) {
    let Some(f) = fallbacks.first() else {
        return;
    };
    if ironshell::security::validate_sh_allowed().is_ok() {
        return;
    }
    let agent = ironshell::safety::current_mode() == ironshell::safety::Mode::Agent;
    let hint = if agent {
        format!("rewrite it with commands this {shell} transpiler maps, or write it in ish")
    } else {
        format!("rewrite it with commands this {shell} transpiler maps, write it in ish, or set IRONSHELL_ALLOW_SH=true to run the untranslated parts through {shell}, outside the effect gate")
    };
    // An unmapped command is named as one: it is not an operator or expression.
    let reason = if f.construct.starts_with("command `") {
        "has no IronShell mapping"
    } else {
        "is not translated to IronShell"
    };
    let e = ironshell::safety::policy_deny(
        shell,
        format!(
            "{} at line {} {reason}, so nothing in this script was run",
            f.construct, f.line
        ),
        hint,
    );
    ironshell::repl::report_error(&e);
    std::process::exit(ironshell::repl::exit_status_for(&e));
}
