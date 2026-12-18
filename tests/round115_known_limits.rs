//! Round 115 regression tests closing all seven non-security Known Limits
//! recorded in CHANGELOG.md for 14.1.0:
//! 1. `date_parse` `%Z` named timezone abbreviations (`PST`, `EST`, `CET`,
//!    `JST`, `IST`, `UTC+2`, ...) and IANA names (`America/New_York`), plus
//!    loud `E_BAD_VALUE` refusal on unknown `%Z` without `%z`.
//! 2. Archive `{exclude: [...]}` drops a key file passed directly as a single
//!    `String` (or inside an `Array`) to `tar_create`, `zip_create`, and
//!    `zip_add`, while still denying unexcluded keys and destination-archive
//!    key paths at runtime and in `--explain`.
//! 3. `project_version()` preserves unquoted numeric `Chart.yaml` versions
//!    through YAML aliases, next-line values, merge keys, and flow-style
//!    mappings (`{version: 1.10, appVersion: 2.0}`).
//! 4. `from_yaml` parses YAML 1.2 single-pair mappings inside flow sequences
//!    (`[a, b: c]`), while keeping plain `a:b` scalars and rejecting `[a: b: c]`.
//! 5. `ish -b`: `[ -p /dev/stdin ] < /dev/zero` (and `/dev/urandom`,
//!    `/dev/random`, `echo ok < /dev/zero`) does not trigger the endless-input
//!    refusal when the command never reads stdin, while `cat < /dev/zero` is
//!    still refused and `head -c 8 < /dev/zero` still succeeds.
//! 6. `ish -b`: `test -f`, `-p`, `-c`, `-s` on `/dev/stdout`, `/dev/stderr`,
//!    `/dev/fd/1`, `/dev/fd/2`, `/proc/self/fd/1`, and `/proc/self/fd/2`
//!    reflect actual redirections, pipes, and command substitutions.
//! 7. `ish -b`: replacing, removing+recreating, moving over, or `sed -i`-
//!    rewriting a file already open on `< file` keeps `/dev/stdin` reading the
//!    original unlinked bytes from offset 0 (without disturbing the enclosing
//!    stream offset), while in-place `>>` keeps seeing the same inode.

use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

const KEY: &str = concat!(
    "-----BEGIN PRIV",
    "ATE KEY-----\n\
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj\n\
MzEfYyjiWA4R4/M2bS1GB4t7NXp98C3SC6dVMvDuictGeurT8jNbvJZHtCSuYEvu\n\
-----END PRIV",
    "ATE KEY-----\n"
);

struct Dirs {
    root: PathBuf,
    ws: PathBuf,
    session: PathBuf,
    home: PathBuf,
}

impl Dirs {
    fn new(tag: &str) -> Self {
        let id = uuid::Uuid::new_v4();
        let root = std::env::temp_dir().join(format!("ish-r115-{tag}-{id}"));
        let ws = root.join("ws");
        let session = root.join("session");
        let home = root.join("home");
        for d in [&ws, &session, &home] {
            std::fs::create_dir_all(d).unwrap();
        }
        Self {
            root,
            ws,
            session,
            home,
        }
    }

    fn cmd(&self, agent: bool, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ish"));
        cmd.args(["--timeout", "60"]).args(args);
        cmd.current_dir(&self.ws)
            .env("IRONSHELL_SESSION_DIR", &self.session)
            .env("IRONSHELL_MEMORY_LIMIT_MB", "1024")
            .env("HOME", &self.home)
            .env("USERPROFILE", &self.home)
            .env("NO_COLOR", "1")
            .env_remove("IRONSHELL_POLICY")
            .env_remove("IRONSHELL_SECRETS")
            .env_remove("IRONSHELL_REDACT")
            .env_remove("IRONSHELL_APPROVE")
            .env_remove("IRONSHELL_APPROVE_ALL")
            .env_remove("IRONSHELL_ALLOW_SH")
            .env_remove("IRONSHELL_TIMEOUT")
            .env_remove("IRONSHELL_DETERMINISTIC")
            .env_remove("IRONSHELL_HANDLE_BYTES")
            .env_remove("IRONSHELL_TOKEN_BUDGET")
            .env_remove("IRONSHELL_WORKSPACE")
            .stdin(Stdio::null());
        if agent {
            cmd.env("IRONSHELL_MODE", "agent")
                .env("IRONSHELL_WORKSPACE", &self.ws);
        } else {
            cmd.env_remove("IRONSHELL_MODE");
        }
        cmd
    }

    fn run(&self, agent: bool, args: &[&str]) -> Output {
        self.cmd(agent, args).output().expect("run ish")
    }

    fn eval_json(&self, agent: bool, expr: &str) -> serde_json::Value {
        let out = self.run(agent, &["--deterministic", "-c", expr]);
        assert!(
            out.status.success(),
            "ish failed ({:?}):\nexpr: {expr}\nstdout: {}\nstderr: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).expect("deterministic json output")
    }

    fn write(&self, name: &str, bytes: &[u8]) {
        let p = self.ws.join(name);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&p, bytes).unwrap();
    }
}

impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn stdout_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

// ── 1. date_parse %Z named timezones ─────────────────────────────────────────

#[test]
fn r115_date_parse_named_tz_abbreviations_and_iana() {
    let d = Dirs::new("tz");
    let cases = [
        (
            "2024-02-29 10:00:00 PST",
            "%Y-%m-%d %H:%M:%S %Z",
            "2024-02-29T18:00:00Z",
        ),
        (
            "2024-02-29 10:00:00 PDT",
            "%Y-%m-%d %H:%M:%S %Z",
            "2024-02-29T17:00:00Z",
        ),
        (
            "2024-02-29 10:00:00 EST",
            "%Y-%m-%d %H:%M:%S %Z",
            "2024-02-29T15:00:00Z",
        ),
        (
            "2024-02-29 10:00:00 EDT",
            "%Y-%m-%d %H:%M:%S %Z",
            "2024-02-29T14:00:00Z",
        ),
        (
            "2024-02-29 10:00:00 CST",
            "%Y-%m-%d %H:%M:%S %Z",
            "2024-02-29T16:00:00Z",
        ),
        (
            "2024-02-29 10:00:00 CET",
            "%Y-%m-%d %H:%M:%S %Z",
            "2024-02-29T09:00:00Z",
        ),
        (
            "2024-02-29 10:00:00 CEST",
            "%Y-%m-%d %H:%M:%S %Z",
            "2024-02-29T08:00:00Z",
        ),
        (
            "2024-02-29 10:00:00 JST",
            "%Y-%m-%d %H:%M:%S %Z",
            "2024-02-29T01:00:00Z",
        ),
        (
            "2024-02-29 10:00:00 IST",
            "%Y-%m-%d %H:%M:%S %Z",
            "2024-02-29T04:30:00Z",
        ),
        (
            "2024-02-29 10:00:00 NZDT",
            "%Y-%m-%d %H:%M:%S %Z",
            "2024-02-28T21:00:00Z",
        ),
        (
            "2024-02-29 10:00:00 pst",
            "%Y-%m-%d %H:%M:%S %Z",
            "2024-02-29T18:00:00Z",
        ),
        (
            "2024-02-29 10:00:00 UTC+2",
            "%Y-%m-%d %H:%M:%S %Z",
            "2024-02-29T08:00:00Z",
        ),
        (
            "2024-02-29 10:00:00 GMT-05:30",
            "%Y-%m-%d %H:%M:%S %Z",
            "2024-02-29T15:30:00Z",
        ),
        (
            "2024-02-29 10:00:00 (PST)",
            "%Y-%m-%d %H:%M:%S (%Z)",
            "2024-02-29T18:00:00Z",
        ),
        (
            "2024-02-29 10:00:00 PST-end",
            "%Y-%m-%d %H:%M:%S %Z-end",
            "2024-02-29T18:00:00Z",
        ),
        // IANA zones honour DST on the parsed date
        (
            "2024-01-15 10:00:00 America/New_York",
            "%Y-%m-%d %H:%M:%S %Z",
            "2024-01-15T15:00:00Z",
        ),
        (
            "2024-07-01 10:00:00 America/New_York",
            "%Y-%m-%d %H:%M:%S %Z",
            "2024-07-01T14:00:00Z",
        ),
        (
            "2024-02-29 10:00:00 Asia/Tokyo",
            "%Y-%m-%d %H:%M:%S %Z",
            "2024-02-29T01:00:00Z",
        ),
        // Explicit %z takes precedence over ambiguous %Z (e.g. China CST = +0800)
        (
            "2024-02-29 10:00:00 +0800 CST",
            "%Y-%m-%d %H:%M:%S %z %Z",
            "2024-02-29T02:00:00Z",
        ),
    ];
    for (input, fmt, expected) in cases {
        let expr = format!("date_parse({input:?}, {fmt:?})");
        assert_eq!(
            d.eval_json(false, &expr),
            expected,
            "input={input} fmt={fmt}"
        );
    }

    // Unrecognized %Z without %z must fail loudly (E_BAD_VALUE), not assume UTC
    assert_eq!(
        d.eval_json(
            false,
            r#"try { date_parse("2024-02-29 10:00:00 BOGUS", "%Y-%m-%d %H:%M:%S %Z") } catch e { e.error.code }"#
        ),
        "E_BAD_VALUE"
    );
}

// ── 2. Archive exclude for direct String / Array key paths ───────────────────

#[test]
fn r115_archive_exclude_drops_direct_key_paths_and_keeps_security() {
    let d = Dirs::new("arch");
    d.write("ok.txt", b"hello\n");
    d.write("secret.key", KEY.as_bytes());
    d.write("sub/secret.key", KEY.as_bytes());

    // Direct String key path excluded from tar_create / zip_create
    assert_eq!(
        d.eval_json(
            true,
            r#"tar_create("t1.tar", "secret.key", {exclude: ["secret.key"]})"#
        ),
        true
    );
    assert_eq!(d.eval_json(true, r#"tar_list("t1.tar") | len"#), 0);

    assert_eq!(
        d.eval_json(
            true,
            r#"tar_create("t2.tar.gz", ["ok.txt", "sub/secret.key"], {exclude: ["*.key"]})"#
        ),
        true
    );
    assert_eq!(
        d.eval_json(true, r#"tar_list("t2.tar.gz") | map(.path)"#),
        serde_json::json!(["ok.txt"])
    );

    assert_eq!(
        d.eval_json(
            true,
            r#"tar_create("t3.tar", "sub/secret.key", {exclude: ["sub/secret.key"]})"#
        ),
        true
    );
    assert_eq!(d.eval_json(true, r#"tar_list("t3.tar") | len"#), 0);

    assert_eq!(
        d.eval_json(
            true,
            r#"zip_create("z1.zip", "secret.key", {exclude: ["secret.key"]})"#
        ),
        true
    );
    assert_eq!(d.eval_json(true, r#"zip_list("z1.zip") | len"#), 0);

    assert_eq!(
        d.eval_json(
            true,
            r#"zip_create("z2.zip", ["ok.txt", "sub/secret.key"], {exclude: ["sub/secret.key"]})"#
        ),
        true
    );
    assert_eq!(
        d.eval_json(true, r#"zip_list("z2.zip") | map(.path)"#),
        serde_json::json!(["ok.txt"])
    );

    assert_eq!(
        d.eval_json(
            true,
            r#"zip_add("z2.zip", "sub/secret.key", {exclude: ["*.key"]})"#
        ),
        true
    );
    assert_eq!(
        d.eval_json(true, r#"zip_list("z2.zip") | map(.path)"#),
        serde_json::json!(["ok.txt"])
    );

    // Non-matching exclude and slot-0 destination keys must STILL deny (exit 77, E_POLICY_DENY;
    // policy denials are non-catchable by try/catch by design).
    for expr in [
        r#"tar_create("bad1.tar", "secret.key", {exclude: ["*.txt"]})"#,
        r#"zip_create("bad2.zip", "sub/secret.key", {exclude: ["other.key"]})"#,
        r#"zip_add("z2.zip", "secret.key", {exclude: ["other.key"]})"#,
        // Destination archive (slot 0) naming a key file must NEVER be exempted by exclude
        r#"tar_create("secret.key", "ok.txt", {exclude: ["secret.key"]})"#,
        r#"zip_add("secret.key", "ok.txt", {exclude: ["secret.key"]})"#,
    ] {
        let out = d.run(true, &["-c", expr]);
        assert_eq!(
            out.status.code(),
            Some(77),
            "expected exit 77 for {expr}; stdout={} stderr={}",
            stdout_str(&out),
            stderr_str(&out)
        );
        let err_json: serde_json::Value =
            serde_json::from_slice(&out.stderr).expect("json error on stderr");
        assert_eq!(err_json["error"]["code"], "E_POLICY_DENY", "expr={expr}");
    }

    // --explain parity: excluded direct member is allowed; unexcluded or slot-0 key is denied
    let ex_allow = d.run(
        true,
        &[
            "--explain",
            "-c",
            r#"tar_create("ex1.tar", "secret.key", {exclude: ["secret.key"]})"#,
        ],
    );
    let ex_allow_json: serde_json::Value = serde_json::from_slice(&ex_allow.stdout).unwrap();
    assert_eq!(
        ex_allow_json["decision"], "allow",
        "ex_allow={ex_allow_json}"
    );

    let ex_dest = d.run(
        true,
        &[
            "--explain",
            "-c",
            r#"tar_create("secret.key", "ok.txt", {exclude: ["secret.key"]})"#,
        ],
    );
    let ex_dest_json: serde_json::Value = serde_json::from_slice(&ex_dest.stdout).unwrap();
    assert_eq!(
        ex_dest_json["decision"], "deny",
        "destination key must be denied in --explain: {ex_dest_json}"
    );
}

// ── 3. project_version YAML aliases, next-line values, flow mappings ─────────

#[test]
fn r115_project_version_chart_yaml_aliases_nextline_and_flow() {
    let d = Dirs::new("pv");

    // YAML anchor & alias preserving unquoted numeric version text
    d.write(
        "Chart.yaml",
        b"apiVersion: v2\nname: demo\nbase: &ver 1.10\nversion: *ver\nappVersion: *ver\n",
    );
    assert_eq!(d.eval_json(false, "project_version()"), "1.10");
    assert_eq!(
        d.eval_json(false, "project_version({all: true}) | map(.version)"),
        serde_json::json!(["1.10", "1.10"])
    );

    // Next-line scalar values (with comment)
    d.write(
        "Chart.yaml",
        b"apiVersion: v2\nname: demo\nversion:\n  1.10\nappVersion:\n  2.0 # trailing\n",
    );
    assert_eq!(d.eval_json(false, "project_version()"), "1.10");
    assert_eq!(
        d.eval_json(false, "project_version({all: true}) | map(.version)"),
        serde_json::json!(["1.10", "2.0"])
    );

    // Flow-style Chart.yaml mapping (plain YAML flow)
    d.write(
        "Chart.yaml",
        b"{apiVersion: v2, name: demo, version: 1.10, appVersion: 2.0}\n",
    );
    assert_eq!(d.eval_json(false, "project_version()"), "1.10");
    assert_eq!(
        d.eval_json(false, "project_version({all: true}) | map(.version)"),
        serde_json::json!(["1.10", "2.0"])
    );

    // Flow-style JSON-valid Chart.yaml mapping (must not lose trailing zero / leading zeros)
    d.write(
        "Chart.yaml",
        b"{\"apiVersion\": \"v2\", \"name\": \"demo\", \"version\": 1.10, \"appVersion\": 007}\n",
    );
    assert_eq!(
        d.eval_json(false, "project_version({all: true}) | map(.version)"),
        serde_json::json!(["1.10", "007"])
    );

    // Multi-line flow mapping with alias
    d.write(
        "Chart.yaml",
        b"{\n  base: &v 3.10,\n  version: *v,\n  appVersion: 4.0\n}\n",
    );
    assert_eq!(
        d.eval_json(false, "project_version({all: true}) | map(.version)"),
        serde_json::json!(["3.10", "4.0"])
    );

    // Merge key supplying version
    d.write(
        "Chart.yaml",
        b"defaults: &d\n  version: 5.10\n  appVersion: 6.0\n<<: *d\n",
    );
    assert_eq!(
        d.eval_json(false, "project_version({all: true}) | map(.version)"),
        serde_json::json!(["5.10", "6.0"])
    );
}

// ── 4. YAML flow sequence single-pair mapping [a, b: c] ──────────────────────

#[test]
fn r115_yaml_flow_sequence_single_pair_mapping() {
    let d = Dirs::new("yamlflow");
    assert_eq!(
        d.eval_json(false, r#"from_yaml("[a, b: c]")"#),
        serde_json::json!(["a", {"b": "c"}])
    );
    assert_eq!(
        d.eval_json(false, r#"from_yaml("x: [a, b: c, d: 1, e:]").x"#),
        serde_json::json!(["a", {"b": "c"}, {"d": 1}, {"e": null}])
    );
    assert_eq!(
        d.eval_json(false, r#"from_yaml("[\"a: b\": c, 'd':1, \"plain:str\"]")"#),
        serde_json::json!([{"a: b": "c"}, {"d": 1}, "plain:str"])
    );
    assert_eq!(
        d.eval_json(
            false,
            r#"from_yaml("[&v 42, k: *v, m: [1, 2], n: {p: q}]")"#
        ),
        serde_json::json!([42, {"k": 42}, {"m": [1, 2]}, {"n": {"p": "q"}}])
    );
    // Plain scalars with `:` not followed by space/comma/bracket remain plain strings
    assert_eq!(
        d.eval_json(
            false,
            r#"from_yaml("[http://example.com, nginx:latest, 12:30]")"#
        ),
        serde_json::json!(["http://example.com", "nginx:latest", "12:30"])
    );
    // Multi-line flow sequence with comment
    assert_eq!(
        d.eval_json(
            false,
            "from_yaml(\"items: [\\n  a, # note\\n  b: c\\n]\").items"
        ),
        serde_json::json!(["a", {"b": "c"}])
    );
    // Nested unbraced mapping inside single-pair value is still refused
    assert_eq!(
        d.eval_json(
            false,
            r#"try { from_yaml("[a: b: c]") } catch e { e.error.code }"#
        ),
        "E_BAD_VALUE"
    );
}

// ── 5. POSIX [ -p /dev/stdin ] < /dev/zero (lazy endless device) ─────────────

#[test]
fn r115_posix_endless_device_redirection_with_non_reading_commands() {
    let d = Dirs::new("devzero");

    for dev in ["/dev/zero", "/dev/urandom", "/dev/random"] {
        let p_out = d.run(false, &["-b", "-c", &format!("[ -p /dev/stdin ] < {dev}")]);
        assert_eq!(
            p_out.status.code(),
            Some(1),
            "dev={dev} stderr={}",
            stderr_str(&p_out)
        );
        assert_eq!(
            stderr_str(&p_out),
            "",
            "dev={dev} must not trigger endless refusal"
        );

        let c_out = d.run(false, &["-b", "-c", &format!("[ -c /dev/stdin ] < {dev}")]);
        assert_eq!(
            c_out.status.code(),
            Some(0),
            "dev={dev} stderr={}",
            stderr_str(&c_out)
        );
        assert_eq!(
            stderr_str(&c_out),
            "",
            "dev={dev} must not trigger endless refusal"
        );
    }

    let echo_out = d.run(false, &["-b", "-c", "echo ok < /dev/zero"]);
    assert_eq!(echo_out.status.code(), Some(0));
    assert_eq!(stdout_str(&echo_out), "ok\n");
    assert_eq!(stderr_str(&echo_out), "");

    let grp = d.run(
        false,
        &[
            "-b",
            "-c",
            "{ [ -c /dev/stdin ] && echo char; } < /dev/zero",
        ],
    );
    assert_eq!(grp.status.code(), Some(0));
    assert_eq!(stdout_str(&grp), "char\n");
    assert_eq!(stderr_str(&grp), "");

    // Bounded reader on /dev/zero still works
    let head = d.run(false, &["-b", "-c", "head -c 8 < /dev/zero | wc -c"]);
    assert_eq!(head.status.code(), Some(0), "stderr={}", stderr_str(&head));
    assert_eq!(stdout_str(&head).trim(), "8");

    // Unbounded reader on /dev/zero is still refused
    let unbounded = d.run(false, &["-b", "-c", "cat < /dev/zero"]);
    assert_eq!(unbounded.status.code(), Some(1));
    assert!(
        stderr_str(&unbounded).contains("endless input"),
        "stderr={}",
        stderr_str(&unbounded)
    );
}

// ── 6. POSIX test -f / -p / -c / -s on /dev/stdout & /dev/stderr ─────────────

#[test]
fn r115_posix_test_stdout_and_stderr_fd_types() {
    let d = Dirs::new("stdfd");

    let script = r#"
[ -f /dev/stdout ] > f1.txt && echo f_out=1 || echo f_out=0
[ -p /dev/stdout ] > f1.txt && echo p_out_file=1 || echo p_out_file=0
[ -f /dev/fd/1 ] > f1.txt && echo f_fd1=1 || echo f_fd1=0
[ -f /proc/self/fd/1 ] > f1.txt && echo f_proc1=1 || echo f_proc1=0
{ [ -p /dev/stdout ] && echo p_pipe=1 || echo p_pipe=0; } | cat
{ [ -f /dev/stdout ] && echo f_pipe=1 || echo f_pipe=0; } | cat
[ -c /dev/stdout ] > /dev/null && echo c_null=1 || echo c_null=0
[ -p /dev/stdout ] > /dev/null && echo p_null=1 || echo p_null=0
{ echo hi; [ -s /dev/stdout ]; } > f2.txt && echo s_out=1 || echo s_out=0
[ -f /dev/stderr ] 2> err.txt && echo f_err=1 || echo f_err=0
[ -p /dev/stderr ] 2> err.txt && echo p_err_file=1 || echo p_err_file=0
[ -c /dev/stderr ] 2> /dev/null && echo c_err_null=1 || echo c_err_null=0
{ [ -p /dev/stderr ] && echo p_err_pipe=1 || echo p_err_pipe=0; } 2>&1 | cat
sub=$([ -p /dev/stdout ] && echo pipe || echo other)
echo "sub=$sub"
[ -e /dev/stdout ] && [ -L /dev/stdout ] && [ -r /dev/stdout ] && [ -w /dev/stdout ] && echo basic=1 || echo basic=0
"#;
    for agent in [false, true] {
        let out = d.run(agent, &["-b", "-c", script]);
        assert!(
            out.status.success(),
            "agent={agent} stderr={}",
            stderr_str(&out)
        );
        assert_eq!(
            stdout_str(&out),
            "f_out=1\np_out_file=0\nf_fd1=1\nf_proc1=1\np_pipe=1\nf_pipe=0\nc_null=1\np_null=0\ns_out=1\nf_err=1\np_err_file=0\nc_err_null=1\np_err_pipe=1\nsub=pipe\nbasic=1\n",
            "agent={agent}"
        );
    }
}

// ── 7. POSIX /dev/stdin after replace / rm+recreate / sed -i on < file ───────

#[test]
#[cfg(not(target_os = "macos"))]
fn r115_posix_dev_stdin_keeps_original_bytes_after_replace_or_sed_in_place() {
    let d = Dirs::new("reopen");

    // sed -i replaces the file; /dev/stdin must still read the original opened bytes
    let sed_script = r#"
printf 'old\n' > f
{
    sed -i 's/old/new/' f
    printf 'redir:'; cat < /dev/stdin
    printf 'arg:'; cat /dev/stdin
    printf 'grep:'; grep old /dev/stdin
    printf 'sort:'; sort /dev/stdin
    printf 'disk:'; cat f
} < f
"#;
    let out = d.run(false, &["-b", "-c", sed_script]);
    assert!(out.status.success(), "stderr={}", stderr_str(&out));
    assert_eq!(
        stdout_str(&out),
        "redir:old\narg:old\ngrep:old\nsort:old\ndisk:new\n"
    );

    // rm + recreate at the same path: /dev/stdin still reads the original unlinked bytes
    let rm_script = r#"
printf 'orig\n' > g
{
    rm g
    printf 'fresh\n' > g
    printf 'redir:'; cat < /dev/stdin
    printf 'arg:'; cat /dev/stdin
    printf 'disk:'; cat g
} < g
"#;
    let out = d.run(false, &["-b", "-c", rm_script]);
    assert!(out.status.success(), "stderr={}", stderr_str(&out));
    assert_eq!(stdout_str(&out), "redir:orig\narg:orig\ndisk:fresh\n");

    // Reopening unlinked/replaced /dev/stdin starts at offset 0 without disturbing outer read offset
    let offset_script = r#"
printf 'line1\nline2\n' > h
{
    read first
    sed -i 's/line/NEW/g' h
    printf 'first:%s\n' "$first"
    printf 'reopen:'; cat < /dev/stdin
    printf 'rest:'; cat
} < h
"#;
    let out = d.run(false, &["-b", "-c", offset_script]);
    assert!(out.status.success(), "stderr={}", stderr_str(&out));
    assert_eq!(
        stdout_str(&out),
        "first:line1\nreopen:line1\nline2\nrest:line2\n"
    );

    // test -f / -s on /dev/stdin after sed -i empties the replacement file on disk
    let test_script = r#"
printf 'nonempty\n' > t
{
    sed -i 'd' t
    [ -f /dev/stdin ] && [ -s /dev/stdin ] && echo orig_nonempty=1 || echo orig_nonempty=0
    [ ! -s t ] && echo disk_empty=1 || echo disk_empty=0
} < t
"#;
    let out = d.run(false, &["-b", "-c", test_script]);
    assert!(out.status.success(), "stderr={}", stderr_str(&out));
    assert_eq!(stdout_str(&out), "orig_nonempty=1\ndisk_empty=1\n");

    // In-place append (>>) does NOT replace the inode, so /dev/stdin sees appended bytes
    let append_script = r#"
printf 'a\n' > p
{
    printf 'b\n' >> p
    cat < /dev/stdin
} < p
"#;
    let out = d.run(false, &["-b", "-c", append_script]);
    assert!(out.status.success(), "stderr={}", stderr_str(&out));
    assert_eq!(stdout_str(&out), "a\nb\n");

    // Replace via external `mv` when available on PATH
    let mv_script = r#"
if command -v mv >/dev/null 2>&1; then
    printf 'before\n' > m
    printf 'after\n' > tmp_m
    {
        mv -f tmp_m m
        printf 'stdin:'; cat < /dev/stdin
        printf 'disk:'; cat m
    } < m
else
    printf 'stdin:before\ndisk:after\n'
fi
"#;
    let out = d.run(false, &["-b", "-c", mv_script]);
    assert!(out.status.success(), "stderr={}", stderr_str(&out));
    assert_eq!(stdout_str(&out), "stdin:before\ndisk:after\n");
}
