//! Round 110b regression tests for the round 109 security findings assigned
//! to this fixer: S-H5 (`budget` pages and `aecon` text printed secrets that a
//! column directive moved away from their name), S-H6 (`to_csv` of a nested
//! record printed its secrets), S-M2 (statement forms beside 108a's readers),
//! S-L1 (`#define` of a secret name), S-L2 (steering names) and S-L3 (a call
//! that could never run asked for approval first), with the round 109 data
//! items folded in: D-L1/D-L2 (`psk =`, `wpa_psk=`), D-L3 (the statement
//! readers were quadratic on an unclosed comment) and D-L5 (a `grep -H` line
//! of a file named `passwd`).
//!
//! Every fake secret here is written split, so that no scanner reads it as a
//! credential.

use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use ironshell::safety::redact_str as redact_pair;

/// The redacted text alone.
fn redact_str(s: &str) -> String {
    redact_pair(s).0
}

/// The fake secret the redaction tests hide. It is no credential of any kind.
const SECRET: &str = concat!("Zk3p9Qw2", "Lm8Rt5Yx");
/// A second fake secret.
const SECRET2: &str = concat!("Wn5Tb8", "Kc3Qz01");

struct Dirs {
    root: PathBuf,
    ws: PathBuf,
    session: PathBuf,
    home: PathBuf,
}

impl Dirs {
    fn new(tag: &str) -> Self {
        let id = uuid::Uuid::new_v4();
        let root = std::env::temp_dir().join(format!("ish-r110b-{tag}-{id}"));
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

    fn write(&self, name: &str, bytes: &[u8]) {
        let p = self.ws.join(name);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&p, bytes).unwrap();
    }

    /// `ish mcp stdio` given one request line; its stdout.
    fn mcp(&self, request: &serde_json::Value) -> String {
        let mut cmd = self.cmd(true, &["mcp", "stdio"]);
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn mcp stdio");
        {
            let mut stdin = child.stdin.take().unwrap();
            writeln!(stdin, "{request}").unwrap();
        }
        let out = child.wait_with_output().expect("mcp stdio");
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}

impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// Runs `ish` once per argument list, eight at a time; the outputs in order.
fn run_all(d: &Dirs, cases: &[Vec<String>]) -> Vec<Output> {
    let mut outs = Vec::with_capacity(cases.len());
    for chunk in cases.chunks(8) {
        std::thread::scope(|s| {
            let hs: Vec<_> = chunk
                .iter()
                .map(|args| {
                    s.spawn(move || {
                        let a: Vec<&str> = args.iter().map(String::as_str).collect();
                        d.run(true, &a)
                    })
                })
                .collect();
            for h in hs {
                outs.push(h.join().expect("ish run"));
            }
        });
    }
    outs
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn error_code(out: &Output) -> String {
    if out.status.success() {
        return "ok".into();
    }
    String::from_utf8_lossy(&out.stderr)
        .lines()
        .rev()
        .find_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .and_then(|v| v["error"]["code"].as_str().map(str::to_string))
        .unwrap_or_else(|| format!("? {}", stderr(out)))
}

/// Rows whose `password` cells make the AECON writer use `directive`.
fn rows_for(directive: &str) -> String {
    let rec = |id: usize, pw: &str| format!("{{id: {id}, password: \"{pw}\"}}");
    let nest = |id: usize, pw: &str| format!("{{id: {id}, cfg: {{password: \"{pw}\"}}}}");
    let rows: Vec<String> = match directive {
        // One value in every row.
        "@const" => (0..4).map(|i| rec(i, SECRET)).collect(),
        // A run of one value, then another.
        "@same" => (0..6)
            .map(|i| rec(i, if i < 3 { SECRET } else { SECRET2 }))
            .collect(),
        // A shared head.
        "@prefix" => (0..4)
            .map(|i| rec(i, &format!("{SECRET}{i}{i}{i}a{i}{i}")))
            .collect(),
        // A shared tail.
        "@suffix" => (0..4)
            .map(|i| rec(i, &format!("{i}{i}{i}a{i}{i}{SECRET}")))
            .collect(),
        // Few values over many rows.
        "@dict" => (0..12)
            .map(|i| rec(i, if i % 2 == 0 { SECRET } else { SECRET2 }))
            .collect(),
        // A record-valued column.
        "@nest" => (0..4)
            .map(|i| nest(i, if i % 2 == 0 { SECRET } else { SECRET2 }))
            .collect(),
        _ => unreachable!(),
    };
    format!("[{}]", rows.join(", "))
}

const DIRECTIVES: &[&str] = &["@const", "@same", "@prefix", "@suffix", "@dict", "@nest"];

// ── S-H5: AECON directives x paging x output mode ─────────────────────────

#[test]
fn sh5_aecon_text_is_read_with_its_directives() {
    let d = Dirs::new("aecon-text");
    for dir in DIRECTIVES {
        // The text the AECON writer gives, read in human mode, where nothing
        // is redacted: it uses the directive and holds the secret.
        let out = d.run(false, &["-c", &format!("aecon({})", rows_for(dir))]);
        let text = stdout(&out);
        assert!(text.contains(dir), "{dir}: {text}");
        assert!(
            text.contains(SECRET) || text.contains(&SECRET[..8]),
            "{dir}: {text}"
        );
        // Output redaction reads it as the shell's own reader does.
        let r = redact_str(&text);
        assert!(!r.contains(SECRET) && !r.contains(SECRET2), "{dir}: {r}");
        assert!(!r.contains(&SECRET[..8]), "{dir}: {r}");
        assert!(r.contains("[REDACTED]"), "{dir}: {r}");
    }
    // A table with no secret is left as written.
    let plain = "a\tb\n@const b=1\nx\ny\n";
    assert_eq!(redact_str(plain), plain);
}

#[test]
fn sh5_budget_pages_and_aecon_hide_secrets_in_every_mode() {
    let d = Dirs::new("budget");
    let mut cases = Vec::new();
    for dir in DIRECTIVES {
        let rows = rows_for(dir);
        for expr in [
            format!("{rows} | budget(400, 0)"),
            format!("{rows} | budget(30, 1)"),
            format!("budget({rows}, 400, 0).page"),
            format!("aecon({rows})"),
        ] {
            for det in [false, true] {
                let mut args = vec!["--agent".to_string()];
                if det {
                    args.push("--deterministic".into());
                }
                args.extend(["-c".to_string(), expr.clone()]);
                cases.push(args);
            }
        }
    }
    for (args, out) in cases.iter().zip(run_all(&d, &cases)) {
        let o = stdout(&out);
        assert!(out.status.success(), "{args:?}: {}", stderr(&out));
        assert!(
            !o.contains(SECRET) && !o.contains(SECRET2) && !o.contains(&SECRET[..8]),
            "{args:?}: {o}"
        );
        assert!(o.contains("[REDACTED]"), "{args:?}: {o}");
    }
    // The next page that `--budget`'s hint names.
    let rows: Vec<String> = (0..40)
        .map(|i| format!("{{id: {i}, cfg: {{password: \"{SECRET}{i}\"}}}}"))
        .collect();
    let rows = format!("[{}]", rows.join(", "));
    let first = d.run(true, &["--agent", "--budget", "60", "-c", &rows]);
    let o = stdout(&first);
    assert!(!o.contains(SECRET), "{o}");
    let hint = o
        .lines()
        .find_map(|l| l.split("end the same expression with ").nth(1))
        .expect("a next-page hint")
        .trim()
        .to_string();
    let next = d.run(true, &["--agent", "-c", &format!("{rows} {hint}")]);
    let o = stdout(&next);
    assert!(!o.contains(SECRET), "{o}");
    assert!(o.contains("[REDACTED]"), "{o}");
    // The note on stderr counts the secrets the page hid.
    assert!(
        stderr(&next).contains("redacted from the output"),
        "{}",
        stderr(&next)
    );
    // MCP stdio.
    let req = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "ironshell", "arguments": {
            "name": "budget",
            "args": [[{"id": 1, "cfg": {"password": SECRET}}, {"id": 2, "cfg": {"password": SECRET}}], 100, 0]
        }}
    });
    let o = d.mcp(&req);
    assert!(o.contains("result"), "{o}");
    assert!(!o.contains(SECRET), "{o}");
}

// ── S-H6: every builtin that writes a structured value as text ────────────

#[test]
fn sh6_serialisers_of_nested_records_hide_the_secrets() {
    let d = Dirs::new("serial");
    let r = format!(
        "r = {{a: 1, tok: {{api_token: \"{SECRET}\"}}, db: {{inner: {{password: \"{SECRET2}\"}}}}}}"
    );
    let cases = [
        "to_csv([r])",
        "to_csv([r, r])",
        "to_csv([{a: 1, tok: {api_token: r.tok.api_token}}])",
        "to_csv([{a: 1, l: [r.tok]}])",
        "to_json(r)",
        "to_jsonl([r])",
        "to_yaml(r)",
        "to_yaml([r])",
        "to_toml(r)",
        "aecon(r)",
        "aecon([r, r])",
        "str(r)",
        "to_string(r)",
        "json.stringify(r)",
        "\"x ${r} y\"",
        "inspect(r)",
        "to_entries(r)",
        "[r] | map(fn(x) => str(x)) | join(\";\")",
        "to_csv([r]) | lines",
    ]
    .iter()
    .flat_map(|e| {
        [false, true].map(|det| {
            let mut args = vec!["--agent".to_string()];
            if det {
                args.push("--deterministic".into());
            }
            args.extend(["-c".to_string(), format!("{r}; {e}")]);
            args
        })
    })
    .collect::<Vec<_>>();
    for (args, out) in cases.iter().zip(run_all(&d, &cases)) {
        let o = stdout(&out);
        assert!(out.status.success(), "{args:?}: {}", stderr(&out));
        assert!(!o.contains(SECRET) && !o.contains(SECRET2), "{args:?}: {o}");
    }
    // The text of a nested record in a CSV cell, read from a file.
    let csv = format!("a,tok\n1,\"{{\"\"api_token\"\":\"\"{SECRET}\"\"}}\"\n");
    let red = redact_str(&csv);
    assert!(!red.contains(SECRET), "{red}");
    assert_eq!(red, "a,tok\n1,\"{\"\"api_token\"\":\"\"[REDACTED]\"\"}\"\n");
    d.write("n.csv", csv.as_bytes());
    let out = d.run(true, &["--agent", "-b", "-c", "cat n.csv"]);
    assert!(!stdout(&out).contains(SECRET), "{}", stdout(&out));
    // A JSON cell with no secret is left as written.
    let plain = "a,cfg\n1,\"{\"\"host\"\":\"\"h\"\"}\"\n";
    assert_eq!(redact_str(plain), plain);
    // What a serialiser writes to a file holds the real value: only output
    // is redacted.
    let out = d.run(
        true,
        &[
            "--agent",
            "-c",
            &format!("{r}; file.write(\"o.csv\", to_csv([r])); file.write(\"o.json\", to_json(r))"),
        ],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let written = std::fs::read_to_string(d.ws.join("o.csv")).unwrap();
    assert!(
        written.contains(SECRET) && written.contains(SECRET2),
        "{written}"
    );
    let written = std::fs::read_to_string(d.ws.join("o.json")).unwrap();
    assert!(written.contains(SECRET), "{written}");
}

// ── S-M2 and D-L2: statement forms ────────────────────────────────────────

#[test]
fn sm2_declaration_forms_hide_their_literal() {
    for c in [
        format!("QString password(\"{SECRET}\");"),
        format!("std::string password(\"{SECRET}\");"),
        format!("const std::string api_key ( \"{SECRET}\" );"),
        format!("const char password[] = {{\"{SECRET}\"}};"),
        format!("std::string password {{{{\"{SECRET}\"}}}};"),
        format!("std::string api_key /* prod */ {{ \"{SECRET}\" }};"),
        format!("char const* const API_TOKEN{{R\"({SECRET})\"}};"),
        format!("auto api_key{{u8R\"x({SECRET})x\"}};"),
        format!("std::string api_key {{ std::string(\"{SECRET}\") }};"),
        format!(
            "std::string api_key {{ \"{}\" \"{}\" }};",
            &SECRET[..4],
            &SECRET[4..]
        ),
        format!("std::map<std::string,std::string> m {{{{\"password\", \"{SECRET}\"}}}};"),
    ] {
        let r = redact_str(&c);
        assert!(
            !r.contains(SECRET) && !r.contains(&SECRET[4..]),
            "{c} -> {r}"
        );
    }
    // No declaration, or no secret: printed as written.
    for c in [
        "if (password(\"abc\")) {}",
        "std::string label(\"password\");",
        "std::string password(len, 'x');",
        "check_password(\"Enter your password\");",
        "std::map<std::string,std::string> labels {{\"password\", \"Password\"}};",
        "int x { /* unclosed",
    ] {
        assert_eq!(redact_str(c), c, "changed");
    }
}

#[test]
fn sm2_sql_statement_forms_hide_secret_columns() {
    for c in [
        format!("REPLACE INTO users (name, password) VALUES ('admin', '{SECRET}');"),
        format!("INSERT OR REPLACE INTO users (name, password) VALUES ('a', '{SECRET}');"),
        format!("INSERT IGNORE INTO users (name, password) VALUES ('a', '{SECRET}');"),
        format!("INSERT INTO users (name, password) SELECT 'admin', '{SECRET}';"),
        format!("INSERT INTO users (name, password) VALUES ('admin', $${SECRET}$$);"),
        format!("INSERT INTO users (name, password) VALUES ('a', $pw${SECRET}$pw$);"),
        format!(
            "INSERT INTO users (name, password) VALUES ('admin', '{}' || '{}');",
            &SECRET[..4],
            &SECRET[4..]
        ),
        format!("MERGE INTO users USING (SELECT 'admin' AS name, '{SECRET}' AS password) s ON 1=0"),
        format!("COPY users (name, password) FROM stdin;\nadmin\t{SECRET}\n\\.\n"),
        format!("UPDATE users SET password = '{SECRET}' WHERE id = 1;"),
    ] {
        let r = redact_str(&c);
        assert!(
            !r.contains(SECRET) && !r.contains(&SECRET[4..]),
            "{c} -> {r}"
        );
        assert!(!r.contains(&format!("'{}'", &SECRET[..4])), "{c} -> {r}");
    }
    for c in [
        "SELECT name, password FROM users WHERE id = $1;",
        "SELECT count(*) AS n FROM t;",
        "COPY users (name, password) FROM stdin;\nadmin\t\\N\n\\.\n",
        "Please select the password field and copy it.",
    ] {
        assert_eq!(redact_str(c), c, "changed");
    }
}

#[test]
fn dl2_psk_forms_hide_and_code_prints() {
    for c in [
        format!(
            "wpa_psk={}",
            "59e0d07fa4c7741797a4e394f38a5c321e3bed51d54ad5fcbd3f84bc7415d73d"
        ),
        format!("psk = \"{SECRET}\""),
        "psk = \"mysecretpass\"".to_string(),
        format!("[wifi]\npsk = {SECRET}\n"),
    ] {
        let r = redact_str(&c);
        assert!(r.contains("[REDACTED]"), "{c} -> {r}");
        assert!(
            !r.contains(SECRET) && !r.contains("mysecretpass") && !r.contains("59e0d07f"),
            "{r}"
        );
    }
    for c in [
        "\tpsk = make([]byte, hashLen)",
        "\tpsk := deriveSecret(hs, \"res master\", transcript)",
    ] {
        assert_eq!(redact_str(c), c, "changed");
    }
}

// ── S-L1 and D-L1: #define of a secret name ───────────────────────────────

#[test]
fn sl1_define_of_a_secret_name_hides_any_literal() {
    for (name, value) in [
        ("WIFI_PASSWORD", "sunshine"),
        ("WIFI_PASSWORD", "mysecretpass"),
        ("DB_PASSWORD", "correcthorsebatterystaple"),
        ("DB_PASSWORD", "hunter2"),
        ("MQTT_PASSWORD", "hunter2"),
        ("SECRET_KEY", "my-super-secret-key"),
        ("EXAMPLE_ESP_WIFI_PASS", "mypassword"),
        ("CLIENT_SECRET", "ABCDEFGHJKLMNPQR"),
    ] {
        for line in [
            format!("#define {name} \"{value}\""),
            format!("  #  define   {name}   \"{value}\""),
            format!("#define {name} L\"{value}\""),
            format!("#define {name} (\"{value}\")"),
        ] {
            let r = redact_str(&line);
            assert!(!r.contains(value), "{line} -> {r}");
        }
    }
    // Names that only might be a secret's, and descriptions of one, print.
    for c in [
        "#define EVP_PKEY_KEYGEN_ML_DSA \"ML-DSA\"",
        "#define FM_KEY_SBI \"SBI\\032\"",
        "#define TOKEN_KIND_IDENT \"identifier\"",
        "#define TOKEN_PREFIX \"Bearer \"",
        "#define SECRET_FILE \"/etc/app/secret\"",
        "#define PASSWORD_PROMPT \"Enter password\"",
        "#define API_KEY_HEADER \"X-Api-Key\"",
        "#define PASSWORD \"\"",
    ] {
        assert_eq!(redact_str(c), c, "changed");
    }
}

// ── D-L5: a grep line of a file named `passwd` ────────────────────────────

#[test]
fn dl5_grep_line_of_a_path_prints() {
    for c in [
        "etc/passwd:root:x:0:0:root:/root:/bin/bash",
        "etc/passwd:alice:x:1000:1000:Alice,,,:/home/alice:/bin/bash",
        "rootfs/etc/passwd:3:daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
        // A file named `passwd` in the current folder.
        "passwd:root:x:0:0:root:/root:/bin/bash",
        "passwd:1:root:x:0:0:root:/root:/bin/bash",
        "passwd:alice:x:1000:1000:Alice,,,:/home/alice:/bin/bash\npasswd:bob:*:1001:1001::/home/bob:/bin/sh",
    ] {
        assert_eq!(redact_str(c), c, "changed");
    }
    // A password, or a line not in passwd(5)'s form, is still a value.
    for c in [
        format!("passwd:{SECRET}"),
        format!("passwd:root:{SECRET}:0:0:root:/root:/bin/bash"),
    ] {
        let r = redact_str(&c);
        assert!(!r.contains(SECRET), "{r}");
    }
    // A secret after a path is still judged as a value.
    let r = redact_str(&format!("conf/app.conf:password: {SECRET}"));
    assert!(!r.contains(SECRET), "{r}");
    let d = Dirs::new("grep");
    d.write("etc/passwd", b"root:x:0:0:root:/root:/bin/bash\n");
    for agent in [false, true] {
        let out = d.run(agent, &["-b", "-c", "grep -H root etc/passwd"]);
        assert_eq!(
            stdout(&out).trim(),
            "etc/passwd:root:x:0:0:root:/root:/bin/bash",
            "agent {agent}"
        );
    }
}

// ── D-L3: the statement readers are linear ────────────────────────────────

#[test]
fn dl3_unclosed_comments_are_read_in_linear_time() {
    for line in [
        "std::string password { /* ",
        "std::string password ( /* ",
        "INSERT INTO users (name, password) VALUES ('a', /* ",
        "SELECT 'a' /* ",
    ] {
        let text: String = (0..20_000)
            .map(|_| format!("{line}{}\n", "x".repeat(50)))
            .collect();
        let t = std::time::Instant::now();
        let r = redact_str(&text);
        let took = t.elapsed();
        assert_eq!(r.len(), text.len(), "{line}");
        // Linear: well under a second in a release build; the quadratic
        // reader took minutes on this input in a debug build.
        assert!(took.as_secs() < 20, "{line}: {took:?}");
    }
}

// ── S-L2: steering names ──────────────────────────────────────────────────

#[test]
fn sl2_steering_names_are_refused() {
    let d = Dirs::new("env");
    let refused = [
        "CONFIG_SITE",
        "CONFIG_SHELL",
        "GS_LIB",
        "GS_OPTIONS",
        "PERLIO",
        "PERL5DB",
        "PUB_HOSTED_URL",
        "FLUTTER_STORAGE_BASE_URL",
        "MAKEINFO",
        "F77",
        "WINDRES",
        "EMACSPATH",
        "NDK_ROOT",
        "ANDROID_HOME",
        "CUDA_PATH",
        "LZOP",
    ];
    // In agent mode `try` does not catch E_POLICY_DENY: one run per name.
    let cases: Vec<Vec<String>> = refused
        .iter()
        .map(|n| {
            vec![
                "--agent".to_string(),
                "-c".to_string(),
                format!("set_env(\"{n}\", \"x\")"),
            ]
        })
        .collect();
    for (n, out) in refused.iter().zip(run_all(&d, &cases)) {
        assert_eq!(error_code(&out), "E_POLICY_DENY", "{n}");
    }
    // Names that steer nothing are still set.
    let out = d.run(
        true,
        &[
            "--agent",
            "-c",
            "set_env(\"CUDA_VISIBLE_DEVICES\", \"0\"); set_env(\"MY_VAR\", \"x\"); \"ok\"",
        ],
    );
    assert!(out.status.success(), "{}", stderr(&out));
}

// ── S-L3: refused before the gate ─────────────────────────────────────────

#[test]
fn sl3_calls_that_cannot_run_are_refused_before_the_gate() {
    let d = Dirs::new("gate");
    d.write("web/package.json", b"{}");
    let out = d.run(
        true,
        &["--agent", "-c", "npm.run(\"test\", {cwd: \"../outside\"})"],
    );
    assert_eq!(error_code(&out), "E_OUTSIDE_WORKSPACE", "{}", stderr(&out));
    let out = d.run(
        true,
        &["--agent", "-c", "npm.run(\"test\", {cwd: \"no_such_dir\"})"],
    );
    assert_eq!(error_code(&out), "E_NOT_FOUND", "{}", stderr(&out));
    for code in [
        "npm.run(\"test\", {cwd: \"../outside\"})",
        "mcp_connect(\"http://169.254.169.254/\")",
    ] {
        let out = d.run(true, &["--agent", "--explain", "-c", code]);
        assert!(
            stdout(&out).contains("\"decision\":\"deny\""),
            "{code}: {}",
            stdout(&out)
        );
    }
    let out = d.run(
        true,
        &["--agent", "-c", "mcp_connect(\"http://169.254.169.254/\")"],
    );
    assert_eq!(error_code(&out), "E_POLICY_DENY", "{}", stderr(&out));
    // A directory inside the workspace still reaches the gate.
    let out = d.run(
        true,
        &["--agent", "-c", "npm.run(\"test\", {cwd: \"web\"})"],
    );
    assert_eq!(error_code(&out), "E_NEEDS_APPROVAL", "{}", stderr(&out));
}

// ── Round 111 D-M2 and D-L1: JSON cells read as JSON text ────────────────

/// A name/value pair inside a JSON cell of a CSV, and a cell that strict JSON
/// refuses (`NaN`, a trailing comma), hide their secret as the same JSON in a
/// `.json` file does; the rest of the cell is printed as it was written.
#[test]
fn r111_dm2_json_cells_hide_name_value_pairs_and_loose_json() {
    let csv = format!(
        "id,cfg\n\
         1,\"{{\"\"name\"\": \"\"API_KEY\"\", \"\"value\"\": \"\"{SECRET}\"\"}}\"\n\
         2,\"[{{\"\"Name\"\": \"\"DB_PASSWORD\"\", \"\"Value\"\": \"\"{SECRET2}\"\"}}]\"\n\
         3,\"{{\"\"env\"\": [{{\"\"key\"\": \"\"SECRET_TOKEN\"\", \"\"val\"\": \"\"{SECRET}\"\"}}]}}\"\n\
         4,\"{{\"\"password\"\": \"\"{SECRET2}\"\", \"\"score\"\": NaN}}\"\n\
         5,\"{{\"\"password\"\": \"\"{SECRET}\"\", \"\"a\"\": 1,}}\"\n"
    );
    let out = redact_str(&csv);
    assert!(!out.contains(SECRET) && !out.contains(SECRET2), "{out}");
    assert!(out.contains("NaN"), "{out}");
    // D-L1: a cell with a secret hidden keeps its other text as written.
    let cell = format!(
        "id,ev\n1,\"{{\"\"password\"\": \"\"{SECRET}\"\", \"\"e\"\": 1e5, \"\"a\"\": 1, \"\"a\"\": 2}}\"\n"
    );
    let out = redact_str(&cell);
    assert!(!out.contains(SECRET), "{out}");
    assert!(
        out.contains("\"\"e\"\": 1e5, \"\"a\"\": 1, \"\"a\"\": 2"),
        "{out}"
    );
}
