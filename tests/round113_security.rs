//! Round 113 regression tests for all Round 112 gate-blocking findings:
//! - S-H1 (HIGH): mixed CSV/TSV JSON cells hide both text-rule and strict-JSON
//!   members (arrays, short values, numbers under pin/otp, escaped strings,
//!   nested objects under credentials/tokens, and name/value pairs) through
//!   `cat`, `file.read`, `to_csv`, `--deterministic`, and `mcp stdio`, while
//!   preserving exact formatting for untouched members (`1e5`, `NaN`, duplicate
//!   keys, and array brackets).
//! - S-H2 (HIGH): JSON/JSONL text (`cat`, `to_csv`) hides non-adjacent
//!   name/value pairs (Azure CLI `slotSetting`, Kubernetes `valueFrom`,
//!   `to_csv` `type`), one-line arrays under secret names, and backslash-escaped
//!   string values (`"pass\tword"`, `"abc\\def"`, `"a\"quoted\"b"`,
//!   `PASSWORD=hun\ter`, `password: "hun\\ter"`).
//! - S-M1 (MEDIUM, security): GNU file-list option abbreviations (`--files=`,
//!   `--files-f`, `--files0=`, `--files0-f=`, `--arg=`, `--arg-f=`), nested
//!   `--files-from` / `-T` / `--add-file` / `-C` lines inside a tar list file,
//!   and trailing `--null` after `-T` are refused with `E_POLICY_DENY` before
//!   approval, and `--explain` says `deny`.
//! - S-L3: `SYSTEMD_LESS` is refused as a steering variable.
//! - S-L4: zip archives with unsupported compression methods (BZIP2/12,
//!   LZMA/14) give an honest refusal hint and honest `zip_extract` hint instead
//!   of pointing to `zip_extract` or calling them damaged/truncated.
//! - S-L6: `test -e /dev/stdout` succeeds in `--agent` mode without
//!   `E_OUTSIDE_WORKSPACE`.

use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use ironshell::safety::redact_str as redact_pair;

fn redact_str(s: &str) -> String {
    redact_pair(s).0
}

const SECRET: &str = concat!("letmein", "-prod");
const SECRET2: &str = concat!("notreal_", "live_value");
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
        let root = std::env::temp_dir().join(format!("ish-r113-{tag}-{id}"));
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

    fn write(&self, name: &str, bytes: &[u8]) {
        let p = self.ws.join(name);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&p, bytes).unwrap();
    }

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

fn have(d: &Dirs, program: &str) -> bool {
    let out = d.run(false, &["-b", "-c", &format!("command -v {program}")]);
    !stdout(&out).trim().is_empty()
}

// ── S-H1: mixed CSV/TSV JSON cells take the union of text + strict JSON ──

#[test]
fn sh1_mixed_csv_json_cells_hide_all_secret_members() {
    let d = Dirs::new("sh1");
    let reg = "id,cred\n1,\"{\"\"password\"\":\"\"letmein\"\",\"\"old_passwords\"\":[\"\"dragon\"\",\"\"sunshine\"\"]}\"\n";
    d.write("reg.csv", reg.as_bytes());
    let mixed = concat!(
        "id,cred\n",
        "1,\"{\"\"name\"\":\"\"API_KEY\"\",\"\"value\"\":\"\"Zk3p9Qw2Lm8Rt5Yx\"\",\"\"password\"\":[\"\"v1abc\"\",\"\"v2abc\"\"]}\"\n",
        "2,\"{\"\"name\"\":\"\"API_KEY\"\",\"\"value\"\":\"\"Zk3p9Qw2Lm8Rt5Yx\"\",\"\"password\"\":\"\"short\"\"}\"\n",
        "3,\"{\"\"name\"\":\"\"API_KEY\"\",\"\"value\"\":\"\"Zk3p9Qw2Lm8Rt5Yx\"\",\"\"credentials\"\":[{\"\"k\"\":\"\"deepvalue\"\"}]}\"\n",
        "4,\"{\"\"name\"\":\"\"API_KEY\"\",\"\"value\"\":\"\"Zk3p9Qw2Lm8Rt5Yx\"\",\"\"client_secret\"\":\"\"a\\\"\"quoted\\\"\"b\"\"}\"\n",
        "5,\"{\"\"name\"\":\"\"API_KEY\"\",\"\"value\"\":\"\"Zk3p9Qw2Lm8Rt5Yx\"\",\"\"session\"\":\"\"abc\"\",\"\"otp\"\":123,\"\"pin\"\":4821}\"\n",
        "6,\"{\"\"name\"\":\"\"API_KEY\"\",\"\"value\"\":\"\"Zk3p9Qw2Lm8Rt5Yx\"\",\"\"tokens\"\":{\"\"refresh\"\":\"\"rtok\"\"}}\"\n",
        "7,\"{\"\"name\"\":\"\"ClientSecret\"\",\"\"value\"\":\"\"Zk3p9Qw2Lm8Rt5Yx\"\",\"\"password\"\":\"\"p2\"\"}\"\n",
    );
    d.write("mixed.csv", mixed.as_bytes());

    let out = d.run(true, &["--agent", "-b", "-c", "cat reg.csv"]);
    let o = stdout(&out);
    assert!(out.status.success(), "{}", stderr(&out));
    for s in ["letmein", "dragon", "sunshine"] {
        assert!(!o.contains(s), "reg.csv leaked {s}: {o}");
    }

    for det in [false, true] {
        let mut args = vec!["--agent"];
        if det {
            args.push("--deterministic");
        }
        args.extend(["-c", "cat(\"mixed.csv\")"]);
        let out = d.run(true, &args);
        let o = stdout(&out);
        assert!(out.status.success(), "{}", stderr(&out));
        for s in [
            "Zk3p9Qw2",
            "v1abc",
            "v2abc",
            "short",
            "deepvalue",
            "quoted",
            "abc",
            "123",
            "4821",
            "rtok",
            "p2",
        ] {
            assert!(!o.contains(s), "mixed.csv (det={det}) leaked {s}: {o}");
        }
    }

    // `to_csv` of nested records with mixed short/number/array fields.
    let expr = r#"to_csv([{user: "bob", cred: {password: "letmein", old_passwords: ["dragon", "sunshine"], session: "abc", pin: 4821}}])"#;
    let out = d.run(true, &["--agent", "-c", expr]);
    let o = stdout(&out);
    assert!(out.status.success(), "{}", stderr(&out));
    for s in ["letmein", "dragon", "sunshine", "abc", "4821"] {
        assert!(!o.contains(s), "to_csv leaked {s}: {o}");
    }
    // Pin is quoted as valid JSON string `""[REDACTED]""`, not bare `[REDACTED]`.
    assert!(
        o.contains("\"\"pin\"\":\"\"[REDACTED]\"\""),
        "pin should stay valid JSON string: {o}"
    );

    // MCP stdio `cat` carrier.
    let req = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "ironshell", "arguments": {"name": "cat", "args": ["reg.csv"]}}
    });
    let mo = d.mcp(&req);
    assert!(mo.contains("result"), "{mo}");
    for s in ["letmein", "dragon", "sunshine"] {
        assert!(!mo.contains(s), "mcp cat leaked {s}: {mo}");
    }

    // Array bracket preservation (`fidan` bug: `[24893` must keep its `[`).
    let arr = r#"{"tokenizer": [24893, "bert-base-uncased"], "count": 5}"#;
    let red = redact_str(arr);
    assert!(
        red.contains(r#""tokenizer": ["[REDACTED]", "[REDACTED]"]"#),
        "array brackets must be preserved: {red}"
    );
}

// ── S-H2: JSON text redaction (non-adjacent pairs, arrays, escapes) ──────

#[test]
fn sh2_json_text_and_escaped_values_hide_secrets() {
    let d = Dirs::new("sh2");
    let appsettings = format!(
        "[\n  {{\n    \"name\": \"DB_PASSWORD\",\n    \"slotSetting\": false,\n    \"value\": \"{SECRET}\"\n  }},\n  {{\n    \"name\": \"STRIPE_API_KEY\",\n    \"slotSetting\": false,\n    \"value\": \"{SECRET2}\"\n  }}\n]\n"
    );
    d.write("appsettings.json", appsettings.as_bytes());
    let out = d.run(true, &["--agent", "-b", "-c", "cat appsettings.json"]);
    let o = stdout(&out);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(!o.contains(SECRET) && !o.contains(SECRET2), "{o}");
    assert!(o.contains("\"slotSetting\": false"), "{o}");

    let jsonl = format!(
        "{{\"ts\":2,\"backup_passwords\":[\"dragon\",\"sunshine\"]}}\n\
         {{\"ts\":3,\"env\":[{{\"name\":\"DB_PASSWORD\",\"valueFrom\":null,\"value\":\"{SECRET}\"}}]}}\n"
    );
    d.write("log.jsonl", jsonl.as_bytes());
    let out = d.run(true, &["--agent", "-b", "-c", "cat log.jsonl"]);
    let o = stdout(&out);
    assert!(out.status.success(), "{}", stderr(&out));
    for s in ["dragon", "sunshine", SECRET] {
        assert!(!o.contains(s), "log.jsonl leaked {s}: {o}");
    }

    let many = concat!(
        "{\"password\": [\"hunter2\"]}\n",
        "{\"password\": \"pass\\tword\"}\n",
        "{\"password\": \"pass\\nword\"}\n",
        "{\"password\": \"abc\\\\def\"}\n",
        "{\"client_secret\": \"a\\\"quoted\\\"b\"}\n",
        "PASSWORD=hun\\ter\n",
        "password: \"hun\\\\ter\"\n",
    );
    d.write("many.txt", many.as_bytes());
    let out = d.run(true, &["--agent", "-b", "-c", "cat many.txt"]);
    let o = stdout(&out);
    assert!(out.status.success(), "{}", stderr(&out));
    for s in [
        "hunter2",
        "pass\\tword",
        "pass\\nword",
        "abc\\\\def",
        "quoted",
        "hun\\ter",
        "hun\\\\ter",
    ] {
        assert!(!o.contains(s), "many.txt leaked {s}: {o}");
    }

    // `to_csv` sorted keys put `type` between `name` and `value`.
    let out = d.run(
        true,
        &[
            "--agent",
            "-c",
            r#"to_csv([{env: {name: "DB_PASSWORD", type: "string", value: "letmein"}}])"#,
        ],
    );
    let o = stdout(&out);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(!o.contains("letmein"), "to_csv nv-extra leaked: {o}");

    // Loose JSON with non-adjacent name/value and NaN.
    let loose =
        r#"{"name": "API_KEY", "type": "string", "value": "Zk3p9Qw2Lm8Rt5Yx", "score": NaN}"#;
    let red = redact_str(loose);
    assert!(!red.contains("Zk3p9Qw2"), "{red}");
    assert!(red.contains("NaN"), "{red}");
}

// ── S-M1: GNU file-list prefixes, nested tar directives, trailing --null ─

#[test]
fn sm1_gnu_file_list_abbreviations_nested_lists_and_trailing_null_deny() {
    let d = Dirs::new("sm1");
    d.write("kk.der", KEY.as_bytes());
    d.write("a.txt", b"hello\n");
    d.write("list.txt", b"kk.der\n");
    d.write("list0.txt", b"kk.der\0");
    d.write("ok.txt", b"a.txt\n");
    d.write("ok0.txt", b"a.txt\0");
    d.write("lnest.txt", b"--files-from=list.txt\n");
    d.write("lnest_pref.txt", b"--files=list.txt\n");
    d.write("lnest_two.txt", b"--files-from\nlist.txt\n");
    d.write("lnest_t.txt", b"-T list.txt\n");
    d.write("lnest_add.txt", b"--add-file=kk.der\n");
    d.write("sub/k2.der", KEY.as_bytes());
    d.write("lnest_dir.txt", b"-C sub\nk2.der\n");

    let mut refused: Vec<&str> = Vec::new();
    if have(&d, "tar") {
        refused.extend([
            "tar cf - --files=list.txt",
            "tar cf - --files-f list.txt",
            "tar -cf - -T lnest.txt",
            "tar -cf - -T lnest_pref.txt",
            "tar -cf - -T lnest_two.txt",
            "tar -cf - -T lnest_t.txt",
            "tar -cf - -T lnest_add.txt",
            "tar -cf - -T lnest_dir.txt",
            "tar -c -f - --files-from=list.txt --null",
            "tar -c -f - --null --files=list0.txt",
        ]);
    }
    if have(&d, "env") && have(&d, "sort") {
        refused.extend([
            "env sort --files0=list0.txt",
            "env sort --files0-f=list0.txt",
            "sort --files0=list0.txt",
        ]);
    }
    if have(&d, "env") && have(&d, "wc") {
        refused.push("env wc --files0=list0.txt");
    }
    if have(&d, "env") && have(&d, "du") {
        refused.push("env du --files0 list0.txt");
    }
    if have(&d, "env") && have(&d, "xargs") && have(&d, "od") {
        refused.extend([
            "env xargs --arg=list.txt od -c",
            "env xargs --arg-f=list.txt od -c",
            "xargs --arg=list.txt od -c",
        ]);
    }

    for script in &refused {
        let out = d.run(true, &["--agent", "-b", "-c", script]);
        assert_eq!(
            error_code(&out),
            "E_POLICY_DENY",
            "{script}: rc={:?} err={}",
            out.status.code(),
            stderr(&out)
        );
        let exp = d.run(true, &["--agent", "--explain", "-b", "-c", script]);
        let combined = format!("{}{}", stdout(&exp), stderr(&exp));
        assert!(
            combined.contains("\"decision\":\"deny\"") || combined.contains("\"deny\""),
            "--explain {script}: {combined}"
        );
    }

    // Benign lists still ask for approval (non-vacuity).
    if have(&d, "tar") {
        let out = d.run(true, &["--agent", "-b", "-c", "tar cf - --files=ok.txt"]);
        assert_eq!(error_code(&out), "E_NEEDS_APPROVAL", "{}", stderr(&out));
    }
    if have(&d, "env") && have(&d, "xargs") && have(&d, "od") {
        let out = d.run(
            true,
            &["--agent", "-b", "-c", "env xargs --arg=ok.txt od -c"],
        );
        assert_eq!(error_code(&out), "E_NEEDS_APPROVAL", "{}", stderr(&out));
    }
}

// ── S-L3, S-L4, S-L6: clean LOWs ─────────────────────────────────────────

#[test]
fn sl3_systemd_less_is_refused() {
    let d = Dirs::new("sl3");
    let out = d.run(
        true,
        &["--agent", "-c", r#"set_env("SYSTEMD_LESS", "FRX")"#],
    );
    assert_eq!(error_code(&out), "E_POLICY_DENY", "{}", stderr(&out));
}

/// Build a minimal valid zip archive whose single entry declares compression
/// method `method` (e.g. 12 = BZIP2, 14 = LZMA) in both local and central
/// headers.
fn zip_with_method(method: u16) -> Vec<u8> {
    let name = b"hello.txt";
    let payload = b"not-deflated-data";
    let mut out = Vec::new();
    // Local file header
    out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&method.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // mod time
    out.extend_from_slice(&0u16.to_le_bytes()); // mod date
    out.extend_from_slice(&0u32.to_le_bytes()); // crc32
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes()); // compressed size
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes()); // uncompressed size
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra len
    out.extend_from_slice(name);
    out.extend_from_slice(payload);
    let cd_offset = out.len() as u32;
    // Central directory header
    out.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes()); // version made by
    out.extend_from_slice(&20u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&method.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra
    out.extend_from_slice(&0u16.to_le_bytes()); // comment
    out.extend_from_slice(&0u16.to_le_bytes()); // disk
    out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
    out.extend_from_slice(&0u32.to_le_bytes()); // external attrs
    out.extend_from_slice(&0u32.to_le_bytes()); // local header offset
    out.extend_from_slice(name);
    let cd_size = (out.len() as u32) - cd_offset;
    // End of central directory
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn sl4_unsupported_zip_method_gives_honest_hints() {
    let d = Dirs::new("sl4");
    for (fname, method) in [("bz2.zip", 12u16), ("lzma.zip", 14u16)] {
        d.write(fname, &zip_with_method(method));
        let out = d.run(true, &["--agent", "-c", &format!("cat(\"{fname}\")")]);
        assert_eq!(
            error_code(&out),
            "E_POLICY_DENY",
            "{fname}: {}",
            stderr(&out)
        );
        let err = stderr(&out);
        assert!(
            !err.contains("extract it with zip_extract"),
            "{fname} should not suggest zip_extract: {err}"
        );
        assert!(
            err.contains("stored and deflated"),
            "{fname} hint should explain zip_extract limit: {err}"
        );

        let out = d.run(
            true,
            &[
                "--agent",
                "-c",
                &format!("zip_extract(\"{fname}\", \"out\")"),
            ],
        );
        assert_eq!(
            error_code(&out),
            "E_TOOL_FAILED",
            "{fname}: {}",
            stderr(&out)
        );
        let err = stderr(&out);
        assert!(
            !err.contains("damaged or truncated"),
            "{fname} zip_extract hint must not say damaged or truncated: {err}"
        );
        assert!(
            err.contains("stored and deflated"),
            "{fname} zip_extract hint should explain method limit: {err}"
        );
    }
}

#[test]
fn sl6_test_dev_stdout_allowed_in_agent_mode() {
    let d = Dirs::new("sl6");
    for script in [
        "test -e /dev/stdout && echo yes",
        "[ -e /dev/stderr ] && echo yes",
        "test -e /dev/fd/1 && echo yes",
    ] {
        let out = d.run(true, &["--agent", "-b", "-c", script]);
        assert!(
            out.status.success(),
            "{script}: rc={:?} err={}",
            out.status.code(),
            stderr(&out)
        );
        assert_eq!(stdout(&out).trim(), "yes", "{script}");
    }
}
