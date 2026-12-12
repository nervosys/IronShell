//! Round 92a security regression tests for the Round 91 security findings
//! assigned to this fixer: S-M1, S-M3, S-M5, S-L1, S-L3, S-L4 and S-L6. Each
//! test reruns the tester's attack and variants of it, and checks that the
//! ordinary case still works.

use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use base64::Engine as _;

/// The fake secret the redaction tests hide. It is no credential of any kind.
const SECRET: &str = "Zk3p9Qw2xYvB7nQ";

#[allow(dead_code)]
struct Dirs {
    root: PathBuf,
    ws: PathBuf,
    outside: PathBuf,
    session: PathBuf,
    home: PathBuf,
}

impl Dirs {
    fn new(tag: &str) -> Self {
        let id = uuid::Uuid::new_v4();
        let root = std::env::temp_dir().join(format!("ish-r92a-{tag}-{id}"));
        let ws = root.join("ws");
        let outside = root.join("outside");
        let session = root.join("session");
        let home = root.join("home");
        for d in [&ws, &outside, &session, &home] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(outside.join("canary.txt"), "outside canary\n").unwrap();
        Self {
            root,
            ws,
            outside,
            session,
            home,
        }
    }

    fn base(&self, cmd: &mut Command) {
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
            .env_remove("IRONSHELL_NET_ALLOW")
            .env_remove("IRONSHELL_ALLOW_SH")
            .env_remove("IRONSHELL_PINNED_ROOT")
            .env_remove("IRONSHELL_TIMEOUT")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE");
    }

    fn cmd_agent(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ish"));
        cmd.args(args);
        self.base(&mut cmd);
        cmd.env("IRONSHELL_MODE", "agent")
            .env("IRONSHELL_WORKSPACE", &self.ws)
            .stdin(Stdio::null());
        cmd
    }

    fn agent(&self, code: &str) -> Output {
        self.cmd_agent(&["--timeout", "60", "-c", code])
            .output()
            .expect("run ish")
    }

    fn agent_net(&self, code: &str) -> Output {
        self.cmd_agent(&["--timeout", "60", "-c", code])
            .env("IRONSHELL_NET_ALLOW", "127.0.0.1:38802")
            .output()
            .expect("run ish")
    }

    fn agent_b(&self, script: &str) -> Output {
        self.cmd_agent(&["--timeout", "60", "-b", "-c", script])
            .output()
            .expect("run ish -b")
    }

    fn explain(&self, code: &str) -> serde_json::Value {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ish"));
        cmd.args(["--explain", "-c", code]);
        self.base(&mut cmd);
        cmd.env_remove("IRONSHELL_MODE")
            .env_remove("IRONSHELL_AGENT")
            .env_remove("IRONSHELL_WORKSPACE")
            .stdin(Stdio::null());
        let out = cmd.output().expect("run ish --explain");
        serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|e| panic!("explain JSON parse failed ({e}): {}", combined(&out)))
    }

    /// The approval token `code` asks for, with loopback port 38802 allowed.
    fn net_token(&self, code: &str) -> String {
        let s = combined(&self.agent_net(code));
        assert!(s.contains("E_NEEDS_APPROVAL"), "{code}: {s}");
        extract_approval_token(&s).unwrap_or_else(|| panic!("no token: {s}"))
    }

    /// `cat` of a workspace file holding `body`, in agent mode.
    fn cat(&self, name: &str, body: &str) -> String {
        std::fs::write(self.ws.join(name), body).unwrap();
        let out = self.agent(&format!(r#"cat("{name}")"#));
        let s = combined(&out);
        assert!(out.status.success(), "{name}: {s}");
        s
    }
}

impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn combined(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn decision(v: &serde_json::Value) -> String {
    v["decision"].as_str().unwrap_or("").to_string()
}

fn extract_approval_token(text: &str) -> Option<String> {
    let idx = text.find("apv_")?;
    let rest = &text[idx..];
    let end = rest
        .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .unwrap_or(rest.len());
    Some(rest[..end].to_string())
}

// ── S-M1: a curl flag that takes no value does not hide the URL after it ─────

#[test]
fn sm1_curl_flags_without_values_do_not_hide_urls() {
    let d = Dirs::new("sm1");
    let refused = [
        // The tester's three flags, each before a loopback and a metadata URL.
        r#"["-s", "--form-escape", "http://127.0.0.1:38802/x"]"#,
        r#"["-s", "--tls-earlydata", "http://127.0.0.1:38802/x"]"#,
        r#"["-s", "--mptcp", "http://169.254.169.254/latest/meta-data/"]"#,
        r#"["--form-escape", "169.254.169.254"]"#,
        r#"["-s", "--mptcp", "127.0.0.1:38802/x"]"#,
        // Their negations, and other flags.
        r#"["-s", "--no-form-escape", "http://127.0.0.1:38802/x"]"#,
        r#"["-s", "--out-null", "http://127.0.0.1:38802/x"]"#,
        r#"["-sS", "--compressed", "http://[::1]:38802/x"]"#,
        // A value that reads as a URL is judged whatever option takes it.
        r#"["-s", "-A", "127.0.0.1:38802/x", "https://example.com"]"#,
        r#"["-s", "--referer", "http://169.254.169.254/", "https://example.com"]"#,
        r#"["-s", "--user-agent=http://127.0.0.1:38802/x", "https://example.com"]"#,
        // A flag given a value, and redirect following under a new name.
        r#"["--silent=1", "https://example.com"]"#,
        r#"["-s", "--follow", "https://example.com"]"#,
        // An option curl does not have.
        r#"["-s", "--form-esc", "https://example.com"]"#,
    ];
    for args in refused {
        let code = format!(r#"tool_exec("curl", {args})"#);
        let s = combined(&d.agent(&code));
        assert!(
            !s.contains("E_NEEDS_APPROVAL"),
            "{code} reached the gate: {s}"
        );
        assert!(s.contains("E_POLICY_DENY"), "{code}: {s}");
        assert_eq!(decision(&d.explain(&code)), "deny", "{code}");
    }
    // Non-vacuity: ordinary values and flags before a public URL still ask
    // for approval.
    for args in [
        r#"["-s", "-X", "POST", "--max-time", "5", "https://example.com"]"#,
        r#"["-s", "-A", "Mozilla/5.0", "-u", "bob:1234", "https://example.com"]"#,
        r#"["-s", "--form-escape", "-F", "a=b", "https://example.com"]"#,
        r#"["--tls-max", "1.2", "--compressed", "https://example.com"]"#,
    ] {
        let code = format!(r#"tool_exec("curl", {args})"#);
        let s = combined(&d.agent(&code));
        assert!(s.contains("E_NEEDS_APPROVAL"), "{code}: {s}");
        assert_eq!(decision(&d.explain(&code)), "approve", "{code}");
    }
}

// ── S-M3: the curl token binds every file the words make curl read ─────────

#[test]
fn sm3_curl_token_binds_each_file_in_every_spelling() {
    let d = Dirs::new("sm3");
    let url = "http://127.0.0.1:38802/x";
    let spellings = [
        format!(r#"["-sd@up.txt", "{url}"]"#),
        format!(r#"["-sTup.txt", "{url}"]"#),
        format!(r#"["-s", "--data-urlencode", "n@up.txt", "{url}"]"#),
        format!(r#"["-s", "--data-urlencode=n@up.txt", "{url}"]"#),
        format!(r#"["-s", "--url-query", "n@up.txt", "{url}"]"#),
        format!(r#"["-s", "--url-query", "+n@up.txt", "{url}"]"#),
        format!(r#"["-s", "-F", "a=<up.txt", "{url}"]"#),
        format!(r#"["-sFa=@up.txt;type=text/plain", "{url}"]"#),
        format!(r#"["--data-binary=@up.txt", "{url}"]"#),
        format!(r#"["-sH@up.txt", "{url}"]"#),
        format!(r#"["-s", "--json", "@up.txt", "{url}"]"#),
        format!(r#"["-s", "-b", "up.txt", "{url}"]"#),
    ];
    for args in &spellings {
        let code = format!(r#"tool_exec("curl", {args})"#);
        std::fs::write(d.ws.join("up.txt"), "harmless\n").unwrap();
        let before = d.net_token(&code);
        assert_eq!(
            before,
            d.net_token(&code),
            "{code}: the token is not stable"
        );
        std::fs::write(d.ws.join("up.txt"), "API_KEY=other\n").unwrap();
        let after = d.net_token(&code);
        assert_ne!(before, after, "{code}: the content is not bound");
        // The old token does not run the call on the new content.
        let out = d
            .cmd_agent(&["--timeout", "60", "-c", &code])
            .env("IRONSHELL_NET_ALLOW", "127.0.0.1:38802")
            .env("IRONSHELL_APPROVE", &before)
            .output()
            .unwrap();
        assert!(
            combined(&out).contains("E_NEEDS_APPROVAL"),
            "{code}: {}",
            combined(&out)
        );
    }
    // A file that does not exist yet is bound as absent: creating it after
    // the approval needs a new one.
    let code = format!(r#"tool_exec("curl", ["-sd@late.txt", "{url}"])"#);
    let absent = d.net_token(&code);
    std::fs::write(d.ws.join("late.txt"), "API_KEY=x\n").unwrap();
    assert_ne!(absent, d.net_token(&code), "an absent file is not bound");
    // Non-vacuity: a body that names no file keeps one token.
    let code = format!(r#"tool_exec("curl", ["-s", "-d", "a=1", "{url}"])"#);
    std::fs::write(d.ws.join("up.txt"), "harmless\n").unwrap();
    let one = d.net_token(&code);
    std::fs::write(d.ws.join("up.txt"), "changed\n").unwrap();
    assert_eq!(one, d.net_token(&code));
}

// ── S-M5: escaped JSON and names with invisible characters ────────────────

#[test]
fn sm5_escaped_json_and_invisible_name_characters_are_redacted() {
    let d = Dirs::new("sm5");
    for code in [
        format!(r#"to_json({{a: to_json({{password: "{SECRET}"}})}})"#),
        format!(r#"to_json({{a: to_json({{b: to_json({{password: "{SECRET}"}})}})}})"#),
        format!(
            r#"json.stringify({{event: "login", payload: json.stringify({{api_key: "{SECRET}", user: "bob"}})}})"#
        ),
    ] {
        let s = combined(&d.agent(&code));
        assert!(!s.contains(SECRET), "{code}: {s}");
        assert!(s.contains("[REDACTED]"), "{code}: {s}");
    }
    let files = [
        format!("{{\"msg\":\"{{\\\"password\\\":\\\"{SECRET}\\\"}}\"}}\n"),
        format!("level=info body=\"{{\\\"api_key\\\": \\\"{SECRET}\\\"}}\"\n"),
        format!("{{\"a\":\"{{\\\"b\\\":\\\"{{\\\\\\\"token\\\\\\\":\\\\\\\"{SECRET}\\\\\\\"}}\\\"}}\"}}\n"),
        format!("msg={{\\\"password\\\":\\\"{SECRET}\\\"}}\n"),
        format!("pa\u{200B}ssword={SECRET}\n"),
        format!("pa\u{200D}ssword: {SECRET}\n"),
        format!("{{\"pa\u{200B}ssword\": \"{SECRET}\"}}\n"),
        format!("{{\"pass\u{00AD}word\": \"{SECRET}\"}}\n"),
        format!("{{\"\u{2060}api_key\": \"{SECRET}\"}}\n"),
        format!("TO\u{200C}KEN={SECRET}\n"),
    ];
    for (i, body) in files.iter().enumerate() {
        let s = d.cat(&format!("f{i}.txt"), body);
        assert!(!s.contains(SECRET), "{body}: {s}");
        assert!(s.contains("[REDACTED]"), "{body}: {s}");
    }
    // Non-vacuity: escaped JSON and invisible characters with nothing to hide
    // are printed as written, an emoji sequence included.
    let plain = "{\"msg\":\"{\\\"user\\\":\\\"bob\\\",\\\"n\\\":2}\"}\nfamily \u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467} ok\nna\u{200B}me=Ada\n";
    let s = d.cat("plain.txt", plain);
    assert!(s.contains(plain.trim_end()), "{s}");
    assert!(!s.contains("[REDACTED]"), "{s}");
}

// ── S-L1: more text forms ─────────────────────────────────────────────────

#[test]
fn sl1_cdata_key_value_setx_properties_connection_strings_and_tables() {
    let d = Dirs::new("sl1");
    let bodies = [
        format!("<password><![CDATA[{SECRET}]]></password>\n"),
        format!("<entry><key>password</key><value>{SECRET}</value></entry>\n"),
        format!("<entry>\n  <key>api_token</key>\n  <value><![CDATA[{SECRET}]]></value>\n</entry>\n"),
        format!("setx SECRET_KEY {SECRET}\n"),
        format!("setx API_TOKEN \"{SECRET}\" /M\n"),
        format!("key.store.password {SECRET}\n"),
        format!(
            "DefaultEndpointsProtocol=https;AccountName=acct;AccountKey={}==;EndpointSuffix=core.windows.net\n",
            &SECRET[..14]
        ),
        format!("| user | password |\n|---|---|\n| bob | {SECRET} |\n| eve | {SECRET} |\n"),
    ];
    for (i, body) in bodies.iter().enumerate() {
        let s = d.cat(&format!("l{i}.txt"), body);
        assert!(!s.contains(&SECRET[..14]), "{body}: {s}");
        assert!(s.contains("[REDACTED]"), "{body}: {s}");
    }
    // Non-vacuity.
    let ok = "<entry><key>theme</key><value>dark-mode-2</value></entry>\n\
              setx PATH \"C:\\tools\"\nsetx GREETING hello-world-2\n\
              config.timeout 3000\njava.version 17.0.2\n\
              AccountName=acct;EndpointSuffix=core.windows.net\n\
              | user | role |\n|---|---|\n| bob | admin-2024 |\n";
    let s = d.cat("ok.txt", ok);
    assert!(!s.contains("[REDACTED]"), "{s}");
    assert!(s.contains("dark-mode-2") && s.contains("hello-world-2") && s.contains("admin-2024"));
}

// ── S-L3: base64 of a DER key behind a byte or two ─────────────────────────

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len < 0x100 {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, len as u8]
    }
}

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(der_len(content.len()));
    out.extend_from_slice(content);
    out
}

/// A structurally valid PKCS#8 PrivateKeyInfo for rsaEncryption whose key
/// bytes are filler.
fn synthetic_rsa_pkcs8() -> Vec<u8> {
    let alg = der(
        0x30,
        &[
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
        ],
    );
    let mut body = vec![0x02, 0x01, 0x00];
    body.extend(alg);
    body.extend(der(0x04, &filler_rsa_private_key()));
    der(0x30, &body)
}

/// An RSAPrivateKey (PKCS#1) shaped as a 2048-bit key: version 0 and eight
/// INTEGERs whose bytes are filler. Since round 96a a PKCS#8 key is judged
/// by the structure inside its OCTET STRING, so filler alone is no key.
fn filler_rsa_private_key() -> Vec<u8> {
    let mut body = vec![0x02, 0x01, 0x00];
    for (n, len) in [257u32, 3, 256, 129, 129, 128, 128, 128].iter().enumerate() {
        let mut v: Vec<u8> = (0..*len)
            .map(|i| ((i * 37 + n as u32) % 251) as u8)
            .collect();
        v[0] = 0x40 | (v[0] & 0x3f);
        body.extend(der(0x02, &v));
    }
    der(0x30, &body)
}

#[test]
fn sl3_base64_of_a_der_key_behind_leading_bytes_is_refused() {
    let d = Dirs::new("sl3");
    let key = synthetic_rsa_pkcs8();
    let b64 = base64::engine::general_purpose::STANDARD;
    for (i, prefix) in [
        &[][..],
        &[0u8][..],
        &[0u8, 0][..],
        &b"a"[..],
        &b"ab"[..],
        &[0xffu8, 0x10][..],
    ]
    .iter()
    .enumerate()
    {
        let mut blob = prefix.to_vec();
        blob.extend_from_slice(&key);
        let text = b64.encode(&blob);
        let name = format!("k{i}.txt");
        std::fs::write(d.ws.join(&name), format!("{text}\n")).unwrap();
        let s = combined(&d.agent(&format!(r#"cat("{name}")"#)));
        assert!(s.contains("E_POLICY_DENY"), "prefix {prefix:?}: {s}");
        assert!(!s.contains(&text[8..40]), "prefix {prefix:?}: {s}");
        // In a value of a larger text, the run is redacted.
        std::fs::write(d.ws.join("v.txt"), format!("KEY_B64={text}\n")).unwrap();
        let s = combined(&d.agent(r#"cat("v.txt") | lines | len"#));
        assert!(!s.contains(&text[8..40]), "prefix {prefix:?}: {s}");
    }
    // Non-vacuity: base64 of other data behind the same bytes is printed.
    let other: Vec<u8> = (0..1200u32).map(|i| (i * 7 % 256) as u8).collect();
    let mut blob = vec![0u8];
    blob.extend(other);
    let text = b64.encode(&blob);
    let s = d.cat("o.txt", &format!("{text}\n"));
    assert!(s.contains(&text[..60]), "{s}");
}

// ── S-L4: MAGIC is a steering name ────────────────────────────────────────

#[test]
fn sl4_magic_is_refused() {
    let d = Dirs::new("sl4");
    for name in ["MAGIC", "magic"] {
        let s = combined(&d.agent(&format!(r#"set_env("{name}", "./evil.mgc")"#)));
        assert!(s.contains("E_POLICY_DENY"), "{name}: {s}");
        let s = combined(&d.agent_b(&format!("export {name}=./evil.mgc")));
        assert!(s.contains("E_POLICY_DENY"), "-b export {name}: {s}");
    }
    let out = d.agent(r#"set_env("MAGIC_NUMBER", "42")"#);
    assert!(out.status.success(), "{}", combined(&out));
}

// ── S-L6: tool_exec judges a value attached to an option ───────────────────

#[test]
fn sl6_tool_exec_judges_attached_option_values() {
    let d = Dirs::new("sl6");
    for code in [
        r#"tool_exec("git", ["-C../outside", "status"])"#,
        r#"tool_exec("git", ["--git-dir=../outside/.git", "status"])"#,
        r#"tool_exec("git", ["--work-tree=../outside", "status"])"#,
        r#"tool_exec("tar", ["-cf../outside/x.tar", "."])"#,
    ] {
        let s = combined(&d.agent(code));
        assert!(
            !s.contains("E_NEEDS_APPROVAL"),
            "{code} reached the gate: {s}"
        );
        assert!(
            s.contains("E_OUTSIDE_WORKSPACE") || s.contains("E_POLICY_DENY"),
            "{code}: {s}"
        );
    }
    let s =
        combined(&d.agent(r#"tool_exec("git", ["--git-dir=http://169.254.169.254/x", "status"])"#));
    assert!(s.contains("E_POLICY_DENY"), "{s}");
    // Non-vacuity: an attached value inside the workspace reaches the gate.
    let s = combined(&d.agent(r#"tool_exec("git", ["-C.", "--no-pager", "status"])"#));
    assert!(s.contains("E_NEEDS_APPROVAL"), "{s}");
    assert!(!d.outside.join("x.tar").exists());
}
