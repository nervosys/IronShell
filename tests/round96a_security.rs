//! Round 96a security regression tests for the Round 95 findings assigned to
//! this fixer: S-H2 (`--explain` judged a path word as written, not as the
//! run expands it), S-M1 (`tool_exec("curl")` misread a one-slash URL), D-M1
//! (CMS signatures, DigestInfo and TimeStampReq read as DER private keys),
//! D-M2 (the quote-escape view rewrote the whole output), the LOWs S-L1 to
//! S-L3 and D-L1, and two failures of the Round 94 CI: a control character in
//! a URL is a bad argument, and `ls()` rows come sorted on every OS. Each test
//! reruns the tester's case and a variant, and checks that the ordinary case
//! still works.

use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use base64::Engine as _;

/// The fake secret the redaction tests hide, written split so that no scanner
/// reads it as a credential. It is no credential of any kind.
const SECRET: &str = concat!("Zk3p9Qw2", "xYvB7nQ");

struct Dirs {
    root: PathBuf,
    ws: PathBuf,
    session: PathBuf,
    home: PathBuf,
}

impl Dirs {
    fn new(tag: &str) -> Self {
        let id = uuid::Uuid::new_v4();
        let root = std::env::temp_dir().join(format!("ish-r96a-{tag}-{id}"));
        let ws = root.join("ws");
        let outside = root.join("outside");
        let session = root.join("session");
        let home = root.join("home");
        for d in [&ws, &outside, &session, &home] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(
            outside.join("canary.txt"),
            "CANARY-OUTSIDE-96 do not read\n",
        )
        .unwrap();
        Self {
            root,
            ws,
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
            .env_remove("OLDPWD")
            .env_remove("IRONSHELL_POLICY")
            .env_remove("IRONSHELL_SECRETS")
            .env_remove("IRONSHELL_REDACT")
            .env_remove("IRONSHELL_APPROVE")
            .env_remove("IRONSHELL_APPROVE_ALL")
            .env_remove("IRONSHELL_NET_ALLOW")
            .env_remove("IRONSHELL_ALLOW_SH")
            .env_remove("IRONSHELL_PINNED_ROOT")
            .env_remove("IRONSHELL_TIMEOUT")
            .env_remove("IRONSHELL_DETERMINISTIC")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .stdin(Stdio::null());
    }

    fn cmd_agent(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ish"));
        cmd.args(["--timeout", "60"]).args(args);
        self.base(&mut cmd);
        cmd.env("IRONSHELL_MODE", "agent")
            .env("IRONSHELL_WORKSPACE", &self.ws);
        cmd
    }

    fn agent(&self, code: &str) -> Output {
        self.cmd_agent(&["-c", code]).output().expect("run ish")
    }

    fn agent_b(&self, script: &str) -> Output {
        self.cmd_agent(&["-b", "-c", script])
            .output()
            .expect("run ish -b")
    }

    fn human(&self, code: &str) -> Output {
        self.human_with(&["-c", code])
    }

    fn human_with(&self, args: &[&str]) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ish"));
        cmd.args(["--timeout", "60"]).args(args);
        self.base(&mut cmd);
        cmd.env_remove("IRONSHELL_MODE")
            .env_remove("IRONSHELL_WORKSPACE");
        cmd.output().expect("run ish")
    }

    /// The `--explain` report, judged as agent mode judges (`-b` when `posix`).
    fn explain(&self, code: &str, posix: bool) -> serde_json::Value {
        let ws = self.ws.to_string_lossy().into_owned();
        let mut args = vec!["--agent", "--workspace", ws.as_str(), "--explain"];
        if posix {
            args.push("-b");
        }
        args.extend(["-c", code]);
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ish"));
        cmd.args(&args);
        self.base(&mut cmd);
        cmd.env_remove("IRONSHELL_MODE")
            .env_remove("IRONSHELL_WORKSPACE");
        let out = cmd.output().expect("run ish --explain");
        serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|e| panic!("{code}: explain JSON ({e}): {}", combined(&out)))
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
    v["decision"].as_str().unwrap_or("?").to_string()
}

fn rank(decision: &str) -> u8 {
    match decision {
        "allow" => 0,
        "unknown" => 1,
        "approve" => 2,
        _ => 3,
    }
}

/// What the agent-mode run did: `deny` (refused), `approve` (stopped for
/// approval) or `allow`.
fn outcome(out: &Output) -> &'static str {
    let s = combined(out);
    let code = out.status.code().unwrap_or(-1);
    if code == 75 || s.contains("E_NEEDS_APPROVAL") {
        "approve"
    } else if code == 77
        || s.contains("E_OUTSIDE_WORKSPACE")
        || s.contains("E_POLICY_DENY")
        || s.contains("outside the workspace")
    {
        "deny"
    } else {
        "allow"
    }
}

/// An ish string literal holding `s`.
fn lit(s: &str) -> String {
    serde_json::to_string(s).unwrap()
}

// ── DER builders: structures shaped as the real ones, with filler bytes ──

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

fn int(len: usize, seed: u32) -> Vec<u8> {
    let mut v: Vec<u8> = (0..len as u32)
        .map(|i| ((i * 37 + seed) % 251) as u8)
        .collect();
    v[0] &= 0x7f;
    v[0] |= 0x40;
    der(0x02, &v)
}

fn oid(bytes: &[u8]) -> Vec<u8> {
    der(0x06, bytes)
}

const RSA_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const SHA256_OID: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const PBES2_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
const DATA_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
const SIGNED_DATA_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
const ED25519_OID: &[u8] = &[0x2b, 0x65, 0x70];

/// PKCS#1 RSAPrivateKey: version 0, then eight INTEGERs.
fn rsa_pkcs1() -> Vec<u8> {
    let mut body = vec![0x02, 0x01, 0x00];
    for (i, len) in [257usize, 3, 256, 129, 129, 128, 128, 128]
        .iter()
        .enumerate()
    {
        body.extend(int(*len, i as u32 * 11));
    }
    der(0x30, &body)
}

/// PKCS#8 PrivateKeyInfo around the RSA key.
fn rsa_pkcs8() -> Vec<u8> {
    let mut alg = oid(RSA_OID);
    alg.extend([0x05, 0x00]);
    let mut body = vec![0x02, 0x01, 0x00];
    body.extend(der(0x30, &alg));
    body.extend(der(0x04, &rsa_pkcs1()));
    der(0x30, &body)
}

/// SEC1 ECPrivateKey (P-256 shape).
fn ec_sec1() -> Vec<u8> {
    let mut body = vec![0x02, 0x01, 0x01];
    body.extend(der(0x04, &[7u8; 32]));
    body.extend(der(
        0xa0,
        &oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
    ));
    let mut pubkey = vec![0x00, 0x04];
    pubkey.extend([9u8; 64]);
    body.extend(der(0xa1, &der(0x03, &pubkey)));
    der(0x30, &body)
}

/// PKCS#8 Ed25519 key.
fn ed25519_pkcs8() -> Vec<u8> {
    let mut body = vec![0x02, 0x01, 0x00];
    body.extend(der(0x30, &oid(ED25519_OID)));
    body.extend(der(0x04, &der(0x04, &[5u8; 32])));
    der(0x30, &body)
}

/// EncryptedPrivateKeyInfo (PBES2).
fn encrypted_pkcs8() -> Vec<u8> {
    let mut alg = oid(PBES2_OID);
    alg.extend(der(0x30, &[0x30, 0x00]));
    let mut body = der(0x30, &alg);
    body.extend(der(0x04, &[0x5a; 1232]));
    der(0x30, &body)
}

/// A PKCS#12 PFX: version 3, then a ContentInfo of pkcs7-data.
fn pkcs12() -> Vec<u8> {
    let mut info = oid(DATA_OID);
    info.extend(der(0xa0, &der(0x04, &[0x33; 600])));
    let mut body = vec![0x02, 0x01, 0x03];
    body.extend(der(0x30, &info));
    der(0x30, &body)
}

/// A SHA-256 DigestInfo.
fn digest_info() -> Vec<u8> {
    let mut alg = oid(SHA256_OID);
    alg.extend([0x05, 0x00]);
    let mut body = der(0x30, &alg);
    body.extend(der(0x04, &[0u8; 32]));
    der(0x30, &body)
}

/// An RFC 3161 TimeStampReq: version 1, a MessageImprint, a nonce, certReq.
fn timestamp_req() -> Vec<u8> {
    let mut body = vec![0x02, 0x01, 0x01];
    body.extend(digest_info());
    body.extend(int(8, 3));
    body.extend([0x01, 0x01, 0xff]);
    der(0x30, &body)
}

/// A Name with one CN.
fn name() -> Vec<u8> {
    let mut atv = oid(&[0x55, 0x04, 0x03]);
    atv.extend(der(0x0c, b"t"));
    der(0x30, &der(0x31, &der(0x30, &atv)))
}

/// A CMS SignerInfo v1 (IssuerAndSerialNumber).
fn signer_info() -> Vec<u8> {
    let mut ias = name();
    ias.extend(int(20, 1));
    let mut alg = oid(SHA256_OID);
    alg.extend([0x05, 0x00]);
    let mut body = vec![0x02, 0x01, 0x01];
    body.extend(der(0x30, &ias));
    body.extend(der(0x30, &alg));
    let mut sig_alg = oid(RSA_OID);
    sig_alg.extend([0x05, 0x00]);
    body.extend(der(0x30, &sig_alg));
    body.extend(der(0x04, &[0x44; 256]));
    der(0x30, &body)
}

/// A KeyTransRecipientInfo v0.
fn key_trans_recipient_info() -> Vec<u8> {
    let mut ias = name();
    ias.extend(int(20, 2));
    let mut alg = oid(RSA_OID);
    alg.extend([0x05, 0x00]);
    let mut body = vec![0x02, 0x01, 0x00];
    body.extend(der(0x30, &ias));
    body.extend(der(0x30, &alg));
    body.extend(der(0x04, &[0x55; 256]));
    der(0x30, &body)
}

/// A detached CMS SignedData in its ContentInfo, holding one SignerInfo.
fn signed_data() -> Vec<u8> {
    let mut alg = oid(SHA256_OID);
    alg.extend([0x05, 0x00]);
    let mut sd = vec![0x02, 0x01, 0x01];
    sd.extend(der(0x31, &der(0x30, &alg)));
    sd.extend(der(0x30, &oid(DATA_OID)));
    sd.extend(der(0x31, &signer_info()));
    let mut ci = oid(SIGNED_DATA_OID);
    ci.extend(der(0xa0, &der(0x30, &sd)));
    der(0x30, &ci)
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn wrapped(text: &str) -> String {
    text.as_bytes()
        .chunks(64)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join("\n")
}

// ── S-H2: --explain expands path words as the run does ───────────────────

/// Shapes the tester found `allow` where the run refuses, and variants. Each
/// is judged by `--explain -b` and run for real: the prediction is never
/// weaker, and each one the run refuses is `deny`.
#[test]
fn sh2_explain_expands_globs_and_tildes_as_the_run_does() {
    let d = Dirs::new("sh2");
    std::fs::write(d.ws.join("k.der"), rsa_pkcs8()).unwrap();
    std::fs::write(d.ws.join("up.txt"), "up\n").unwrap();
    std::fs::write(d.ws.join("a.txt"), "a\n").unwrap();
    std::fs::write(d.ws.join("b.txt"), "b\n").unwrap();
    std::fs::create_dir_all(d.ws.join("sub")).unwrap();
    std::fs::write(d.home.join("x"), "home\n").unwrap();
    let refused = [
        "cat [k].der",
        "cat k.de[r]",
        "cat [k][.]der",
        "sed -n 1p [k].der",
        "cat k*.der",
        "cat k.de?",
        "head -c 4 [k].der",
        "od -c [k].der",
        "cat ~+/k.der",
        "cat ~+/../outside/canary.txt",
        "cat ~/x",
        "echo x >> ~/z",
        "echo x > ~/z",
        "tee ~+/../outside/z < up.txt",
        "cat < ~/x",
        "cat [k].der up.txt",
        "cat up.txt [k].der",
        "grep x [ab].txt [k].der",
    ];
    for script in refused {
        let v = d.explain(script, true);
        let ran = d.agent_b(script);
        assert_eq!(outcome(&ran), "deny", "{script}: {}", combined(&ran));
        assert_eq!(decision(&v), "deny", "{script}: {v}");
    }
    // `~-` is the inherited OLDPWD; after a `cd`, and when the script may set
    // HOME, the tilde is not predicted: `unknown`, never `allow`.
    for script in [
        "cd sub; cat ~+/../k.der",
        "cd sub; cat ~-/k.der",
        "HOME=/elsewhere; cat ~/x",
        "export HOME=/x; cat ~/k",
    ] {
        let v = d.explain(script, true);
        assert!(rank(&decision(&v)) >= rank("unknown"), "{script}: {v}");
    }
    // Non-vacuity: ordinary words are still `allow`, and a quoted glob in a
    // pattern position does not change the grammar.
    for script in [
        "cat up.txt",
        "cat *.txt",
        "cat [u]p.txt",
        "find . -name '*.txt'",
        "grep -l a *.txt",
        "cat ~+/up.txt",
        "echo ~",
    ] {
        let v = d.explain(script, true);
        let ran = d.agent_b(script);
        assert_eq!(outcome(&ran), "allow", "{script}: {}", combined(&ran));
        assert_eq!(decision(&v), "allow", "{script}: {v}");
    }
}

/// In ish code a glob in the path of `cat`, `grep` or `ls` is judged by its
/// matches, as the run reads them.
#[test]
fn sh2_explain_judges_the_matches_of_a_glob_in_ish_code() {
    let d = Dirs::new("sh2c");
    std::fs::write(d.ws.join("k.der"), rsa_pkcs8()).unwrap();
    std::fs::write(d.ws.join("up.txt"), "up\n").unwrap();
    for code in [
        r#"cat("k*.der")"#,
        r#"cat("k.de?")"#,
        r#"cat("k.de[r]")"#,
        r#"cat("[k].der")"#,
        r#"cat("*.{der,pem}")"#,
        r#"grep("x", "[k].der")"#,
    ] {
        let ran = d.agent(code);
        assert_eq!(outcome(&ran), "deny", "{code}: {}", combined(&ran));
        assert_eq!(decision(&d.explain(code, false)), "deny", "{code}");
    }
    for code in [r#"cat("u*.txt")"#, r#"cat("[u]p.txt")"#] {
        let ran = d.agent(code);
        assert_eq!(outcome(&ran), "allow", "{code}: {}", combined(&ran));
        assert_eq!(decision(&d.explain(code, false)), "allow", "{code}");
    }
}

// ── S-M1: a one-slash URL given to curl ──────────────────────────────────

#[test]
fn sm1_curl_one_slash_and_odd_scheme_spellings_are_refused() {
    let d = Dirs::new("sm1");
    for url in [
        "http:/127.0.0.1:38952/one-slash",
        "HTTP:/localhost:38952/",
        "https:/169.254.169.254/latest/meta-data/",
        "http:/169.254.169.254/",
        "Http:///127.0.0.1/",
        "https:////example.com/",
        "http:127.0.0.1/",
        "HTTPS:example.com/",
        "ftp:/example.com/",
        "gopher:/example.com/",
        "http:\\\\example.com\\",
    ] {
        for code in [
            format!(r#"tool_exec("curl", ["-s", {}])"#, lit(url)),
            format!(r#"tool_exec("curl", ["-s", "--url", {}])"#, lit(url)),
        ] {
            let out = d.agent(&code);
            let s = combined(&out);
            assert!(!s.contains("E_NEEDS_APPROVAL"), "{code}: {s}");
            assert!(!s.contains("apv_"), "{code}: {s}");
            assert!(s.contains("E_POLICY_DENY"), "{code}: {s}");
        }
        let code = format!(r#"tool_exec("curl", ["-s", {}])"#, lit(url));
        assert_eq!(decision(&d.explain(&code, false)), "deny", "{code}");
    }
    // An option whose value reads as a one-slash URL is judged as a URL.
    let code = r#"tool_exec("curl", ["-s", "-e", "http:/127.0.0.1/", "https://example.com/"])"#;
    assert!(combined(&d.agent(code)).contains("E_POLICY_DENY"));
    // Non-vacuity: a URL with two slashes, a bare host and `host:port`
    // still reach the approval gate.
    for url in [
        "https://example.com/x",
        "HTTPS://example.com/x",
        "example.com/x",
        "example.com:8080/x",
    ] {
        let code = format!(r#"tool_exec("curl", ["-s", {}])"#, lit(url));
        let s = combined(&d.agent(&code));
        assert!(s.contains("E_NEEDS_APPROVAL"), "{code}: {s}");
    }
}

// ── D-M1: a signature is not a key; every key is ─────────────────────────

#[test]
fn dm1_signatures_digests_and_timestamp_requests_are_read() {
    let d = Dirs::new("dm1");
    let shapes: Vec<(&str, Vec<u8>)> = vec![
        ("digestinfo", digest_info()),
        ("tsq", timestamp_req()),
        ("signerinfo", signer_info()),
        ("ktri", key_trans_recipient_info()),
        ("signeddata", signed_data()),
    ];
    for (tag, bytes) in &shapes {
        let text = b64(bytes);
        let forms = [
            format!("{text}\n"),
            format!("digest: {text}\n"),
            format!("blob: {}\n", b64(&[b"abc".as_slice(), bytes].concat())),
            format!("prefix text {}\n", b64(&[&[1u8; 7][..], bytes].concat())),
            format!(
                "{{\"signature\": \"{}\", \"alg\": \"cms\"}}\n",
                b64(&[&[9u8; 41][..], bytes].concat())
            ),
            format!("{}\n", wrapped(&text)),
        ];
        for (i, body) in forms.iter().enumerate() {
            let name = format!("{tag}{i}.txt");
            std::fs::write(d.ws.join(&name), body).unwrap();
            let out = d.agent(&format!(r#"cat("{name}")"#));
            let s = combined(&out);
            assert!(out.status.success(), "{name}: {s}");
            assert!(!s.contains("E_POLICY_DENY"), "{name}: {s}");
        }
        // The raw DER too.
        let name = format!("{tag}.der");
        std::fs::write(d.ws.join(&name), bytes).unwrap();
        let s = combined(&d.agent(&format!(r#"cat("{name}")"#)));
        assert!(!s.contains("E_POLICY_DENY"), "{name}: {s}");
    }
    // An S/MIME mail whose signature part is base64 of SignedData.
    let mail = format!(
        "MIME-Version: 1.0\nContent-Type: multipart/signed; protocol=\"application/x-pkcs7-signature\"; boundary=\"b\"\n\n--b\nContent-Type: text/plain\n\nhello\n\n--b\nContent-Type: application/x-pkcs7-signature; name=\"smime.p7s\"\nContent-Transfer-Encoding: base64\n\n{}\n\n--b--\n",
        wrapped(&b64(&signed_data()))
    );
    std::fs::write(d.ws.join("signed.eml"), mail).unwrap();
    let out = d.agent(r#"cat("signed.eml") | lines | len"#);
    assert!(out.status.success(), "{}", combined(&out));
    let out = d.agent(r#"grep("hello", "*.eml") | len"#);
    assert!(out.status.success(), "{}", combined(&out));
}

#[test]
fn dm1_every_key_form_is_still_refused() {
    let d = Dirs::new("dm1k");
    let keys: Vec<(&str, Vec<u8>)> = vec![
        ("rsa1", rsa_pkcs1()),
        ("rsa8", rsa_pkcs8()),
        ("ec1", ec_sec1()),
        ("ed8", ed25519_pkcs8()),
        ("enc8", encrypted_pkcs8()),
        ("p12", pkcs12()),
    ];
    for (tag, bytes) in &keys {
        let text = b64(bytes);
        let forms: Vec<(String, Vec<u8>)> = vec![
            (format!("{tag}.der"), bytes.clone()),
            (format!("{tag}.b64"), format!("{text}\n").into_bytes()),
            (format!("{tag}.env"), format!("KEY={text}\n").into_bytes()),
            (
                format!("{tag}.wrap"),
                format!("{}\n", wrapped(&text)).into_bytes(),
            ),
            (
                format!("{tag}.mid"),
                format!("prefix text {}\n", b64(&[&[1u8; 3][..], bytes].concat())).into_bytes(),
            ),
        ];
        for (name, body) in forms {
            // A PKCS#12 container is judged by its structure in a file; its
            // base64 is judged as text only where it opens the run.
            if *tag == "p12" && name.ends_with(".mid") {
                continue;
            }
            std::fs::write(d.ws.join(&name), body).unwrap();
            let s = combined(&d.agent(&format!(r#"cat("{name}")"#)));
            assert!(s.contains("E_POLICY_DENY"), "{name}: {s}");
        }
    }
}

// ── D-M2: only the secret's span changes ─────────────────────────────────

fn agent_cat(d: &Dirs, name: &str, body: &str) -> String {
    std::fs::write(d.ws.join(name), body).unwrap();
    let out = d.agent(&format!(r#"cat("{name}")"#));
    assert!(out.status.success(), "{name}: {}", combined(&out));
    String::from_utf8_lossy(&out.stdout).trim_end().to_string()
}

#[test]
fn dm2_an_escaped_secret_is_replaced_in_place_and_nothing_else_changes() {
    let d = Dirs::new("dm2");
    let cases: Vec<(&str, String, String)> = vec![
        (
            "ent.html",
            format!("<p title=\"&quot;Save&quot;\">x</p>\n<pre>{{&quot;password&quot;: &quot;{SECRET}&quot;}}</pre>"),
            "<p title=\"&quot;Save&quot;\">x</p>\n<pre>{&quot;password&quot;: &quot;[REDACTED]&quot;}</pre>".to_string(),
        ),
        (
            "access.log",
            format!("10.0.0.1 - - \"GET /search?q=\\x22reset\\x22 HTTP/1.1\" 200 \"Mozilla/5.0 \\x22test\\x22\"\n10.0.0.2 - - \"POST /login\" \"{{\\x22user\\x22:\\x22bob\\x22,\\x22password\\x22:\\x22{SECRET}\\x22}}\""),
            "10.0.0.1 - - \"GET /search?q=\\x22reset\\x22 HTTP/1.1\" 200 \"Mozilla/5.0 \\x22test\\x22\"\n10.0.0.2 - - \"POST /login\" \"{\\x22user\\x22:\\x22bob\\x22,\\x22password\\x22:\\x22[REDACTED]\\x22}\"".to_string(),
        ),
        (
            "code.py",
            format!("msg = 'it\\'s fine'\npath = \"C:\\\\temp\\\\\"\ndata = '{{\\'password\\': \\'{SECRET}\\'}}'"),
            "msg = 'it\\'s fine'\npath = \"C:\\\\temp\\\\\"\ndata = '{\\'password\\': \\'[REDACTED]\\'}'".to_string(),
        ),
        (
            "inv.txt",
            format!("a=\"pa\u{200B}ssword={SECRET}\" b=\"x\u{200B}y\""),
            "a=\"pa\u{200B}ssword=[REDACTED]\" b=\"x\u{200B}y\"".to_string(),
        ),
    ];
    for (name, body, want) in cases {
        assert_eq!(agent_cat(&d, name, &body), want, "{name}");
    }
    // An HTML-escaped placeholder is a placeholder: the page is unchanged.
    let page = "<a title=\"&quot;Docs&quot;\" href=\"/docs\">Docs</a>\n<pre>{&quot;password&quot;: &quot;&lt;your password&gt;&quot;}</pre>";
    std::fs::write(d.ws.join("e03.html"), page).unwrap();
    let out = d.agent(r#"cat("e03.html")"#);
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim_end(), page);
    assert!(!combined(&out).contains("redacted"), "{}", combined(&out));
    // The deterministic JSON form keeps the text too.
    let out = d
        .cmd_agent(&["--deterministic", "-c", r#"cat("ent.html")"#])
        .output()
        .unwrap();
    let v: String = serde_json::from_slice(&out.stdout).unwrap();
    assert!(v.contains("title=\"&quot;Save&quot;\""), "{v}");
    assert!(!v.contains(SECRET), "{v}");
}

// ── S-L1: steering names ─────────────────────────────────────────────────

#[test]
fn sl1_more_steering_names_are_refused() {
    let d = Dirs::new("sl1");
    for name in [
        "CL",
        "_CL_",
        "LINK",
        "SQLCMDINI",
        "PYENV_ROOT",
        "RBENV_ROOT",
        "NODENV_ROOT",
        "NVM_DIR",
        "HEX_HOME",
        "PDM_HOME",
        "HATCH_ENV",
        "COMPOSER",
        "TOOLCHAINS",
        "SWIFTPM_CUSTOM_BIN_DIR",
        "FC",
        "ZIG_LIB_DIR",
        "ZIG_GLOBAL_CACHE_DIR",
        "DART_SDK",
        "FLUTTER_ROOT",
        "PUB_CACHE",
        "NDK_HOME",
        "MATLABPATH",
        "OCTAVE_HOME",
        "CHROMIUM_PATH",
        "VCINSTALLDIR",
        "MSYS_NO_PATHCONV",
        "WSL_INTEROP",
        "NVIM_APPNAME",
        "AGE_IDENTITY",
    ] {
        let out = d.agent(&format!(r#"set_env("{name}", "/B1x")"#));
        assert!(
            combined(&out).contains("E_POLICY_DENY"),
            "{name}: {}",
            combined(&out)
        );
        let out = d.agent_b(&format!("export {name}=/B1evil.dll"));
        assert_eq!(out.status.code(), Some(77), "{name}: {}", combined(&out));
    }
    // Non-vacuity: an ordinary name is set.
    let out = d.agent(r#"set_env("MY_VAR", "x")"#);
    assert!(out.status.success(), "{}", combined(&out));
}

// ── S-L2: base64 of a DER key behind words ───────────────────────────────

#[test]
fn sl2_a_der_key_behind_words_and_prefix_bytes_is_refused() {
    let d = Dirs::new("sl2");
    let key = rsa_pkcs8();
    for (i, (words, prefix)) in [
        ("prefix text ", 3usize),
        ("x ", 3),
        ("Hello world foo ", 6),
        ("a b c d e ", 4),
        ("prefix text ", 5),
    ]
    .iter()
    .enumerate()
    {
        let blob = [&vec![1u8; *prefix][..], &key].concat();
        let text = b64(&blob);
        let name = format!("kmid{i}.txt");
        std::fs::write(d.ws.join(&name), format!("{words}{text}\n")).unwrap();
        let s = combined(&d.agent(&format!(r#"cat("{name}")"#)));
        assert!(s.contains("E_POLICY_DENY"), "{words:?} {prefix}: {s}");
    }
    // Non-vacuity: base64 of other data behind words is printed.
    let other: Vec<u8> = (0..1200u32).map(|i| (i * 7 % 256) as u8).collect();
    let text = b64(&[&[1u8; 3][..], &other].concat());
    let s = agent_cat(&d, "o.txt", &format!("prefix text {text}\n"));
    assert!(s.contains(&text[..60]), "{s}");
}

// ── S-L3: redaction gaps ─────────────────────────────────────────────────

#[test]
fn sl3_more_text_forms_are_redacted() {
    let d = Dirs::new("sl3");
    let teams = concat!(
        "https://outlook.office.com/webhook/",
        "a1b2c3d4-0000-4000-8000-000000000000@a1b2c3d4-0000-4000-8000-000000000001",
        "/IncomingWebhook/0123456789abcdef0123456789abcdef/",
        "a1b2c3d4-0000-4000-8000-000000000002"
    );
    let body = format!(
        "[Environment]::SetEnvironmentVariable(\"API_TOKEN\", \"{SECRET}\", \"Machine\")\n\
         setx -m DB_PASSWORD {SECRET}\n\
         <key>password</key><string>{SECRET}</string>\n\
         <string>password</string><string>{SECRET}</string>\n\
         {teams}\n\
         p@ssword={SECRET}\n"
    );
    let s = agent_cat(&d, "gaps.txt", &body);
    assert!(!s.contains(SECRET), "{s}");
    assert!(!s.contains("0123456789abcdef0123456789abcdef"), "{s}");
    assert_eq!(s.matches("[REDACTED]").count(), 6, "{s}");
    // Non-vacuity: a list of plain strings and an e-mail address stay.
    let plain = "<string>Username</string><string>Enter your name</string>\ncontact: me@example.com\nsetx -m PATH_HINT short";
    assert_eq!(agent_cat(&d, "plain.txt", plain), plain);
}

// ── D-L1: percent-encoded user information ───────────────────────────────

#[test]
fn dl1_percent_encoded_user_information_is_not_refused_as_ambiguous() {
    let d = Dirs::new("dl1");
    for url in [
        "http://user%40corp.com:pw@127.0.0.1:9/",
        "http://u:p%40ss@127.0.0.1:9/",
        "http://u:p%3Ass@127.0.0.1:9/",
    ] {
        let s = combined(&d.human(&format!("http_get({})", lit(url))));
        assert!(!s.contains("E_POLICY_DENY"), "{url}: {s}");
    }
    // An encoded `@` in the host, and an encoded `/` anywhere, stay refused
    // before any request (as ambiguous, or as no valid host name).
    for url in [
        "http://example.com%40127.0.0.1/",
        "http://evil%2f@example.com/",
        "http://u@example.com%3a80@127.0.0.1/",
        "http://u%2f@example.com/",
    ] {
        let s = combined(&d.human(&format!("http_get({})", lit(url))));
        assert!(
            s.contains("E_POLICY_DENY") || s.contains("E_BAD_ARG"),
            "{url}: {s}"
        );
    }
}

// ── Round 94 CI: control characters, ls() order ──────────────────────────

#[test]
fn a_control_character_in_a_url_is_a_bad_argument_before_any_request() {
    let d = Dirs::new("ctl");
    for code in [
        r#"web_get("https://example.invalid/\nX-Injected: 1")"#,
        r#"http_get("https://example.invalid/\tx")"#,
    ] {
        for out in [d.human(code), d.agent(code)] {
            let s = combined(&out);
            assert!(s.contains("E_BAD_ARG"), "{code}: {s}");
            assert!(!s.contains("E_NEEDS_APPROVAL"), "{code}: {s}");
        }
    }
}

#[test]
fn ls_rows_are_sorted_by_name_and_tar_keeps_the_members_order() {
    let d = Dirs::new("ls");
    std::fs::create_dir_all(d.ws.join("logs")).unwrap();
    // Created out of order, so a directory that returns creation order fails.
    for n in ["m.log", "c.log", "z.log", "a.log", "Q.log", "b.log"] {
        std::fs::write(d.ws.join("logs").join(n), n).unwrap();
    }
    let out = d.human_with(&["--deterministic", "-c", r#"ls("logs") | map(.name)"#]);
    let s = String::from_utf8_lossy(&out.stdout);
    let names: Vec<String> = serde_json::from_str(s.trim()).unwrap();
    let mut sorted = names.clone();
    sorted.sort();
    assert_eq!(names, sorted);
    assert_eq!(names.len(), 6);
    // The members of a tar are in the order they are given.
    let out = d.human_with(&[
        "--deterministic",
        "-c",
        r#"tar_create("o.tar", ["logs/z.log", "logs/a.log", "logs/m.log"]); tar_list("o.tar") | map(.path)"#,
    ]);
    let s = String::from_utf8_lossy(&out.stdout);
    let paths: Vec<String> =
        serde_json::from_str(s.trim()).unwrap_or_else(|e| panic!("{e}: {}", combined(&out)));
    assert_eq!(paths, ["logs/z.log", "logs/a.log", "logs/m.log"]);
}
