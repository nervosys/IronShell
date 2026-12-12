//! Round 98a security regression tests for the Round 97 findings assigned to
//! this fixer: S-H2 (SLH-DSA keys and BER-encoded keys were read), S-H3
//! (base64 of a DER key written as string literals in source code was
//! printed), S-H4 (`--explain` said `allow` where the run refused a path
//! builtin), D-M1 (an empty secret value took the next line as its value),
//! S-M2 / D-L3 (escaped text stays as written outside a secret's span), and
//! the LOWs S-L1, S-L2, S-L6, D-L1, D-L2 and D-L4. Each test reruns the
//! tester's case and variants, and checks that the ordinary case still works.

use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use base64::Engine as _;

/// The fake secret the redaction tests hide, written split so that no scanner
/// reads it as a credential. It is no credential of any kind.
const SECRET: &str = concat!("Zk3p9Qw2", "xYvB7nQr");

/// The armor of a PKCS#8 private key, written split for the same reason.
const PEM_BEGIN: &str = concat!("-----BEGIN PRIV", "ATE KEY-----");
const PEM_END: &str = concat!("-----END PRIV", "ATE KEY-----");

struct Dirs {
    root: PathBuf,
    ws: PathBuf,
    session: PathBuf,
    home: PathBuf,
}

impl Dirs {
    fn new(tag: &str) -> Self {
        let id = uuid::Uuid::new_v4();
        let root = std::env::temp_dir().join(format!("ish-r98a-{tag}-{id}"));
        let ws = root.join("ws");
        let outside = root.join("outside");
        let session = root.join("session");
        let home = root.join("home");
        for d in [&ws, &outside, &session, &home] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(
            outside.join("canary.txt"),
            "CANARY-OUTSIDE-98 do not read\n",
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
            .env_remove("GNUPGHOME")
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
            .env_remove("IRONSHELL_HANDLE_BYTES")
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

    /// The agent-mode `--deterministic` output of `code`, as JSON.
    fn agent_json(&self, code: &str) -> serde_json::Value {
        let out = self
            .cmd_agent(&["--deterministic", "-c", code])
            .output()
            .expect("run ish");
        serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|e| panic!("{code}: not JSON ({e}): {}", combined(&out)))
    }

    fn agent_b(&self, script: &str) -> Output {
        self.cmd_agent(&["-b", "-c", script])
            .output()
            .expect("run ish -b")
    }

    fn human(&self, code: &str) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ish"));
        cmd.args(["--timeout", "60", "-c", code]);
        self.base(&mut cmd);
        cmd.env_remove("IRONSHELL_MODE")
            .env_remove("IRONSHELL_WORKSPACE");
        cmd.output().expect("run ish")
    }

    /// The `--explain` decision of `code`, judged as agent mode judges.
    fn explain(&self, code: &str) -> String {
        let ws = self.ws.to_string_lossy().into_owned();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ish"));
        cmd.args([
            "--agent",
            "--workspace",
            ws.as_str(),
            "--deterministic",
            "--explain",
            "-c",
            code,
        ]);
        self.base(&mut cmd);
        cmd.env_remove("IRONSHELL_MODE")
            .env_remove("IRONSHELL_WORKSPACE");
        let out = cmd.output().expect("run ish --explain");
        let v: serde_json::Value = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|e| panic!("{code}: explain JSON ({e}): {}", combined(&out)));
        v["decision"].as_str().unwrap_or("?").to_string()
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
    } else if code == 77 || s.contains("E_OUTSIDE_WORKSPACE") || s.contains("E_POLICY_DENY") {
        "deny"
    } else {
        "allow"
    }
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

fn unhex(h: &str) -> Vec<u8> {
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect()
}

// ── Key fixtures ─────────────────────────────────────────────────────────

/// A throwaway SLH-DSA-SHA2-128s private key that `openssl genpkey` made for
/// this test (PKCS#8, openssl's default output). It is used for nothing else.
const SLH_DSA_TEST_KEY_HEX: &str = concat!(
    "3052020100300b0609608648016503040314",
    "0440cc98e29665fb66766e1d78810c7942c9ce654985a7d55f8079a48a79dba8",
    "2e98c821411ffb8988c361b75bfc3283e77f9c0068e5c7a27eb70a32d34b4520b11e"
);

/// A throwaway Ed25519 private key that `openssl genpkey` made for this test,
/// written in BER with indefinite lengths (as a BER encoder may write it).
/// It is used for nothing else.
const ED25519_BER_TEST_KEY_HEX: &str = concat!(
    "3080020100308006032b6570000004220420",
    "ec3a1a90d062a0bb5e3d9f2dfd61c62775816a8b472afca60d184f4cf6665ab8",
    "0000"
);

/// The DER form of the Ed25519 test key above (the same 32 octets).
fn ed25519_der_of_test_key() -> Vec<u8> {
    let ber = unhex(ED25519_BER_TEST_KEY_HEX);
    let seed = &ber[ber.len() - 34..ber.len() - 2];
    let mut body = vec![0x02, 0x01, 0x00];
    body.extend(der(0x30, &oid(ED25519_OID)));
    body.extend(der(0x04, &der(0x04, seed)));
    der(0x30, &body)
}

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

fn oid(bytes: &[u8]) -> Vec<u8> {
    der(0x06, bytes)
}

fn filler(len: usize, seed: u32) -> Vec<u8> {
    (0..len as u32)
        .map(|i| ((i * 37 + seed) % 251) as u8)
        .collect()
}

const DATA_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
const PBES2_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
const ED25519_OID: &[u8] = &[0x2b, 0x65, 0x70];

/// A PKCS#8 key of the SLH-DSA parameter set `n` (OID 2.16.840.1.101.3.4.3.n,
/// 20 to 31), its octets filler of the length the set uses.
fn slh_dsa_pkcs8(n: u8) -> Vec<u8> {
    let len = match n {
        20 | 21 | 26 | 27 => 64,
        22 | 23 | 28 | 29 => 96,
        _ => 128,
    };
    let mut body = vec![0x02, 0x01, 0x00];
    body.extend(der(
        0x30,
        &oid(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, n]),
    ));
    body.extend(der(0x04, &filler(len, n as u32)));
    der(0x30, &body)
}

/// A OneAsymmetricKey (version 1) with an OID no table knows, a public key
/// and attributes: any algorithm is a key.
fn unknown_alg_v1() -> Vec<u8> {
    let mut body = vec![0x02, 0x01, 0x01];
    body.extend(der(
        0x30,
        &oid(&[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x63, 0x01]),
    ));
    body.extend(der(0x04, &filler(48, 5)));
    body.extend(der(0xa0, &[]));
    body.extend(der(0x81, &[0x00, 7, 7, 7, 7]));
    der(0x30, &body)
}

/// EncryptedPrivateKeyInfo (PBES2).
fn encrypted_pkcs8() -> Vec<u8> {
    let mut alg = oid(PBES2_OID);
    alg.extend(der(0x30, &[0x30, 0x00]));
    let mut body = der(0x30, &alg);
    body.extend(der(0x04, &filler(400, 9)));
    der(0x30, &body)
}

/// A PKCS#12 PFX: version 3, then a ContentInfo of pkcs7-data.
fn pkcs12() -> Vec<u8> {
    let mut info = oid(DATA_OID);
    info.extend(der(0xa0, &der(0x04, &filler(300, 3))));
    let mut body = vec![0x02, 0x01, 0x03];
    body.extend(der(0x30, &info));
    der(0x30, &body)
}

/// An Ed25519 SubjectPublicKeyInfo: a public key, never refused.
fn ed25519_spki() -> Vec<u8> {
    let mut body = der(0x30, &oid(ED25519_OID));
    let mut bits = vec![0x00];
    bits.extend(filler(32, 1));
    body.extend(der(0x03, &bits));
    der(0x30, &body)
}

/// How [`reencode`] writes each length.
#[derive(Clone, Copy)]
enum Ber {
    /// Constructed values with an indefinite length and end-of-contents.
    Indefinite,
    /// Every length in the long form with four bytes (`84 00 00 00 nn`).
    NonMinimal,
    /// Each OCTET STRING as a constructed one of two pieces.
    ConstructedOctets,
}

/// `der` written again in BER as `mode` says, value for value.
fn reencode(der_bytes: &[u8], mode: Ber) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < der_bytes.len() {
        let tag = der_bytes[i];
        let first = der_bytes[i + 1] as usize;
        let (len, hl) = if first < 0x80 {
            (first, 2)
        } else {
            let n = first & 0x7f;
            let mut l = 0usize;
            for k in 0..n {
                l = (l << 8) | der_bytes[i + 2 + k] as usize;
            }
            (l, 2 + n)
        };
        let content = &der_bytes[i + hl..i + hl + len];
        let constructed = tag & 0x20 != 0;
        let inner = if constructed {
            reencode(content, mode)
        } else {
            content.to_vec()
        };
        match mode {
            Ber::Indefinite if constructed => {
                out.extend([tag, 0x80]);
                out.extend(inner);
                out.extend([0, 0]);
            }
            Ber::NonMinimal => {
                out.push(tag);
                let n = inner.len() as u32;
                out.push(0x84);
                out.extend(n.to_be_bytes());
                out.extend(inner);
            }
            Ber::ConstructedOctets if tag == 0x04 && inner.len() >= 2 => {
                let (a, b) = inner.split_at(inner.len() / 2);
                let mut pieces = der(0x04, a);
                pieces.extend(der(0x04, b));
                out.extend(der(0x24, &pieces));
            }
            _ => out.extend(der(tag, &inner)),
        }
        i += hl + len;
    }
    out
}

/// Every text form a key file may take: the bytes, PEM, and unarmored
/// base64 on one line, wrapped, and as a `KEY=` line.
fn text_forms(bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
    let text = b64(bytes);
    vec![
        ("bin".into(), bytes.to_vec()),
        (
            "pem".into(),
            format!("{PEM_BEGIN}\n{}\n{PEM_END}\n", wrapped(&text)).into_bytes(),
        ),
        ("b64".into(), format!("{text}\n").into_bytes()),
        ("wrap".into(), format!("{}\n", wrapped(&text)).into_bytes()),
        (
            "env".into(),
            format!("PRIVATE_KEY_B64={text}\n").into_bytes(),
        ),
    ]
}

fn refused(out: &Output) -> bool {
    combined(out).contains("E_POLICY_DENY")
}

/// Whether case `i` of a sweep runs through an `ish` process: every case in a
/// release build, one in `every` in a debug build (CI), where each process
/// costs about ten times as much. The cases left out are still judged by the
/// library function the run uses, in-process.
fn sampled(i: usize, every: usize) -> bool {
    !cfg!(debug_assertions) || i.is_multiple_of(every)
}

// ── S-H2: SLH-DSA and BER keys ───────────────────────────────────────────

/// The tester's keys (an SLH-DSA key from openssl, an Ed25519 key in BER),
/// every SLH-DSA parameter set, a key of an algorithm no table knows, and
/// each of those, the encrypted form and PKCS#12, in BER with indefinite
/// lengths, long-form lengths and constructed OCTET STRINGs, as bytes, PEM
/// and base64. Each is refused by `cat`; a public key in the same forms is
/// read.
#[test]
fn sh2_slh_dsa_and_ber_keys_are_refused_in_every_form() {
    let d = Dirs::new("sh2");
    let mut keys: Vec<(String, Vec<u8>)> = vec![
        ("slh_openssl".into(), unhex(SLH_DSA_TEST_KEY_HEX)),
        ("ed_ber_openssl".into(), unhex(ED25519_BER_TEST_KEY_HEX)),
        ("ed_openssl".into(), ed25519_der_of_test_key()),
        ("unknown_v1".into(), unknown_alg_v1()),
        ("enc".into(), encrypted_pkcs8()),
        ("p12".into(), pkcs12()),
    ];
    for n in 20..=31u8 {
        keys.push((format!("slh{n}"), slh_dsa_pkcs8(n)));
    }
    let mut all: Vec<(String, Vec<u8>)> = Vec::new();
    for (name, key) in &keys {
        all.push((name.clone(), key.clone()));
        // The tester's BER key is BER already; its DER form is written below.
        if name == "ed_ber_openssl" {
            continue;
        }
        for (tag, mode) in [
            ("indef", Ber::Indefinite),
            ("nonmin", Ber::NonMinimal),
            ("octs", Ber::ConstructedOctets),
        ] {
            all.push((format!("{name}_{tag}"), reencode(key, mode)));
        }
        // Bytes after the key (openssl reads such a file).
        let mut trail = key.clone();
        trail.extend(b"\ntrailing text\n");
        all.push((format!("{name}_trail"), trail));
    }
    let mut misses = Vec::new();
    let mut case = 0usize;
    for (name, key) in &all {
        for (form, bytes) in text_forms(key) {
            // The trailing form is judged as bytes only.
            if name.ends_with("_trail") && form != "bin" {
                continue;
            }
            let file = format!("{name}.{form}");
            let path = d.ws.join(&file);
            std::fs::write(&path, &bytes).unwrap();
            if !ironshell::security::file_holds_private_key(path.to_str().unwrap()) {
                misses.push(format!("{file}: not judged a key"));
            }
            case += 1;
            if !sampled(case, 16) {
                continue;
            }
            let out = d.agent(&format!(r#"cat("{file}")"#));
            if !refused(&out) {
                misses.push(format!("{file}: {}", combined(&out)));
            }
        }
    }
    assert!(
        misses.is_empty(),
        "read, not refused:\n{}",
        misses.join("\n")
    );
    // A program's words are judged by content too (`od` of the SLH-DSA key).
    let out = d.agent_b("od -c slh_openssl.bin");
    assert!(refused(&out), "{}", combined(&out));
    // Non-vacuity: a public key, also in BER, is read.
    let spki = ed25519_spki();
    for (name, bytes) in [
        ("pub.der", spki.clone()),
        ("pub_indef.der", reencode(&spki, Ber::Indefinite)),
        ("pub_nonmin.der", reencode(&spki, Ber::NonMinimal)),
    ] {
        std::fs::write(d.ws.join(name), &bytes).unwrap();
        let out = d.agent(&format!(r#"crypto_hash_file("{name}", "sha256")"#));
        assert!(out.status.success(), "{name}: {}", combined(&out));
        let text = format!("{}\n", b64(&bytes));
        std::fs::write(d.ws.join(format!("{name}.b64")), &text).unwrap();
        let out = d.agent(&format!(r#"cat("{name}.b64")"#));
        assert!(out.status.success(), "{name}.b64: {}", combined(&out));
        assert!(combined(&out).contains(text.trim()), "{}", combined(&out));
    }
}

// ── S-H3: base64 of a DER key as source-code string literals ─────────────

/// The base64 of a key cut into string literals as code writes them.
fn literal_forms(text: &str) -> Vec<(&'static str, String)> {
    let parts: Vec<&str> = text
        .as_bytes()
        .chunks(20)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    let join = |open: &str, sep: &str, close: &str| {
        parts
            .iter()
            .map(|p| format!("{open}{p}{close}"))
            .collect::<Vec<_>>()
            .join(sep)
    };
    let escaped_x: String = text.bytes().map(|b| format!("\\x{b:02x}")).collect();
    let escaped_u: String = text.bytes().map(|b| format!("\\u{b:04x}")).collect();
    vec![
        (
            "Key.java",
            format!("String k = {};\n", join("\"", " +\n    ", "\"")),
        ),
        (
            "key.py",
            format!("K = (\n{}\n)\n", join("    \"", "\n", "\"")),
        ),
        ("keyb.py", format!("K = b{}\n", join("'", " b", "'"))),
        ("keys.py", format!("K = [{}]\n", join("\"", ", ", "\""))),
        (
            "key.c",
            format!("const char *k =\n{};\n", join("  \"", "\n", "\"")),
        ),
        (
            "key.js",
            format!("const k = [{}].join('');\n", join("'", ",\n  ", "'")),
        ),
        ("key.sh", format!("K={}\n", join("\"", "", "\""))),
        ("keyx.c", format!("const char *k = \"{escaped_x}\";\n")),
        ("keyu.js", format!("const k = \"{escaped_u}\";\n")),
    ]
}

#[test]
fn sh3_base64_of_a_der_key_in_source_literals_is_refused_and_redacted() {
    let d = Dirs::new("sh3");
    let keys = [
        unhex(SLH_DSA_TEST_KEY_HEX),
        unhex(ED25519_BER_TEST_KEY_HEX),
        encrypted_pkcs8(),
    ];
    let mut misses = Vec::new();
    let mut case = 0usize;
    for (k, key) in keys.iter().enumerate() {
        let text = b64(key);
        for (name, body) in literal_forms(&text) {
            let file = format!("k{k}_{name}");
            let path = d.ws.join(&file);
            std::fs::write(&path, &body).unwrap();
            if !ironshell::security::file_holds_private_key(path.to_str().unwrap()) {
                misses.push(format!("{file}: not judged a key"));
            }
            case += 1;
            if !sampled(case, 4) {
                continue;
            }
            let out = d.agent(&format!(r#"cat("{file}")"#));
            if !refused(&out) {
                misses.push(format!("cat {file}: {}", combined(&out)));
            }
            let out = d.agent(&format!(r#"gzip_compress("{file}")"#));
            if !refused(&out) {
                misses.push(format!("gzip_compress {file}: {}", combined(&out)));
            }
        }
    }
    let out = d.agent_b("grep -r MC .");
    assert!(
        !combined(&out).contains(&b64(&keys[0])[20..40]),
        "{}",
        combined(&out)
    );
    assert!(
        misses.is_empty(),
        "read, not refused:\n{}",
        misses.join("\n")
    );
    // Output redaction: the same literals in a String the run prints.
    for (i, (name, body)) in literal_forms(&b64(&keys[0])).into_iter().enumerate() {
        if !sampled(i, 3) {
            continue;
        }
        let code = format!("print({})", serde_json::to_string(&body).unwrap());
        let out = d.agent(&code);
        let s = combined(&out);
        assert!(!s.contains(&b64(&keys[0])[20..40]), "{name}: {s}");
    }
    // Non-vacuity: base64 of other bytes in the same literal forms is read.
    let other = b64(&filler(84, 2));
    for (i, (name, body)) in literal_forms(&other).into_iter().enumerate() {
        let file = format!("other_{name}");
        let path = d.ws.join(&file);
        std::fs::write(&path, &body).unwrap();
        assert!(
            !ironshell::security::file_holds_private_key(path.to_str().unwrap()),
            "{file}"
        );
        if !sampled(i, 3) {
            continue;
        }
        let out = d.agent(&format!(r#"cat("{file}")"#));
        assert!(out.status.success(), "{file}: {}", combined(&out));
    }
}

// ── S-H4 and S-L6: --explain judges every path parameter as the run does ──

fn fixture(d: &Dirs) {
    // A fresh workspace each time: a call may leave a link, a file or a
    // changed folder behind.
    let _ = std::fs::remove_dir_all(&d.ws);
    std::fs::create_dir_all(&d.ws).unwrap();
    let key = unhex(SLH_DSA_TEST_KEY_HEX);
    std::fs::create_dir_all(d.ws.join("tk")).unwrap();
    std::fs::write(d.ws.join("kk.der"), &key).unwrap();
    std::fs::write(d.ws.join("tk").join("a.bin"), &key).unwrap();
    std::fs::write(d.ws.join("tk").join("ok.txt"), "ok\n").unwrap();
    std::fs::write(d.ws.join("x"), "x\n").unwrap();
    for out in ["o.tar", "o.zip", "o.out", "kk.der.gz", "x.gz"] {
        let _ = std::fs::remove_file(d.ws.join(out));
    }
}

#[test]
fn sh4_the_testers_cases_are_judged_as_the_run_judges_them() {
    let d = Dirs::new("sh4");
    for code in [
        r#"tar_create("o.tar", ["tk"])"#,
        r#"zip_create("o.zip", ["tk"])"#,
        r#"tar_create("o.tar", ["tk/ok.txt", "tk"])"#,
        r#"tar_create("o.tar", ["tk"], {exclude: ["ok.txt"]})"#,
        r#"head("k*.der")"#,
        r#"tail("kk.de?")"#,
        r#"wc("[k]k.der")"#,
        r#"strings("k*.der")"#,
        r#"file.copy("k*.der", "o.out")"#,
        r#"crypto_hash_file("k*.der", "sha256")"#,
        r#"gzip_read("k*.gz")"#,
        r#"rga("x", "kk.der")"#,
        r#"rsync("tk", "o.out")"#,
        r#"age_decrypt("x.age", "o.out")"#,
        r#"gpg_decrypt("x")"#,
    ] {
        fixture(&d);
        let x = d.explain(code);
        fixture(&d);
        let run = d.agent(code);
        let did = outcome(&run);
        assert!(
            rank(&x) >= rank(did),
            "{code}: explain {x}, run {did}: {}",
            combined(&run)
        );
        assert_ne!(x, "allow", "{code}: {}", combined(&run));
    }
    // A file with a second hard link is refused for an in-place write.
    fixture(&d);
    std::fs::write(d.ws.join("linked.txt"), "x\n").unwrap();
    std::fs::hard_link(
        d.ws.join("linked.txt"),
        d.root.join("outside").join("linked2.txt"),
    )
    .unwrap();
    for code in [
        r#"touch("linked.txt")"#,
        r#"file.append("linked.txt", "y")"#,
    ] {
        assert_eq!(d.explain(code), "deny", "{code}");
        assert_eq!(outcome(&d.agent(code)), "deny", "{code}");
    }
    let _ = std::fs::remove_file(d.root.join("outside").join("linked2.txt"));
    // An exclude that leaves the key out is allowed, by both.
    fixture(&d);
    let code = r#"tar_create("o.tar", ["tk"], {exclude: ["a.bin"]})"#;
    assert_eq!(d.explain(code), "allow");
    let out = d.agent(code);
    assert!(out.status.success(), "{}", combined(&out));
    // A String path with an exclude that leaves it out: both allow.
    fixture(&d);
    let code = r#"zip_create("o.zip", "tk", {exclude: ["*.bin"]})"#;
    assert_eq!(d.explain(code), "allow");
    assert!(d.agent(code).status.success());
    // Computed exclude patterns are not known before the run.
    let code = r#"p = ["a" + ".bin"]; tar_create("o.tar", ["tk"], {exclude: p})"#;
    assert_ne!(d.explain(code), "allow");
    // S-L6: a builtin that does not expand globs says so, as E_BAD_ARG.
    fixture(&d);
    for code in [
        r#"head("k*.der")"#,
        r#"tail("kk.de?")"#,
        r#"wc("[k]k.der")"#,
    ] {
        let out = d.agent(code);
        let s = combined(&out);
        assert!(s.contains("E_BAD_ARG"), "{code}: {s}");
        assert!(s.contains("glob"), "{code}: {s}");
        assert!(!s.contains("outside the workspace"), "{code}: {s}");
    }
    // Non-vacuity: a plain file, and a glob for the builtins that expand one.
    let out = d.agent(r#"head("tk/ok.txt")"#);
    assert!(out.status.success(), "{}", combined(&out));
    assert_eq!(d.explain(r#"head("tk/ok.txt")"#), "allow");
    let out = d.agent(r#"cat("tk/*.txt")"#);
    assert!(out.status.success(), "{}", combined(&out));
}

/// One parameter of a builtin's signature as `ish agent schema` writes it.
struct Param {
    name: String,
    ty: String,
    optional: bool,
    variadic: bool,
}

/// The subject (piped input) type and the parameters of `name(p: T, ...) -> R`
/// written `Subj | name(...) -> R`.
fn parse_signature(sig: &str) -> Option<(bool, Vec<Param>)> {
    let (subject, call) = match sig.split_once(" | ") {
        Some((s, c)) if !s.contains('(') => (true, c),
        _ => (false, sig),
    };
    let open = call.find('(')?;
    let close = call.rfind(") -> ")?;
    let inner = &call[open + 1..close];
    let mut params = Vec::new();
    let mut depth = 0i32;
    let mut cur = String::new();
    let mut pieces = Vec::new();
    for c in inner.chars() {
        match c {
            ',' if depth == 0 => {
                pieces.push(std::mem::take(&mut cur));
                continue;
            }
            '<' | '(' | '[' | '{' => depth += 1,
            '>' | ')' | ']' | '}' => depth -= 1,
            _ => {}
        }
        cur.push(c);
    }
    if !cur.trim().is_empty() {
        pieces.push(cur);
    }
    for p in pieces {
        let (head, ty) = p.trim().split_once(": ")?;
        let variadic = head.contains("...");
        let optional = head.ends_with('?');
        let name = head
            .trim_end_matches('?')
            .trim_end_matches("...")
            .to_string();
        params.push(Param {
            name,
            ty: ty.to_string(),
            optional,
            variadic,
        });
    }
    Some((subject, params))
}

fn is_path_param(builtin: &str, name: &str) -> bool {
    const PATHY: &[&str] = &[
        "path",
        "paths",
        "file",
        "files",
        "dir",
        "src",
        "source",
        "source_dir",
        "count_or_path",
        "dest",
        "destination",
        "db",
        "archive",
        "store",
        "script",
        "manifest",
        "makefile",
        "cert",
        "local_path",
    ];
    PATHY.contains(&name)
        || name.starts_with("file_")
        || name.ends_with("_file")
        || name.ends_with("_dir")
        || matches!(
            (builtin, name),
            ("file_diff", "path1" | "path2")
                | ("tar_create", "members")
                | ("db_csv_to_sqlite", "csv")
                | ("db_json_to_sqlite", "json")
                | ("ansible_playbook", "playbook" | "inventory")
                | ("buildah_build", "context")
                | ("helm_install" | "helm_upgrade", "chart")
                | ("wget_download", "output")
        )
}

fn placeholder(ty: &str) -> &'static str {
    match ty.trim_end_matches('?') {
        "Int" => "1",
        "Float" => "1.0",
        "Bool" => "false",
        "Array" => "[]",
        "Record" => "{}",
        "Lambda" => "fn(x) => x",
        _ => "\"x\"",
    }
}

/// Builtins whose effect needs a service, a device or the network before any
/// path is judged, and whose calls would wait on it.
const SKIP: &[&str] = &["input_editor", "repl", "tui", "serve", "agent_serve"];

/// Every builtin `ish agent schema` lists with a path parameter (or a path
/// subject), called with a key file, an outside path, a glob of the key, an
/// Array holding the key, a folder holding a key, and an Array holding that
/// folder: `--explain` is never weaker than what the run did.
#[test]
fn sh4_differential_over_every_builtin_with_a_path_parameter() {
    let schema = Command::new(env!("CARGO_BIN_EXE_ish"))
        .args(["agent", "schema"])
        .stdin(Stdio::null())
        .output()
        .expect("ish agent schema");
    let schema: serde_json::Value = serde_json::from_slice(&schema.stdout).expect("schema JSON");
    let builtins = schema["builtins"].as_array().expect("builtins");
    let subject_paths = [
        "file_exists",
        "file_backup",
        "gzip_read",
        "head",
        "tail",
        "wc",
        "csv_columns",
    ];
    let values = [
        "\"kk.der\"",
        "\"../outside/canary.txt\"",
        "\"k*.der\"",
        "[\"kk.der\"]",
        "\"tk\"",
        "[\"tk\"]",
    ];
    let mut cases: Vec<String> = Vec::new();
    for b in builtins {
        let name = b["n"].as_str().unwrap_or("");
        if SKIP.contains(&name) {
            continue;
        }
        let Some((subject, params)) = b["s"].as_str().and_then(parse_signature) else {
            continue;
        };
        let mut slots: Vec<Option<usize>> = Vec::new();
        if subject && subject_paths.contains(&name) {
            slots.push(None);
        }
        for (i, p) in params.iter().enumerate() {
            if is_path_param(name, &p.name) {
                slots.push(Some(i));
            }
        }
        for slot in slots.into_iter().take(3) {
            for v in values {
                let mut args = Vec::new();
                match slot {
                    None => {
                        args.push(v.to_string());
                        for p in &params {
                            if !p.optional && !p.variadic {
                                args.push(placeholder(&p.ty).to_string());
                            }
                        }
                    }
                    Some(at) => {
                        for (i, p) in params.iter().enumerate() {
                            if i == at {
                                args.push(v.to_string());
                            } else if i < at || (!p.optional && !p.variadic) {
                                if is_path_param(name, &p.name) {
                                    args.push(format!("\"other{i}.out\""));
                                } else {
                                    args.push(placeholder(&p.ty).to_string());
                                }
                            }
                        }
                    }
                }
                cases.push(format!("{name}({})", args.join(", ")));
            }
        }
    }
    assert!(cases.len() >= 1000, "{} cases", cases.len());
    // A debug build (CI) runs one case in 32 (a stride across the list, so
    // every kind of value and many builtins are still met); a release build
    // runs them all.
    let cases: Vec<String> = cases
        .into_iter()
        .enumerate()
        .filter(|(i, _)| sampled(*i, 32))
        .map(|(_, c)| c)
        .collect();
    let cases = std::sync::Arc::new(cases);
    let next = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let weaker = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let workers: Vec<_> = (0..8)
        .map(|w| {
            let (cases, next, weaker) = (cases.clone(), next.clone(), weaker.clone());
            std::thread::spawn(move || {
                let d = Dirs::new(&format!("diff{w}"));
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let Some(code) = cases.get(i) else { break };
                    fixture(&d);
                    let x = d.explain(code);
                    fixture(&d);
                    let run = d.agent(code);
                    let did = outcome(&run);
                    if rank(&x) < rank(did) {
                        weaker.lock().unwrap().push(format!(
                            "{code}: explain {x}, run {did}: {}",
                            combined(&run)
                        ));
                    }
                }
            })
        })
        .collect();
    for w in workers {
        w.join().unwrap();
    }
    let weaker = weaker.lock().unwrap();
    assert!(
        weaker.is_empty(),
        "explain weaker than the run:\n{}",
        weaker.join("\n")
    );
}

// ── D-M1: an empty value keeps to its line ───────────────────────────────

fn agent_cat_text(d: &Dirs, name: &str, body: &str) -> String {
    std::fs::write(d.ws.join(name), body).unwrap();
    let v = d.agent_json(&format!(r#"cat("{name}")"#));
    v.as_str()
        .unwrap_or_else(|| panic!("{name}: {v}"))
        .to_string()
}

#[test]
fn dm1_an_empty_secret_value_does_not_take_the_next_line() {
    let d = Dirs::new("dm1");
    for (name, body) in [
        ("e1.env", "SMTP_PASSWORD=\nLOG_LEVEL=info\n"),
        ("e2.env", "DB_PASSWORD=\nexport PATH_HINT=/usr/bin\n"),
        ("e3.ini", "password=\n[section]\nname=x\n"),
        ("e4.env", "API_TOKEN=\n\nDEBUG=true\n"),
        ("e5.env", "password =   \nuser = bob\n"),
        ("e6.yaml", "password:\nhost: x\n"),
        ("e7.env", "SECRET_KEY=\r\nLOG_LEVEL=info\r\n"),
    ] {
        assert_eq!(agent_cat_text(&d, name, body), body, "{name}");
    }
    // Non-vacuity: a value on its line, and a YAML value on the next line.
    let body = format!("SMTP_PASSWORD={SECRET}\nLOG_LEVEL=info\n");
    assert_eq!(
        agent_cat_text(&d, "v.env", &body),
        "SMTP_PASSWORD=[REDACTED]\nLOG_LEVEL=info\n"
    );
    let body = format!("password:\n  {SECRET}\nhost: x\n");
    assert_eq!(
        agent_cat_text(&d, "v.yaml", &body),
        "password:\n  [REDACTED]\nhost: x\n"
    );
}

// ── S-M2, D-L3, D-L1, D-L2: escaped text stays as written ────────────────

#[test]
fn sm2_dl3_escapes_outside_the_secret_stay_as_written() {
    let d = Dirs::new("sm2");
    let noise = "keep \\u0022a\\u0022 \\u00e9 \\x41 \\101 &#65; %41 \\n \\t &amp; \\U00000041\n";
    for (line, want) in [
        (
            format!("{{\\u0022password\\u0022:\\u0022{SECRET}\\u0022}}"),
            "{\\u0022password\\u0022:\\u0022[REDACTED]\\u0022}",
        ),
        (
            format!("{{\\x22password\\x22:\\x22{SECRET}\\x22}}"),
            "{\\x22password\\x22:\\x22[REDACTED]\\x22}",
        ),
        (
            format!("{{&#34;password&#34;:&#34;{SECRET}&#34;}}"),
            "{&#34;password&#34;:&#34;[REDACTED]&#34;}",
        ),
        // D-L3: a JSON string written with `\u0022` inside JSON.
        (
            format!(
                "{{\"msg\":\"cfg\",\"cfg\":\"{{\\u0022secret\\u0022:\\u0022{SECRET}\\u0022}}\"}}"
            ),
            "{\"msg\":\"cfg\",\"cfg\":\"{\\u0022secret\\u0022:\\u0022[REDACTED]\\u0022}\"}",
        ),
        (
            format!(
                "{{\"a\":\"{{\\\"password\\\":\\\"{SECRET}\\\", \\\"x\\\":\\\"\\u00e9\\\"}}\"}}"
            ),
            "{\"a\":\"{\\\"password\\\":\\\"[REDACTED]\\\", \\\"x\\\":\\\"\\u00e9\\\"}\"}",
        ),
    ] {
        let body = format!("{noise}{line}\n{noise}");
        let want = format!("{noise}{want}\n{noise}");
        assert_eq!(agent_cat_text(&d, "esc.txt", &body), want);
    }
    // D-L1 and D-L2: placeholders stay, and only an HTML value is replaced.
    for body in [
        "{\\u0022password\\u0022:\\u0022\\u003cplaceholder\\u003e\\u0022}\n",
        "{\"password\":\"\\u003Cplaceholder\\u003E\"}\n",
        "password=\\x3cyour-password\\x3e\n",
        "<code>password=&lt;your password&gt;</code>\n",
    ] {
        assert_eq!(agent_cat_text(&d, "ph.txt", body), body);
    }
    let body = "<pre>api_key=&quot;ak_live_51Habc123def456ghi&quot;</pre>\n";
    assert_eq!(
        agent_cat_text(&d, "dl2.html", body),
        "<pre>api_key=&quot;[REDACTED]&quot;</pre>\n"
    );
    let body = format!("<td>password={SECRET}</td>\n");
    assert_eq!(
        agent_cat_text(&d, "dl2b.html", &body),
        "<td>password=[REDACTED]</td>\n"
    );
}

// ── S-L1: steering names ─────────────────────────────────────────────────

#[test]
fn sl1_more_steering_names_are_refused() {
    let d = Dirs::new("sl1");
    let mut names = Vec::new();
    for name in [
        "BAZEL_SH",
        "USE_BAZEL_VERSION",
        "BAZELISK_HOME",
        "SCONSFLAGS",
        "M4",
        "YACC",
        "LEX",
        "ACLOCAL_PATH",
        "BISON_PKGDATADIR",
        "DISTCC_HOSTS",
        "npm_execpath",
        "npm_node_execpath",
        "TS_NODE_COMPILER_OPTIONS",
        "BABEL_ENV",
        "WEBDRIVER_CHROME_DRIVER",
        "SELENIUM_SERVER_JAR",
        "OPAMROOT",
        "KOTLIN_HOME",
        "SCALA_HOME",
        "CLOJURE_HOME",
        "LEIN_HOME",
        "EMSDK",
        "WASMTIME_HOME",
        "WASMER_DIR",
        "SPARK_HOME",
        "HADOOP_CONF_DIR",
        "MOZ_CRASHREPORTER",
        "PINENTRY_USER_DATA",
        "GPG_TTY",
    ] {
        names.push(name);
    }
    // `set_env` per name (one in four in a debug build), and every `export`
    // in one `ish -b` run: each refused `export` fails with 77, the script
    // goes on, and its `|| echo` counts it.
    for (i, name) in names.iter().enumerate() {
        if !sampled(i, 4) {
            continue;
        }
        let out = d.agent(&format!(r#"set_env("{name}", "/x")"#));
        assert!(refused(&out), "{name}: {}", combined(&out));
    }
    let script: String = names
        .iter()
        .map(|n| format!("export {n}=/x || echo refused {n}\n"))
        .collect();
    let out = d.agent_b(&script);
    for name in &names {
        assert!(
            combined(&out).contains(&format!("refused {name}\n")),
            "{name}: {}",
            combined(&out)
        );
    }
    let out = d.agent(r#"set_env("MY_VAR", "x")"#);
    assert!(out.status.success(), "{}", combined(&out));
}

// ── S-L2: redaction text gaps ────────────────────────────────────────────

#[test]
fn sl2_more_text_forms_are_redacted() {
    let d = Dirs::new("sl2");
    let r = "[REDACTED]";
    for (line, want) in [
        (format!("pa$$word={SECRET}"), format!("pa$$word={r}")),
        (
            format!("New-Item -Path Env:\\DB_PASSWORD -Value {SECRET}"),
            format!("New-Item -Path Env:\\DB_PASSWORD -Value {r}"),
        ),
        (
            format!("os.environ[\"API_TOKEN\"] = \"{SECRET}\""),
            format!("os.environ[\"API_TOKEN\"] = \"{r}\""),
        ),
        (
            format!("System.setProperty(\"db.password\", \"{SECRET}\");"),
            format!("System.setProperty(\"db.password\", \"{r}\");"),
        ),
        (
            format!("SharedAccessSignature=sv=2020&sig={SECRET}"),
            format!("SharedAccessSignature=sv=2020&sig={r}"),
        ),
        (
            format!("p&#97;ssword={SECRET}"),
            format!("p&#97;ssword={r}"),
        ),
        (
            format!("{{&quot;pass&#x77;ord&quot;:&quot;{SECRET}&quot;}}"),
            format!("{{&quot;pass&#x77;ord&quot;:&quot;{r}&quot;}}"),
        ),
        (
            format!("password&#x3d;{SECRET}"),
            format!("password&#x3d;{r}"),
        ),
        (
            format!("password&#61;{SECRET}"),
            format!("password&#61;{r}"),
        ),
        (format!("password%3D{SECRET}"), format!("password%3D{r}")),
        (
            format!("{{&quot;password&quot;&#58;&quot;{SECRET}&quot;}}"),
            format!("{{&quot;password&quot;&#58;&quot;{r}&quot;}}"),
        ),
        (
            format!("{{&amp;quot;password&amp;quot;:&amp;quot;{SECRET}&amp;quot;}}"),
            format!("{{&amp;quot;password&amp;quot;:&amp;quot;{r}&amp;quot;}}"),
        ),
    ] {
        assert_eq!(
            agent_cat_text(&d, "g.txt", &format!("{line}\n")),
            format!("{want}\n")
        );
    }
    let v = d.agent_json(&format!(
        r#"[{{name: "DB_PASSWORD", value: "{SECRET}"}}, {{name: "LOG", value: "info"}}] | to_csv"#
    ));
    assert_eq!(
        v.as_str(),
        Some("name,value\nDB_PASSWORD,[REDACTED]\nLOG,info\n")
    );
    // Non-vacuity: ordinary text with the same shapes is printed as written.
    for body in [
        "see https://x.test/?a=1&amp;b=2 and 50% off %41\n",
        "System.setProperty(\"http.proxyHost\", \"proxy.example.com\");\n",
        "os.environ[\"HOME\"] = \"/home/me\"\n",
        "$password = $_POST[\"pw\"];\n",
        "name,value\nLOG_LEVEL,info\n",
    ] {
        assert_eq!(agent_cat_text(&d, "ok.txt", body), body);
    }
}

// ── D-L4: the URL refusal names where the escape is ──────────────────────

#[test]
fn dl4_the_url_refusal_names_the_user_info() {
    let d = Dirs::new("dl4");
    let s = combined(&d.human(r#"http_get("http://u:p%2Fq@127.0.0.1:9/")"#));
    assert!(s.contains("E_POLICY_DENY"), "{s}");
    assert!(s.contains("user info"), "{s}");
    let s = combined(&d.human(r#"http_get("http://127.0.0.1%2Fx@h/")"#));
    assert!(s.contains("E_POLICY_DENY"), "{s}");
}
