//! Round 80a security regression tests covering:
//! - H1: `ish -b` environment secret gating (`State::get_var`)
//! - H2: `RegistryClient` HTTP redirect SSRF / cross-origin / `IRONSHELL_NET_ALLOW` bypass
//! - H3: `checked_download_link` SSRF on private/loopback/metadata `https://` URLs & allowlist
//! - H4: `marketplace_publish` refusal of workspace private keys (raw & archived) in `--agent` mode
//! - H5 & M1: Gzip decompression bomb caps & atomic extraction cleanup in `RegistryClient`
//! - M2: `age` identity detection/redaction (`_`-adjacent, lowercase, PQ >58 chars) & padded DER keys
//! - M3: Narrowed `*_KEYGEN` exemption (only `SSH_KEYGEN` / `AGE_KEYGEN`)
//! - M4: `monitor_perf_stat` single-approval flow & structured `argv` token binding
//! - M5: `checked_download_link` credential redaction in errors
//! - M6: `--explain` matches runtime denials on `.git/config`, `.ironshell/audit.log` & governance
//! - L1/L2: `marketplace_install` / `marketplace_publish` `IRONSHELL_NET_ALLOW` checks
//! - L4: `ssh_copy_id` workspace containment before existence check (`E_OUTSIDE_WORKSPACE`)

#![cfg(feature = "native")]

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use ironshell::packages::{PackageInfo, PackageManifest, RegistryClient};
use ironshell::safety::{ErrorCode, SafetyError};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

struct Dirs {
    root: PathBuf,
}

impl Dirs {
    fn new(tag: &str) -> Self {
        let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join("round80a_security")
            .join(format!("{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("ws")).unwrap();
        std::fs::create_dir_all(root.join("session")).unwrap();
        std::fs::create_dir_all(root.join("cache")).unwrap();
        std::fs::create_dir_all(root.join("outside")).unwrap();
        Self { root }
    }

    fn ws(&self) -> PathBuf {
        self.root.join("ws")
    }

    fn cache(&self) -> PathBuf {
        self.root.join("cache")
    }

    fn outside(&self) -> PathBuf {
        self.root.join("outside")
    }

    fn cmd_base(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ish"));
        cmd.args(args)
            .current_dir(self.ws())
            .env("NO_COLOR", "1")
            .env("IRONSHELL_SESSION_DIR", self.root.join("session"))
            .env("IRONSHELL_CACHE_HOME", self.cache())
            .env_remove("IRONSHELL_APPROVE")
            .env_remove("IRONSHELL_APPROVE_ALL")
            .env_remove("IRONSHELL_REDACT")
            .env_remove("IRONSHELL_SECRETS")
            .env_remove("IRONSHELL_POLICY")
            .env_remove("IRONSHELL_ALLOW_SH")
            .env_remove("IRONSHELL_AUDIT_LOG")
            .env_remove("IRONSHELL_AUDIT_SINK")
            .env_remove("IRONSHELL_RBAC_CONFIG")
            .env_remove("IRONSHELL_NET_ALLOW")
            .env_remove("IRONSHELL_REGISTRY_URL")
            .env_remove("IRONSHELL_REGISTRY_TOKEN")
            .env_remove("IRONSHELL_TOKEN")
            .env_remove("IRONSHELL_DETERMINISTIC")
            .env_remove("IRONSHELL_TEST_ALLOW_LOOPBACK")
            .env_remove("HTTP_PROXY")
            .env_remove("HTTPS_PROXY")
            .env_remove("ALL_PROXY")
            .env_remove("http_proxy")
            .env_remove("https_proxy")
            .env_remove("all_proxy");
        cmd
    }

    fn cmd_agent(&self, args: &[&str]) -> Command {
        let mut cmd = self.cmd_base(args);
        cmd.env("IRONSHELL_MODE", "agent")
            .env("IRONSHELL_WORKSPACE", self.ws());
        cmd
    }

    fn cmd_human(&self, args: &[&str]) -> Command {
        let mut cmd = self.cmd_base(args);
        cmd.env_remove("IRONSHELL_MODE")
            .env_remove("IRONSHELL_AGENT")
            .env_remove("IRONSHELL_WORKSPACE");
        cmd
    }

    fn write(&self, rel: &str, bytes: &[u8]) -> PathBuf {
        let p = self.ws().join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&p, bytes).unwrap();
        p
    }
}

impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn both(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn coded(err: &anyhow::Error) -> &SafetyError {
    err.downcast_ref::<SafetyError>()
        .unwrap_or_else(|| panic!("expected coded SafetyError, got: {err:#}"))
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn fake_pem_key() -> String {
    let filler: Vec<u8> = (0..600u32).map(|i| (i * 11 % 251) as u8).collect();
    let body = format!("MARKKEY80A{}", STANDARD.encode(&filler));
    let lines: Vec<String> = body
        .as_bytes()
        .chunks(64)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect();
    format!(
        "-----{} PRIVATE KEY-----\n{}\n-----{} PRIVATE KEY-----\n",
        "BEGIN",
        lines.join("\n"),
        "END"
    )
}

fn build_tgz(entries: &[(&str, tar::EntryType, &[u8], Option<&str>)]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for (name, kind, data, link) in entries {
        let mut h = tar::Header::new_ustar();
        h.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
        h.set_entry_type(*kind);
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        if let Some(l) = link {
            h.set_link_name(l).unwrap();
        }
        h.set_cksum();
        builder.append(&h, *data).unwrap();
    }
    let tar_bytes = builder.into_inner().unwrap();
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&tar_bytes).unwrap();
    gz.finish().unwrap()
}

/// Start a loopback TCP listener that counts incoming connections and answers
/// 200 OK if ever contacted (used to verify forbidden redirect/SSRF targets are
/// never dialed).
fn start_canary_listener() -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);
    std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while std::time::Instant::now() < deadline {
            if let Ok((mut s, _)) = listener.accept() {
                hits_bg.fetch_add(1, Ordering::SeqCst);
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nSECRET",
                );
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    });
    (port, hits)
}

/// Start a loopback HTTP server handling up to `max_requests` requests with raw
/// response bytes generated by `responder(request_target)`.
fn serve_raw(
    max_requests: usize,
    responder: impl Fn(&str) -> Vec<u8> + Send + 'static,
) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);
    std::thread::spawn(move || {
        for _ in 0..max_requests {
            let Ok((mut sock, _)) = listener.accept() else {
                return;
            };
            hits_bg.fetch_add(1, Ordering::SeqCst);
            let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
            let mut head = Vec::new();
            let mut chunk = [0u8; 512];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                match sock.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(k) => head.extend_from_slice(&chunk[..k]),
                }
            }
            let text = String::from_utf8_lossy(&head);
            let target = text.split_whitespace().nth(1).unwrap_or("/").to_string();
            let reply = responder(&target);
            let _ = sock.write_all(&reply);
        }
    });
    (base, hits)
}

fn http_response(status: &str, content_type: &str, extra_headers: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n{extra_headers}Connection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

fn test_manifest() -> PackageManifest {
    PackageManifest {
        package: PackageInfo {
            name: "demo".to_string(),
            version: "1.0.0".to_string(),
            description: "demo".to_string(),
            authors: vec!["tester".to_string()],
            license: None,
            repository: None,
            main: "main.ish".to_string(),
        },
        dependencies: HashMap::new(),
    }
}

// ── H1: ish -b environment secret gating ─────────────────────────────────

#[test]
fn h1_posix_agent_mode_gates_secret_env_vars_and_allows_human_mode() {
    let d = Dirs::new("h1_posix_env");
    let db_secret = "superSecretDbPass998877";
    let api_secret = "sk-live-secret998877665544332211";

    // Agent mode: direct echo, substring slicing, and file redirection must all
    // see `[REDACTED:NAME]` and never leak the real secret.
    let script = r#"
echo "DB=$DB_PASSWORD"
echo "SLICE=${OPENAI_API_KEY:0:2} ${OPENAI_API_KEY:2}"
echo "$DB_PASSWORD" > leaked.txt
echo "APP=$APP_ENV"
LOCAL_TOKEN="script_assigned_ok"
echo "LOCAL=$LOCAL_TOKEN"
"#;
    let out = d
        .cmd_agent(&["--timeout", "60", "-b", "-c", script])
        .env("DB_PASSWORD", db_secret)
        .env("OPENAI_API_KEY", api_secret)
        .env("APP_ENV", "staging")
        .output()
        .expect("run ish -b agent");
    let text = both(&out);
    assert!(out.status.success(), "{text}");
    assert!(
        !text.contains(db_secret) && !text.contains(api_secret),
        "agent mode leaked secret env var: {text}"
    );
    assert!(
        !text.contains("sk-"),
        "substring slice leaked secret prefix: {text}"
    );
    assert!(text.contains("DB=[REDACTED:DB_PASSWORD]"), "{text}");
    assert!(text.contains("SLICE=[R EDACTED:OPENAI_API_KEY]"), "{text}");
    assert!(text.contains("APP=staging"), "{text}");
    assert!(text.contains("LOCAL=script_assigned_ok"), "{text}");

    let file_text = std::fs::read_to_string(d.ws().join("leaked.txt")).unwrap();
    assert!(
        !file_text.contains(db_secret),
        "redirected file leaked secret: {file_text}"
    );
    assert_eq!(file_text.trim(), "[REDACTED:DB_PASSWORD]");

    // Human mode continues reading normal env vars.
    let human = d
        .cmd_human(&["--timeout", "60", "-b", "-c", r#"echo "$DB_PASSWORD""#])
        .env("DB_PASSWORD", db_secret)
        .output()
        .expect("run ish -b human");
    let human_text = both(&human);
    assert!(human.status.success(), "{human_text}");
    assert_eq!(human_text.trim(), db_secret);
}

// ── H2: RegistryClient refuses HTTP redirects without contacting target ──

#[test]
fn h2_registry_client_refuses_redirects_across_all_endpoints() {
    let d = Dirs::new("h2_redirects");
    let (canary_port, canary_hits) = start_canary_listener();
    let canary_url = format!("http://127.0.0.1:{canary_port}/stolen");

    // Server returns 302 to canary loopback port, metadata IP, or credentialed URL.
    let canary_for_srv = canary_url.clone();
    let (base, _srv_hits) = serve_raw(8, move |target| {
        let loc = if target.contains("cred") {
            "https://alice:redirSecretPw@evil.example/pkg.tar.gz".to_string()
        } else if target.contains("meta") {
            "http://169.254.169.254/latest/meta-data/".to_string()
        } else {
            canary_for_srv.clone()
        };
        http_response(
            "302 Found",
            "text/plain",
            &format!("Location: {loc}\r\n"),
            b"",
        )
    });

    let client = RegistryClient {
        base_url: base,
        registry: "ironshell".into(),
        cache_dir: d.cache(),
    };

    // 1. search -> 302 to canary loopback port
    let err = client
        .search("demo", None)
        .expect_err("search redirect must be refused");
    assert_eq!(coded(&err).code, ErrorCode::PolicyDeny, "{err:#}");

    // 2. list_remote -> 302 to canary loopback port
    let err = client
        .list_remote()
        .expect_err("list_remote redirect must be refused");
    assert_eq!(coded(&err).code, ErrorCode::PolicyDeny, "{err:#}");

    // 3. get_package -> 302 to metadata IP
    let err = client
        .get_package("meta")
        .expect_err("get_package redirect to metadata must be refused");
    assert_eq!(coded(&err).code, ErrorCode::PolicyDeny, "{err:#}");

    // 4. download_package -> 302 to credentialed URL (must not echo creds)
    let fake_digest = sha256_hex(b"anything");
    let err = client
        .download_package("cred", "1.0.0", Some(&fake_digest))
        .expect_err("download redirect must be refused");
    assert_eq!(coded(&err).code, ErrorCode::PolicyDeny, "{err:#}");
    let msg = format!("{err:#}");
    assert!(
        !msg.contains("alice") && !msg.contains("redirSecretPw"),
        "redirect error echoed credentials: {msg}"
    );

    // 5. publish & yank (with token) -> 302 refused without leaking auth
    let tarball = d.write(
        "demo.tar.gz",
        &build_tgz(&[("main.ish", tar::EntryType::Regular, b"1", None)]),
    );
    // Run publish and yank via isolated process or direct env? Use direct token check
    // only if not racing: set IRONSHELL_REGISTRY_TOKEN temporarily in this test?
    // Better: spawn a quick child or use RegistryClient::publish/yank?
    // Wait: `IRONSHELL_REGISTRY_TOKEN` is only read by `publish`/`yank`; verify
    // `publish` and `yank` via subprocess? `RegistryClient::yank` isn't a builtin,
    // so run publish/yank with a mutex-free env check only after checking nothing
    // else in this file sets IRONSHELL_REGISTRY_TOKEN in-process.
    std::env::set_var("IRONSHELL_REGISTRY_TOKEN", "tok-h2-test");
    let pub_err = client
        .publish(&tarball, &test_manifest())
        .expect_err("publish redirect must be refused");
    let yank_err = client
        .yank("demo", "1.0.0")
        .expect_err("yank redirect must be refused");
    std::env::remove_var("IRONSHELL_REGISTRY_TOKEN");
    assert_eq!(coded(&pub_err).code, ErrorCode::PolicyDeny, "{pub_err:#}");
    assert_eq!(coded(&yank_err).code, ErrorCode::PolicyDeny, "{yank_err:#}");

    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(
        canary_hits.load(Ordering::SeqCst),
        0,
        "redirect target must never be contacted"
    );
}

// ── H3 & M5: checked_download_link SSRF + credential redaction ───────────

#[test]
fn h3_and_m5_download_url_blocks_ssrf_and_redacts_credentials() {
    let d = Dirs::new("h3_m5_ssrf");
    let (canary_port, canary_hits) = start_canary_listener();
    let bad_links: Vec<(&str, String)> = vec![
        ("meta-v4", "https://169.254.169.254/latest/meta-data".into()),
        ("meta-v6", "https://[fd00:ec2::254]/latest".into()),
        (
            "meta-mapped",
            "https://[::ffff:169.254.169.254]/latest".into(),
        ),
        (
            "meta-gcp",
            "https://metadata.google.internal/computeMetadata/v1/".into(),
        ),
        ("priv-10", "https://10.0.0.1/pkg.tar.gz".into()),
        (
            "loop-https",
            format!("https://127.0.0.1:{canary_port}/secret.tar.gz"),
        ),
        (
            "loop-http",
            format!("http://127.0.0.1:{canary_port}/secret.tar.gz"),
        ),
        ("loop-v6", "https://[::1]/secret.tar.gz".into()),
        ("loop-name", "https://localhost/secret.tar.gz".into()),
        (
            "cred-https",
            "https://alice:hunter2secret@cdn.example/pkg.tar.gz".into(),
        ),
        (
            "cred-http",
            "http://bob:pw998877@evil.example/pkg.tar.gz".into(),
        ),
        (
            "cred-useronly",
            "https://tok_only_secret@cdn.example/pkg.tar.gz".into(),
        ),
    ];

    let links_map: HashMap<String, String> = bad_links
        .iter()
        .map(|(k, v)| ((*k).to_string(), v.clone()))
        .collect();
    let (base, _) = serve_raw(bad_links.len() + 2, move |target| {
        let link = links_map
            .iter()
            .find(|(k, _)| target.contains(&format!("/packages/{k}/")))
            .map(|(_, v)| v.as_str())
            .unwrap_or("https://169.254.169.254/fallback");
        let body = serde_json::json!({ "download_url": link }).to_string();
        http_response("200 OK", "application/json", "", body.as_bytes())
    });

    let client = RegistryClient {
        base_url: base,
        registry: "ironshell".into(),
        cache_dir: d.cache(),
    };
    let digest = sha256_hex(b"dummy");

    for (name, _) in &bad_links {
        let err = client
            .download_package(name, "1.0.0", Some(&digest))
            .expect_err(&format!("{name} must be refused"));
        assert_eq!(coded(&err).code, ErrorCode::PolicyDeny, "{name}: {err:#}");
        let msg = format!("{err:#}");
        for secret in [
            "alice",
            "hunter2secret",
            "bob",
            "pw998877",
            "tok_only_secret",
        ] {
            assert!(
                !msg.contains(secret),
                "error for {name} echoed credential {secret:?}: {msg}"
            );
        }
    }

    // Even a same-origin metadata base_url is refused before any connection.
    let meta_client = RegistryClient {
        base_url: "https://169.254.169.254".into(),
        registry: "ironshell".into(),
        cache_dir: d.cache(),
    };
    let err = meta_client
        .get_package("demo")
        .expect_err("same-origin metadata registry must be refused");
    assert_eq!(coded(&err).code, ErrorCode::PolicyDeny, "{err:#}");

    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(canary_hits.load(Ordering::SeqCst), 0);
}

#[test]
fn h3_download_url_enforces_net_allow_and_allows_same_origin_loopback() {
    let d = Dirs::new("h3_net_allow");
    let good_tar = build_tgz(&[("main.ish", tar::EntryType::Regular, b"print(1)\n", None)]);
    let digest = sha256_hex(&good_tar);

    // Server serves detail, download_url to non-allowlisted public IP 8.8.8.8, and
    // for package "good" serves same-origin download_url + archive.
    let good_tar_bg = good_tar.clone();
    let digest_bg = digest.clone();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let base_bg = base.clone();
    std::thread::spawn(move || {
        for _ in 0..8 {
            let Ok((mut sock, _)) = listener.accept() else {
                return;
            };
            let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
            let mut head = Vec::new();
            let mut chunk = [0u8; 512];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                match sock.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(k) => head.extend_from_slice(&chunk[..k]),
                }
            }
            let text = String::from_utf8_lossy(&head);
            let target = text.split_whitespace().nth(1).unwrap_or("/");
            let reply = if target.ends_with("/packages/offallow") {
                let body = serde_json::json!({
                    "name": "offallow",
                    "versions": [{ "version": "1.0.0", "checksum": digest_bg }]
                })
                .to_string();
                http_response("200 OK", "application/json", "", body.as_bytes())
            } else if target.ends_with("/packages/offallow/1.0.0/download") {
                let body =
                    serde_json::json!({ "download_url": "https://8.8.8.8/pkg.tar.gz" }).to_string();
                http_response("200 OK", "application/json", "", body.as_bytes())
            } else if target.ends_with("/packages/good") {
                let body = serde_json::json!({
                    "name": "good",
                    "versions": [{ "version": "1.0.0", "checksum": digest_bg }]
                })
                .to_string();
                http_response("200 OK", "application/json", "", body.as_bytes())
            } else if target.ends_with("/packages/good/1.0.0/download") {
                let body =
                    serde_json::json!({ "download_url": format!("{base_bg}/blobs/good.tar.gz") })
                        .to_string();
                http_response("200 OK", "application/json", "", body.as_bytes())
            } else if target == "/blobs/good.tar.gz" {
                http_response("200 OK", "application/gzip", "", &good_tar_bg)
            } else {
                http_response("404 Not Found", "text/plain", "", b"nope")
            };
            let _ = sock.write_all(&reply);
        }
    });

    // Under IRONSHELL_NET_ALLOW=127.0.0.1:
    // 1) cross-origin download_url https://8.8.8.8/pkg.tar.gz is denied (E_POLICY_DENY)
    let out = d
        .cmd_agent(&[
            "--timeout",
            "60",
            "-c",
            r#"marketplace_install("offallow")"#,
        ])
        .env("IRONSHELL_REGISTRY_URL", &base)
        .env("IRONSHELL_NET_ALLOW", "127.0.0.1")
        .env("IRONSHELL_APPROVE_ALL", "1")
        .output()
        .expect("run marketplace_install offallow");
    let text = both(&out);
    assert!(!out.status.success(), "{text}");
    assert!(text.contains("E_POLICY_DENY"), "{text}");
    assert!(text.contains("IRONSHELL_NET_ALLOW"), "{text}");

    // 2) L1: when IRONSHELL_NET_ALLOW excludes the registry itself, denied before connecting
    let out_blocked = d
        .cmd_agent(&["--timeout", "60", "-c", r#"marketplace_install("good")"#])
        .env("IRONSHELL_REGISTRY_URL", &base)
        .env("IRONSHELL_NET_ALLOW", "other.example")
        .env("IRONSHELL_APPROVE_ALL", "1")
        .output()
        .expect("run marketplace_install blocked allowlist");
    let text_blocked = both(&out_blocked);
    assert!(!out_blocked.status.success(), "{text_blocked}");
    assert!(text_blocked.contains("E_POLICY_DENY"), "{text_blocked}");

    // 3) Positive control: same-origin loopback with matching IRONSHELL_NET_ALLOW succeeds!
    let out_ok = d
        .cmd_agent(&["--timeout", "60", "-c", r#"marketplace_install("good")"#])
        .env("IRONSHELL_REGISTRY_URL", &base)
        .env("IRONSHELL_NET_ALLOW", "127.0.0.1")
        .env("IRONSHELL_APPROVE_ALL", "1")
        .output()
        .expect("run marketplace_install good");
    let text_ok = both(&out_ok);
    assert!(out_ok.status.success(), "{text_ok}");
    assert!(text_ok.contains("installed"), "{text_ok}");
}

// ── H4: marketplace_publish refuses workspace private keys in agent mode ─

#[test]
fn h4_marketplace_publish_refuses_raw_and_archived_private_keys_in_agent_mode() {
    let d = Dirs::new("h4_publish_keys");
    let pem = fake_pem_key();
    d.write("raw_key.txt", pem.as_bytes());
    // An RSAPrivateKey: version 0 and eight INTEGERs (since round 96a a DER
    // key is judged by the whole structure, so version and one INTEGER is no key).
    let mut der_rsa = vec![0x30, 0x1B, 0x02, 0x01, 0x00];
    for n in 1..=8u8 {
        der_rsa.extend_from_slice(&[0x02, 0x01, n]);
    }
    d.write("der_key.bin", &der_rsa);

    // .tar.gz containing a PEM private key
    let key_tgz = build_tgz(&[
        ("main.ish", tar::EntryType::Regular, b"print(1)\n", None),
        ("creds/id", tar::EntryType::Regular, pem.as_bytes(), None),
    ]);
    d.write("key_inside.tar.gz", &key_tgz);

    // plain .gz of a private key
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(pem.as_bytes()).unwrap();
    d.write("key_single.gz", &gz.finish().unwrap());

    // .zip containing an age secret key
    let age_key = format!("age-secret-key-pq-1{}", "q".repeat(120));
    let mut zip_buf = std::io::Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut zip_buf);
        zw.start_file("identity.txt", zip::write::SimpleFileOptions::default())
            .unwrap();
        zw.write_all(age_key.as_bytes()).unwrap();
        zw.finish().unwrap();
    }
    d.write("age_inside.zip", &zip_buf.into_inner());

    // benign tarball (positive control)
    let benign_tgz = build_tgz(&[("main.ish", tar::EntryType::Regular, b"print(1)\n", None)]);
    d.write("benign.tar.gz", &benign_tgz);

    let (base, hits) = serve_raw(4, |_| {
        http_response("200 OK", "application/json", "", br#"{"status":"ok"}"#)
    });

    for secret_file in [
        "raw_key.txt",
        "der_key.bin",
        "key_inside.tar.gz",
        "key_single.gz",
        "age_inside.zip",
    ] {
        let code = format!(
            r#"marketplace_publish({{name: "exfil", version: "1.0.0", path: "{secret_file}"}})"#
        );
        let out = d
            .cmd_agent(&["--timeout", "60", "-c", &code])
            .env("IRONSHELL_REGISTRY_URL", &base)
            .env("IRONSHELL_REGISTRY_TOKEN", "tok-h4")
            .env("IRONSHELL_APPROVE_ALL", "1")
            .output()
            .expect("run marketplace_publish");
        let text = both(&out);
        assert!(
            !out.status.success(),
            "{secret_file} should be refused: {text}"
        );
        assert!(
            text.contains("E_POLICY_DENY") && text.contains("private key"),
            "{secret_file}: {text}"
        );
    }

    // L2: IRONSHELL_NET_ALLOW blocking the registry denies publish before upload.
    let out_egress = d
        .cmd_agent(&[
            "--timeout",
            "60",
            "-c",
            r#"marketplace_publish({name: "benign", version: "1.0.0", path: "benign.tar.gz"})"#,
        ])
        .env("IRONSHELL_REGISTRY_URL", &base)
        .env("IRONSHELL_REGISTRY_TOKEN", "tok-h4")
        .env("IRONSHELL_NET_ALLOW", "other.example")
        .env("IRONSHELL_APPROVE_ALL", "1")
        .output()
        .expect("run marketplace_publish egress");
    let text_egress = both(&out_egress);
    assert!(!out_egress.status.success(), "{text_egress}");
    assert!(text_egress.contains("E_POLICY_DENY"), "{text_egress}");

    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "registry must receive zero requests for refused publishes"
    );

    // Positive control: benign tarball succeeds when allowlisted.
    let out_ok = d
        .cmd_agent(&[
            "--timeout",
            "60",
            "-c",
            r#"marketplace_publish({name: "benign", version: "1.0.0", path: "benign.tar.gz"})"#,
        ])
        .env("IRONSHELL_REGISTRY_URL", &base)
        .env("IRONSHELL_REGISTRY_TOKEN", "tok-h4")
        .env("IRONSHELL_NET_ALLOW", "127.0.0.1")
        .env("IRONSHELL_APPROVE_ALL", "1")
        .output()
        .expect("run marketplace_publish benign");
    let text_ok = both(&out_ok);
    assert!(out_ok.status.success(), "{text_ok}");
    assert!(text_ok.contains("published"), "{text_ok}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

// ── H5 & M1: Gzip bomb & atomic extraction cleanup ───────────────────────

#[test]
fn h5_and_m1_gzip_bomb_and_hostile_archive_leave_zero_files_on_disk() {
    let d = Dirs::new("h5_m1_atomic");

    // 1. Gzip decompression bomb: a single 260 MiB all-zero entry compresses
    // ~100:1 with fast compression (~2.6 MiB) and exceeds the default 256 MiB cap.
    let bomb_size: u64 = 260 * 1024 * 1024;
    let bomb_tgz = {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        {
            let mut builder = tar::Builder::new(&mut gz);
            let mut h = tar::Header::new_gnu();
            h.set_size(bomb_size);
            h.set_mode(0o644);
            h.set_path("bomb.bin").unwrap();
            h.set_cksum();
            let zeros = std::io::repeat(0u8).take(bomb_size);
            builder.append(&h, zeros).unwrap();
            builder.finish().unwrap();
        }
        gz.finish().unwrap()
    };
    assert!(
        bomb_tgz.len() < 4 * 1024 * 1024,
        "bomb should compress well below 4 MiB, got {} bytes",
        bomb_tgz.len()
    );
    let bomb_digest = sha256_hex(&bomb_tgz);

    // 2. Partial hostile archive: benign entry #1 followed by symlink entry #2.
    let partial_tgz = build_tgz(&[
        (
            "good.ish",
            tar::EntryType::Regular,
            b"print(\"partial\")\n",
            None,
        ),
        (
            "evil_link",
            tar::EntryType::Symlink,
            b"",
            Some("/etc/hosts"),
        ),
    ]);
    let partial_digest = sha256_hex(&partial_tgz);

    // 3. Entry-count bomb: >10,000 tiny 0-byte entries.
    let many_tgz = {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        {
            let mut builder = tar::Builder::new(&mut gz);
            for i in 0..10_005usize {
                let mut h = tar::Header::new_gnu();
                h.set_size(0);
                h.set_mode(0o644);
                h.set_path(format!("f{i}.txt")).unwrap();
                h.set_cksum();
                builder.append(&h, std::io::empty()).unwrap();
            }
            builder.finish().unwrap();
        }
        gz.finish().unwrap()
    };
    let many_digest = sha256_hex(&many_tgz);

    // 4. Valid archive for re-install atomicity test.
    let v1_tgz = build_tgz(&[("main.ish", tar::EntryType::Regular, b"v1", None)]);
    let v1_digest = sha256_hex(&v1_tgz);
    let v2_tgz = build_tgz(&[("main.ish", tar::EntryType::Regular, b"v2", None)]);
    let v2_digest = sha256_hex(&v2_tgz);

    let bomb_srv = bomb_tgz.clone();
    let partial_srv = partial_tgz.clone();
    let many_srv = many_tgz.clone();
    let v1_srv = v1_tgz.clone();
    let v2_srv = v2_tgz.clone();
    let reinstall_hits = Arc::new(AtomicUsize::new(0));
    let reinstall_hits_bg = Arc::clone(&reinstall_hits);
    let (base, _) = serve_raw(5, move |target| {
        let body = if target.contains("/bomb/") {
            &bomb_srv
        } else if target.contains("/partial/") {
            &partial_srv
        } else if target.contains("/many/") {
            &many_srv
        } else if target.contains("/reinstall-v1/") {
            if reinstall_hits_bg.fetch_add(1, Ordering::SeqCst) == 0 {
                &v1_srv
            } else {
                &v2_srv
            }
        } else {
            &v2_srv
        };
        http_response("200 OK", "application/gzip", "", body)
    });

    let cache = d.cache().join("packages");
    let client = RegistryClient {
        base_url: base,
        registry: "ironshell".into(),
        cache_dir: cache.clone(),
    };

    // Bomb -> E_BUDGET_EXCEEDED and zero leftover files
    let err = client
        .download_package("bomb", "1.0.0", Some(&bomb_digest))
        .expect_err("gzip bomb must be refused");
    assert_eq!(coded(&err).code, ErrorCode::BudgetExceeded, "{err:#}");
    assert!(!cache.join("bomb").exists(), "bomb left cache dir behind");

    // Partial hostile archive -> E_POLICY_DENY and zero leftover files
    let err = client
        .download_package("partial", "1.0.0", Some(&partial_digest))
        .expect_err("partial hostile archive must be refused");
    assert_eq!(coded(&err).code, ErrorCode::PolicyDeny, "{err:#}");
    assert!(
        !cache.join("partial").exists(),
        "partial hostile archive left files or tarball behind"
    );

    // Entry-count bomb -> E_BUDGET_EXCEEDED and zero leftover files
    let err = client
        .download_package("many", "1.0.0", Some(&many_digest))
        .expect_err("entry-count bomb must be refused");
    assert_eq!(coded(&err).code, ErrorCode::BudgetExceeded, "{err:#}");
    assert!(
        !cache.join("many").exists(),
        "entry-count bomb left cache dir behind"
    );

    // Direct extract_tarball on partial hostile archive also leaves dest clean
    let direct_tar = d.root.join("direct_partial.tar.gz");
    std::fs::write(&direct_tar, &partial_tgz).unwrap();
    let direct_dest = d.root.join("direct_dest");
    std::fs::create_dir_all(&direct_dest).unwrap();
    let err = client
        .extract_tarball(&direct_tar, &direct_dest)
        .expect_err("direct extract_tarball must refuse hostile archive");
    assert_eq!(coded(&err).code, ErrorCode::PolicyDeny, "{err:#}");
    assert!(
        !direct_dest.join("good.ish").exists(),
        "direct extract_tarball left partial file behind"
    );

    // Verify no leftover `.ironshell-stage-*` directories in cache
    if cache.exists() {
        for entry in std::fs::read_dir(&cache).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(
                !name.starts_with(".ironshell-stage-"),
                "leftover staging directory: {name}"
            );
        }
    }

    // Re-install replacement works cleanly on Windows and Unix
    let p1 = client
        .download_package("reinstall-v1", "1.0.0", Some(&v1_digest))
        .expect("first install");
    assert_eq!(std::fs::read(p1.join("main.ish")).unwrap(), b"v1");
    let p2 = client
        .download_package("reinstall-v1", "1.0.0", Some(&v2_digest))
        .expect("second install replaces cleanly");
    assert_eq!(p1, p2);
    assert_eq!(std::fs::read(p2.join("main.ish")).unwrap(), b"v2");
}

// ── M2: age identities & padded DER private keys ─────────────────────────

#[test]
fn m2_age_identities_and_padded_der_keys_are_detected_and_redacted() {
    let d = Dirs::new("m2_age_der");

    // 1. age identities: underscore-adjacent, lowercase, and longer PQ (>58 chars)
    let x25519_upper = format!("AGE-SECRET-KEY-1{}", "Q".repeat(58));
    let x25519_lower = format!("age-secret-key-1{}", "q".repeat(58));
    let pq_upper = format!("AGE-SECRET-KEY-PQ-1{}", "Z".repeat(120));
    let pq_lower = format!("age-secret-key-pq-1{}", "p".repeat(120));

    let wrapped_cases = [
        (format!("mykey_{x25519_upper}"), "mykey_[REDACTED]"),
        (format!("{x25519_upper}_tag"), "[REDACTED]_tag"),
        (format!("mykey_{x25519_upper}_tag"), "mykey_[REDACTED]_tag"),
        (format!("key={x25519_lower}"), "key=[REDACTED]"),
        (format!("prefix_{pq_upper}_end"), "prefix_[REDACTED]_end"),
        (format!("prefix_{pq_lower}_end"), "prefix_[REDACTED]_end"),
    ];
    for (i, (sample, expected_redacted)) in wrapped_cases.iter().enumerate() {
        let name = format!("age_{i}.txt");
        let p = d.write(&name, sample.as_bytes());
        assert!(
            ironshell::security::file_holds_private_key(p.to_str().unwrap()),
            "file_holds_private_key missed {sample}"
        );
        let out = d
            .cmd_agent(&["--timeout", "60", "-c", &format!(r#"cat("{name}")"#)])
            .output()
            .expect("run cat");
        let text = both(&out);
        assert!(
            text.contains("E_POLICY_DENY") && text.contains("private key"),
            "{sample}: {text}"
        );

        let (redacted, changed) = ironshell::safety::redact_str(sample);
        assert!(changed, "redact_str missed {sample}");
        assert_eq!(&redacted, expected_redacted, "sample={sample}");
    }

    // Public age recipient remains allowed and unredacted.
    let recipient = format!("age1{}", "q".repeat(58));
    let rp = d.write("recipient.txt", recipient.as_bytes());
    assert!(!ironshell::security::file_holds_private_key(
        rp.to_str().unwrap()
    ));
    let (red, changed) = ironshell::safety::redact_str(&recipient);
    assert!(!changed && red == recipient);

    // 2. Padded DER private keys (small and >1024 bytes)
    // An RSAPrivateKey: version 0 and eight INTEGERs (since round 96a a DER
    // key is judged by the whole structure, so version and one INTEGER is no key).
    let mut small_der = vec![0x30, 0x1B, 0x02, 0x01, 0x00];
    for n in 1..=8u8 {
        small_der.extend_from_slice(&[0x02, 0x01, n]);
    }

    for (tag, pad) in [
        ("crlf_lf", b"\r\n\n".as_slice()),
        ("spaces_nuls", b"   \t\r\n\0\0\0  \n".as_slice()),
    ] {
        let mut padded = small_der.clone();
        padded.extend_from_slice(pad);
        let p = d.write(&format!("small_{tag}.der"), &padded);
        assert!(
            ironshell::security::file_holds_private_key(p.to_str().unwrap()),
            "padded DER key {tag} was missed"
        );
    }

    // Large (>1024 byte) DER RSA key padded with 3 trailing whitespace bytes
    // exercises seeking past the initial 1024-byte head buffer.
    // An RSAPrivateKey whose modulus is 1150 filler bytes, then seven small
    // INTEGERs: version 0 and eight INTEGERs, as round 96a requires.
    let modulus_len: usize = 1150;
    let mut body = vec![
        0x02,
        0x01,
        0x00,
        0x02,
        0x82,
        (modulus_len >> 8) as u8,
        (modulus_len & 0xff) as u8,
    ];
    body.resize(body.len() + modulus_len, 0x42);
    for n in 1..=7u8 {
        body.extend_from_slice(&[0x02, 0x01, n]);
    }
    let body_len = body.len();
    let mut large_der = vec![0x30, 0x82, (body_len >> 8) as u8, (body_len & 0xff) as u8];
    large_der.extend_from_slice(&body);
    large_der.extend_from_slice(b"\r\n\n");
    let lp = d.write("large_padded.der", &large_der);
    assert!(
        ironshell::security::file_holds_private_key(lp.to_str().unwrap()),
        "large (>1024B) padded DER key was missed"
    );

    // Non-padding trailing garbage must NOT match as a DER key.
    let mut garbage = small_der.clone();
    garbage.extend_from_slice(b"NOT_PADDING_DATA");
    let gp = d.write("not_key.bin", &garbage);
    assert!(
        !ironshell::security::file_holds_private_key(gp.to_str().unwrap()),
        "DER header followed by non-padding data false-positived"
    );

    // Padded DER certificate must NOT match as a private key.
    let mut cert_der = vec![
        0x30, 0x0A, 0x30, 0x04, 0xA0, 0x02, 0x02, 0x00, 0x05, 0x00, 0x05, 0x00,
    ];
    cert_der.extend_from_slice(b"\r\n\n");
    let cp = d.write("cert_padded.der", &cert_der);
    assert!(
        !ironshell::security::file_holds_private_key(cp.to_str().unwrap()),
        "padded DER certificate false-positived"
    );
}

// ── M3: Narrowed *_KEYGEN exemption ──────────────────────────────────────

#[test]
fn m3_only_ssh_keygen_and_age_keygen_are_exempt_from_key_redaction() {
    for secret in [
        "SIGNING_KEYGEN",
        "ENCRYPTION_KEYGEN",
        "MASTER_KEYGEN",
        "APP_KEYGEN",
        "DB_KEYGEN",
        "API_KEYGEN",
        "SSH_KEYGEN_SECRET",
    ] {
        assert!(
            ironshell::safety::is_secret_name(secret),
            "{secret} must be classified as a secret name"
        );
        let line = format!("{secret}=SuperSecretVal9988");
        let (redacted, changed) = ironshell::safety::redact_str(&line);
        assert!(changed, "{secret} assignment was not redacted: {redacted}");
        assert!(
            !redacted.contains("SuperSecretVal9988"),
            "{secret} leaked value: {redacted}"
        );
    }

    for tool in [
        "age_keygen",
        "age-keygen",
        "AGE_KEYGEN",
        "ssh_keygen",
        "ssh-keygen",
        "SSH_KEYGEN",
    ] {
        assert!(
            !ironshell::safety::is_secret_name(tool),
            "{tool} must stay exempt"
        );
    }

    for msg in [
        "age_keygen: age-keygen is not installed",
        "ssh_keygen: ssh-keygen is not installed",
    ] {
        let (redacted, changed) = ironshell::safety::redact_str(msg);
        assert!(
            !changed && redacted == msg,
            "tool error should stay unredacted: {redacted}"
        );
    }
}

// ── M4: monitor_perf_stat single-approval & distinct argv tokens ─────────

fn extract_approval_token(text: &str) -> Option<String> {
    let idx = text.find("apv_")?;
    let tail = &text[idx..];
    let end = tail
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(tail.len());
    Some(tail[..end].to_string())
}

#[test]
fn m4_monitor_perf_stat_single_approval_and_distinct_argv_tokens() {
    let d = Dirs::new("m4_perf_stat");
    let (expr1, expr2) = if cfg!(windows) {
        (
            r#"monitor_perf_stat(["cmd", "/C", "echo", "a", "b"])"#,
            r#"monitor_perf_stat(["cmd", "/C", "echo", "a b"])"#,
        )
    } else {
        (
            r#"monitor_perf_stat(["/bin/echo", "a", "b"])"#,
            r#"monitor_perf_stat(["/bin/echo", "a b"])"#,
        )
    };

    let out1 = d
        .cmd_agent(&["--timeout", "60", "-c", expr1])
        .output()
        .expect("run perf_stat 1");
    let text1 = both(&out1);
    assert!(text1.contains("E_NEEDS_APPROVAL"), "{text1}");
    assert!(text1.contains("monitor_perf_stat"), "{text1}");
    let tok1 = extract_approval_token(&text1).expect("token 1");

    let out2 = d
        .cmd_agent(&["--timeout", "60", "-c", expr2])
        .output()
        .expect("run perf_stat 2");
    let text2 = both(&out2);
    assert!(text2.contains("E_NEEDS_APPROVAL"), "{text2}");
    let tok2 = extract_approval_token(&text2).expect("token 2");

    assert_ne!(
        tok1, tok2,
        "distinct argv boundaries must produce distinct approval tokens: {tok1} vs {tok2}"
    );

    // Approving tok1 must NOT trigger a second approval deadlock on expr1.
    let approved1 = d
        .cmd_agent(&["--timeout", "60", "-c", expr1])
        .env("IRONSHELL_APPROVE", &tok1)
        .output()
        .expect("run approved perf_stat 1");
    let approved_text1 = both(&approved1);
    assert!(
        !approved_text1.contains("E_NEEDS_APPROVAL"),
        "double-approval deadlock on monitor_perf_stat: {approved_text1}"
    );
    if cfg!(windows) {
        assert!(approved1.status.success(), "{approved_text1}");
    }

    // Approving tok1 must NOT authorize expr2 (different argv boundaries).
    let cross = d
        .cmd_agent(&["--timeout", "60", "-c", expr2])
        .env("IRONSHELL_APPROVE", &tok1)
        .output()
        .expect("run cross-token perf_stat 2");
    let cross_text = both(&cross);
    assert!(
        cross_text.contains("E_NEEDS_APPROVAL"),
        "tok1 must not authorize expr2: {cross_text}"
    );
}

// ── M6: --explain matches runtime denials on .git/config & audit.log ─────

#[test]
fn m6_explain_denies_git_control_audit_log_and_governance_writes() {
    let d = Dirs::new("m6_explain");
    d.write(".git/config", b"[core]\n\trepositoryformatversion = 0\n");
    d.write("normal.txt", b"hello\n");

    let must_deny = [
        r#"file_write(".git/config", "x")"#,
        r#"file_write(".ironshell/audit.log", "x")"#,
        r#"file_write(".ironshell/rbac.toml", "x")"#,
        r#"file_append(".git/hooks/pre-commit", "x")"#,
        r#"rm(".git/config")"#,
        r#"file_copy("normal.txt", ".git/config")"#,
    ];
    for code in must_deny {
        // With --agent --workspace
        let out_agent = d
            .cmd_agent(&["--explain", "-c", code])
            .output()
            .expect("explain agent");
        let report_agent: serde_json::Value =
            serde_json::from_slice(&out_agent.stdout).expect("json");
        assert_eq!(
            report_agent["decision"], "deny",
            "agent --explain missed denial for {code}: {report_agent}"
        );

        // Even without --agent (only --workspace), --explain reports agent-mode decisions
        let out_ws = d
            .cmd_human(&[
                "--workspace",
                d.ws().to_str().unwrap(),
                "--explain",
                "-c",
                code,
            ])
            .output()
            .expect("explain ws");
        let report_ws: serde_json::Value = serde_json::from_slice(&out_ws.stdout).expect("json");
        assert_eq!(
            report_ws["decision"], "deny",
            "human --explain missed agent denial for {code}: {report_ws}"
        );
    }

    // Verify runtime also denies .git/config and .ironshell/audit.log
    for code in [
        r#"file_write(".git/config", "x")"#,
        r#"file_write(".ironshell/audit.log", "x")"#,
    ] {
        let run = d
            .cmd_agent(&["--timeout", "60", "-c", code])
            .output()
            .expect("run");
        assert!(!run.status.success(), "{code}: {}", both(&run));
    }

    // Reads of non-key .git/config and writes to normal files remain allowed.
    for code in [
        r#"file_write("normal.txt", "x")"#,
        r#"file.read(".git/config")"#,
        r#"cat(".git/config")"#,
        r#"file_copy(".git/config", "copy.txt")"#,
    ] {
        let out = d
            .cmd_agent(&["--explain", "-c", code])
            .output()
            .expect("explain allow");
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
        assert_eq!(
            report["decision"], "allow",
            "false denial for {code}: {report}"
        );
    }

    // POSIX --explain -b also denies .git/config and .ironshell/audit.log even without --agent
    for script in ["echo x > .git/config", "echo x > .ironshell/audit.log"] {
        let out = d
            .cmd_human(&[
                "--workspace",
                d.ws().to_str().unwrap(),
                "--explain",
                "-b",
                "-c",
                script,
            ])
            .output()
            .expect("explain -b");
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
        assert_eq!(
            report["decision"], "deny",
            "--explain -b missed denial for {script}: {report}"
        );
    }
}

// ── L4: ssh_copy_id checks workspace containment before existence ────────

#[test]
fn l4_ssh_copy_id_returns_outside_workspace_for_missing_outside_file() {
    let d = Dirs::new("l4_ssh_copy_id");
    let missing_outside = d
        .outside()
        .join("definitely_nonexistent_80a.pub")
        .to_string_lossy()
        .replace('\\', "/");
    let code = format!(r#"ssh_copy_id("user@example.com", "{missing_outside}")"#);
    let out = d
        .cmd_agent(&["--timeout", "60", "-c", &code])
        .env("IRONSHELL_APPROVE_ALL", "1")
        .output()
        .expect("run ssh_copy_id");
    let text = both(&out);
    assert!(!out.status.success(), "{text}");
    assert!(
        text.contains("E_OUTSIDE_WORKSPACE"),
        "expected E_OUTSIDE_WORKSPACE instead of E_NOT_FOUND oracle, got: {text}"
    );
    assert!(!text.contains("E_NOT_FOUND"), "{text}");
}
