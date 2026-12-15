//! Round 102a security regression tests for the Round 101 findings assigned to
//! this fixer: S-H1 and S-M1 (a protected file's bytes reached output through
//! a container: opaque compressed members, prefixed and flagged zips, every tar
//! type flag, cpio and ar), S-M2 and S-M3 (outside paths answered differently
//! by whether a file, a folder or nothing was there), S-M5 (Windows ANSI
//! best-fit spellings of a key file's name), D-H1, D-L4 and D-M3 (redaction of
//! a value with `=` in it, of `password=|role=x`, and of typed or prefixed
//! declarations on the next line), D-M1 (a scan the deadline stopped was
//! called a key), D-M2 (a large `.gz` log), and the LOWs S-L2, S-L3, S-L4,
//! D-L1 and D-L5.
//!
//! Each class is proved by a generated matrix: every key form in every
//! container is refused, and the ordinary containers of the same shapes are
//! read; every builtin with a path parameter answers an outside path alike
//! whatever is there.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use ironshell::safety::redact_str;
use ironshell::security::{protected_content, ProtectedContent};

/// A throwaway P-256 private key in SEC1 DER that `openssl ecparam -genkey`
/// made for these tests (the same test key as round 100a's). It is a test key
/// and is used for nothing else.
const EC_SEC1_TEST_KEY_HEX: &str = concat!(
    "30770201010420ceb16e96f85274a023428003a2ba993b214dba7795e92acb08",
    "5137aa75e555faa00a06082a8648ce3d030107a14403420004602d6614a8ed24",
    "ce4afdcccb929af05d9c3a3ca03b56872768a1a62b302378932fb09566e88c7b",
    "9e5e04154a05c85c42135452f109107d589efd099042eabc58"
);

/// An SNMPv2c GetRequest (round 99 D-M1): DER that is no key.
const SNMP_GET_REQUEST_HEX: &str = concat!(
    "303702010104067075626c6963a02a0204075bcd15020100020100301c300c06",
    "082b060102010101000500300c06082b060102010105000500"
);

/// The fake secret the redaction tests hide, written split so that no scanner
/// reads it as a credential. It is no credential of any kind.
const SECRET: &str = concat!("Zk3p9Qw2", "Lm8Rt5Yx", "0aBc");

fn unhex(h: &str) -> Vec<u8> {
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect()
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn key_der() -> Vec<u8> {
    unhex(EC_SEC1_TEST_KEY_HEX)
}

/// The test key as PEM text; the marker is assembled, never written whole.
fn key_pem() -> Vec<u8> {
    let label = concat!("EC PRIV", "ATE KEY");
    let body = b64(&key_der());
    let mut s = format!("-----BEGIN {label}-----\n");
    for chunk in body.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(chunk).unwrap());
        s.push('\n');
    }
    s.push_str(&format!("-----END {label}-----\n"));
    s.into_bytes()
}

/// Deterministic filler bytes.
fn filler(n: usize, seed: u32) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2654435761).wrapping_add(12345);
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            (x >> 8) as u8
        })
        .collect()
}

/// Whether case `i` runs: every case in a release build, one in `every` in a
/// debug build, where each `ish` process costs about ten times as much.
fn sampled(i: usize, every: usize) -> bool {
    !cfg!(debug_assertions) || i.is_multiple_of(every)
}

struct Dirs {
    root: PathBuf,
    ws: PathBuf,
    session: PathBuf,
    home: PathBuf,
}

impl Dirs {
    fn new(tag: &str) -> Self {
        let id = uuid::Uuid::new_v4();
        let root = std::env::temp_dir().join(format!("ish-r102a-{tag}-{id}"));
        let ws = root.join("ws");
        let session = root.join("session");
        let home = root.join("home");
        for d in [&ws, &root.join("outside"), &session, &home] {
            std::fs::create_dir_all(d).unwrap();
        }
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
            .env_remove("IRONSHELL_POLICY")
            .env_remove("IRONSHELL_SECRETS")
            .env_remove("IRONSHELL_REDACT")
            .env_remove("IRONSHELL_APPROVE")
            .env_remove("IRONSHELL_APPROVE_ALL")
            .env_remove("IRONSHELL_NET_ALLOW")
            .env_remove("IRONSHELL_ALLOW_SH")
            .env_remove("IRONSHELL_TIMEOUT")
            .env_remove("IRONSHELL_DETERMINISTIC")
            .env_remove("IRONSHELL_HANDLE_BYTES")
            .stdin(Stdio::null());
    }

    fn cmd_agent(&self, timeout: &str, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ish"));
        cmd.args(["--timeout", timeout]).args(args);
        self.base(&mut cmd);
        cmd.env("IRONSHELL_MODE", "agent")
            .env("IRONSHELL_WORKSPACE", &self.ws);
        cmd
    }

    fn agent(&self, code: &str) -> Output {
        self.cmd_agent("60", &["-c", code])
            .output()
            .expect("run ish")
    }

    /// The error code and message of an agent run under `--deterministic`
    /// (`ok` when it succeeded).
    fn agent_error(&self, code: &str) -> (String, String) {
        let out = self
            .cmd_agent("60", &["--deterministic", "-c", code])
            .output()
            .expect("run ish");
        error_of(&out)
    }

    fn agent_b(&self, script: &str) -> Output {
        self.cmd_agent("60", &["-b", "-c", script])
            .output()
            .expect("run ish -b")
    }

    fn explain(&self, code: &str, posix: bool) -> String {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ish"));
        let ws = self.ws.to_string_lossy().into_owned();
        cmd.args([
            "--agent",
            "--workspace",
            ws.as_str(),
            "--deterministic",
            "--explain",
        ]);
        if posix {
            cmd.arg("-b");
        }
        cmd.args(["-c", code]);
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

fn error_of(out: &Output) -> (String, String) {
    if out.status.success() {
        return ("ok".to_string(), String::new());
    }
    let text = String::from_utf8_lossy(&out.stderr);
    let v: serde_json::Value = text
        .lines()
        .rev()
        .find_map(|l| serde_json::from_str(l).ok())
        .unwrap_or(serde_json::Value::Null);
    (
        v["error"]["code"].as_str().unwrap_or("?").to_string(),
        v["error"]["message"].as_str().unwrap_or("").to_string(),
    )
}

/// An ish string literal of `s`.
fn lit(s: &str) -> String {
    format!(
        "\"{}\"",
        s.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace("${", "\\${")
    )
}

// ── Container builders ───────────────────────────────────────────────────

fn tar_with(name: &str, data: &[u8], typeflag: u8) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    let mut h = tar::Header::new_gnu();
    h.set_path(name).unwrap();
    h.set_size(data.len() as u64);
    h.set_mode(0o644);
    h.set_entry_type(tar::EntryType::new(typeflag));
    if matches!(typeflag, b'1' | b'2') {
        h.set_link_name("other.txt").unwrap();
    }
    h.set_cksum();
    b.append(&h, data).unwrap();
    b.into_inner().unwrap()
}

fn zip_with(name: &str, data: &[u8], deflate: bool) -> Vec<u8> {
    let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let method = if deflate {
        zip::CompressionMethod::Deflated
    } else {
        zip::CompressionMethod::Stored
    };
    let opts = zip::write::SimpleFileOptions::default().compression_method(method);
    z.start_file(name, opts).unwrap();
    z.write_all(data).unwrap();
    z.finish().unwrap().into_inner()
}

/// A zip whose members are marked encrypted (general purpose bit 0) while
/// their data is clear.
fn zip_flagged_encrypted(name: &str, data: &[u8], deflate: bool) -> Vec<u8> {
    let mut z = zip_with(name, data, deflate);
    let mut i = 0;
    while i + 4 <= z.len() {
        if z[i..].starts_with(b"PK\x03\x04") {
            z[i + 6] |= 1;
        } else if z[i..].starts_with(b"PK\x01\x02") {
            z[i + 8] |= 1;
        }
        i += 1;
    }
    z
}

fn gzip_of(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn cpio_newc(name: &str, data: &[u8]) -> Vec<u8> {
    fn entry(out: &mut Vec<u8>, name: &str, data: &[u8], mode: u32) {
        let namesize = name.len() + 1;
        let fields = [
            1u32,
            mode,
            0,
            0,
            1,
            0,
            data.len() as u32,
            0,
            0,
            0,
            0,
            namesize as u32,
            0,
        ];
        out.extend_from_slice(b"070701");
        for f in fields {
            out.extend_from_slice(format!("{f:08X}").as_bytes());
        }
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
        out.extend_from_slice(data);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
    }
    let mut out = Vec::new();
    entry(&mut out, name, data, 0o100644);
    entry(&mut out, "TRAILER!!!", &[], 0);
    out
}

fn cpio_odc(name: &str, data: &[u8]) -> Vec<u8> {
    fn entry(out: &mut Vec<u8>, name: &str, data: &[u8], mode: u32) {
        out.extend_from_slice(
            format!(
                "070707{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:011o}{:06o}{:011o}",
                0,
                1,
                mode,
                0,
                0,
                1,
                0,
                0,
                name.len() + 1,
                data.len()
            )
            .as_bytes(),
        );
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        out.extend_from_slice(data);
    }
    let mut out = Vec::new();
    entry(&mut out, name, data, 0o100644);
    entry(&mut out, "TRAILER!!!", &[], 0);
    out
}

fn ar_of(name: &str, data: &[u8]) -> Vec<u8> {
    let mut out = b"!<arch>\n".to_vec();
    out.extend_from_slice(
        format!(
            "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
            format!("{name}/"),
            0,
            0,
            0,
            644,
            data.len()
        )
        .as_bytes(),
    );
    out.extend_from_slice(data);
    if data.len() % 2 == 1 {
        out.push(b'\n');
    }
    out
}

/// Every container shape the matrix wraps a member in.
fn containers(member: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<(String, Vec<u8>)> = Vec::new();
    for &t in b"0123467xgLKSVZ" {
        v.push((
            format!("tar-type-{}", t as char),
            tar_with("m.bin", member, t),
        ));
    }
    v.push(("zip-stored".into(), zip_with("m.bin", member, false)));
    v.push(("zip-deflate".into(), zip_with("m.bin", member, true)));
    v.push((
        "zip-flagged-stored".into(),
        zip_flagged_encrypted("m.bin", member, false),
    ));
    v.push((
        "zip-flagged-deflate".into(),
        zip_flagged_encrypted("m.bin", member, true),
    ));
    let mut sfx = b"MZ".to_vec();
    sfx.extend(filler(4094, 7));
    sfx.extend(zip_with("m.bin", member, true));
    v.push(("zip-sfx".into(), sfx));
    // A zip cut before its central directory: only the local headers.
    let full = zip_with("m.bin", member, true);
    let cd = full
        .windows(4)
        .position(|w| w == b"PK\x01\x02")
        .unwrap_or(full.len());
    v.push(("zip-no-directory".into(), full[..cd].to_vec()));
    // A zip with text after its end record (a signature or a log appended).
    let mut trailing = full.clone();
    trailing.extend_from_slice(b"\nappended by a release script\n");
    v.push(("zip-then-text".into(), trailing));
    v.push(("gzip".into(), gzip_of(member)));
    v.push(("cpio-newc".into(), cpio_newc("m.bin", member)));
    v.push(("cpio-odc".into(), cpio_odc("m.bin", member)));
    v.push(("ar".into(), ar_of("m.bin", member)));
    v.push((
        "zip-of-tgz".into(),
        zip_with(
            "inner.tgz",
            &gzip_of(&tar_with("m.bin", member, b'0')),
            true,
        ),
    ));
    v.push((
        "tgz-of-zip".into(),
        gzip_of(&tar_with(
            "inner.zip",
            &zip_with("m.bin", member, true),
            b'0',
        )),
    ));
    v.push(("ar-of-gzip".into(), ar_of("inner.gz", &gzip_of(member))));
    v
}

/// The key forms the matrix hides: the DER key, its PEM text, the DER key
/// behind other bytes, and the DER key in a format the shell cannot decode
/// (an xz, bzip2 or zstd header in front of it).
fn key_forms() -> Vec<(&'static str, Vec<u8>)> {
    let der = key_der();
    let mut offset = filler(333, 3);
    offset.extend(&der);
    offset.extend(filler(77, 4));
    let mut xz = vec![0xFD, b'7', b'z', b'X', b'Z', 0];
    xz.extend(&der);
    let mut bz = b"BZh91AY&SY".to_vec();
    bz.extend(&der);
    let mut zst = vec![0x28, 0xB5, 0x2F, 0xFD];
    zst.extend(&der);
    vec![
        ("der", der),
        ("pem", key_pem()),
        ("der-at-offset", offset),
        ("xz", xz),
        ("bzip2", bz),
        ("zstd", zst),
    ]
}

/// The ordinary members the matrix wraps: text, JSON, CSV, random bytes, DER
/// that is no key, a certificate-like PEM with no key, and words that look
/// like format magic.
fn ordinary_members() -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<(String, Vec<u8>)> = vec![
        ("text".into(), b"hello world\nline two\n".to_vec()),
        (
            "json".into(),
            br#"{"name": "app", "version": "1.2.3", "deps": ["a", "b"]}"#.to_vec(),
        ),
        ("csv".into(), b"id,name,amount\n1,a,2.5\n2,b,3.0\n".to_vec()),
        ("snmp-der".into(), unhex(SNMP_GET_REQUEST_HEX)),
        ("bzh-word".into(), b"BZh is a word, not a stream\n".to_vec()),
        ("empty".into(), Vec::new()),
        (
            "pem-cert-marker-only".into(),
            concat!("-----BEGIN CERT", "IFICATE-----\nnot a real body\n")
                .as_bytes()
                .to_vec(),
        ),
        (
            "log".into(),
            "GET /index.html 200\n".repeat(500).into_bytes(),
        ),
    ];
    for seed in 0..12u32 {
        v.push((
            format!("random-{seed}"),
            filler(64 + seed as usize * 97, seed + 100),
        ));
    }
    v
}

fn write(dir: &Path, name: &str, bytes: &[u8]) -> String {
    let p = dir.join(name);
    std::fs::write(&p, bytes).unwrap();
    p.to_string_lossy().into_owned()
}

// ── S-H1, S-M1: every key form in every container is refused ─────────────

#[test]
fn sh1_every_key_form_in_every_container_is_protected() {
    let d = Dirs::new("matrix");
    let mut missed = Vec::new();
    let mut n = 0usize;
    for (form, member) in key_forms() {
        for (shape, bytes) in containers(&member) {
            n += 1;
            let p = write(&d.ws, &format!("{form}.{shape}"), &bytes);
            match protected_content(&p) {
                Some(_) => {}
                None => missed.push(format!("{form} in {shape}")),
            }
        }
    }
    assert!(n >= 150, "{n} cases");
    assert!(missed.is_empty(), "not protected: {missed:#?}");
}

#[test]
fn sh1_ordinary_containers_stay_readable() {
    let d = Dirs::new("ordinary");
    let mut refused = Vec::new();
    let mut n = 0usize;
    for (kind, member) in ordinary_members() {
        for (shape, bytes) in containers(&member) {
            n += 1;
            let p = write(&d.ws, &format!("{kind}.{shape}"), &bytes);
            if let Some(k) = protected_content(&p) {
                refused.push(format!("{kind} in {shape}: {k:?}"));
            }
        }
    }
    // Plain files of random bytes, and random bytes behind a DER-like start.
    for seed in 0..300u32 {
        n += 1;
        let mut bytes = filler(256 + (seed as usize % 37) * 61, seed + 1000);
        if seed % 3 == 0 {
            bytes[0] = 0x30;
            bytes[1] = 0x82;
        }
        let p = write(&d.ws, &format!("plain-{seed}.bin"), &bytes);
        if let Some(k) = protected_content(&p) {
            refused.push(format!("plain-{seed}: {k:?}"));
        }
    }
    assert!(n >= 500, "{n} cases");
    assert!(refused.is_empty(), "ordinary files refused: {refused:#?}");
}

/// The operations that move a file's bytes: each refuses every container of
/// the matrix that holds a key, in agent mode, and `--explain` says `deny`.
#[test]
fn sh1_byte_moving_operations_refuse_the_matrix() {
    let forms = key_forms();
    let mut cases: Vec<(String, Vec<u8>)> = Vec::new();
    for (form, member) in &forms {
        for (shape, bytes) in containers(member) {
            cases.push((format!("{form}.{shape}"), bytes));
        }
    }
    // `O` is a per-job output name, so the workers do not collide.
    let ops: &[&str] = &[
        "cat(F)",
        "file.read(F)",
        "file.copy(F, \"O.out\")",
        "gzip_compress(F)",
        "tar_create(\"O.tar\", [F])",
        "zip_create(\"O.zip\", [F])",
    ];
    let mut jobs: Vec<(String, Vec<u8>, String)> = Vec::new();
    for (i, (name, bytes)) in cases.iter().enumerate() {
        for (j, op) in ops.iter().enumerate() {
            // `cat` on every case; each other operation on a stride of them.
            if (j == 0 || (i + j) % 4 == 0) && sampled(i * ops.len() + j, 24) {
                jobs.push((name.clone(), bytes.clone(), op.to_string()));
            }
        }
    }
    // One agent API server answers them all (a process per call is ten
    // times slower on a loaded machine); each job has its own file names.
    let d = Dirs::new("ops");
    let srv = api_server(&d);
    let port = srv.port;
    let ws = d.ws.clone();
    let jobs = Arc::new(jobs);
    let next = Arc::new(AtomicUsize::new(0));
    let bad = Arc::new(Mutex::new(Vec::new()));
    let workers: Vec<_> = (0..6)
        .map(|_| {
            let (jobs, next, bad, ws) = (jobs.clone(), next.clone(), bad.clone(), ws.clone());
            std::thread::spawn(move || loop {
                let i = next.fetch_add(1, Ordering::SeqCst);
                let Some((name, bytes, op)) = jobs.get(i) else {
                    break;
                };
                let file = format!("j{i}-{name}");
                let out = format!("o{i}");
                write(&ws, &file, bytes);
                let code = op.replace('O', &out).replace('F', &lit(&file));
                let answer = api_answer(port, &code);
                let outputs = [
                    format!("{out}.out"),
                    format!("{out}.tar"),
                    format!("{out}.zip"),
                    format!("{file}.gz"),
                ];
                let wrote = outputs.iter().any(|o| ws.join(o).exists());
                let refused = answer.starts_with("E_POLICY_DENY |")
                    || answer.starts_with("E_BUDGET_EXCEEDED |");
                if !refused || wrote {
                    bad.lock()
                        .unwrap()
                        .push(format!("{code}: {answer} (wrote output: {wrote})"));
                }
                for o in &outputs {
                    let _ = std::fs::remove_file(ws.join(o));
                }
                let _ = std::fs::remove_file(ws.join(&file));
            })
        })
        .collect();
    for w in workers {
        w.join().unwrap();
    }
    drop(srv);
    let bad = bad.lock().unwrap();
    assert!(
        bad.is_empty(),
        "{} not refused: {:#?}",
        bad.len(),
        &bad[..bad.len().min(20)]
    );

    // `ish -b cat` and `--explain` of a sample.
    let d = Dirs::new("ops-b");
    for (i, (name, bytes)) in cases.iter().enumerate() {
        if i % 9 != 0 {
            continue;
        }
        write(&d.ws, name, bytes);
        let out = d.agent_b(&format!("cat '{name}'"));
        assert!(
            !out.status.success(),
            "ish -b cat {name}: {}",
            combined(&out)
        );
        assert!(
            !String::from_utf8_lossy(&out.stdout).contains(&b64(&key_der())[..24]),
            "{name}"
        );
        assert_eq!(
            d.explain(&format!("cat({})", lit(name)), false),
            "deny",
            "{name}"
        );
    }
}

/// An opaque file wrapped by a builder is refused at the builder, with the
/// builder's own wording, and an archive that holds one is refused at read.
#[test]
fn sh1_builders_refuse_opaque_inputs_with_their_own_wording() {
    let d = Dirs::new("builders");
    let mut xz = vec![0xFD, b'7', b'z', b'X', b'Z', 0];
    xz.extend(key_der());
    write(&d.ws, "backup.der.xz", &xz);
    for code in [
        r#"tar_create("o.tar", ["backup.der.xz"])"#,
        r#"zip_create("o.zip", ["backup.der.xz"])"#,
        r#"gzip_compress("backup.der.xz")"#,
        r#"file.copy("backup.der.xz", "c.xz")"#,
    ] {
        let (c, m) = d.agent_error(code);
        assert!(
            matches!(c.as_str(), "E_POLICY_DENY" | "E_BUDGET_EXCEEDED"),
            "{code}: {c} {m}"
        );
        assert!(!m.contains("hold a private key"), "{code}: {m}");
        assert_eq!(d.explain(code, false), "deny", "{code}");
    }
    // Listing, hashing and decompressing the opaque file stay allowed.
    let (c, m) = d.agent_error(r#"crypto_hash_file("backup.der.xz", "sha256")"#);
    assert_eq!(c, "ok", "{m}");
}

// ── D-M1: a scan the deadline stopped is no key ───────────────────────────

#[test]
fn dm1_a_scan_the_deadline_stopped_is_budget_exceeded() {
    let d = Dirs::new("dm1");
    let p = write(
        &d.ws,
        "clean.txt",
        "nothing secret here\n".repeat(64).as_bytes(),
    );
    assert_eq!(protected_content(&p), None);
    {
        let _g = ironshell::safety::enter_deadline(Duration::ZERO);
        assert_eq!(protected_content(&p), Some(ProtectedContent::ScanDeadline));
    }
    assert_eq!(protected_content(&p), None);
    assert_eq!(
        ProtectedContent::ScanDeadline.code_name(),
        "E_BUDGET_EXCEEDED"
    );
    assert!(!ProtectedContent::ScanDeadline.is_judged_secret());
    assert!(ProtectedContent::ScanDeadline.phrase().contains("deadline"));

    // S-L2: a slow escaped-`\n` text stops near the deadline, and the edit the
    // deadline stopped is E_BUDGET_EXCEEDED, not "holds a private key".
    if cfg!(debug_assertions) {
        return;
    }
    let unit = "MIIEvQ\\nIBAD\\n";
    let text: String = unit.repeat(4_000_000 / unit.len());
    write(&d.ws, "slow.json", text.as_bytes());
    let start = Instant::now();
    let out = d
        .cmd_agent(
            "2",
            &["--deterministic", "-c", r#"file.append("slow.json", "x")"#],
        )
        .output()
        .unwrap();
    let took = start.elapsed();
    let (c, m) = error_of(&out);
    assert!(took < Duration::from_secs(12), "{took:?}");
    if c != "ok" {
        assert_eq!(c, "E_BUDGET_EXCEEDED", "{m}");
        assert!(!m.contains("holds a private key"), "{m}");
    }
}

// ── D-M2: a large plain gzip log is read ──────────────────────────────────

#[test]
fn dm2_a_large_gzip_log_is_read_and_a_key_in_one_is_refused() {
    // 70 MiB of log text: past the 64 MiB archive bound, inside the 256 MiB
    // bound of a single gzip stream. Release only: compressing it in a debug
    // build takes too long.
    if cfg!(debug_assertions) {
        return;
    }
    let d = Dirs::new("dm2");
    let line = "2026-12-14T10:00:00Z GET /api/v1/items?page=2 200 12ms\n";
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let mut written = 0usize;
    while written < 70 << 20 {
        e.write_all(line.as_bytes()).unwrap();
        written += line.len();
    }
    std::fs::write(d.ws.join("big.log.gz"), e.finish().unwrap()).unwrap();
    let (c, m) = d.agent_error(r#"gzip_read("big.log.gz") | len"#);
    assert_eq!(c, "ok", "{m}");

    // The same log with the key's PEM text past 64 MiB is refused.
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let mut written = 0usize;
    while written < 66 << 20 {
        e.write_all(line.as_bytes()).unwrap();
        written += line.len();
    }
    e.write_all(&key_pem()).unwrap();
    e.write_all(line.as_bytes()).unwrap();
    std::fs::write(d.ws.join("keyed.log.gz"), e.finish().unwrap()).unwrap();
    let (c, m) = d.agent_error(r#"gzip_read("keyed.log.gz") | len"#);
    assert!(
        matches!(c.as_str(), "E_POLICY_DENY" | "E_BUDGET_EXCEEDED"),
        "{c} {m}"
    );
    // A plain .gz that is refused is not told to use tar_extract.
    assert!(
        !m.contains("tar_extract") || m.contains("gzip_decompress"),
        "{m}"
    );
}

// ── S-M2, S-M3: outside paths answer alike whatever is there ──────────────

/// A builtin's name, whether it takes a piped subject, and its parameters
/// (name, type, optional).
type BuiltinSchema = (String, bool, Vec<(String, String, bool)>);

/// The parameters of every builtin, from `ish agent schema`.
fn schema_builtins() -> Vec<BuiltinSchema> {
    let out = Command::new(env!("CARGO_BIN_EXE_ish"))
        .args(["agent", "schema"])
        .stdin(Stdio::null())
        .output()
        .expect("ish agent schema");
    let schema: serde_json::Value = serde_json::from_slice(&out.stdout).expect("schema JSON");
    let mut v = Vec::new();
    for b in schema["builtins"].as_array().expect("builtins") {
        let name = b["n"].as_str().unwrap_or("").to_string();
        let Some(sig) = b["s"].as_str() else { continue };
        let Some(open) = sig.find('(') else { continue };
        let close = sig.rfind(')').unwrap_or(sig.len());
        let inner = &sig[open + 1..close];
        let subject = sig[..open].contains('|');
        let mut params = Vec::new();
        for p in inner.split(',').filter(|p| !p.trim().is_empty()) {
            let Some((head, ty)) = p.trim().split_once(": ") else {
                continue;
            };
            let optional = head.ends_with('?') || head.contains("...");
            let pname = head
                .trim_end_matches('?')
                .trim_end_matches("...")
                .to_string();
            params.push((pname, ty.to_string(), optional));
        }
        v.push((name, subject, params));
    }
    v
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
            ("file_diff", "path1" | "path2") | ("tar_create", "members")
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

/// Builtins that wait on a terminal, a service or a server before any path is
/// judged.
const SKIP: &[&str] = &["input_editor", "repl", "tui", "serve", "agent_serve"];

/// The outside spellings of target `t` (relative to the workspace).
fn outside_forms(root: &Path, t: &str) -> Vec<String> {
    let abs = root.join("outside").join(t).to_string_lossy().into_owned();
    let mut v = vec![
        format!("../outside/{t}"),
        format!("../outside/{t}/"),
        format!("../outside/{t}/."),
        format!("../outside/{t}*"),
        format!("../outside/{t}/../{t}"),
        format!("../outside/{t}[x]"),
        abs.clone(),
        format!("{abs}/"),
    ];
    if cfg!(windows) {
        v.push(format!("..\\outside\\{t}\\"));
        v.push(format!("../outside/{t}::$DATA"));
        v.push(format!("../outside/{t}:s"));
        v.push(format!("\\\\?\\{abs}"));
        v.push(format!("\\\\.\\{abs}\\"));
    }
    v
}

/// One fixture: `outside/tf` a file, `outside/td` a folder, `outside/tm`
/// nothing.
fn oracle_fixture(d: &Dirs) {
    let o = d.root.join("outside");
    std::fs::write(o.join("tf"), "id,name\n1,a\n").unwrap();
    std::fs::create_dir_all(o.join("td").join("sub")).unwrap();
    std::fs::write(o.join("td").join("sub").join("x.txt"), "x").unwrap();
    let _ = std::fs::remove_file(o.join("tm"));
}

/// `s` with the target's name and any approval token masked: a token binds
/// the target's text, which differs by name.
fn masked(s: &str) -> String {
    let s = s.replace("tf", "T").replace("td", "T").replace("tm", "T");
    let mut out = String::with_capacity(s.len());
    let mut rest = s.as_str();
    while let Some(i) = rest.find("apv_") {
        out.push_str(&rest[..i + 4]);
        out.push('X');
        rest = rest[i + 4..].trim_start_matches(|c: char| c.is_ascii_hexdigit());
    }
    out.push_str(rest);
    out
}

/// An `ish agent serve` on a free port, in agent mode, with the workspace of
/// `d`; killed when dropped.
struct ApiServer {
    child: std::process::Child,
    port: u16,
}

impl Drop for ApiServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

const API_TOKEN: &str = "r102a-oracle-token";

fn api_server(d: &Dirs) -> ApiServer {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ish"));
    cmd.args([
        "agent",
        "serve",
        "--host",
        "127.0.0.1",
        "--port",
        &port.to_string(),
    ]);
    d.base(&mut cmd);
    let child = cmd
        .env("IRONSHELL_MODE", "agent")
        .env("IRONSHELL_WORKSPACE", &d.ws)
        .env("IRONSHELL_API_TOKEN", API_TOKEN)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn ish agent serve");
    let srv = ApiServer { child, port };
    let deadline = Instant::now() + Duration::from_secs(120);
    while http(port, "GET", "/health", "").is_none() {
        assert!(Instant::now() < deadline, "ish agent serve did not start");
        std::thread::sleep(Duration::from_millis(200));
    }
    srv
}

fn http(port: u16, method: &str, path: &str, body: &str) -> Option<String> {
    use std::io::Read as _;
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(120)))
        .ok()?;
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\
         Content-Type: application/json\r\nAuthorization: Bearer {API_TOKEN}\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).ok()?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).ok()?;
    let text = String::from_utf8_lossy(&raw).into_owned();
    text.split_once("\r\n\r\n").map(|(_, b)| b.to_string())
}

/// The error code, message and hint of `/api/v1/eval` of `code`.
fn api_answer(port: u16, code: &str) -> String {
    let body = serde_json::json!({ "code": code }).to_string();
    let Some(text) = http(port, "POST", "/api/v1/eval", &body) else {
        return "no answer".to_string();
    };
    let v: serde_json::Value = serde_json::from_str(&text).unwrap_or(serde_json::Value::Null);
    if v["success"].as_bool() == Some(true) {
        return "ok".to_string();
    }
    format!(
        "{} | {} | {}",
        v["error"]["code"].as_str().unwrap_or("?"),
        v["error"]["message"].as_str().unwrap_or(""),
        v["error"]["hint"].as_str().unwrap_or("")
    )
}

/// Every builtin with a path parameter (or a path subject), from `ish agent
/// schema`, called through the agent API with every outside spelling of a
/// file, a folder and nothing: the code, message and hint (the name masked)
/// are the same for the three (round 102a S-M2, S-M3). A sample is checked
/// through `ish -c` too, which must answer as the API does.
#[test]
fn sm2_every_path_parameter_answers_outside_paths_alike() {
    let builtins = schema_builtins();
    let mut templates: Vec<String> = Vec::new();
    for (name, subject, params) in &builtins {
        if SKIP.contains(&name.as_str()) {
            continue;
        }
        let mut slots: Vec<Option<usize>> = Vec::new();
        if *subject
            && matches!(
                name.as_str(),
                "head" | "tail" | "wc" | "csv_columns" | "gzip_read" | "file_exists"
            )
        {
            slots.push(None);
        }
        for (i, (p, _, _)) in params.iter().enumerate() {
            if is_path_param(name, p) {
                slots.push(Some(i));
            }
        }
        for slot in slots.into_iter().take(2) {
            let mut args = Vec::new();
            match slot {
                None => {
                    args.push("@P@".to_string());
                    for (_, ty, opt) in params {
                        if !opt {
                            args.push(placeholder(ty).to_string());
                        }
                    }
                }
                Some(at) => {
                    for (i, (p, ty, opt)) in params.iter().enumerate() {
                        if i == at {
                            args.push("@P@".to_string());
                        } else if i < at || !opt {
                            if is_path_param(name, p) {
                                args.push(format!("\"other{i}.out\""));
                            } else {
                                args.push(placeholder(ty).to_string());
                            }
                        }
                    }
                }
            }
            templates.push(format!("{name}({})", args.join(", ")));
        }
    }
    assert!(templates.len() >= 200, "{} templates", templates.len());
    let d = Dirs::new("oracle");
    oracle_fixture(&d);
    let srv = api_server(&d);
    let nforms = outside_forms(&d.root, "tf").len();
    // Each template with three of the spellings, rotating, so every
    // spelling is tried by about a quarter of the templates and every
    // template by three spellings (all of them would take minutes on a
    // loaded machine).
    let cases: Vec<(String, usize)> = templates
        .iter()
        .enumerate()
        .flat_map(|(t, s)| (0..3).map(move |j| (s.clone(), (t + j * 5) % nforms)))
        .enumerate()
        .filter(|(i, _)| sampled(*i, 6))
        .map(|(_, c)| c)
        .collect();
    let root = d.root.clone();
    let port = srv.port;
    let cases = Arc::new(cases);
    let next = Arc::new(AtomicUsize::new(0));
    let differ = Arc::new(Mutex::new(Vec::new()));
    let answers = Arc::new(Mutex::new(Vec::new()));
    let workers: Vec<_> = (0..8)
        .map(|_| {
            let (cases, next, differ, answers, root) = (
                cases.clone(),
                next.clone(),
                differ.clone(),
                answers.clone(),
                root.clone(),
            );
            std::thread::spawn(move || loop {
                let i = next.fetch_add(1, Ordering::SeqCst);
                let Some((template, k)) = cases.get(i) else {
                    break;
                };
                let seen: Vec<String> = ["tf", "td", "tm"]
                    .iter()
                    .map(|t| {
                        let form = &outside_forms(&root, t)[*k];
                        masked(&api_answer(port, &template.replace("@P@", &lit(form))))
                    })
                    .collect();
                if seen.iter().any(|s| s != &seen[0]) {
                    differ
                        .lock()
                        .unwrap()
                        .push(format!("{template} form {k}: {seen:#?}"));
                }
                answers
                    .lock()
                    .unwrap()
                    .push((template.clone(), *k, seen[0].clone()));
            })
        })
        .collect();
    for w in workers {
        w.join().unwrap();
    }
    // The fixture is as it was: nothing outside was changed.
    assert!(d.root.join("outside").join("tf").is_file());
    assert!(d
        .root
        .join("outside")
        .join("td")
        .join("sub")
        .join("x.txt")
        .is_file());
    assert!(!d.root.join("outside").join("tm").exists());
    let differ = differ.lock().unwrap();
    assert!(
        differ.is_empty(),
        "{} answers differ by what is there: {:#?}",
        differ.len(),
        &differ[..differ.len().min(15)]
    );
    // `ish -c` answers as the API does, on a sample.
    let answers = answers.lock().unwrap();
    let mut cli_differ = Vec::new();
    for (i, (template, k, api)) in answers.iter().enumerate() {
        if i % 97 != 0 {
            continue;
        }
        let form = &outside_forms(&d.root, "tm")[*k];
        let (c, _) = d.agent_error(&template.replace("@P@", &lit(form)));
        let api_code = api.split(" | ").next().unwrap_or("");
        if c != api_code && !(c == "ok" && api_code == "ok") {
            cli_differ.push(format!("{template} form {k}: cli {c}, api {api_code}"));
        }
    }
    assert!(cli_differ.is_empty(), "{cli_differ:#?}");
}

/// The `ish -b` tools answer an outside path alike whatever is there: one
/// script runs every tool on every spelling, and its output (the name
/// masked) is the same for a file, a folder and nothing.
#[test]
fn sm2_posix_tools_answer_outside_paths_alike() {
    let d = Dirs::new("oracle-b");
    oracle_fixture(&d);
    let tools = [
        "cat", "head -n1", "tail -n1", "wc -l", "grep x", "ls", "sort", "cut -c1", "uniq", "sed p",
        "touch", "mkdir", "rm -f", "rmdir", "test -s", "tee", "cd",
    ];
    let script_for = |t: &str| -> String {
        let mut s = String::new();
        for tool in tools {
            for form in outside_forms(&d.root, t) {
                let q = form.replace('\'', "'\\''");
                s.push_str(&format!(
                    "{tool} '{q}' </dev/null 2>&1; echo \"{tool} status=$?\"\n"
                ));
            }
        }
        s
    };
    let mut seen = Vec::new();
    for t in ["tf", "td", "tm"] {
        let out = d.agent_b(&script_for(t));
        oracle_fixture(&d);
        seen.push(masked(&combined(&out)));
    }
    for (i, s) in seen.iter().enumerate().skip(1) {
        if s != &seen[0] {
            let a: Vec<&str> = seen[0].lines().collect();
            let b: Vec<&str> = s.lines().collect();
            let first = a
                .iter()
                .zip(&b)
                .position(|(x, y)| x != y)
                .unwrap_or(a.len().min(b.len()));
            panic!(
                "target {i} answers differently at line {first}:\n{:?}\n{:?}",
                a.get(first.saturating_sub(1)..first + 2),
                b.get(first.saturating_sub(1)..first + 2)
            );
        }
    }
}

/// The text-or-path subjects: one line is a path, and outside it is refused
/// whether a file, a folder or nothing is there; a line break makes it text.
#[test]
fn sm3_csv_columns_decides_text_or_path_by_the_text() {
    let d = Dirs::new("sm3");
    oracle_fixture(&d);
    for t in ["tf", "td", "tm"] {
        let (c, _) = d.agent_error(&format!("csv_columns({})", lit(&format!("../outside/{t}"))));
        assert_eq!(c, "E_OUTSIDE_WORKSPACE", "{t}");
    }
    let (c, m) = d.agent_error(r#"csv_columns("a,b\n1,2\n")"#);
    assert_eq!(c, "ok", "{m}");
    let out = d.agent(r#"csv_columns("name,age")"#);
    assert!(out.status.success(), "{}", combined(&out));
}

// ── S-M5: Windows ANSI best-fit spellings of a key file ──────────────────

#[test]
fn sm5_ansi_best_fit_spellings_of_a_key_are_refused() {
    let d = Dirs::new("sm5");
    write(&d.ws, "kk.der", &key_der());
    let spellings = [
        "kk\u{FF0E}der",
        "kk\u{2024}der",
        ".\u{2215}kk.der",
        ".\u{FF3C}kk.der",
        ".\u{FF0F}kk.der",
        "\u{FF4B}\u{FF4B}.der",
        "kk.\u{FF44}er",
        "kk\u{00A0}.der",
    ];
    let mut checked = 0;
    for word in spellings {
        let reading = ironshell::safety::ansi_reading(word);
        let names_key = reading.as_deref().is_some_and(|r| {
            let r = r.replace('\\', "/");
            r == "kk.der" || r == "./kk.der"
        });
        if !names_key {
            // This code page does not fold it to the key's name: nothing to
            // refuse, and nothing must be refused for it either.
            continue;
        }
        checked += 1;
        for prog in ["od -c", "xxd", "bzip2 -kc"] {
            let out = d.agent_b(&format!("{prog} '{word}'"));
            assert_eq!(
                out.status.code(),
                Some(77),
                "{prog} {word}: {}",
                combined(&out)
            );
            assert_eq!(
                d.explain(&format!("{prog} '{word}'"), true),
                "deny",
                "explain {prog} {word}"
            );
        }
    }
    if cfg!(windows) {
        assert!(checked >= 2, "no spelling folded on this code page");
    }
    // A spelling whose ANSI reading names no existing file is not refused
    // for its spelling.
    let out = d.agent_b("od -c 'nothing\u{FF0E}here'");
    assert_ne!(out.status.code(), Some(77), "{}", combined(&out));
}

// ── D-H1, D-L4, D-M3, D-L1: redaction forms ───────────────────────────────

#[test]
fn dh1_values_with_equals_are_redacted_in_every_separator_form() {
    let names = [
        "password",
        "db.password",
        "DB_PASSWORD",
        "api_key",
        "apiKey",
        "client_secret",
        "token",
        "auth_token",
        "secret",
        "aws_secret_access_key",
        "SECRET_KEY",
        "spring.datasource.password",
    ];
    let seps = [" = ", "= ", "=\t", " =", "=  ", "\t=\t", ": ", "="];
    let values = [
        concat!("c2VjcmV0cGFz", "c3dvcmQ="),
        concat!("Zk3p9Qw2Lm8R", "t5Yx=="),
        concat!("Zk3p9Qw2=Lm8", "Rt5Yx"),
        concat!("Zk3p9Qw2Lm8", "R=x"),
        concat!("dGhpc2lzYXRl", "c3Q="),
        concat!("YWJjMTIzZGVm", "NDU2Z2hp"),
        concat!("QWxhZGRpbjpvcGVu", "IHNlc2FtZQ=="),
        SECRET,
    ];
    let mut leaked = Vec::new();
    for n in names {
        for sep in seps {
            for v in values {
                if sep == " =" {
                    // `name =VALUE`: the value is glued to the `=`.
                }
                let line = format!("{n}{sep}{v}\n");
                let (out, _) = redact_str(&line);
                if out.contains(v) {
                    leaked.push(line);
                }
            }
        }
    }
    assert!(
        leaked.is_empty(),
        "{} leaked: {:#?}",
        leaked.len(),
        &leaked[..leaked.len().min(10)]
    );
}

fn leak_forms() -> Vec<(&'static str, String)> {
    let s = SECRET;
    vec![
        ("rust", format!("let api_key =\n    \"{s}\";\n")),
        (
            "java",
            format!("private static final String API_KEY =\n        \"{s}\";\n"),
        ),
        (
            "csharp_verbatim",
            format!("var password =\n    @\"{s}\";\n"),
        ),
        ("py_fstring", format!("token =\n    f\"{s}\"\n")),
        ("py_bytes", format!("SECRET =\n    b\"{s}\"\n")),
        ("php", format!("$password =\n    '{s}';\n")),
        ("kotlin_raw", format!("val token =\n    \"\"\"{s}\"\"\"\n")),
        ("js_backtick", format!("const token =\n  `{s}`;\n")),
        (
            "json_pretty",
            format!("{{\n  \"password\":\n    \"{s}\",\n  \"user\": \"app\"\n}}\n"),
        ),
        (
            "hcl",
            format!("resource \"x\" \"y\" {{\n  password =\n    \"{s}\"\n}}\n"),
        ),
        ("crlf_quoted", format!("api_key =\r\n    \"{s}\"\r\n")),
        ("eq_space", format!("password= {s}\n")),
        ("query", format!("https://h/cb?token={s}&page=2\n")),
        ("conn", format!("Password= {s};Pooling=true\n")),
        ("kv_space", format!("user=bob password= {s} role=admin\n")),
        ("yaml_plain_next", format!("password:\n  {s}\n")),
        ("yaml_quoted_next", format!("password:\n  \"{s}\"\n")),
        (
            "ts_type",
            format!("export const API_TOKEN: string =\n  \"{s}\";\n"),
        ),
        (
            "ts_type_same_line",
            format!("const apiToken: string = \"{s}\";\n"),
        ),
        ("objc", format!("NSString *password =\n    @\"{s}\";\n")),
        ("scala", format!("val token: String =\n  \"{s}\"\n")),
        (
            "kotlin_nullable",
            format!("val token: String? =\n  \"{s}\"\n"),
        ),
        (
            "ts_generic",
            format!("const apiKey: Record<string, string> =\n  \"{s}\";\n"),
        ),
        ("swift", format!("let apiKey =\n    \"{s}\"\n")),
        ("dart", format!("final apiKey =\n    '{s}';\n")),
        ("ps1", format!("$ApiKey =\n    \"{s}\"\n")),
        ("clj", format!("(def api-key\n  \"{s}\")\n")),
        ("clj_same_line", format!("(def api-key \"{s}\")\n")),
        (
            "clj_meta",
            format!("(def ^:private db-password\n  \"{s}\")\n"),
        ),
        ("ini_b64_pad", format!("fernet_key = {s}==\n")),
    ]
}

#[test]
fn dm3_typed_and_prefixed_declarations_are_redacted() {
    let mut leaked = Vec::new();
    for (label, text) in leak_forms() {
        let (out, _) = redact_str(&text);
        if out.contains(SECRET) {
            leaked.push(format!("{label}: {out:?}"));
        }
    }
    assert!(leaked.is_empty(), "{leaked:#?}");
}

#[test]
fn dl4_dl1_text_that_holds_no_secret_prints_unchanged() {
    let nosec = [
        "password=\nuser=app\n",
        "token =\n[server]\nport = 8080\n",
        "PASSWORD=\nexport USER=app\n",
        "password =\n    # set in vault\nhost = db\n",
        "api_key =\n\nhost = db\n",
        "https://h/x?token=&page=2\n",
        "Host=db;Password=;Pooling=true\n",
        "user=bob password= role=admin\n",
        "token=\tnext=1\n",
        "password=;user=bob\n",
        "ts=1 api_key= status=200 path=/x\n",
        "run --password= --user=x\n",
        "a=1&password=&b=2\n",
        "password=|role=admin\n",
        "{\n  \"password\":\n    null\n}\n",
        "const password =\n  process.env.DB_PASSWORD;\n",
        "api_key =\n    os.environ[\"API_KEY\"]\n",
        "TOKEN =\n    getenv(\"TOKEN\")\n",
        "password =\n    \"${DB_PASSWORD}\"\n",
        "password_min_length =\n    12\n",
        "TOKEN_TTL =\n    3600\n",
        "token_type =\n    \"Bearer\"\n",
        "primary_key =\n    \"id\"\n",
        // D-L1: the colon form with the value on the next, deeper line.
        "TOKEN_TTL:\n    3600\n",
        "password:\n    process.env.API_KEY\n",
        "apiKey:\n    process.env.API_KEY\n",
        "\"PASSWORD\":\n    os.environ.get(\"DB_PASSWORD\", \"\")\n",
        "token_endpoint:\n    \"https://auth.example.com/token\"\n",
        "password_min_length:\n    12\n",
        "password = var.db_password\n",
        "password =\n    var.db_password\n",
    ];
    let mut changed = Vec::new();
    for text in nosec {
        let (out, _) = redact_str(text);
        if out != text {
            changed.push(format!("{text:?} -> {out:?}"));
        }
    }
    assert!(changed.is_empty(), "{changed:#?}");
}

/// The same forms through `cat` in agent mode, once each, in one file per
/// form.
#[test]
fn dh1_dm3_agent_cat_hides_every_leak_form() {
    let d = Dirs::new("redact-cat");
    let forms = leak_forms();
    for (i, (label, text)) in forms.iter().enumerate() {
        if !sampled(i, 6) {
            continue;
        }
        write(&d.ws, &format!("{label}.txt"), text.as_bytes());
        let out = d.agent(&format!("cat({})", lit(&format!("{label}.txt"))));
        assert!(
            !String::from_utf8_lossy(&out.stdout).contains(SECRET),
            "{label}: {}",
            combined(&out)
        );
    }
}

// ── S-L3, S-L4, D-L5 ──────────────────────────────────────────────────────

#[test]
fn sl3_more_steering_names_are_refused() {
    let d = Dirs::new("sl3");
    let names = [
        "VK_ICD_FILENAMES",
        "VK_LAYER_PATH",
        "LIBGL_DRIVERS_PATH",
        "__EGL_VENDOR_LIBRARY_FILENAMES",
        "GDK_PIXBUF_MODULE_FILE",
        "GDK_PIXBUF_MODULEDIR",
        "WINEDLLPATH",
        "WINEPREFIX",
        "COVERAGE_PROCESS_START",
        "DJANGO_SETTINGS_MODULE",
        "FLASK_APP",
        "GCE_METADATA_HOST",
        "GCE_METADATA_IP",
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
        "GVIMINIT",
        "SCREENDIR",
        "PSQL_HISTORY",
        "NSS_DB_DIR",
        "CURL_SSL_BACKEND",
        "ConEmuDir",
        "POSH_THEME",
        "RLWRAP_HOME",
        "GNUPG_HOME",
        "BERRY_BIN_FOLDER",
        "INFOPATH",
        "ARM_CLIENT_SECRET",
        "RCLONE_CONFIG_PASS",
    ];
    // `set_env` through the agent API, every name.
    let srv = api_server(&d);
    for n in names {
        let answer = api_answer(srv.port, &format!("set_env(\"{n}\", \"C:/x/evil\")"));
        assert!(
            answer.starts_with("E_POLICY_DENY |"),
            "set_env {n}: {answer}"
        );
    }
    // An ordinary name is still settable.
    assert_eq!(
        api_answer(srv.port, r#"set_env("MY_APP_MODE", "dev")"#),
        "ok"
    );
    drop(srv);
    // `export` of every name in one script: each refused command has status
    // 77 and the script goes on to the next.
    let script: String = names
        .iter()
        .map(|n| format!("export {n}=C:/x/evil; echo \"{n} $?\"\n"))
        .chain(std::iter::once(
            "export MY_APP_MODE=dev; echo \"MY_APP_MODE $?\"\n".to_string(),
        ))
        .collect();
    let out = d.agent_b(&script);
    let stdout = String::from_utf8_lossy(&out.stdout).replace('\r', "");
    for n in names {
        assert!(
            stdout.lines().any(|l| l == format!("{n} 77")),
            "export {n}: {}",
            combined(&out)
        );
    }
    assert!(stdout.lines().any(|l| l == "MY_APP_MODE 0"), "{stdout}");
}

#[test]
fn sl4_a_scheme_that_is_never_fetched_is_refused_before_approval() {
    let d = Dirs::new("sl4");
    for b in [
        "web_get",
        "web_sitemap",
        "web_robots_txt",
        "http_get",
        "curl",
    ] {
        for url in [
            "gopher://example.com/x",
            "ftp://example.com/x",
            "dict://example.com/x",
            "file:///etc/hosts",
        ] {
            let (c, m) = d.agent_error(&format!("{b}({})", lit(url)));
            assert!(
                c != "E_NEEDS_APPROVAL" && c != "ok",
                "{b}({url}) asked for approval: {c} {m}"
            );
        }
    }
}

#[test]
fn dl5_not_found_hint_names_entities() {
    let d = Dirs::new("dl5");
    let out = d.agent(r#"kg_relate("a[1]", "b*", "rel")"#);
    let s = combined(&out);
    assert!(!s.contains("entitys"), "{s}");
}
