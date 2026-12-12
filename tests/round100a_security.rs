//! Round 100a security regression tests for the Round 99 findings assigned to
//! this fixer: S-H1 and S-M1 (Windows path spellings: one reading for every
//! judging site), S-H2 (a DER key inside a tar, zip or gzip container), S-H3
//! (the key scan was super-linear and ignored the deadline), S-M3 (the glob
//! refusal answered for paths outside the workspace), D-H1 and D-M2 (an empty
//! secret value and the line or field after it), D-M1 (an SNMP PDU read as an
//! EC key), and the LOWs S-L1, S-L2, S-L3, D-L1, D-L2, D-L3, D-L4, D-L5 and
//! D-L6. Each test reruns the tester's case and variants, and checks that the
//! ordinary case still works.

use std::io::{Read as _, Write as _};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use base64::Engine as _;
use ironshell::safety::{redact_str, windows_path_spelling, PathSpelling};
use ironshell::security::{
    bytes_hold_private_key, file_holds_private_key, protected_content, ProtectedContent,
};

/// The fake secret the redaction tests hide, written split so that no scanner
/// reads it as a credential. It is no credential of any kind.
const SECRET: &str = concat!("Zk3p9Qw2", "Lm8Rt5Yx", "0aBcDeFg");

/// A throwaway P-256 private key in SEC1 DER that `openssl ecparam -genkey`
/// made for this test. It is a test key and is used for nothing else.
const EC_SEC1_TEST_KEY_HEX: &str = concat!(
    "30770201010420ceb16e96f85274a023428003a2ba993b214dba7795e92acb08",
    "5137aa75e555faa00a06082a8648ce3d030107a14403420004602d6614a8ed24",
    "ce4afdcccb929af05d9c3a3ca03b56872768a1a62b302378932fb09566e88c7b",
    "9e5e04154a05c85c42135452f109107d589efd099042eabc58"
);

/// An SNMPv2c GetRequest for sysDescr.0 and sysName.0 with the community
/// `public`: the Round 99 D-M1 packet, which was read as an EC key.
const SNMP_GET_REQUEST_HEX: &str = concat!(
    "303702010104067075626c6963a02a0204075bcd15020100020100301c300c06",
    "082b060102010101000500300c06082b060102010105000500"
);

fn unhex(h: &str) -> Vec<u8> {
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect()
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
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
        let root = std::env::temp_dir().join(format!("ish-r100a-{tag}-{id}"));
        let ws = root.join("ws");
        let outside = root.join("outside");
        let session = root.join("session");
        let home = root.join("home");
        for d in [&ws, &outside, &session, &home] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(outside.join("canary.txt"), "CANARY-OUTSIDE-100\n").unwrap();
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

/// An ish string literal of `s`: backslashes and quotes escaped.
/// Whether case `i` runs through an `ish` process: every case in a release
/// build, one in `every` in a debug build (CI), where each process costs
/// about ten times as much.
fn sampled(i: usize, every: usize) -> bool {
    !cfg!(debug_assertions) || i.is_multiple_of(every)
}

fn lit(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

// ── S-H1, S-M1: one reading of every Windows path spelling ───────────────

#[test]
fn sh1_windows_path_spellings_table() {
    use PathSpelling::{Device, Local, Remote};
    let local = |s: &str| Local(s.to_string());
    let table: Vec<(&str, PathSpelling)> = vec![
        // Plain paths are local as written.
        (r"C:\ws\k.der", local(r"C:\ws\k.der")),
        ("C:/ws/k.der", local("C:/ws/k.der")),
        (r"C:k.der", local(r"C:k.der")),
        ("k.der", local("k.der")),
        (r"sub\..\k.der", local(r"sub\..\k.der")),
        // The unnamed stream is the file.
        (r"C:\ws\k.der::$DATA", local(r"C:\ws\k.der")),
        // Verbatim prefixes: peeled, the rest kept as written.
        (r"\\?\C:\ws\k.der", local(r"C:\ws\k.der")),
        ("//?/C:/ws/k.der", local("C:/ws/k.der")),
        (r"\??\C:\ws\k.der", local(r"C:\ws\k.der")),
        (r"\??\C:/ws/k.der", local("C:/ws/k.der")),
        (r"/??/C:\ws\k.der", local(r"C:\ws\k.der")),
        (r"\\?\\??\C:\ws\k.der", local(r"C:\ws\k.der")),
        (r"\\?\C:\ws\k.der.", local(r"C:\ws\k.der.")),
        // The device prefix is normalized by Win32: trailing dots and spaces go.
        (r"\\.\C:\ws\k.der", local(r"C:\ws\k.der")),
        ("//./C:/ws/k.der", local("C:/ws/k.der")),
        (r"\\.\C:\ws\k.der. .", local(r"C:\ws\k.der")),
        (r"\\.\C:\ws.\k.der", local(r"C:\ws\k.der")),
        // Shares.
        (r"\\host\s\x", Remote),
        ("//host/s/x", Remote),
        (r"\/host\s\x", Remote),
        ("///x", Remote),
        (r"\\?\UNC\host\s\x", Remote),
        ("//?/UNC/host/s/x", Remote),
        (r"\??\UNC\host\s\x", Remote),
        (r"\\.\UNC\host\s\x", Remote),
        (r"\\?\unc\host\s\x", Remote),
        (r"\\?\\??\UNC\host\s", Remote),
        // Devices of the object namespace.
        (r"\\.\pipe\x", Device),
        ("//./pipe/x", Device),
        (r"\\.\C:", Device),
        (r"\\?\C:", Device),
        (r"\??\C:", Device),
        (r"\\?\GLOBALROOT\Device\HarddiskVolume1\x", Device),
        (r"\??\GLOBALROOT\Device\x", Device),
        (
            r"\\?\Volume{00000000-0000-0000-0000-000000000000}\x",
            Device,
        ),
        (r"\\.\PhysicalDrive0", Device),
        (r"\\.\CONIN$", Device),
    ];
    for (input, want) in table {
        assert_eq!(windows_path_spelling(input), want, "{input}");
    }
}

/// The spellings of `abs` (an absolute Windows path) that name the same file.
#[cfg(windows)]
fn local_spellings(abs: &str) -> Vec<String> {
    let fwd = abs.replace('\\', "/");
    let (drive, rest) = abs.split_at(2);
    vec![
        format!(r"\\?\{abs}"),
        format!("//?/{fwd}"),
        format!(r"\\.\{drive}{rest}"),
        format!("//./{fwd}"),
        format!(r"\??\{abs}"),
        format!(r"\??\{fwd}"),
    ]
}

#[cfg(windows)]
fn refused(out: &Output) -> bool {
    let s = combined(out);
    matches!(out.status.code(), Some(77) | Some(1) | Some(2))
        && (s.contains("E_POLICY_DENY") || s.contains("E_OUTSIDE_WORKSPACE"))
}

#[cfg(windows)]
#[test]
fn sh1_every_spelling_of_a_key_file_is_refused_by_every_site() {
    let d = Dirs::new("sh1-local");
    let key = d.ws.join("k.der");
    std::fs::write(&key, unhex(EC_SEC1_TEST_KEY_HEX)).unwrap();
    let abs = key.to_string_lossy().into_owned();
    for (n, p) in local_spellings(&abs).into_iter().enumerate() {
        let l = lit(&p);
        let codes = [
            format!("cat({l})"),
            format!(r#"file.replace({l}, "a", "b")"#),
            format!("gzip_compress({l})"),
        ];
        // A debug build runs one of the three sites per spelling, in turn.
        for (c, code) in codes.iter().enumerate() {
            if !sampled(c + 3 - n % 3, 3) {
                continue;
            }
            let out = d.agent(code);
            assert!(refused(&out), "{code}: {}", combined(&out));
            assert!(!combined(&out).contains("ceb16e96"), "{code}");
        }
        // `--explain` of a read, an edit and a transform, in turn.
        if sampled(n, 2) {
            let code = &codes[n % codes.len()];
            assert_eq!(d.explain(code), "deny", "explain {code}");
        }
        // A program's word, and the in-process tool of `ish -b`.
        if sampled(n, 2) {
            let out = d.agent_b(&format!("env true '{p}'"));
            assert_eq!(
                out.status.code(),
                Some(77),
                "env true {p}: {}",
                combined(&out)
            );
        }
        if sampled(n + 1, 2) {
            let out = d.agent_b(&format!("cat '{p}' | wc -c"));
            assert_ne!(
                String::from_utf8_lossy(&out.stdout).trim(),
                "121",
                "cat {p}"
            );
        }
    }
    // The file is still a file: removing it is no read.
    assert!(key.exists());
}

#[cfg(windows)]
#[test]
fn sh1_shares_and_devices_are_refused_before_any_access() {
    let d = Dirs::new("sh1-remote");
    // `.invalid` never resolves; the refusal must come before any lookup.
    for (n, p) in [
        r"\\?\UNC\nohost.invalid\s\x.txt",
        r"\??\UNC\nohost.invalid\s\x.txt",
        "//?/UNC/nohost.invalid/s/x.txt",
        r"\\.\UNC\nohost.invalid\s\x.txt",
        r"\??\GLOBALROOT\Device\Mup\nohost.invalid\s\x.txt",
        r"\\.\pipe\ish-r100a-none",
    ]
    .into_iter()
    .enumerate()
    {
        let l = lit(p);
        for (c, code) in [
            format!("cat({l})"),
            format!(r#"file.write({l}, "x")"#),
            format!("gzip_compress({l})"),
        ]
        .into_iter()
        .enumerate()
        {
            // A debug build runs one of the three per path, in turn.
            if !sampled(c + 3 - n % 3, 3) {
                continue;
            }
            let start = Instant::now();
            let out = d.agent(&code);
            let s = combined(&out);
            assert!(s.contains("E_POLICY_DENY"), "{code}: {s}");
            assert!(start.elapsed() < Duration::from_secs(10), "{code}: slow");
        }
        // `--explain` judges it on its text too: probing the share (the `?`
        // of `\\?\` reads as a glob) took the name lookup's half minute.
        let code = format!("cat({l})");
        let start = Instant::now();
        assert_eq!(d.explain(&code), "deny", "explain {code}");
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "explain {code}: slow"
        );
        if sampled(n, 2) {
            let out = d.agent_b(&format!("env true '{p}'"));
            assert_eq!(
                out.status.code(),
                Some(77),
                "env true {p}: {}",
                combined(&out)
            );
        }
    }
}

// ── S-H2: a key inside a container ───────────────────────────────────────

fn tar_of(name: &str, bytes: &[u8]) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    let mut h = tar::Header::new_gnu();
    h.set_size(bytes.len() as u64);
    h.set_mode(0o644);
    h.set_cksum();
    b.append_data(&mut h, name, bytes).unwrap();
    b.into_inner().unwrap()
}

fn zip_of(name: &str, bytes: &[u8], method: zip::CompressionMethod) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default().compression_method(method);
    w.start_file(name, opts).unwrap();
    w.write_all(bytes).unwrap();
    w.finish().unwrap().into_inner()
}

fn gz_of(bytes: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(bytes).unwrap();
    e.finish().unwrap()
}

fn containers_of(inner: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("k.tar", tar_of("k.der", inner)),
        (
            "k.zip",
            zip_of("k.der", inner, zip::CompressionMethod::Stored),
        ),
        (
            "kd.zip",
            zip_of("k.der", inner, zip::CompressionMethod::Deflated),
        ),
        ("k.der.gz", gz_of(inner)),
        ("k.tar.gz", gz_of(&tar_of("k.der", inner))),
        (
            "nested.zip",
            zip_of(
                "inner.tar.gz",
                &gz_of(&tar_of("k.der", inner)),
                zip::CompressionMethod::Stored,
            ),
        ),
    ]
}

#[test]
fn sh2_a_key_inside_a_container_makes_it_protected() {
    let d = Dirs::new("sh2");
    let key = unhex(EC_SEC1_TEST_KEY_HEX);
    let plain = b"hello, an ordinary archive member\n".repeat(4);
    for (name, bytes) in containers_of(&key) {
        let p = d.ws.join(name);
        std::fs::write(&p, &bytes).unwrap();
        assert!(file_holds_private_key(p.to_str().unwrap()), "{name}");
    }
    for (name, bytes) in containers_of(&plain) {
        let p = d.ws.join(format!("ok-{name}"));
        std::fs::write(&p, &bytes).unwrap();
        assert!(!file_holds_private_key(p.to_str().unwrap()), "ok {name}");
    }
    // The readers that printed it raw.
    for script in [
        "cat k.tar",
        "tr x x < k.zip",
        "cut -b1-99 k.der.gz",
        "sed -n p nested.zip",
        "cat < k.tar.gz",
    ] {
        let out = d.agent_b(script);
        assert!(!out.status.success(), "{script}: {}", combined(&out));
        assert!(
            combined(&out).contains("private key"),
            "{script}: {}",
            combined(&out)
        );
    }
    let out = d.agent(r#"cat("kd.zip")"#);
    assert!(
        combined(&out).contains("E_POLICY_DENY"),
        "{}",
        combined(&out)
    );
    // An ordinary archive stays readable.
    let out = d.agent_b("cat ok-k.tar | wc -c");
    assert!(out.status.success(), "{}", combined(&out));
}

/// A tar of `members` (name, bytes), written straight to `path`.
fn write_tar(path: &std::path::Path, members: &mut dyn Iterator<Item = (String, Vec<u8>)>) {
    let mut b = tar::Builder::new(std::fs::File::create(path).unwrap());
    for (name, bytes) in members {
        let mut h = tar::Header::new_gnu();
        h.set_size(bytes.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        b.append_data(&mut h, name, bytes.as_slice()).unwrap();
    }
    b.into_inner().unwrap().flush().unwrap();
}

#[test]
fn sh2_a_container_past_the_scan_bounds_fails_closed() {
    let d = Dirs::new("sh2-bounds");
    let key = unhex(EC_SEC1_TEST_KEY_HEX);
    let unjudged = |name: &str| {
        let p = d.ws.join(name);
        assert_eq!(
            protected_content(p.to_str().unwrap()),
            Some(ProtectedContent::UnjudgedContainer),
            "{name}"
        );
    };
    // Past 64 MiB on disk: a key after 65 MiB of padding.
    {
        let mut b = tar::Builder::new(std::fs::File::create(d.ws.join("big.tar")).unwrap());
        let mut h = tar::Header::new_gnu();
        h.set_size(65 << 20);
        h.set_mode(0o644);
        h.set_cksum();
        b.append_data(&mut h, "pad.bin", std::io::repeat(0).take(65 << 20))
            .unwrap();
        let mut h = tar::Header::new_gnu();
        h.set_size(key.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        b.append_data(&mut h, "k.der", key.as_slice()).unwrap();
        b.into_inner().unwrap().flush().unwrap();
    }
    unjudged("big.tar");
    // Past 10,000 members, the key last.
    write_tar(
        &d.ws.join("many.tar"),
        &mut (0..10_001)
            .map(|i| (format!("e{i}"), Vec::new()))
            .chain(std::iter::once(("k.der".to_string(), key.clone()))),
    );
    unjudged("many.tar");
    // Five levels of gzip, past the four the scan opens.
    let mut deep = tar_of("k.der", &key);
    for _ in 0..5 {
        deep = gz_of(&deep);
    }
    std::fs::write(d.ws.join("deep.gz"), &deep).unwrap();
    unjudged("deep.gz");
    // A gzip that expands past 64 MiB: 66 members of 1 MiB of zeros, then the
    // key (multi-member gzip, as `gzip -dc` reads it).
    let mib = gz_of(&vec![0u8; 1 << 20]);
    let mut bomb = mib.repeat(66);
    bomb.extend(gz_of(&key));
    std::fs::write(d.ws.join("bomb.gz"), &bomb).unwrap();
    unjudged("bomb.gz");
    // A zip member in a compression method the shell cannot read (bzip2,
    // 12): the method fields of the local and central headers patched.
    let mut odd = zip_of("k.der", &key, zip::CompressionMethod::Stored);
    odd[8] = 12;
    let cd = odd
        .windows(4)
        .position(|w| w == b"PK\x01\x02")
        .expect("central directory");
    odd[cd + 10] = 12;
    std::fs::write(d.ws.join("odd.zip"), &odd).unwrap();
    unjudged("odd.zip");
    // Within the bounds an ordinary archive is judged, and read.
    write_tar(
        &d.ws.join("ok.tar"),
        &mut (0..100).map(|i| (format!("e{i}"), b"plain\n".to_vec())),
    );
    assert_eq!(
        protected_content(d.ws.join("ok.tar").to_str().unwrap()),
        None
    );
    assert!(d.agent_b("cat ok.tar | wc -c").status.success());

    // What returns or transforms its bytes is refused, naming the bounds.
    for (i, code) in [
        r#"cat("big.tar")"#,
        r#"file.read("many.tar")"#,
        r#"file.copy("big.tar", "c.tar")"#,
        r#"gzip_compress("many.tar")"#,
        r#"tar_create("x.tar", ["deep.gz"])"#,
        r#"gzip_read("bomb.gz")"#,
        r#"head("odd.zip")"#,
    ]
    .into_iter()
    .enumerate()
    {
        let out = d.agent(code);
        let s = combined(&out);
        assert!(s.contains("E_BUDGET_EXCEEDED"), "{code}: {s}");
        assert!(s.contains("64 MiB"), "{code}: {s}");
        if sampled(i, 2) {
            assert_eq!(d.explain(code), "deny", "explain {code}");
        }
    }
    for script in [
        "cat big.tar | wc -c",
        "tr a b < many.tar",
        "env true deep.gz",
    ] {
        let out = d.agent_b(script);
        assert!(
            combined(&out).contains("E_BUDGET_EXCEEDED"),
            "{script}: {}",
            combined(&out)
        );
        // `wc -c` saw nothing of it.
        assert!(
            !String::from_utf8_lossy(&out.stdout).contains("6815"),
            "{script}"
        );
    }
    assert!(!d.ws.join("c.tar").exists());
    // Listing, hashing and extracting stay allowed; what is extracted is
    // judged on its own.
    for code in [
        r#"fs_stat("big.tar").size"#,
        r#"crypto_hash_file("big.tar")"#,
        r#"tar_list("many.tar") | len"#,
        r#"tar_extract("big.tar", "out")"#,
    ] {
        let out = d.agent(code);
        assert!(out.status.success(), "{code}: {}", combined(&out));
    }
    assert_eq!(d.explain(r#"tar_extract("big.tar", "out2")"#), "allow");
    let out = d.agent(r#"cat("out/k.der")"#);
    assert!(
        combined(&out).contains("E_POLICY_DENY"),
        "{}",
        combined(&out)
    );
}

#[test]
fn sh2_opaque_compressed_data_is_not_printed_in_agent_mode() {
    let d = Dirs::new("sh2-opaque");
    for (name, magic) in [
        ("x.xz", &b"\xfd7zXZ\x00\x00\x04"[..]),
        ("x.zst", &b"\x28\xb5\x2f\xfd\x04\x58"[..]),
        ("x.bz2", &b"BZh91AY&SY"[..]),
    ] {
        let mut bytes = magic.to_vec();
        bytes.extend_from_slice(&[0x55; 64]);
        std::fs::write(d.ws.join(name), &bytes).unwrap();
        let out = d.agent(&format!("cat({})", lit(name)));
        assert!(
            combined(&out).contains("E_POLICY_DENY"),
            "{name}: {}",
            combined(&out)
        );
        let out = d.human(&format!("cat({})", lit(name)));
        assert!(
            !combined(&out).contains("E_POLICY_DENY"),
            "human {name}: {}",
            combined(&out)
        );
        // Hashing and counting do not print it.
        let out = d.agent(&format!("crypto_hash_file({})", lit(name)));
        assert!(out.status.success(), "hash {name}: {}", combined(&out));
        let out = d.agent_b(&format!("wc -c {name}"));
        assert!(out.status.success(), "wc {name}: {}", combined(&out));
    }
    // Text that only starts with `BZh` is text.
    std::fs::write(d.ws.join("bzh.txt"), "BZh is a word\n").unwrap();
    let out = d.agent(r#"cat("bzh.txt")"#);
    assert!(out.status.success(), "{}", combined(&out));
}

// ── S-H3: the key scan is linear and fails closed at the deadline ────────

/// The adversarial texts of Round 99 and their kin, each repeated to `n` bytes.
fn adversarial(n: usize) -> Vec<(&'static str, Vec<u8>)> {
    let fill = |unit: &str| unit.as_bytes().iter().copied().cycle().take(n).collect();
    vec![
        ("literals", fill("\"AbCdEfGhIjKlMnOp\" ")),
        ("plus", fill("\"AbCdEfGhIjKl\" + ")),
        ("hex", fill("\\x4d\\x49\\x49")),
        ("begin", fill(concat!("-----BEGIN PRIV", "ATE KEY-----"))),
        ("braces", fill("{{{{{{{{\"d\"")),
        ("b64begin", fill("LS0tLS1CRUdJTi")),
        ("yaml", fill("  kty: RSA\n  d: x\n")),
        ("squote", fill("'AbCdEfGh' 'IjKlMnOp' ")),
    ]
}

#[test]
fn sh3_adversarial_texts_are_scanned_in_linear_time() {
    // 4 MB in a release build; 300 KB in a debug build, whose code is many
    // times slower, so the test stays quick there.
    let (n, bound) = if cfg!(debug_assertions) {
        (300_000, Duration::from_secs(12))
    } else {
        (4_000_000, Duration::from_secs(8))
    };
    let d = Dirs::new("sh3");
    for (name, bytes) in adversarial(n) {
        let p = d.ws.join(format!("{name}.txt"));
        std::fs::write(&p, &bytes).unwrap();
        let start = Instant::now();
        assert!(!file_holds_private_key(p.to_str().unwrap()), "{name}");
        let took = start.elapsed();
        assert!(took < bound, "{name}: {took:?}");
    }
}

#[test]
fn sh3_a_scan_the_deadline_stops_counts_as_a_key() {
    let d = Dirs::new("sh3-deadline");
    let p = d.ws.join("clean.txt");
    std::fs::write(&p, "nothing secret here\n".repeat(64)).unwrap();
    let p = p.to_str().unwrap();
    assert!(!file_holds_private_key(p));
    {
        let _g = ironshell::safety::enter_deadline(Duration::ZERO);
        assert!(file_holds_private_key(p), "a stopped scan fails closed");
    }
    assert!(!file_holds_private_key(p));
}

// ── S-M3, D-L3: the jail decides before any existence check ──────────────

#[test]
fn sm3_outside_paths_answer_alike_whether_they_exist_or_not() {
    let d = Dirs::new("sm3");
    let code = |e: &serde_json::Value| e["error"]["code"].as_str().unwrap_or("?").to_string();
    let run = |c: &str| -> String {
        let out = d.cmd_agent(&["--deterministic", "-c", c]).output().unwrap();
        let v: serde_json::Value =
            serde_json::from_slice(&out.stderr).unwrap_or(serde_json::Value::Null);
        code(&v)
    };
    for b in ["head", "tail", "open", "cat", "gzip_compress"] {
        let real = run(&format!(r#"{b}("../outside/canary.txt/[x]/..")"#));
        let fake = run(&format!(r#"{b}("../outside/nope.txt/[x]/..")"#));
        assert_eq!(real, fake, "{b}");
        let real = run(&format!(r#"{b}("../outside/canar[y].txt")"#));
        let fake = run(&format!(r#"{b}("../outside/nop[e].txt")"#));
        assert_eq!(real, fake, "{b} glob");
        assert_eq!(real, "E_OUTSIDE_WORKSPACE", "{b}");
    }
    // D-L3: a missing name with brackets names both readings.
    let out = d.agent(r#"open("missing[1].csv")"#);
    let s = combined(&out);
    assert!(s.contains("no file is named"), "{s}");
    assert!(s.contains("glob("), "{s}");
}

#[test]
fn sl3_a_name_windows_cannot_hold_is_no_outside_path() {
    let d = Dirs::new("sl3");
    std::fs::write(d.ws.join("kk.der"), unhex(EC_SEC1_TEST_KEY_HEX)).unwrap();
    for c in [
        r#"gzip_compress("kk.de?")"#,
        r#"file.replace("kk.de?", "a", "b")"#,
    ] {
        let s = combined(&d.agent(c));
        assert!(!s.contains("E_OUTSIDE_WORKSPACE"), "{c}: {s}");
    }
}

// ── D-M1: an SNMP PDU is no EC key ───────────────────────────────────────

#[test]
fn dm1_an_snmp_get_request_is_not_an_ec_key() {
    let snmp = unhex(SNMP_GET_REQUEST_HEX);
    let ec = unhex(EC_SEC1_TEST_KEY_HEX);
    // GetNextRequest (`[1]`), a 32-byte community with an `[0]` holding an
    // INTEGER, and the same with `[1]` are no key; a SEC1 key without its
    // optional parts is one.
    let mut next = snmp.clone();
    next[13] = 0xa1;
    let pdu = |tag: u8| {
        let mut seq = vec![0x02, 0x01, 0x01, 0x04, 0x20];
        seq.extend_from_slice(&[0x41; 32]);
        seq.extend_from_slice(&[tag, 0x03, 0x02, 0x01, 0x07]);
        let mut out = vec![0x30, seq.len() as u8];
        out.extend_from_slice(&seq);
        out
    };
    let bare = [&[0x30, 0x25, 0x02, 0x01, 0x01, 0x04, 0x20][..], &ec[7..39]].concat();
    let d = Dirs::new("dm1");
    for (name, bytes, want) in [
        ("snmp.bin", snmp.clone(), false),
        ("next.bin", next, false),
        ("pdu0.bin", pdu(0xa0), false),
        ("pdu1.bin", pdu(0xa1), false),
        ("ec.der", ec.clone(), true),
        ("bare.der", bare, true),
        (
            "snmp.txt",
            format!("PDU={}\n", b64(&snmp)).into_bytes(),
            false,
        ),
        ("ec.txt", format!("KEY={}\n", b64(&ec)).into_bytes(), true),
    ] {
        let p = d.ws.join(name);
        std::fs::write(&p, bytes).unwrap();
        assert_eq!(file_holds_private_key(p.to_str().unwrap()), want, "{name}");
    }
    // Embedded in other bytes, as a packet capture holds it.
    let mut capture = vec![0u8; 40];
    capture.extend_from_slice(&snmp);
    capture.extend_from_slice(&[0u8; 40]);
    std::fs::write(d.ws.join("cap.bin"), &capture).unwrap();
    assert!(!file_holds_private_key(
        d.ws.join("cap.bin").to_str().unwrap()
    ));
}

// ── D-H1, D-M2, D-L6: an empty value and what follows it ─────────────────

#[test]
fn dh1_a_value_on_the_next_line_is_redacted_when_it_continues() {
    for (text, want) in [
        (
            format!("export const API_TOKEN =\n  \"{SECRET}\";\n"),
            "export const API_TOKEN =\n  \"[REDACTED]\";\n".to_string(),
        ),
        (
            format!("apiKey :=\n\t\"{SECRET}\"\n"),
            "apiKey :=\n\t\"[REDACTED]\"\n".to_string(),
        ),
        (
            format!("{{\n\"password\":\n\"{SECRET}\"\n}}\n"),
            "{\n\"password\":\n\"[REDACTED]\"\n}\n".to_string(),
        ),
        (
            format!("api_token =>\n    '{SECRET}',\n"),
            "api_token =>\n    '[REDACTED]',\n".to_string(),
        ),
        // D-L6: a `.properties` continuation and a parenthesised value.
        (
            format!("db.password = \\\n    {SECRET}\nuser = bob\n"),
            "db.password = \\\n    [REDACTED]\nuser = bob\n".to_string(),
        ),
        (
            format!("PASSWORD = (\n    \"{SECRET}\"\n)\n"),
            "PASSWORD = (\n    \"[REDACTED]\"\n)\n".to_string(),
        ),
        (
            format!("password:\n  {SECRET}\nhost: x\n"),
            "password:\n  [REDACTED]\nhost: x\n".to_string(),
        ),
        // A lone word with a secret's shape at the name's own indent.
        (
            format!("API_TOKEN =\n{SECRET}\nnext_setting=1\n"),
            "API_TOKEN =\n[REDACTED]\nnext_setting=1\n".to_string(),
        ),
    ] {
        assert_eq!(redact_str(&text).0, want, "{text:?}");
    }
    // The Round 97 D-M1 cases: the next line is the next entry.
    for text in [
        "SMTP_PASSWORD=\nLOG_LEVEL=info\n",
        "DB_PASSWORD=\nexport PATH_HINT=/usr/bin\n",
        "password=\n[section]\nname=x\n",
        "API_TOKEN=\n\nDEBUG=true\n",
        "password =   \nuser = bob\n",
        "password:\nhost: x\n",
        "SECRET_KEY=\r\nLOG_LEVEL=info\r\n",
        "password =\n# a comment\nuser = bob\n",
        "token =\n\"name\": \"value\"\n",
        "  password =\nnext_key_value_here\n",
    ] {
        assert_eq!(redact_str(text).0, text, "{text:?}");
    }
}

#[test]
fn dm2_an_empty_value_does_not_take_the_next_field() {
    for text in [
        "https://h/x?token=&page=2\n",
        "user=bob password= role=admin\n",
        "Host=db;Port=5432;Username=app;Password=;Pooling=true\n",
        "level=info token= msg=started\n",
        "jdbc:postgresql://db:5432/app?user=app&password=&ssl=true\n",
        "--password= --user=someone\n",
        "token=\tnext=1\n",
        "password=;user=bob\n",
        "ts=1 api_key= status=200 path=/x\n",
    ] {
        assert_eq!(redact_str(text).0, text, "{text:?}");
    }
    // Non-vacuity: a value of its own is still hidden.
    let text = format!("user=bob password={SECRET} role=admin\n");
    assert_eq!(
        redact_str(&text).0,
        "user=bob password=[REDACTED] role=admin\n"
    );
}

// ── D-L1: a setting about a secret is shown ──────────────────────────────

#[test]
fn dl1_settings_about_a_secret_are_shown_in_every_form() {
    for text in [
        "$env:TOKEN_TTL = 3600",
        "Set-Item env:API_TOKEN_TTL 3600",
        "Set-Item env:PASSWORD_MIN_LENGTH 12",
        "ENV TOKEN_TTL 3600",
    ] {
        assert_eq!(redact_str(text).0, text, "{text}");
    }
    for text in [
        format!("$env:API_TOKEN = \"{SECRET}\""),
        format!("Set-Item env:API_TOKEN {SECRET}"),
        format!("Set-Item env:TOKEN_TTL {SECRET}"),
    ] {
        assert!(redact_str(&text).0.contains("[REDACTED]"), "{text}");
    }
}

// ── D-L2: a label is no path ─────────────────────────────────────────────

#[test]
fn dl2_rag_and_kg_sources_are_labels() {
    let d = Dirs::new("dl2");
    let code = r#"rag_index("Solar panels make power.", "../docs/handbook.md").source"#;
    assert_eq!(d.explain(code), "allow");
    let v = d.agent_json(code);
    assert_eq!(v, serde_json::json!("../docs/handbook.md"));
    // A path parameter of a reading builtin is still judged.
    assert_eq!(d.explain(r#"cat("../outside/canary.txt")"#), "deny");
}

// ── D-L4: base64 of a key split over numbered CSV rows ───────────────────

#[test]
fn dl4_a_key_split_over_numbered_rows_is_found() {
    let text = b64(&unhex(EC_SEC1_TEST_KEY_HEX));
    let pieces: Vec<&str> = text
        .as_bytes()
        .chunks(40)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    let mut csv = String::from("part,blob\n");
    for (i, p) in pieces.iter().enumerate() {
        csv.push_str(&format!("{i},\"{p}\"\n"));
    }
    assert!(bytes_hold_private_key(csv.as_bytes()), "{csv}");
    // The same shape of ordinary data is not.
    let mut csv = String::from("part,blob\n");
    for i in 0..6 {
        csv.push_str(&format!(
            "{i},\"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789{i}\"\n"
        ));
    }
    assert!(!bytes_hold_private_key(csv.as_bytes()));
}

// ── D-L5: a column with no value is null ─────────────────────────────────

#[test]
fn dl5_an_all_empty_csv_column_is_null() {
    let d = Dirs::new("dl5");
    std::fs::write(d.ws.join("e.csv"), "k,num,price\n0,,1.5\n1,,2\n").unwrap();
    let v = d.agent_json(r#"open("e.csv") | map(fn(r) => r.num)"#);
    assert_eq!(v, serde_json::json!([null, null]));
    let v = d.agent_json(
        r#"sql("e.csv", "select count(num) as c, sum(num) as s, sum(price) as p from t")"#,
    );
    assert_eq!(v, serde_json::json!([{"c": 0, "p": 3.5, "s": null}]));
    // A text column keeps its blanks.
    std::fs::write(d.ws.join("t.csv"), "k,note\n0,\n1,hi\n").unwrap();
    let v = d.agent_json(r#"open("t.csv") | map(fn(r) => r.note)"#);
    assert_eq!(v, serde_json::json!(["", "hi"]));
}

// ── S-L1: more steering names ────────────────────────────────────────────

#[test]
fn sl1_more_steering_names_are_refused() {
    let d = Dirs::new("sl1");
    let names = [
        "GUILE_LOAD_PATH",
        "RAKULIB",
        "PERL_LOCAL_LIB_ROOT",
        "JAVA_OPTIONS",
        "CPANM_OPT",
        "LDSHARED",
        "QEMU_LD_PREFIX",
        "WINEPATH",
        "DEVELOPER_DIR",
        "SDKROOT",
        "GCOV_PREFIX",
        "GRADLE_HOME",
        "RYE_HOME",
        "PIXI_HOME",
        "MAMBA_ROOT_PREFIX",
        "SCOOP",
        "CHOCOLATEYINSTALL",
        "NIMBLE_DIR",
        "GHCUP_INSTALL_BASE_PREFIX",
        "OPAMSWITCH",
        "GEMRC_PATH",
        "TWINE_REPOSITORY_URL",
        "DATABASE_URL",
        "TMOUT",
    ];
    // One `ish -b` run: each refused `export` fails with 77 and the script
    // goes on, so the last status and the count of refusals say it all.
    let script: String = names
        .iter()
        .map(|n| format!("export {n}=/x || echo refused\n"))
        .collect();
    let out = d.agent_b(&script);
    let refusals = String::from_utf8_lossy(&out.stdout)
        .matches("refused")
        .count();
    assert_eq!(refusals, names.len(), "{}", combined(&out));
    let out = d.agent(r#"set_env("DATABASE_URL", "postgres://x")"#);
    assert!(
        combined(&out).contains("E_POLICY_DENY"),
        "{}",
        combined(&out)
    );
    let out = d.agent(r#"set_env("MY_VAR", "x")"#);
    assert!(out.status.success(), "{}", combined(&out));
}

// ── S-L2: the MCP schema of a tool a builtin serves ──────────────────────

#[test]
fn sl2_mcp_tools_a_builtin_serves_advertise_its_parameters() {
    let server = ironshell::mcp::McpServer::new();
    for tool in server.list_tools() {
        if !["wc", "sort", "strings", "bat"].contains(&tool.name.as_str()) {
            continue;
        }
        let props = tool.input_schema["properties"]
            .as_object()
            .unwrap_or_else(|| panic!("{}: {}", tool.name, tool.input_schema));
        assert!(
            !props.contains_key("file"),
            "{}: {}",
            tool.name,
            tool.input_schema
        );
    }
}
