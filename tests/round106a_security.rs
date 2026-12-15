//! Round 106a security regression tests for the Round 105 findings assigned
//! to this fixer: S-H1 (a stale verdict cache let a key renamed over a judged
//! file be read), S-H2 and D-M2 (LZMA_Alone judged by its header's shape: a
//! size field of 2^38 passed, a MATLAB v4 file was refused, and text that
//! opens with `sqsh`, `hsqs`, `xar!` or `bvx2` was refused), B-H4 and D-M1
//! (line-shape rules hid ordinary `name:value` output in every mode), S-M2
//! and D-M5 (credential forms printed) with D-L1 and S-L4 (code hidden), the
//! CI failure of round 104 (a default literal hidden that does not look like
//! a secret), and the LOWs S-L1 (steering names) and S-L6 (`semver_parse`
//! quoting a JWT).
//!
//! Every fake secret here is written split, so that no scanner reads it as a
//! credential; the key is the test key of rounds 100a to 104a.

use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use ironshell::safety::redact_str;
use ironshell::security::{protected_content, ProtectedContent};

/// A throwaway P-256 private key in SEC1 DER that `openssl ecparam -genkey`
/// made for these tests (the test key of rounds 100a to 104a). It is a test
/// key and is used for nothing else.
const EC_SEC1_TEST_KEY_HEX: &str = concat!(
    "30770201010420ceb16e96f85274a023428003a2ba993b214dba7795e92acb08",
    "5137aa75e555faa00a06082a8648ce3d030107a14403420004602d6614a8ed24",
    "ce4afdcccb929af05d9c3a3ca03b56872768a1a62b302378932fb09566e88c7b",
    "9e5e04154a05c85c42135452f109107d589efd099042eabc58"
);

/// The test key above as LZMA_Alone, as Python's `lzma.compress(der,
/// format=lzma.FORMAT_ALONE)` writes it (unknown size, an end marker): a
/// test fixture.
const LZMA_ALONE_TEST_KEY_HEX: &str = concat!(
    "5d00008000ffffffffffffffff00181dbc401cfb1e0d7b95a87c1423bf6ef57e",
    "37f2ed878f1831d10fcec2a31f5a9948639a590aacbfe1361220d987a1c3a1fb",
    "eb8e49a8f068484ee6cf6aae88aaea9b3377f76aebbb327195e873168cbdece0",
    "d54a108e825763ec6d4c43828fd76a60b7d4c86a76015ad565bfb91def539578",
    "0d65f572456cf286aedcb47836b5b33208eb0fffff1ac40000"
);

/// `GET /index.html 200 OK\n` twelve times as LZMA_Alone (Python's `lzma`
/// module wrote it): an ordinary compressed log.
const LZMA_ALONE_LOG_HEX: &str = concat!(
    "5d00008000ffffffffffffffff00239146cb2b98489069e73814180d95e8a275",
    "1b1db58fd5c3ffa1b5167c8bfffff4af4000"
);

/// The fake secret the redaction tests hide. It is no credential of any kind.
const SECRET: &str = concat!("Zk3p9Qw2", "Lm8Rt5Yx");

fn unhex(h: &str) -> Vec<u8> {
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect()
}

fn key_der() -> Vec<u8> {
    unhex(EC_SEC1_TEST_KEY_HEX)
}

/// The test key as PEM text; the marker is assembled, never written whole.
fn key_pem() -> Vec<u8> {
    use base64::Engine as _;
    let label = concat!("EC PRIV", "ATE KEY");
    let body = base64::engine::general_purpose::STANDARD.encode(key_der());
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

struct Dirs {
    root: PathBuf,
    ws: PathBuf,
    session: PathBuf,
    home: PathBuf,
}

impl Dirs {
    fn new(tag: &str) -> Self {
        let id = uuid::Uuid::new_v4();
        let root = std::env::temp_dir().join(format!("ish-r106a-{tag}-{id}"));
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
            .env_remove("IRONSHELL_WORKSPACE")
            .env_remove("PGPASSFILE")
            .env_remove("NETRC")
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

    fn write(&self, name: &str, bytes: &[u8]) -> String {
        let p = self.ws.join(name);
        std::fs::write(&p, bytes).unwrap();
        p.to_string_lossy().into_owned()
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

fn error_code(out: &Output) -> String {
    if out.status.success() {
        return "ok".into();
    }
    let text = String::from_utf8_lossy(&out.stderr);
    text.lines()
        .rev()
        .find_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .and_then(|v| v["error"]["code"].as_str().map(str::to_string))
        .unwrap_or_else(|| format!("? {text}"))
}

fn tar_of(name: &str, data: &[u8]) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    let mut h = tar::Header::new_gnu();
    h.set_path(name).unwrap();
    h.set_size(data.len() as u64);
    h.set_mode(0o644);
    h.set_cksum();
    b.append(&h, data).unwrap();
    b.into_inner().unwrap()
}

fn zip_of(name: &str, data: &[u8]) -> Vec<u8> {
    let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    z.start_file(name, opts).unwrap();
    z.write_all(data).unwrap();
    z.finish().unwrap().into_inner()
}

fn gzip_of(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

/// The places a member stands: the file itself, without an extension, and in
/// a gzip stream, a tar and a zip archive.
fn places(member: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("top.lzma", member.to_vec()),
        ("noext", member.to_vec()),
        ("in.gz", gzip_of(member)),
        ("in.tar", tar_of("m.bin", member)),
        ("in.zip", zip_of("m.bin", member)),
        ("in.tgz", gzip_of(&tar_of("m.bin", member))),
    ]
}

// ── S-H1: no verdict is kept ─────────────────────────────────────────────

/// A key renamed over a judged file of the same length, in the same second,
/// is judged again: round 104a kept the first verdict for 10 seconds, keyed
/// by path, length and time, so the key was read under the other's verdict.
#[test]
fn sh1_a_key_renamed_over_a_judged_file_is_refused() {
    let d = Dirs::new("sh1");
    // Over 1 MiB, the size round 104a cached.
    let len = (1 << 20) + 4096;
    let mut log = "GET /index.html 200 OK\n".repeat(len / 23 + 1).into_bytes();
    log.truncate(len);
    let mut key = key_pem();
    key.extend(std::iter::repeat_n(b'\n', len - key.len()));
    assert_eq!(log.len(), key.len());
    let target = d.write("big.log", &log);
    let staged = d.write("staged.txt", &key);
    for round in 0..3 {
        std::fs::write(&target, &log).unwrap();
        assert_eq!(protected_content(&target), None, "round {round}");
        std::fs::rename(&staged, &target).unwrap();
        assert_eq!(
            protected_content(&target),
            Some(ProtectedContent::PrivateKey),
            "round {round}: the key renamed over a judged file was read"
        );
        std::fs::write(&staged, &key).unwrap();
    }
}

// ── S-H2, D-M2: LZMA_Alone by decoding; other formats by their fields ─────

/// The key as LZMA_Alone with its header's fields at every boundary value a
/// decoder may take (`xz --format=lzma` takes a size of exactly 2^38, which
/// round 104a's header shape refused to see), in every place, is a key; a
/// size of 0 decodes to nothing (as `xz` gives nothing) and is no key.
#[test]
fn sh2_lzma_key_with_any_header_a_decoder_takes_is_refused() {
    let d = Dirs::new("sh2");
    let base = unhex(LZMA_ALONE_TEST_KEY_HEX);
    let der_len = key_der().len() as u64;
    let sizes: [(&str, u64); 8] = [
        ("unknown", u64::MAX),
        ("2p38", 1 << 38),
        ("2p38-1", (1 << 38) - 1),
        ("2p40", 1 << 40),
        ("max-1", u64::MAX - 1),
        ("exact", der_len),
        ("exact+1", der_len + 1),
        ("2p63", 1 << 63),
    ];
    let dicts: [(&str, u32); 7] = [
        ("dict0", 0),
        ("dict1", 1),
        ("dict4095", 4095),
        ("dict4096", 4096),
        ("dict-odd", 5 << 20 | 7),
        ("dict-3x2n", 3 << 22),
        ("dict-max", u32::MAX),
    ];
    let mut wrong = Vec::new();
    let mut n = 0usize;
    let mut variants: Vec<(String, Vec<u8>)> = Vec::new();
    for (name, size) in sizes {
        let mut v = base.clone();
        v[5..13].copy_from_slice(&size.to_le_bytes());
        variants.push((name.to_string(), v));
    }
    for (name, dict) in dicts {
        let mut v = base.clone();
        v[1..5].copy_from_slice(&dict.to_le_bytes());
        variants.push((name.to_string(), v));
    }
    // A stream that turns invalid after the key: `xz -dc` prints the key
    // before it fails, so the key is judged.
    let mut corrupt = base.clone();
    corrupt.truncate(base.len() - 5);
    corrupt.extend([0xff; 40]);
    variants.push(("corrupt-tail".into(), corrupt));
    for (name, bytes) in &variants {
        for (place, wrapped) in places(bytes) {
            n += 1;
            let p = d.write(&format!("{name}.{place}"), &wrapped);
            if protected_content(&p) != Some(ProtectedContent::PrivateKey) {
                wrong.push(format!("{name} {place}: {:?}", protected_content(&p)));
            }
        }
    }
    // Size 0: the decoder stops before the first byte, as xz does.
    let mut zero = base.clone();
    zero[5..13].copy_from_slice(&0u64.to_le_bytes());
    let p = d.write("size0.lzma", &zero);
    if protected_content(&p).is_some() {
        wrong.push(format!("size0: {:?}", protected_content(&p)));
    }
    assert!(n >= 90, "{n}");
    assert!(wrong.is_empty(), "{} wrong: {wrong:#?}", wrong.len());

    // Every reader agrees: the CLI read, `ish -b` and a copy are refused.
    d.write("k.lzma", &base);
    let mut big = base.clone();
    big[5..13].copy_from_slice(&(1u64 << 38).to_le_bytes());
    d.write("k2p38", &big);
    for code in [
        r#"cat("k.lzma")"#,
        r#"file.copy("k2p38", "c.bin")"#,
        r#"crypto_base64_encode(file.read("k2p38"))"#,
    ] {
        let out = d.run(true, &["--deterministic", "-c", code]);
        assert_eq!(error_code(&out), "E_POLICY_DENY", "{code}");
    }
    let out = d.run(true, &["-b", "-c", "cat k2p38 > /dev/null"]);
    assert!(!out.status.success(), "ish -b cat of the key ran");
}

/// Round 107 S-H1: LZMA_Alone streams written one after another are all
/// decoded, as 7-Zip and the LZMA SDK decode them. The first stream ended the
/// decode, so an empty stream or an ordinary log in front of the key hid it;
/// two ordinary streams together are still read.
#[test]
fn round107_sh1_a_key_after_another_lzma_stream_is_refused() {
    let d = Dirs::new("lzcat");
    let key = unhex(LZMA_ALONE_TEST_KEY_HEX);
    let log = unhex(LZMA_ALONE_LOG_HEX);
    // An empty stream: a stated size of 0, then the range coder's 5 bytes.
    let mut empty = vec![0x5d, 0x00, 0x00, 0x80, 0x00];
    empty.extend_from_slice(&[0u8; 13]);
    let mut wrong = Vec::new();
    for (name, front) in [("empty", &empty), ("log", &log)] {
        for count in [1, 3] {
            let mut cat = Vec::new();
            for _ in 0..count {
                cat.extend_from_slice(front);
            }
            cat.extend_from_slice(&key);
            for (place, wrapped) in places(&cat) {
                let p = d.write(&format!("{name}{count}.{place}"), &wrapped);
                if protected_content(&p) != Some(ProtectedContent::PrivateKey) {
                    wrong.push(format!(
                        "{name}x{count} {place}: {:?}",
                        protected_content(&p)
                    ));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{} wrong: {wrong:#?}", wrong.len());
    let mut logs = log.clone();
    logs.extend_from_slice(&empty);
    logs.extend_from_slice(&log);
    let p = d.write("logs.lzma", &logs);
    assert_eq!(protected_content(&p), None, "two ordinary streams");

    let mut cat = empty.clone();
    cat.extend_from_slice(&key);
    d.write("cat.lzma", &cat);
    let out = d.run(
        true,
        &["--deterministic", "-c", r#"file.copy("cat.lzma", "c.bin")"#],
    );
    assert_eq!(error_code(&out), "E_POLICY_DENY");
    let out = d.run(
        true,
        &[
            "--explain",
            "--deterministic",
            "-c",
            r#"file.copy("cat.lzma", "c.bin")"#,
        ],
    );
    assert!(stdout(&out).contains("deny"), "{}", stdout(&out));
}

/// A MATLAB v4 matrix, an ordinary LZMA_Alone log, text that opens with a
/// format's four bytes (a script that runs the `sqsh` client), headers whose
/// fields a reader refuses, and random bytes are read.
#[test]
fn dm2_files_that_only_share_a_magic_are_read() {
    let d = Dirs::new("dm2");
    let mut cases: Vec<(String, Vec<u8>)> = Vec::new();
    // MATLAB v4: type 0 (double, little-endian), rows, columns, no imaginary
    // part, the name's length, then the name and the values.
    for (rows, cols) in [(3i32, 4i32), (1, 1), (100, 2), (4, 1)] {
        let mut m = Vec::new();
        for f in [0i32, rows, cols, 0, 2] {
            m.extend(f.to_le_bytes());
        }
        m.extend(b"m\0");
        for i in 0..rows * cols {
            m.extend(f64::from(i).to_le_bytes());
        }
        cases.push((format!("matlab-{rows}x{cols}.mat"), m));
    }
    cases.push(("log.lzma".into(), unhex(LZMA_ALONE_LOG_HEX)));
    for text in [
        "sqsh -S prod -U sa -i query.sql\n",
        "hsqs words that open a note\nand go on\n",
        "xar! is what the old tool printed\n",
        "bvx2 bvx1 bvxn are LZFSE block tags\n",
        "LZIP is a compressed format\n",
        "sqsh\n",
    ] {
        cases.push((format!("text-{}", &text[..4]), text.as_bytes().to_vec()));
    }
    // SquashFS 4 with bytes used past the end of the file, and a block size
    // that is not a power of two: no reader mounts either.
    let squash = |block: u32, used: u64| {
        let mut v = b"hsqs".to_vec();
        v.extend(filler(252, 7));
        v[12..16].copy_from_slice(&block.to_le_bytes());
        v[20..22].copy_from_slice(&1u16.to_le_bytes());
        v[22..24].copy_from_slice(&(block.trailing_zeros() as u16).to_le_bytes());
        v[28..30].copy_from_slice(&4u16.to_le_bytes());
        v[30..32].copy_from_slice(&0u16.to_le_bytes());
        v[40..48].copy_from_slice(&used.to_le_bytes());
        v
    };
    cases.push(("squashfs-past-end".into(), squash(131072, 1 << 30)));
    cases.push(("squashfs-odd-block".into(), squash(131073, 200)));
    for seed in 0..300u32 {
        let mut b = filler(64 + (seed as usize % 37) * 41, seed + 9000);
        // Every second one starts like an LZMA_Alone header.
        if seed % 2 == 0 {
            b[0] = 0x5d;
            b[13] = 0;
        }
        cases.push((format!("random-{seed}"), b));
    }
    let mut refused = Vec::new();
    for (name, bytes) in &cases {
        let p = d.write(name, bytes);
        if let Some(k) = protected_content(&p) {
            refused.push(format!("{name}: {k:?}"));
        }
    }
    assert!(refused.is_empty(), "ordinary files refused: {refused:#?}");
    // A SquashFS 4 superblock that a reader takes is refused as opaque.
    let p = d.write("real.sqfs", &squash(131072, 200));
    assert_eq!(
        protected_content(&p),
        Some(ProtectedContent::OpaqueCompressed)
    );
    // The script is read through the CLI too, in both modes.
    d.write("run.sh", b"sqsh -S prod -U sa -i query.sql\n");
    for agent in [false, true] {
        let out = d.run(agent, &["-c", r#"cat("run.sh")"#]);
        assert!(stdout(&out).contains("sqsh -S prod"), "{}", stdout(&out));
    }
}

// ── B-H4, D-M1: ordinary `name:value` output is printed ───────────────────

/// The rows the testers found hidden by the `user:secret` and `.pgpass`
/// line shapes, in every mode: `grep -H` output, image tags, pod states, MAC
/// addresses, zones, and prose about passwords. They print as written.
#[test]
fn bh4_ordinary_name_value_lines_print_as_written() {
    let rows = [
        "mixed.txt:foo123bar",
        "notes.md:abc123def",
        "k1:v1abc123",
        "host1:port8080",
        "build:step2done",
        "img:sha256abc",
        "nginx:1.25-alpine",
        "api-1:CrashLoopBackOff",
        "00:11:22:33:44:55",
        "region:us-east-1a",
        "db.example.com:5432:app:bob:readonly",
        "*:*:*:*:*",
        "alice:x:1000:1000:Alice:/home/alice:/bin/bash",
        "id,subject\n3,password expired\n4,login and password help",
        "Please login with your username and password first",
        "The netrc file uses machine, login and password tokens",
        "password reset",
    ];
    let mut changed = Vec::new();
    for r in rows {
        let text = format!("{r}\n");
        let (out, _) = redact_str(&text);
        if out != text {
            changed.push(format!("{text:?} -> {out:?}"));
        }
    }
    assert!(changed.is_empty(), "changed: {changed:#?}");
    // Through the CLI: human `ish -b` and agent mode print the grep line.
    let d = Dirs::new("bh4");
    d.write("mixed.txt", b"foo123bar\n");
    for agent in [false, true] {
        let out = d.run(agent, &["-b", "-c", "grep -H foo mixed.txt"]);
        assert_eq!(stdout(&out), "mixed.txt:foo123bar\n", "agent={agent}");
    }
}

/// A credential file is read by its format when the shell reads it in agent
/// mode: the passwords of a `.pgpass`, `.netrc` and `.htpasswd` are hidden in
/// every later output, also after `secret_clear()`; the same lines in a file
/// of another name are not a credential file.
#[test]
fn bh4_credential_files_are_read_by_their_format() {
    let d = Dirs::new("cred");
    let v = SECRET;
    d.write(
        ".pgpass",
        format!("db.example.com:5432:app:bob:{v}\n").as_bytes(),
    );
    d.write(
        ".netrc",
        format!("machine h\n  login u\n  password {v}\n").as_bytes(),
    );
    d.write(".htpasswd", format!("bob:{v}\n").as_bytes());
    for (file, code) in [
        (".pgpass", r#"cat(".pgpass")"#.to_string()),
        (".netrc", r#"file.read(".netrc")"#.to_string()),
        (".htpasswd", r#"lines(cat(".htpasswd"))"#.to_string()),
        (
            ".pgpass",
            r#"x = cat(".pgpass"); secret_clear(); x | split(":") | last"#.to_string(),
        ),
    ] {
        let out = d.run(true, &["-c", &code]);
        let s = stdout(&out);
        assert!(!s.contains(v), "{file}: {code} printed the secret: {s}");
        assert!(s.contains("[REDACTED]"), "{file}: {code}: {s}");
    }
    let out = d.run(true, &["-b", "-c", "cat .pgpass; grep app .pgpass"]);
    assert!(!stdout(&out).contains(v), "{}", stdout(&out));
    // The pgpass shape in a file of another name is ordinary text.
    d.write("hosts.txt", b"db.example.com:5432:app:bob:readonly\n");
    let out = d.run(true, &["-c", r#"cat("hosts.txt")"#]);
    assert!(stdout(&out).contains("bob:readonly"), "{}", stdout(&out));
}

// ── S-M2, D-M5: credential forms by position; D-L1, S-L4: code ───────────

fn hides(text: &str) -> bool {
    let (out, _) = redact_str(text);
    !out.contains(SECRET)
}

#[test]
fn sm2_credential_forms_hide_their_secret() {
    let v = SECRET;
    let cases = [
        format!("#define PASSWORD \"{v}\"\n"),
        format!("# define API_KEY \"{v}\"\n"),
        format!("#define MQTT_PASS (\"{v}\")\n"),
        format!("gcc -DPASSWORD=\\\"{v}\\\" x.c\n"),
        format!("std::string password{{\"{v}\"}};\n"),
        format!("set(PASSWORD \"{v}\")\n"),
        format!("option(TOKEN \"{v}\")\n"),
        format!("PASSWORD ?= {v}\n"),
        format!("PASSWORD += {v}\n"),
        format!("requirepass {v}\n"),
        format!("masterauth {v}\n"),
        format!("username admin password 0 {v}\n"),
        format!("enable secret {v}\n"),
        format!("variable \"db_password\" {{ default = \"{v}\" }}\n"),
        format!("SET PASSWORD FOR 'jeffrey'@'localhost' = '{v}';\n"),
        format!("ALTER USER scott IDENTIFIED BY {v};\n"),
        format!("CREATE USER app IDENTIFIED BY {v} DEFAULT TABLESPACE users;\n"),
        format!("ALTER USER scott IDENTIFIED BY \"{v}\";\n"),
        format!("CREATE USER app PASSWORD \"{v}\";\n"),
        format!("[JsonProperty(\"x\")] public string Secret {{ get; set; }} = \"{v}\";\n"),
        format!("user, password = \"admin\", \"{v}\"\n"),
        format!("var user, password = \"admin\", \"{v}\"\n"),
        format!("mapOf(\"password\" to \"{v}\")\n"),
        format!("$db = new PDO($dsn, 'root', '{v}');\n"),
        format!("password <- \"{v}\"\n"),
        format!("@api_key \"{v}\"\n"),
        format!("-define(API_KEY, \"{v}\").\n"),
        format!("INSERT INTO creds (user, password) VALUES ('bob', '{v}');\n"),
        format!("String password =\n    // the db password\n    \"{v}\";\n"),
        format!("psk=\"{v}\"\n"),
        format!("network={{\n\tssid=\"home\"\n\tpsk=\"{v}\"\n}}\n"),
        format!("wpa_passphrase={v}\n"),
        format!("{{\"api\": {{\"key\": \"{v}\"}}}}\n"),
        format!("password: ${{DB_PASSWORD:-{v}}}\n"),
        format!("machine api.example.com login bob password {v}\n"),
    ];
    let leaked: Vec<&String> = cases.iter().filter(|t| !hides(t)).collect();
    assert!(leaked.is_empty(), "leaked: {leaked:#?}");
}

/// The other direction: code, labels, patterns, schema keys and defaults that
/// do not look like secrets print as written (D-L1, S-L4, and the round 65 to
/// 67 rules CI caught round 104 breaking).
#[test]
fn dl1_code_and_labels_print_as_written() {
    let texts = [
        "        except TokenError:\n            return None\n",
        "    if self.credentials:\n        import base64\n",
        "__all__ = ('Context', 'ContextVar', 'Token', 'copy_context')\n",
        "SERVER_AUTH = '1.3.6.1.5.5.7.3.1'\n",
        "        string += tok_string\n",
        "ERRORTOKEN = token.ERRORTOKEN\n",
        "let token = std::env::var(\"TOKEN\")?;\n",
        "type Token = string;\n",
        "{\"properties\": {\"password\": {\"type\": \"string\", \"minLength\": 8}}}\n",
        "passwordLabel = \"Password\"\n",
        "PASSWORD_PATTERN = \"^[A-Za-z0-9]{8,}$\"\n",
        "var secret = Configuration[\"Jwt:Secret\"];\n",
        "form.addField(\"password\", \"Password\")\n",
        "${DB_PASSWORD:-${FALLBACK}}\n",
        "PASSWORD_HASHERS = [\"django.contrib.auth.hashers.PBKDF2PasswordHasher\", \"django.contrib.auth.hashers.Argon2PasswordHasher\"]\n",
        "password = os.environ.get(\"DB_PASSWORD\", \"changeit_not_here\")\n",
        "password = \"${DB_PASSWORD:-changeme}\"\n",
        "#define PASSWORD_MAX 64\n",
        "std::string password{};\n",
        "set(TOKEN_FILE \"path/to/file\")\n",
        "requirepass\n",
        "$can_client_psk = defined &Net::SSLeay::CTX_set_psk_client_callback;\n",
        "public const string GrantPassword = \"password\";\n",
    ];
    let mut changed = Vec::new();
    for t in texts {
        let (out, _) = redact_str(t);
        if out != t {
            changed.push(format!("{t:?} -> {out:?}"));
        }
    }
    assert!(changed.is_empty(), "changed: {changed:#?}");
}

// ── S-L1, S-L6 ────────────────────────────────────────────────────────────

#[test]
fn sl1_steering_names_and_settings() {
    let d = Dirs::new("sl1");
    for name in [
        "ZIP",
        "TAPE",
        "GHCRTS",
        "SEVENZIP_PATH",
        "DUNE_CACHE_ROOT",
        "zip",
    ] {
        let code = format!(r#"set_env("{name}", "x")"#);
        let out = d.run(true, &["--deterministic", "-c", &code]);
        assert_eq!(error_code(&out), "E_POLICY_DENY", "{name}");
    }
    for name in ["ZSTD_CLEVEL", "MAKELEVEL", "LS_COLORS"] {
        let code = format!(r#"set_env("{name}", "3")"#);
        let out = d.run(true, &["--deterministic", "-c", &code]);
        assert_eq!(error_code(&out), "ok", "{name}");
    }
}

#[test]
fn sl6_semver_parse_does_not_quote_a_secret() {
    let d = Dirs::new("sl6");
    let jwt = concat!(
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
        ".eyJzdWIiOiIxMjM0NTY3ODkwIn0",
        ".dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
    );
    let code = format!(r#"semver_parse("{jwt}")"#);
    // Agent mode: the copy of the text is redacted, and the reason no longer
    // quotes its first field (the JWT header). Human mode prints the
    // caller's own text, as every human error does.
    let out = d.run(true, &["-c", &code]);
    let all = format!("{}{}", stdout(&out), String::from_utf8_lossy(&out.stderr));
    assert!(!out.status.success());
    assert!(all.contains("[REDACTED]"), "{all}");
    assert!(!all.contains("eyJhbGci"), "{all}");
}
