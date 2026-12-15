//! Round 108a regression tests for the round 107 findings assigned to this
//! fixer: D-M1 (sparse numeric arrays refused as LZMA data, and an LZMA
//! stream inside a large `.gz` judged by its first 4 MiB), D-L2 (agent-mode
//! reads judged a file two or three times), D-M2 (a C++ brace initializer
//! with a space and a multi-line SQL `INSERT` printed their secrets), D-L1
//! (`#define` constants and Go `psk = make(...)` hidden or cut), D-L5
//! (`Password: (hidden)` and `grep -H` lines of a file named `passwd...`)
//! and D-L7 (`file://report.csv` offered as `//report.csv`).
//!
//! Every fake secret here is written split, so that no scanner reads it as a
//! credential; the key is the test key of rounds 100a to 106a.

use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use ironshell::safety::redact_str as redact_pair;

/// The redacted text alone.
fn redact_str(s: &str) -> String {
    redact_pair(s).0
}
use ironshell::security::{protected_content, ProtectedContent};

/// A throwaway P-256 private key in SEC1 DER that `openssl ecparam -genkey`
/// made for these tests (the test key of rounds 100a to 106a). It is a test
/// key and is used for nothing else.
const EC_SEC1_TEST_KEY_HEX: &str = concat!(
    "30770201010420ceb16e96f85274a023428003a2ba993b214dba7795e92acb08",
    "5137aa75e555faa00a06082a8648ce3d030107a14403420004602d6614a8ed24",
    "ce4afdcccb929af05d9c3a3ca03b56872768a1a62b302378932fb09566e88c7b",
    "9e5e04154a05c85c42135452f109107d589efd099042eabc58"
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

struct Dirs {
    root: PathBuf,
    ws: PathBuf,
    session: PathBuf,
    home: PathBuf,
}

impl Dirs {
    fn new(tag: &str) -> Self {
        let id = uuid::Uuid::new_v4();
        let root = std::env::temp_dir().join(format!("ish-r108a-{tag}-{id}"));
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

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn error_json(out: &Output) -> serde_json::Value {
    String::from_utf8_lossy(&out.stderr)
        .lines()
        .rev()
        .find_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .unwrap_or(serde_json::Value::Null)
}

fn error_code(out: &Output) -> String {
    if out.status.success() {
        return "ok".into();
    }
    error_json(out)["error"]["code"]
        .as_str()
        .map(str::to_string)
        .unwrap_or_else(|| format!("? {}", stderr(out)))
}

fn gzip_of(data: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

/// A literal-only LZMA_Alone encoder (the range encoder of the LZMA
/// specification) for `zeros` zero bytes and then `payload`, with the size in
/// the header and no end marker (lc 3, lp 0, pb 2, a 1 MiB dictionary). The
/// zero run's coded bytes are all 0 once its range repeats, so whole cycles
/// of it are written at once. `xz --format=lzma -dc` and `7z e -so -tlzma`
/// decode what it writes to the zeros and then the payload.
fn zeros_then(zeros: u64, payload: &[u8]) -> Vec<u8> {
    const TOP: u32 = 1 << 24;
    struct Enc {
        low: u64,
        range: u32,
        cache: u8,
        cache_size: u64,
        out: Vec<u8>,
    }
    impl Enc {
        fn shift_low(&mut self) {
            if self.low < 0xFF00_0000 || self.low >= 1 << 32 {
                let carry = (self.low >> 32) as u8;
                let mut temp = self.cache;
                loop {
                    self.out.push(temp.wrapping_add(carry));
                    temp = 0xFF;
                    self.cache_size -= 1;
                    if self.cache_size == 0 {
                        break;
                    }
                }
                self.cache = (self.low >> 24) as u8;
            }
            self.cache_size += 1;
            self.low = (self.low & 0x00FF_FFFF) << 8;
        }
        fn bit(&mut self, p: &mut u16, b: u32) {
            let bound = (self.range >> 11) * u32::from(*p);
            if b == 0 {
                self.range = bound;
                *p += (2048 - *p) >> 5;
            } else {
                self.low += u64::from(bound);
                self.range -= bound;
                *p -= *p >> 5;
            }
            while self.range < TOP {
                self.range <<= 8;
                self.shift_low();
            }
        }
    }
    let mut e = Enc {
        low: 0,
        range: u32::MAX,
        cache: 0,
        cache_size: 1,
        out: Vec::new(),
    };
    let mut is_match = [1024u16; 4];
    let mut lit = vec![1024u16; 0x300 << 3];
    let mut prev = 0u8;
    let mut pos = 0u64;
    let mut literal = |e: &mut Enc, byte: u8, pos: &mut u64| {
        e.bit(&mut is_match[(*pos & 3) as usize], 0);
        let base = 0x300 * usize::from(prev >> 5);
        let mut sym = 1usize;
        for i in (0..8).rev() {
            let b = u32::from(byte >> i) & 1;
            e.bit(&mut lit[base + sym], b);
            sym = (sym << 1) | b as usize;
        }
        *pos += 1;
        prev = byte;
    };
    let mut done = 0u64;
    let (mut power, mut lam) = (1u64, 0u64);
    let mut tortoise: Option<(u32, usize)> = None;
    let mut cycle: Option<(u32, u64, usize)> = None;
    while done < zeros {
        if let Some((anchor, len, bytes)) = cycle {
            if e.range == anchor && e.low == 0 && e.cache == 0 {
                let k = (zeros - done) / len;
                if k > 0 {
                    e.out.resize(e.out.len() + k as usize * bytes, 0);
                    pos += k * len;
                    done += k * len;
                    continue;
                }
            }
        }
        literal(&mut e, 0, &mut pos);
        done += 1;
        if cycle.is_none() && done > 5000 && e.low == 0 {
            match tortoise {
                None => {
                    tortoise = Some((e.range, e.out.len()));
                    lam = 0;
                }
                Some((r, at)) => {
                    lam += 1;
                    if e.range == r {
                        cycle = Some((r, lam, e.out.len() - at));
                    } else if lam == power {
                        tortoise = Some((e.range, e.out.len()));
                        power *= 2;
                        lam = 0;
                    }
                }
            }
        }
    }
    for &b in payload {
        literal(&mut e, b, &mut pos);
    }
    for _ in 0..5 {
        e.shift_low();
    }
    let mut blob = vec![0x5d];
    blob.extend_from_slice(&(1u32 << 20).to_le_bytes());
    blob.extend_from_slice(&(zeros + payload.len() as u64).to_le_bytes());
    blob.extend_from_slice(&e.out);
    blob
}

// ── D-M1: LZMA is judged as the decoders decode it ────────────────────────

/// The arrays of the data tester's D-M1 rows, as numpy's `tofile` writes
/// them: a 1000 x 1000 int32 grid with two values, 10^6 int64 counts with
/// two, and sparse int64 arrays whose first bytes fit an LZMA_Alone header.
fn sparse_arrays() -> Vec<(String, Vec<u8>)> {
    let mut v = Vec::new();
    let mut grid = vec![0u8; 4_000_000];
    grid[0..4].copy_from_slice(&7i32.to_le_bytes());
    grid[12..16].copy_from_slice(&9i32.to_le_bytes());
    v.push(("grid_i32.bin".to_string(), grid));
    let mut counts = vec![0u8; 8_000_000];
    counts[0..8].copy_from_slice(&42i64.to_le_bytes());
    counts[8..16].copy_from_slice(&1000i64.to_le_bytes());
    v.push(("counts_i64.bin".to_string(), counts));
    let mut x = 1072u32;
    for i in 0..6 {
        let mut a = vec![0u8; [2_400_000, 4_800_000, 8_000_000][i % 3]];
        // A first value below 225 and zeros after it: the header's shape.
        a[0] = [0x5d, 7, 93, 1, 200, 42][i];
        for _ in 0..(1 + i * 4) {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
            let at = (x as usize % (a.len() / 8)) * 8;
            if at >= 16 {
                a[at] = (x >> 16) as u8 | 1;
            }
        }
        v.push((format!("sp_{i}_int64.bin"), a));
    }
    v
}

#[test]
fn dm1_sparse_arrays_are_read_in_every_reader() {
    let d = Dirs::new("dm1");
    let mut refused = Vec::new();
    for (name, bytes) in sparse_arrays() {
        let p = d.write(&name, &bytes);
        let started = std::time::Instant::now();
        let verdict = protected_content(&p);
        let took = started.elapsed();
        if verdict.is_some() {
            refused.push(format!("{name}: {verdict:?}"));
        }
        // A 4 MB array is judged in well under a second (round 107 D-M1:
        // the trial decoded 64 MiB of zeros first).
        let limit = if cfg!(debug_assertions) { 30 } else { 2 };
        assert!(took.as_secs() < limit, "{name}: {took:?}");
        // The `.gz` of a sparse array decompresses past the 4 MiB the gate
        // held whole; its LZMA trial reads the stream to its end.
        if bytes.len() > 4 << 20 {
            let gz = d.write(&format!("{name}.gz"), &gzip_of(&bytes));
            if let Some(k) = protected_content(&gz) {
                refused.push(format!("{name}.gz: {k:?}"));
            }
        }
        std::fs::remove_file(&p).unwrap();
    }
    assert!(refused.is_empty(), "arrays refused: {refused:#?}");
    // The CLI readers in agent mode: a copy, `crypto_hash_file`'s neighbour
    // `file.read` through base64, and `ish -b`.
    let grid = sparse_arrays().swap_remove(0).1;
    d.write("grid_i32.bin", &grid);
    for code in [
        r#"file.copy("grid_i32.bin", "g2.bin")"#,
        r#"len(crypto_base64_encode(file.read("grid_i32.bin"))) > 0"#,
    ] {
        let out = d.run(true, &["--deterministic", "-c", code]);
        assert_eq!(error_code(&out), "ok", "{code}: {}", stderr(&out));
    }
    let out = d.run(true, &["-b", "-c", "wc -c < grid_i32.bin"]);
    assert_eq!(stdout(&out).trim(), "4000000", "{}", stderr(&out));
}

/// A key after more zero bytes than the trial's 64 MiB bound, in a stream
/// that xz and 7-Zip decode to the zeros and then the key: the zero run is
/// decoded in time proportional to its input, and the key is reached and
/// refused as a key (it was refused only as opaque LZMA data, and a stream
/// whose filler the decoder could skip would have passed).
#[test]
fn dm1_a_key_after_zero_filler_is_reached() {
    let d = Dirs::new("filler");
    let key = key_der();
    let blob = zeros_then(100 << 20, &key);
    let p = d.write("filled.bin", &blob);
    let started = std::time::Instant::now();
    assert_eq!(protected_content(&p), Some(ProtectedContent::PrivateKey));
    let limit = if cfg!(debug_assertions) { 30 } else { 4 };
    assert!(started.elapsed().as_secs() < limit);
    // Inside a `.gz` whose stream is larger than the 4 MiB held whole (the
    // first 4 MiB were judged, and the rest refused unjudged).
    let big = zeros_then(250 << 20, &key);
    assert!(big.len() > 4 << 20, "{}", big.len());
    let gz = d.write("filled.lzma.gz", &gzip_of(&big));
    assert_eq!(protected_content(&gz), Some(ProtectedContent::PrivateKey));
    // A stream that turns invalid after the key: `xz -dc` prints the key
    // before it fails.
    let mut cut = zeros_then(70 << 20, &key);
    cut.truncate(cut.len() - 3);
    cut.extend([0xff; 40]);
    let p2 = d.write("cut.bin", &cut);
    assert_eq!(protected_content(&p2), Some(ProtectedContent::PrivateKey));
    for code in [
        r#"cat("filled.bin")"#,
        r#"file.copy("filled.bin", "c.bin")"#,
        r#"gzip_read("filled.lzma.gz")"#,
    ] {
        let out = d.run(true, &["--deterministic", "-c", code]);
        assert_eq!(error_code(&out), "E_POLICY_DENY", "{code}");
    }
    let out = d.run(true, &["-b", "-c", "cat filled.bin > /dev/null"]);
    assert!(!out.status.success(), "ish -b cat of the key ran");
    let out = d.run(true, &["--explain", "-c", r#"cat("filled.bin")"#]);
    assert!(stdout(&out).contains("deny"), "{}", stdout(&out));
    assert!(!std::path::Path::new(&d.ws.join("c.bin")).exists());
}

// ── D-L2: one judgement per file per call; the cap before the scan ────────

/// A `.gz` that decompresses past `max_file_size_mb` (100 MiB) is refused by
/// `gzip_read` with its cap, before the key scan reads it, in agent mode as
/// in human mode.
#[test]
fn dl2_gzip_read_checks_its_cap_first() {
    let d = Dirs::new("cap");
    let line = b"2026-12-15T00:00:00Z GET /index.html 200 OK\n";
    let big: Vec<u8> = line.repeat((101 << 20) / line.len() + 1);
    d.write("big.log.gz", &gzip_of(&big));
    drop(big);
    for agent in [false, true] {
        let started = std::time::Instant::now();
        let out = d.run(
            agent,
            &["--deterministic", "-c", r#"len(gzip_read("big.log.gz"))"#],
        );
        assert_eq!(error_code(&out), "E_BUDGET_EXCEEDED", "agent {agent}");
        let limit = if cfg!(debug_assertions) { 60 } else { 10 };
        assert!(started.elapsed().as_secs() < limit, "agent {agent}");
    }
}

/// A key written over a file between two calls is judged afresh: the
/// verdicts kept within one call are not kept past it (round 105 S-H1).
#[test]
fn dl2_verdicts_do_not_outlive_their_call() {
    use base64::Engine as _;
    let d = Dirs::new("scope");
    d.write("a.txt", b"plain text\n");
    let label = concat!("EC PRIV", "ATE KEY");
    let body = base64::engine::general_purpose::STANDARD.encode(key_der());
    let pem = format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n");
    d.write("k.txt", pem.as_bytes());
    // `map` calls `cat` once per element; the second element is the key,
    // renamed over the file the first call read.
    let code = r#"["a.txt", "a.txt"] | map(fn(p) => { cat(p); file.move("k.txt", "a.txt", {overwrite: true}); "x" })"#;
    let out = d.run(true, &["--deterministic", "-c", code]);
    assert_ne!(error_code(&out), "ok", "{}", stdout(&out));
    assert!(!stdout(&out).contains(&body[..20]));
}

// ── D-M2: brace initializers and INSERT statements read as code ──────────

#[test]
fn dm2_brace_initializers_hide_their_literal() {
    let cases = [
        format!("std::string api_key{{\"{SECRET}\"}};"),
        format!("std::string api_key {{ \"{SECRET}\" }};"),
        format!("const char* db_password {{\n    \"{SECRET}\"\n}};"),
        format!("std::string auth_token{{ /* staging */ \"{SECRET}\" }};"),
        format!("QString secret_key{{ // the key\n    u\"{SECRET}\" }};"),
        format!("static const std::wstring client_secret {{ L\"{SECRET}\" }};"),
        format!("std::array<char, 17> api_key {{\t\"{SECRET}\" }};"),
    ];
    for c in &cases {
        let r = redact_str(c);
        assert!(!r.contains(SECRET), "printed: {r}");
    }
    // A label, a function body or a struct is printed.
    for c in [
        "std::string password_label { \"Password\" };",
        "void api_key() { \"call\"; }",
        "struct api_key { \"x\" };",
        "if (password) { \"Wrong\" }",
        "sub product_tokens {\n    \"libwww-perl-daemon/$HTTP::Daemon::VERSION\";\n}",
    ] {
        assert_eq!(redact_str(c), c);
    }
}

#[test]
fn dm2_sql_insert_over_lines_hides_secret_columns() {
    let cases = [
        format!("INSERT INTO users (id, name, password)\nVALUES (1, 'alice', '{SECRET}');"),
        format!("insert into users\n  (id,\n   password,\n   name)\nvalues\n  (1,\n   '{SECRET}',\n   'alice');"),
        format!("INSERT INTO users (name, api_token) VALUES ('a', 'x1'),\n  ('bob', '{SECRET}');"),
        format!("INSERT INTO users -- seed\n(name, password) /* hashed later */ VALUES ('a', '{SECRET}');"),
        format!("INSERT INTO `users` (`name`, `password`) VALUES ('it''s', '{SECRET}');"),
        format!("INSERT INTO users (name, password) VALUES ('a', crypt('{SECRET}', gen_salt('bf')));"),
    ];
    for c in &cases {
        let r = redact_str(c);
        assert!(!r.contains(SECRET), "printed: {r}");
        assert!(r.contains("users") || r.contains("insert"), "{r}");
    }
    // Columns that are not secrets print.
    let plain = "INSERT INTO users (id, name, email)\nVALUES (1, 'alice', 'Zk3p9Qw2@example.com');";
    assert_eq!(redact_str(plain), plain);
    let other = format!("INSERT INTO t (password, name)\nVALUES ('{SECRET}', 'Lm8Rt5Yx3q');");
    let r = redact_str(&other);
    assert!(!r.contains(SECRET) && r.contains("Lm8Rt5Yx3q"), "{r}");
}

// ── D-L1: constants and code print ────────────────────────────────────────

#[test]
fn dl1_define_constants_and_code_print() {
    for c in [
        "#define EVP_PKEY_KEYGEN_ML_DSA \"ML-DSA\"",
        "#define FM_KEY_SBI \"SBI\\032\"",
        "#define SECRET_FILE \"/etc/app/secret\"",
        "#define TOKEN_PREFIX \"Bearer \"",
        "\tpsk = make([]byte, hashLen)",
        "\tpsk := deriveSecret(hs, \"res master\", transcript)",
    ] {
        assert_eq!(redact_str(c), c, "changed");
    }
    // A value that looks like a secret is hidden.
    let r = redact_str(&format!("#define API_KEY \"{SECRET}\""));
    assert!(!r.contains(SECRET), "{r}");
    // wpa_supplicant and hostapd lines, as their parsers read them.
    for c in [
        format!("psk=\"{SECRET}\""),
        format!("wpa_passphrase={SECRET}"),
        format!("  psk={SECRET}"),
    ] {
        let r = redact_str(&c);
        assert!(!r.contains(SECRET), "{r}");
    }
    // A line continuation and a comment before the value.
    let r = redact_str(&format!("API_KEY = \\\n  # prod key\n  \"{SECRET}\"\n"));
    assert!(!r.contains(SECRET), "{r}");
    // R's right assignment.
    let r = redact_str(&format!("\"{SECRET}\" -> api_token"));
    assert!(!r.contains(SECRET), "{r}");
}

// ── D-L5, D-L7 ────────────────────────────────────────────────────────────

#[test]
fn dl5_placeholders_and_grep_lines_print() {
    for c in [
        "Password: (hidden)",
        "password: (none)",
        "passwd_like.txt:root:x:0:0:root:/root:/bin/bash",
        "passwd_like.txt:daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
    ] {
        assert_eq!(redact_str(c), c);
    }
    // A secret on a grep line is still judged.
    let r = redact_str(&format!("app.conf:password: {SECRET}"));
    assert!(!r.contains(SECRET), "{r}");
    let r = redact_str(&format!("token.txt:{SECRET}"));
    assert!(!r.contains(SECRET), "{r}");
    let d = Dirs::new("grep");
    d.write("passwd_like.txt", b"root:x:0:0:root:/root:/bin/bash\n");
    for agent in [false, true] {
        let out = d.run(agent, &["-b", "-c", "grep -H . passwd_like.txt"]);
        assert_eq!(
            stdout(&out).trim(),
            "passwd_like.txt:root:x:0:0:root:/root:/bin/bash",
            "agent {agent}"
        );
    }
}

#[test]
fn dl7_a_file_url_suggests_the_name() {
    let d = Dirs::new("url");
    d.write("report.csv", b"a,b\n1,2\n");
    for (code, want) in [
        (r#"open("file://report.csv")"#, "report.csv"),
        (r#"open("file:report.csv")"#, "report.csv"),
        (r#"open("file://localhost/tmp/x.csv")"#, "/tmp/x.csv"),
        // Round 110 (R109 D-L4): a relative path after `file://` is that
        // path, not the device path `//./report.csv`.
        (r#"open("file://./report.csv")"#, "./report.csv"),
        (r#"open("file://../x/report.csv")"#, "../x/report.csv"),
    ] {
        let out = d.run(true, &["--deterministic", "-c", code]);
        let e = error_json(&out);
        assert_eq!(e["error"]["code"], "E_BAD_ARG", "{code}");
        assert_eq!(e["error"]["did_you_mean"][0], want, "{code}: {e}");
    }
}

// ── D-L4: a link that cannot be made is named ─────────────────────────────

/// A tar whose in-tree link points at a file the archive does not hold
/// (`smb/CMakeLists.txt -> ../CMakeLists.txt.shared`, from a real source
/// tree): human `tar_extract` either makes the link or names it on stderr;
/// on Windows without the symbolic-link privilege it was dropped silently.
#[test]
fn dl4_a_dangling_link_is_made_or_named() {
    let d = Dirs::new("dangle");
    let mut b = tar::Builder::new(Vec::new());
    let mut h = tar::Header::new_gnu();
    h.set_path("smb/main.cpp").unwrap();
    h.set_size(4);
    h.set_mode(0o644);
    h.set_cksum();
    b.append(&h, &b"int\n"[..]).unwrap();
    let mut l = tar::Header::new_gnu();
    l.set_entry_type(tar::EntryType::Symlink);
    l.set_path("smb/CMakeLists.txt").unwrap();
    l.set_link_name("../CMakeLists.txt.shared").unwrap();
    l.set_size(0);
    l.set_mode(0o777);
    l.set_cksum();
    b.append(&l, std::io::empty()).unwrap();
    d.write("smb.tar", &b.into_inner().unwrap());
    let out = d.run(false, &["-c", r#"tar_extract("smb.tar", "out")"#]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(d.ws.join("out/smb/main.cpp").is_file());
    let made = std::fs::symlink_metadata(d.ws.join("out/smb/CMakeLists.txt")).is_ok();
    assert!(
        made || stderr(&out).contains("smb/CMakeLists.txt"),
        "dropped silently: {}",
        stderr(&out)
    );
}
