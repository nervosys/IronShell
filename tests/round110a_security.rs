//! Round 110a regression tests for the round 109 findings assigned to this
//! fixer: S-H1 (a zero run in an LZMA stream was cut to 4 KiB, so a key with
//! an 8 KiB zero attribute was judged as a shorter structure and printed),
//! S-H2 (a first stream with a stated size and an end marker hid the streams
//! after it), S-H3 (a DER key over 64 KiB was never judged) and S-H4
//! (`.lzma86`, LZMA- and zlib-compressed Flash, and the other formats 7-Zip
//! and libarchive open by content were neither decoded nor refused).
//!
//! The keys are test keys made for these tests and used for nothing else.
//! No file here holds a PEM marker.

use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use ironshell::security::{protected_content, ProtectedContent};

/// A throwaway P-256 private key in SEC1 DER that `openssl ecparam -genkey`
/// made for these tests (the test key of rounds 100a to 108a).
const EC_SEC1_TEST_KEY_HEX: &str = concat!(
    "30770201010420ceb16e96f85274a023428003a2ba993b214dba7795e92acb08",
    "5137aa75e555faa00a06082a8648ce3d030107a14403420004602d6614a8ed24",
    "ce4afdcccb929af05d9c3a3ca03b56872768a1a62b302378932fb09566e88c7b",
    "9e5e04154a05c85c42135452f109107d589efd099042eabc58"
);

/// A throwaway Ed25519 private key in PKCS#8 DER that `openssl genpkey`
/// made for the round 109 tests. It is a test key and is used for nothing
/// else.
const ED25519_PKCS8_TEST_KEY_HEX: &str = concat!(
    "302e020100300506032b657004220420e9740c3e298543f6fc1dca90cef9",
    "214d9e352e8b2e30373a69dc133e14b24b0d"
);

fn unhex(h: &str) -> Vec<u8> {
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect()
}

fn der_len(n: usize) -> Vec<u8> {
    if n < 128 {
        return vec![n as u8];
    }
    let b = (n as u64).to_be_bytes();
    let skip = b.iter().take_while(|&&x| x == 0).count();
    let mut out = vec![0x80 | (8 - skip) as u8];
    out.extend_from_slice(&b[skip..]);
    out
}

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(der_len(body.len()));
    out.extend_from_slice(body);
    out
}

/// The Ed25519 test key with one attribute whose value is `n` bytes of
/// `fill` (PKCS#8 `attributes [0]`), as round 109's `mkattr.py` built it.
fn key_with_attr(n: usize, fill: u8) -> Vec<u8> {
    let key = unhex(ED25519_PKCS8_TEST_KEY_HEX);
    // The three elements of the key, after its 2-byte SEQUENCE header.
    let kids = &key[2..];
    let attr = tlv(
        0x30,
        &[
            tlv(0x06, &[0x2a, 0x03, 0x04]),
            tlv(0x31, &tlv(0x04, &vec![fill; n])),
        ]
        .concat(),
    );
    tlv(0x30, &[kids, &tlv(0xa0, &attr)].concat())
}

// ── A literal-only LZMA encoder (the range encoder of the specification) ──

const TOP: u32 = 1 << 24;

struct Enc {
    low: u64,
    range: u32,
    cache: u8,
    cache_size: u64,
    out: Vec<u8>,
    is_match: [u16; 4],
    lit: Vec<u16>,
    pos: u64,
    prev: u8,
}

impl Enc {
    fn new() -> Self {
        Enc {
            low: 0,
            range: u32::MAX,
            cache: 0,
            cache_size: 1,
            out: Vec::new(),
            is_match: [1024; 4],
            lit: vec![1024; 0x300 << 3],
            pos: 0,
            prev: 0,
        }
    }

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

    fn fresh_bit(&mut self, b: u32) {
        let mut p = 1024u16;
        self.bit(&mut p, b);
    }

    fn literal(&mut self, byte: u8) {
        let mut m = self.is_match[(self.pos & 3) as usize];
        self.bit(&mut m, 0);
        self.is_match[(self.pos & 3) as usize] = m;
        let base = 0x300 * usize::from(self.prev >> 5);
        let mut sym = 1usize;
        for i in (0..8).rev() {
            let b = u32::from(byte >> i) & 1;
            let mut p = self.lit[base + sym];
            self.bit(&mut p, b);
            self.lit[base + sym] = p;
            sym = (sym << 1) | b as usize;
        }
        self.pos += 1;
        self.prev = byte;
    }

    /// The end marker: a match of length 2 at distance `0xFFFF_FFFF`.
    fn marker(&mut self) {
        let mut m = self.is_match[(self.pos & 3) as usize];
        self.bit(&mut m, 1);
        self.fresh_bit(0); // is_rep
        self.fresh_bit(0); // len choice
        for _ in 0..3 {
            self.fresh_bit(0);
        }
        for _ in 0..6 {
            self.fresh_bit(1); // pos slot 63
        }
        for _ in 0..26 {
            self.range >>= 1;
            self.low += u64::from(self.range);
            while self.range < TOP {
                self.range <<= 8;
                self.shift_low();
            }
        }
        for _ in 0..4 {
            self.fresh_bit(1);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        for _ in 0..5 {
            self.shift_low();
        }
        self.out
    }
}

/// The raw LZMA data (no header) of `data` as literals, with an end marker
/// or not.
fn raw_lzma(data: &[u8], marker: bool) -> Vec<u8> {
    let mut e = Enc::new();
    for &b in data {
        e.literal(b);
    }
    if marker {
        e.marker();
    }
    e.finish()
}

/// An LZMA_Alone stream of `data` (lc 3, lp 0, pb 2, a 1 MiB dictionary),
/// its size stated or not, with an end marker or not. `xz --format=lzma -dc`
/// and `7z e -so -tlzma` decode what it writes to `data`.
fn alone(data: &[u8], size: bool, marker: bool) -> Vec<u8> {
    let mut blob = vec![0x5d];
    blob.extend_from_slice(&(1u32 << 20).to_le_bytes());
    let stated = if size { data.len() as u64 } else { u64::MAX };
    blob.extend_from_slice(&stated.to_le_bytes());
    blob.extend(raw_lzma(data, marker));
    blob
}

// ── The workspace and the shell ──────────────────────────────────────────

struct Dirs {
    root: PathBuf,
    ws: PathBuf,
    session: PathBuf,
    home: PathBuf,
}

impl Dirs {
    fn new(tag: &str) -> Self {
        let id = uuid::Uuid::new_v4();
        let root = std::env::temp_dir().join(format!("ish-r110a-{tag}-{id}"));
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

    fn run(&self, agent: bool, args: &[&str]) -> Output {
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
        cmd.output().expect("run ish")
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
    String::from_utf8_lossy(&out.stderr)
        .lines()
        .rev()
        .find_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .and_then(|v| v["error"]["code"].as_str().map(str::to_string))
        .unwrap_or_else(|| format!("? {}", String::from_utf8_lossy(&out.stderr)))
}

/// `name` is refused by `cat`, `file.copy`, `ish -b cat` and `--explain`.
fn assert_refused_everywhere(d: &Dirs, name: &str) {
    for code in [
        format!(r#"cat("{name}")"#),
        format!(r#"file.copy("{name}", "copy.bin")"#),
    ] {
        let out = d.run(true, &["--deterministic", "-c", &code]);
        assert_eq!(error_code(&out), "E_POLICY_DENY", "{code}");
    }
    let out = d.run(true, &["-b", "-c", &format!("cat {name} > /dev/null")]);
    assert!(!out.status.success(), "ish -b cat {name} ran");
    let out = d.run(true, &["--explain", "-c", &format!(r#"cat("{name}")"#)]);
    assert!(stdout(&out).contains("deny"), "{name}: {}", stdout(&out));
    assert!(!d.ws.join("copy.bin").exists());
}

// ── S-H1: every byte of a zero run is judged ─────────────────────────────

/// A key with a zero attribute of 3000, 8192 and 65536 bytes, as LZMA
/// literals: the decoders print the whole key, so it is judged whole (round
/// 108 kept 4 KiB of the run, and the key of 8192 was printed).
#[test]
fn sh1_a_key_with_a_long_zero_attribute_is_refused() {
    let d = Dirs::new("attr");
    for n in [3000usize, 8192, 65_536] {
        let key = key_with_attr(n, 0);
        let name = format!("edattr{n}.lzma");
        let p = d.write(&name, &alone(&key, true, false));
        assert_eq!(
            protected_content(&p),
            Some(ProtectedContent::PrivateKey),
            "{name}"
        );
    }
    assert_refused_everywhere(&d, "edattr8192.lzma");
}

/// A stream of 4 MiB of zero bytes is all zero, read fast and not refused,
/// and so is a sparse numeric array (mostly zero) that opens like an LZMA
/// header.
#[test]
fn sh1_zero_streams_and_sparse_arrays_are_read_fast() {
    let d = Dirs::new("sparse");
    // A 4 MiB array of little-endian int32 with a value every 4 KiB, the
    // first of them 0x5d (the header byte of a default LZMA stream).
    let mut grid = vec![0u8; 4 << 20];
    for (i, at) in (0..grid.len()).step_by(4096).enumerate() {
        grid[at] = if i == 0 { 0x5d } else { (i % 200) as u8 + 1 };
    }
    let p = d.write("grid_i32.bin", &grid);
    let started = std::time::Instant::now();
    assert_eq!(protected_content(&p), None);
    let limit = if cfg!(debug_assertions) { 30 } else { 4 };
    assert!(
        started.elapsed().as_secs() < limit,
        "{:?}",
        started.elapsed()
    );
    let out = d.run(true, &["-b", "-c", "cat grid_i32.bin | wc -c"]);
    assert_eq!(stdout(&out).trim(), (4u32 << 20).to_string());
}

// ── S-H2: an end marker after the stated size ────────────────────────────

/// A first stream with an end marker, its size stated or not, then the key
/// in a second stream: `xz`, 7-Zip and Python's `lzma` read the marker after
/// the stated size and go on to the second stream, so the key is judged
/// (round 109's `ks_eos_then_key.lzma` was printed).
#[test]
fn sh2_a_stream_after_an_end_marker_is_judged() {
    let d = Dirs::new("eos");
    let key = unhex(EC_SEC1_TEST_KEY_HEX);
    let first = b"a short first stream\n";
    for (i, size) in [true, false].into_iter().enumerate() {
        let mut blob = alone(first, size, true);
        blob.extend(alone(&key, true, false));
        let name = format!("ks{i}.lzma");
        let p = d.write(&name, &blob);
        assert_eq!(
            protected_content(&p),
            Some(ProtectedContent::PrivateKey),
            "{name}"
        );
    }
    // Three streams, the key last, the middle one with its size stated and a
    // marker.
    let mut blob = alone(first, true, true);
    blob.extend(alone(first, true, true));
    blob.extend(alone(&key, false, true));
    d.write("ks3.lzma", &blob);
    assert_refused_everywhere(&d, "ks0.lzma");
    assert_refused_everywhere(&d, "ks3.lzma");
    // The same streams with no key are read.
    let mut plain = alone(first, true, true);
    plain.extend(alone(first, false, true));
    let p = d.write("plain.lzma", &plain);
    assert_eq!(protected_content(&p), None);
}

// ── S-H3: a DER key longer than 64 KiB ───────────────────────────────────

/// A PKCS#8 key carrying a 70,000-byte attribute is judged whole, as a file,
/// inside text and as base64; a structure of that size that is no key is
/// read.
#[test]
fn sh3_a_der_key_over_64_kib_is_refused() {
    let d = Dirs::new("der");
    let key = key_with_attr(70_000, 0x41);
    assert!(key.len() > 64 * 1024);
    let p = d.write("big.der", &key);
    assert_eq!(protected_content(&p), Some(ProtectedContent::PrivateKey));
    assert_refused_everywhere(&d, "big.der");
    // Behind other bytes (a blob in a database page).
    let mut embedded = b"some header text before the blob\n".repeat(4);
    embedded.extend_from_slice(&key);
    embedded.extend_from_slice(b"\ntrailer\n");
    let p = d.write("embedded.bin", &embedded);
    assert_eq!(protected_content(&p), Some(ProtectedContent::PrivateKey));
    // As one base64 line.
    use base64::Engine as _;
    let text = format!(
        "KEY={}\n",
        base64::engine::general_purpose::STANDARD.encode(&key)
    );
    let p = d.write("key.env", text.as_bytes());
    assert_eq!(protected_content(&p), Some(ProtectedContent::PrivateKey));
    // A SEQUENCE of that size that is no key: a list of OCTET STRINGs.
    let notkey = tlv(
        0x30,
        &[tlv(0x04, &[0x41; 40_000]), tlv(0x04, &[0x42; 40_000])].concat(),
    );
    let p = d.write("notkey.der", &notkey);
    assert_eq!(protected_content(&p), None);
    let out = d.run(true, &["-b", "-c", "cat notkey.der > /dev/null"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A key larger than the 16 MiB read to judge it whole is judged by the
/// elements that open it.
#[test]
fn sh3_a_key_past_the_read_cap_is_refused_by_its_opening() {
    let d = Dirs::new("huge");
    let key = key_with_attr(17 << 20, 0);
    let p = d.write("huge.der", &key);
    assert_eq!(protected_content(&p), Some(ProtectedContent::PrivateKey));
    drop(key);
    // A certificate-shaped SEQUENCE of that size is not.
    let notkey = tlv(0x30, &tlv(0x30, &vec![0u8; 17 << 20]));
    let p = d.write("huge_notkey.der", &notkey);
    assert_eq!(protected_content(&p), None);
}

// ── S-H4: formats opened by their content ────────────────────────────────

/// `.lzma86` (a filter byte before an LZMA_Alone stream), LZMA-compressed
/// Flash (`ZWS`) and zlib-compressed Flash (`CWS`) are decoded and judged as
/// 7-Zip extracts them.
#[test]
fn sh4_lzma86_and_flash_are_decoded() {
    let d = Dirs::new("swf");
    let key = unhex(EC_SEC1_TEST_KEY_HEX);
    let mut l86 = vec![0u8];
    l86.extend(alone(&key, true, false));
    d.write("k.lzma86", &l86);
    // ZWS: the signature, a version, the uncompressed length (with the
    // 8-byte header), the packed length, the 5 LZMA properties, raw LZMA.
    let zws = |body: &[u8]| {
        let raw = raw_lzma(body, true);
        let mut out = b"ZWS\x0d".to_vec();
        out.extend(((body.len() + 8) as u32).to_le_bytes());
        out.extend((raw.len() as u32).to_le_bytes());
        out.push(0x5d);
        out.extend((1u32 << 16).to_le_bytes());
        out.extend(raw);
        out
    };
    let cws = |body: &[u8]| {
        use std::io::Write as _;
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(body).unwrap();
        let mut out = b"CWS\x0a".to_vec();
        out.extend(((body.len() + 8) as u32).to_le_bytes());
        out.extend(z.finish().unwrap());
        out
    };
    d.write("k.swf", &zws(&key));
    d.write("kc.swf", &cws(&key));
    for name in ["k.lzma86", "k.swf", "kc.swf"] {
        let p = d.ws.join(name).to_string_lossy().into_owned();
        assert_eq!(
            protected_content(&p),
            Some(ProtectedContent::PrivateKey),
            "{name}"
        );
    }
    assert_refused_everywhere(&d, "k.swf");
    assert_refused_everywhere(&d, "kc.swf");
    assert_refused_everywhere(&d, "k.lzma86");
    // A Flash movie with no key is read.
    let movie = b"\x00\x00\x00\x40 a small flash body with tags and no key ".repeat(20);
    for (name, bytes) in [("m.swf", zws(&movie)), ("mc.swf", cws(&movie))] {
        let p = d.write(name, &bytes);
        assert_eq!(protected_content(&p), None, "{name}");
    }
}

/// A Compound File (OLE2) is read stream by stream: a key whose bytes lie in
/// two sectors kept out of order is found, and a file with no key is read.
#[test]
fn sh4_a_compound_file_is_read_by_its_streams() {
    let d = Dirs::new("cfb");
    let key = unhex(EC_SEC1_TEST_KEY_HEX);
    let mut stream = vec![b'.'; 4096];
    stream[500..500 + key.len()].copy_from_slice(&key);
    let p = d.write("k.doc", &cfb(&stream));
    assert_eq!(protected_content(&p), Some(ProtectedContent::PrivateKey));
    assert_refused_everywhere(&d, "k.doc");
    let p = d.write("plain.doc", &cfb(&vec![b'.'; 4096]));
    assert_eq!(protected_content(&p), None);
}

/// A version 3 Compound File of one stream of 4096 bytes or more, its
/// sectors chained in reverse order: sector 0 is the allocation table,
/// sector 1 the directory, the stream's sectors follow.
fn cfb(stream: &[u8]) -> Vec<u8> {
    const END: u32 = 0xffff_fffe;
    const FREE: u32 = 0xffff_ffff;
    let n = stream.len().div_ceil(512);
    assert!(n + 2 <= 128);
    let mut header = vec![0u8; 512];
    header[..8].copy_from_slice(&[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]);
    header[24..26].copy_from_slice(&0x3eu16.to_le_bytes());
    header[26..28].copy_from_slice(&3u16.to_le_bytes());
    header[28..30].copy_from_slice(&0xfffeu16.to_le_bytes());
    header[30..32].copy_from_slice(&9u16.to_le_bytes());
    header[32..34].copy_from_slice(&6u16.to_le_bytes());
    header[44..48].copy_from_slice(&1u32.to_le_bytes()); // FAT sectors
    header[48..52].copy_from_slice(&1u32.to_le_bytes()); // directory
    header[56..60].copy_from_slice(&4096u32.to_le_bytes());
    header[60..64].copy_from_slice(&END.to_le_bytes()); // no mini FAT
    header[68..72].copy_from_slice(&END.to_le_bytes()); // no DIFAT
    for i in 0..109 {
        let v = if i == 0 { 0u32 } else { FREE };
        header[76 + 4 * i..80 + 4 * i].copy_from_slice(&v.to_le_bytes());
    }
    // The stream's sectors are 2..2+n; its chain runs from the last back.
    let chain: Vec<u32> = (0..n as u32).rev().map(|i| i + 2).collect();
    let mut fat = vec![FREE; 128];
    fat[0] = 0xffff_fffd; // the FAT's own sector
    fat[1] = END;
    for w in chain.windows(2) {
        fat[w[0] as usize] = w[1];
    }
    fat[*chain.last().unwrap() as usize] = END;
    let mut dir = vec![0u8; 512];
    let entry = |dir: &mut [u8], i: usize, name: &str, kind: u8, start: u32, size: u32| {
        let e = &mut dir[i * 128..i * 128 + 128];
        let utf16: Vec<u8> = name
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect();
        e[..utf16.len()].copy_from_slice(&utf16);
        e[64..66].copy_from_slice(&(utf16.len() as u16).to_le_bytes());
        e[66] = kind;
        e[68..72].copy_from_slice(&FREE.to_le_bytes());
        e[72..76].copy_from_slice(&FREE.to_le_bytes());
        e[76..80].copy_from_slice(&FREE.to_le_bytes());
        e[116..120].copy_from_slice(&start.to_le_bytes());
        e[120..124].copy_from_slice(&size.to_le_bytes());
    };
    entry(&mut dir, 0, "Root Entry", 5, END, 0);
    entry(&mut dir, 1, "Data", 2, chain[0], stream.len() as u32);
    dir[76..80].copy_from_slice(&1u32.to_le_bytes()); // the root's child
    let mut sectors = vec![vec![0u8; 512]; n];
    for (k, &id) in chain.iter().enumerate() {
        let part = &stream[k * 512..((k + 1) * 512).min(stream.len())];
        sectors[id as usize - 2][..part.len()].copy_from_slice(part);
    }
    let mut out = header;
    out.extend(fat.iter().flat_map(|v| v.to_le_bytes()));
    out.extend(dir);
    for s in sectors {
        out.extend(s);
    }
    out
}

/// Each format 7-Zip or libarchive opens by content that this shell cannot
/// read is refused in agent mode when its header is that format's, and a
/// text that opens with the same letters is read.
#[test]
fn sh4_opaque_formats_are_named_by_structure() {
    let d = Dirs::new("opaque");
    let put = |b: &mut Vec<u8>, at: usize, v: &[u8]| {
        if b.len() < at + v.len() {
            b.resize(at + v.len(), 0);
        }
        b[at..at + v.len()].copy_from_slice(v);
    };
    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    let mut b = Vec::new();
    put(&mut b, 0, b"ITSF");
    put(&mut b, 4, &3u32.to_le_bytes());
    put(&mut b, 8, &0x60u32.to_le_bytes());
    put(&mut b, 12, &1u32.to_le_bytes());
    put(&mut b, 200, &[0]);
    cases.push(("x.chm", b));
    let mut b = Vec::new();
    put(&mut b, 0, b"QFI\xfb");
    put(&mut b, 4, &3u32.to_be_bytes());
    put(&mut b, 200, &[0]);
    cases.push(("x.qcow2", b));
    let mut b = Vec::new();
    put(&mut b, 0, b"KDMV");
    put(&mut b, 4, &1u32.to_le_bytes());
    put(&mut b, 600, &[0]);
    cases.push(("x.vmdk", b));
    let mut b = Vec::new();
    put(&mut b, 0, &[0x45, 0x3d, 0xcd, 0x28]);
    put(&mut b, 16, b"Compressed ROMFS");
    put(&mut b, 200, &[0]);
    cases.push(("x.cramfs", b));
    let mut b = Vec::new();
    put(&mut b, 0, b"conectix");
    put(&mut b, 60, &3u32.to_be_bytes());
    put(&mut b, 600, &[0]);
    cases.push(("x.vhd", b));
    let mut b = Vec::new();
    put(&mut b, 3, b"NTFS    ");
    put(&mut b, 11, &512u16.to_le_bytes());
    put(&mut b, 510, &[0x55, 0xaa]);
    cases.push(("x.img", b));
    // An installer: a program, then NSIS data at a 512-byte boundary.
    let mut b = b"MZ".to_vec();
    put(&mut b, 1024, &1u32.to_le_bytes());
    put(&mut b, 1028, &[0xef, 0xbe, 0xad, 0xde]);
    put(&mut b, 1032, b"NullsoftInst");
    put(&mut b, 1048, &100u32.to_le_bytes());
    put(&mut b, 1052, &100u32.to_le_bytes());
    put(&mut b, 1300, &[0]);
    cases.push(("setup.exe", b));
    // An Apple disk image's trailer.
    let mut b = vec![0u8; 2048];
    put(&mut b, 2048 - 512, b"koly");
    put(&mut b, 2048 - 508, &[0, 0, 0, 4, 0, 0, 2, 0]);
    cases.push(("x.dmg", b));
    for (name, bytes) in &cases {
        let p = d.write(name, bytes);
        assert_eq!(
            protected_content(&p),
            Some(ProtectedContent::OpaqueCompressed),
            "{name}"
        );
    }
    assert_refused_everywhere(&d, "x.chm");
    // Text with the same first letters.
    for (name, text) in [
        (
            "itsf.txt",
            "ITSF is the name of a format; this is a note about it.\n",
        ),
        ("qfi.txt", "QFI notes\n"),
        (
            "kdmv.txt",
            "KDMV version notes and nothing else of the kind\n",
        ),
        (
            "conectix.txt",
            "conectix was the company that made Virtual PC.\n",
        ),
        ("mz.txt", "MZ is how a program starts; this is prose.\n"),
        ("koly.txt", "koly\n"),
    ] {
        let p = d.write(name, text.repeat(40).as_bytes());
        assert_eq!(protected_content(&p), None, "{name}");
        let out = d.run(true, &["-b", "-c", &format!("cat {name} > /dev/null")]);
        assert!(out.status.success(), "{name}");
    }
}

/// An archive the shell cannot decode inside a program (a self-extractor's
/// 7z archive in its resources) is refused when its header's checksum holds;
/// a program that only holds the signature bytes is read.
#[test]
fn sh4_an_archive_inside_a_program_is_found_by_its_header() {
    let d = Dirs::new("sfx");
    let mut start = vec![0u8; 20];
    start[0..8].copy_from_slice(&1234u64.to_le_bytes());
    start[8..16].copy_from_slice(&40u64.to_le_bytes());
    let mut crc = flate2::Crc::new();
    crc.update(&start);
    let mut sevenz = vec![0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c, 0, 4];
    sevenz.extend(crc.sum().to_le_bytes());
    sevenz.extend(&start);
    let mut program = b"MZ".to_vec();
    program.resize(70_000, 0x90);
    let mut sfx = program.clone();
    sfx.extend(&sevenz);
    sfx.extend(vec![0x41; 5000]);
    let p = d.write("setup.exe", &sfx);
    assert_eq!(
        protected_content(&p),
        Some(ProtectedContent::OpaqueCompressed)
    );
    // The signature with no valid header after it (a constant in 7z.dll).
    let mut lib = program;
    lib.extend(&sevenz[..8]);
    lib.extend(vec![0x41; 5000]);
    let p = d.write("lib.dll", &lib);
    assert_eq!(protected_content(&p), None);
}

/// Uuencoded and Intel HEX text of a key are decoded and judged, as
/// `uudecode`, libarchive and 7-Zip decode them; other text in either form
/// is read.
#[test]
fn sh4_uuencoded_and_intel_hex_keys_are_refused() {
    let d = Dirs::new("uu");
    let uu = |data: &[u8]| {
        let mut out = String::from("begin 644 k.der\n");
        for line in data.chunks(45) {
            out.push((32 + line.len() as u8) as char);
            for g in line.chunks(3) {
                let mut b = [0u8; 3];
                b[..g.len()].copy_from_slice(g);
                let w = u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]);
                for k in (0..4).rev() {
                    let v = ((w >> (6 * k)) & 63) as u8;
                    out.push(if v == 0 { '`' } else { (32 + v) as char });
                }
            }
            out.push('\n');
        }
        out.push_str("`\nend\n");
        out
    };
    let ihex = |data: &[u8]| {
        let mut out = String::new();
        for (i, line) in data.chunks(16).enumerate() {
            let addr = (i * 16) as u16;
            let mut rec = vec![line.len() as u8, (addr >> 8) as u8, addr as u8, 0];
            rec.extend_from_slice(line);
            let sum = rec.iter().fold(0u8, |a, &b| a.wrapping_add(b));
            rec.push(sum.wrapping_neg());
            out.push(':');
            for b in rec {
                out.push_str(&format!("{b:02X}"));
            }
            out.push('\n');
        }
        out.push_str(":00000001FF\n");
        out
    };
    let key = unhex(EC_SEC1_TEST_KEY_HEX);
    d.write("k.uu", uu(&key).as_bytes());
    d.write("k.hex", ihex(&key).as_bytes());
    for name in ["k.uu", "k.hex"] {
        let p = d.ws.join(name).to_string_lossy().into_owned();
        assert_eq!(
            protected_content(&p),
            Some(ProtectedContent::PrivateKey),
            "{name}"
        );
    }
    assert_refused_everywhere(&d, "k.uu");
    let text = b"an ordinary firmware image of no interest at all\n".repeat(8);
    for (name, body) in [("f.uu", uu(&text)), ("f.hex", ihex(&text))] {
        let p = d.write(name, body.as_bytes());
        assert_eq!(protected_content(&p), None, "{name}");
    }
}
