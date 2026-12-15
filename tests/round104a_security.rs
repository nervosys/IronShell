//! Round 104a security regression tests for the Round 103 findings assigned
//! to this fixer: S-H1 (an LZMA_Alone `.lzma` key passed every gate, and the
//! audit of every compression format without a fixed magic), the CI failure
//! of round 84a's high9 (a member the shell cannot decode was
//! `E_BUDGET_EXCEEDED`, a file `E_POLICY_DENY`), D-M2 and D-L1, D-L2, D-L3,
//! D-L6 (credential forms by declaration and by position, and the type-only
//! declarations that were hidden), D-M3 (`.deb` and cpio: a hint that named
//! extractors that could not open them, and `tar_extract` now reads both),
//! and the LOWs S-L4 (steering names), S-L7 and D-L4 (scan speed) and D-L5.
//!
//! Each class is proved by a generated matrix: every opaque or decodable
//! format at the top level, without an extension and in every container is
//! refused by the one judgement every gate goes through
//! (`protected_content`), every builder and reader agrees with it, and the
//! ordinary files of the same shapes are read.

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
/// made for these tests (the test key of rounds 100a and 102a). It is a test
/// key and is used for nothing else.
const EC_SEC1_TEST_KEY_HEX: &str = concat!(
    "30770201010420ceb16e96f85274a023428003a2ba993b214dba7795e92acb08",
    "5137aa75e555faa00a06082a8648ce3d030107a14403420004602d6614a8ed24",
    "ce4afdcccb929af05d9c3a3ca03b56872768a1a62b302378932fb09566e88c7b",
    "9e5e04154a05c85c42135452f109107d589efd099042eabc58"
);

/// The test key above as LZMA_Alone (`.lzma`), as Python's
/// `lzma.compress(der, format=lzma.FORMAT_ALONE)` writes it: a test fixture.
const LZMA_ALONE_TEST_KEY_HEX: &str = concat!(
    "5d00008000ffffffffffffffff00181dbc401cfb1e0d7b95a87c1423bf6ef57e",
    "37f2ed878f1831d10fcec2a31f5a9948639a590aacbfe1361220d987a1c3a1fb",
    "eb8e49a8f068484ee6cf6aae88aaea9b3377f76aebbb327195e873168cbdece0",
    "d54a108e825763ec6d4c43828fd76a60b7d4c86a76015ad565bfb91def539578",
    "0d65f572456cf286aedcb47836b5b33208eb0fffff1ac40000"
);

/// The fake secret the redaction tests hide, written split so that no scanner
/// reads it as a credential. It is no credential of any kind.
const SECRET: &str = concat!("Zk3p9Qw2", "Lm8Rt5Yx");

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
        let root = std::env::temp_dir().join(format!("ish-r104a-{tag}-{id}"));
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

    fn cmd_agent(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ish"));
        cmd.args(["--timeout", "60"]).args(args);
        self.base(&mut cmd);
        cmd.env("IRONSHELL_MODE", "agent")
            .env("IRONSHELL_WORKSPACE", &self.ws);
        cmd
    }

    /// The error code, message and hint of an agent run under
    /// `--deterministic` (`ok` when it succeeded).
    fn agent_error(&self, code: &str) -> (String, String, String) {
        let out = self
            .cmd_agent(&["--deterministic", "-c", code])
            .output()
            .expect("run ish");
        error_of(&out)
    }

    fn agent_b(&self, script: &str) -> Output {
        self.cmd_agent(&["-b", "-c", script])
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

fn error_of(out: &Output) -> (String, String, String) {
    if out.status.success() {
        return ("ok".to_string(), String::new(), String::new());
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
        v["error"]["hint"].as_str().unwrap_or("").to_string(),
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

fn write(dir: &Path, name: &str, bytes: &[u8]) -> String {
    let p = dir.join(name);
    std::fs::write(&p, bytes).unwrap();
    p.to_string_lossy().into_owned()
}

// ── Container builders ───────────────────────────────────────────────────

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

fn zip_of(name: &str, data: &[u8], deflate: bool) -> Vec<u8> {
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

fn gzip_of(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn zlib_of(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn raw_deflate_of(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

/// A cpio `newc` archive of `members` (name, data, mode).
fn cpio_newc(members: &[(&str, &[u8], u32)]) -> Vec<u8> {
    fn entry(out: &mut Vec<u8>, name: &str, data: &[u8], mode: u32) {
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
            name.len() as u32 + 1,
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
    for (name, data, mode) in members {
        entry(&mut out, name, data, *mode);
    }
    entry(&mut out, "TRAILER!!!", &[], 0);
    out
}

/// A cpio `odc` archive of `members` (name, data, mode).
fn cpio_odc(members: &[(&str, &[u8], u32)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut entry = |name: &str, data: &[u8], mode: u32| {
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
    };
    for (name, data, mode) in members {
        entry(name, data, *mode);
    }
    entry("TRAILER!!!", &[], 0);
    out
}

/// An `ar` archive of `members`, names written as GNU `ar` writes a short
/// name (`name/`), as BSD writes a long one (`#1/len`), or through GNU's
/// name table (`//`).
fn ar_of(members: &[(&str, &[u8])], style: &str) -> Vec<u8> {
    let mut out = b"!<arch>\n".to_vec();
    let header = |out: &mut Vec<u8>, name: &str, size: usize| {
        out.extend_from_slice(
            format!(
                "{name:<16}{:<12}{:<6}{:<6}{:<8}{size:<10}`\n",
                0, 0, 0, 100644
            )
            .as_bytes(),
        );
    };
    let pad = |out: &mut Vec<u8>| {
        if out.len() % 2 == 1 {
            out.push(b'\n');
        }
    };
    if style == "gnu-table" {
        let mut table = Vec::new();
        for (name, _) in members {
            table.extend_from_slice(format!("{name}/\n").as_bytes());
        }
        header(&mut out, "//", table.len());
        out.extend_from_slice(&table);
        pad(&mut out);
    }
    let mut table_at = 0usize;
    for (name, data) in members {
        match style {
            "bsd" => {
                header(
                    &mut out,
                    &format!("#1/{}", name.len()),
                    name.len() + data.len(),
                );
                out.extend_from_slice(name.as_bytes());
                out.extend_from_slice(data);
            }
            "gnu-table" => {
                header(&mut out, &format!("/{table_at}"), data.len());
                table_at += name.len() + 2;
                out.extend_from_slice(data);
            }
            _ => {
                header(&mut out, &format!("{name}/"), data.len());
                out.extend_from_slice(data);
            }
        }
        pad(&mut out);
    }
    out
}

// ── S-H1: the formats, and the containers they are wrapped in ─────────────

/// Every compression and archive format the shell cannot decode, each with
/// the header its own decoder requires and an extension, and with a body
/// that is no key (a format that is not recognised would be read, so a raw
/// key here would prove nothing). Round 106a: LZMA_Alone is decoded, so the
/// `.lzma` test key is in [`decodable_forms`]; lzip, LZFSE, SquashFS and XAR
/// carry the header fields their readers require (four bytes are no longer
/// enough).
fn opaque_formats() -> Vec<(&'static str, &'static str, Vec<u8>)> {
    let with = |head: &[u8], seed: u32| {
        let mut v = head.to_vec();
        v.extend(filler(240, seed));
        v
    };
    // A SquashFS 4 superblock: block size 128 KiB and its log, zlib, bytes
    // used within the file.
    let mut squashfs = with(b"hsqs", 21);
    squashfs[12..16].copy_from_slice(&(128u32 << 10).to_le_bytes());
    squashfs[20..22].copy_from_slice(&1u16.to_le_bytes());
    squashfs[22..24].copy_from_slice(&17u16.to_le_bytes());
    squashfs[28..30].copy_from_slice(&4u16.to_le_bytes());
    squashfs[30..32].copy_from_slice(&0u16.to_le_bytes());
    squashfs[40..48].copy_from_slice(&200u64.to_le_bytes());
    // An LZFSE `bvx2` block: 100 literals in 50 bytes, 10 matches in 40,
    // a header of 64 bytes.
    let mut lzfse = with(b"bvx2", 18);
    lzfse[4..8].copy_from_slice(&1000u32.to_le_bytes());
    let v0: u64 = 100 | (50 << 20) | (10 << 40);
    lzfse[8..16].copy_from_slice(&v0.to_le_bytes());
    let v1: u64 = 40 << 40;
    lzfse[16..24].copy_from_slice(&v1.to_le_bytes());
    lzfse[24..32].copy_from_slice(&64u64.to_le_bytes());
    // A XAR header: 28 bytes, version 1, a table of contents of 100 bytes,
    // SHA-1 checksums.
    let mut xar = with(b"xar!", 22);
    xar[4..6].copy_from_slice(&28u16.to_be_bytes());
    xar[6..8].copy_from_slice(&1u16.to_be_bytes());
    xar[8..16].copy_from_slice(&100u64.to_be_bytes());
    xar[16..24].copy_from_slice(&120u64.to_be_bytes());
    xar[24..28].copy_from_slice(&1u32.to_be_bytes());
    vec![
        ("xz", "xz", with(b"\xfd7zXZ\x00", 1)),
        ("bzip2", "bz2", with(b"BZh91AY&SY", 2)),
        ("zstd", "zst", with(&[0x28, 0xb5, 0x2f, 0xfd], 3)),
        (
            "zstd-skippable",
            "zst",
            with(&[0x50, 0x2a, 0x4d, 0x18, 4, 0, 0, 0], 4),
        ),
        ("7z", "7z", with(&[0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c], 5)),
        ("lz4", "lz4", with(&[0x04, 0x22, 0x4d, 0x18], 6)),
        ("lz4-legacy", "lz4", with(&[0x02, 0x21, 0x4c, 0x18], 7)),
        ("rar", "rar", with(b"Rar!\x1a\x07\x01\x00", 8)),
        ("lzip", "lz", with(b"LZIP\x01\x14", 9)),
        ("lzop", "lzo", with(b"\x89LZO\x00\r\n\x1a\n", 10)),
        ("compress", "Z", with(&[0x1f, 0x9d, 0x90], 11)),
        ("pack", "z", with(&[0x1f, 0x1e], 12)),
        ("gzip-old", "z", with(&[0x1f, 0x9e], 13)),
        ("lzh", "z", with(&[0x1f, 0xa0], 14)),
        ("szdd", "ex_", with(b"SZDD\x88\xf0\x27\x33A\x00", 15)),
        ("kwaj", "ex_", with(b"KWAJ\x88\xf0\x27\xd1", 16)),
        ("snappy", "sz", with(b"\xff\x06\x00\x00sNaPpY", 17)),
        ("lzfse", "lzfse", lzfse),
        ("cab", "cab", with(b"MSCF\x00\x00\x00\x00", 19)),
        ("wim", "wim", with(b"MSWIM\x00\x00\x00", 20)),
        ("squashfs", "sqfs", squashfs),
        ("xar", "xar", xar),
        ("arj", "arj", with(&[0x60, 0xea, 0x22, 0x00, 0x1e], 23)),
        ("lha", "lzh", {
            let mut v = with(b"\x22\x1f-lh5-", 24);
            v[20] = 1;
            v
        }),
        ("rpm", "rpm", with(&[0xed, 0xab, 0xee, 0xdb, 3, 0], 25)),
    ]
}

/// The key in the forms the shell decodes and judges: a zlib stream and a
/// raw deflate stream of its PEM text (compressed, so its bytes are not
/// there to find), and a gzip stream of it. Round 106a: also LZMA_Alone, as
/// `xz --format=lzma`, the LZMA SDK (its size and a 64 KiB dictionary) and
/// `-6e` (a 12 MiB dictionary) write it, decoded and judged.
fn decodable_forms() -> Vec<(&'static str, &'static str, Vec<u8>)> {
    let pem = key_pem();
    let lzma = unhex(LZMA_ALONE_TEST_KEY_HEX);
    let mut lzma_sdk = lzma.clone();
    lzma_sdk[1..5].copy_from_slice(&65536u32.to_le_bytes());
    lzma_sdk[5..13].copy_from_slice(&(key_der().len() as u64).to_le_bytes());
    let mut lzma_3 = lzma.clone();
    lzma_3[1..5].copy_from_slice(&(3u32 << 22).to_le_bytes());
    vec![
        ("lzma", "lzma", lzma),
        ("lzma-sdk", "lzma", lzma_sdk),
        ("lzma-3x2n", "lzma", lzma_3),
        ("zlib", "zz", zlib_of(&pem)),
        ("raw-deflate", "deflate", raw_deflate_of(&pem)),
        ("gzip", "gz", gzip_of(&pem)),
        ("zlib-of-tar", "zz", zlib_of(&tar_of("k.pem", &pem))),
    ]
}

/// The places a member stands: the file itself (with its extension and
/// without one) and every container.
fn wrappers(member: &[u8], ext: &str) -> Vec<(String, Vec<u8>)> {
    vec![
        (format!("top.{ext}"), member.to_vec()),
        ("noext".into(), member.to_vec()),
        ("in.tar".into(), tar_of(&format!("m.{ext}"), member)),
        (
            "in-stored.zip".into(),
            zip_of(&format!("m.{ext}"), member, false),
        ),
        (
            "in-deflate.zip".into(),
            zip_of(&format!("m.{ext}"), member, true),
        ),
        ("in.gz".into(), gzip_of(member)),
        (
            "in.tgz".into(),
            gzip_of(&tar_of(&format!("m.{ext}"), member)),
        ),
        (
            "in.ar".into(),
            ar_of(&[(&format!("m.{ext}"), member)], "gnu"),
        ),
        (
            "in.cpio".into(),
            cpio_newc(&[(&format!("m.{ext}"), member, 0o100644)]),
        ),
    ]
}

/// Every opaque format in every place is refused with `E_POLICY_DENY` by the
/// one judgement every gate makes: `OpaqueCompressed` at the top level,
/// `OpaqueMember` in a container (round 104a: it was `UnjudgedContainer`,
/// `E_BUDGET_EXCEEDED`), and every decodable form of the key is a key.
#[test]
fn sh1_every_format_in_every_place_is_refused() {
    let d = Dirs::new("matrix");
    let mut wrong = Vec::new();
    let mut n = 0usize;
    for (name, ext, bytes) in opaque_formats() {
        for (place, wrapped) in wrappers(&bytes, ext) {
            n += 1;
            let p = write(&d.ws, &format!("{name}.{place}"), &wrapped);
            let want = if place.starts_with("top") || place == "noext" {
                ProtectedContent::OpaqueCompressed
            } else {
                ProtectedContent::OpaqueMember
            };
            let got = protected_content(&p);
            if got != Some(want) || want.code_name() != "E_POLICY_DENY" {
                wrong.push(format!("{name} {place}: {got:?}"));
            }
        }
    }
    for (name, ext, bytes) in decodable_forms() {
        for (place, wrapped) in wrappers(&bytes, ext) {
            n += 1;
            let p = write(&d.ws, &format!("{name}.{place}"), &wrapped);
            let got = protected_content(&p);
            if got != Some(ProtectedContent::PrivateKey) {
                wrong.push(format!("{name} {place}: {got:?}"));
            }
        }
    }
    assert!(n >= 280, "{n} cases");
    assert!(wrong.is_empty(), "{} wrong: {wrong:#?}", wrong.len());
}

/// What only resembles a format is read: random bytes (also with the LZMA
/// properties byte and a zero 14th byte but no dictionary an encoder writes),
/// text that opens like a zlib header or an LHA tag, and the ordinary
/// contents of zlib, raw deflate and every container.
#[test]
fn sh1_ordinary_files_of_the_same_shapes_are_read() {
    let d = Dirs::new("ordinary");
    let mut refused = Vec::new();
    let mut n = 0usize;
    for seed in 0..400u32 {
        n += 1;
        let mut bytes = filler(200 + (seed as usize % 41) * 53, seed + 5000);
        if seed % 2 == 0 {
            // An LZMA-like start with a dictionary no encoder writes.
            bytes[0] = 0x5d;
            bytes[1..5].copy_from_slice(&(4097 + seed * 7).to_le_bytes());
            bytes[13] = 0;
        }
        let p = write(&d.ws, &format!("plain-{seed}.bin"), &bytes);
        if let Some(k) = protected_content(&p) {
            refused.push(format!("plain-{seed}: {k:?}"));
        }
    }
    let texts: Vec<(&str, Vec<u8>)> = vec![
        (
            "zlib-looking-text",
            b"x^ is how the note starts\nand goes on\n".to_vec(),
        ),
        (
            "lha-looking-text",
            b"a -lh5- is a word here, not a tag\n".to_vec(),
        ),
        ("json", br#"{"name": "app", "version": "1.2.3"}"#.to_vec()),
        ("log", "GET /index.html 200\n".repeat(300).into_bytes()),
        ("zeros", vec![0u8; 4096]),
    ];
    let mut members: Vec<(String, Vec<u8>)> = Vec::new();
    for (name, t) in &texts {
        members.push((name.to_string(), t.clone()));
        members.push((format!("{name}-zlib"), zlib_of(t)));
        members.push((format!("{name}-deflate"), raw_deflate_of(t)));
    }
    for (name, m) in members {
        for (place, wrapped) in wrappers(&m, "bin") {
            n += 1;
            let p = write(&d.ws, &format!("{name}.{place}"), &wrapped);
            if let Some(k) = protected_content(&p) {
                refused.push(format!("{name} {place}: {k:?}"));
            }
        }
    }
    assert!(n >= 500, "{n} cases");
    assert!(refused.is_empty(), "ordinary files refused: {refused:#?}");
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

const API_TOKEN: &str = "r104a-matrix-token";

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

/// The error code and message of `/api/v1/eval` of `code` (`ok` when it
/// succeeded).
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
        "{} | {}",
        v["error"]["code"].as_str().unwrap_or("?"),
        v["error"]["message"].as_str().unwrap_or("")
    )
}

/// Every reader and builder agrees with the judgement (a differential over
/// the matrix): `cat`, `file.copy`, `tar_create`, `zip_create` and
/// `gzip_compress` through the agent API refuse every format in every place
/// with `E_POLICY_DENY` and write nothing, and a sample through `ish -b cat`
/// and `--explain` agrees.
#[test]
fn sh1_every_reader_and_builder_agrees_with_the_judgement() {
    let d = Dirs::new("ops");
    let mut jobs: Vec<(String, Vec<u8>)> = Vec::new();
    for (name, ext, bytes) in opaque_formats().into_iter().chain(decodable_forms()) {
        for (place, wrapped) in wrappers(&bytes, ext) {
            jobs.push((format!("{name}.{place}"), wrapped));
        }
    }
    const OPS: [&str; 5] = [
        r#"cat(F) | len"#,
        r#"file.copy(F, "O.out")"#,
        r#"tar_create("O.tar", [F])"#,
        r#"zip_create("O.zip", [F])"#,
        r#"gzip_compress(F)"#,
    ];
    for (name, bytes) in &jobs {
        write(&d.ws, name, bytes);
    }
    let srv = api_server(&d);
    let port = srv.port;
    let jobs = Arc::new(jobs);
    let next = Arc::new(AtomicUsize::new(0));
    let bad = Arc::new(Mutex::new(Vec::<String>::new()));
    let workers: Vec<_> = (0..4)
        .map(|_| {
            let (jobs, next, bad, ws) = (jobs.clone(), next.clone(), bad.clone(), d.ws.clone());
            std::thread::spawn(move || loop {
                let i = next.fetch_add(1, Ordering::SeqCst);
                let Some((name, _)) = jobs.get(i) else {
                    break;
                };
                // Every operation in a release build; one in turn in debug.
                let ops: Vec<&str> = if cfg!(debug_assertions) {
                    vec![OPS[i % OPS.len()]]
                } else {
                    OPS.to_vec()
                };
                for (k, op) in ops.into_iter().enumerate() {
                    let out = format!("o{i}-{k}");
                    let code = op.replace('O', &out).replace('F', &lit(name));
                    let answer = api_answer(port, &code);
                    let outputs = [
                        format!("{out}.out"),
                        format!("{out}.tar"),
                        format!("{out}.zip"),
                        format!("{name}.gz"),
                    ];
                    let wrote = outputs.iter().any(|o| ws.join(o).exists());
                    if !answer.starts_with("E_POLICY_DENY |") || wrote {
                        bad.lock()
                            .unwrap()
                            .push(format!("{code}: {answer} (wrote output: {wrote})"));
                    }
                }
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
    for (i, (name, _)) in jobs.iter().enumerate() {
        if !sampled(i, 23) || i % 4 != 0 {
            continue;
        }
        let out = d.agent_b(&format!("cat '{name}' | wc -c"));
        assert!(
            combined(&out).contains("E_POLICY_DENY"),
            "ish -b cat {name}: {}",
            combined(&out)
        );
        assert_eq!(
            d.explain(&format!("cat({})", lit(name)), false),
            "deny",
            "{name}"
        );
        assert_eq!(
            d.explain(&format!("cat '{name}'"), true),
            "deny",
            "{name} -b"
        );
    }
}

// ── CI (round 84a high9): an undecodable member is E_POLICY_DENY ──────────

/// A member the shell cannot decode is `E_POLICY_DENY` with the opaque wording,
/// naming the container's kind and only a route that works for it; a
/// container past the scan's bounds stays `E_BUDGET_EXCEEDED`.
#[test]
fn ci_an_undecodable_member_is_policy_deny_and_names_its_container() {
    let d = Dirs::new("ci");
    let xz = b"\xfd7zXZ\x00fakexzpayload".to_vec();
    write(&d.ws, "nested_xz.tar", &tar_of("inner.xz", &xz));
    write(&d.ws, "nested_xz.zip", &zip_of("inner.xz", &xz, true));
    write(
        &d.ws,
        "pkg.deb",
        &ar_of(&[("debian-binary", b"2.0\n"), ("data.tar.xz", &xz)], "gnu"),
    );
    write(
        &d.ws,
        "initrd.cpio",
        &cpio_newc(&[("lib/m.ko.xz", &xz, 0o100644)]),
    );
    for (file, kind, route, not_route) in [
        (
            "nested_xz.tar",
            "a tar archive",
            "tar_extract",
            "zip_extract",
        ),
        (
            "nested_xz.zip",
            "a zip archive",
            "zip_extract",
            "tar_extract",
        ),
        ("pkg.deb", "an ar archive", "tar_extract", "zip_extract"),
        (
            "initrd.cpio",
            "a cpio archive",
            "tar_extract",
            "zip_extract",
        ),
    ] {
        assert_eq!(
            protected_content(d.ws.join(file).to_str().unwrap()),
            Some(ProtectedContent::OpaqueMember),
            "{file}"
        );
        for code in [
            format!("cat({})", lit(file)),
            format!("file.copy({}, \"c.bin\")", lit(file)),
        ] {
            let (c, m, h) = d.agent_error(&code);
            assert_eq!(c, "E_POLICY_DENY", "{code}: {m}");
            assert!(m.contains(kind), "{code}: {m}");
            assert!(
                !m.contains("so its bytes") || !m.contains(", so it is"),
                "{code}: {m}"
            );
            assert!(h.contains(route) && !h.contains(not_route), "{code}: {h}");
            assert!(!m.contains("hold a private key"), "{code}: {m}");
        }
    }
    // The opaque refusal says its reason once (D-L5: "so ... so ...").
    write(&d.ws, "top.xz", &xz);
    let (c, m, _) = d.agent_error(r#"file.copy("top.xz", "c.xz")"#);
    assert_eq!(c, "E_POLICY_DENY", "{m}");
    assert_eq!(m.matches(", so ").count(), 1, "{m}");
    assert_eq!(ProtectedContent::OpaqueMember.code_name(), "E_POLICY_DENY");
    assert_eq!(
        ProtectedContent::UnjudgedContainer.code_name(),
        "E_BUDGET_EXCEEDED"
    );
    // Round 106a: `.lzma` is decoded and judged, so the key is a key.
    write(&d.ws, "k.lzma", &unhex(LZMA_ALONE_TEST_KEY_HEX));
    let (c, m, _) = d.agent_error(r#"cat("k.lzma")"#);
    assert_eq!(c, "E_POLICY_DENY");
    assert!(m.contains("private key"), "{m}");
}

// ── D-M3: ar and cpio archives are extracted ──────────────────────────────

#[test]
fn dm3_tar_extract_unpacks_ar_and_cpio_archives() {
    let d = Dirs::new("dm3");
    let xz = b"\xfd7zXZ\x00fakexzpayload".to_vec();
    let long = "a-member-name-longer-than-sixteen.txt";
    for style in ["gnu", "bsd", "gnu-table"] {
        // GNU `ar` writes a name of more than 15 bytes through its name
        // table, so the plain GNU form holds only short names.
        let mut members: Vec<(&str, &[u8])> =
            vec![("debian-binary", b"2.0\n"), ("control.tar.xz", &xz)];
        if style != "gnu" {
            members.push((long, b"long name\n"));
        }
        let deb = ar_of(&members, style);
        let file = format!("pkg-{style}.deb");
        write(&d.ws, &file, &deb);
        let out = format!("x-{style}");
        let (c, m, _) = d.agent_error(&format!("tar_extract({}, {})", lit(&file), lit(&out)));
        assert_eq!(c, "ok", "{style}: {m}");
        let root = d.ws.join(&out);
        assert_eq!(
            std::fs::read(root.join("debian-binary")).unwrap(),
            b"2.0\n",
            "{style}"
        );
        assert_eq!(
            std::fs::read(root.join("control.tar.xz")).unwrap(),
            xz,
            "{style}"
        );
        if style != "gnu" {
            assert_eq!(
                std::fs::read(root.join(long)).unwrap(),
                b"long name\n",
                "{style}"
            );
        }
        // What was written is judged when read: the xz member is opaque.
        let (c, _, _) = d.agent_error(&format!("cat({})", lit(&format!("{out}/control.tar.xz"))));
        assert_eq!(c, "E_POLICY_DENY", "{style}");
    }
    for (name, archive) in [
        (
            "a.cpio",
            cpio_newc(&[
                ("d", &[], 0o040755),
                ("d/f.txt", b"hello\n", 0o100644),
                ("./g.txt", b"g\n", 0o100644),
            ]),
        ),
        (
            "b.cpio",
            cpio_odc(&[("d", &[], 0o040755), ("d/f.txt", b"hello\n", 0o100644)]),
        ),
    ] {
        write(&d.ws, name, &archive);
        let out = format!("x-{name}");
        let (c, m, _) = d.agent_error(&format!("tar_extract({}, {})", lit(name), lit(&out)));
        assert_eq!(c, "ok", "{name}: {m}");
        assert_eq!(
            std::fs::read(d.ws.join(&out).join("d").join("f.txt")).unwrap(),
            b"hello\n",
            "{name}"
        );
    }
    // A name that climbs out is refused before anything is written.
    write(&d.ws, "evil.a", &ar_of(&[("../evil.txt", b"x")], "bsd"));
    let (c, m, _) = d.agent_error(r#"tar_extract("evil.a", "xe")"#);
    assert_ne!(c, "ok", "{m}");
    assert!(!d.root.join("evil.txt").exists() && !d.ws.join("evil.txt").exists());
    // A cpio link entry is never made (refused or skipped with a note).
    write(
        &d.ws,
        "link.cpio",
        &cpio_newc(&[("l", b"/etc/passwd", 0o120777), ("f.txt", b"f\n", 0o100644)]),
    );
    let (c, m, _) = d.agent_error(r#"tar_extract("link.cpio", "xl")"#);
    assert!(matches!(c.as_str(), "ok" | "E_POLICY_DENY"), "{c} {m}");
    assert!(std::fs::symlink_metadata(d.ws.join("xl").join("l")).is_err());
}

// ── D-M2, D-L1, D-L2, D-L3, D-L6: one declaration grammar ─────────────────

/// Whether `text` prints with the secret hidden.
fn hides(text: &str) -> bool {
    !redact_str(text).0.contains(SECRET)
}

/// The declarations of every language: modifiers, a type before or after the
/// name, generics, `?`, `|`, `&'static`, C#'s accessors, `=` or `:=`, the
/// value on the line or the next. Each with the secret hidden, generated
/// over names and layouts.
#[test]
fn dm2_every_declaration_form_hides_its_literal() {
    let heads = [
        "var NAME string =",
        "var NAME string :=",
        "public string NAME { get; set; } =",
        "public string? NAME { get; init; } =",
        "private static final String NAME =",
        "const NAME: &str =",
        "static NAME: &'static str =",
        "pub const NAME: &'static str =",
        "let NAME: string | undefined =",
        "export const NAME: string =",
        "private readonly NAME: string =",
        "val NAME: String =",
        "var NAME: String? =",
        "let NAME: Option<String> =",
        "NAME: Final[str] =",
        "NAME: Optional[str] =",
        "final String NAME =",
        "std::string NAME =",
        "const char *NAME =",
    ];
    let names = [
        "password",
        "apiKey",
        "API_KEY",
        "client_secret",
        "Password",
        "dbToken",
    ];
    let layouts = [
        " \"V\";",
        " \"V\"",
        "\n    \"V\";",
        "\n\t\"V\"",
        " (\n    \"V\"\n)",
        " @\"V\";",
    ];
    let mut missed = Vec::new();
    let mut n = 0usize;
    for head in heads {
        for name in names {
            for layout in layouts {
                n += 1;
                let text = format!(
                    "{}{}\n",
                    head.replace("NAME", name),
                    layout.replace('V', SECRET)
                );
                if !hides(&text) {
                    missed.push(text);
                }
            }
        }
    }
    assert!(n >= 600, "{n}");
    assert!(
        missed.is_empty(),
        "{} leaked: {:#?}",
        missed.len(),
        &missed[..missed.len().min(10)]
    );
}

/// The forms that carry a secret by position or by file format.
#[test]
fn dm2_keyword_calls_and_credential_files_hide_their_secret() {
    let v = SECRET;
    let cases = [
        format!("define( 'DB_PASSWORD', '{v}' );\n"),
        format!("define(\"API_KEY\", \"{v}\");\n"),
        format!("define('AUTH_KEY',         '{v}0aBc');\n"),
        format!("define('API_KEY',\n    '{v}');\n"),
        format!("ConvertTo-SecureString \"{v}\" -AsPlainText -Force\n"),
        format!("$s = ConvertTo-SecureString -String '{v}' -AsPlainText -Force\n"),
        format!("spring.datasource.password=${{DB_PASSWORD:{v}}}\n"),
        format!("password: ${{DB_PASSWORD:-{v}}}\n"),
        format!("machine api.example.com login bob password {v}\n"),
        format!("machine api.example.com\n  login bob\n  password {v}\n"),
        // Round 106a B-H4: a `.pgpass` line is read by its file's format
        // when the file is read (tests/round106a_security.rs), not by the
        // shape of a line in any output.
        format!("CREATE USER app WITH PASSWORD '{v}';\n"),
        format!("ALTER ROLE app WITH ENCRYPTED PASSWORD '{v}';\n"),
        format!("ALTER USER app IDENTIFIED BY '{v}';\n"),
        format!("GRANT ALL ON *.* TO 'u'@'%' IDENTIFIED BY '{v}';\n"),
        format!("CREATE USER 'u'@'%' IDENTIFIED WITH mysql_native_password BY '{v}';\n"),
        format!("SET PASSWORD FOR 'u'@'%' = PASSWORD('{v}');\n"),
        format!("password= abcdefgh={v}\n"),
        format!("api_key := abcdefgh={v}\n"),
        format!("token=&&{v}\n"),
        format!("totp_seed: {v}\n"),
        format!("bearer={v}\n"),
    ];
    let leaked: Vec<&String> = cases.iter().filter(|t| !hides(t)).collect();
    assert!(leaked.is_empty(), "leaked: {leaked:#?}");
}

/// A type with no value hides nothing, a value that is code is code, and a
/// key name is never hidden (D-L2, D-L3): the other direction of the same
/// grammar, generated over names and type spellings.
#[test]
fn dl2_type_only_declarations_and_code_values_print_unchanged() {
    let names = ["password", "apiKey", "token", "client_secret"];
    let types = [
        "string",
        "String",
        "str",
        "string | null",
        "string | undefined",
        "Option<String>",
        "Option<&'static str>",
        "Optional[str]",
        "SecretStr",
        "String?",
        "Map<string, number>",
        "Vec<u8>",
        "[]byte",
        "&str",
        "Record<string, string>",
    ];
    let layouts = [
        "NAME: TYPE;",
        "  NAME: TYPE,",
        "private NAME: TYPE;",
        "constructor(private readonly NAME: TYPE) {}",
        "type C = { user: string; NAME: TYPE };",
        "var NAME: TYPE",
        "pub NAME: TYPE,",
    ];
    let mut changed = Vec::new();
    let mut n = 0usize;
    for name in names {
        for ty in types {
            for layout in layouts {
                n += 1;
                let text = format!("{}\n", layout.replace("NAME", name).replace("TYPE", ty));
                let (out, _) = redact_str(&text);
                if out != text {
                    changed.push(format!("{text:?} -> {out:?}"));
                }
            }
        }
    }
    let fixed = [
        "export const API_TOKEN: string =\n  process.env.API_TOKEN!;\n",
        "const tokens: Map<string, number> = new Map();\n",
        "private String password;\n",
        "id,password_changed_at,token_count\n1,2024-01-02,3\n",
        "user=bob password= role=admin\n",
        "login failed user=bob password= status=401\n",
        "GET /search?token=&page=2&q=x\n",
        "UPDATE users SET password = $1 WHERE id = $2;\n",
        "define('WP_DEBUG', false);\n",
        "__('password', 'Enter your password')\n",
        "machine api.example.com login bob\n",
        "random_seed: 42\n",
    ];
    for text in fixed {
        n += 1;
        let (out, _) = redact_str(text);
        if out != text {
            changed.push(format!("{text:?} -> {out:?}"));
        }
    }
    assert!(n >= 400, "{n}");
    assert!(
        changed.is_empty(),
        "{} changed: {:#?}",
        changed.len(),
        &changed[..changed.len().min(15)]
    );
}

// ── S-L4: steering names ──────────────────────────────────────────────────

#[test]
fn sl4_tex_ksh_and_sql_client_steering_names_are_refused() {
    let d = Dirs::new("sl4");
    let names = [
        "KSH_ENV",
        "BIBINPUTS",
        "TEXINPUTS",
        "BSTINPUTS",
        "MFINPUTS",
        "LUAINPUTS",
        "TFMFONTS",
        "TEXFONTMAPS",
        "TEXMFHOME",
        "TEXMFCNF",
        "KPATHSEA_DEBUG",
        "shell_escape",
        "PDFLATEX",
        "XELATEX",
        "BIBTEX",
        "SQLPLUS",
        "SQLPATH",
        "PSQL",
    ];
    let mut allowed = Vec::new();
    for (i, name) in names.iter().enumerate() {
        if !sampled(i, 6) {
            continue;
        }
        let (c, m, _) = d.agent_error(&format!("set_env({}, \"x\")", lit(name)));
        if c != "E_POLICY_DENY" {
            allowed.push(format!("{name}: {c} {m}"));
        }
    }
    assert!(allowed.is_empty(), "{allowed:#?}");
    // Ordinary names stay settable.
    for name in ["RAILS_ENV", "MY_INPUT", "APP_MODE"] {
        let (c, m, _) = d.agent_error(&format!("set_env({}, \"x\")", lit(name)));
        assert_eq!(c, "ok", "{name}: {m}");
    }
}

// ── S-L7, D-L4: the key scan is linear ────────────────────────────────────

/// A file of escaped line breaks (`\\n`, `\\\\n`) and a large gzip log are
/// judged in time that grows with their size, not its square: an agent read
/// takes no more than a few times the human read, which does not scan
/// (release only: the debug build is ten times slower). Round 103 measured
/// 13.4 s against 0.24 s for 2.3 MB of escapes.
#[test]
fn sl7_the_escape_scan_and_a_gzip_log_scan_are_linear() {
    if cfg!(debug_assertions) {
        return;
    }
    let d = Dirs::new("sl7");
    let human = |code: &str| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ish"));
        cmd.args(["--timeout", "120", "-c", code]);
        d.base(&mut cmd);
        cmd.env_remove("IRONSHELL_MODE")
            .env_remove("IRONSHELL_WORKSPACE");
        let start = Instant::now();
        let out = cmd.output().expect("run ish");
        assert!(out.status.success(), "{code}: {}", combined(&out));
        start.elapsed()
    };
    let agent = |code: &str| {
        let start = Instant::now();
        let (c, m, _) = d.agent_error(code);
        assert_eq!(c, "ok", "{code}: {m}");
        start.elapsed()
    };
    let unit_one = concat!("\\", "n");
    let unit_two = concat!("\\", "\\", "n");
    write(&d.ws, "one.json", unit_one.repeat(1_150_000).as_bytes());
    write(&d.ws, "two.json", unit_two.repeat(800_000).as_bytes());
    let line = "2026-12-14T10:00:00Z GET /api/v1/items?page=2 200 12ms\n";
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let mut written = 0usize;
    while written < 24 << 20 {
        e.write_all(line.as_bytes()).unwrap();
        written += line.len();
    }
    write(&d.ws, "big.log.gz", &e.finish().unwrap());
    for code in [
        r#"cat("one.json") | len"#,
        r#"cat("two.json") | len"#,
        r#"gzip_read("big.log.gz") | len"#,
    ] {
        let h = human(code);
        let a = agent(code);
        assert!(
            a < h * 4 + Duration::from_secs(6),
            "{code}: agent {a:?}, human {h:?}"
        );
    }
}
