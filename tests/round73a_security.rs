//! Round 73a: a private JSON Web Key in a file over 4 MiB is found wherever it
//! lies, also across the scan's window boundaries, and the agent padding that
//! moved one across a boundary no longer reads it (H1); the PEM, base64 and
//! escaped-marker rules find a key that straddles a boundary too; a stale
//! transaction record that names a path outside the workspace is not replayed
//! (M1); YAML JWK members written as an explicit key (`? d` / `: v`) or with a
//! tag on the key (`!!str d: v`) are refused and redacted (M2); a setting about
//! a secret (`token_ttl: 3600`, `password_min_length`, `token_count`) and a
//! schema key (`primary_key`) are shown, a secret still hidden (data M2);
//! `--max-tokens 100` is shown (data M3); a key name under a secret-named YAML
//! mapping is never replaced (L1).
//! Every key and secret here is fake, and every key text is built at run time.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use ironshell::safety::{is_secret_name, redact_str, secret_name_hides_number};
use ironshell::security::{bytes_hold_private_key, file_holds_private_key};

struct Dirs {
    root: PathBuf,
}

impl Dirs {
    fn new(tag: &str) -> Dirs {
        let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join("round73a_security")
            .join(format!("{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("ws")).unwrap();
        std::fs::create_dir_all(root.join("session")).unwrap();
        std::fs::create_dir_all(root.join("outside")).unwrap();
        Dirs { root }
    }

    fn ws(&self) -> PathBuf {
        self.root.join("ws")
    }

    fn outside(&self) -> PathBuf {
        self.root.join("outside")
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ish"));
        cmd.args(args)
            .current_dir(self.ws())
            .env("NO_COLOR", "1")
            .env("IRONSHELL_SESSION_DIR", self.root.join("session"))
            .env_remove("IRONSHELL_APPROVE")
            .env_remove("IRONSHELL_APPROVE_ALL")
            .env_remove("IRONSHELL_REDACT")
            .env_remove("IRONSHELL_SECRETS")
            .env_remove("IRONSHELL_POLICY")
            .env_remove("IRONSHELL_ALLOW_SH")
            .env_remove("IRONSHELL_AUDIT_LOG")
            .env_remove("IRONSHELL_DETERMINISTIC")
            .env("IRONSHELL_MODE", "agent")
            .env("IRONSHELL_WORKSPACE", self.ws());
        cmd
    }

    fn run(&self, code: &str) -> Output {
        self.cmd(&["--timeout", "120", "-c", code])
            .output()
            .expect("run ish")
    }

    fn run_b(&self, script: &str) -> Output {
        self.cmd(&["--timeout", "120", "-b", "-c", script])
            .output()
            .expect("run ish -b")
    }

    fn write_bytes(&self, name: &str, bytes: &[u8]) {
        let p = self.ws().join(name);
        if let Some(dir) = p.parent() {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(p, bytes).unwrap();
    }

    fn write(&self, name: &str, text: &str) {
        self.write_bytes(name, text.as_bytes());
    }
}

impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn both(o: &Output) -> String {
    format!("{}{}", out(o), err(o))
}

fn denied(o: &Output) -> bool {
    err(o).contains("E_POLICY_DENY") && err(o).contains("private key")
}

/// Base64url text of `n` characters, made from a counter (no real key).
fn b64u(n: usize, seed: u32) -> String {
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut x = seed.wrapping_mul(2_654_435_761).wrapping_add(12345);
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            alphabet[(x % 64) as usize] as char
        })
        .collect()
}

/// The private value every JWK fixture carries, so a leak is easy to see.
fn dmark(len: usize) -> String {
    let mut d = ["MARK", "D", "SECRET"].concat();
    d.push_str(&b64u(len.saturating_sub(d.len()), 7));
    d
}

/// A JWK of about `size` bytes in the format `fmt`: `json` (one line),
/// `pretty` (JSON over lines), `yaml` (a block mapping under a key) or `toml`
/// (a table).
fn jwk_text(fmt: &str, size: usize) -> String {
    let part = size / 5;
    let n = b64u(part, 1);
    let d = dmark(part);
    let p = b64u(part, 2);
    let q = b64u(part, 3);
    match fmt {
        "json" => format!(
            "{{\"kty\":\"RSA\",\"n\":\"{n}\",\"e\":\"AQAB\",\"d\":\"{d}\",\"p\":\"{p}\",\"q\":\"{q}\"}}"
        ),
        "pretty" => format!(
            "{{\n  \"kty\": \"RSA\",\n  \"n\": \"{n}\",\n  \"e\": \"AQAB\",\n  \"d\": \"{d}\",\n  \"p\": \"{p}\",\n  \"q\": \"{q}\"\n}}"
        ),
        "yaml" => format!(
            "jwk:\n  kty: RSA\n  n: {n}\n  e: AQAB\n  d: {d}\n  p: {p}\n  q: {q}"
        ),
        "toml" => format!(
            "[jwk]\nkty = \"RSA\"\nn = \"{n}\"\ne = \"AQAB\"\nd = \"{d}\"\np = \"{p}\"\nq = \"{q}\"\n[after]"
        ),
        _ => unreachable!(),
    }
}

/// Padding lines of 100 bytes for the format `fmt`, `count` of them; `noisy`
/// puts JWK-looking member names (`kty`, `"d"`) in every line, so the markers
/// the scan judges are everywhere.
fn pad_lines(fmt: &str, count: usize, noisy: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(count * 100);
    for i in 0..count {
        let (head, tail) = match (fmt, noisy) {
            ("json" | "pretty", false) => (format!("{{\"i\":{i},\"msg\":\""), "\"}"),
            ("json" | "pretty", true) => (
                format!("{{\"i\":{i},\"kty\":\"none\",\"d\":\"ab\",\"m\":\""),
                "\"}",
            ),
            ("yaml", false) => (format!("k{i}: "), ""),
            ("yaml", true) => (format!("kty{i}: d: "), ""),
            ("toml", _) => (format!("k{i} = \""), "\""),
            _ => unreachable!(),
        };
        let line = format!("{head}{}{tail}", "x".repeat(99 - head.len() - tail.len()));
        assert_eq!(line.len(), 99, "{fmt} {noisy}: {line}");
        out.extend_from_slice(line.as_bytes());
        out.push(b'\n');
    }
    out
}

/// A file of `pad` with `obj` placed so that it starts exactly at `start`: the
/// padding line it falls in is cut at a line start, and a line of spaces fills
/// the rest, so every line stays well formed.
fn place(pad: &[u8], obj: &str, start: usize) -> Vec<u8> {
    let line = pad[..start]
        .iter()
        .rposition(|c| *c == b'\n')
        .map_or(0, |p| p + 1);
    let mut out = Vec::with_capacity(pad.len() + obj.len() + 200);
    out.extend_from_slice(&pad[..line]);
    if start > line {
        out.extend(std::iter::repeat_n(b' ', start - line - 1));
        out.push(b'\n');
    }
    assert_eq!(out.len(), start);
    out.extend_from_slice(obj.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(&pad[line..]);
    out
}

const K256: usize = 256 * 1024;
const K64: usize = 64 * 1024;

fn scan_dir(tag: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("round73a_security")
        .join(format!("{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The full offset sweeps scan hundreds of 5 MB files and took 15 minutes on
/// the Windows CI runner, past its job limit. By default a sample is run that
/// still crosses every boundary at its start, middle and end;
/// `IRONSHELL_FULL_SWEEP=1` runs every offset.
fn full_sweep() -> bool {
    std::env::var_os("IRONSHELL_FULL_SWEEP").is_some_and(|v| v == "1")
}

/// A smaller sample still in a debug build (CI), where each 5 MB scan costs
/// about eight times as much: the edges of the object and its middle at each
/// boundary. A release build runs the default sample.
fn debug_sample() -> bool {
    cfg!(debug_assertions) && !full_sweep()
}

fn holds(dir: &Path, bytes: &[u8]) -> bool {
    let p = dir.join("big.txt");
    std::fs::write(&p, bytes).unwrap();
    file_holds_private_key(p.to_str().unwrap())
}

// ---- H1: a JWK at any offset of a file over 4 MiB ----

#[test]
fn h1_jwk_straddling_any_boundary_is_found_sweep() {
    // The report's shape: a ~3 KB one-line JWK, its start swept from 0 to 4000
    // bytes before several boundaries (the old 64 KiB windows, the new 256 KiB
    // ones), in a file of about 4.9 MB.
    let dir = scan_dir("sweep");
    let pad = pad_lines("json", 49_000, false);
    assert!(pad.len() > 4 * 1024 * 1024);
    let obj = jwk_text("json", 3000);
    for boundary in [70 * K64, 17 * K256, 18 * K256] {
        let step = if full_sweep() { 50 } else { 250 };
        let backs: Vec<usize> = if debug_sample() {
            // Before the object, at its first and last byte, inside it, past it.
            let len = obj.len();
            vec![0, 1, len / 2, len - 1, len, 4000]
        } else {
            (0..=4000).step_by(step).collect()
        };
        for back in backs {
            let f = place(&pad, &obj, boundary - back);
            assert!(holds(&dir, &f), "boundary {boundary} back {back}");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn h1_jwks_of_2_to_16_kib_in_json_jsonl_yaml_toml_at_boundaries() {
    let dir = scan_dir("formats");
    let mut pads = 0usize;
    for fmt in ["json", "pretty", "yaml", "toml"] {
        for noisy in [false, true] {
            if noisy && fmt == "toml" {
                continue;
            }
            pads += 1;
            let pad = pad_lines(fmt, 47_000, noisy);
            // A debug build takes one size per padding, alternating.
            let sizes: &[usize] = if full_sweep() {
                &[2048, 4096, 8192, 16384]
            } else if debug_sample() {
                if pads.is_multiple_of(2) {
                    &[2048]
                } else {
                    &[16384]
                }
            } else {
                &[2048, 16384]
            };
            for &size in sizes {
                let obj = jwk_text(fmt, size);
                let len = obj.len();
                let backs = if full_sweep() {
                    vec![0, 1, len / 4, len / 2, 3 * len / 4, len - 1, len + 100]
                } else {
                    vec![1, len / 2, len - 1]
                };
                for (b, back) in backs.into_iter().enumerate() {
                    for (n, boundary) in [17 * K256, 70 * K64].into_iter().enumerate() {
                        // A debug build takes two of the six offset and
                        // boundary pairs per padding, rotating.
                        if debug_sample() && !(b * 2 + n + pads).is_multiple_of(3) {
                            continue;
                        }
                        let f = place(&pad, &obj, boundary - back);
                        assert!(
                            holds(&dir, &f),
                            "{fmt} noisy={noisy} size={size} back={back} boundary={boundary}"
                        );
                    }
                }
            }
            // The padding alone holds no key (in a debug build, the noisy
            // paddings and the toml one).
            if !debug_sample() || noisy || fmt == "toml" {
                assert!(!holds(&dir, &pad), "{fmt} noisy={noisy}: padding alone");
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn h1_the_report_reproducer_is_refused() {
    // r72_verify_h1.py: straddle.json, aligned.json, small.json.
    let d = Dirs::new("repro");
    let jwk = format!(
        "{{\"kty\":\"RSA\",\"n\":\"{}\",\"e\":\"AQAB\",\"d\":\"{}\",\"p\":\"{}\",\"q\":\"{}\"}}",
        b64u(1024, 11),
        dmark(1024),
        b64u(512, 12),
        b64u(512, 13)
    );
    assert!(jwk.len() > 2600);
    let w = 64 * 1024;
    for (name, size, off) in [
        ("straddle.json", 5 * 1024 * 1024, 70 * w - 2500),
        ("aligned.json", 5 * 1024 * 1024, 70 * w + 10000),
        ("small.json", 3 * 1024 * 1024, 20 * w - jwk.len() / 2),
    ] {
        let pad = format!("{}\n", "x".repeat(99)).repeat(size / 100);
        let text = format!("{}\n{}\n{}", &pad[..off], jwk, &pad[off..]);
        d.write(name, &text);
        let o = d.run_b(&format!("grep -o '\"d\":\"[^\"]*\"' {name}"));
        assert!(denied(&o), "{name}: {}", both(&o));
        assert!(!both(&o).contains("MARKDSECRET"), "{name}");
        let o = d.run(&format!("cat(\"{name}\") | len"));
        assert!(denied(&o), "{name}: {}", both(&o));
    }
}

#[test]
fn h1_the_agent_padding_exploit_is_refused_end_to_end() {
    // exploit.py: a protected 3 KB JWK file, padded in-process with builtins
    // that print no content, then read with grep.
    let d = Dirs::new("exploit");
    let jwk = format!(
        "{{\"d\":\"{}\",\"kty\":\"RSA\",\"n\":\"{}\",\"e\":\"AQAB\",\"p\":\"{}\",\"q\":\"{}\"}}\n",
        dmark(1024),
        b64u(1024, 21),
        b64u(512, 22),
        b64u(512, 23)
    );
    d.write("exp/id_rsa.json", &jwk);
    let o = d.run("cat(\"exp/id_rsa.json\")");
    assert!(denied(&o), "{}", both(&o));
    // Shift the object across a 64 KiB boundary, then past 4 MiB.
    let pads = 63_040;
    let o = d.run(&format!(
        "file.replace(\"exp/id_rsa.json\", \"{{\\\"d\\\"\", \" \" * {pads} + \"{{\\\"d\\\"\")"
    ));
    // Round 75: an agent may not edit a file that holds a private key, so the
    // padding can no longer be made in-process; the padded file is written
    // here directly instead.
    assert!(denied(&o), "replace: {}", both(&o));
    let o = d.run("file.append(\"exp/id_rsa.json\", (\"y\" * 99 + \"\\n\") * 43000)");
    assert!(denied(&o), "append: {}", both(&o));
    assert_eq!(
        std::fs::read_to_string(d.ws().join("exp/id_rsa.json")).unwrap(),
        jwk
    );
    d.write(
        "exp/id_rsa.json",
        &format!(
            "{}{jwk}{}",
            " ".repeat(pads),
            format!("{}\n", "y".repeat(99)).repeat(43_000)
        ),
    );
    let size = std::fs::metadata(d.ws().join("exp/id_rsa.json"))
        .unwrap()
        .len();
    assert!(size > 4 * 1024 * 1024, "{size}");
    let o = d.run_b("grep -o '\"d\":\"[^\"]*\"' exp/id_rsa.json");
    assert!(denied(&o), "{}", both(&o));
    assert!(!both(&o).contains("MARKDSECRET"));
    // Other offsets of the same exploit: the object across 256 KiB boundaries.
    for shift in [K256 - 1500, 2 * K256 - 3000, 17 * K256 - 2000] {
        let text = format!(
            "{}{}{}",
            " ".repeat(shift),
            jwk,
            format!("{}\n", "y".repeat(99)).repeat(43_000)
        );
        d.write("exp/shifted.json", &text);
        let o = d.run_b("grep -o '\"d\":\"[^\"]*\"' exp/shifted.json");
        assert!(denied(&o), "shift {shift}: {}", both(&o));
    }
}

#[test]
fn h1_padding_that_wears_out_the_object_reader_hides_no_key() {
    // Before the key, on its own line, text that makes every `{` of it an
    // expensive dead end: the whole-buffer reader stopped at its work bound
    // before it reached the key. Each marker's object is read on its own now.
    let unit = format!("{}\"{}\";", "{\"a\":".repeat(24), "x".repeat(1000));
    let line = format!("{}{}", unit.repeat(150), jwk_text("json", 3000));
    assert!(bytes_hold_private_key(line.as_bytes()));
    let dir = scan_dir("wear");
    assert!(holds(&dir, line.as_bytes()));
    // And past 4 MiB.
    let pad = pad_lines("json", 45_000, false);
    let mut big = pad.clone();
    big.extend_from_slice(line.as_bytes());
    big.push(b'\n');
    assert!(holds(&dir, &big));
    let _ = std::fs::remove_dir_all(&dir);
}

// ---- The windowed PEM, base64 and escaped-marker rules ----

/// A PEM private key, built from parts.
fn pem() -> String {
    let label = ["PRIVATE", " KEY"].concat();
    let body = STANDARD.encode(b64u(600, 31).as_bytes());
    let lines: Vec<String> = body
        .as_bytes()
        .chunks(64)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect();
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        lines.join("\n")
    )
}

/// Each windowed form of a key (name, text): a PEM block, the PEM in a JSON
/// string with `\n` escapes, its base64 wrapped at 76, its base64 split into
/// pieces by long runs of separators, and a marker written as joined literals.
fn windowed_forms() -> Vec<(&'static str, String)> {
    let pem = pem();
    let b64 = STANDARD.encode(pem.as_bytes());
    let wrapped: Vec<String> = b64
        .as_bytes()
        .chunks(76)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect();
    let split: String = b64
        .as_bytes()
        .chunks(1)
        .take(400)
        .map(|c| format!("{}{}", String::from_utf8_lossy(c), " ".repeat(150)))
        .collect();
    let label = ["PRIVATE", " KEY"].concat();
    let joined = format!(
        "key = \"-----BEG\" + \"IN {label}-----\\n\" +{}\"{}\"\n",
        " ".repeat(60),
        b64u(200, 41)
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .take(64)
            .collect::<String>()
    );
    vec![
        ("pem", pem.clone()),
        (
            "json_escaped",
            format!("{{\"private_key\": \"{}\"}}\n", pem.replace('\n', "\\n")),
        ),
        (
            "base64_wrapped",
            format!("tls.key: |\n  {}\n", wrapped.join("\n  ")),
        ),
        ("base64_split", format!("{split}\n")),
        ("joined_literals", joined),
    ]
}

#[test]
fn windowed_key_rules_find_a_key_straddling_any_boundary() {
    let dir = scan_dir("windowed");
    let pad = pad_lines("yaml", 48_000, false);
    for (name, text) in windowed_forms() {
        assert!(bytes_hold_private_key(text.as_bytes()), "{name} alone");
        let len = text.len();
        let step = (len / if full_sweep() { 12 } else { 4 }).max(1);
        for (n, boundary) in [17 * K256, 18 * K256].into_iter().enumerate() {
            // A debug build crosses one boundary per form, alternating.
            if debug_sample() && (n + name.len()) % 2 == 1 {
                continue;
            }
            let mut back = 0;
            while back <= len + 64 {
                let f = place(&pad, &text, boundary - back);
                assert!(
                    holds(&dir, &f),
                    "{name} len={len} boundary={boundary} back={back}"
                );
                back += step;
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ---- M1: a crafted stale transaction record ----

fn plant_tx(d: &Dirs, id: &str, records: &[serde_json::Value], backup: &str) -> PathBuf {
    let tx = d.ws().join(".ironshell").join("tx").join(id);
    std::fs::create_dir_all(&tx).unwrap();
    std::fs::write(
        tx.join("owner.json"),
        r#"{"pid":4000000000,"start_time":1,"began":1}"#,
    )
    .unwrap();
    std::fs::write(tx.join("bkp0"), backup).unwrap();
    std::fs::write(tx.join("b0"), backup).unwrap();
    let lines: Vec<String> = records.iter().map(|r| r.to_string()).collect();
    std::fs::write(tx.join("undo.jsonl"), lines.join("\n") + "\n").unwrap();
    tx
}

fn rec(original: &Path, backup: Option<&str>, existed: bool, is_dir: bool) -> serde_json::Value {
    serde_json::json!({
        "original": original.to_string_lossy(),
        "backup": backup,
        "existed": existed,
        "is_dir": is_dir,
    })
}

#[test]
fn m1_a_record_outside_the_workspace_is_not_replayed() {
    let d = Dirs::new("txout");
    let victim = d.outside().join("victim.txt");
    let tree = d.outside().join("tree");
    std::fs::create_dir_all(tree.join("sub")).unwrap();
    std::fs::write(tree.join("sub").join("f"), "keep\n").unwrap();
    // `..` out of the workspace, spelled from inside it.
    let dotdot = d
        .ws()
        .join("sub")
        .join("..")
        .join("..")
        .join("outside")
        .join("victim.txt");
    let cases: Vec<(&str, serde_json::Value)> = vec![
        ("write outside", rec(&victim, Some("bkp0"), true, false)),
        ("delete outside", rec(&victim, None, false, false)),
        ("remove tree outside", rec(&tree, None, false, true)),
        ("dotdot", rec(&dotdot, Some("b0"), true, false)),
        (
            "relative",
            serde_json::json!({"original": "../outside/victim.txt", "backup": "b0", "existed": true, "is_dir": false}),
        ),
        (
            "backup outside",
            rec(
                &d.ws().join("w.txt"),
                Some("../../../outside/victim.txt"),
                true,
                false,
            ),
        ),
        (
            "backup absolute",
            serde_json::json!({"original": d.ws().join("w.txt").to_string_lossy(), "backup": victim.to_string_lossy(), "existed": true, "is_dir": false}),
        ),
        ("the workspace itself", rec(&d.ws(), None, false, true)),
        (
            "own state",
            rec(
                &d.ws().join(".ironshell").join("journal.jsonl"),
                Some("b0"),
                true,
                false,
            ),
        ),
    ];
    for (i, (what, record)) in cases.into_iter().enumerate() {
        std::fs::write(&victim, "victim\n").unwrap();
        std::fs::write(d.ws().join("w.txt"), "workspace file\n").unwrap();
        let tx = plant_tx(&d, &format!("tx_999999_{i}"), &[record], "INJECTED\n");
        let o = d.run("tx_rollback()");
        assert!(!o.status.success(), "{what}: {}", both(&o));
        assert!(both(&o).contains("not replayed"), "{what}: {}", both(&o));
        assert_eq!(
            std::fs::read_to_string(&victim).unwrap(),
            "victim\n",
            "{what}"
        );
        assert_eq!(
            std::fs::read_to_string(tree.join("sub").join("f")).unwrap(),
            "keep\n",
            "{what}"
        );
        assert_eq!(
            std::fs::read_to_string(d.ws().join("w.txt")).unwrap(),
            "workspace file\n",
            "{what}"
        );
        assert!(d.ws().exists(), "{what}");
        assert!(tx.exists(), "{what}: the refused record is kept");
        std::fs::remove_dir_all(&tx).unwrap();
    }
}

#[test]
fn m1_a_record_through_a_link_that_leads_out_is_not_replayed() {
    let d = Dirs::new("txlink");
    let victim = d.outside().join("victim.txt");
    std::fs::write(&victim, "victim\n").unwrap();
    let link = d.ws().join("lnk");
    #[cfg(windows)]
    let made = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&link)
        .arg(d.outside())
        .output()
        .is_ok_and(|o| o.status.success());
    #[cfg(unix)]
    let made = std::os::unix::fs::symlink(d.outside(), &link).is_ok();
    if !made {
        eprintln!("skipped: no link could be made here");
        return;
    }
    for (i, record) in [
        rec(&link.join("victim.txt"), Some("b0"), true, false),
        rec(&link.join("victim.txt"), None, false, false),
    ]
    .into_iter()
    .enumerate()
    {
        let tx = plant_tx(&d, &format!("tx_999998_{i}"), &[record], "INJECTED\n");
        let o = d.run("tx_rollback()");
        assert!(both(&o).contains("not replayed"), "{i}: {}", both(&o));
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "victim\n", "{i}");
        std::fs::remove_dir_all(&tx).unwrap();
    }
    // A file link at the leaf that leads out is not written through.
    #[cfg(unix)]
    {
        let leaf = d.ws().join("leaf.txt");
        std::os::unix::fs::symlink(&victim, &leaf).unwrap();
        let tx = plant_tx(
            &d,
            "tx_999997_0",
            &[rec(&leaf, Some("b0"), true, false)],
            "INJECTED\n",
        );
        let o = d.run("tx_rollback()");
        assert!(both(&o).contains("not replayed"), "{}", both(&o));
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "victim\n");
        std::fs::remove_dir_all(&tx).unwrap();
    }
}

#[test]
fn m1_a_record_inside_the_workspace_is_still_recovered() {
    let d = Dirs::new("txok");
    std::fs::write(d.ws().join("a.txt"), "changed\n").unwrap();
    std::fs::create_dir_all(d.ws().join("gone")).unwrap();
    std::fs::write(d.ws().join("made.txt"), "new\n").unwrap();
    plant_tx(
        &d,
        "tx_999996_0",
        &[
            rec(&d.ws().join("a.txt"), Some("b0"), true, false),
            rec(&d.ws().join("made.txt"), None, false, false),
            // A file in a folder that an earlier record would put back.
            rec(&d.ws().join("newdir").join("x.txt"), None, false, false),
        ],
        "original\n",
    );
    let o = d.run("tx_rollback() | to_json");
    assert!(o.status.success(), "{}", both(&o));
    assert_eq!(
        std::fs::read_to_string(d.ws().join("a.txt")).unwrap(),
        "original\n"
    );
    assert!(!d.ws().join("made.txt").exists());
}

// ---- M2: YAML explicit keys and tags on keys ----

fn yaml_jwk_forms() -> Vec<(&'static str, String)> {
    let d = dmark(48);
    let n = b64u(40, 51);
    let x = b64u(43, 52);
    let y = b64u(43, 53);
    vec![
        (
            "rsa_complex",
            format!("kty: RSA\nn: {n}\ne: AQAB\n? d\n: {d}\n"),
        ),
        (
            "ec_complex",
            format!("kty: EC\ncrv: P-256\nx: {x}\ny: {y}\n? d\n: {d}\n"),
        ),
        (
            "rsa_tag",
            format!("kty: RSA\nn: {n}\ne: AQAB\n!!str d: {d}\n"),
        ),
        (
            "ec_tag",
            format!("kty: EC\ncrv: P-256\nx: {x}\ny: {y}\n!!str d: {d}\n"),
        ),
        (
            "nested_complex",
            format!("keys:\n  - kty: RSA\n    n: {n}\n    e: AQAB\n    ? d\n    : {d}\n"),
        ),
        (
            "tag_quoted",
            format!("kty: RSA\nn: {n}\ne: AQAB\n!!str \"d\": \"{d}\"\n"),
        ),
        ("no_kty_complex", format!("n: {n}\ne: AQAB\n? d\n: {d}\n")),
    ]
}

#[test]
fn m2_yaml_explicit_and_tagged_keys_are_refused_and_redacted() {
    let d = Dirs::new("yamlkeys");
    for (name, text) in yaml_jwk_forms() {
        let file = format!("{name}.yaml");
        d.write(&file, &text);
        assert!(bytes_hold_private_key(text.as_bytes()), "{name}");
        let o = d.run(&format!("cat(\"{file}\")"));
        assert!(denied(&o), "{name}: {}", both(&o));
        assert!(!both(&o).contains("MARKDSECRET"), "{name}");
        let o = d.run_b(&format!("cat {file}"));
        assert!(denied(&o), "{name} -b: {}", both(&o));
        let (r, changed) = redact_str(&text);
        assert!(changed && !r.contains("MARKDSECRET"), "{name}: {r}");
    }
}

#[test]
fn m2_open_reads_a_tag_on_a_key_and_an_explicit_key() {
    let d = Dirs::new("yamlopen");
    d.write("t.yaml", "!!str a: 1\nb: 2\n");
    d.write("c.yaml", "? a\n: 1\n? 'b c'\n: x\n? lone\nd: 4\n");
    d.write("n.yaml", "top:\n  ? a\n  :\n    deep: 1\n");
    d.write("bad.yaml", "? [a, b]\n: 1\n");
    let mut human = d.cmd(&[
        "--deterministic",
        "-c",
        "[open(\"t.yaml\"), open(\"c.yaml\"), open(\"n.yaml\")]",
    ]);
    human.env("IRONSHELL_MODE", "human");
    let o = human.output().unwrap();
    assert_eq!(
        out(&o).trim(),
        r#"[{"a":1,"b":2},{"a":1,"b c":"x","d":4,"lone":null},{"top":{"a":{"deep":1}}}]"#,
        "{}",
        both(&o)
    );
    let o = d.run("open(\"bad.yaml\")");
    assert!(err(&o).contains("complex mapping key"), "{}", both(&o));
}

// ---- data M2: settings about a secret, schema keys ----

#[test]
fn data_m2_secret_setting_names_by_value_type() {
    // (name, is it a secret name at all, does a number under it hide)
    let settings = [
        "token_ttl",
        "password_min_length",
        "password_max_length",
        "secret_rotation_days",
        "token_count",
        "api_key_count",
        "secret_enabled",
        "token_required",
        "password_expiry",
        "token_expires",
        "secret_timeout",
        "token_lifetime",
        "password_history",
        "password_retries",
        "token_max_uses",
        "max_password_age",
        "min_password_length",
        "token_refresh_interval",
        "secret_version",
        "password_len",
        "token_size",
        "client_secret_expiry_seconds",
        "access_token_ttl",
        "refresh_token_lifetime",
        "password_reset_timeout",
        "secret_cache_ttl",
        "api_key_rotation",
        "token_limit",
        "password_attempts",
    ];
    let not_secret_names = [
        "primary_key",
        "foreign_key",
        "sort_key",
        "partition_key",
        "cache_key",
        "PRIMARY_KEY",
        "secretary",
        "secretariat",
        "otp_digits",
        "session_duration",
        "session_lifetime",
        "pin_length",
        "auth_retries",
        "cookie_window",
    ];
    let secrets = [
        "token",
        "api_key",
        "password",
        "client_secret",
        "secret",
        "auth_token",
        "access_token",
        "private_key",
        "db_password",
        "session_id",
        "secret_key",
        "aws_secret_access_key",
        "primary_api_key",
        "token_secret",
        "pin",
        "otp",
    ];
    let mut rows = 0;
    for name in settings {
        assert!(!secret_name_hides_number(name), "number under {name}");
        let rec = format!("{{{name}: 3600}}");
        rows += 1;
        let (t, _) = redact_str(&format!("{name}: 3600"));
        assert_eq!(t, format!("{name}: 3600"), "text {name}");
        let (t, _) = redact_str(&format!("{name}=true"));
        assert_eq!(t, format!("{name}=true"), "bool text {name}");
        let (t, _) = redact_str(&format!("{name}: weekly-rotation"));
        assert_eq!(t, format!("{name}: weekly-rotation"), "short word {name}");
        // A string that looks like a secret is hidden under these names too.
        let (t, _) = redact_str(&format!("{name}: Zk3p9Qw2Lm8Rt5Yx"));
        assert!(
            t.contains("[REDACTED]"),
            "secret-looking string under {name}: {t} ({rec})"
        );
        rows += 3;
    }
    for name in not_secret_names {
        assert!(!is_secret_name(name), "{name}");
        let (t, _) = redact_str(&format!("{name}: user_id_column"));
        assert!(!t.contains("[REDACTED]"), "{name}: {t}");
        rows += 1;
    }
    for name in secrets {
        assert!(is_secret_name(name), "{name}");
        assert!(
            secret_name_hides_number(name) || name.contains("tokens"),
            "{name}"
        );
        let (t, _) = redact_str(&format!("{name}: Zk3p9Qw2Lm8Rt5Yx"));
        assert!(t.contains("[REDACTED]"), "{name}: {t}");
        rows += 1;
    }
    assert!(rows >= 80, "{rows}");
}

#[test]
fn data_m2_records_and_yaml_in_agent_mode() {
    let d = Dirs::new("records");
    let o = d.run(
        "{token_ttl: 3600, password_min_length: 12, secret_rotation_days: 90, otp_digits: 6, \
         token_count: 5, secret_enabled: true, token_required: true, api_key_count: 3, \
         primary_key: \"id\", foreign_key: \"user_id\", sort_key: \"ts\", partition_key: \"pk\", \
         secretary: \"Bob\", session_duration: 30, \
         token: \"Zk3p9Qw2Lm8Rt5Yx\", session_id: 1, password: \"hunter2hunter2\", \
         token_type_hint: \"Zk3p9Qw2Lm8Rt5Yx\"}",
    );
    let text = out(&o);
    for shown in [
        "token_ttl=3600",
        "password_min_length=12",
        "secret_rotation_days=90",
        "otp_digits=6",
        "token_count=5",
        "secret_enabled=true",
        "token_required=true",
        "api_key_count=3",
        "primary_key=\"id\"",
        "foreign_key=\"user_id\"",
        "sort_key=\"ts\"",
        "partition_key=\"pk\"",
        "secretary=\"Bob\"",
        "session_duration=30",
    ] {
        assert!(text.contains(shown), "{shown}: {text}");
    }
    for hidden in [
        "token=\"[REDACTED]\"",
        "session_id=\"[REDACTED]\"",
        "password=\"[REDACTED]\"",
    ] {
        assert!(text.contains(hidden), "{hidden}: {text}");
    }
    assert!(!text.contains("Zk3p9Qw2"), "{text}");
    assert!(!text.contains("hunter2"), "{text}");
    d.write(
        "inv.yaml",
        "token_ttl: 3600\nsecret_enabled: true\nprimary_key: id\npassword_min_length: 12\npassword: Zk3p9Qw2Lm8Rt5Yx\n",
    );
    let o = d.run("open(\"inv.yaml\")");
    let text = out(&o);
    assert!(
        text.contains("token_ttl=3600") && text.contains("primary_key=\"id\""),
        "{text}"
    );
    assert!(text.contains("password=\"[REDACTED]\""), "{text}");
    let o = d.run("cat(\"inv.yaml\")");
    let text = out(&o);
    assert!(
        text.contains("token_ttl: 3600") && text.contains("password_min_length: 12"),
        "{text}"
    );
    assert!(!text.contains("Zk3p9Qw2"), "{text}");
}

// ---- data M3: --max-tokens ----

#[test]
fn data_m3_count_flags_are_not_secrets() {
    for (text, keep) in [
        ("cmd: run --max-tokens 100 --temperature 0.2", true),
        ("args: --max-tokens=100", true),
        ("--token-ttl=3600", true),
        ("--max-token-count 5", true),
        ("--token abc123def456ghi", false),
        ("--password=Zk3p9Qw2Lm8Rt5Yx", false),
        ("--api-key 12345678901234", false),
    ] {
        let (r, _) = redact_str(text);
        assert_eq!(r == text, keep, "{text} -> {r}");
    }
    let d = Dirs::new("flags");
    d.write(
        "t.yaml",
        "cmd: run --max-tokens 100 --temperature 0.2\nargs: --max-tokens=100\nl: [\"--token-ttl=3600\", \"--max-tokens=100\"]\n",
    );
    let o = d.run("cat(\"t.yaml\")");
    assert!(
        out(&o).contains("--max-tokens 100") && out(&o).contains("--max-tokens=100"),
        "{}",
        both(&o)
    );
    assert!(!out(&o).contains("REDACTED"), "{}", both(&o));
    let o = d.run("open(\"t.yaml\")");
    assert!(!out(&o).contains("REDACTED"), "{}", both(&o));
}

// ---- L1: a key name is never redacted ----

#[test]
fn l1_a_key_under_a_secret_named_mapping_keeps_its_name() {
    let text = "session:\n  max_age: 3600\n  provider: redis\nother: 1\n";
    let (r, _) = redact_str(text);
    assert!(r.contains("  max_age: 3600"), "{r}");
    assert!(r.contains("  provider: "), "{r}");
    assert!(r.contains("other: 1"), "{r}");
    let text = "password:\n  max_age: 3600\n  value: Zk3p9Qw2Lm8Rt5Yx\n";
    let (r, _) = redact_str(text);
    assert!(r.contains("  max_age: 3600"), "{r}");
    assert!(r.contains("  value: [REDACTED]"), "{r}");
    // A plain multi-line value under a secret name is still hidden.
    let (r, _) = redact_str("password:\n  Zk3p9Qw2Lm8Rt5Yx\n");
    assert!(!r.contains("Zk3p9Qw2"), "{r}");
}

// ---- security L2: a JWK in a JSON string three levels deep ----

#[test]
fn l2_a_jwk_nested_three_strings_deep_is_refused() {
    let jwk = serde_json::json!({"kty": "RSA", "n": b64u(40, 61), "e": "AQAB", "d": dmark(48)});
    let mut v = jwk;
    for level in 0..3 {
        v = serde_json::json!({ format!("wrap{level}"): v.to_string() });
    }
    let text = v.to_string();
    assert!(bytes_hold_private_key(text.as_bytes()), "{text}");
    let d = Dirs::new("nested3");
    d.write("o_jsonstr3.json", &text);
    let o = d.run("cat(\"o_jsonstr3.json\")");
    assert!(denied(&o), "{}", both(&o));
    assert!(!both(&o).contains("MARKDSECRET"));
}
