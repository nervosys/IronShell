//! Round 104b: a secret entered privately (`secret_read`, `input_read_password`,
//! `read -s`) reaches no display and no file, closed by class.
//!
//! * Every cut of user data for display goes through `secret_input::head`,
//!   `head_bytes`, `tail` or `clip` (S-M2). A source scan fails on a cut
//!   anywhere else that `tests/display_cut_allowlist.txt` does not list, and
//!   an exhaustive check over cut positions shows no piece of a secret of 3 or
//!   more characters survives a cut.
//! * Every write of the shell's own messages to stderr goes through
//!   `seprint!`/`seprintln!` (S-M3). A source scan fails on a raw write that
//!   `tests/stderr_write_allowlist.txt` does not list.
//! * The journal and a transaction write nothing to disk that holds a secret:
//!   no path, no contents, no plain digest, also after a killed process (S-M4).
//! * Structured output scrubs the Value tree before rendering, so it stays
//!   valid JSON (D-M1): a differential check over random value trees with the
//!   secret drawn from their own scalars.
//! * An approval names each secret by a tag (S-L3), and unrelated output is
//!   byte-identical with and without a registered secret.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use ironshell::secret_input as si;
use ironshell::value::Value;

const SECRET: &str = "Zq7xK9pLm2Vw";
const DEADLINE: Duration = Duration::from_secs(30);

/// The registry is process-wide: the tests that register run one at a time.
static LOCK: Mutex<()> = Mutex::new(());

fn lock() -> std::sync::MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

// ════════════════════════════════════════════════════════════════════════
// Source scans
// ════════════════════════════════════════════════════════════════════════

fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("src is readable") {
        let path = entry.expect("a src entry").path();
        if path.is_dir() {
            collect_rs(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

fn parse_allowlist(text: &str) -> Result<BTreeMap<String, usize>, String> {
    let mut map = BTreeMap::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(3, ':');
        let path = parts.next().unwrap_or("").trim();
        let count = parts.next().unwrap_or("").trim();
        let reason = parts.next().unwrap_or("").trim();
        let n: usize = count
            .parse()
            .map_err(|_| format!("line {}: the count '{count}' is not a number", i + 1))?;
        if path.is_empty() || reason.is_empty() {
            return Err(format!("line {}: needs `path: count: reason`", i + 1));
        }
        if map.insert(path.to_string(), n).is_some() {
            return Err(format!("line {}: {path} is listed twice", i + 1));
        }
    }
    Ok(map)
}

/// Occurrences of a cut of text: a character take, a byte boundary search, an
/// n-th character offset.
fn count_cuts(text: &str) -> usize {
    [
        "chars().take(",
        "is_char_boundary(",
        "char_indices().nth(",
        "floor_char_boundary",
    ]
    .iter()
    .map(|p| text.matches(p).count())
    .sum()
}

/// Occurrences of a raw stderr write: `eprint!(`, `eprintln!(` (not the
/// scrubbing `seprint!`/`seprintln!`) and a stderr handle that is not only
/// asked whether it is a terminal.
fn count_stderr_writes(text: &str) -> usize {
    let bytes = text.as_bytes();
    let mut n = 0;
    for pat in ["eprintln!(", "eprint!("] {
        for (at, _) in text.match_indices(pat) {
            let before = at.checked_sub(1).map(|i| bytes[i]);
            let raw =
                !matches!(before, Some(b) if b.is_ascii_alphanumeric() || b == b'_' || b == b':');
            if raw {
                n += 1;
            }
        }
    }
    for (at, m) in text.match_indices("io::stderr()") {
        if !text[at + m.len()..].starts_with(".is_terminal()") {
            n += 1;
        }
    }
    n
}

fn ratchet(list: &str, what: &str, count: fn(&str) -> usize) {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let allowed = parse_allowlist(
        &std::fs::read_to_string(manifest.join(list)).expect("the allowlist reads"),
    )
    .expect("the allowlist parses");
    let mut files = Vec::new();
    collect_rs(&manifest.join("src"), &mut files);
    let mut counts = BTreeMap::new();
    for file in &files {
        let rel = file
            .strip_prefix(manifest)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let n = count(&std::fs::read_to_string(file).expect("a src file reads"));
        if n > 0 {
            counts.insert(rel, n);
        }
    }
    let mut problems = Vec::new();
    for (rel, n) in &counts {
        let allow = allowed.get(rel).copied().unwrap_or(0);
        if *n > allow {
            problems.push(format!("{rel}: {n} {what}, allowed {allow}"));
        } else if *n < allow {
            problems.push(format!(
                "{rel}: {n} {what}, allowance {allow}; lower it in {list}"
            ));
        }
    }
    for (rel, allow) in &allowed {
        if !counts.contains_key(rel) && *allow > 0 {
            problems.push(format!(
                "{rel}: allowed {allow} but has none; remove it from {list}"
            ));
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn every_display_cut_in_src_goes_through_secret_input() {
    ratchet(
        "tests/display_cut_allowlist.txt",
        "text cuts outside secret_input::head/head_bytes/tail/clip",
        count_cuts,
    );
}

#[test]
fn every_stderr_write_in_src_goes_through_the_scrubbing_writer() {
    ratchet(
        "tests/stderr_write_allowlist.txt",
        "raw stderr writes (use seprint!/seprintln!)",
        count_stderr_writes,
    );
}

#[test]
fn the_scanners_count_what_they_should() {
    assert_eq!(
        count_stderr_writes("eprintln!(\"x\"); crate::seprintln!(\"y\")"),
        1
    );
    assert_eq!(count_stderr_writes("eprint!(\"x\"); seprint!(\"y\")"), 1);
    assert_eq!(
        count_stderr_writes("std::io::stderr().is_terminal(); std::io::stderr().lock()"),
        1
    );
    assert_eq!(count_cuts("s.chars().take(3); t.is_char_boundary(1)"), 2);
    assert!(parse_allowlist("src/x.rs: 1:").is_err());
}

// ════════════════════════════════════════════════════════════════════════
// The cut, exhaustively
// ════════════════════════════════════════════════════════════════════════

/// Every piece of `secret` of 3 or more characters.
fn pieces(secret: &str) -> Vec<String> {
    let chars: Vec<char> = secret.chars().collect();
    let mut out = Vec::new();
    for a in 0..chars.len() {
        for b in a + 3..=chars.len() {
            out.push(chars[a..b].iter().collect());
        }
    }
    out
}

#[test]
fn no_cut_position_shows_a_piece_of_a_secret() {
    let _g = lock();
    si::clear();
    // Secrets in every length tier from 4 up, in quotes and between words.
    let secrets = [
        "Kq7w",
        "Kq7wZ",
        "Zq7xK9",
        "Zq7xK9pLm2Vw",
        "9f86d081884c7d659a2f",
    ];
    for secret in secrets {
        si::clear();
        assert!(si::register(secret));
        // Texts where the secret stands as its tier hides it (a 4- or
        // 5-character one only as a word).
        let mut texts = vec![
            secret.to_string(),
            format!("got \"{secret}\" here"),
            format!("pre ({secret}) post and more text"),
        ];
        if secret.chars().count() >= 6 {
            texts.push(format!("{secret}{secret}"));
            texts.push(format!("ab{secret}cd"));
        }
        for text in texts {
            let total = text.chars().count();
            for max in 0..=total + 1 {
                let h = si::head(&text, max);
                let c = si::clip(&text, max.max(3), "...");
                let t = si::tail(&text, max);
                for shown in [&h.text, &c, &t.text] {
                    for p in pieces(secret) {
                        assert!(
                            !shown.contains(p.as_str()),
                            "a cut at {max} of {text:?} shows {p:?}: {shown:?}"
                        );
                    }
                }
                assert!(h.text.chars().count() <= max.max(1) + "[REDACTED]".len());
            }
        }
    }
    si::clear();
    // With nothing registered the cut is a plain cut.
    assert_eq!(si::head("abcdef", 3).text, "abc");
    assert!(si::head("abcdef", 3).cut);
    assert_eq!(si::clip("abcdefgh", 6, "..."), "abc...");
    assert_eq!(si::tail("abcdef", 2).text, "ef");
}

// ════════════════════════════════════════════════════════════════════════
// Structured output stays valid: a differential check
// ════════════════════════════════════════════════════════════════════════

/// A small deterministic generator (no dependency, stable across platforms).
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 33
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

fn scalar(r: &mut Lcg) -> Value {
    match r.below(9) {
        0 => Value::Null,
        1 => Value::Bool(r.below(2) == 0),
        2 => Value::Int(r.below(10_000) as i64),
        3 => Value::Int(1_734_000_000_000 + r.below(999_999_999) as i64),
        4 => Value::Float(r.below(1_000_000) as f64 + 0.5),
        5 => Value::Float((r.below(999_999) as f64) / 1_000_000.0),
        6 => Value::Int(2000 + r.below(40) as i64),
        7 => {
            let words = ["true", "null", "2024", "alpha", "server01", "x", "1"];
            Value::Str(words[r.below(words.len() as u64) as usize].to_string())
        }
        _ => Value::Str(format!("id-{}-{}", r.below(1000), r.below(100_000))),
    }
}

fn tree(r: &mut Lcg, depth: u32) -> Value {
    if depth == 0 || r.below(3) == 0 {
        return scalar(r);
    }
    if r.below(2) == 0 {
        Value::Array((0..1 + r.below(4)).map(|_| tree(r, depth - 1)).collect())
    } else {
        let mut m = BTreeMap::new();
        for i in 0..1 + r.below(4) {
            let key = if r.below(5) == 0 {
                match scalar(r) {
                    Value::Str(s) => s,
                    other => other.to_display_string(),
                }
            } else {
                format!("k{i}")
            };
            m.insert(key, tree(r, depth - 1));
        }
        Value::Record(m)
    }
}

/// The texts of the scalars of `v`, as the renderers write them.
fn scalar_texts(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Array(items) => items.iter().for_each(|i| scalar_texts(i, out)),
        Value::Record(m) => {
            for (k, x) in m {
                out.push(k.clone());
                scalar_texts(x, out);
            }
        }
        Value::Str(s) => out.push(s.clone()),
        Value::Float(x) => {
            out.push(x.to_string());
            out.push(ironshell::value::float_text(*x));
        }
        other => out.push(other.to_display_string()),
    }
}

/// A secret drawn from the tree's own scalars: a whole text, or a run of 4 or
/// 6+ characters inside one (a digit run inside a number).
fn draw_secret(r: &mut Lcg, v: &Value) -> Option<String> {
    let mut texts = Vec::new();
    scalar_texts(v, &mut texts);
    texts.retain(|t| !t.is_empty() && t != "[REDACTED]");
    if texts.is_empty() {
        return None;
    }
    let t: Vec<char> = texts[r.below(texts.len() as u64) as usize]
        .chars()
        .collect();
    let want = match r.below(3) {
        0 => t.len(),
        1 => 4.min(t.len()),
        _ => 6.min(t.len()),
    };
    let start = r.below((t.len() - want + 1) as u64) as usize;
    let s: String = t[start..start + want].iter().collect();
    (!s.trim().is_empty()).then_some(s)
}

#[test]
fn structured_output_of_a_scrubbed_tree_parses_and_shows_no_secret() {
    let _g = lock();
    let mut r = Lcg(0x5eed_104b);
    let mut checked = 0;
    for _ in 0..400 {
        let v = tree(&mut r, 4);
        let Some(secret) = draw_secret(&mut r, &v) else {
            continue;
        };
        si::clear();
        if !si::register(&secret) {
            continue;
        }
        let scrubbed = si::scrub_value_owned(v.clone());
        let json = ironshell::builtins::render_canonical(&scrubbed).expect("renders");
        let parsed: Result<serde_json::Value, _> = serde_json::from_str(&json);
        assert!(
            parsed.is_ok(),
            "secret {secret:?} made invalid JSON: {json}\nfrom {v:?}"
        );
        assert!(
            !si::holds_secret(&json),
            "secret {secret:?} shows in {json}"
        );
        // The JSON scrub of a serde tree keeps it valid too.
        let mut raw: serde_json::Value =
            serde_json::from_str(&ironshell::builtins::render_canonical(&v).unwrap()).unwrap();
        si::scrub_json(&mut raw);
        let text = raw.to_string();
        assert!(serde_json::from_str::<serde_json::Value>(&text).is_ok());
        assert!(
            !si::holds_secret(&text),
            "secret {secret:?} shows in {text}"
        );
        checked += 1;
    }
    si::clear();
    assert!(checked > 300, "only {checked} trees were checked");
}

// ════════════════════════════════════════════════════════════════════════
// The binary
// ════════════════════════════════════════════════════════════════════════

struct Out {
    stdout: String,
    stderr: String,
    code: Option<i32>,
}

impl Out {
    fn all(&self) -> String {
        format!("{}\n{}", self.stdout, self.stderr)
    }
}

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "ish_r104b_{}_{tag}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn command(dir: &Path, args: &[&str], envs: &[(&str, &str)]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ish"));
    cmd.args(args)
        .current_dir(dir)
        .env("IRONSHELL_SESSION_DIR", dir.join("session"))
        .env("IRONSHELL_DATA_HOME", dir.join("data"))
        .env("IRONSHELL_CONFIG_HOME", dir.join("config"))
        .env("IRONSHELL_CACHE_HOME", dir.join("cache"))
        .env("NO_COLOR", "1")
        .env_remove("IRONSHELL_MODE")
        .env_remove("IRONSHELL_REDACT")
        .env_remove("IRONSHELL_DETERMINISTIC")
        .env_remove("IRONSHELL_JOURNAL")
        .env_remove("IRONSHELL_WORKSPACE")
        .env_remove("IRONSHELL_AI")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd
}

fn ish(dir: &Path, args: &[&str], stdin: &str, envs: &[(&str, &str)]) -> Out {
    let mut child = command(dir, args, envs).spawn().expect("spawn ish");
    {
        let mut si = child.stdin.take().unwrap();
        let _ = si.write_all(stdin.as_bytes());
    }
    let mut so = child.stdout.take().unwrap();
    let mut se = child.stderr.take().unwrap();
    let to = std::thread::spawn(move || {
        let mut s = Vec::new();
        let _ = so.read_to_end(&mut s);
        s
    });
    let te = std::thread::spawn(move || {
        let mut s = Vec::new();
        let _ = se.read_to_end(&mut s);
        s
    });
    let started = Instant::now();
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        if started.elapsed() > DEADLINE {
            let _ = child.kill();
            let _ = child.wait();
            panic!("ish {args:?} ran past {DEADLINE:?}");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    Out {
        stdout: String::from_utf8_lossy(&to.join().unwrap()).into_owned(),
        stderr: String::from_utf8_lossy(&te.join().unwrap()).into_owned(),
        code: status.code(),
    }
}

fn files_under(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(files_under(&p));
        } else if let Ok(bytes) = std::fs::read(&p) {
            out.push((p, bytes));
        }
    }
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(bytes))
}

/// No piece of `secret` of `min` or more characters in `text`.
fn no_piece(text: &str, secret: &str, min: usize, what: &str) {
    let chars: Vec<char> = secret.chars().collect();
    for a in 0..chars.len() {
        for b in a + min..=chars.len() {
            let p: String = chars[a..b].iter().collect();
            assert!(
                !text.contains(&p),
                "{what}: shows {p:?} of the secret:\n{text}"
            );
        }
    }
}

#[test]
fn cut_error_previews_show_no_start_of_a_secret() {
    let dir = scratch("cuts");
    let hex = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a0g";
    let token = "tok_Zq7xK9pLm2Vw8Rt5Yx3Qa1Bc4De6Fg7Hj9Kl2Mn4Pq6Rs8Tv1Wx3Yz5Ab7Cd9Ef2Gh4Jk6Lm8Np1Qr3St5Uv7Wx9Yz";
    for secret in [hex, token] {
        for code in [
            "s = secret_read(); hex_decode(s)",
            r#"s = secret_read(); match s { "a" => 1 }"#,
            r#"s = secret_read(); regex_match("x", s + "(")"#,
            r#"s = secret_read(); regex_replace("x", s + "[", "y")"#,
            r#"s = secret_read(); input_table([{a: s}])"#,
        ] {
            for args in [vec!["-c", code], vec!["--deterministic", "-c", code]] {
                let out = ish(&dir, &args, &format!("{secret}\n"), &[]);
                no_piece(&out.all(), secret, 8, code);
            }
        }
    }
}

#[test]
fn prompts_menus_and_trace_show_no_secret() {
    let dir = scratch("prompts");
    let probes = [
        "s = secret_read(); trace(s)",
        r#"s = secret_read(); input_confirm("Use " + s + "? ")"#,
        "s = secret_read(); input_read_line(s)",
        r#"s = secret_read(); input_read_line("Token " + s + "? ")"#,
        r#"s = secret_read(); input_select(s, ["a", s])"#,
        r#"s = secret_read(); input_multiselect("x", [s, "b"])"#,
        "s = secret_read(); input_number(s)",
        "s = secret_read(); input_date(s)",
        "s = secret_read(); input_autocomplete(s, [s])",
        "s = secret_read(); input_timeout(s, 1000)",
        r#"s = secret_read(); input_form([{name: "a", label: s}])"#,
        "s = secret_read(); input_table([{a: s}])",
        "s = secret_read(); input_read_char(s)",
        "s = secret_read(); prompt(s)",
        "s = secret_read(); debug(s)",
    ];
    // The answers after the secret: a wrong one first, so an error line that
    // echoes the answer or the prompt is printed too.
    let stdin = format!("{SECRET}\n{SECRET}\n{SECRET}\n1\ny\n");
    for p in probes {
        for args in [vec!["-c", p], vec!["--deterministic", "-c", p]] {
            for redact in ["on", "off"] {
                let out = ish(&dir, &args, &stdin, &[("IRONSHELL_REDACT", redact)]);
                assert!(
                    !out.all().contains(SECRET),
                    "{p}: the secret shows:\n{}",
                    out.all()
                );
            }
        }
    }
}

#[test]
fn deterministic_json_stays_valid_when_the_secret_is_a_literal_or_a_digit_run() {
    let dir = scratch("detjson");
    for (secret, code) in [
        ("true", "p = secret_read(); [{active: true, n: 1}]"),
        ("false", "p = secret_read(); [{active: false}]"),
        ("null", "p = secret_read(); [{x: null}]"),
        (
            "482913",
            "p = secret_read(); [{ts: 1734482913123, f: 482913.5}]",
        ),
        ("123456", "p = secret_read(); [{share: 0.123456}]"),
        ("2024", "p = secret_read(); {fy: 2024.5, d: \"2024-12-14\"}"),
        (
            "1734482913",
            "p = secret_read(); [1734482913, 1734482913123]",
        ),
    ] {
        let out = ish(
            &dir,
            &["--deterministic", "-c", code],
            &format!("{secret}\n"),
            &[],
        );
        assert_eq!(out.code, Some(0), "{code}: {}", out.all());
        let v: Result<serde_json::Value, _> = serde_json::from_str(out.stdout.trim());
        assert!(v.is_ok(), "{secret}: invalid JSON: {}", out.stdout);
        assert!(
            out.stdout.contains("[REDACTED]"),
            "{secret}: {}",
            out.stdout
        );
        // AECON and the human printer keep the value's structure too.
        let out = ish(&dir, &["-c", code], &format!("{secret}\n"), &[]);
        assert_eq!(out.code, Some(0), "{code}: {}", out.all());
    }
}

#[test]
fn the_journal_on_disk_keeps_no_secret_path_contents_or_plain_digest() {
    let dir = scratch("journal");
    let env = [("IRONSHELL_JOURNAL", "on")];
    let out = ish(
        &dir,
        &[
            "-b",
            "-c",
            r#"read -s P; touch "$P"; mkdir "d$P"; echo "$P" | tee "f$P" > /dev/null; echo "$P" > t.txt; echo ok"#,
        ],
        &format!("{SECRET}\n"),
        &env,
    );
    assert!(out.stdout.contains("ok"), "{}", out.all());
    let out = ish(
        &dir,
        &[
            "-c",
            r#"s = secret_read(); file.write("u.txt", s); file.write("u.txt", "x"); file.write("w.txt", s + "\n"); "done""#,
        ],
        &format!("{SECRET}\n"),
        &env,
    );
    assert!(out.stdout.contains("done"), "{}", out.all());
    let session = files_under(&dir.join("session"));
    assert!(!session.is_empty(), "the journal wrote nothing");
    let digests = [
        sha256_hex(SECRET.as_bytes()),
        sha256_hex(format!("{SECRET}\n").as_bytes()),
        sha256_hex(format!("{SECRET}\r\n").as_bytes()),
    ];
    for (p, bytes) in &session {
        let text = String::from_utf8_lossy(bytes);
        assert!(
            !text.contains(SECRET),
            "{} holds the secret: {text}",
            p.display()
        );
        for d in &digests {
            assert!(
                !text.contains(d.as_str()),
                "{} holds a plain digest",
                p.display()
            );
        }
    }
    // This process could still undo; a later one reports why it cannot.
    let out = ish(&dir, &["-c", "journal().entries | len"], "", &env);
    assert_eq!(out.code, Some(0), "{}", out.all());
}

#[test]
fn a_killed_transaction_leaves_no_copy_of_the_secret_and_a_live_one_rolls_back() {
    let dir = scratch("tx");
    let ws = dir.to_string_lossy().into_owned();
    let env = [("IRONSHELL_WORKSPACE", ws.as_str())];
    // A rollback in the same process restores the secret file from memory.
    let out = ish(
        &dir,
        &[
            "-c",
            r#"s = secret_read(); file.write("t.txt", s); tx_begin(); file.write("t.txt", "x"); tx_rollback(); "rolled""#,
        ],
        &format!("{SECRET}\n"),
        &env,
    );
    assert!(out.stdout.contains("rolled"), "{}", out.all());
    assert_eq!(std::fs::read_to_string(dir.join("t.txt")).unwrap(), SECRET);
    // A process killed inside the transaction leaves no copy on disk.
    let mut child = command(
        &dir,
        &[
            "-c",
            r#"s = secret_read(); file.write("k.txt", s); tx_begin(); file.write("k.txt", "x"); file.write("ready.txt", "1"); sleep(20)"#,
        ],
        &env,
    )
    .stdout(Stdio::null())
    .stderr(Stdio::null())
    .spawn()
    .expect("spawn ish");
    {
        let mut stdin = child.stdin.take().unwrap();
        let _ = stdin.write_all(format!("{SECRET}\n").as_bytes());
    }
    let started = Instant::now();
    while !dir.join("ready.txt").exists() {
        assert!(
            started.elapsed() < DEADLINE,
            "the transaction never got going"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = child.kill();
    let _ = child.wait();
    let state = files_under(&dir.join(".ironshell"));
    assert!(
        state.iter().any(|(p, _)| p.ends_with("undo.jsonl")),
        "the transaction left no record: {state:?}"
    );
    for (p, bytes) in &state {
        assert!(
            !String::from_utf8_lossy(bytes).contains(SECRET),
            "{} holds the secret",
            p.display()
        );
    }
    // A later process reports the change it cannot put back, and why.
    let out = ish(&dir, &["-c", "tx_rollback()"], "", &env);
    assert!(
        out.all().contains("entered privately"),
        "the stale rollback does not say why: {}",
        out.all()
    );
}

#[test]
fn an_approval_names_each_secret_by_a_tag() {
    let dir = scratch("approval");
    let ws = dir.to_string_lossy().into_owned();
    let out = ish(
        &dir,
        &[
            "--agent",
            "--workspace",
            &ws,
            "-b",
            "-c",
            r#"read -s A; read -s B; env printf %s "$A"; env printf %s "$B"; env printf x "$A""#,
        ],
        "Zq7xK9pLm2Vw\nAb3dEf6gHi9k\n",
        &[],
    );
    let all = out.all();
    assert!(
        !all.contains("Zq7xK9pLm2Vw") && !all.contains("Ab3dEf6gHi9k"),
        "{all}"
    );
    let tags: Vec<&str> = all
        .match_indices("[REDACTED:")
        .map(|(i, _)| &all[i..i + 15])
        .collect();
    assert!(tags.len() >= 3, "no tags in: {all}");
    let distinct: std::collections::BTreeSet<&str> = tags.iter().copied().collect();
    assert_eq!(distinct.len(), 2, "two secrets, two tags: {tags:?}");
}

#[test]
fn thirty_unrelated_outputs_are_the_same_with_a_secret_registered() {
    let dir = scratch("same");
    let exprs = [
        "[1, 2, 3] | map(fn(x) => x * 2)",
        "{a: 1, b: true, c: null, d: 2.5}",
        "range(0, 12) | map(fn(i) => {i: i, sq: i * i})",
        r#""hello world" | upper"#,
        r#"date_add("2024-02-28", 1, "days")"#,
        r#"semver_bump("v1.2.3", "minor")"#,
        r#"[{name: "a", n: 1734482913123}, {name: "b", n: 42}]"#,
        "format_bytes(1536)",
        "math.sqrt(16)",
        r#"to_csv([{a: 1, b: "x"}])"#,
    ];
    let mut compared = 0;
    for mode in [&[][..], &["--deterministic"][..]] {
        for e in exprs {
            let mut plain: Vec<&str> = mode.to_vec();
            plain.extend(["-c", e]);
            let with = format!("s = secret_read(); {e}");
            let mut secret: Vec<&str> = mode.to_vec();
            secret.extend(["-c", with.as_str()]);
            let a = ish(&dir, &plain, "", &[]);
            let b = ish(&dir, &secret, &format!("{SECRET}\n"), &[]);
            assert_eq!(a.stdout, b.stdout, "{mode:?} {e}");
            // The one difference is secret_read's own prompt.
            let b_err = b.stderr.strip_prefix("Secret: ").unwrap_or(&b.stderr);
            assert_eq!(a.stderr, b_err, "{mode:?} {e}");
            assert_eq!(a.code, b.code, "{mode:?} {e}");
            compared += 1;
        }
    }
    let ws = dir.to_string_lossy().into_owned();
    for cmd in [
        "echo hello",
        "printf '%s\\n' a b c",
        "seq 1 5",
        "echo $((6*7))",
        "printf '%5.2f\\n' 3.14159",
        "echo true false null",
        "basename /a/b/c.txt",
        "echo 2024-12-14",
        "printf 'x=%d\\n' 1734482913123",
        "echo done; echo INFO 1",
    ] {
        let with = format!("read -s P; {cmd}");
        let args = |c: &str| -> Vec<String> {
            ["--agent", "--workspace", ws.as_str(), "-b", "-c", c]
                .iter()
                .map(|s| s.to_string())
                .collect()
        };
        let pa = args(cmd);
        let pb = args(&with);
        let a = ish(
            &dir,
            &pa.iter().map(String::as_str).collect::<Vec<_>>(),
            "",
            &[],
        );
        let b = ish(
            &dir,
            &pb.iter().map(String::as_str).collect::<Vec<_>>(),
            &format!("{SECRET}\n"),
            &[],
        );
        assert_eq!(a.stdout, b.stdout, "agent {cmd}");
        assert_eq!(a.code, b.code, "agent {cmd}");
        compared += 1;
    }
    assert_eq!(compared, 30);
}
