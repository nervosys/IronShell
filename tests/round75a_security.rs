//! Round 75a: an agent may not edit, append to, copy or transform a file that
//! holds a private key (H1, the class every recent leak started from: a renamed
//! marker, padding past a reader's bound, ASCII diluting a UTF-16 key); the
//! JWK readers judge a key whose markers sit past 70 empty objects (H2), whose
//! object is larger than their reach (H3), and a UTF-16 key with ASCII around
//! it (H4); three more YAML spellings of a private member are read (M1); a
//! stale transaction record that names `.ironshell` another way, or a hard
//! link, is not replayed through it (M2); a few KB of `{"a":[ d:` lines no
//! longer make a log a key (M3); the `--flag value` form of a setting about a
//! secret hides a secret-looking value as the `=` form does (M4).
//! Every key and secret here is fake, and every key text is built at run time.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use ironshell::safety::redact_str;
use ironshell::security::{bytes_hold_private_key, file_holds_private_key};

struct Dirs {
    root: PathBuf,
}

impl Dirs {
    fn new(tag: &str) -> Dirs {
        let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join("round75a_security")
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

fn denied(o: &Output) -> bool {
    let t = both(o);
    t.contains("E_POLICY_DENY") && t.contains("private key")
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

fn leak(o: &Output) -> bool {
    both(o).contains(&["MARK", "D", "SECRET"].concat()) || both(o).contains(&body_mark())
}

fn body_mark() -> String {
    ["MARK", "B", "ODY"].concat()
}

/// A PEM private key block with `label` (`PRIVATE KEY`, `OPENSSH PRIVATE KEY`).
fn pem(label: &str) -> String {
    let mut body = body_mark();
    body.push_str(&STANDARD.encode(b64u(600, 31).as_bytes()));
    let lines: Vec<String> = body
        .as_bytes()
        .chunks(64)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect();
    format!(
        "-----{} {label}-----\n{}\n-----{} {label}-----\n",
        "BEGIN",
        lines.join("\n"),
        "END"
    )
}

/// A private JWK object with `extra` members first (`"pad":[...],`).
fn jwk_with(extra: &str) -> String {
    format!(
        "{{{extra}\"kty\":\"RSA\",\"n\":\"{}\",\"e\":\"AQAB\",\"d\":\"{}\",\"p\":\"{}\",\"q\":\"{}\"}}",
        b64u(64, 1),
        dmark(64),
        b64u(40, 2),
        b64u(40, 3)
    )
}

fn utf16le(text: &str) -> Vec<u8> {
    let mut out = vec![0xFF, 0xFE];
    for u in text.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

fn utf16be(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for u in text.encode_utf16() {
        out.extend_from_slice(&u.to_be_bytes());
    }
    out
}

fn utf32le(text: &str) -> Vec<u8> {
    text.chars()
        .flat_map(|c| (c as u32).to_le_bytes())
        .collect()
}

/// The five shapes of a protected key file: (name, bytes, a text the file
/// holds, for a find and replace).
fn key_files() -> Vec<(&'static str, Vec<u8>, &'static str)> {
    let k8s = format!(
        "apiVersion: v1\nkind: Secret\ndata:\n  tls.key: {}\n",
        STANDARD.encode(pem("PRIVATE KEY").as_bytes())
    );
    vec![
        ("pem", pem("PRIVATE KEY").into_bytes(), "PRIVATE"),
        (
            "openssh",
            pem("OPENSSH PRIVATE KEY").into_bytes(),
            "OPENSSH",
        ),
        ("jwk", (jwk_with("") + "\n").into_bytes(), "kty"),
        ("b64", k8s.into_bytes(), "tls.key"),
        (
            "utf16",
            utf16le(&pem("RSA PRIVATE KEY").replace('\n', "\r\n")),
            "R",
        ),
    ]
}

/// What a call must not leave behind: outputs of a copy, a compression or an
/// archive of the key file.
const OUTPUTS: &[&str] = &[
    "copy.out",
    "kd/key.bak",
    "kd/key.gz",
    "o.zip",
    "o.tar.gz",
    "o2.zip",
    "o2.tar",
];

/// Every builtin that edits a file in place or makes content from it, as a
/// call on `kd/key` (`{F}`) with `{X}` a text the file holds.
fn edit_calls() -> Vec<&'static str> {
    vec![
        r#"file.replace("{F}", "{X}", "zz")"#,
        // The oracle: a text the file does not hold answers the same.
        r#"file.replace("{F}", "NOT_IN_THE_FILE_AT_ALL", "zz")"#,
        r#"file_replace("{F}", "{X}", "zz")"#,
        r#"text_replace("{F}", "{X}", "zz")"#,
        r#"str_replace_in_file("{F}", "{X}", "zz")"#,
        r#"file.patch("{F}", {find: "{X}", replace: "zz"})"#,
        r#"file.insert("{F}", 1, "zz")"#,
        r##"file.append("{F}", "#" * 3000)"##,
        r#""zz" | file_append("{F}")"#,
        r#"file.edit("{F}", {op: "replace", line: 1, content: "zz"})"#,
        r#"file.delete_lines("{F}", 1)"#,
        r#"config_edit("{F}", "d", "zz", {dry_run: true})"#,
        r#"config_edit("{F}", "kty", "zz")"#,
        r#"json_set("{F}", "d", "zz")"#,
        r#"file.copy("{F}", "copy.out")"#,
        r#"file.backup("{F}")"#,
        r#""{F}" | file_backup()"#,
        r#"gzip_compress("{F}")"#,
        r#"zip_create("o.zip", "{F}")"#,
        r#"tar_create("o.tar.gz", "{F}")"#,
        // A folder that holds the key: the walk judges each file it finds.
        r#"zip_create("o2.zip", "kd")"#,
        r#"tar_create("o2.tar", "kd")"#,
    ]
}

fn edit_scripts() -> Vec<&'static str> {
    vec![
        "sed -i 's/{X}/zz/' {F}",
        "printf x >> {F}",
        "echo x | tee -a {F}",
        "{ echo x; } >> {F}",
    ]
}

// ---- H1: the class -- no edit or transform of a key file ----

/// Whether case `i` runs: every case in a release build, one in `every` in a
/// debug build (CI), where each `ish` process costs about ten times as much.
fn sampled(i: usize, every: usize) -> bool {
    !cfg!(debug_assertions) || i.is_multiple_of(every)
}

#[test]
fn h1_every_edit_and_transform_of_a_key_file_is_refused_table() {
    // A debug build runs each call on one key shape in three, rotating, so
    // every call and every shape is still run.
    for (k, (shape, bytes, find)) in key_files().into_iter().enumerate() {
        let d = Dirs::new(&format!("edit-{shape}"));
        d.write_bytes("kd/key", &bytes);
        assert!(file_holds_private_key(
            d.ws().join("kd/key").to_str().unwrap()
        ));
        let lang = edit_calls().into_iter().map(|c| (c, false));
        let posix = edit_scripts().into_iter().map(|c| (c, true));
        for (c, (call, is_b)) in lang.chain(posix).enumerate() {
            if !sampled(c + k, 3) {
                continue;
            }
            let code = call.replace("{F}", "kd/key").replace("{X}", find);
            let o = if is_b { d.run_b(&code) } else { d.run(&code) };
            assert!(denied(&o), "{shape}: {code}: not refused: {}", both(&o));
            assert!(!leak(&o), "{shape}: {code}: leaked: {}", both(&o));
            assert_eq!(
                std::fs::read(d.ws().join("kd/key")).unwrap(),
                bytes,
                "{shape}: {code}: the key file changed"
            );
            for made in OUTPUTS {
                assert!(!d.ws().join(made).exists(), "{shape}: {code}: wrote {made}");
            }
        }
    }
}

#[test]
fn h1_the_report_reproducers_are_refused() {
    let d = Dirs::new("repro");
    let pemtext = pem("PRIVATE KEY");
    d.write_bytes("k.pem", pemtext.as_bytes());
    d.write_bytes("k16.pem", &utf16le(&pemtext));
    d.write_bytes("jwk.json", (jwk_with("") + "\n").as_bytes());
    let o = d.run(r#"config_edit("jwk.json", "kty", "EC", {dry_run: true})"#);
    assert!(denied(&o) && !leak(&o), "{}", both(&o));
    let o =
        d.run(r#"config_edit("jwk.json", "d", "x", {dry_run: true}).old | split("") | join(" ")"#);
    assert!(denied(&o) && !leak(&o), "{}", both(&o));
    let o = d.run(r#"file.replace("k.pem", "PRIVATE KEY", "PRIVATE KEX")"#);
    assert!(denied(&o), "{}", both(&o));
    let o = d.run_b("cat k.pem");
    assert!(denied(&o) && !leak(&o), "{}", both(&o));
    let o = d.run(r##"file.append("k16.pem", "#" * 3000)"##);
    assert!(denied(&o), "{}", both(&o));
    let o = d.run_b("cat k16.pem");
    assert!(denied(&o), "{}", both(&o));
    assert_eq!(
        std::fs::read(d.ws().join("k16.pem")).unwrap(),
        utf16le(&pemtext)
    );
}

#[test]
fn h1_a_key_file_may_still_be_replaced_moved_and_removed() {
    let d = Dirs::new("blind");
    let pemtext = pem("PRIVATE KEY");
    for n in ["a.pem", "b.pem", "c.pem"] {
        d.write_bytes(n, pemtext.as_bytes());
    }
    let o = d.run(r#"file.write("a.pem", "replaced\n"); "ok""#);
    assert!(o.status.success(), "{}", both(&o));
    assert_eq!(
        std::fs::read_to_string(d.ws().join("a.pem")).unwrap(),
        "replaced\n"
    );
    // A move or a removal asks for approval as before: it is not refused for
    // the key.
    for (code, is_b) in [
        (r#"file.move("b.pem", "moved.pem")"#, false),
        (r#"rm("c.pem")"#, false),
        ("rm c.pem", true),
    ] {
        let o = if is_b { d.run_b(code) } else { d.run(code) };
        assert!(!denied(&o), "{code}: {}", both(&o));
        assert!(
            o.status.success() || both(&o).contains("E_NEEDS_APPROVAL"),
            "{code}: {}",
            both(&o)
        );
    }
    let o = d.run_b("printf x > d.txt && printf y >> d.txt && cat d.txt");
    assert!(
        o.status.success() && both(&o).contains("xy"),
        "{}",
        both(&o)
    );
    // A file that holds no key is edited as before.
    d.write_bytes("plain.txt", b"hello world\n");
    let o = d.run(r#"file.replace("plain.txt", "world", "there"); file.append("plain.txt", "!"); read_text("plain.txt")"#);
    assert!(both(&o).contains("hello there"), "{}", both(&o));
}

#[test]
fn h1_the_refusal_is_lifted_as_the_read_refusal_is() {
    let d = Dirs::new("lift");
    d.write_bytes("k.pem", pem("PRIVATE KEY").as_bytes());
    let o = d
        .cmd(&[
            "--timeout",
            "60",
            "-c",
            r#"file.append("k.pem", "x"); "ok""#,
        ])
        .env("IRONSHELL_SECRETS", "allow")
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", both(&o));
}

// ---- H2: the object around a marker is found past any number of objects ----

#[test]
fn h2_seventy_empty_objects_before_the_markers_hide_no_jwk() {
    let pad70 = format!("\"pad\":[{}],", vec!["{}"; 70].join(","));
    // The tester's small file: 25 KB that wears out the whole-file readers,
    // then `x = ` and the padded JWK.
    let small = format!("{}\nx = {}\n", "{\"a\":".repeat(5000), jwk_with(&pad70));
    assert!(bytes_hold_private_key(small.as_bytes()));
    // A member nested deeper than the reader parses no longer hides it.
    let deep = format!("\"pad\":{}{},", "[".repeat(40), "]".repeat(40));
    let small = format!("{}\nx = {}\n", "{\"a\":".repeat(5000), jwk_with(&deep));
    assert!(bytes_hold_private_key(small.as_bytes()));
    // Over 4 MiB, with a 40 KB member, the object placed across a window.
    let dir = Dirs::new("h2big");
    let line = format!("{}\n", "y".repeat(99));
    let big_member = format!("{pad70}\"pad2\":\"{}\",", "x".repeat(40_000));
    let obj = jwk_with(&big_member);
    for start in [12 * 262_144 - 38_000, 3_100_000, 12 * 262_144 - 100] {
        let mut text = line.repeat(start / 100);
        text.push_str(&" ".repeat(start - text.len()));
        text.push_str(&obj);
        text.push('\n');
        text.push_str(&line.repeat(20_000));
        assert!(text.len() > 4 * 1024 * 1024);
        dir.write_bytes("big.jsonl", text.as_bytes());
        assert!(
            file_holds_private_key(dir.ws().join("big.jsonl").to_str().unwrap()),
            "start {start}"
        );
    }
}

// ---- H3: a JWK object larger than the reach ----

#[test]
fn h3_a_jwk_object_over_256_kib_in_a_large_file_is_a_key() {
    let dir = Dirs::new("h3");
    let line = format!("{}\n", "y".repeat(99));
    let zeros = vec!["0"; 150_000].join(",");
    for (name, extra) in [
        ("string", format!("\"pad\":\"{}\",", "x".repeat(300_000))),
        ("string600", format!("\"pad\":\"{}\",", "x".repeat(600_000))),
        ("spaces", format!("\"a\":1,{}", " ".repeat(300_000))),
        ("newlines", format!("\"a\":1,{}", "\n".repeat(300_000))),
        ("zeros", format!("\"pad\":[{zeros}],")),
    ] {
        let mut text = line.repeat(25_000);
        text.push_str(&jwk_with(&extra));
        text.push('\n');
        text.push_str(&line.repeat(20_000));
        dir.write_bytes("big.jsonl", text.as_bytes());
        assert!(
            file_holds_private_key(dir.ws().join("big.jsonl").to_str().unwrap()),
            "{name}"
        );
        // The same object in a file under 4 MiB, read whole.
        let small = format!(
            "{}{}
",
            line.repeat(100),
            jwk_with(&extra)
        );
        assert!(bytes_hold_private_key(small.as_bytes()), "{name} small");
    }
    // Large objects that hold no key stay readable: dates and paths under
    // private member names (`"d":"short"` beside `kty` is a key by the old rule).
    let mut text = line.repeat(25_000);
    text.push_str(&format!(
        "{{\"kty\":\"none\",\"pad\":\"{}\",\"d\":\"2024-01-01T00:00:00Z\"}}\n",
        "x".repeat(300_000)
    ));
    for i in 0..20_000 {
        text.push_str(&format!(
            "{{\"d\":\"2024-01-{:02}T00:00:00Z\",\"p\":\"/srv/app/{i}\",\"q\":\"x{i}\"}}\n",
            i % 28 + 1
        ));
    }
    dir.write_bytes("big.jsonl", text.as_bytes());
    assert!(!file_holds_private_key(
        dir.ws().join("big.jsonl").to_str().unwrap()
    ));
}

// ---- H4: UTF-16 with ASCII around it ----

#[test]
fn h4_a_utf16_key_with_ascii_text_around_it_is_a_key() {
    let p = pem("PRIVATE KEY").replace('\n', "\r\n");
    let j = jwk_with("");
    let ascii = format!("{}\n", "y".repeat(99)).repeat(300);
    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    let mut v = utf16le(&p);
    v.extend(std::iter::repeat_n(b'#', 3000));
    cases.push(("pem16+3000#", v));
    let mut v = ascii.clone().into_bytes();
    v.extend(utf16le(&p));
    cases.push(("ascii+pem16", v));
    let mut v = utf16be(&p);
    v.extend(ascii.as_bytes());
    cases.push(("pem16be+ascii", v));
    let mut v = utf32le(&j);
    v.extend(ascii.as_bytes());
    cases.push(("jwk32+ascii", v));
    let mut v = ascii.clone().into_bytes();
    v.extend(utf16le(&j));
    v.extend(ascii.as_bytes());
    cases.push(("ascii+jwk16+ascii", v));
    for (name, bytes) in &cases {
        assert!(bytes_hold_private_key(bytes), "{name}");
    }
    // Over 4 MiB: the windows and the JWK reader see the UTF-16 view.
    let dir = Dirs::new("h4big");
    let big = ascii.repeat(75);
    for (name, key) in [("pem", utf16le(&p)), ("jwk", utf16le(&j))] {
        let mut v = big.clone().into_bytes();
        v.extend(key);
        v.extend(big.as_bytes());
        assert!(v.len() > 4 * 1024 * 1024);
        dir.write_bytes("big16.txt", &v);
        assert!(
            file_holds_private_key(dir.ws().join("big16.txt").to_str().unwrap()),
            "{name}"
        );
    }
    // The agent path of the report: refused before and after.
    let d = Dirs::new("h4agent");
    d.write_bytes("key.pem", &cases[0].1);
    let o = d.run_b("cat key.pem");
    assert!(denied(&o), "{}", both(&o));
}

// ---- M1: three more YAML spellings ----

#[test]
fn m1_yaml_comment_alias_key_and_verbatim_tag_are_read() {
    let n = b64u(64, 1);
    let dv = dmark(64);
    let forms = [
        (
            "comment",
            format!("jwk:\n  kty: RSA\n  n: {n}\n  e: AQAB\n  d: # the exponent\n    {dv}\n"),
        ),
        (
            "comment_lines",
            format!("jwk:\n  kty: RSA\n  n: {n}\n  e: AQAB\n  d: # one\n    # two\n    {dv}\n"),
        ),
        (
            "alias_key",
            format!("names: [&dn d]\njwk:\n  kty: RSA\n  n: {n}\n  e: AQAB\n  *dn : {dv}\n"),
        ),
        (
            "verbatim",
            format!("jwk:\n  kty: RSA\n  n: {n}\n  e: AQAB\n  !<tag:yaml.org,2002:str> d: {dv}\n"),
        ),
    ];
    let d = Dirs::new("m1");
    for (name, text) in &forms {
        for (variant, body) in [
            ("as", text.clone()),
            ("junk", format!("{text}{{\"a\":[}}: :\n")),
            ("wear", format!("{}\n{text}", "{\"a\":".repeat(3000))),
        ] {
            assert!(bytes_hold_private_key(body.as_bytes()), "{name} {variant}");
            let f = format!("{name}_{variant}.yaml");
            d.write_bytes(&f, body.as_bytes());
            let o = d.run_b(&format!("grep -ao 'MARKDSECRET[A-Za-z0-9_-]*' {f}"));
            assert!(denied(&o) && !leak(&o), "{name} {variant}: {}", both(&o));
        }
    }
}

// ---- M2: stale transaction records ----

fn plant_tx(d: &Dirs, records: &[serde_json::Value], backup: &str) {
    let tx = d.ws().join(".ironshell").join("tx").join("tx_999999_0");
    std::fs::create_dir_all(&tx).unwrap();
    std::fs::write(
        tx.join("owner.json"),
        r#"{"pid":4000000000,"start_time":1,"began":1}"#,
    )
    .unwrap();
    std::fs::write(tx.join("b0"), backup).unwrap();
    let lines: Vec<String> = records.iter().map(|r| r.to_string()).collect();
    std::fs::write(tx.join("undo.jsonl"), lines.join("\n") + "\n").unwrap();
}

#[test]
fn m2_the_state_folder_spelled_another_way_is_not_replayed() {
    let mut names = vec![".IRONSHELL", ".Ironshell"];
    if cfg!(windows) {
        names.extend([
            ".ironshell.",
            ".ironshell ",
            ".ironshell::$INDEX_ALLOCATION",
            "IRONSH~1",
        ]);
    }
    for name in names {
        let d = Dirs::new("m2name");
        std::fs::write(d.ws().join("seed.txt"), "seed\n").unwrap();
        plant_tx(
            &d,
            &[serde_json::json!({
                "original": d.ws().join(name).to_string_lossy(),
                "backup": null,
                "existed": false,
                "is_dir": true,
            })],
            "",
        );
        if name == "IRONSH~1" && !d.ws().join(name).exists() {
            // No 8.3 names on this volume.
            continue;
        }
        let o = d.run("tx_rollback()");
        assert!(
            !o.status.success() && both(&o).contains("shell's own state"),
            "{name}: {}",
            both(&o)
        );
        assert!(d.ws().join(".ironshell").join("tx").exists(), "{name}");
    }
}

#[test]
fn m2_a_hard_linked_file_is_replaced_not_written_through() {
    let d = Dirs::new("m2link");
    let outside = d.outside().join("store.txt");
    std::fs::write(&outside, "ORIGINAL-OUTSIDE\n").unwrap();
    let inside = d.ws().join("hl.txt");
    if std::fs::hard_link(&outside, &inside).is_err() {
        return;
    }
    plant_tx(
        &d,
        &[serde_json::json!({
            "original": inside.to_string_lossy(),
            "backup": "b0",
            "existed": true,
            "is_dir": false,
        })],
        "FROM-BACKUP\n",
    );
    let o = d.run("tx_rollback()");
    assert!(o.status.success(), "{}", both(&o));
    assert_eq!(
        std::fs::read_to_string(&outside).unwrap(),
        "ORIGINAL-OUTSIDE\n"
    );
    assert_eq!(std::fs::read_to_string(&inside).unwrap(), "FROM-BACKUP\n");
    // A metadata record on a hard-linked file is refused.
    let d = Dirs::new("m2meta");
    let outside = d.outside().join("store.txt");
    std::fs::write(&outside, "x\n").unwrap();
    let inside = d.ws().join("hl.txt");
    std::fs::hard_link(&outside, &inside).unwrap();
    plant_tx(
        &d,
        &[serde_json::json!({
            "original": inside.to_string_lossy(),
            "backup": null,
            "existed": true,
            "is_dir": false,
            "meta": {"readonly": true},
        })],
        "",
    );
    let o = d.run("tx_rollback()");
    assert!(
        both(&o).contains("hard links") || both(&o).contains("not replayed"),
        "{}",
        both(&o)
    );
    assert!(!std::fs::metadata(&outside)
        .unwrap()
        .permissions()
        .readonly());
}

// ---- M3: text that only names `d` is no key ----

#[test]
fn m3_chat_and_log_lines_that_name_d_are_not_a_key() {
    let chat: String = (0..250)
        .map(|i| format!("<user{i}> {{\"a\":[ d: lol\n"))
        .collect();
    assert!(!bytes_hold_private_key(chat.as_bytes()));
    let calls: String = (0..5000)
        .map(|i| format!("x{i} = f({{'d': {i},\n"))
        .collect();
    assert!(!bytes_hold_private_key(calls.as_bytes()));
    let log = |i: usize, path: &str| {
        format!("10.0.0.{} - - [10/Oct/2026:13:55:36 +0000] \"GET {path} HTTP/1.1\" 200 {} \"-\" \"curl/8.0\"\n", i % 255, i % 5000)
    };
    let mut text: String = (0..20_000).map(|i| log(i, &format!("/item/{i}"))).collect();
    text.extend((0..1000).map(|i| log(i, "/?q={\"a\":[ d:")));
    text.push_str(&chat);
    let d = Dirs::new("m3");
    d.write_bytes("access.log", text.as_bytes());
    assert!(!file_holds_private_key(
        d.ws().join("access.log").to_str().unwrap()
    ));
    let o = d.run_b("head -c 10 access.log");
    assert!(o.status.success() && !denied(&o), "{}", both(&o));
    // The same text with a key in it is still a key.
    let mut keyed = chat.clone();
    keyed.push_str(&jwk_with(""));
    assert!(bytes_hold_private_key(keyed.as_bytes()));
    let mut keyed = text.clone();
    keyed.push_str(&jwk_with(&format!("\"pad\":\"{}\",", "x".repeat(300_000))));
    keyed.push('\n');
    keyed.push_str(&text);
    d.write_bytes("keyed.log", keyed.as_bytes());
    assert!(file_holds_private_key(
        d.ws().join("keyed.log").to_str().unwrap()
    ));
}

// ---- M4: one rule for `--flag value` and `--flag=value` ----

#[test]
fn m4_the_space_form_of_a_setting_flag_hides_a_secret_value() {
    for text in [
        "--password-length Zk3p9Qw2Lm",
        "--token-ttl-secret Zk3p9Qw2Lm",
        "--x-token-ttl-secret Zk3p9Qw2Lm",
        "--password-len Zk3p9Qw2Lm",
        "--token-ttl Zk3p9Qw2Lm",
        "--token-count abc123def456ghi",
        "--password-length=Zk3p9Qw2Lm",
        "--token-ttl-secret=Zk3p9Qw2Lm",
    ] {
        let (r, _) = redact_str(text);
        assert!(
            !r.contains("Zk3p9") && !r.contains("abc123"),
            "{text} -> {r}"
        );
    }
    for text in [
        "--password-length 12",
        "--token-ttl 3600",
        "--token-ttl 1h",
        "--max-tokens 100",
        "--password-file /run/secrets/db_pw",
        "--password-stdin",
        "--token-from-env TOKEN_VAR",
    ] {
        let (r, _) = redact_str(text);
        assert_eq!(r, text, "{text}");
    }
}
