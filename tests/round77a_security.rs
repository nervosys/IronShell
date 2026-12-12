//! Round 77a: the key-edit refusal is decided where a write's path is
//! resolved, so a path longer than 4096 bytes, one held in a record or one
//! reached through a linked folder is judged (sec H1); `rg`, `rg_search` and
//! `rg.search` skip a file that holds a private key, as `search_code` does
//! (sec H2); a change record about a secret setting hides its old and new
//! values (ops H1); key files are judged by content, not by name, and a PKCS#12
//! container or registry hive by structure (ops M4); a value that names a key
//! file is not judged (ops M1); an archive refusal names the key files and
//! `{exclude: [...]}` leaves them out (ops M2); `--explain` says `deny` for the
//! content refusals (ops M3); a PEM marker with no body is not a key (ops M5,
//! sec L1); `public_key` and kin are not secret names (ops M6).
//! Every key here is fake, and every key text is built at run time.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;

struct Dirs {
    root: PathBuf,
}

impl Dirs {
    fn new(tag: &str) -> Dirs {
        let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join("round77a_security")
            .join(format!("{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("ws")).unwrap();
        std::fs::create_dir_all(root.join("session")).unwrap();
        Dirs { root }
    }

    fn ws(&self) -> PathBuf {
        self.root.join("ws")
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

    fn explain(&self, code: &str) -> String {
        both(
            &self
                .cmd(&["--explain", "-c", code])
                .output()
                .expect("explain"),
        )
    }

    fn explain_b(&self, script: &str) -> String {
        both(
            &self
                .cmd(&["--explain", "-b", "-c", script])
                .output()
                .expect("explain -b"),
        )
    }

    fn write(&self, name: &str, bytes: &[u8]) {
        let p = self.ws().join(name);
        if let Some(dir) = p.parent() {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(p, bytes).unwrap();
    }

    fn read(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.ws().join(name)).unwrap()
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

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn denied(o: &Output) -> bool {
    let t = both(o);
    t.contains("E_POLICY_DENY") && t.contains("private key")
}

fn body_mark() -> String {
    ["MARK", "B", "ODY"].concat()
}

fn d_mark() -> String {
    ["MARK", "D", "SECRET"].concat()
}

fn leak(o: &Output) -> bool {
    let t = both(o);
    t.contains(&body_mark()) || t.contains(&d_mark())
}

/// A PEM private key block with `label`, whose body starts with the marker.
fn pem(label: &str) -> String {
    let mut body = body_mark();
    let filler: Vec<u8> = (0..600u32).map(|i| (i * 7 % 251) as u8).collect();
    body.push_str(&STANDARD.encode(&filler));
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

fn cert() -> String {
    pem("CERTIFICATE").replace(&body_mark(), "MIIBszCC")
}

fn jwk() -> String {
    format!(
        "{{\"kty\":\"RSA\",\"n\":\"{}\",\"e\":\"AQAB\",\"d\":\"{}{}\"}}\n",
        "x".repeat(40),
        d_mark(),
        "Qz9".repeat(16)
    )
}

fn utf16le(text: &str) -> Vec<u8> {
    let mut out = vec![0xFF, 0xFE];
    for u in text.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

/// The four key shapes the walkers are tested with.
fn key_shapes() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("k.pem", pem("PRIVATE KEY").into_bytes()),
        ("id_x", pem("OPENSSH PRIVATE KEY").into_bytes()),
        ("k.json", jwk().into_bytes()),
        (
            "k16.pem",
            utf16le(&pem("RSA PRIVATE KEY").replace('\n', "\r\n")),
        ),
    ]
}

#[cfg(unix)]
fn link_dir(target: &Path, link: &Path) -> bool {
    std::os::unix::fs::symlink(target, link).is_ok()
}

/// A junction, made with `mklink /J`: it needs no privilege.
#[cfg(windows)]
fn link_dir(target: &Path, link: &Path) -> bool {
    Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

// ── sec H1: the refusal is decided on the resolved write path ───────────

/// Each content-reading writer, as a call on `{F}` (the key file's path
/// expression) for the PEM at keys/k.pem, or the JWK at keys/k.json.
const WRITERS: &[(&str, &str)] = &[
    ("pem", r#"file_replace({F}, "PRIVATE", "PRIVATX")"#),
    ("pem", r#"file.replace({F}, "PRIVATE", "PRIVATX")"#),
    ("pem", r#"file_append({F}, "x")"#),
    ("pem", r#"file.append({F}, "x")"#),
    ("pem", r#"file_insert({F}, 1, "x")"#),
    (
        "pem",
        r#"file_patch({F}, [{find: "PRIVATE", replace: "PRIVATX"}])"#,
    ),
    (
        "pem",
        r#"file.edit({F}, [{op: "replace", start: 1, end: 1, text: "x"}])"#,
    ),
    ("pem", r#"file_copy({F}, "copy.out")"#),
    ("pem", r#"file.backup({F})"#),
    ("pem", r#"gzip_compress({F})"#),
    ("pem", r#"db_csv_to_sqlite({F}, "x.db")"#),
    ("json", r#"json_set({F}, "kty", "XX")"#),
    ("json", r#"config_edit({F}, "kty", "XX")"#),
];

fn check_writers(d: &Dirs, spell: &dyn Fn(&str) -> String, what: &str) {
    let pem_bytes = pem("PRIVATE KEY").into_bytes();
    let jwk_bytes = jwk().into_bytes();
    for (kind, call) in WRITERS {
        d.write("keys/k.pem", &pem_bytes);
        d.write("keys/k.json", &jwk_bytes);
        let (file, bytes) = if *kind == "pem" {
            ("k.pem", &pem_bytes)
        } else {
            ("k.json", &jwk_bytes)
        };
        let code = call.replace("{F}", &spell(file));
        let o = d.run(&code);
        assert!(denied(&o), "{what}: {call}: {}", both(&o));
        assert!(!leak(&o), "{what}: {call}: {}", both(&o));
        assert_eq!(
            &d.read(&format!("keys/{file}")),
            bytes,
            "{what}: {call} changed the key file"
        );
        for left in ["copy.out", "keys/k.pem.gz", "x.db", "keys/k.pem.bak"] {
            assert!(
                !d.ws().join(left).exists(),
                "{what}: {call} left {left} behind"
            );
        }
    }
}

#[test]
fn h1_the_reported_long_path_is_refused() {
    let d = Dirs::new("h1rep");
    let key = pem("PRIVATE KEY").into_bytes();
    d.write("keys/k.pem", &key);
    let o =
        d.run(r#"p = "./" * 2050 + "keys/k.pem"; file_replace(p, "PRIVATE KEY", "PRIVATE KEX")"#);
    assert!(denied(&o), "{}", both(&o));
    assert_eq!(d.read("keys/k.pem"), key);
}

#[test]
fn h1_long_paths_are_refused_for_every_writer() {
    let d = Dirs::new("h1long");
    check_writers(&d, &|f| format!(r#"("./" * 2100 + "keys/{f}")"#), "long ./");
    // Unix checks the raw length of paths with parent components. Keep this
    // spelling within the OS limit so it reaches the key-file guard.
    let parent_steps = if cfg!(windows) { 600 } else { 64 };
    check_writers(
        &d,
        &|f| format!(r#"("keys/" + "../keys/" * {parent_steps} + "{f}")"#),
        "repeated ../",
    );
}

#[test]
fn h1_record_held_paths_are_refused_for_every_writer() {
    let d = Dirs::new("h1rec");
    check_writers(&d, &|f| format!(r#"{{p: "keys/{f}"}}.p"#), "record");
    check_writers(
        &d,
        &|f| format!(r#"(["keys/{f}"] | first)"#),
        "array element",
    );
}

#[test]
fn h1_linked_folder_paths_are_refused_for_every_writer() {
    let d = Dirs::new("h1link");
    std::fs::create_dir_all(d.ws().join("keys")).unwrap();
    if !link_dir(&d.ws().join("keys"), &d.ws().join("kl")) {
        eprintln!("skipped: no folder link");
        return;
    }
    check_writers(&d, &|f| format!(r#""kl/{f}""#), "linked folder");
}

#[test]
fn h1_a_folder_copy_does_not_copy_a_key() {
    let d = Dirs::new("h1copy");
    d.write("bundle/a.txt", b"hello\n");
    d.write("bundle/sub/server.key", pem("PRIVATE KEY").as_bytes());
    let o = d.run(r#"file_copy("bundle", "bundle2")"#);
    assert!(denied(&o), "{}", both(&o));
    assert!(!d.ws().join("bundle2/sub/server.key").exists());
}

// ── sec H2: walkers skip key files ──────────────────────────────────────

fn rg_on_path() -> bool {
    Command::new("rg")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[test]
fn h2_rg_walkers_skip_key_files() {
    if !rg_on_path() {
        eprintln!("skipped: rg is not on PATH");
        return;
    }
    let d = Dirs::new("h2rg");
    for (name, bytes) in key_shapes() {
        d.write(&format!("keys/{name}"), &bytes);
    }
    d.write("keys/plain.txt", b"the word MARKSEEN is here\n");
    // A body line and the JWK's private member, and an ordinary line.
    for pat in ["MARK", "MARKB", "MARKD", "kty"] {
        for call in ["rg", "rg_search", "rg.search"] {
            let o = d.run(&format!(r#"{call}("{pat}", "keys")"#));
            assert!(!leak(&o), "{call}({pat}): {}", both(&o));
            assert!(!both(&o).contains("k.json"), "{call}({pat}): {}", both(&o));
        }
    }
    let o = d.run(r#"rg("MARKSEEN", "keys")"#);
    assert!(out(&o).contains("plain.txt"), "{}", both(&o));
    // Human mode is not judged, as bash's rg is not.
    let o = d
        .cmd(&["-c", r#"rg("kty", "keys") | len"#])
        .env("IRONSHELL_MODE", "human")
        .env_remove("IRONSHELL_WORKSPACE")
        .output()
        .unwrap();
    assert!(out(&o).trim() == "1", "{}", both(&o));
}

#[test]
fn h2_other_walkers_skip_key_files() {
    let d = Dirs::new("h2walk");
    for (name, bytes) in key_shapes() {
        d.write(&format!("keys/{name}"), &bytes);
    }
    d.write("keys/plain.txt", b"MARKSEEN\n");
    for pat in ["MARK", "kty"] {
        let o = d.run(&format!(r#"search_code("{pat}")"#));
        assert!(!leak(&o), "search_code({pat}): {}", both(&o));
        let o = d.run_b(&format!("grep -r {pat} keys"));
        assert!(!leak(&o), "grep -r {pat}: {}", both(&o));
    }
    let o = d.run_b("grep -r MARKSEEN keys");
    assert!(out(&o).contains("plain.txt"), "{}", both(&o));
    // docs_search walks target/doc.
    for (name, bytes) in key_shapes() {
        d.write(&format!("target/doc/{name}"), &bytes);
    }
    d.write("target/doc/index.html", b"MARKSEEN docs\n");
    let o = d.run(r#"docs_search("MARK")"#);
    assert!(!leak(&o), "docs_search: {}", both(&o));
    assert!(out(&o).contains("index.html"), "{}", both(&o));
}

// ── ops H1: change records about a secret setting ───────────────────────

#[test]
fn ops_h1_diff_values_and_config_edit_hide_secret_values() {
    let d = Dirs::new("opsh1");
    let o = d.run(
        r#"diff_values({db: {password: "Hunter2Secret99"}}, {db: {password: "NewSecret0099xx"}})"#,
    );
    let t = both(&o);
    assert!(
        !t.contains("Hunter2Secret99") && !t.contains("NewSecret0099xx"),
        "{t}"
    );
    assert!(t.contains("db.password"), "{t}");
    d.write(
        "c.toml",
        b"api_token = \"OldTok3nValue1234\"\nname = \"x\"\n",
    );
    let o = d.run(r#"config_edit("c.toml", "api_token", "NewTok3nValue5678")"#);
    let t = both(&o);
    assert!(
        !t.contains("OldTok3nValue1234") && !t.contains("NewTok3nValue5678"),
        "{t}"
    );
    // The file was written.
    assert!(String::from_utf8_lossy(&d.read("c.toml")).contains("NewTok3nValue5678"));
    // Other change shapes: before/after, old_value/new_value, a list value,
    // and `field` paths.
    let o = d.run(
        r#"[{field: "spec.env.API_KEY", before: "abc123XYZ7890qq", after: "zzz123XYZ7890qq"}, {key: "secret", old_value: "abc123XYZ7890qq", new_value: "q"}, {path: "db.passwords", old: ["Abcdef1234567"]}]"#,
    );
    let t = both(&o);
    assert!(
        !t.contains("123XYZ7890qq") && !t.contains("Abcdef1234567"),
        "{t}"
    );
    // A change record about a file whose name holds a secret word is not.
    let o = d.run(r#"[{path: "src/token_store.rs", old: "fn a1b2c3d4e5f6g7()", new: "x"}]"#);
    assert!(both(&o).contains("a1b2c3d4e5f6g7"), "{}", both(&o));
    // Nor is a setting with an ordinary name.
    let o = d.run(r#"diff_values({db: {host: "db-prod-a1"}}, {db: {host: "db-prod-b2"}})"#);
    assert!(both(&o).contains("db-prod-a1") && both(&o).contains("db-prod-b2"));
}

// ── ops M4: judged by content and structure, not by name ────────────────

#[test]
fn m4_names_do_not_refuse_and_metadata_works() {
    let d = Dirs::new("m4");
    let chain = format!("{}{}", cert(), cert());
    for name in [
        "chain.pem",
        "cert.key",
        "a.p12",
        "b.pfx",
        "c.p8",
        "d.ppk",
        "SECURITY",
        "SAM",
    ] {
        d.write(name, chain.as_bytes());
        let o = d.run(&format!(r#"cat("{name}")"#));
        assert!(out(&o).contains("CERTIFICATE"), "{name}: {}", both(&o));
        let o = d.run(&format!(r#"crypto_hash_file("{name}", "sha256")"#));
        assert_eq!(out(&o).trim().len(), 64, "{name}: {}", both(&o));
    }
    // A key under an ordinary name is refused; its metadata still works.
    d.write("notes.txt", pem("PRIVATE KEY").as_bytes());
    assert!(denied(&d.run(r#"cat("notes.txt")"#)));
    let o = d.run(r#"crypto_hash_file("notes.txt", "sha256")"#);
    assert_eq!(out(&o).trim().len(), 64, "{}", both(&o));
    let o = d.run(r#"fs_stat("notes.txt").size > 0"#);
    assert!(out(&o).contains("true"), "{}", both(&o));
    let o = d.run_b("wc -l notes.txt");
    assert!(!leak(&o) && o.status.success(), "{}", both(&o));
}

#[test]
fn m4_pkcs12_and_hives_are_judged_by_structure() {
    let d = Dirs::new("m4bin");
    // PFX: SEQUENCE { INTEGER 3, SEQUENCE ... }, under a name that says nothing.
    // Its authSafe is a ContentInfo of pkcs7-data (round 96a judges the OID).
    let mut pfx = vec![
        0x30, 0x82, 0x01, 0x00, 0x02, 0x01, 0x03, 0x30, 0x81, 0xF9, 0x06, 0x09, 0x2a, 0x86, 0x48,
        0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0xa0, 0x81, 0xEB, 0x04, 0x81, 0xE8,
    ];
    pfx.extend_from_slice(&[0x41u8; 232]);
    d.write("bundle.bin", &pfx);
    let o = d.run(r#"cat("bundle.bin")"#);
    let t = both(&o);
    assert!(t.contains("E_POLICY_DENY") && t.contains("PKCS#12"), "{t}");
    let o = d.run(r#"crypto_hash_file("bundle.bin", "sha256")"#);
    assert_eq!(out(&o).trim().len(), 64, "{}", both(&o));
    // A registry hive copy.
    let mut hive = b"regf".to_vec();
    hive.extend_from_slice(&[0u8; 16]);
    hive.extend_from_slice(&1u32.to_le_bytes());
    hive.extend_from_slice(&[0x42u8; 600]);
    d.write("copy.dat", &hive);
    let o = d.run(r#"cat("copy.dat")"#);
    let t = both(&o);
    assert!(
        t.contains("E_POLICY_DENY") && t.contains("registry hive"),
        "{t}"
    );
    // A DER certificate is not a key: SEQUENCE { SEQUENCE { [0] ... } }.
    let mut der = vec![
        0x30, 0x0A, 0x30, 0x04, 0xA0, 0x02, 0x02, 0x00, 0x05, 0x00, 0x05, 0x00,
    ];
    der.truncate(12);
    d.write("cert.der", &der);
    assert!(!ironshell::security::file_holds_private_key(
        &d.ws().join("cert.der").to_string_lossy()
    ));
    // A DER PKCS#1 RSA key is: SEQUENCE { INTEGER 0, eight INTEGERs } (round
    // 96a judges the whole structure).
    let mut rsa = vec![0x30, 0x1B, 0x02, 0x01, 0x00];
    for n in 1..=8u8 {
        rsa.extend_from_slice(&[0x02, 0x01, n]);
    }
    d.write("k.der", &rsa);
    assert!(ironshell::security::file_holds_private_key(
        &d.ws().join("k.der").to_string_lossy()
    ));
}

// ── ops M1: a value that names a key file is not judged ─────────────────

#[test]
fn m1_a_value_naming_a_key_file_is_not_judged() {
    let d = Dirs::new("m1");
    d.write("certs/good.key", pem("PRIVATE KEY").as_bytes());
    d.write("app.yaml", b"db:\n  host: db-prod\ntls:\n  key: none\n");
    let o = d.run(r#"config_edit("app.yaml", "tls.key", "certs/good.key")"#);
    assert!(o.status.success(), "{}", both(&o));
    let o = d.run(r#"file.replace("app.yaml", "db-prod", "./certs/good.key")"#);
    assert!(o.status.success(), "{}", both(&o));
    let text = String::from_utf8_lossy(&d.read("app.yaml")).into_owned();
    assert!(
        text.contains("key: certs/good.key") && text.contains("host: ./certs/good.key"),
        "{text}"
    );
    // The key file named as the path is still refused.
    assert!(denied(
        &d.run(r#"file.replace("certs/good.key", "PRIVATE", "X")"#)
    ));
}

// ── ops M2: archives name the key files and take {exclude: [...]} ───────

#[test]
fn m2_archives_name_key_members_and_exclude_them() {
    let d = Dirs::new("m2");
    d.write("bundle/a.txt", b"hello\n");
    d.write("bundle/logs/app.log", b"line\n");
    d.write("bundle/sub/server.key", pem("PRIVATE KEY").as_bytes());
    d.write("bundle/sub/id_other", pem("OPENSSH PRIVATE KEY").as_bytes());
    for (call, out_name) in [
        (r#"tar_create("o.tar", "bundle")"#, "o.tar"),
        (r#"zip_create("o.zip", "bundle")"#, "o.zip"),
    ] {
        let o = d.run(call);
        let t = both(&o);
        assert!(t.contains("E_POLICY_DENY"), "{call}: {t}");
        assert!(
            t.contains("bundle/sub/server.key") && t.contains("bundle/sub/id_other"),
            "{call}: {t}"
        );
        assert!(t.contains("exclude"), "{call}: {t}");
        assert!(!d.ws().join(out_name).exists(), "{call} left an archive");
    }
    let o = d.run(
        r#"tar_create("o.tar", "bundle", {exclude: ["server.key", "bundle/sub/id_*"]}); tar_list("o.tar") | map(.path)"#,
    );
    let t = out(&o);
    assert!(
        t.contains("bundle/a.txt") && !t.contains("server.key") && !t.contains("id_other"),
        "{}",
        both(&o)
    );
    let o =
        d.run(r#"zip_create("o.zip", "bundle", {exclude: "sub"}); zip_list("o.zip") | map(.name)"#);
    let t = out(&o);
    assert!(
        t.contains("bundle/logs/app.log") && !t.contains("sub"),
        "{}",
        both(&o)
    );
    d.write("more.txt", b"x\n");
    let o = d.run(
        r#"zip_add("o.zip", "bundle", {exclude: ["*.key", "id_other"]}); zip_list("o.zip") | len"#,
    );
    assert!(o.status.success(), "{}", both(&o));
    let o = d.run(r#"zip_create("p.zip", "bundle", {nope: 1})"#);
    assert!(both(&o).contains("E_BAD_ARG"), "{}", both(&o));
}

// ── ops M3: --explain judges the content refusals ───────────────────────

#[test]
fn m3_explain_says_deny_for_content_refusals() {
    let d = Dirs::new("m3");
    d.write("certs/expired.key", pem("PRIVATE KEY").as_bytes());
    d.write("certs/good.crt", cert().as_bytes());
    d.write("bundle/x.txt", b"x\n");
    for code in [
        r#"file.replace("certs/expired.key", "a", "b")"#,
        r#"file.read("certs/expired.key")"#,
        r#"cat("certs/expired.key")"#,
        r#"tar_create("o.tar", "certs")"#,
        r#"file_append("certs/expired.key", "x")"#,
    ] {
        let t = d.explain(code);
        assert!(t.contains(r#""decision":"deny""#), "{code}: {t}");
        assert!(t.contains("private key"), "{code}: {t}");
    }
    for code in [
        r#"cat("certs/good.crt")"#,
        r#"crypto_hash_file("certs/expired.key", "sha256")"#,
        r#"tar_create("o.tar", "bundle")"#,
    ] {
        let t = d.explain(code);
        assert!(!t.contains(r#""decision":"deny""#), "{code}: {t}");
    }
    for script in [
        "cat certs/expired.key | wc -l",
        "echo x >> certs/expired.key",
        "wc -l < certs/expired.key",
        "sed -i s/a/b/ certs/expired.key",
    ] {
        let t = d.explain_b(script);
        assert!(t.contains(r#""decision":"deny""#), "{script}: {t}");
    }
    for script in [
        "wc -l certs/expired.key",
        "cat certs/good.crt",
        "echo x > o.txt",
    ] {
        let t = d.explain_b(script);
        assert!(!t.contains(r#""decision":"deny""#), "{script}: {t}");
    }
    // The explanation and the run agree.
    let o = d.run(r#"file.replace("certs/expired.key", "a", "b")"#);
    assert!(denied(&o), "{}", both(&o));
}

// ── ops M5 / sec L1: a marker with no body is not a key ─────────────────

#[test]
fn native_age_identity_shapes_are_protected_and_redacted() {
    let d = Dirs::new("age_identities");
    let recipient = format!("age1{}", "q".repeat(58));
    d.write("recipient.txt", recipient.as_bytes());
    assert!(d.run(r#"cat("recipient.txt")"#).status.success());

    for kind in ["", "PQ-"] {
        let sample = format!("AGE-SECRET-KEY-{kind}1{}", "Q".repeat(58));
        d.write("identity.txt", sample.as_bytes());
        assert!(denied(&d.run(r#"cat("identity.txt")"#)));
        let output = format!("before {sample} after");
        let (redacted, changed) = ironshell::safety::redact_str(&output);
        assert!(changed);
        assert_eq!(redacted, "before [REDACTED] after");
    }
}

#[test]
fn java_keystore_headers_are_protected_regardless_of_extension() {
    let d = Dirs::new("java_keystore");
    // A container-shaped fixture with an empty entry table and no key data.
    let mut header = [0; 32];
    header[4..8].copy_from_slice(&2u32.to_be_bytes());
    for magic in [0xfeed_feedu32, 0xcece_cece] {
        header[..4].copy_from_slice(&magic.to_be_bytes());
        d.write("store.bin", &header);
        let out = d.run(r#"cat("store.bin")"#);
        let message = both(&out);
        assert!(message.contains("E_POLICY_DENY"), "{message}");
        assert!(message.contains("Java keystore"), "{message}");
    }
    d.write("notes.jks", b"Keystore migration notes");
    assert!(d.run(r#"cat("notes.jks")"#).status.success());
}

#[test]
fn pem_text_with_each_standard_line_ending_is_protected() {
    let d = Dirs::new("pem_line_endings");
    let content = format!("Key export\n{}", pem("PRIVATE KEY"));
    for newline in ["\n", "\r\n", "\r"] {
        d.write("key.pem", content.replace('\n', newline).as_bytes());
        let path = d.ws().join("key.pem");
        assert!(
            ironshell::security::file_holds_private_key(path.to_str().expect("test path")),
            "line ending {newline:?}"
        );
    }
}

#[test]
fn m5_a_marker_line_without_a_body_is_not_a_key() {
    let d = Dirs::new("m5");
    let begin = "-----BEGIN ";
    let end = "-----END ";
    let runbook = format!(
        "# Rotate the key\n\nThe file starts with:\n\n    {begin}RSA PRIVATE KEY-----\n\nThen restart nginx.\n"
    );
    let empty = format!("{begin}PRIVATE KEY-----\n{end}PRIVATE KEY-----\n");
    let placeholder = format!(
        "```\n{begin}OPENSSH PRIVATE KEY-----\n<your key here>\n{end}OPENSSH PRIVATE KEY-----\n```\n"
    );
    let dots = format!("{begin}PRIVATE KEY-----\n...\n{end}PRIVATE KEY-----\n");
    let words = format!("{begin}PRIVATE KEY-----\nYOUR_KEY_DATA_HERE\n{end}PRIVATE KEY-----\n");
    for (name, text) in [
        ("runbook.md", &runbook),
        ("empty.pem", &empty),
        ("doc.md", &placeholder),
        ("dots.pem", &dots),
        ("words.pem", &words),
    ] {
        d.write(name, text.as_bytes());
        let o = d.run(&format!(r#"cat("{name}")"#));
        assert!(o.status.success(), "{name}: {}", both(&o));
        // Shown as written: there is nothing secret in it.
        assert!(out(&o).contains("PRIVATE KEY-----"), "{name}: {}", both(&o));
        let o = d.run(&format!(r#"file.append("{name}", "more\n")"#));
        assert!(o.status.success(), "{name}: {}", both(&o));
        let o = d.run(&format!(r#"file.replace("{name}", "PRIVATE", "PRIVATE")"#));
        assert!(o.status.success(), "{name}: {}", both(&o));
    }
    // The other direction: the same shapes with a body are keys.
    let real = pem("RSA PRIVATE KEY");
    let indented: String = real.lines().map(|l| format!("    {l}\n")).collect();
    let commented: String = real.lines().map(|l| format!("# {l}\n")).collect();
    for (name, text) in [
        ("real.md", format!("# Key\n\n{indented}\nDone.\n")),
        ("real.pem", real.clone()),
        (
            "headers.pem",
            real.replacen(
                "-----\n",
                "-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\n",
                1,
            ),
        ),
        (
            "oneline.json",
            format!("{{\"k\": \"{}\"}}\n", real.replace('\n', "\\n")),
        ),
    ] {
        d.write(name, text.as_bytes());
        let o = d.run(&format!(r#"cat("{name}")"#));
        assert!(denied(&o), "{name}: {}", both(&o));
        assert!(!leak(&o), "{name}: {}", both(&o));
    }
    // A key in `#` comments is not refused as a file (its marker does not
    // start a line), as before round 77; its body is redacted from the output.
    d.write("commented.sh", commented.as_bytes());
    let o = d.run(r#"cat("commented.sh")"#);
    assert!(!leak(&o), "{}", both(&o));
    // Output text: a marker with a body is still redacted, one without is not.
    let o = d.run(&format!(r#""{}""#, real.replace('\n', "\\n")));
    assert!(!leak(&o), "{}", both(&o));
    let o = d.run(&format!(r#""{}""#, empty.replace('\n', "\\n")));
    assert!(out(&o).contains("BEGIN PRIVATE KEY"), "{}", both(&o));
}

// ── ops M6: public-key names are not secret names ───────────────────────

#[test]
fn m6_public_key_names_are_not_secret_names() {
    let d = Dirs::new("m6");
    let o = d.run(
        r#"{public_key: {algorithm: "rsa", bits: 2048}, public_key_pem: "MIIBIjANBgkqhkiG9w0BAQEF", pubkey: "AAAAC3NzaC1lZDI1NTE5AAAA", key_id: "k-12345678abcdef", key_usage: "digitalSignature", key_size: 2048}"#,
    );
    let t = both(&o);
    assert!(!t.contains("[REDACTED]"), "{t}");
    for v in [
        "rsa",
        "MIIBIjANBgkqhkiG9w0BAQEF",
        "AAAAC3NzaC1lZDI1NTE5AAAA",
        "k-12345678abcdef",
        "digitalSignature",
        "2048",
    ] {
        assert!(t.contains(v), "{v}: {t}");
    }
    for name in [
        "public_key",
        "public_key_pem",
        "pubkey",
        "key_id",
        "key_usage",
        "key_size",
    ] {
        assert!(!ironshell::safety::is_secret_name(name), "{name}");
    }
    let o = d.run(r#"{private_key: "abcDEF123456789xyz", api_key: "abcDEF123456789xyz", secret_key: "abcDEF123456789xyz"}"#);
    let t = both(&o);
    assert!(!t.contains("abcDEF123456789xyz"), "{t}");
    for name in ["private_key", "api_key", "secret_key", "ssh_private_key"] {
        assert!(ironshell::safety::is_secret_name(name), "{name}");
    }
}
