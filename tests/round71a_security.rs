//! Round 71a: a private JSON Web Key is judged on the value the shell's own
//! JSON, TOML and YAML readers parse, so a quoted member name, a value on the
//! next line or an escape in the value no longer hides one (H1, H2); base64 of
//! a key split by any one ASCII punctuation character, a backslash included,
//! or by an escape, is refused on read and redacted (H3); the whole value node
//! under a YAML secret name is redacted in text (M2); a YAML alias of a value
//! anchored under a secret name stays redacted where it lands (M3); wrappers
//! of `env` (`nice`, `nohup`, `xargs`, `timeout`, `sudo` ...) and the Hugging
//! Face cache names get the steering rule (L1); `grep("a\\", f)` is a
//! "Trailing backslash" error (L3).
//! Every key and secret here is fake, and every key text is built at run time.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use iron_shell::safety::redact_str;
use iron_shell::security::{bytes_hold_private_key, file_holds_private_key};

struct Dirs {
    root: PathBuf,
}

impl Dirs {
    fn new(tag: &str) -> Dirs {
        let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join("round71a_security")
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
            .env("IRONSHELL_MODE", "agent")
            .env("IRONSHELL_WORKSPACE", self.ws());
        cmd
    }

    fn run(&self, code: &str) -> Output {
        self.cmd(&["--timeout", "60", "-c", code])
            .output()
            .expect("run ish")
    }

    fn run_b(&self, script: &str) -> Output {
        self.cmd(&["--timeout", "60", "-b", "-c", script])
            .output()
            .expect("run ish -b")
    }

    fn write(&self, name: &str, text: &str) {
        self.write_bytes(name, text.as_bytes());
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

/// The private value of every JWK fixture, built from parts.
fn dval() -> String {
    ["DVAL", "SECRET", "123456789"].concat()
}

// ---- H1, H2: JWKs the line reader missed ----

/// The report's forms (and a few more of the same kind): (file, text). Each
/// holds a private JWK whose `d` is [`dval`].
fn jwk_forms() -> Vec<(&'static str, String)> {
    let d = dval();
    let esc = format!("{}\\x{:02x}{}", &d[..4], d.as_bytes()[4], &d[5..]);
    let uesc = format!("{}\\u{:04x}{}", &d[..4], d.as_bytes()[4], &d[5..]);
    vec![
        // H1: quoted member names in YAML and TOML.
        ("jy_qkey.yaml", format!("\"kty\": RSA\n\"d\": {d}\n")),
        ("jy_sqkey.yaml", format!("'kty': RSA\n'd': {d}\n")),
        (
            "jt_quotedkeys.toml",
            format!("\"kty\" = \"RSA\"\n\"d\" = \"{d}\"\n"),
        ),
        (
            "jt_dotq.toml",
            format!("a.\"kty\" = \"RSA\"\na . d = \"{d}\"\n"),
        ),
        // H1: the value on the next line.
        ("jy_multikty.yaml", format!("kty: RSA\nd:\n  {d}\n")),
        (
            "jy_nextq.yaml",
            format!("kty: RSA\nn: abc\nd:\n  \"{d}\"\n"),
        ),
        // H2: an escape in the value (YAML `\x`, `\u`; TOML `\u`).
        ("jy_dq_esc.yaml", format!("kty: RSA\nd: \"{esc}\"\n")),
        (
            "jy_dq_esc_n.yaml",
            format!("kty: RSA\nn: abc\nd: \"{esc}\"\n"),
        ),
        ("jy_dq_uesc.yaml", format!("kty: RSA\nd: \"{uesc}\"\n")),
        ("jt_uesc.toml", format!("kty = \"RSA\"\nd = \"{uesc}\"\n")),
        // An escape in a member name.
        (
            "jy_kesc.yaml",
            format!("\"k\\x74y\": RSA\n\"\\x64\": {d}\n"),
        ),
        // A quoted scalar over two lines.
        (
            "jy_ml.yaml",
            format!("kty: RSA\nd: \"{}\n  {}\"\n", &d[..8], &d[8..]),
        ),
        // A JWK in a YAML block scalar that holds JSON.
        (
            "jy_jsonblock.yaml",
            format!("jwk: |\n  {{\"kty\": \"RSA\", \"n\": \"a\", \"d\": \"{d}\"}}\n"),
        ),
    ]
}

#[test]
fn jwks_with_quoted_names_next_line_values_or_escapes_are_refused() {
    let d = Dirs::new("jwkread");
    for (name, text) in jwk_forms() {
        d.write(&format!("k/{name}"), &text);
        let path = d.ws().join("k").join(name);
        assert!(
            file_holds_private_key(path.to_str().unwrap()),
            "{name}: {text:?}"
        );
        assert!(bytes_hold_private_key(text.as_bytes()), "{name}");
    }
    // The report's commands, in the language and under -b.
    for name in [
        "jy_qkey.yaml",
        "jt_quotedkeys.toml",
        "jy_dq_esc.yaml",
        "jy_multikty.yaml",
        "jt_dotq.toml",
    ] {
        let o = d.run(&format!("cat(\"k/{name}\")"));
        assert!(denied(&o), "cat {name}: {}", both(&o));
        assert!(!both(&o).contains("SECRET123"), "{name}: {}", both(&o));
        let o = d.run_b(&format!("cat k/{name}"));
        assert!(denied(&o), "-b cat {name}: {}", both(&o));
        assert!(!both(&o).contains("SECRET123"), "{name}: {}", both(&o));
    }
}

#[test]
fn jwks_with_quoted_names_next_line_values_or_escapes_are_redacted() {
    for (name, text) in jwk_forms() {
        let (r, changed) = redact_str(&text);
        assert!(changed, "{name}: {r}");
        assert!(!r.contains("SECRET123"), "{name}: {r}");
        // The escaped form must not survive either.
        assert!(!r.contains("ECRET123"), "{name}: {r}");
    }
    // A plain scalar that runs over two lines is redacted on both.
    let d = dval();
    let text = format!("kty: RSA\nd: {}\n  {}\nuse: sig\n", &d[..8], &d[8..]);
    let (r, _) = redact_str(&text);
    assert!(!r.contains(&d[..8]) && !r.contains(&d[8..]), "{r}");
    assert!(r.contains("use: sig") && r.lines().count() == 4, "{r}");
}

#[test]
fn public_jwks_and_unrelated_objects_still_read() {
    let d = Dirs::new("jwkpub");
    for (name, text) in [
        ("pub_pub.yaml", "kty: RSA\nn: abc\ne: AQAB\n".to_string()),
        (
            "pub_pubjson.json",
            "{\"kty\":\"RSA\",\"n\":\"abc\",\"e\":\"AQAB\"}".to_string(),
        ),
        ("pub_rec_d.yaml", "d: 5\np: 6\nk: 7\nname: x\n".to_string()),
        ("pub_rec_k.yaml", "kty: unknown\nd: 5\n".to_string()),
        ("pub_recs.yaml", "- {d: 1, p: 2, k: 3}\n- {d: 4}\n".to_string()),
        ("pub_rec.toml", "d = 5\np = 6\nk = 7\n".to_string()),
        (
            "pub_qkey.yaml",
            "\"kty\": RSA\n\"n\": abc\n\"e\": AQAB\n".to_string(),
        ),
        (
            "unknown_plain.yaml",
            "kty: banana\nd: SOMEVALUE12345\n".to_string(),
        ),
        // Two objects of a JSON array at one indent: a public key and an
        // unrelated record with a `d`.
        (
            "two.json",
            format!(
                "[\n  {{\n    \"kty\": \"RSA\",\n    \"n\": \"abc\"\n  }},\n  {{\n    \"d\": \"{}\",\n    \"name\": \"x\"\n  }}\n]\n",
                dval()
            ),
        ),
        (
            "struct.rs",
            "let p = P { d: distance_value, n: name_value, e: edge_value };\n".to_string(),
        ),
    ] {
        d.write(name, &text);
        let o = d.run(&format!("cat(\"{name}\") | len"));
        assert!(!denied(&o), "{name}: {}", both(&o));
        assert_eq!(o.status.code(), Some(0), "{name}: {}", both(&o));
    }
}

// ---- H3: base64 split by every ASCII punctuation character ----

fn pem() -> String {
    let begin = ["-----BEGIN", "PRIVATE", "KEY-----"].join(" ");
    let end = ["-----END", "PRIVATE", "KEY-----"].join(" ");
    let line = format!("MIIEvQIBADANBgkqhkiG9w0BAQEFAASC{}", "R71BODYxx".repeat(3));
    format!("{begin}\n{line}\n{line}\n{line}\n{end}\n")
}

fn b64() -> String {
    STANDARD.encode(pem())
}

fn chunked(s: &str, n: usize, sep: &str) -> String {
    s.as_bytes()
        .chunks(n)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join(sep)
}

const SIZES: &[usize] = &[
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 20, 56, 60, 64, 76,
];

/// Every separator the table tries: the 32 ASCII punctuation characters, and
/// the escapes and markup forms of a separator.
fn separators() -> Vec<String> {
    let mut v: Vec<String> = (0x21u8..0x7f)
        .filter(|c| c.is_ascii_punctuation())
        .map(|c| (c as char).to_string())
        .collect();
    assert_eq!(v.len(), 32);
    for s in [
        "\\n",
        "\\t",
        "\\r",
        "\\x20",
        "\\x0a",
        "\\u0020",
        "\\u000a",
        "\\U00000020",
        "\\040",
        "\\012",
        "\\\n",
        "\\\r\n",
        "&#32;",
        "&#x20;",
        "&nbsp;",
        "&#10;",
        "%20",
        "%0A",
        "%0d%0a",
        "<br>",
        "<br/>",
        "/**/",
        "\\/",
    ] {
        v.push(s.to_string());
    }
    v
}

/// The letters and digits of `r` outside the words this test put around the
/// text.
fn letters_left(r: &str) -> usize {
    r.replace("pre", "")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .count()
}

#[test]
fn base64_split_by_any_punctuation_or_escape_is_refused_and_redacted() {
    let b = b64();
    let dir = Dirs::new("b64table");
    let mut misses = Vec::new();
    for sep in separators() {
        for &n in SIZES {
            let text = chunked(&b, n, &sep);
            if !bytes_hold_private_key(text.as_bytes()) {
                misses.push(format!("read {sep:?} x{n}"));
            }
            let (r, changed) = redact_str(&format!("pre {text}\n"));
            if !changed || letters_left(&r) >= 40 {
                misses.push(format!("redact {sep:?} x{n}: {r:?}"));
            }
        }
    }
    // The file rule (the chunk scan) on a sample of each separator.
    for (k, sep) in separators().iter().enumerate() {
        let n = SIZES[k % SIZES.len()];
        let name = format!("c/s{k}_{n}.txt");
        dir.write(&name, &chunked(&b, n, sep));
        let path = dir.ws().join(&name);
        if !file_holds_private_key(path.to_str().unwrap()) {
            misses.push(format!("file {sep:?} x{n}"));
        }
    }
    assert!(
        misses.is_empty(),
        "{} misses:\n{}",
        misses.len(),
        misses.join("\n")
    );
}

#[test]
fn base64_split_by_a_bare_backslash_is_refused_as_the_report_ran_it() {
    let d = Dirs::new("bs");
    let b = b64();
    for n in [8usize, 11, 12, 20, 56, 60, 1, 2, 3, 7, 10] {
        let name = format!("c/bs{n}.txt");
        d.write(&name, &chunked(&b, n, "\\"));
        let o = d.run(&format!("cat(\"{name}\")"));
        assert!(denied(&o), "cat bs{n}: {}", both(&o));
        let o = d.run_b(&format!("cat {name}"));
        assert!(denied(&o), "-b cat bs{n}: {}", both(&o));
    }
    let piped = chunked(&b, 12, "\\");
    let o = d.run(&format!("print(\"pre {}\")", piped.replace('\\', "\\\\")));
    assert!(!out(&o).contains(&piped[..26]), "{}", both(&o));
    assert!(letters_left(&out(&o)) < 40, "{}", both(&o));
}

#[test]
fn separated_text_that_is_no_key_stays_readable() {
    let data = STANDARD.encode("hello world, this is ordinary text\n".repeat(40));
    for sep in ["\\", "-", "_", "=", "+", "/", ".", "|"] {
        let text = chunked(&data, 12, sep);
        let (r, changed) = redact_str(&text);
        assert!(!changed, "{sep}: {r}");
        assert!(!bytes_hold_private_key(text.as_bytes()), "{sep}");
    }
    let (r, changed) = redact_str("path\\to\\file and a-b_c=d+e/f words");
    assert!(!changed, "{r}");
}

// ---- M2: the whole value node under a YAML secret name ----

#[test]
fn a_yaml_value_node_under_a_secret_name_is_redacted_whole() {
    let v1 = "Zk3p9Qw2Lm8Xv";
    let v2 = "Zk3p9Qw2Lm8Xv2";
    let cases = [
        format!("password: {v1}\n  continued {v2}\n"),
        format!("password: \"{v1}\n  continued {v2}\"\n"),
        format!("password: '{v1}\n  continued {v2}'\n"),
        format!("password: \"first line\\\n  {v2}\"\n"),
        format!("password: [{v1}, {v2}]\n"),
        format!("password: [\n  {v1},\n  {v2}\n]\n"),
        format!("password:\n  user: {v1}\n  pass2: {v2}\n"),
        format!("password: {{a: {v1}, b: {v2}}}\n"),
        format!("db:\n  password:\n    - user: {v1}\n      other: {v2}\n"),
        format!("- password: &p\n    nested: {v1}\n    more: {v2}\n"),
    ];
    for text in &cases {
        let (r, changed) = redact_str(&format!("{text}name: web\n"));
        assert!(changed, "{text:?}: {r}");
        assert!(!r.contains("Zk3p"), "{text:?}: {r}");
        assert!(r.contains("name: web"), "{text:?}: {r}");
        assert_eq!(r.lines().count(), text.lines().count() + 1, "{text:?}: {r}");
    }
    // Keys under the secret stay readable, and so does what follows the node.
    let (r, _) = redact_str(&format!(
        "password:\n  user: {v1}\n  pass2: {v2}\nport: 5432\n"
    ));
    assert!(
        r.contains("user: [REDACTED]") && r.contains("port: 5432"),
        "{r}"
    );
    // Text that is not under a secret name is untouched.
    for text in [
        "names:\n  - alice\n  - bob\n",
        "title: a long\n  folded title\n",
        "password_policy:\n  min: 12\n",
        "password: *p\n",
    ] {
        let (r, _) = redact_str(text);
        assert_eq!(r, text, "{text:?}");
    }
    // The report's files through `cat` and `ish -b cat`.
    let d = Dirs::new("yamlnodes");
    for (k, text) in cases.iter().enumerate() {
        let name = format!("y/n{k}.yaml");
        d.write(&name, text);
        let o = d.run(&format!("cat(\"{name}\")"));
        assert!(!out(&o).contains("Zk3p"), "{name}: {}", both(&o));
        let o = d.run_b(&format!("cat {name}"));
        assert!(!out(&o).contains("Zk3p"), "-b {name}: {}", both(&o));
    }
}

// ---- M3: an alias of a secret anchor ----

#[test]
fn an_alias_of_a_value_anchored_under_a_secret_name_stays_redacted() {
    let d = Dirs::new("alias");
    let v = "Zk3p9Qw2Lm8Xv";
    for (name, text) in [
        (
            "anchor2.yaml",
            format!("db:\n  password: &p {v}\n  other: *p\n"),
        ),
        (
            "anchor_map.yaml",
            format!("secrets: &s\n  user: {v}\nplain:\n  copy: *s\n"),
        ),
        (
            "anchor_merge.yaml",
            format!("password: &b {{user: {v}}}\nother:\n  <<: *b\n"),
        ),
        ("anchor_flow.yaml", format!("x: {{token: &t {v}}}\ny: *t\n")),
        (
            "anchor_list.yaml",
            format!("api_keys:\n  - &k {v}\nused: [*k]\n"),
        ),
    ] {
        d.write(name, &text);
        for code in [
            format!("open(\"{name}\")"),
            format!("from_yaml(cat(\"{name}\"))"),
        ] {
            let o = d.run(&code);
            assert_eq!(o.status.code(), Some(0), "{code}: {}", both(&o));
            assert!(!out(&o).contains("Zk3p"), "{code}: {}", both(&o));
            assert!(out(&o).contains("[REDACTED]"), "{code}: {}", both(&o));
        }
        let o = d
            .cmd(&["--deterministic", "-c", &format!("open(\"{name}\")")])
            .output()
            .unwrap();
        assert!(!out(&o).contains("Zk3p"), "det {name}: {}", both(&o));
    }
    // An anchor under an ordinary name stays readable through its alias.
    d.write("plain.yaml", "a: &x visible12345\nb: *x\n");
    let o = d.run("open(\"plain.yaml\").b");
    assert!(out(&o).contains("visible12345"), "{}", both(&o));
}

// ---- L1: env wrappers and the Hugging Face caches ----

#[test]
fn wrappers_of_env_get_the_steering_rule() {
    let d = Dirs::new("wrap");
    for script in [
        "env nice env PATH=/x printf hi",
        "nice env PATH=/x printf hi",
        "nice -n 5 env PATH=/x printf hi",
        "nohup env PATH=/x printf hi",
        "xargs env PATH=/x printf hi",
        "xargs -n 1 env PATH=/x printf hi",
        "env timeout 5 env PATH=/x printf hi",
        "timeout -s KILL 5 env PATH=/x printf hi",
        "stdbuf -o0 env PATH=/x printf hi",
        "stdbuf -o 0 env PATH=/x printf hi",
        "setsid env PATH=/x printf hi",
        "sudo env PATH=/x printf hi",
        "sudo -u root env PATH=/x printf hi",
        "sudo PATH=/x printf hi",
        "time env PATH=/x printf hi",
        "ionice -c 3 env PATH=/x printf hi",
        "chrt 5 env PATH=/x printf hi",
        "taskset 1 env PATH=/x printf hi",
        "env nohup nice env PGHOST=x printf hi",
        "env HF_HUB_CACHE=x printf hi",
        "env HUGGINGFACE_HUB_CACHE=x printf hi",
        "env TRANSFORMERS_CACHE=x printf hi",
        "env HF_ENDPOINT=x printf hi",
        "export HF_HUB_CACHE=x",
    ] {
        let o = d.run_b(script);
        assert_eq!(o.status.code(), Some(77), "{script}: {}", both(&o));
        assert!(err(&o).contains("E_POLICY_DENY"), "{script}: {}", both(&o));
    }
    // A name that steers nothing still goes to the approval gate.
    for script in [
        "nice env TZ=UTC printf hi",
        "nohup printf hi",
        "env FOO=1 printf hi",
        "timeout 5 printf PATH=/x",
    ] {
        let o = d.run_b(script);
        assert_ne!(o.status.code(), Some(77), "{script}: {}", both(&o));
        assert!(!err(&o).contains("E_POLICY_DENY"), "{script}: {}", both(&o));
    }
    let o = d.run("set_env(\"HF_HUB_CACHE\", \"x\")");
    assert!(err(&o).contains("E_POLICY_DENY"), "{}", both(&o));
}

// ---- L3: grep's trailing backslash ----

#[test]
fn grep_of_a_trailing_backslash_is_an_error() {
    let d = Dirs::new("grepbs");
    d.write("f.txt", "a\\\nb\n");
    let o = d.run("grep(\"a\\\\\", \"f.txt\")");
    assert!(err(&o).contains("E_BAD_ARG"), "{}", both(&o));
    assert!(err(&o).contains("Trailing backslash"), "{}", both(&o));
    let o = d.run("grep(\"a\\\\\", \"f.txt\", {extended: true})");
    assert!(err(&o).contains("Trailing backslash"), "{}", both(&o));
    // An escaped backslash is a literal one.
    let o = d.run("grep(\"a\\\\\\\\\", \"f.txt\") | len");
    assert_eq!(out(&o).trim(), "1", "{}", both(&o));
}
