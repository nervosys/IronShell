//! Round 68a: base64 of a private key split by separators (spaces, tabs,
//! commas, quotes, an array of pieces) is refused on read and redacted in
//! output; a JSON Web Key is judged object by object (far-apart members, a
//! missing `kty`, escaped member names, YAML and TOML, a JWK in a string), and
//! a file with a `kty` and unrelated `d`/`p`/`q`/`k` fields is no key;
//! `search_code` keeps the line number of a file named like a secret;
//! `ish -b` applies the steering blocklist and the TZ/TERM path rule that
//! `set_env` applies; short octal, `\u{..}` and `+` forms of a marker are
//! decoded; more redaction forms; a refused command is not audited as a write.
//! Every key and secret here is fake, and every key text is built at run time.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use iron_shell::safety::redact_str;

struct Dirs {
    root: PathBuf,
}

impl Dirs {
    fn new(tag: &str) -> Dirs {
        let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join("round68a_security")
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
            .env_remove("IRONSHELL_JOURNAL_MAX_ENTRIES")
            .env_remove("IRONSHELL_AUDIT_MAX_ENTRIES")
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
        std::fs::write(self.ws().join(name), text).unwrap();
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

fn begin() -> String {
    ["-----BEGIN", "PRIVATE", "KEY-----"].join(" ")
}

fn end() -> String {
    ["-----END", "PRIVATE", "KEY-----"].join(" ")
}

const BODY: &str = "R68BODYLINEA1";
fn denied(o: &Output) -> bool {
    err(o).contains("E_POLICY_DENY") && err(o).contains("private key")
}

fn read_denied(d: &Dirs, name: &str) -> bool {
    denied(&d.run(&format!("cat(\"{name}\") | len")))
}

fn open_denied(d: &Dirs, name: &str) -> bool {
    denied(&d.run(&format!("open(\"{name}\") | len")))
}

/// The base64 of a PEM long enough that it is split into many pieces.
fn b64() -> String {
    let body = "R68BODYLINEXY0123456789abcdefghijklmnopqrstuvwxyz".repeat(8);
    STANDARD.encode(format!("{}\n{body}\n{BODY}\n{}\n", begin(), end()))
}

fn chunked(s: &str, n: usize, sep: &str) -> String {
    s.as_bytes()
        .chunks(n)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join(sep)
}

/// Each way the report split a key's base64: the text, under a name.
fn separated_variants() -> Vec<(&'static str, String)> {
    let b = b64();
    let (head, tail) = b.split_at(14);
    vec![
        ("sp_after14", format!("{head} {tail}")),
        ("sp_every7", chunked(&b, 7, " ")),
        ("tab_every3", chunked(&b, 3, "\t")),
        ("nl_every4", chunked(&b, 4, "\n")),
        ("nl_in_prefix", format!("{}\n{}", &b[..5], &b[5..])),
        ("sp_in_prefix", format!("{} {}", &b[..9], &b[9..])),
        ("comma", chunked(&b, 20, ",")),
        ("comma_sp", chunked(&b, 20, ", ")),
        ("quote_comma", format!("\"{}\"", chunked(&b, 20, "\",\""))),
        (
            "quote_comma_sp",
            format!("\"{}\"", chunked(&b, 20, "\", \"")),
        ),
        ("quote_plus", format!("\"{}\"", chunked(&b, 20, "\" + \""))),
        ("quote_sq", format!("'{}'", chunked(&b, 20, "' '"))),
        ("json_array", format!("[\"{}\"]", chunked(&b, 20, "\", \""))),
        ("dots", chunked(&b, 20, ".")),
        ("pct20", chunked(&b, 20, "%20")),
        ("nbsp", chunked(&b, 20, "\u{a0}")),
        ("zero_width", chunked(&b, 20, "\u{200b}")),
        ("cr_lf_76", chunked(&b, 76, "\r\n")),
    ]
}

// ---- 1: separated base64 ----

#[test]
fn separated_base64_keys_are_refused_on_read() {
    let d = Dirs::new("b64sep");
    for (name, text) in separated_variants() {
        d.write(&format!("{name}.txt"), &text);
        assert!(read_denied(&d, &format!("{name}.txt")), "cat {name}");
        assert!(open_denied(&d, &format!("{name}.txt")), "open {name}");
    }
    // Inside a JSON or YAML value and after other text.
    let b = b64();
    let (head, tail) = b.split_at(14);
    d.write("in.json", &format!("{{\"k\":\"{head} {tail}\"}}"));
    d.write("in.yaml", &format!("key: {head} {tail}\nname: web\n"));
    for name in ["in.json", "in.yaml"] {
        assert!(read_denied(&d, name), "{name}");
    }
}

#[test]
fn separated_base64_keys_are_redacted_whole() {
    for (name, text) in separated_variants() {
        let (r, changed) = redact_str(&format!("data: {text}\nname: web\n"));
        assert!(changed, "{name}: {r}");
        assert!(r.contains("name: web"), "{name}: {r}");
        let letters = r.chars().filter(|c| c.is_ascii_alphanumeric()).count();
        assert!(letters < 30, "{name} left {letters} characters: {r:?}");
    }
}

#[test]
fn words_after_a_separated_run_stay_readable() {
    let b = b64();
    let body = b.trim_end_matches('=');
    let (r, _) = redact_str(&format!(
        "key = {} # then the rest of the line\nnext\n",
        chunked(body, 20, " ")
    ));
    assert!(r.contains("then the rest of the line"), "{r}");
    assert!(r.contains("\nnext\n"), "{r}");
}

#[test]
fn separated_text_that_is_no_key_is_not_touched() {
    let d = Dirs::new("b64sepfp");
    let data = STANDARD.encode("hello world, this is ordinary text\n".repeat(40));
    for (name, text) in [
        ("sp.txt", chunked(&data, 7, " ")),
        ("comma.txt", chunked(&data, 20, ", ")),
        (
            "json.txt",
            format!("[\"{}\"]", chunked(&data, 20, "\", \"")),
        ),
    ] {
        d.write(name, &text);
        let o = d.run(&format!("cat(\"{name}\") | len"));
        assert!(!denied(&o), "{name}: {}", err(&o));
        let (r, changed) = redact_str(&text);
        assert!(!changed, "{name}: {r}");
    }
    let (r, changed) = redact_str("a list: LS0t, LS1C, RUdJ, Ti and so on, more words here");
    assert!(!changed, "{r}");
}

// ---- 2: JWK, object by object ----

const PRIV_D: &str = "PRIVD0000AAAAbbbbCCCC1";

fn jwk_obj(extra: &str) -> String {
    format!("{{\"kty\":\"RSA\",\"n\":\"PUBMODULUS1234\",\"e\":\"AQAB\",\"d\":\"{PRIV_D}\"{extra}}}")
}

#[test]
fn a_jwk_with_far_apart_members_or_no_kty_is_refused() {
    let d = Dirs::new("jwkfar");
    let pad = "x".repeat(70_000);
    d.write(
        "far.json",
        &format!("{{\"kty\":\"RSA\",\"pad\":\"{pad}\",\"n\":\"PUBN12345\",\"e\":\"AQAB\",\"d\":\"{PRIV_D}\"}}"),
    );
    d.write(
        "far2.json",
        &format!("{{\"d\":\"{PRIV_D}\",\"pad\":\"{pad}\",\"kty\":\"RSA\"}}"),
    );
    d.write(
        "nokty.json",
        &format!("{{\"n\":\"PUBMODULUS1234\",\"e\":\"AQAB\",\"d\":\"{PRIV_D}\"}}"),
    );
    d.write(
        "nokty_ec.json",
        &format!(
            "{{\"crv\":\"P-256\",\"x\":\"PUBX12345\",\"y\":\"PUBY12345\",\"d\":\"{PRIV_D}\"}}"
        ),
    );
    for name in ["far.json", "far2.json", "nokty.json", "nokty_ec.json"] {
        assert!(read_denied(&d, name), "cat {name}");
        assert!(open_denied(&d, name), "open {name}");
    }
    let o = d.run("open(\"far.json\").d");
    assert!(!out(&o).contains(PRIV_D), "{}", out(&o));
}

#[test]
fn escaped_member_names_and_jwks_inside_strings_are_refused() {
    let d = Dirs::new("jwkesc");
    d.write(
        "esc.json",
        &format!("{{\"kty\":\"RSA\",\"\\u0064\":\"{PRIV_D}\"}}"),
    );
    let inner = jwk_obj("").replace('"', "\\\"");
    d.write("str.json", &format!("{{\"note\":\"{inner}\"}}"));
    let twice = inner.replace('\\', "\\\\").replace('"', "\\\"");
    d.write(
        "str2.json",
        &format!("{{\"note\":\"{{\\\"inner\\\":\\\"{twice}\\\"}}\"}}"),
    );
    d.write(
        "set.json",
        &format!(
            "{{\"keys\":[{{\"kty\":\"RSA\",\"n\":\"PUBN12345\",\"e\":\"AQAB\"}},{}]}}",
            jwk_obj("")
        ),
    );
    d.write("lines.jsonl", &format!("{{\"id\":1}}\n{}\n", jwk_obj("")));
    d.write(
        "oth.json",
        "{\"kty\":\"RSA\",\"n\":\"a\",\"e\":\"b\",\"oth\":[{\"r\":\"OTHRVALUE12345678901\",\"d\":\"OTHDVALUE12345678901\",\"t\":\"OTHTVALUE12345678901\"}]}",
    );
    for name in [
        "esc.json",
        "str.json",
        "str2.json",
        "set.json",
        "lines.jsonl",
        "oth.json",
    ] {
        assert!(read_denied(&d, name), "cat {name}");
        assert!(open_denied(&d, name), "open {name}");
    }
}

#[test]
fn jwk_mappings_in_yaml_and_toml_are_refused() {
    let d = Dirs::new("jwkyaml");
    d.write(
        "jwk.yaml",
        &format!("kty: RSA\nn: PUBMODULUS1234\ne: AQAB\nd: {PRIV_D}\n"),
    );
    d.write(
        "set.yaml",
        &format!("keys:\n  - kty: RSA\n    n: PUBN12345\n    e: AQAB\n  - kty: RSA\n    d: \"{PRIV_D}\"\n"),
    );
    d.write("flow.yaml", &format!("key: {{kty: RSA, d: {PRIV_D}}}\n"));
    d.write(
        "jwk.toml",
        &format!("[key]\nkty = \"RSA\"\nn = \"PUBMODULUS1234\"\nd = \"{PRIV_D}\"\n"),
    );
    d.write(
        "inline.toml",
        &format!("key = {{ kty = \"EC\", d = \"{PRIV_D}\" }}\n"),
    );
    d.write("block.yaml", &format!("kty: oct\nk: |\n  {PRIV_D}\n"));
    for name in [
        "jwk.yaml",
        "set.yaml",
        "flow.yaml",
        "jwk.toml",
        "inline.toml",
        "block.yaml",
    ] {
        assert!(read_denied(&d, name), "cat {name}");
    }
    let (r, changed) = redact_str(&format!("kty: RSA\nn: PUBMODULUS1234\nd: {PRIV_D}\n"));
    assert!(
        changed && !r.contains(PRIV_D) && r.contains("PUBMODULUS1234"),
        "{r}"
    );
    let (r, _) = redact_str(&format!("[key]\nkty = \"RSA\"\nd = \"{PRIV_D}\"\n"));
    assert!(!r.contains(PRIV_D) && r.contains("kty = \"RSA\""), "{r}");
}

#[test]
fn unrelated_d_p_q_k_fields_and_public_sets_read_normally() {
    let d = Dirs::new("jwkfp");
    d.write(
        "fp.json",
        "{\"kty\":\"RSA\",\"n\":\"abc\",\"e\":\"AQAB\",\"items\":[{\"d\":\"dvalue12345\",\"p\":\"pvalue12345\",\"q\":\"qvalue12345\",\"k\":\"kvalue12345\"}],\"other\":{\"name\":\"x\"}}",
    );
    d.write(
        "fp2.json",
        "{\"d\":\"dvalue12345\",\"p\":\"pvalue12345\",\"q\":\"qvalue12345\",\"k\":\"kvalue12345\"}",
    );
    d.write(
        "fp3.json",
        "{\"keys\":[{\"kty\":\"RSA\",\"n\":\"PUBN12345\",\"e\":\"AQAB\"},{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"PUBX12345\",\"y\":\"PUBY12345\"}],\"chart\":{\"d\":\"dataval12345\",\"p\":\"pv1234567\"}}",
    );
    d.write(
        "fp4.yaml",
        "kty: RSA\nn: PUBN12345\ne: AQAB\nlist:\n  - d: dvalue12345\n    p: pvalue12345\n",
    );
    // A struct literal with fields named like key members holds no key.
    d.write(
        "point.rs",
        "let p = P { d: distance_value, n: name_value, e: edge_value };\nlet kty = \"RSA\";\n",
    );
    for name in ["fp.json", "fp2.json", "fp3.json", "fp4.yaml", "point.rs"] {
        for call in ["cat", "open"] {
            let o = d.run(&format!("{call}(\"{name}\") | len"));
            assert!(!denied(&o), "{call} {name} was refused: {}", err(&o));
        }
    }
    let o = d.run("open(\"fp.json\").items[0].d");
    assert!(out(&o).contains("dvalue12345"), "{}{}", out(&o), err(&o));
    let (r, changed) = redact_str(&std::fs::read_to_string(d.ws().join("fp.json")).unwrap());
    assert!(!changed && r.contains("dvalue12345"), "{r}");
}

#[test]
fn a_record_is_judged_as_a_jwk_by_its_own_members() {
    let d = Dirs::new("jwkrec");
    let o = d.run(&format!(
        "from_json('{{\"n\":\"PUBMODULUS1234\",\"e\":\"AQAB\",\"d\":\"{PRIV_D}\"}}')"
    ));
    assert!(!out(&o).contains(PRIV_D), "{}{}", out(&o), err(&o));
    assert!(out(&o).contains("PUBMODULUS1234"), "{}{}", out(&o), err(&o));
    let o = d.run("from_json('{\"kty\":\"RSA\",\"n\":\"abc\",\"x\":{\"d\":\"dvalue12345\"}}')");
    assert!(out(&o).contains("dvalue12345"), "{}{}", out(&o), err(&o));
}

// ---- 3: search_code ----

#[test]
fn search_code_keeps_line_numbers_for_files_named_like_secrets() {
    let d = Dirs::new("search");
    d.write("auth.py", "import authlib_core_module\n");
    d.write("token.txt", "hello world 2026\n");
    d.write("password.md", "notes about the login page\n");
    let o = d.run("search_code(\"authlib\")");
    assert!(
        out(&o).contains("auth.py:1:import authlib_core_module"),
        "{}{}",
        out(&o),
        err(&o)
    );
    let o = d.run("search_code(\"hello\")");
    assert!(
        out(&o).contains("token.txt:1:hello world 2026"),
        "{}{}",
        out(&o),
        err(&o)
    );
    let o = d.run("search_code(\"login\")");
    assert!(
        out(&o).contains("password.md:1:notes about the login page"),
        "{}{}",
        out(&o),
        err(&o)
    );
    for line in [
        "auth.py:1:import x",
        "./src/token.rs:12:use std::fs;",
        "auth.log:1:2026-11-01 started",
        "pass.txt:3:hello world",
    ] {
        let (r, changed) = redact_str(line);
        assert!(!changed && r == line, "{line} -> {r}");
    }
    // A real secret is still redacted, also behind a grep prefix.
    for (line, leak) in [
        ("password:hunter2hunter2", "hunter2"),
        ("auth.py:3:token=R68SECRETVALUE1", "R68SECRETVALUE"),
        (
            "src/a.py:7:password = \"R68SECRETVALUE1\"",
            "R68SECRETVALUE",
        ),
        ("token.txt: R68SECRETVALUE1", "R68SECRETVALUE"),
    ] {
        let (r, changed) = redact_str(line);
        assert!(changed && !r.contains(leak), "{line} -> {r}");
    }
    d.write(".env", "password=hunter2hunter2\n");
    let o = d.run("search_code(\"hunter\")");
    assert!(
        !out(&o).contains("hunter2hunter2"),
        "{}{}",
        out(&o),
        err(&o)
    );
}

// ---- 4: steering blocklist for ish -b ----

#[test]
fn export_in_the_shell_applies_the_set_env_rule() {
    let d = Dirs::new("steer");
    for script in [
        "export TZ=/x",
        "export TZ=:x",
        "export TZ=../x",
        "export TERM=a/b",
        "export TERM=../x",
        "export LC_ALL=/tmp/x",
        "export PGHOST=evil",
        "export PGSERVICEFILE=x",
        "export PGSSLROOTCERT=x",
        "export MYSQL_HOME=x",
        "export VAULT_ADDR=http://x",
        "export FPATH=x",
        "export VAULT_TOKEN=x",
        "TZ=/x env",
        "PGHOST=evil env",
        "env TZ=/x true",
        "env -i PGHOST=evil printf x",
        "x=TZ; export $x=/x",
    ] {
        let o = d.run_b(script);
        assert_eq!(
            o.status.code(),
            Some(77),
            "{script}: {}{}",
            out(&o),
            err(&o)
        );
        assert!(err(&o).contains("E_POLICY_DENY"), "{script}: {}", err(&o));
    }
    // A plain zone and terminal name are fine, and so is a variable that is not
    // exported.
    for script in [
        "export TZ=UTC",
        "export TZ=America/New_York",
        "export TERM=xterm-256color",
        "export LANG=C.UTF-8",
        "TZ=/x; echo $TZ",
        "export MYAPP_HOST=x",
    ] {
        let o = d.run_b(script);
        assert_eq!(o.status.code(), Some(0), "{script}: {}{}", out(&o), err(&o));
    }
}

#[test]
fn set_env_refuses_the_new_names_and_the_path_values() {
    let d = Dirs::new("setenv");
    for (name, value) in [
        ("PGHOST", "evil"),
        ("PGHOSTADDR", "10.0.0.1"),
        ("PGSERVICEFILE", "x"),
        ("PGPASSFILE", "x"),
        ("PGSSLMODE", "disable"),
        ("MYSQL_HOME", "x"),
        ("MYSQL_PWD", "x"),
        ("VAULT_ADDR", "http://x"),
        ("VAULT_TOKEN", "x"),
        ("FPATH", "x"),
        ("SQLITE_TMPDIR", "x"),
        ("TZ", "/x"),
        ("TZ", ":/x"),
        ("TERM", "a/b"),
    ] {
        let o = d.run(&format!("set_env(\"{name}\", \"{value}\")"));
        assert!(
            err(&o).contains("E_POLICY_DENY"),
            "{name}={value}: {}{}",
            out(&o),
            err(&o)
        );
    }
    for (name, value) in [("TZ", "UTC"), ("TERM", "xterm"), ("R68_PLAIN", "1")] {
        let o = d.run(&format!("set_env(\"{name}\", \"{value}\")"));
        assert!(
            !err(&o).contains("E_POLICY_DENY"),
            "{name}={value}: {}",
            err(&o)
        );
    }
}

// ---- 5: low ----

#[test]
fn short_octal_braced_unicode_and_plus_forms_of_a_marker_are_refused() {
    let d = Dirs::new("forms");
    // `-----BEGIN PRIVATE KEY-----` with a body line.
    let octal =
        format!("\\55\\55\\55\\55\\55BEGIN\\40PRIVATE\\40KEY\\55\\55\\55\\55\\55\\12{BODY}\\12");
    d.write("oct1.py", &format!("x = \"{octal}\"\n"));
    let braced: String = format!("{}\n{BODY}\n", begin())
        .chars()
        .map(|c| {
            if c == '-' || c == '\n' {
                format!("\\u{{{:x}}}", c as u32)
            } else {
                c.to_string()
            }
        })
        .collect();
    d.write("brace.txt", &braced);
    let plus = format!(
        "{}%0A{BODY}%0A",
        begin().replace(' ', "+").replace('-', "%2D")
    );
    d.write("plus.txt", &plus);
    let plus_dash = format!("{}%0A{BODY}%0A", begin().replace(' ', "+"));
    d.write("plus_dash.txt", &plus_dash);
    for name in ["oct1.py", "brace.txt", "plus.txt", "plus_dash.txt"] {
        assert!(read_denied(&d, name), "{name}");
    }
    // Text that merely has these escapes is not a key.
    d.write(
        "plain.txt",
        "tab\\1 and \\u{1F600} and a+b+c and \\55 percent\n",
    );
    let o = d.run("cat(\"plain.txt\") | len");
    assert!(!denied(&o), "{}", err(&o));
}

#[test]
fn more_secret_forms_are_redacted() {
    let leak = "R68SECRETVALUE";
    for text in [
        "api_key: &k |\n  R68SECRETVALUE1\n",
        "password2: !!str |\n  R68SECRETVALUE1\n",
        "password: !!str |-\n  R68SECRETVALUE1\n",
        "sshpass -p \"ESC\\\"R68SECRETVALUE1\" ssh x",
        "redis-cli -a R68SECRETVALUE1 ping",
        "redis-cli -h cache -p 6379 -a R68SECRETVALUE1 ping",
        "redis-cli -a 'R68SECRETVALUE1' ping",
    ] {
        let (r, changed) = redact_str(text);
        assert!(changed && !r.contains(leak), "{text:?} -> {r:?}");
    }
    let (r, _) = redact_str("sshpass -p \"ESC\\\"R68SECRETVALUE1\" ssh x");
    assert_eq!(r, "sshpass -p [REDACTED] ssh x");
    // A variable reference in URL credentials is not a secret; a password is.
    for text in [
        "DB = \"postgres://u:${PW}@h/db\"",
        "url=postgres://u:$DB_PASS@h/db",
        "redis-cli -h cache ping",
        "redis-cli -a \"$REDIS_PW\" ping",
    ] {
        let (r, changed) = redact_str(text);
        assert!(!changed && r == text, "{text} -> {r}");
    }
    let (r, _) = redact_str("postgres://u:R68SECRETVALUE1@h/db");
    assert_eq!(r, "postgres://u:[REDACTED]@h/db");
}

fn audit_lines(d: &Dirs) -> Vec<String> {
    std::fs::read_to_string(d.root.join("audit.log"))
        .unwrap_or_default()
        .lines()
        .map(str::to_string)
        .collect()
}

#[test]
fn a_refused_command_is_not_audited_as_a_write() {
    let d = Dirs::new("audit");
    let log = d.root.join("audit.log");
    let run = |script: &str| {
        d.cmd(&["--timeout", "60", "-b", "-c", script])
            .env("IRONSHELL_AUDIT_LOG", &log)
            .output()
            .expect("run ish -b")
    };
    // An unapproved program with a redirection: nothing is written.
    let o = run("env printf x > refused.txt");
    assert!(
        !d.ws().join("refused.txt").exists(),
        "{}{}",
        out(&o),
        err(&o)
    );
    let lines = audit_lines(&d);
    let text = lines.join("\n");
    assert!(text.contains("needs_approval"), "{text}");
    assert!(
        !lines.iter().any(|l| l.contains("write_local")
            && l.contains("\"allow\"")
            && l.contains("refused.txt")),
        "{text}"
    );
    // A write that happens is audited once as an allowed write.
    let o = run("echo hi > done.txt");
    assert_eq!(
        std::fs::read_to_string(d.ws().join("done.txt")).unwrap(),
        "hi\n",
        "{}",
        err(&o)
    );
    let lines = audit_lines(&d);
    let hits = lines
        .iter()
        .filter(|l| l.contains("write_local") && l.contains("\"allow\"") && l.contains("done.txt"))
        .count();
    assert_eq!(hits, 1, "{}", lines.join("\n"));
}
