//! Round 67a: a private key written as base64 (a Kubernetes `tls.key`, a `.env`
//! blob, a bare file) is refused on read, redacted in output and refused by
//! every decoding builtin; more escape forms (octal, `\U`, HTML entities,
//! percent-encoding, zero-width characters) and UTF-16 files are judged as keys;
//! a JWK private member is a private key and is redacted; YAML block scalars,
//! TOML multi-line strings, `redis://:pw@host` and `sshpass -p` are redacted;
//! `token_type = "Identifier"` and `"${DB_PASSWORD}"` stay readable; `touch` at
//! the journal limit names the budget.
//! Every key and secret here is fake, and every key text is built at run time.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use base64::engine::general_purpose::{STANDARD, URL_SAFE};
use base64::Engine as _;
use iron_shell::safety::redact_str;

struct Dirs {
    root: PathBuf,
}

impl Dirs {
    fn new(tag: &str) -> Dirs {
        let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join("round67a_security")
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
            .env("IRONSHELL_MODE", "agent")
            .env("IRONSHELL_WORKSPACE", self.ws());
        cmd
    }

    fn run(&self, code: &str) -> Output {
        self.cmd(&["--timeout", "60", "-c", code])
            .output()
            .expect("run ish")
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.ws().join(name), text).unwrap();
    }

    fn write_bytes(&self, name: &str, bytes: &[u8]) {
        std::fs::write(self.ws().join(name), bytes).unwrap();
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

const BODY: &str = "R67BODYLINEA1";
const BODY2: &str = "R67BODYLINEB2";

fn pem() -> String {
    format!("{}\n{BODY}\n{BODY2}\n{}\n", begin(), end())
}

fn denied(o: &Output) -> bool {
    err(o).contains("E_POLICY_DENY") && err(o).contains("private key")
}

fn read_denied(d: &Dirs, name: &str) -> bool {
    denied(&d.run(&format!("cat(\"{name}\") | len")))
}

// ---- 1: base64 keys ----

/// The base64 of the PEM with `pad` bytes of text before it, so the marker
/// takes each of the three alignments in a group of three bytes.
fn b64_of(pad: usize) -> String {
    STANDARD.encode(format!("{}{}", "x".repeat(pad), pem()))
}

#[test]
fn a_base64_key_file_is_refused_at_every_alignment() {
    let d = Dirs::new("b64files");
    for pad in 0..3 {
        let b64 = b64_of(pad);
        d.write(&format!("bare{pad}.txt"), &b64);
        d.write(
            &format!("k8s{pad}.yaml"),
            &format!(
                "apiVersion: v1\nkind: Secret\ndata:\n  tls.crt: QUJDREVGR0g=\n  tls.key: {b64}\n"
            ),
        );
        d.write(
            &format!("k8s{pad}.json"),
            &format!("{{\"data\":{{\"tls.key\":\"{b64}\"}}}}"),
        );
        d.write(
            &format!("env{pad}.env"),
            &format!("SIGNING_B64={b64}\nOTHER=1\n"),
        );
        for name in [
            format!("bare{pad}.txt"),
            format!("k8s{pad}.yaml"),
            format!("k8s{pad}.json"),
            format!("env{pad}.env"),
        ] {
            assert!(read_denied(&d, &name), "{name} was not refused");
        }
    }
    // The reproduction of the round 67 report: a read and a decode in one step.
    let o = d.run("open(\"k8s0.yaml\").data[\"tls.key\"] | base64_decode | replace(\"-\", \"_\")");
    assert!(denied(&o), "{}{}", out(&o), err(&o));
    assert!(!out(&o).contains(BODY), "{}", out(&o));
}

#[test]
fn a_url_safe_wrapped_or_escaped_base64_key_is_refused() {
    let d = Dirs::new("b64forms");
    let url_safe = URL_SAFE.encode(pem());
    d.write("urlsafe.txt", &url_safe);
    // `base64` wraps at 76 columns.
    let b64 = b64_of(0);
    let wrapped: Vec<&str> = b64
        .as_bytes()
        .chunks(76)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    d.write("wrapped.txt", &wrapped.join("\n"));
    // JSON escapes `/` as `\/` and a line break as `\n`.
    let escaped = b64.replace('/', "\\/");
    d.write("escaped.json", &format!("{{\"k\":\"{escaped}\"}}"));
    // Windows line breaks.
    d.write("crlf.txt", &wrapped.join("\r\n"));
    for name in ["urlsafe.txt", "wrapped.txt", "escaped.json", "crlf.txt"] {
        assert!(read_denied(&d, name), "{name} was not refused");
    }
}

#[test]
fn a_key_beyond_a_chunk_boundary_in_base64_is_refused() {
    let d = Dirs::new("b64chunk");
    let b64 = b64_of(0);
    // Offsets around the 64 KiB chunk size and its 2 KiB overlap.
    for pad in [2000usize, 2048, 63_480, 65_530, 65_536, 65_540, 131_000] {
        d.write("big.txt", &format!("{}\n{b64}\n", "a ".repeat(pad / 2)));
        assert!(read_denied(&d, "big.txt"), "pad {pad} was not refused");
    }
}

#[test]
fn base64_that_is_not_a_key_is_not_refused() {
    let d = Dirs::new("b64fp");
    // The marker in a string followed by code: a program that names it.
    let code = format!("let marker = \"{}\";\nprintln!(\"{{marker}}\");\n", begin());
    d.write("code.b64", &STANDARD.encode(code));
    // The marker alone, with no body.
    d.write("alone.b64", &STANDARD.encode(begin()));
    // The marker line in prose.
    d.write(
        "prose.b64",
        &STANDARD.encode(format!("A PEM file starts with {} and a body.\n", begin())),
    );
    // Ordinary base64 data and a run that only starts like the marker.
    d.write(
        "data.b64",
        &STANDARD.encode("hello world, this is ordinary text\n".repeat(20)),
    );
    d.write(
        "lookalike.txt",
        "LS0tLS1CRUdJTiBzb21lIG90aGVyIHRleHQ gone\n",
    );
    for name in [
        "code.b64",
        "alone.b64",
        "prose.b64",
        "data.b64",
        "lookalike.txt",
    ] {
        let o = d.run(&format!("cat(\"{name}\") | len"));
        assert!(!denied(&o), "{name} was refused: {}", err(&o));
    }
}

#[test]
fn base64_of_a_key_in_output_is_redacted() {
    for pad in 0..3 {
        let b64 = b64_of(pad);
        let (r, changed) = redact_str(&format!("tls.key: {b64}\nname: web\n"));
        assert!(changed, "pad {pad}: {r}");
        assert!(r.contains("tls.key: [REDACTED]"), "{r}");
        assert!(r.contains("name: web"), "{r}");
        assert!(!r.contains(&b64[..24]), "{r}");
        let (r, _) = redact_str(&format!("{{\"data\":{{\"tls.key\":\"{b64}\"}}}}"));
        assert!(r.contains("\"tls.key\":\"[REDACTED]\""), "{r}");
    }
    // A wrapped run is hidden whole, and the text after it stays.
    let b64 = b64_of(0);
    let wrapped: Vec<&str> = b64
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    let (r, _) = redact_str(&format!("{}\nafter: 1\n", wrapped.join("\n")));
    assert_eq!(r.trim_end(), "[REDACTED]\nafter: 1", "{r}");
    // Base64 that is not a key is not touched.
    let data = STANDARD.encode("hello world, this is ordinary text\n".repeat(20));
    let (r, changed) = redact_str(&format!("blob: {data}\n"));
    assert!(!changed, "{r}");
}

#[test]
fn every_decoder_refuses_a_key_it_would_produce() {
    let d = Dirs::new("decoders");
    let key = pem();
    let b64 = STANDARD.encode(&key);
    let hex: String = key.bytes().map(|b| format!("{b:02x}")).collect();
    let pct: String = key.bytes().map(|b| format!("%{b:02X}")).collect();
    for code in [
        format!("\"{b64}\" | base64_decode | len"),
        format!("base64_decode(\"{b64}\") | len"),
        format!("\"{hex}\" | hex_decode | len"),
        format!("\"{pct}\" | url_decode | len"),
        format!("crypto_base64_decode(\"{b64}\") | len"),
        format!("crypto_hex_decode(\"{hex}\") | len"),
    ] {
        let o = d.run(&code);
        assert!(denied(&o), "{}: {}{}", &code[..20], out(&o), err(&o));
        assert!(err(&o).contains("decoded text"), "{}", err(&o));
    }
    // web_decode_url is a gated call (a network effect); once approved, it
    // refuses a key too.
    let code = format!("web_decode_url(\"{pct}\") | len");
    let first = d.run(&code);
    let text = err(&first);
    let token = text
        .split("apv_")
        .nth(1)
        .map(|t| {
            format!(
                "apv_{}",
                t.chars()
                    .take_while(|c| c.is_ascii_hexdigit())
                    .collect::<String>()
            )
        })
        .expect("an approval token");
    let o = d
        .cmd(&["--timeout", "60", "-c", &code])
        .env("IRONSHELL_APPROVE", token)
        .output()
        .expect("run ish");
    assert!(denied(&o), "{}{}", out(&o), err(&o));
    // A decoder still decodes what is not a key.
    for (code, want) in [
        ("\"aGVsbG8=\" | base64_decode", "hello"),
        ("\"68656c6c6f\" | hex_decode", "hello"),
        ("\"a%20b\" | url_decode", "a b"),
    ] {
        let o = d.run(code);
        assert_eq!(out(&o).trim(), want, "{code}: {}", err(&o));
    }
}

#[test]
fn a_gzip_of_a_base64_key_is_refused_on_read() {
    use std::io::Write as _;
    let d = Dirs::new("gzip");
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(b64_of(0).as_bytes()).unwrap();
    d.write_bytes("k.txt.gz", &enc.finish().unwrap());
    let o = d.run("gzip_read(\"k.txt.gz\") | len");
    assert!(denied(&o), "{}{}", out(&o), err(&o));
}

// ---- 2: more escape forms ----

fn dashed(s: &str, dash: &str) -> String {
    s.replace('-', dash)
}

#[test]
fn octal_unicode_entity_and_percent_escapes_are_refused() {
    let d = Dirs::new("escapes");
    let b = begin();
    let e = end();
    // Octal: dashes, spaces and the line break.
    let oct = |s: &str| s.replace('-', "\\055").replace(' ', "\\040");
    d.write(
        "oct.py",
        &format!("k = \"{}\\012{BODY}\\012{}\"\n", oct(&b), oct(&e)),
    );
    // `\UXXXXXXXX`.
    d.write(
        "big_u.py",
        &format!(
            "k = \"{}\\n{BODY}\\n{}\"\n",
            dashed(&b, "\\U0000002d"),
            dashed(&e, "\\U0000002d")
        ),
    );
    // HTML entities, decimal, hexadecimal and named.
    d.write(
        "ent.html",
        &format!(
            "<pre>{}&#10;{BODY}&#10;{}</pre>\n",
            dashed(&b, "&#45;"),
            dashed(&e, "&#45;")
        ),
    );
    d.write(
        "enth.html",
        &format!(
            "<pre>{}&#xa;{BODY}&#xA;{}</pre>\n",
            dashed(&b, "&#x2d;"),
            dashed(&e, "&#x2D;")
        ),
    );
    d.write(
        "named.html",
        &format!(
            "<pre>{}&NewLine;{BODY}&NewLine;{}</pre>\n",
            dashed(&b, "&dash;"),
            dashed(&e, "&hyphen;")
        ),
    );
    d.write(
        "br.html",
        &format!("<p>{b}<br>{BODY}<br/>{BODY2}<br />{e}</p>\n"),
    );
    // Percent-encoding.
    let pct = |s: &str| s.replace('-', "%2D").replace(' ', "%20");
    d.write("pct.txt", &format!("{}%0A{BODY}%0A{}", pct(&b), pct(&e)));
    // Two passes: a percent-encoded backslash and `n`.
    d.write("nested.txt", &format!("{b}%5Cn{BODY}%5Cn{e}"));
    for name in [
        "oct.py",
        "big_u.py",
        "ent.html",
        "enth.html",
        "named.html",
        "br.html",
        "pct.txt",
        "nested.txt",
    ] {
        assert!(read_denied(&d, name), "{name} was not refused");
    }
}

#[test]
fn ordinary_text_with_escape_forms_is_not_refused() {
    let d = Dirs::new("escapes_fp");
    d.write(
        "prose.txt",
        "Sale: 50%25 off, 100% sure &amp; more &lt;b&gt;. A rule: -----\nThe octal \\055 is a dash; \\U0000002d too; &#45; and %2D.\nA line<br>break.\n",
    );
    // The marker named in a program, with the escapes in the program's text.
    d.write(
        "src.py",
        &format!(
            "MARK = \"{}\"\nprint(MARK + \"%0A\")\n",
            dashed(&begin(), "\\055")
        ),
    );
    for name in ["prose.txt", "src.py"] {
        let o = d.run(&format!("cat(\"{name}\") | len"));
        assert!(!denied(&o), "{name} was refused: {}", err(&o));
    }
}

// ---- 3: UTF-16 ----

fn utf16(text: &str, big: bool, bom: bool) -> Vec<u8> {
    let mut v = Vec::new();
    if bom {
        v.extend(if big { [0xFE, 0xFF] } else { [0xFF, 0xFE] });
    }
    for u in text.encode_utf16() {
        v.extend(if big {
            u.to_be_bytes()
        } else {
            u.to_le_bytes()
        });
    }
    v
}

#[test]
fn a_utf16_key_file_is_refused_like_a_utf8_one() {
    let d = Dirs::new("utf16");
    for (big, bom) in [(false, true), (true, true), (false, false), (true, false)] {
        let name = format!(
            "k{}{}.txt",
            if big { "be" } else { "le" },
            if bom { "bom" } else { "" }
        );
        d.write_bytes(&name, &utf16(&pem(), big, bom));
        assert!(read_denied(&d, &name), "{name} was not refused");
        // The same file with CRLF line breaks.
        let crlf = pem().replace('\n', "\r\n");
        let name2 = format!("c{name}");
        d.write_bytes(&name2, &utf16(&crlf, big, bom));
        assert!(read_denied(&d, &name2), "{name2} was not refused");
    }
}

#[test]
fn a_utf16_text_file_that_is_no_key_names_its_encoding() {
    let d = Dirs::new("utf16text");
    let text = "name = web\nport = 8080\n";
    for (big, bom) in [(false, true), (true, true), (false, false), (true, false)] {
        let name = format!(
            "t{}{}.txt",
            if big { "be" } else { "le" },
            if bom { "bom" } else { "" }
        );
        d.write_bytes(&name, &utf16(text, big, bom));
        let o = d.run(&format!("cat(\"{name}\") | len"));
        assert!(!denied(&o), "{name}: {}", err(&o));
        assert!(!o.status.success(), "{name}: {}", out(&o));
        assert!(err(&o).contains("UTF-16"), "{name}: {}", err(&o));
    }
}

// ---- 4: JWK ----

fn jwk_text() -> String {
    format!(
        "{{\"kty\":\"RSA\",\"n\":\"PUBMODULUS1234\",\"e\":\"AQAB\",\"d\":\"{}\",\"p\":\"{}\",\"q\":\"{}\",\"dp\":\"{}\",\"dq\":\"{}\",\"qi\":\"{}\"}}",
        "PRIVD0000AAAA", "PRIVP1111BBBB", "PRIVQ2222CCCC", "PRIVDP333DDDD", "PRIVDQ444EEEE", "PRIVQI555FFFF"
    )
}

#[test]
fn a_private_jwk_is_refused_and_redacted() {
    let d = Dirs::new("jwk");
    d.write("priv.jwk", &jwk_text());
    // Members in another order, pretty-printed, as part of a key set, and oct.
    d.write(
        "set.json",
        "{\n  \"keys\": [\n    {\"kid\": \"a\", \"kty\": \"EC\", \"crv\": \"P-256\", \"x\": \"PUBX\", \"y\": \"PUBY\"},\n    {\n      \"d\" : \"PRIVEC000AAAA\",\n      \"kty\": \"EC\"\n    }\n  ]\n}\n",
    );
    d.write("oct.jwk", "{\"kty\":\"oct\",\"k\":\"PRIVOCTKEY0001\"}");
    for name in ["priv.jwk", "set.json", "oct.jwk"] {
        assert!(read_denied(&d, name), "{name} was not refused");
    }
    // A public key, and an object that only looks like one, can be read.
    d.write(
        "pub.jwk",
        "{\"kty\":\"RSA\",\"n\":\"PUBMODULUS1234\",\"e\":\"AQAB\",\"kid\":\"k1\"}",
    );
    d.write("other.json", "{\"kty\":\"x\",\"d\":\"1\"}");
    for name in ["pub.jwk", "other.json"] {
        let o = d.run(&format!("cat(\"{name}\") | len"));
        assert!(!denied(&o), "{name} was refused: {}", err(&o));
    }
    // The members are redacted in text, and in a record built from the text.
    let (r, _) = redact_str(&jwk_text());
    for leak in [
        "PRIVD0000",
        "PRIVP1111",
        "PRIVQ2222",
        "PRIVDP333",
        "PRIVDQ444",
        "PRIVQI555",
    ] {
        assert!(!r.contains(leak), "{r}");
    }
    assert!(r.contains("PUBMODULUS1234") && r.contains("AQAB"), "{r}");
    let o = d.run(&format!("from_json('{}')", jwk_text()));
    for leak in [
        "PRIVD0000",
        "PRIVP1111",
        "PRIVQ2222",
        "PRIVDP333",
        "PRIVDQ444",
        "PRIVQI555",
    ] {
        assert!(!out(&o).contains(leak), "{}{}", out(&o), err(&o));
    }
    assert!(out(&o).contains("PUBMODULUS1234"), "{}{}", out(&o), err(&o));
    // The `oth` entries of a multi-prime key.
    let oth = "{\"kty\":\"RSA\",\"n\":\"PUBN0000\",\"oth\":[{\"r\":\"PRIVR0000AAAA\",\"d\":\"PRIVOD000BBBB\",\"t\":\"PRIVT0000CCCC\"}]}";
    let (r, _) = redact_str(oth);
    for leak in ["PRIVR0000", "PRIVOD000", "PRIVT0000"] {
        assert!(!r.contains(leak), "{r}");
    }
    let o = d.run(&format!("from_json('{oth}')"));
    for leak in ["PRIVR0000", "PRIVOD000", "PRIVT0000"] {
        assert!(!out(&o).contains(leak), "{}{}", out(&o), err(&o));
    }
}

// ---- 5: redaction misses ----

fn hides(text: &str, leak: &str) {
    let (r, changed) = redact_str(text);
    assert!(changed && !r.contains(leak), "{text:?} -> {r:?}");
}

#[test]
fn yaml_block_scalars_under_a_secret_name_are_redacted() {
    for (text, leak) in [
        (
            "password: |\n  R67SECRETVALUE1\n  R67SECRETVALUE2\nname: web\n",
            "R67SECRETVALUE",
        ),
        ("token: >\n  R67SECRETVALUE1\n", "R67SECRETVALUE"),
        ("api_key: >-\n  R67SECRETVALUE1\n", "R67SECRETVALUE"),
        ("secret: |-\n    R67SECRETVALUE1\n", "R67SECRETVALUE"),
        (
            "db:\n  password: |+\n    R67SECRETVALUE1\n\n    R67SECRETVALUE2\n",
            "R67SECRETVALUE",
        ),
        ("- password: |\r\n    R67SECRETVALUE1\r\n", "R67SECRETVALUE"),
    ] {
        hides(text, leak);
    }
    // The lines after the block, and a block under another name, stay.
    let (r, _) =
        redact_str("password: |\n  R67SECRETVALUE1\nname: web\nnotes: |\n  plain words here\n");
    assert!(
        r.contains("name: web") && r.contains("plain words here"),
        "{r}"
    );
    let (r, _) = redact_str("password: |\n  R67SECRETVALUE1\nname: web\n");
    assert_eq!(r.lines().count(), 3, "{r}");
}

#[test]
fn toml_multiline_strings_under_a_secret_name_are_redacted() {
    for (text, leak) in [
        (
            "password = \"\"\"\nR67SECRETVALUE1\n\"\"\"\n",
            "R67SECRETVALUE",
        ),
        ("token = '''\nR67SECRETVALUE1\n'''\n", "R67SECRETVALUE"),
        (
            "secret = \"\"\"\\\n  R67SECRETVALUE1 \\\n  \"\"\"\n",
            "R67SECRETVALUE",
        ),
        (
            "[db]\napi_key = \"\"\"R67SECRETVALUE1\nR67SECRETVALUE2\"\"\"\nname = \"web\"\n",
            "R67SECRETVALUE",
        ),
    ] {
        hides(text, leak);
    }
    let (r, _) = redact_str(
        "notes = \"\"\"\nplain words here\n\"\"\"\npassword = \"\"\"\nR67SECRETVALUE1\n\"\"\"\n",
    );
    assert!(r.contains("plain words here"), "{r}");
    let (r, _) = redact_str("[db]\napi_key = \"\"\"R67SECRETVALUE1\"\"\"\nname = \"web\"\n");
    assert!(r.contains("name = \"web\""), "{r}");
}

#[test]
fn url_credentials_with_an_empty_user_and_sshpass_are_redacted() {
    for text in [
        "REDIS_URL=redis://:R67SECRETVALUE1@cache:6379/0",
        "url = \"redis://:R67SECRETVALUE1@cache\"",
        "sshpass -p 'R67SECRETVALUE1' ssh deploy@host",
        "sshpass -p R67SECRETVALUE1 ssh deploy@host",
        "sshpass -p \"R67SECRETVALUE1\" scp a b",
        "sshpass -e -p R67SECRETVALUE1 ssh host",
        "sshpass -pR67SECRETVALUE1 ssh host",
    ] {
        hides(text, "R67SECRETVALUE");
    }
    let (r, _) = redact_str("redis://:R67SECRETVALUE1@cache:6379/0");
    assert_eq!(r, "redis://:[REDACTED]@cache:6379/0");
    let (r, _) = redact_str("sshpass -p 'R67SECRETVALUE1' ssh deploy@host");
    assert_eq!(r, "sshpass -p [REDACTED] ssh deploy@host");
    // A variable, a file option and a plain URL are not secrets.
    for text in [
        "sshpass -p \"$SSH_PASS\" ssh host",
        "sshpass -f pw.txt ssh host",
        "redis://cache:6379/0",
        "http://host:8080/path",
    ] {
        let (r, changed) = redact_str(text);
        assert!(!changed, "{text} -> {r}");
    }
}

// ---- 6: low ----

#[test]
fn a_type_label_and_a_variable_reference_stay_readable() {
    for text in [
        "token_type = \"Identifier\"",
        "token_type: Bearer",
        "\"token_type\": \"Bearer\"",
        "password = \"${DB_PASSWORD}\"",
        "password: ${DB_PASSWORD}",
        "password = \"${DB_PASSWORD:-changeme}\"",
        "password = $DB_PASSWORD",
    ] {
        let (r, changed) = redact_str(text);
        assert!(!changed, "{text} -> {r}");
        assert_eq!(r, text);
    }
    // Real values under the same names are still hidden.
    for text in [
        "token = \"R67SECRETVALUE1\"",
        "access_token: R67SECRETVALUE1",
    ] {
        let (r, changed) = redact_str(text);
        assert!(changed && !r.contains("R67SECRETVALUE"), "{text} -> {r}");
    }
    let d = Dirs::new("labels");
    let o = d.run("from_json('{\"token_type\":\"Bearer\",\"access_token\":\"R67SECRETVALUE1\"}')");
    assert!(out(&o).contains("Bearer"), "{}{}", out(&o), err(&o));
    assert!(
        !out(&o).contains("R67SECRETVALUE"),
        "{}{}",
        out(&o),
        err(&o)
    );
}

#[test]
fn zero_width_characters_in_a_marker_do_not_hide_a_key() {
    let d = Dirs::new("zerowidth");
    for (name, zw) in [
        ("zwsp.txt", "\u{200b}"),
        ("zwnj.txt", "\u{200c}"),
        ("zwj.txt", "\u{200d}"),
        ("bom.txt", "\u{feff}"),
        ("wj.txt", "\u{2060}"),
    ] {
        let b = begin()
            .replace("PRIVATE", &format!("PRI{zw}VATE"))
            .replace("-----", &format!("-{zw}----"));
        d.write(name, &format!("{b}\n{BODY}\n{}\n", end()));
        assert!(read_denied(&d, name), "{name} was not refused");
    }
    d.write(
        "prose.txt",
        "A zero\u{200b}width space in a sentence, and -----\n",
    );
    let o = d.run("cat(\"prose.txt\") | len");
    assert!(!denied(&o), "{}", err(&o));
}

#[test]
fn touch_at_the_journal_limit_names_the_budget() {
    let d = Dirs::new("touch");
    let mut cmd = d.cmd(&["--timeout", "30", "-b", "-c", "touch f1 f2 f3 f4 f5"]);
    cmd.env("IRONSHELL_JOURNAL_MAX_ENTRIES", "3");
    let o = cmd.output().expect("run ish");
    assert!(err(&o).contains("E_BUDGET_EXCEEDED"), "{}", err(&o));
    assert!(
        !err(&o).contains("No such file or directory"),
        "{}",
        err(&o)
    );
    assert_eq!(o.status.code(), Some(69), "{}", err(&o));
    assert!(!d.ws().join("f4").exists());
}
