//! Round 69a: a private JSON Web Key written as YAML with plain values (and
//! TOML dotted keys and multi-line strings) is refused and redacted; a private
//! key run as a script (`bash FILE`, `sh FILE`, `ish -b FILE`, `ish FILE`,
//! `--explain FILE`, an import) is refused before any of it is parsed, so no
//! line of it is quoted; base64 of a key split by any separator is refused and
//! redacted whole; a YAML parse error does not quote a secret; an anchor before
//! a value or a list under a secret name is redacted; `env -S` and nested
//! `env` get the steering rule; and more names are refused.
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
            .join("round69a_security")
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
        let p = self.ws().join(name);
        if let Some(dir) = p.parent() {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(p, text).unwrap();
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

fn pem() -> String {
    let begin = ["-----BEGIN", "PRIVATE", "KEY-----"].join(" ");
    let end = ["-----END", "PRIVATE", "KEY-----"].join(" ");
    let line = format!("MIIEvQIBADANBgkqhkiG9w0BAQEFAASC{}", "R69BODYxx".repeat(3));
    format!("{begin}\n{line}\n{line}\n{line}\n{end}\n")
}

// ---- H1: JWKs written as YAML with plain values, and TOML forms ----

/// Each JWK form the report found printed whole: (file, text, private value).
fn jwk_forms() -> Vec<(&'static str, String, &'static str)> {
    vec![
        (
            "y3.yaml",
            "kty: EC\ncrv: P-256\nx: abc\ny: def\nd: ECYAMLDVAL12345\n".into(),
            "ECYAMLDVAL12345",
        ),
        (
            "rsa.yaml",
            "kty: RSA\nn: abc\ne: AQAB\nd: SEQDVALUE123456\n".into(),
            "SEQDVALUE123456",
        ),
        (
            "y2.yml",
            "keys:\n  - kty: RSA\n    n: abc\n    e: AQAB\n  - kty: RSA\n    n: abc\n    e: AQAB\n    d: SEQDVALUE123456\n".into(),
            "SEQDVALUE123456",
        ),
        (
            "list.yaml",
            "keys:\n- kty: RSA\n  n: a\n  d: YAMLLISTVALUE1234\n".into(),
            "YAMLLISTVALUE1234",
        ),
        (
            "list2.yaml",
            "- kty: RSA\n  n: a\n  e: AQAB\n  d: YAMLLIST2VALUE12\n".into(),
            "YAMLLIST2VALUE12",
        ),
        (
            "flow.yaml",
            "{kty: RSA, n: abc, e: AQAB, d: YAMLFLOWDVAL1234}\n".into(),
            "YAMLFLOWDVAL1234",
        ),
        (
            "flowlist.yaml",
            "keys: [{kty: RSA, n: a, d: YAMLFLOWLISTVAL12}]\n".into(),
            "YAMLFLOWLISTVAL12",
        ),
        (
            "oct.yaml",
            "kty: oct\nk: YAMLOCTVALUE12345\n".into(),
            "YAMLOCTVALUE12345",
        ),
        (
            "block.yaml",
            "kty: RSA\nn: a\nd: |\n  YAMLBLOCKVALUE1234\n".into(),
            "YAMLBLOCKVALUE1234",
        ),
        (
            "folded.yaml",
            "kty: RSA\nn: a\nd: >-\n  YAMLFOLDVALUE12345\n".into(),
            "YAMLFOLDVALUE12345",
        ),
        (
            "merge.yaml",
            "p: &p {kty: RSA, n: a}\nk:\n  <<: *p\n  d: YAMLMERGEVALUE123\n".into(),
            "YAMLMERGEVALUE123",
        ),
        (
            "merge_block.yaml",
            "base: &b\n  kty: RSA\n  n: a\nkey:\n  <<: *b\n  d: ANCHORDVALUE123\n".into(),
            "ANCHORDVALUE123",
        ),
        (
            "alias.yaml",
            "x: &d ALIASDVALUE12345\nkey:\n  kty: RSA\n  n: a\n  d: *d\n".into(),
            "ALIASDVALUE12345",
        ),
        (
            "anchored_d.yaml",
            "kty: RSA\nn: a\nd: &x ANCHOREDDVAL12345\n".into(),
            "ANCHOREDDVAL12345",
        ),
        (
            "indent4.yaml",
            "key:\n    kty: RSA\n    n: a\n    d: YAMLINDENT4VAL123\n".into(),
            "YAMLINDENT4VAL123",
        ),
        (
            "comment.yaml",
            "kty: RSA # type\nn: a\nd: YAMLCOMMENTVAL1234 # private\n".into(),
            "YAMLCOMMENTVAL1234",
        ),
        (
            "crlf.yaml",
            "kty: RSA\r\nn: a\r\nd: YAMLCRLFVALUE12345\r\n".into(),
            "YAMLCRLFVALUE12345",
        ),
        (
            "dot.toml",
            "key.kty = \"RSA\"\nkey.n = \"a\"\nkey.d = \"TOMLDOTVALUE12345\"\n".into(),
            "TOMLDOTVALUE12345",
        ),
        (
            "ml.toml",
            "[key]\nkty = \"RSA\"\nn = \"a\"\nd = \"\"\"\nTOMLMLVALUE12345\n\"\"\"\n".into(),
            "TOMLMLVALUE12345",
        ),
    ]
}

#[test]
fn private_jwks_with_plain_yaml_values_are_refused() {
    let d = Dirs::new("jwkyaml");
    for (name, text, _) in jwk_forms() {
        d.write(name, &text);
        let o = d.run(&format!("cat(\"{name}\") | len"));
        assert!(denied(&o), "cat {name}: {}", both(&o));
        let o = d.run_b(&format!("cat {name}"));
        assert!(denied(&o), "-b cat {name}: {}", both(&o));
        let o = d.run_b(&format!("grep -o 'd: .*' {name}"));
        assert!(denied(&o), "-b grep {name}: {}", both(&o));
    }
}

#[test]
fn private_jwks_with_plain_yaml_values_are_redacted_in_text() {
    for (name, text, secret) in jwk_forms() {
        let (r, changed) = redact_str(&text);
        assert!(changed && !r.contains(secret), "{name}: {r}");
    }
}

#[test]
fn public_jwks_and_struct_literals_read_normally() {
    let d = Dirs::new("jwkpub");
    for (name, text) in [
        ("pub.yaml", "kty: RSA\nn: abc\ne: AQAB\nuse: sig\n"),
        (
            "struct.rs",
            "let p = P { d: distance_value, n: name_value, e: edge_value };\n",
        ),
        (
            "other.yaml",
            "kty: RSA\nn: abc\nother:\n  d: SOMEVALUE12345\n",
        ),
        ("unknown.yaml", "kty: banana\nd: SOMEVALUE12345\n"),
    ] {
        d.write(name, text);
        let o = d.run(&format!("cat(\"{name}\") | len"));
        assert!(!denied(&o), "{name}: {}", both(&o));
    }
}

// ---- H2: a private key run as a script ----

#[test]
fn a_private_key_run_as_a_script_is_refused_before_it_is_parsed() {
    let d = Dirs::new("keyscript");
    let key = pem();
    for name in ["k/pem.txt", "k/pem.sh", "k/pem.ish", "k/jwk.json"] {
        if name.ends_with(".json") {
            d.write(
                name,
                "{\"kty\":\"RSA\",\"n\":\"abc\",\"e\":\"AQAB\",\"d\":\"JWKSCRIPTDVAL1234\"}\n",
            );
        } else {
            d.write(name, &key);
        }
    }
    d.write("imp.ish", "import \"k/pem.ish\"\n");
    let runs: Vec<(String, Output)> = vec![
        (
            "ish -b FILE".into(),
            d.cmd(&["-b", "k/pem.txt"]).output().unwrap(),
        ),
        ("ish FILE.sh".into(), d.cmd(&["k/pem.sh"]).output().unwrap()),
        (
            "ish FILE.ish".into(),
            d.cmd(&["k/pem.ish"]).output().unwrap(),
        ),
        (
            "ish --explain FILE".into(),
            d.cmd(&["--explain", "k/pem.ish"]).output().unwrap(),
        ),
        ("import".into(), d.cmd(&["imp.ish"]).output().unwrap()),
    ];
    for (what, o) in &runs {
        assert_eq!(o.status.code(), Some(77), "{what}: {}", both(o));
        assert!(denied(o), "{what}: {}", both(o));
        assert!(
            !both(o).contains("R69BODY"),
            "{what} quoted the key: {}",
            both(o)
        );
    }
    // `bash FILE` and `sh FILE` inside a script: on Windows they run in a
    // child `ish -b`, which is refused; elsewhere the real shell is a program
    // that needs approval. Either way no line of the key is quoted.
    for script in [
        "bash k/pem.txt; echo st=$?",
        "sh k/pem.txt; echo st=$?",
        "sh k/jwk.json; echo st=$?",
    ] {
        let o = d.run_b(script);
        let text = both(&o);
        assert!(!text.contains("R69BODY"), "{script}: {text}");
        assert!(!text.contains("JWKSCRIPTDVAL"), "{script}: {text}");
        if cfg!(windows) {
            assert!(out(&o).contains("st=77"), "{script}: {text}");
        }
    }
}

// ---- M1: base64 split by more separators ----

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

fn more_separators() -> Vec<(&'static str, String)> {
    let b = b64();
    let mut v: Vec<(&'static str, String)> = [
        ("pipe", "|"),
        ("emsp", "\u{2003}"),
        ("ideo", "\u{3000}"),
        ("nnbsp", "\u{202f}"),
        ("shy", "\u{ad}"),
        ("lrm", "\u{200e}"),
        ("mvs", "\u{180e}"),
        ("ff", "\u{c}"),
        ("vt", "\u{b}"),
        ("nul_byte", "\0"),
        ("br", "<br>"),
        ("br_slash", "<br/>"),
        ("ent32", "&#32;"),
        ("nbsp_ent", "&nbsp;"),
        ("x20", "\\x20"),
        ("u0020", "\\u0020"),
        ("bs_nl", "\\\n"),
        ("pct09", "%09"),
        ("pct0a", "%0A"),
        ("comment", "/*c*/"),
    ]
    .iter()
    .map(|(n, s)| (*n, chunked(&b, 20, s)))
    .collect();
    v.push((
        "yaml_seq",
        format!(
            "key:\n{}",
            b.as_bytes()
                .chunks(50)
                .map(|c| format!("  - {}\n", std::str::from_utf8(c).unwrap()))
                .collect::<String>()
        ),
    ));
    v
}

#[test]
fn base64_split_by_any_separator_is_refused_on_read() {
    let d = Dirs::new("b64more");
    for (name, text) in more_separators() {
        let file = format!("{name}.txt");
        d.write(&file, &text);
        let o = d.run(&format!("cat(\"{file}\") | len"));
        assert!(denied(&o), "cat {name}: {}", both(&o));
        let o = d.run_b(&format!("head -c 60 {file}"));
        assert!(denied(&o), "-b head {name}: {}", both(&o));
    }
}

#[test]
fn base64_split_by_any_separator_is_redacted_whole() {
    for (name, text) in more_separators() {
        let (r, changed) = redact_str(&format!("pre {text} post\nname: web\n"));
        assert!(changed, "{name}: {r}");
        assert!(r.contains("name: web") && r.contains("post"), "{name}: {r}");
        let letters = r.chars().filter(|c| c.is_ascii_alphanumeric()).count();
        assert!(letters < 40, "{name} left {letters} characters: {r:?}");
    }
    let d = Dirs::new("b64print");
    let piped = chunked(&b64(), 20, "|");
    // The marker and the body are gone; a short last piece before a word
    // stays, as in round 68 (it encodes the END line).
    let shown = |o: &Output| {
        let t = out(o);
        !t.contains(&piped[..20]) && !t.contains(&piped[40..60]) && t.contains("post")
    };
    let o = d.run(&format!("print(\"pre {piped} post\")"));
    assert!(shown(&o), "{}", both(&o));
    let o = d.run_b(&format!("printf '%s\\n' 'pre {piped} post'"));
    assert!(shown(&o), "{}", both(&o));
}

#[test]
fn separated_text_that_is_no_key_is_still_not_touched() {
    let data = STANDARD.encode("hello world, this is ordinary text\n".repeat(40));
    for sep in ["|", "<br>", "&#32;", "%0A", "\u{2003}", "/*c*/"] {
        let text = chunked(&data, 20, sep);
        let (r, changed) = redact_str(&text);
        assert!(!changed, "{sep}: {r}");
    }
    let (r, changed) = redact_str("a | b | LS0t | LS1C | RUdJ | Ti and more words");
    assert!(!changed, "{r}");
}

// ---- M2: YAML parse errors ----

#[test]
fn a_yaml_parse_error_does_not_quote_a_secret() {
    let d = Dirs::new("yamlerr");
    for (name, text, secret) in [
        (
            "e1.yaml",
            "password: \"UNCLOSEDSECRET12345\n",
            "UNCLOSEDSECRET",
        ),
        ("e2.yaml", "token: 'SQSECRETVALUE12345 x\n", "SQSECRETVALUE"),
        (
            "e3.yaml",
            "api_key: \"SECRETAPIKEYVAL1234\n",
            "SECRETAPIKEYVAL",
        ),
        (
            "e4.yaml",
            "password: \"abc\" trailing SECRETTRAIL12345\n",
            "SECRETTRAIL",
        ),
    ] {
        d.write(name, text);
        for code in [
            format!("open(\"{name}\")"),
            format!("from_yaml(cat(\"{name}\"))"),
            format!("from_yaml_all(cat(\"{name}\"))"),
        ] {
            let o = d.run(&code);
            assert!(err(&o).contains("E_BAD_VALUE"), "{code}: {}", both(&o));
            assert!(!both(&o).contains(secret), "{code}: {}", both(&o));
        }
    }
    // Since round 69b an unclosed quoted scalar is named by its key and its
    // text is not quoted at all, secret or not.
    d.write("plain.yaml", "title: \"unclosed text\n");
    let o = d.run("open(\"plain.yaml\")");
    assert!(err(&o).contains("`title`"), "{}", both(&o));
    assert!(!both(&o).contains("unclosed text"), "{}", both(&o));
}

// ---- M3: anchors and lists under a secret name ----

#[test]
fn an_anchor_or_a_list_under_a_secret_name_is_redacted() {
    for (text, secret) in [
        ("password: &p ANCHPWVAL123456\n", "ANCHPWVAL"),
        ("pw: &p ANCHPWVAL123456\n", "ANCHPWVAL"),
        ("api_key: &p ANCHAPIKEY123456\n", "ANCHAPIKEY"),
        ("token: &t !!str ANCHTAGVAL123456\n", "ANCHTAGVAL"),
        ("password: &p\n  - LISTPW1234567\n", "LISTPW"),
        (
            "password:\n  - PLAINLISTPW1234\n  - SECONDPW12345\n",
            "PW12",
        ),
        ("secrets:\n- LISTSAMEINDENT123\n", "LISTSAMEINDENT"),
        ("a.txt:1:password: &p VALUEANCH1234\n", "VALUEANCH"),
    ] {
        let (r, changed) = redact_str(text);
        assert!(changed && !r.contains(secret), "{text:?}: {r}");
    }
    for text in ["names:\n  - alice\n  - bob\n", "x: &p plainvalue\n"] {
        let (r, _) = redact_str(text);
        assert_eq!(r, text, "{text:?}");
    }
    // Round 71a: the whole value node under a secret name is redacted, a list
    // item that is a mapping included (as `open` redacts it); the key stays.
    let (r, _) = redact_str("password:\n  - name: web\n");
    assert_eq!(r, "password:\n  - name: [REDACTED]\n");
    let d = Dirs::new("anchorcat");
    d.write("t3.yaml", "password: &p ANCHPWVAL123456\n");
    d.write("t5.yaml", "password: &p\n  - LISTPW1234567\n");
    for name in ["t3.yaml", "t5.yaml"] {
        let o = d.run(&format!("cat(\"{name}\")"));
        assert!(!out(&o).contains("PW123"), "{name}: {}", both(&o));
        let o = d.run_b(&format!("cat {name}"));
        assert!(!out(&o).contains("PW123"), "-b {name}: {}", both(&o));
    }
}

// ---- M4: env -S and nested env ----

#[test]
fn env_split_strings_and_nested_env_get_the_steering_rule() {
    let d = Dirs::new("envs");
    for script in [
        "env -S 'HOME=/zz env'",
        "env env HOME=/zz env",
        "env env PGHOST=zzhost env",
        "env -S 'TZ=/zz env'",
        "env -iS 'HOME=/zz env'",
        "env -SHOME=/zz env",
        "env --split-string='HOME=/zz env'",
        "env --split-string 'HOME=/zz env'",
        "env -u X env HOME=/zz env",
        "env - env env PGHOST=x env",
        "env -S 'FOO=1 env -S \"PGHOST=x env\"'",
    ] {
        let o = d.run_b(script);
        assert_eq!(o.status.code(), Some(77), "{script}: {}", both(&o));
        assert!(err(&o).contains("E_POLICY_DENY"), "{script}: {}", both(&o));
    }
    // A name that steers nothing still goes to the approval gate.
    let o = d.run_b("env -S 'FOO=1 env'");
    assert_ne!(o.status.code(), Some(77), "{}", both(&o));
}

// ---- L5: more names; L2: unset status ----

#[test]
fn more_steering_names_are_refused() {
    let d = Dirs::new("names");
    for script in [
        "export ASAN_OPTIONS=log_path=x",
        "export MSAN_OPTIONS=x",
        "export UBSAN_OPTIONS=x",
        "export LSAN_OPTIONS=x",
        "export TSAN_OPTIONS=x",
        "export HF_HOME=x",
        "export MAILPATH=x",
        "export TZ=./x",
    ] {
        let o = d.run_b(script);
        assert_eq!(o.status.code(), Some(77), "{script}: {}", both(&o));
    }
    for name in ["ASAN_OPTIONS", "HF_HOME", "MAILPATH"] {
        let o = d.run(&format!("set_env(\"{name}\", \"x\")"));
        assert!(err(&o).contains("E_POLICY_DENY"), "{name}: {}", both(&o));
    }
    let o = d.run("set_env(\"TZ\", \"./x\")");
    assert!(err(&o).contains("E_POLICY_DENY"), "{}", both(&o));
    let o = d.run_b("export TZ=UTC");
    assert_eq!(o.status.code(), Some(0), "{}", both(&o));
}

#[test]
fn a_refused_unset_sets_status_77() {
    let d = Dirs::new("unset");
    let o = d.run_b("unset HOME; echo st=$?; unset PATH; echo st=$?");
    assert_eq!(out(&o), "st=77\nst=77\n", "{}", both(&o));
}

// ---- L6: the redirection's descriptor and mode are bound ----

#[test]
fn approval_tokens_differ_by_redirection_descriptor_and_mode() {
    let d = Dirs::new("redirtok");
    d.write("f1.txt", "hello\n");
    // The refusal is the shell's, made before the command's redirections are
    // opened, so it reaches the agent's standard error for `2>` and `&>` too
    // (round 69 merge) and the file is left alone.
    d.write("o1", "");
    let token = |o: &Output| -> Option<String> {
        let text = err(o);
        let at = text.find("apv_")?;
        Some(text[at..at + 20].to_string())
    };
    let o = d.run_b("env cat f1.txt > o1");
    let Some(plain) = token(&o) else {
        // No `env` program to ask approval for on this machine.
        return;
    };
    let o = d.run_b("env cat f1.txt >> o1");
    let append = token(&o);
    let o = d.run_b("env cat f1.txt 2> o1");
    let stderr = token(&o);
    let o = d.run_b("env cat f1.txt &> o1");
    let all = token(&o);
    assert_eq!(std::fs::read_to_string(d.ws().join("o1")).unwrap(), "");
    let tokens = [Some(plain.clone()), append, stderr, all];
    for (i, a) in tokens.iter().enumerate() {
        assert!(a.is_some(), "token {i} missing");
        for b in &tokens[i + 1..] {
            assert_ne!(a, b, "two redirections share a token");
        }
    }
    let o = d
        .cmd(&["--timeout", "60", "-b", "-c", "env cat f1.txt 2> o1"])
        .env("IRONSHELL_APPROVE", &plain)
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(75), "{}", both(&o));
}

#[test]
fn approval_errors_go_through_output_redaction() {
    let d = Dirs::new("apvredact");
    let o = d.run_b("env printf password=hunter2secretX");
    if !err(&o).contains("E_NEEDS_APPROVAL") {
        // No `env` program to ask approval for on this machine.
        return;
    }
    assert!(!both(&o).contains("hunter2secretX"), "{}", both(&o));
    assert!(err(&o).contains("[REDACTED]"), "{}", both(&o));
}
