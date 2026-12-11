//! Round 88b: Data & Ops fixes for the Round 87 tester's findings. Each
//! expected value is the oracle's answer (PyYAML 6.0.2, Python 3.13 `csv`,
//! `gzip`, `statistics`, GNU gzip 1.13), written as a literal.
//!
//! - D-M1: `to_yaml` and `config_edit` quote a String that starts with `]`, `}`
//!   or any other indicator, `...`, or that PyYAML resolves to another type.
//! - D-M2: a Float with an exponent is written `1.0e+16`, which YAML 1.2 and
//!   PyYAML both read as a Float.
//! - D-M3: `%YAML` and `%TAG` directives before `---` are no document.
//! - D-M4: a plain scalar that goes on over more-indented lines is folded, as
//!   PyYAML folds it.
//! - D-M5: a 3+ column semicolon (or tab) `.csv` is refused whatever its rows.
//! - D-M6: a list item is named by its index in TOML, YAML and JSON alike.
//! - D-M7: a gzip file that ends in NUL padding reads; other trailing bytes are
//!   refused, and a bad file's error is not retryable.
//! - D-M8: `csv_columns("x.tsv")` reads the file as `open` does, tab-separated.
//! - LOW: JSON depth message, surrogate hint, `semver_valid` and white space,
//!   reserved indicators in the reader, `...`/BOM strings in `to_yaml`, the
//!   overflow of `avg`/`stddev`/`variance`, `config_edit` null message, `json_set`
//!   keeps an inline object, `to_csv` float text, `sql` with no source, and
//!   `date_parse` of RFC 2822 and a spaced offset.

#![cfg(feature = "native")]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::{json, Value};

struct Dirs {
    root: PathBuf,
    ws: PathBuf,
    session: PathBuf,
}

impl Dirs {
    fn new(tag: &str) -> Dirs {
        let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join("round88b_dataops")
            .join(format!("{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let d = Dirs {
            ws: root.join("ws"),
            session: root.join("session"),
            root,
        };
        std::fs::create_dir_all(&d.ws).unwrap();
        std::fs::create_dir_all(&d.session).unwrap();
        d
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_ish"))
            .current_dir(&self.ws)
            .env("NO_COLOR", "1")
            .env("IRONSHELL_SESSION_DIR", &self.session)
            .env_remove("IRONSHELL_MODE")
            .env_remove("IRONSHELL_WORKSPACE")
            .env_remove("IRONSHELL_APPROVE")
            .env_remove("IRONSHELL_DETERMINISTIC")
            .env_remove("IRONSHELL_JOURNAL")
            .args(args)
            .output()
            .expect("run ish")
    }

    fn det(&self, code: &str) -> Output {
        self.run(&["--deterministic", "--timeout", "60", "-c", code])
    }

    fn eval_json(&self, code: &str) -> Value {
        let o = self.det(code);
        assert!(o.status.success(), "{code}: {}", stderr(&o));
        serde_json::from_str(&stdout(&o))
            .unwrap_or_else(|e| panic!("{code}: invalid json {:?}: {e}", stdout(&o)))
    }

    fn catch_error(&self, expr: &str) -> Value {
        self.eval_json(&format!("try {{ {expr} }} catch e {{ e.error }}"))
    }

    fn write(&self, rel: &str, bytes: &[u8]) {
        let p = self.ws.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, bytes).unwrap();
    }

    fn read(&self, rel: &str) -> String {
        std::fs::read_to_string(self.ws.join(rel)).unwrap()
    }

    /// `from_yaml` of `text`, given through a file so no escaping is needed.
    fn yaml(&self, text: &str) -> Value {
        self.write("in.yaml", text.as_bytes());
        self.eval_json(r#"from_yaml(file.read("in.yaml"))"#)
    }

    fn yaml_all(&self, text: &str) -> Value {
        self.write("in.yaml", text.as_bytes());
        self.eval_json(r#"from_yaml_all(file.read("in.yaml"))"#)
    }

    fn yaml_err(&self, text: &str) -> Value {
        self.write("in.yaml", text.as_bytes());
        self.catch_error(r#"from_yaml(file.read("in.yaml"))"#)
    }

    fn yaml_all_err(&self, text: &str) -> Value {
        self.write("in.yaml", text.as_bytes());
        self.catch_error(r#"from_yaml_all(file.read("in.yaml"))"#)
    }
}

impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).trim_end().to_string()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).trim_end().to_string()
}

/// A gzip member of `data`, as `gzip.compress` writes it.
fn gzip(data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

// ── D-M1: leading `]` and `}`, and the rest of the quoting rule ────────────

#[test]
fn m1_to_yaml_quotes_a_leading_close_bracket_or_brace() {
    let d = Dirs::new("m1");
    // PyYAML: safe_load("a: ]") raises; the quoted forms read back as written.
    assert_eq!(
        d.eval_json(r#"to_yaml({a: "]", b: "}x", c: "] tail"})"#),
        json!("a: \"]\"\nb: \"}x\"\nc: \"] tail\"\n")
    );
    // Strings PyYAML 1.1 resolves to another type, though YAML 1.2 does not.
    assert_eq!(
        d.eval_json(r#"to_yaml(["0b1_0", "0x1_F", "1_0.5", "._5", ",x", "..."])"#),
        json!("- \"0b1_0\"\n- \"0x1_F\"\n- \"1_0.5\"\n- \"._5\"\n- \",x\"\n- \"...\"\n")
    );
    // Each reads back as the same String.
    assert_eq!(
        d.eval_json(r#"from_yaml(to_yaml({a: "]", b: "}x", c: "0b1_0", e: "... x"}))"#),
        json!({"a": "]", "b": "}x", "c": "0b1_0", "e": "... x"})
    );
}

#[test]
fn m1_config_edit_quotes_a_leading_close_bracket() {
    let d = Dirs::new("m1cfg");
    d.write("r1.yaml", b"k: v\n");
    d.eval_json(r#"config_edit("r1.yaml", "k", "]")"#);
    assert_eq!(d.read("r1.yaml"), "k: \"]\"\n");
    d.eval_json(r#"config_edit("r1.yaml", "k", "}x")"#);
    assert_eq!(d.read("r1.yaml"), "k: \"}x\"\n");
}

// ── D-M2: exponent floats carry a sign ──────────────────────────────────────

#[test]
fn m2_floats_with_an_exponent_have_a_signed_exponent() {
    let d = Dirs::new("m2");
    // PyYAML reads 1.0e+16 as the float 1e16; 1.0e16 was the str '1.0e16'.
    assert_eq!(
        d.eval_json("to_yaml({big: 1e16, huge: 1e300, small: 1e-7, neg: -1e16})"),
        json!("big: 1.0e+16\nhuge: 1.0e+300\nneg: -1.0e+16\nsmall: 1.0e-7\n")
    );
    assert_eq!(
        d.eval_json("from_yaml(to_yaml({big: 1e16, small: 1e-7}))"),
        json!({"big": 1e16, "small": 1e-7})
    );
    d.write("r2.yaml", b"k: v\n");
    d.eval_json(r#"config_edit("r2.yaml", "k", 1e16)"#);
    assert_eq!(d.read("r2.yaml"), "k: 1.0e+16\n");
}

// ── D-M3: directives ────────────────────────────────────────────────────────

#[test]
fn m3_directives_are_not_documents() {
    let d = Dirs::new("m3");
    let text = "%YAML 1.2\n---\nname: app\nreplicas: 3\n";
    // PyYAML: {'name': 'app', 'replicas': 3}
    assert_eq!(d.yaml(text), json!({"name": "app", "replicas": 3}));
    assert_eq!(d.yaml_all(text), json!([{"name": "app", "replicas": 3}]));
    d.write("dir.yaml", text.as_bytes());
    assert_eq!(d.eval_json(r#"open("dir.yaml").replicas"#), json!(3));
    assert_eq!(
        d.yaml("%TAG ! tag:example.com,2000:\n---\na: 1\n"),
        json!({"a": 1})
    );
    assert_eq!(
        d.yaml_all("a: 1\n...\n%YAML 1.2\n---\nb: 2\n"),
        json!([{"a": 1}, {"b": 2}])
    );
    // A reserved directive is ignored, as YAML says (PyYAML warns).
    assert_eq!(d.yaml("%FOO bar\n---\na: 1\n"), json!({"a": 1}));
}

#[test]
fn m3_a_directive_needs_its_document_marker() {
    let d = Dirs::new("m3bad");
    // PyYAML raises for each of these.
    for text in [
        "%YAML 1.2\na: 1\n",
        "%YAML 2.0\n---\na: 1\n",
        "%YAML 1.2\n%YAML 1.2\n---\na: 1\n",
        "%YAML 1.2\n",
    ] {
        let e = d.yaml_all_err(text);
        assert_eq!(e["code"], json!("E_BAD_VALUE"), "{text:?}: {e}");
        let e = d.yaml_err(text);
        assert_eq!(e["code"], json!("E_BAD_VALUE"), "{text:?}: {e}");
    }
    let e = d.yaml_err("%YAML 1.2\na: 1\n");
    assert!(
        e["message"]
            .as_str()
            .unwrap()
            .contains("must be followed by `---`"),
        "{e}"
    );
    // from_yaml of a second document's directive names from_yaml_all.
    let e = d.yaml_err("a: 1\n...\n%YAML 1.2\n---\nb: 2\n");
    assert!(
        e["message"].as_str().unwrap().contains("from_yaml_all"),
        "{e}"
    );
}

// ── D-M4: multi-line plain scalars ──────────────────────────────────────────

#[test]
fn m4_plain_scalars_over_several_lines_fold_as_pyyaml_folds_them() {
    let d = Dirs::new("m4");
    // Each expected value is yaml.safe_load of the same text.
    let cases: &[(&str, Value)] = &[
        (
            "description: A long\n  description\nversion: 1.0.0\n",
            json!({"description": "A long description", "version": "1.0.0"}),
        ),
        (
            "- item one\n  continues\n- two\n",
            json!(["item one continues", "two"]),
        ),
        (
            "a:\n  b: long text\n    more\n",
            json!({"a": {"b": "long text more"}}),
        ),
        (
            "key:\n  plain on next line\n  continues\n",
            json!({"key": "plain on next line continues"}),
        ),
        ("a: b\n\n  c\n", json!({"a": "b\nc"})),
        ("a: b\n\n\n  c\n", json!({"a": "b\n\nc"})),
        ("a: b   \n   c  \n", json!({"a": "b c"})),
        ("a: b\n  c # comment\nd: 1\n", json!({"a": "b c", "d": 1})),
        ("a: b\n  - c\n", json!({"a": "b - c"})),
        ("- a\n  - b\n", json!(["a - b"])),
        (
            "a: &x foo\n  bar\nb: *x\n",
            json!({"a": "foo bar", "b": "foo bar"}),
        ),
        ("a: 1\n  2\n", json!({"a": "1 2"})),
        ("foo\nbar\n", json!("foo bar")),
        (
            "- k: v\n    more\n  j: 2\n",
            json!([{"k": "v more", "j": 2}]),
        ),
        ("a:\n  - x\n    y\n", json!({"a": ["x y"]})),
        ("a: x\n   y\n z\n", json!({"a": "x y z"})),
        (
            "a:\n  b: x\n   y\n  c: 1\n",
            json!({"a": {"b": "x y", "c": 1}}),
        ),
        ("a: x\n  'quoted'\n", json!({"a": "x 'quoted'"})),
        ("a: http://x\n  y\n", json!({"a": "http://x y"})),
        ("-\n  foo\n  bar\n", json!(["foo bar"])),
        ("a: b\n  ---\n", json!({"a": "b ---"})),
        // A scalar alone on the line under its key, one line or several.
        (
            "key:\n  value\nother: 1\n",
            json!({"key": "value", "other": 1}),
        ),
        ("a:\n    deep\n  shallow\n", json!({"a": "deep shallow"})),
        ("-\n  x\n- y\n", json!(["x", "y"])),
    ];
    for (text, want) in cases {
        assert_eq!(&d.yaml(text), want, "{text:?}");
    }
    // A Chart.yaml through open.
    d.write(
        "Chart.yaml",
        b"apiVersion: v2\nname: app\ndescription: A Helm chart\n  for the app\nversion: 1.0.0\n",
    );
    assert_eq!(
        d.eval_json(r#"open("Chart.yaml").description"#),
        json!("A Helm chart for the app")
    );
}

#[test]
fn m4_a_mapping_entry_inside_a_plain_scalar_is_refused() {
    let d = Dirs::new("m4bad");
    // PyYAML: "mapping values are not allowed here" / "could not find expected ':'".
    for text in [
        "a: b\n  c: d\n",
        "a: b\n  # c\n  d\n",
        "a: x #c\n  y\n",
        "a:\n  b: x\n  y\n",
    ] {
        let e = d.yaml_err(text);
        assert_eq!(e["code"], json!("E_BAD_VALUE"), "{text:?}: {e}");
    }
    let e = d.yaml_err("a: b\n  c: d\n");
    assert!(
        e["message"].as_str().unwrap().contains("plain scalar"),
        "{e}"
    );
}

// ── D-M5: semicolon CSV with 3+ columns ────────────────────────────────────

#[test]
fn m5_a_three_column_semicolon_csv_is_refused_whatever_its_rows() {
    let d = Dirs::new("m5");
    for (name, text) in [
        ("semi3.csv", "id;price;name\n1;1.50;A\n2;20.00;B\n"),
        ("semi3c.csv", "id;price;name\n1;1,50;A\n"),
        ("semi4.csv", "a;b;c;d\n1;2;3;4\n"),
        ("tab3.csv", "a\tb\tc\n1\t2\t3\n"),
    ] {
        d.write(name, text.as_bytes());
        let o = d.det(&format!(r#"open("{name}")"#));
        assert!(!o.status.success(), "{name}: {}", stdout(&o));
        let e = stderr(&o);
        assert!(e.contains("E_BAD_ARG"), "{name}: {e}");
        assert!(e.contains("-separated"), "{name}: {e}");
        assert!(e.contains("delimiter"), "{name}: {e}");
    }
    // Python csv with delimiter=';' reads the three columns.
    assert_eq!(
        d.eval_json(r#"from_csv(cat("semi3.csv"), {delimiter: ";"})"#),
        json!([{"id": 1, "name": "A", "price": 1.5}, {"id": 2, "name": "B", "price": 20.0}])
    );
    // Two columns: read as asked, with the note on stderr.
    d.write("semi2.csv", b"a;b\n1;2\n");
    let o = d.det(r#"open("semi2.csv")"#);
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(stdout(&o), r#"[{"a;b":"1;2"}]"#);
    assert!(stderr(&o).contains("semicolon-separated"));
}

// ── D-M6: list indexes in config_edit ───────────────────────────────────────

#[test]
fn m6_config_edit_names_list_items_by_index_in_every_format() {
    let d = Dirs::new("m6");
    d.write("e3.json", b"{\"deps\": [{\"v\": 1}, {\"v\": 2}]}\n");
    d.eval_json(r#"config_edit("e3.json", "deps.1.v", 9)"#);
    assert_eq!(d.read("e3.json"), "{\"deps\": [{\"v\": 1}, {\"v\": 9}]}\n");

    d.write("e4.yaml", b"a:\n  - v: 1 # first\n  - v: 2\nb: x\n");
    d.eval_json(r#"config_edit("e4.yaml", "a.0.v", 9)"#);
    assert_eq!(d.read("e4.yaml"), "a:\n  - v: 9 # first\n  - v: 2\nb: x\n");
    d.eval_json(r#"config_edit("e4.yaml", "a.1.v", "two")"#);
    assert_eq!(
        d.read("e4.yaml"),
        "a:\n  - v: 9 # first\n  - v: two\nb: x\n"
    );

    d.write(
        "w.yaml",
        b"jobs:\n  build:\n    steps:\n    - uses: actions/checkout@v4\n    - uses: actions/setup-node@v4\n      with:\n        node-version: 18\n",
    );
    d.eval_json(r#"config_edit("w.yaml", "jobs.build.steps.1.with.node-version", 20)"#);
    assert!(d.read("w.yaml").contains("        node-version: 20\n"));

    d.write(
        "Cargo.toml",
        b"[package]\nname = \"x\"\n\n[[bin]]\nname = \"a\"\n\n[[bin]]\nname = \"b\" # second\n",
    );
    d.eval_json(r#"config_edit("Cargo.toml", "bin.1.name", "c")"#);
    assert_eq!(
        d.read("Cargo.toml"),
        "[package]\nname = \"x\"\n\n[[bin]]\nname = \"a\"\n\n[[bin]]\nname = \"c\" # second\n"
    );
}

#[test]
fn m6_the_bracket_form_points_to_the_dotted_index_in_every_format() {
    let d = Dirs::new("m6hint");
    d.write("e3.json", b"{\"deps\": [{\"v\": 1}]}\n");
    d.write("e4.yaml", b"deps:\n  - v: 1\n");
    d.write("e5.toml", b"[[deps]]\nv = 1\n");
    for f in ["e3.json", "e4.yaml", "e5.toml"] {
        let e = d.catch_error(&format!(r#"config_edit("{f}", "deps[0].v", 9)"#));
        assert_eq!(e["code"], json!("E_NOT_FOUND"), "{f}: {e}");
        assert_eq!(e["did_you_mean"], json!(["deps.0.v"]), "{f}: {e}");
        // The suggestion works.
        d.eval_json(&format!(r#"config_edit("{f}", "deps.0.v", 9)"#));
        let e = d.catch_error(&format!(r#"config_edit("{f}", "deps.5.v", 9)"#));
        assert_eq!(e["code"], json!("E_NOT_FOUND"), "{f}: {e}");
        assert!(
            e["message"].as_str().unwrap().contains("out of bounds"),
            "{f}: {e}"
        );
    }
    assert!(d.read("e4.yaml").contains("v: 9"));
    assert!(d.read("e5.toml").contains("v = 9"));
}

// ── D-M7: gzip zero padding ─────────────────────────────────────────────────

#[test]
fn m7_gzip_with_trailing_zero_padding_reads_as_gzip_does() {
    let d = Dirs::new("m7");
    let mut bytes = gzip(b"abc");
    bytes.extend_from_slice(&[0u8; 8]);
    d.write("tz.gz", &bytes);
    // gzip -dc tz.gz prints abc, status 0; gzip.decompress gives b'abc'.
    assert_eq!(d.eval_json(r#"gzip_read("tz.gz")"#), json!("abc"));
    // Two members, then padding.
    let mut two = gzip(b"a,b\n");
    two.extend(gzip(b"1,2\n"));
    two.extend_from_slice(&[0u8; 512]);
    d.write("t.csv.gz", &two);
    assert_eq!(
        d.eval_json(r#"open("t.csv.gz")"#),
        json!([{"a": 1, "b": 2}])
    );
}

#[test]
fn m7_other_trailing_bytes_are_refused_and_not_retryable() {
    let d = Dirs::new("m7bad");
    // gzip -dc: "decompression OK, trailing garbage ignored", status 2.
    let mut garbage = gzip(b"abc");
    garbage.extend_from_slice(b"XYZ");
    d.write("g.gz", &garbage);
    let mut zeros_then = gzip(b"abc");
    zeros_then.extend_from_slice(b"\0\0\0X");
    d.write("zg.gz", &zeros_then);
    for f in ["g.gz", "zg.gz"] {
        let e = d.catch_error(&format!(r#"gzip_read("{f}")"#));
        assert_eq!(e["code"], json!("E_BAD_ARG"), "{f}: {e}");
        assert!(
            e["message"].as_str().unwrap().contains("trailing garbage"),
            "{f}: {e}"
        );
        assert_eq!(e["retryable"], json!(false), "{f}: {e}");
    }
    // A stream cut off inside its member is named as such, not retryable.
    let whole = gzip(b"hello world, hello world");
    d.write("cut.gz", &whole[..whole.len() - 6]);
    let e = d.catch_error(r#"gzip_read("cut.gz")"#);
    assert!(
        e["message"]
            .as_str()
            .unwrap()
            .contains("ends early, inside a member"),
        "{e}"
    );
    assert_eq!(e["retryable"], json!(false), "{e}");
}

#[test]
fn m7_gzip_decompress_accepts_the_padding_too() {
    let d = Dirs::new("m7dec");
    let mut bytes = gzip(b"line\n");
    bytes.extend_from_slice(&[0u8; 100]);
    d.write("p.log.gz", &bytes);
    assert_eq!(d.eval_json(r#"gzip_decompress("p.log.gz")"#), json!(true));
    assert_eq!(d.read("p.log"), "line\n");
}

// ── D-M8: csv_columns on a .tsv path ────────────────────────────────────────

#[test]
fn m8_csv_columns_reads_a_tsv_file_as_open_does() {
    let d = Dirs::new("m8");
    d.write("t.tsv", b"a\tb\n1\t2\n");
    assert_eq!(
        d.eval_json(r#"[open("t.tsv"), csv_columns("t.tsv")]"#),
        json!([[{"a": 1, "b": 2}], ["a", "b"]])
    );
    // TSV has no quoting, as open reads it.
    d.write("q.tsv", b"\"x\ty\"\tz\n1\t2\t3\n");
    assert_eq!(
        d.eval_json(r#"csv_columns("q.tsv")"#),
        json!(["\"x", "y\"", "z"])
    );
    // An explicit delimiter still wins.
    assert_eq!(
        d.eval_json(r#"csv_columns("t.tsv", {delimiter: ","})"#),
        json!(["a\tb"])
    );
}

// ── LOW findings ────────────────────────────────────────────────────────────

#[test]
fn l1_l2_json_depth_and_surrogate_messages_say_what_is_true() {
    let d = Dirs::new("l1");
    let deep = format!("{}{}", "[".repeat(128), "]".repeat(128));
    let e = d.catch_error(&format!(r#"from_json("{deep}")"#));
    assert!(
        e["message"]
            .as_str()
            .unwrap()
            .contains("128 or more levels"),
        "{e}"
    );
    let ok = format!("{}{}", "[".repeat(127), "]".repeat(127));
    assert!(d.det(&format!(r#"from_json("{ok}")"#)).status.success());
    let e = d.catch_error(r#"from_json("\"\\ud800\"")"#);
    let m = e["message"].as_str().unwrap();
    assert!(m.contains("lone UTF-16 surrogate"), "{e}");
    assert!(!m.contains("\\u{"), "{e}");
}

#[test]
fn l4_semver_valid_refuses_surrounding_white_space() {
    let d = Dirs::new("l4");
    // The semver 2.0.0 regex rejects both.
    assert_eq!(
        d.eval_json(r#"[semver_valid(" 1.2.3"), semver_valid("1.2.3 "), semver_valid("1.2.3"), semver_valid("v1.2.3")]"#),
        json!([false, false, true, true])
    );
}

#[test]
fn l5_the_reader_refuses_a_plain_scalar_that_starts_with_a_reserved_indicator() {
    let d = Dirs::new("l5");
    // PyYAML raises a ScannerError or ParserError for each.
    for text in [
        "--- @x\n", "v: `x\n", "v: %x\n", "v: ]\n", "v: }x\n", "v: ,x\n",
    ] {
        let e = d.yaml_err(text);
        assert_eq!(e["code"], json!("E_BAD_VALUE"), "{text:?}: {e}");
    }
    let e = d.yaml_err("v: @x\n");
    assert!(
        e["message"].as_str().unwrap().contains("quote the value"),
        "{e}"
    );
    // Quoted, they read.
    assert_eq!(d.yaml("v: \"@x\"\n"), json!({"v": "@x"}));
}

#[test]
fn l6_to_yaml_of_a_document_marker_or_a_bom_reads_back() {
    let d = Dirs::new("l6");
    assert_eq!(d.eval_json(r#"from_yaml(to_yaml("..."))"#), json!("..."));
    assert_eq!(
        d.eval_json(r#"from_yaml(to_yaml("... x"))"#),
        json!("... x")
    );
    assert_eq!(
        d.eval_json(r#"to_yaml("\u{feff}bom")"#),
        json!("\"\\uFEFFbom\"\n")
    );
    assert_eq!(
        d.eval_json(r#"from_yaml(to_yaml("\u{feff}bom")) == "\u{feff}bom""#),
        json!(true)
    );
}

#[test]
fn l8_avg_stddev_and_variance_do_not_overflow_on_large_finite_data() {
    let d = Dirs::new("l8");
    // statistics.mean([1e308, 1e308]) == 1e308; stdev and variance are 0.0.
    assert_eq!(
        d.eval_json("[[1e308, 1e308] | avg, [1e308, 1e308] | stddev, [1e308, 1e308] | variance]"),
        json!([1e308, 0.0, 0.0])
    );
    // statistics.mean and statistics.stdev of [1e308, 1e308, -1e308]; the
    // standard deviation is within a unit in the last place of Python's,
    // which sums exact fractions.
    let got = d.eval_json("[[1e308, 1e308, -1e308] | avg, [1e308, 1e308, -1e308] | stddev]");
    assert_eq!(got[0], json!(3.333333333333333e307));
    let sd = got[1].as_f64().unwrap();
    assert!(
        (sd - 1.1547005383792515e308).abs() / 1.1547005383792515e308 < 4e-16,
        "{sd}"
    );
    // Its variance (about 1.3e616) is past the largest Float: refused, as
    // statistics.variance raises.
    let e = d.catch_error("[1e308, 1e308, -1e308] | variance");
    assert_eq!(e["code"], json!("E_BAD_VALUE"), "{e}");
}

#[test]
fn l9_config_edit_null_in_toml_is_one_bad_argument() {
    let d = Dirs::new("l9");
    d.write("c.toml", b"a = 1\n");
    let e = d.catch_error(r#"config_edit("c.toml", "a", null)"#);
    assert_eq!(e["code"], json!("E_BAD_ARG"), "{e}");
    assert!(
        e["message"].as_str().unwrap().contains("TOML has no null"),
        "{e}"
    );
    let e = d.catch_error(r#"config_edit("c.toml", "a", [1, 2])"#);
    assert_eq!(e["code"], json!("E_BAD_ARG"), "{e}");
    d.write("c.yaml", b"a: 1\n");
    d.eval_json(r#"config_edit("c.yaml", "a", null)"#);
    assert_eq!(d.read("c.yaml"), "a: null\n");
}

#[test]
fn l10_json_set_keeps_an_inline_object_it_does_not_touch() {
    let d = Dirs::new("l10");
    let text = "{\n    \"version\": \"1\",\n    \"a\": {\"b\": 2}\n}\n";
    d.write("p.json", text.as_bytes());
    d.eval_json(r#"json_set("p.json", "version", "2")"#);
    assert_eq!(
        d.read("p.json"),
        "{\n    \"version\": \"2\",\n    \"a\": {\"b\": 2}\n}\n"
    );
    // A new key still goes through the rewrite.
    d.eval_json(r#"json_set("p.json", "c", 3)"#);
    assert_eq!(d.eval_json(r#"open("p.json").c"#), json!(3));
}

#[test]
fn l12_to_csv_writes_extreme_floats_with_an_exponent() {
    let d = Dirs::new("l12");
    // Python's csv writes repr(): 1e+300, 5e-324; ish writes the same values.
    assert_eq!(
        d.eval_json("to_csv([{a: 1e300, b: 5e-324, c: 3.0, d: 0.5}])"),
        json!("a,b,c,d\n1e300,5e-324,3.0,0.5\n")
    );
    assert_eq!(
        d.eval_json("from_csv(to_csv([{a: 1e300, b: 5e-324, c: 3.0}]))"),
        json!([{"a": 1e300, "b": 5e-324, "c": 3.0}])
    );
}

#[test]
fn l13_sql_with_no_rows_and_no_source_has_no_table() {
    let d = Dirs::new("l13");
    let e = d.catch_error(r#"sql("select * from t")"#);
    assert_eq!(e["code"], json!("E_BAD_ARG"), "{e}");
    assert!(
        e["message"].as_str().unwrap().contains("no such table"),
        "{e}"
    );
    // A query that names no table still answers, and piped rows are `t`.
    assert_eq!(d.eval_json(r#"sql("select 1 as x")"#), json!([{"x": 1}]));
    assert_eq!(
        d.eval_json(r#"[] | sql("select count(*) as n from t")"#),
        json!([{"n": 0}])
    );
}

#[test]
fn l14_date_parse_reads_rfc_2822_and_a_spaced_offset() {
    let d = Dirs::new("l14");
    // email.utils.parsedate_to_datetime / datetime with the offset applied.
    assert_eq!(
        d.eval_json(r#"[date_parse("Thu, 29 Feb 2024 10:00:00 GMT"), date_parse("29 Feb 2024 10:00:00 +0530"), date_parse("2024-02-29T10:00:00 +05:30"), date_parse("2024-02-29 10:00:00 Z")]"#),
        json!([
            "2024-02-29T10:00:00Z",
            "2024-02-29T04:30:00Z",
            "2024-02-29T04:30:00Z",
            "2024-02-29T10:00:00Z"
        ])
    );
    // A weekday that is not the date's is no RFC 2822 stamp.
    let e = d.catch_error(r#"date_parse("Fri, 29 Feb 2024 10:00:00 GMT")"#);
    assert_eq!(e["code"], json!("E_BAD_VALUE"), "{e}");
}
