//! Round 90b: Data & Ops fixes for the Round 89 tester's findings. Each
//! expected value is the oracle's answer (PyYAML 6.0.2, Python 3.13 `csv`,
//! `json`, `statistics`, `email.utils`), written as a literal.
//!
//! - D-M1: `config_edit` edits a one-document YAML file that has a `%YAML`
//!   directive or ends in `...`, and keeps both.
//! - D-M2: `sql`, `sql_value` and `csv_columns` judge a `;`- or tab-separated
//!   `.csv` as `open` does.
//! - D-M3: `date_parse` reads an RFC 2822 two- or three-digit year as RFC 2822
//!   section 4.3 says.
//! - D-M4: `json_set` edits a JSON file with a UTF-8 BOM and keeps the BOM.
//! - D-M5: a handle preview or a `budget` page that shows some rows of a table
//!   prints no column directive that speaks for the rows it does not show.
//! - LOW: semver and white space, reserved indicators in YAML keys and flow
//!   items, `median`/`percentile` overflow, `json_set` adding a key, `.csv.gz`
//!   and `.tsv.gz` in `csv_columns`, RFC 2822 variants, the empty list item
//!   message, multi-line plain scalars on `---` and after `? key`, the
//!   delimiter hint, and one shape for every `budget` page.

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
            .join("round90b_dataops")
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

    fn yaml_err(&self, text: &str) -> Value {
        self.write("in.yaml", text.as_bytes());
        self.catch_error(r#"from_yaml(file.read("in.yaml"))"#)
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

fn agent(d: &Dirs, args: &[&str]) -> String {
    let mut all = vec!["--agent", "--workspace", ".", "--timeout", "60"];
    all.extend_from_slice(args);
    let o = d.run(&all);
    assert!(o.status.success(), "{args:?}: {}", stderr(&o));
    stdout(&o)
}

/// 800 orders whose currency is USD in the first three rows and varies
/// after them (392 EUR, 408 USD over the file, as the tester's fixture).
fn orders_csv() -> String {
    let mut s = String::from("order_id,customer_id,amount,currency,ts\n");
    for i in 0..800u32 {
        let cur = if i < 3 || i % 2 == 0 { "USD" } else { "EUR" };
        s.push_str(&format!(
            "{},{},{}.25,{cur},2026-01-{:02}T{:02}:00:00Z\n",
            i + 1,
            100 + i % 37,
            i,
            1 + i % 28,
            i % 24
        ));
    }
    s
}

// ── D-M1: config_edit and a YAML directive or end marker ───────────────────

#[test]
fn m1_config_edit_keeps_a_yaml_directive_and_an_end_marker() {
    let d = Dirs::new("m1");
    d.write("d1.yaml", b"%YAML 1.2\n---\nversion: 1.0.0\nname: x\n");
    d.eval_json(r#"config_edit("d1.yaml", "version", "1.1.0")"#);
    assert_eq!(
        d.read("d1.yaml"),
        "%YAML 1.2\n---\nversion: 1.1.0\nname: x\n"
    );
    // PyYAML: {'version': '1.1.0', 'name': 'x'}
    assert_eq!(
        d.eval_json(r#"open("d1.yaml")"#),
        json!({"name": "x", "version": "1.1.0"})
    );

    d.write("d5.yaml", b"version: 1.0.0\n...\n");
    d.eval_json(r#"config_edit("d5.yaml", "version", "1.1.0")"#);
    assert_eq!(d.read("d5.yaml"), "version: 1.1.0\n...\n");

    d.write(
        "d7.yaml",
        b"%YAML 1.2\n%TAG ! tag:example.com,2000:\n---\nversion: 1.0.0 # v\n...\n# end\n",
    );
    d.eval_json(r#"config_edit("d7.yaml", "version", "2.0.0")"#);
    assert_eq!(
        d.read("d7.yaml"),
        "%YAML 1.2\n%TAG ! tag:example.com,2000:\n---\nversion: 2.0.0 # v\n...\n# end\n"
    );
}

#[test]
fn m1_a_second_document_after_the_marker_is_still_refused() {
    let d = Dirs::new("m1b");
    for text in [
        "version: 1.0.0\n...\n---\nb: 1\n",
        "version: 1.0.0\n---\nb: 1\n",
    ] {
        d.write("m.yaml", text.as_bytes());
        let e = d.catch_error(r#"config_edit("m.yaml", "version", "1.1.0")"#);
        assert_eq!(e["code"], json!("E_BAD_STATE"), "{text:?}: {e}");
        assert_eq!(d.read("m.yaml"), text);
    }
    // A directive after `...` starts a second document, which the one-document
    // reader refuses before the editor looks: nothing is written either way.
    let text = "version: 1.0.0\n...\n%YAML 1.2\n---\nb: 1\n";
    d.write("m.yaml", text.as_bytes());
    let e = d.catch_error(r#"config_edit("m.yaml", "version", "1.1.0")"#);
    assert_eq!(e["code"], json!("E_BAD_VALUE"), "{e}");
    assert_eq!(d.read("m.yaml"), text);
}

// ── D-M2: sql, sql_value and csv_columns judge the delimiter as open does ──

#[test]
fn m2_sql_and_csv_columns_refuse_a_three_column_semicolon_csv() {
    let d = Dirs::new("m2");
    d.write("semi3.csv", b"id;price;name\n1;1.50;A\n2;20.00;B\n");
    d.write("tab3.csv", b"a\tb\tc\n1\t2\t3\n");
    for code in [
        r#"open("semi3.csv")"#,
        r#"sql("semi3.csv", "select * from semi3")"#,
        r#"sql_value("semi3.csv", "select count(*) from semi3")"#,
        r#"csv_columns("semi3.csv")"#,
        r#"sql("tab3.csv", "select * from tab3")"#,
        r#"csv_columns("tab3.csv")"#,
        r#"csv_columns("a;b;c\n1;2;3\n")"#,
    ] {
        let e = d.catch_error(code);
        assert_eq!(e["code"], json!("E_BAD_ARG"), "{code}: {e}");
        assert!(
            e["message"]
                .as_str()
                .unwrap()
                .contains("-separated (3 columns)"),
            "{code}: {e}"
        );
    }
    // Python csv with delimiter=';': ['id', 'price', 'name'] and 2 rows.
    assert_eq!(
        d.eval_json(r#"csv_columns("semi3.csv", {delimiter: ";"})"#),
        json!(["id", "price", "name"])
    );
    assert_eq!(
        d.eval_json(r#"from_csv(cat("semi3.csv"), {delimiter: ";"}) | sql_value("select sum(price) from t")"#),
        json!(21.5)
    );
}

#[test]
fn m2_a_two_column_semicolon_csv_is_read_with_a_note() {
    let d = Dirs::new("m2b");
    d.write("semi2.csv", b"a;b\n1;2\n");
    for code in [
        r#"csv_columns("semi2.csv")"#,
        r#"sql("semi2.csv", "select * from semi2")"#,
    ] {
        let o = d.det(code);
        assert!(o.status.success(), "{code}: {}", stderr(&o));
        assert!(stderr(&o).contains("semicolon-separated"), "{code}");
    }
    assert_eq!(d.eval_json(r#"csv_columns("semi2.csv")"#), json!(["a;b"]));
    // A comma CSV prints no note.
    d.write("c.csv", b"a,b\n1,2\n");
    let o = d.det(r#"sql("c.csv", "select * from c")"#);
    assert_eq!(stderr(&o), "");
}

// ── D-M3: RFC 2822 years of two and three digits ───────────────────────────

#[test]
fn m3_date_parse_maps_a_two_digit_rfc_2822_year() {
    let d = Dirs::new("m3");
    // email.utils.parsedate_to_datetime, in UTC.
    assert_eq!(
        d.eval_json(r#"[date_parse("Thu, 29 Feb 24 10:00:00 +0000"), date_parse("29 Feb 24 10:00:00 +0000"), date_parse("Sun, 31 Dec 23 23:59:59 -0100"), date_parse("Mon, 1 Mar 99 10:00:00 +0000"), date_parse("Fri, 01 Jan 99 00:00:00 +0000")]"#),
        json!([
            "2024-02-29T10:00:00Z",
            "2024-02-29T10:00:00Z",
            "2024-01-01T00:59:59Z",
            "1999-03-01T10:00:00Z",
            "1999-01-01T00:00:00Z"
        ])
    );
    // RFC 2822 section 4.3: 50 to 99 and three digits are 1900 + yy.
    // (Python's email.utils pivots at 69 and leaves three digits as they are.)
    assert_eq!(
        d.eval_json(r#"[date_parse("1 Mar 49 10:00:00 +0000"), date_parse("1 Mar 50 10:00:00 +0000"), date_parse("1 Mar 124 10:00:00 +0000")]"#),
        json!(["2049-03-01T10:00:00Z", "1950-03-01T10:00:00Z", "2024-03-01T10:00:00Z"])
    );
}

#[test]
fn l6_date_parse_reads_the_rfc_2822_variants_python_reads() {
    let d = Dirs::new("l6");
    // email.utils.parsedate_to_datetime, in UTC.
    assert_eq!(
        d.eval_json(r#"[date_parse("Thu, 29 Feb 2024 10:00:00 EST"), date_parse("Thu, 29 Feb 2024 10:00:00 PST"), date_parse("Thu, 29 Feb 2024 10:00:00 +0000 (UTC)"), date_parse("Thu,29 Feb 2024 10:00:00 +0000"), date_parse("Thu, 29 feb 2024 10:00:00 +0000"), date_parse("THU, 29 FEB 2024 10:00:00 +0000"), date_parse("Thu, 29 Feb 2024 10:00:00 gmt"), date_parse("Thu, 29 Feb 2024 10:00:00 +0099"), date_parse("1 Mar 2024 10:00 cdt (Central)")]"#),
        json!([
            "2024-02-29T15:00:00Z",
            "2024-02-29T18:00:00Z",
            "2024-02-29T10:00:00Z",
            "2024-02-29T10:00:00Z",
            "2024-02-29T10:00:00Z",
            "2024-02-29T10:00:00Z",
            "2024-02-29T10:00:00Z",
            "2024-02-29T08:21:00Z",
            "2024-03-01T15:00:00Z"
        ])
    );
    // Python refuses these (second 60, hour 24, an offset of a day, 30 Feb).
    for s in [
        "Thu, 29 Feb 2024 10:00:60 +0000",
        "Thu, 29 Feb 2024 24:00:00 +0000",
        "Thu, 29 Feb 2024 10:00:00 +2400",
        "Tue, 30 Feb 2024 10:00:00 +0000",
    ] {
        let e = d.catch_error(&format!("date_parse({s:?})"));
        assert_eq!(e["code"], json!("E_BAD_VALUE"), "{s}: {e}");
    }
}

// ── D-M4: json_set and a byte-order mark ───────────────────────────────────

#[test]
fn m4_json_set_edits_a_file_with_a_bom_and_keeps_it() {
    let d = Dirs::new("m4");
    d.write("bom.json", b"\xef\xbb\xbf{\n  \"version\": \"1\"\n}\n");
    d.eval_json(r#"json_set("bom.json", "version", "2")"#);
    assert_eq!(
        std::fs::read(d.ws.join("bom.json")).unwrap(),
        b"\xef\xbb\xbf{\n  \"version\": \"2\"\n}\n"
    );
    // A new key too: json.loads(text.lstrip('\ufeff')) == {'version': '2', 'n': 1}
    d.eval_json(r#"json_set("bom.json", "n", 1)"#);
    assert_eq!(
        std::fs::read(d.ws.join("bom.json")).unwrap(),
        b"\xef\xbb\xbf{\n  \"version\": \"2\",\n  \"n\": 1\n}\n"
    );
    assert_eq!(
        d.eval_json(r#"open("bom.json")"#),
        json!({"n": 1, "version": "2"})
    );
}

// ── D-M5: partial views print no column-wide directive ─────────────────────

#[test]
fn m5_a_handle_preview_states_nothing_of_the_rows_it_omits() {
    let d = Dirs::new("m5");
    d.write("orders.csv", orders_csv().as_bytes());
    let out = agent(&d, &["-c", r#"open("orders.csv")"#]);
    assert!(out.contains("@omitted 797"), "{out}");
    for directive in ["@const", "@dict", "@prefix", "@suffix"] {
        assert!(!out.contains(directive), "{directive}: {out}");
    }
    // The three rows are printed whole.
    assert!(out.contains("\tUSD\t"), "{out}");
    // A whole table still factors its constant column.
    let whole = agent(&d, &["-c", r#"open("orders.csv") | take(3)"#]);
    assert!(whole.contains("@const currency=USD"), "{whole}");
}

#[test]
fn m5_a_budget_page_states_nothing_of_the_other_rows_and_reads_back() {
    let d = Dirs::new("m5b");
    d.write("orders.csv", orders_csv().as_bytes());
    let first = agent(
        &d,
        &["--budget", "150", "-c", r#"open("orders.csv") | take(40)"#],
    );
    assert!(first.contains("@page "), "{first}");
    assert!(!first.contains("@const"), "{first}");
    // A page's text reads back as exactly its rows.
    assert_eq!(
        d.eval_json(r#"rows = open("orders.csv") | take(40); p = rows | budget(150, 5); aecon_decode(p.page) == (rows | slice(5, 5 + p.shown))"#),
        json!(true)
    );
}

// ── LOW ────────────────────────────────────────────────────────────────────

#[test]
fn l1_semver_builtins_refuse_the_white_space_semver_valid_refuses() {
    let d = Dirs::new("l1");
    for s in [" 1.2.3", "1.2.3 ", "\t1.2.3", "1.2.3\n"] {
        assert_eq!(d.eval_json(&format!("semver_valid({s:?})")), json!(false));
        for code in [
            format!("semver_parse({s:?})"),
            format!(r#"semver_compare({s:?}, "1.2.3")"#),
            format!(r#"semver_sort([{s:?}, "1.0.0"])"#),
            format!(r#"semver_bump({s:?}, "patch")"#),
        ] {
            let e = d.catch_error(&code);
            assert_eq!(e["code"], json!("E_BAD_ARG"), "{code}: {e}");
        }
    }
    assert_eq!(
        d.eval_json(r#"semver_bump("v1.2.3", "patch")"#),
        json!("v1.2.4")
    );
}

#[test]
fn l2_reserved_indicators_are_refused_in_keys_and_flow_items() {
    let d = Dirs::new("l2");
    // PyYAML: ScannerError for each.
    for text in [
        "@x: 1\n",
        "`x: 1\n",
        "a:\n  %x: 1\n",
        "{@x: 1}\n",
        "[@x]\n",
        "a: 1\n%x: 2\n",
        "k: [`x]\n",
        "k: {@x: 1}\n",
    ] {
        let e = d.yaml_err(text);
        assert_eq!(e["code"], json!("E_BAD_VALUE"), "{text:?}: {e}");
        assert!(
            e["message"].as_str().unwrap().contains("cannot start with"),
            "{text:?}: {e}"
        );
    }
    // Quoted, they read.
    assert_eq!(d.yaml("\"@x\": 1\n"), json!({"@x": 1}));
    assert_eq!(d.yaml("[\"@x\"]\n"), json!(["@x"]));
}

#[test]
fn l3_median_and_percentile_do_not_overflow_on_finite_data() {
    let d = Dirs::new("l3");
    // statistics.median gives 0.0 for both.
    assert_eq!(
        d.eval_json(r#"[median(from_json("[-1.7e308, 1.7e308]")), median(from_json("[1.7e308, 1.7e308, -1.7e308, -1.7e308]")), percentile(from_json("[-1.7e308, 1.7e308]"), 50), percentile(from_json("[1.7e308, 1.7e308, -1.7e308, -1.7e308]"), 50)]"#),
        json!([0.0, 0.0, 0.0, 0.0])
    );
    // numpy.percentile([1, 2, 3, 4], 90) == 3.7; statistics.median([1, 2]) == 1.5
    assert_eq!(
        d.eval_json("[percentile([1, 2, 3, 4], 90), median([1, 2])]"),
        json!([3.7, 1.5])
    );
}

#[test]
fn l4_json_set_adds_a_key_without_reformatting_the_file() {
    let d = Dirs::new("l4");
    d.write(
        "p.json",
        b"{\n  \"a\": {\"b\": 2},\n  \"list\": [1, 2]\n}\n",
    );
    d.eval_json(r#"json_set("p.json", "a.c", 3)"#);
    assert_eq!(
        d.read("p.json"),
        "{\n  \"a\": {\"b\": 2, \"c\": 3},\n  \"list\": [1, 2]\n}\n"
    );
    d.eval_json(r#"json_set("p.json", "z", "x")"#);
    assert_eq!(
        d.read("p.json"),
        "{\n  \"a\": {\"b\": 2, \"c\": 3},\n  \"list\": [1, 2],\n  \"z\": \"x\"\n}\n"
    );
    // json.loads of the result
    assert_eq!(
        d.eval_json(r#"open("p.json")"#),
        json!({"a": {"b": 2, "c": 3}, "list": [1, 2], "z": "x"})
    );
    // Compact JSON stays compact, CRLF stays CRLF.
    d.write("c.json", b"{\"a\":1}");
    d.eval_json(r#"json_set("c.json", "b", 2)"#);
    assert_eq!(d.read("c.json"), "{\"a\":1,\"b\":2}");
    d.write("w.json", b"{\r\n    \"a\": 1\r\n}\r\n");
    d.eval_json(r#"json_set("w.json", "b", true)"#);
    assert_eq!(
        d.read("w.json"),
        "{\r\n    \"a\": 1,\r\n    \"b\": true\r\n}\r\n"
    );
}

#[test]
fn l5_csv_columns_reads_a_gzipped_csv_or_tsv() {
    let d = Dirs::new("l5");
    std::fs::write(d.ws.join("p.csv.gz"), gzip(b"a,b\n1,2\n")).unwrap();
    std::fs::write(d.ws.join("p.tsv.gz"), gzip(b"x\ty z\n1\t2\n")).unwrap();
    // Python csv over gzip.open(...): ['a', 'b'] and ['x', 'y z'].
    assert_eq!(d.eval_json(r#"csv_columns("p.csv.gz")"#), json!(["a", "b"]));
    assert_eq!(
        d.eval_json(r#"csv_columns("p.tsv.gz")"#),
        json!(["x", "y z"])
    );
}

#[test]
fn l7_config_edit_names_an_empty_list_item_as_such() {
    let d = Dirs::new("l7");
    d.write("e.yaml", b"a:\n  - x\n  -\n  - z\n");
    let e = d.catch_error(r#"config_edit("e.yaml", "a.1", "Y")"#);
    assert!(
        e["message"]
            .as_str()
            .unwrap()
            .contains("has no value on its line"),
        "{e}"
    );
    // The items around it still edit.
    d.eval_json(r#"config_edit("e.yaml", "a.2", "Z")"#);
    assert_eq!(d.read("e.yaml"), "a:\n  - x\n  -\n  - Z\n");
}

#[test]
fn l8_plain_scalars_go_on_after_the_document_marker_and_an_explicit_key() {
    let d = Dirs::new("l8");
    // PyYAML: 'x y', 'x y', {'a': 'x y'}
    assert_eq!(d.yaml("--- x\n  y\n"), json!("x y"));
    assert_eq!(d.yaml("--- x\ny\n"), json!("x y"));
    assert_eq!(d.yaml("? a\n: x\n  y\n"), json!({"a": "x y"}));
    assert_eq!(d.yaml("? a\n: x\n  y\nb: 2\n"), json!({"a": "x y", "b": 2}));
    // PyYAML: mapping values are not allowed here
    let e = d.yaml_err("--- x\ny: 1\n");
    assert_eq!(e["code"], json!("E_BAD_VALUE"), "{e}");
}

#[test]
fn l9_the_delimiter_hint_names_the_file_or_the_text() {
    let d = Dirs::new("l9");
    d.write("b.csv", b"a;b;c\n1;2;3\n");
    let e = d.catch_error(r#"open("b.csv")"#);
    assert!(
        e["hint"]
            .as_str()
            .unwrap()
            .contains(r#"from_csv(cat("b.csv"), {delimiter: ";"})"#),
        "{e}"
    );
    let e = d.catch_error(r#"from_csv("a;b;c\n1;2;3\n")"#);
    let hint = e["hint"].as_str().unwrap();
    assert!(hint.contains(r#"from_csv(text, {delimiter: ";"})"#), "{e}");
    assert!(!hint.contains("f.csv"), "{e}");
    std::fs::write(d.ws.join("g.csv.gz"), gzip(b"a;b;c\n1;2;3\n")).unwrap();
    let e = d.catch_error(r#"open("g.csv.gz")"#);
    assert!(
        e["hint"]
            .as_str()
            .unwrap()
            .contains(r#"gzip_read("g.csv.gz")"#),
        "{e}"
    );
}

#[test]
fn l10_every_budget_page_has_one_shape() {
    let d = Dirs::new("l10");
    d.write("orders.csv", orders_csv().as_bytes());
    let first = agent(
        &d,
        &["--budget", "150", "-c", r#"open("orders.csv") | take(40)"#],
    );
    let next = agent(
        &d,
        &["-c", r#"open("orders.csv") | take(40) | budget(150, 4)"#],
    );
    for page in [&first, &next] {
        assert!(page.starts_with("amount\tcurrency\t"), "{page}");
        assert!(page.contains("\n@page "), "{page}");
        assert!(page.contains("| budget(150, "), "{page}");
        assert!(!page.contains("page=\""), "{page}");
    }
    // The Record is still a Record for a script.
    assert_eq!(
        d.eval_json(r#"(open("orders.csv") | take(40) | budget(150, 4)).from"#),
        json!(4)
    );
}

#[test]
fn from_epoch_help_says_a_float_is_rounded_down() {
    let d = Dirs::new("epoch");
    let doc = d.eval_json(r#"help("from_epoch").description"#);
    assert!(doc.as_str().unwrap().contains("rounded down"), "{doc}");
    assert_eq!(
        d.eval_json("[from_epoch(-1.5), from_epoch(1.5)]"),
        json!(["1969-12-31T23:59:58Z", "1970-01-01T00:00:01Z"])
    );
}
