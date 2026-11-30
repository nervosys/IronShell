//! Round 68b: the first AGENTS.md example binds a module name, the list of module
//! names that cannot be variables, and YAML block scalars, anchors, aliases and
//! merge keys.
#![cfg(feature = "native")]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

fn dir(tag: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("round68b_agent")
        .join(format!("{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("session")).unwrap();
    std::fs::create_dir_all(root.join("ws")).unwrap();
    root
}

/// Runs `ish --deterministic -c code` in `<root>/ws`: stdout, stderr, exit code.
fn run(root: &Path, flags: &[&str], code: &str) -> (String, String, i32) {
    let out = Command::new(env!("CARGO_BIN_EXE_ish"))
        .args(flags)
        .args(["--timeout", "60", "--deterministic", "-c", code])
        .current_dir(root.join("ws"))
        .env("NO_COLOR", "1")
        .env("IRONSHELL_SESSION_DIR", root.join("session"))
        .env_remove("IRONSHELL_MODE")
        .env_remove("IRONSHELL_WORKSPACE")
        .output()
        .expect("run ish");
    (
        String::from_utf8_lossy(&out.stdout).trim().to_string(),
        String::from_utf8_lossy(&out.stderr).trim().to_string(),
        out.status.code().unwrap_or(-1),
    )
}

fn out(root: &Path, code: &str) -> String {
    let (o, e, _) = run(root, &[], code);
    if o.is_empty() {
        e
    } else {
        o
    }
}

fn yaml(root: &Path, text: &str) -> String {
    std::fs::write(root.join("ws").join("d.yaml"), text).unwrap();
    out(root, r#"from_yaml(file.read("d.yaml"))"#)
}

fn yaml_all(root: &Path, text: &str) -> String {
    std::fs::write(root.join("ws").join("d.yaml"), text).unwrap();
    out(root, r#"open("d.yaml")"#)
}

fn read(path: &str) -> String {
    std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("read {path}: {e}"))
        .replace("\r\n", "\n")
}

// ---- module names ----

fn module_names() -> BTreeSet<String> {
    iron_shell::modules::all_modules()
        .into_iter()
        .map(|(n, _)| n.to_string())
        .collect()
}

/// The backticked words of `text` that follow `marker`, up to the end of the line.
fn names_after(text: &str, marker: &str) -> BTreeSet<String> {
    let start = text.find(marker).unwrap_or_else(|| panic!("no {marker:?}"));
    let line = text[start..].lines().next().unwrap();
    let re = regex::Regex::new(r"`([a-z0-9_]+)`").unwrap();
    re.captures_iter(&line[marker.len()..])
        .map(|c| c[1].to_string())
        .collect()
}

#[test]
fn agents_md_lists_every_module_name() {
    let want = module_names();
    assert!(want.len() >= 100, "the module table has {}", want.len());
    let doc = read("AGENTS.md");
    let got = names_after(
        &doc,
        "The module stays reachable as `file.read(...)`. The names: ",
    );
    let missing: Vec<_> = want.difference(&got).collect();
    let extra: Vec<_> = got.difference(&want).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "AGENTS.md module names differ from the shell's: missing {missing:?}, not modules {extra:?}"
    );
}

#[test]
fn llms_full_lists_every_module_name() {
    let want = module_names();
    let doc = read("llms-full.txt");
    let start = doc.find("### 5.11 All Module Names").unwrap();
    let end = start + doc[start..].find("\n---").unwrap();
    let list = doc[start..end]
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap();
    let re = regex::Regex::new(r"`([a-z0-9_]+)`").unwrap();
    let got: BTreeSet<String> = re.captures_iter(list).map(|c| c[1].to_string()).collect();
    assert_eq!(
        got, want,
        "llms-full.txt 5.11 differs from the shell's modules"
    );
}

#[test]
fn no_context_file_example_assigns_to_a_module_name() {
    let names = module_names();
    let assign = regex::Regex::new(r"^\s*(?:let\s+(?:mut\s+)?)?([a-z0-9_]+)\s*=[^=>]").unwrap();
    for file in [
        "AGENTS.md",
        "llms.txt",
        "llms-full.txt",
        ".github/copilot-instructions.md",
        "docs/specs/SPEC.md",
        "README.md",
    ] {
        let doc = read(file);
        let mut fence: Option<String> = None;
        for (i, line) in doc.lines().enumerate() {
            if let Some(rest) = line.trim_start().strip_prefix("```") {
                fence = match fence {
                    Some(_) => None,
                    None => Some(rest.trim().to_string()),
                };
                continue;
            }
            // Only blocks of IronShell: ish or unlabelled (the quick reference).
            let in_ish = matches!(fence.as_deref(), Some("ish") | Some(""));
            if !in_ish {
                continue;
            }
            if let Some(c) = assign.captures(line) {
                assert!(
                    !names.contains(&c[1]),
                    "{file}:{}: `{}` is a module name, so this example fails: {line}",
                    i + 1,
                    &c[1]
                );
            }
        }
    }
}

#[test]
fn the_first_agents_md_example_runs() {
    let root = dir("first");
    std::fs::write(root.join("ws").join("main.rs"), "fn main() {}\n").unwrap();
    let doc = read("AGENTS.md");
    assert!(doc.contains("src = file.read(\"main.rs\")"));
    let o = out(&root, r#"src = file.read("main.rs"); "got: ${src}""#);
    assert_eq!(o, r#""got: fn main() {}\n""#);
}

#[test]
fn assigning_to_a_module_name_is_e_bad_state_with_the_documented_message() {
    let root = dir("assign");
    for code in ["code = 1", "let file = 2", "user = 1"] {
        let (_, e, status) = run(&root, &[], code);
        assert_ne!(status, 0, "{code}");
        assert!(e.contains("E_BAD_STATE"), "{code}: {e}");
        assert!(
            e.contains("is the name of a built-in module and cannot be used as a variable name"),
            "{code}: {e}"
        );
    }
    let doc = read("AGENTS.md");
    assert!(doc.contains("E_BAD_STATE and \"is the name of a built-in module and cannot be used as a variable name\""));
}

// ---- YAML block scalars ----

#[test]
fn a_workflow_run_block_is_the_script_text() {
    let root = dir("workflow");
    let o = yaml(
        &root,
        "jobs:\n  build:\n    steps:\n      - name: Build\n        run: |\n          cargo build\n          cargo test\n\n          echo done\n      - name: Lint\n        run: >\n          cargo clippy\n          -- -D warnings\n      - run: |-\n          ./deploy.sh\n        shell: bash\n",
    );
    assert_eq!(
        o,
        r#"{"jobs":{"build":{"steps":[{"name":"Build","run":"cargo build\ncargo test\n\necho done\n"},{"name":"Lint","run":"cargo clippy -- -D warnings\n"},{"run":"./deploy.sh","shell":"bash"}]}}}"#
    );
}

#[test]
fn chomping_and_indentation_indicators() {
    let root = dir("chomp");
    for (text, want) in [
        ("k: |\n  a\n  b\n", r#"{"k":"a\nb\n"}"#),
        ("k: |-\n  a\n", r#"{"k":"a"}"#),
        ("k: |+\n  a\n\nz: 1\n", r#"{"k":"a\n\n","z":1}"#),
        ("k: |2\n    a\n  b\n", r#"{"k":"  a\nb\n"}"#),
        ("k: >\n  a\n  b\n\n  c\n", r#"{"k":"a b\nc\n"}"#),
        ("k: >-\n  a\n   b\n  c\n", r#"{"k":"a\n b\nc"}"#),
        (
            "- |\n  one\n- >\n  two\n  three\n",
            r#"["one\n","two three\n"]"#,
        ),
        ("k: |\n\nz: 1\n", r#"{"k":"","z":1}"#),
    ] {
        assert_eq!(yaml(&root, text), want, "{text:?}");
    }
}

#[test]
fn a_malformed_block_header_is_named() {
    let root = dir("header");
    let o = yaml(&root, "k: |x\n  t\n");
    assert!(
        o.contains("E_BAD_VALUE") && o.contains("block scalar header"),
        "{o}"
    );
}

// ---- YAML anchors, aliases, merge keys ----

#[test]
fn compose_anchors_and_merge_keys() {
    let root = dir("compose");
    let o = yaml(
        &root,
        "x-common: &common\n  restart: always\n  environment:\n    LOG: info\nservices:\n  web:\n    <<: *common\n    image: nginx\n  api:\n    <<: *common\n    image: api\n    restart: no-restart\n",
    );
    assert_eq!(
        o,
        r#"{"services":{"api":{"environment":{"LOG":"info"},"image":"api","restart":"no-restart"},"web":{"environment":{"LOG":"info"},"image":"nginx","restart":"always"}},"x-common":{"environment":{"LOG":"info"},"restart":"always"}}"#
    );
}

#[test]
fn a_merge_list_prefers_the_earlier_mapping_and_the_explicit_key() {
    let root = dir("mergelist");
    let o = yaml(
        &root,
        "a: &a {x: 1, y: 1}\nb: &b {x: 2, y: 2, z: 2}\nc:\n  <<: [*a, *b]\n  z: 9\n",
    );
    assert_eq!(
        o,
        r#"{"a":{"x":1,"y":1},"b":{"x":2,"y":2,"z":2},"c":{"x":1,"y":1,"z":9}}"#
    );
}

#[test]
fn aliases_of_scalars_sequences_and_block_scalars() {
    let root = dir("alias");
    let o = yaml(
        &root,
        "s: &s |\n  text\nl: &l [1, 2]\nuse:\n  - *s\n  - *l\n  - &n 5\n  - *n\n",
    );
    assert_eq!(o, r#"{"l":[1,2],"s":"text\n","use":["text\n",[1,2],5,5]}"#);
}

#[test]
fn k8s_multi_document_file_with_block_scalars_and_anchors() {
    let root = dir("k8s");
    let o = yaml_all(
        &root,
        "kind: ConfigMap\ndata:\n  script: |\n    echo hi\n    exit 0\n---\nkind: Deployment\nmetadata:\n  labels: &l\n    app: web\nspec:\n  selector:\n    matchLabels: *l\n",
    );
    assert_eq!(
        o,
        r#"[{"data":{"script":"echo hi\nexit 0\n"},"kind":"ConfigMap"},{"kind":"Deployment","metadata":{"labels":{"app":"web"}},"spec":{"selector":{"matchLabels":{"app":"web"}}}}]"#
    );
}

#[test]
fn an_alias_without_an_anchor_is_named() {
    let root = dir("noanchor");
    let o = yaml(&root, "a: *missing\n");
    assert!(o.contains("*missing") && o.contains("no anchor"), "{o}");
}

#[test]
fn nested_aliases_that_multiply_stop_at_the_cap() {
    let root = dir("laughs");
    let mut text = String::from("a: &a [x, x, x, x, x, x, x, x, x]\n");
    let mut prev = 'a';
    for c in 'b'..='i' {
        text.push_str(&format!(
            "{c}: &{c} [{}]\n",
            vec![format!("*{prev}"); 9].join(", ")
        ));
        prev = c;
    }
    let o = yaml(&root, &text);
    assert!(
        o.contains("E_BUDGET_EXCEEDED") && o.contains("1000000"),
        "{o}"
    );
    // `open` keeps the same code.
    std::fs::write(root.join("ws").join("lol.yaml"), &text).unwrap();
    let o = out(&root, r#"open("lol.yaml")"#);
    assert!(o.contains("E_BUDGET_EXCEEDED"), "{o}");
    // A document that stays under the cap reads.
    let small = "a: &a [1, 2, 3]\nb: [*a, *a, *a]\n";
    assert_eq!(
        yaml(&root, small),
        r#"{"a":[1,2,3],"b":[[1,2,3],[1,2,3],[1,2,3]]}"#
    );
}

#[test]
fn what_is_still_refused_is_named_and_the_hint_is_not_circular() {
    let root = dir("refused");
    for (text, needle) in [
        ("a: !!str 5\n", "explicit tags"),
        ("a: !Ref x\n", "explicit tags"),
        ("&k a: 1\n", "mapping key"),
        ("a: [|]\n", "block scalar"),
        ("m:\n  <<: 5\n", "merge key"),
    ] {
        let o = yaml(&root, text);
        assert!(
            o.contains("E_BAD_VALUE") && o.contains(needle),
            "{text:?}: {o}"
        );
        assert!(
            !o.contains("convert it to JSON") && !o.contains("Convert the document to JSON"),
            "{o}"
        );
    }
    let doc = read("AGENTS.md");
    assert!(doc.contains("explicit tags such as `!!str` or `!Ref`"));
}

#[test]
fn the_yaml_parser_source_no_longer_sends_agents_to_json() {
    for file in ["src/yaml.rs", "src/builtins.rs"] {
        let src = read(file);
        assert!(
            !src.contains("convert it to JSON and use from_json"),
            "{file}"
        );
        assert!(!src.contains("Convert the document to JSON"), "{file}");
    }
}
