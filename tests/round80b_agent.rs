//! Round 80b: Agent/Data UX fixes (M1, L1, L2).
//!
//! - M1: `config_edit` on JSON distinguishes missing keys inside array objects
//!   and out-of-bounds/invalid array indices (`E_NOT_FOUND`, exit 66) instead of
//!   falsely reporting `E_BAD_STATE` ("config_edit does not edit list items").
//!   YAML and TOML keep returning `E_BAD_STATE` for list paths.
//! - L1: Retired unimplemented builtins and their aliases/module members do not
//!   leak into unknown-builtin `did you mean:` hints; `help("cloud")` and
//!   `help("repl")` accurately describe only their discoverable members; direct
//!   `help(...)` and direct calls preserve their legacy contracts.
//! - L2: `complete()` omits uncallable hyphenated aliases (`get-content`,
//!   `get-files`, `ai-*`, `mcp-*`, etc.) and retired builtins so every returned
//!   name is callable IronShell syntax and resolves in `help()`.

#![cfg(feature = "native")]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use ironshell::agent_api::{generate_schema, ontology_describe_json};
use ironshell::builtins::call;
use ironshell::modules::env_with_modules;
use ironshell::parser::parse_program;
use ironshell::value::Value;

const RETIRED: &[&str] = &[
    "cloud_deploy",
    "cloud_instance_connect",
    "cloud_instance_create",
    "cloud_instance_destroy",
    "cloud_instance_status",
    "cloud_instances",
    "cloud_regions",
    "finetune_start",
    "job_submit",
    "repl_broadcast",
    "sso_auth",
    "sso_authenticate",
    "start_finetune",
    "submit",
    "workspace_sync",
    "cloud.deploy",
    "cloud.instances",
    "cloud.instance_create",
    "cloud.instance_destroy",
    "cloud.instance_status",
    "cloud.instance_connect",
    "cloud.regions",
    "cluster.job_submit",
    "repl.broadcast",
    "sso.auth",
    "workspace.sync",
];

struct Dirs {
    root: PathBuf,
    ws: PathBuf,
    session: PathBuf,
}

impl Dirs {
    fn new(tag: &str) -> Dirs {
        let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join("round80b")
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

    fn eval(&self, code: &str) -> String {
        let o = self.run(&["--timeout", "60", "-c", code]);
        assert!(o.status.success(), "{code}: {}", stderr(&o));
        stdout(&o)
    }

    fn eval_json(&self, code: &str) -> serde_json::Value {
        let o = self.run(&["--deterministic", "--timeout", "60", "-c", code]);
        assert!(o.status.success(), "{code}: {}", stderr(&o));
        serde_json::from_str(&stdout(&o))
            .unwrap_or_else(|e| panic!("{code}: invalid json {:?}: {e}", stdout(&o)))
    }

    fn write(&self, rel: &str, bytes: &[u8]) {
        let p = self.ws.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, bytes).unwrap();
    }

    fn read(&self, rel: &str) -> String {
        std::fs::read_to_string(self.ws.join(rel)).unwrap()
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

// ---- M1: config_edit on JSON arrays --------------------------------------

#[test]
fn m1_json_array_object_missing_key_returns_not_found_with_suggestions() {
    let d = Dirs::new("m1_missing");
    let orig = "{\"keywords\":[\"a\",\"b\"],\"servers\":[{\"host\":\"x\"}]}\n";
    d.write("list.json", orig.as_bytes());

    // Missing key inside a JSON array object -> exit 66, E_NOT_FOUND, suggests servers.0.host.
    let o = d.run(&[
        "--timeout",
        "60",
        "-c",
        r#"config_edit("list.json", "servers.0.missing_key", "y")"#,
    ]);
    assert_eq!(o.status.code(), Some(66), "stderr: {}", stderr(&o));
    let err = d.eval_json(
        r#"try { config_edit("list.json", "servers.0.missing_key", "y") } catch e { e.error }"#,
    );
    assert_eq!(err["code"], "E_NOT_FOUND", "{err}");
    let msg = err["message"].as_str().unwrap_or("");
    let hint = err["hint"].as_str().unwrap_or("");
    assert!(
        !msg.contains("does not edit list items") && !hint.contains("does not edit list items"),
        "false list refusal: {err}"
    );
    let dym: Vec<&str> = err["did_you_mean"]
        .as_array()
        .expect("did_you_mean array")
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        dym.contains(&"servers.0.host"),
        "expected servers.0.host in did_you_mean: {err}"
    );

    // Close typo inside a JSON array object also suggests servers.0.host.
    let typo = d.eval_json(
        r#"try { config_edit("list.json", "servers.0.hoss", "y") } catch e { e.error }"#,
    );
    assert_eq!(typo["code"], "E_NOT_FOUND", "{typo}");
    assert!(
        typo["did_you_mean"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "servers.0.host"),
        "{typo}"
    );

    // Bracket syntax suggests dotted JSON path instead of refusing list items.
    let bracket = d.eval_json(
        r#"try { config_edit("list.json", "servers[0].host", "y") } catch e { e.error }"#,
    );
    assert_eq!(bracket["code"], "E_NOT_FOUND", "{bracket}");
    assert!(
        bracket["did_you_mean"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "servers.0.host"),
        "{bracket}"
    );

    // Nothing was written by failed edits.
    assert_eq!(d.read("list.json"), orig);

    // Valid edits through JSON array indices still succeed.
    d.eval(r#"config_edit("list.json", "servers.0.host", "y")"#);
    d.eval(r#"config_edit("list.json", "keywords.1", "c")"#);
    assert_eq!(
        d.read("list.json"),
        "{\"keywords\":[\"a\",\"c\"],\"servers\":[{\"host\":\"y\"}]}\n"
    );
}

#[test]
fn m1_json_array_out_of_bounds_and_invalid_indices_return_not_found() {
    let d = Dirs::new("m1_bounds");
    let orig = "{\"keywords\":[\"a\",\"b\"],\"servers\":[{\"host\":\"x\"}],\"empty\":[]}\n";
    d.write("list.json", orig.as_bytes());
    let top_arr = "[{\"host\":\"x\"}]\n";
    d.write("arr.json", top_arr.as_bytes());

    // Out-of-bounds index -> exit 66, E_NOT_FOUND, names index, array and length.
    for (file, key, expect_parts) in [
        (
            "list.json",
            "keywords.99",
            vec!["99", "keywords", "length 2"],
        ),
        (
            "list.json",
            "keywords.-1",
            vec!["-1", "keywords", "length 2"],
        ),
        (
            "list.json",
            "keywords.foo",
            vec!["foo", "keywords", "length 2"],
        ),
        ("list.json", "empty.0", vec!["0", "empty", "length 0"]),
        ("arr.json", "5.host", vec!["5", "length 1"]),
    ] {
        let code_str = format!(r#"config_edit("{file}", "{key}", "z")"#);
        let o = d.run(&["--timeout", "60", "-c", &code_str]);
        assert_eq!(o.status.code(), Some(66), "{file} {key}: {}", stderr(&o));

        let err = d.eval_json(&format!(
            r#"try {{ config_edit("{file}", "{key}", "z") }} catch e {{ e.error }}"#
        ));
        assert_eq!(err["code"], "E_NOT_FOUND", "{file} {key}: {err}");
        let msg = err["message"].as_str().unwrap_or("");
        let hint = err["hint"].as_str().unwrap_or("");
        assert!(
            !msg.contains("does not edit list items") && !hint.contains("does not edit list items"),
            "{file} {key} falsely claimed list items are refused: {err}"
        );
        for part in expect_parts {
            assert!(
                msg.contains(part),
                "{file} {key}: expected {part:?} in message {msg:?}"
            );
        }
    }

    // Omitting the array index (`servers.host`) returns E_NOT_FOUND and hints `servers.0.host`.
    let omitted =
        d.eval_json(r#"try { config_edit("list.json", "servers.host", "y") } catch e { e.error }"#);
    assert_eq!(omitted["code"], "E_NOT_FOUND", "{omitted}");
    assert!(
        omitted["did_you_mean"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "servers.0.host"),
        "{omitted}"
    );

    // Top-level array missing key suggests `0.host`, and valid edit succeeds.
    let top_missing =
        d.eval_json(r#"try { config_edit("arr.json", "0.missing", "y") } catch e { e.error }"#);
    assert_eq!(top_missing["code"], "E_NOT_FOUND", "{top_missing}");
    assert!(
        top_missing["did_you_mean"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "0.host"),
        "{top_missing}"
    );
    assert_eq!(d.read("list.json"), orig);
    assert_eq!(d.read("arr.json"), top_arr);
    d.eval(r#"config_edit("arr.json", "0.host", "y")"#);
    assert_eq!(d.read("arr.json"), "[{\"host\":\"y\"}]\n");
}

#[test]
fn m1_yaml_and_toml_lists_still_return_bad_state() {
    // Round 88b: a block-sequence item is edited by its index (`a.0.v`), as a
    // JSON array item is; a flow sequence and an inline array still are not.
    let d = Dirs::new("m1_yaml_toml");
    let yaml = "a: [{v: 1}, {v: 2}]\n";
    let toml = "[project]\ndependencies = [\"a\", \"b\"]\n";
    d.write("l.yaml", yaml.as_bytes());
    d.write("p.toml", toml.as_bytes());

    for (file, key) in [
        ("l.yaml", "a.0.v"),
        ("l.yaml", "a.1.v"),
        ("p.toml", "project.dependencies.0"),
    ] {
        let o = d.run(&[
            "--timeout",
            "60",
            "-c",
            &format!(r#"config_edit("{file}", "{key}", 9)"#),
        ]);
        assert_eq!(o.status.code(), Some(76), "{file} {key}: {}", stderr(&o));
        let err = d.eval_json(&format!(
            r#"try {{ config_edit("{file}", "{key}", 9) }} catch e {{ e.error }}"#
        ));
        assert_eq!(err["code"], "E_BAD_STATE", "{file} {key}: {err}");
        assert!(
            err["message"]
                .as_str()
                .unwrap_or("")
                .contains("cannot edit in place"),
            "{file} {key}: {err}"
        );
    }
    assert_eq!(d.read("l.yaml"), yaml);
    assert_eq!(d.read("p.toml"), toml);
}

// ---- L1: Retired builtins omitted from hints & module descriptions -------

#[test]
fn l1_unknown_builtin_hints_never_suggest_retired_builtins() {
    let d = Dirs::new("l1_hints");
    let probes = [
        "auth()",
        "cloud_deplo()",
        "finetune_star()",
        "job_submi()",
        "workspace_syn()",
        "repl_broadcas()",
        "sso_aut()",
        "submi()",
        "start_finetun()",
        "cloud_region()",
        "cloud_instance_statu()",
        "cloud.deplo()",
        "repl.broadcas()",
        "sso.aut()",
        "workspace.syn()",
        "cluster.job_submi()",
        r#"help("cloud_deplo")"#,
        r#"help("sso_aut")"#,
        r#"help("repl_broadcas")"#,
        r#"help("finetune_star")"#,
    ];

    for call_expr in probes {
        let err = d.eval_json(&format!(r#"try {{ {call_expr} }} catch e {{ e.error }}"#));
        let hint = err["hint"].as_str().unwrap_or("");
        let dym: Vec<&str> = err["did_you_mean"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str())
            .collect();
        for retired in RETIRED {
            assert!(
                !dym.contains(retired),
                "{call_expr} suggested retired builtin {retired:?} in did_you_mean: {err}"
            );
            assert!(
                !hint.contains(retired),
                "{call_expr} mentioned retired builtin {retired:?} in hint: {err}"
            );
        }
    }
}

#[test]
fn l1_cloud_and_repl_module_help_match_implemented_members_and_direct_help_works() {
    let d = Dirs::new("l1_help");

    let cloud = d.eval_json(r#"help("cloud")"#);
    let cloud_desc = cloud["description"].as_str().unwrap_or("").to_lowercase();
    assert!(
        cloud_desc.contains("config"),
        "cloud description should describe configuration: {cloud}"
    );
    for stale in ["deploy", "instances", "regions"] {
        assert!(
            !cloud_desc.contains(stale),
            "cloud description still mentions retired {stale:?}: {cloud}"
        );
    }
    let cloud_members: Vec<&str> = cloud["members"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| m["builtin"].as_str())
        .collect();
    assert_eq!(cloud_members, vec!["cloud_config"]);

    let repl = d.eval_json(r#"help("repl")"#);
    let repl_desc = repl["description"].as_str().unwrap_or("").to_lowercase();
    assert!(
        repl_desc.contains("serve") && repl_desc.contains("connect"),
        "repl description should describe serve/connect: {repl}"
    );
    assert!(
        !repl_desc.contains("broadcast"),
        "repl description still mentions retired broadcast: {repl}"
    );
    let repl_members: Vec<&str> = repl["members"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| m["builtin"].as_str())
        .collect();
    assert!(!repl_members.contains(&"repl_broadcast"), "{repl}");
    assert!(repl_members.contains(&"repl_serve"), "{repl}");
    assert!(repl_members.contains(&"repl_connect"), "{repl}");

    // Direct help on retired names and legacy aliases preserves commit 9afc7243's contract.
    for (query, expected_builtin) in [
        ("sso_auth", "sso_auth"),
        ("auth", "sso_auth"),
        ("cloud_deploy", "cloud_deploy"),
        ("cloud.deploy", "cloud_deploy"),
        ("submit", "submit"),
        ("job_submit", "submit"),
        ("repl_broadcast", "repl_broadcast"),
    ] {
        let info = d.eval_json(&format!(r#"help("{query}")"#));
        assert_eq!(
            info["builtin"], expected_builtin,
            "direct help({query:?}) broke: {info}"
        );
    }

    // Direct calls still refuse with E_UNIMPLEMENTED.
    for expr in [
        r#"cloud_deploy("app")"#,
        r#"cloud.deploy("app")"#,
        r#"sso_auth("tok")"#,
        r#"submit("build", "cargo test")"#,
        r#"repl_broadcast("1 + 1")"#,
    ] {
        let code = d.eval(&format!(r#"(try {{ {expr} }} catch e {{ e.error.code }})"#));
        assert_eq!(code, "E_UNIMPLEMENTED", "{expr}");
    }
}

// ---- L2: complete() omits hyphenated aliases and retired builtins --------

#[test]
fn l2_complete_omits_uncallable_hyphenated_aliases_and_retired_builtins() {
    let d = Dirs::new("l2_complete");

    for prefix in [
        "get-", "Get-", "ai-", "to-", "from-", "mcp-", "vault-", "foreach-", "select-", "measure-",
        "sort-", "where-", "ForEach-", "Select-", "Sort-", "Where-",
    ] {
        let got = d.eval_json(&format!(r#"complete("{prefix}")"#));
        assert_eq!(
            got.as_array().unwrap().len(),
            0,
            "complete({prefix:?}) returned uncallable names: {got}"
        );
    }

    // `complete("get")` keeps real callable names only.
    let get_names: Vec<String> = d
        .eval_json(r#"complete("get")"#)
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert!(get_names.contains(&"get".to_string()), "{get_names:?}");
    assert!(
        get_names.iter().all(|n| !n.contains('-')),
        "hyphenated name leaked into complete(\"get\"): {get_names:?}"
    );

    // Every name returned by complete() across prefixes is valid IronShell syntax,
    // non-hyphenated, discoverable, and resolves in help().
    let mut env = env_with_modules();
    let mut seen = BTreeSet::new();
    let mut prefixes: Vec<String> = ('a'..='z')
        .chain('A'..='Z')
        .chain(std::iter::once('_'))
        .map(|c| c.to_string())
        .collect();
    prefixes.extend(
        [
            "ai", "cl", "co", "fi", "fo", "fr", "ge", "gr", "jo", "mc", "me", "re", "se", "so",
            "ss", "to", "va", "wh", "wo",
        ]
        .iter()
        .map(|s| (*s).to_string()),
    );
    for prefix in prefixes {
        let res = call("complete", vec![Value::Str(prefix.clone())], &mut env)
            .expect("complete call")
            .to_json();
        for item in res.as_array().unwrap() {
            let name = item.as_str().unwrap().to_string();
            assert!(
                !name.contains('-'),
                "complete({prefix:?}) returned hyphenated name {name:?}"
            );
            assert!(
                !RETIRED.contains(&name.as_str()),
                "complete({prefix:?}) returned retired builtin {name:?}"
            );
            seen.insert(name);
        }
    }
    assert!(
        seen.len() > 50,
        "expected many completions, got {}",
        seen.len()
    );
    let schema: serde_json::Value =
        serde_json::from_str(&generate_schema("json").expect("schema")).expect("json");
    let mut catalog_names: BTreeSet<String> = BTreeSet::new();
    for row in schema["builtins"].as_array().unwrap() {
        if let Some(n) = row["name"].as_str() {
            catalog_names.insert(n.to_ascii_lowercase());
        }
        if let Some(aliases) = row["aliases"].as_array() {
            for a in aliases {
                if let Some(s) = a.as_str() {
                    catalog_names.insert(s.to_ascii_lowercase());
                }
            }
        }
    }
    for name in &seen {
        assert!(
            parse_program(&format!("{name}()")).is_ok(),
            "complete() returned unparseable name: {name:?}"
        );
        assert!(
            catalog_names.contains(&name.to_ascii_lowercase()),
            "complete() returned name {name:?} missing from discoverable catalog"
        );
    }
    // Also exercise help()/ontology_describe directly on representative completions.
    for name in [
        "get",
        "get_roles",
        "cloud_config",
        "repl_serve",
        "repl_connect",
        "sso_init",
        "foreach",
        "select",
        "measure",
        "group",
        "group_by",
        "to_json",
        "from_json",
        "mcp_servers",
        "vault_models",
        "complete",
    ] {
        let described = ontology_describe_json(name);
        assert!(
            described.get("error").is_none(),
            "help({name:?}) failed: {described}"
        );
    }
}
