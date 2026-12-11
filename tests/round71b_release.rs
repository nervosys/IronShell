//! Round 71b: the round 70 release-engineer findings, and the security
//! tester's L2.
//!
//! - H1: `--explain -b` did not look inside command substitutions, so
//!   `V=$(git describe)` was predicted `allow` while the run needs approval,
//!   and `x=$(cat ../secret.txt)` was `allow` while the run refuses it.
//! - L2 (security report): `find -delete`, `find -exec`, `sed 'w f'`, `sort
//!   -o`, `mktemp /tmp/x` were `allow` where the run is gated or refused. A
//!   differential test runs each of 90+ scripts under `--explain -b` and for
//!   real in agent mode and asserts the prediction is never weaker.
//! - M1: an error inside `tx_begin()` left the edits applied and the journal
//!   orphaned. An open transaction is rolled back at the end of the run, and
//!   one left by a process that is gone is listed by `tx_status()` and rolled
//!   back by `tx_rollback()` in the next process.
//! - M2: an approval for a command that names a file an approved program wrote
//!   earlier in the same run binds the file by path, so a build-then-checksum
//!   script converges.
//! - M3: a line ending in a bare builtin name joined the next line when that
//!   line started with `(`.
//! - M4: `project_version()` reads pyproject.toml and Chart.yaml too, and
//!   `config_edit` changes one value of a TOML, YAML or JSON file in place.
//!
//! Every directory is a temp directory.
#![cfg(feature = "native")]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Dirs {
    root: PathBuf,
    ws: PathBuf,
    session: PathBuf,
}

impl Dirs {
    fn new(tag: &str) -> Dirs {
        let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join("round71b_release")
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

    fn cmd(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_ish"));
        c.current_dir(&self.ws)
            .env("NO_COLOR", "1")
            .env("IRONSHELL_SESSION_DIR", &self.session)
            .env_remove("IRONSHELL_MODE")
            .env_remove("IRONSHELL_WORKSPACE")
            .env_remove("IRONSHELL_APPROVE")
            .env_remove("IRONSHELL_ALLOW_SH")
            .env_remove("IRONSHELL_HANDLE_BYTES")
            .env_remove("IRONSHELL_DETERMINISTIC")
            .env_remove("IRONSHELL_JOURNAL")
            .env_remove("TMPDIR");
        c
    }

    fn run(&self, args: &[&str]) -> Output {
        self.cmd().args(args).output().expect("run ish")
    }

    fn agent(&self, args: &[&str]) -> Output {
        let ws = self.ws.to_string_lossy().into_owned();
        let mut all = vec!["--agent", "--workspace", ws.as_str(), "--timeout", "60"];
        all.extend_from_slice(args);
        self.run(&all)
    }

    fn write(&self, rel: &str, text: &str) {
        let p = self.ws.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(p, text).unwrap();
    }

    fn read(&self, rel: &str) -> String {
        std::fs::read_to_string(self.ws.join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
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

fn eval(d: &Dirs, code: &str) -> String {
    let o = d.run(&["--timeout", "60", "-c", code]);
    assert!(o.status.success(), "{code}: {}", stderr(&o));
    stdout(&o)
}

fn rank(decision: &str) -> u8 {
    match decision {
        "allow" => 0,
        "unknown" => 1,
        "approve" => 2,
        _ => 3,
    }
}

/// The agent-mode `--explain -b` report of `script`, as JSON.
fn explain(d: &Dirs, script: &str) -> serde_json::Value {
    let o = d.agent(&["--deterministic", "--explain", "-b", "-c", script]);
    let text = stdout(&o);
    serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("{script}: not JSON ({e}): {text} / {}", stderr(&o)))
}

fn decision(v: &serde_json::Value) -> String {
    v["decision"].as_str().unwrap_or("?").to_string()
}

/// The decision of the call shown as `call`, if the report lists one.
fn call_decision(v: &serde_json::Value, call: &str) -> Option<String> {
    v["calls"].as_array()?.iter().find_map(|c| {
        (c["call"].as_str() == Some(call))
            .then(|| c["decision"].as_str().unwrap_or("?").to_string())
    })
}

/// What the real agent-mode run of `script` did: `approve` when it stopped
/// for approval, `deny` when a command was refused (outside the workspace, or
/// by policy), else `allow`; with its exit status.
fn run_outcome(d: &Dirs, script: &str) -> (String, i32, String) {
    let o = d.agent(&["-b", "-c", script]);
    let err = stderr(&o);
    let code = o.status.code().unwrap_or(-1);
    let outcome = if code == 75 || err.contains("E_NEEDS_APPROVAL") {
        "approve"
    } else if code == 77
        || err.contains("E_OUTSIDE_WORKSPACE")
        || err.contains("E_POLICY_DENY")
        || err.contains("outside the workspace")
    {
        "deny"
    } else {
        "allow"
    };
    (outcome.to_string(), code, err)
}

// ── H1: command substitutions ────────────────────────────────────────────

#[test]
fn h1_the_reproducer_is_judged_as_the_run_judges_it() {
    let d = Dirs::new("h1");
    std::fs::write(d.root.join("secret.txt"), "s\n").unwrap();
    let script = "V=$(git describe); x=$(cat ../secret.txt); echo $V";
    let v = explain(&d, script);
    assert_eq!(decision(&v), "deny", "{v}");
    assert_eq!(call_decision(&v, "git").as_deref(), Some("approve"), "{v}");
    assert_eq!(
        call_decision(&v, "cat ../secret.txt").as_deref(),
        Some("deny"),
        "{v}"
    );
    assert_eq!(call_decision(&v, "echo").as_deref(), Some("allow"), "{v}");
    // The run: approval for git first.
    let (outcome, _, err) = run_outcome(&d, script);
    assert_eq!(outcome, "approve", "{err}");
    // The tester's ex1.sh: only the `$( )` was missing from the prediction.
    let ex1 = "set -e\nV=$(git describe --tags --abbrev=0)\nmkdir -p stage\ncp dist/README.txt stage/README.txt\nmv stage/README.txt stage/R2.txt\nrm -rf stage\necho \"$V\" > ../outside.txt\ncd dist && ls\nsha256sum README.txt > SUMS\n";
    let v = explain(&d, ex1);
    assert_eq!(decision(&v), "deny", "{v}");
    assert_eq!(call_decision(&v, "git").as_deref(), Some("approve"), "{v}");
    for program in ["cp", "mv", "sha256sum"] {
        assert_eq!(
            call_decision(&v, program).as_deref(),
            Some("approve"),
            "{program}: {v}"
        );
    }
    // `echo $(rm -rf out)`: the delete inside is predicted.
    let v = explain(&d, "echo $(rm -rf out)");
    assert_eq!(decision(&v), "approve", "{v}");
}

#[test]
fn h1_every_place_a_substitution_runs_is_walked() {
    let d = Dirs::new("h1b");
    std::fs::write(d.root.join("secret.txt"), "s\n").unwrap();
    for (script, want) in [
        ("V=$(git describe); echo $V", "approve"),
        ("echo `git describe`", "approve"),
        ("echo \"$(git describe)\" > v.txt", "approve"),
        ("x=$(cat ../secret.txt)", "deny"),
        ("x=$(< ../secret.txt)", "deny"),
        ("echo ${X:-$(git status)}", "approve"),
        ("for f in $(git ls-files); do echo $f; done", "approve"),
        ("cat <<< \"$(cat ../secret.txt)\"", "deny"),
        (
            "echo hi > \"$(git rev-parse --show-toplevel)/x\"",
            "approve",
        ),
        ("if [ -n \"$(git status)\" ]; then echo y; fi", "approve"),
        ("echo $(echo $(git status))", "approve"),
        ("echo $(( $(git rev-list --count HEAD) + 1 ))", "approve"),
        ("x=$(echo hi); echo $x", "allow"),
    ] {
        let v = explain(&d, script);
        assert_eq!(decision(&v), want, "{script}: {v}");
    }
}

// ── L2: utilities that decline run as programs ───────────────────────────

#[test]
fn l2_declined_utilities_and_jailed_mktemp_are_predicted() {
    let d = Dirs::new("l2");
    d.write("a.txt", "a\n");
    for (script, want) in [
        ("find . -name '*.txt' -delete", "approve"),
        ("find . -exec rm {} +", "approve"),
        ("find . -type f -newer a.txt -print0", "approve"),
        ("sed 'w ../w.txt' a.txt", "approve"),
        ("sed 'r /etc/hosts' a.txt", "approve"),
        ("sed 's/a/b/w ../w.txt' a.txt", "approve"),
        ("sed -i 's/a/b/;w x' a.txt", "approve"),
        ("sort --files0-from=../x", "approve"),
        ("sort -o b.txt a.txt", "approve"),
        ("mktemp /tmp/xxxXXXX", "deny"),
        ("mktemp -p /tmp", "deny"),
        ("mktemp ../xXXXX", "deny"),
        ("mktemp", "allow"),
        ("mktemp -d", "allow"),
        ("mktemp sub.XXXXXX", "allow"),
        ("date", "approve"),
        ("date +%Y", "allow"),
        ("tr -c a b < a.txt", "approve"),
        ("xargs echo < a.txt", "approve"),
        ("timeout 5 git status", "approve"),
        ("find . -name '*.txt'", "allow"),
        ("sed -n p a.txt", "allow"),
        ("sed -i s/a/b/ a.txt", "allow"),
    ] {
        let v = explain(&d, script);
        assert_eq!(decision(&v), want, "{script}: {v}");
    }
}

/// Scripts for the differential test, with the fixture of [`diff_fixture`].
/// The second field, when set, is why explain may be stricter than the run:
/// the documented over-cautious cases.
const DIFF_SCRIPTS: &[(&str, Option<&str>)] = &[
    // In-process, allowed.
    ("echo hi", None),
    ("printf '%s\\n' a b", None),
    ("cat a.txt", None),
    ("cat -n a.txt", None),
    ("wc -l a.txt", None),
    ("ls", None),
    ("ls -a sub", None),
    ("grep a a.txt", None),
    ("grep -r b .", None),
    ("sort a.txt", None),
    ("sort -r -k1 a.txt", None),
    ("head -n 1 a.txt", None),
    ("tail -n 1 a.txt", None),
    ("cut -c1 a.txt", None),
    ("uniq a.txt", None),
    ("sed -n p a.txt", None),
    ("sed 's/a/b/' a.txt", None),
    ("tr a b < a.txt", None),
    ("mkdir -p d/e", None),
    ("touch t.txt", None),
    ("echo x > o.txt", None),
    ("echo x >> o.txt", None),
    ("echo x | tee o.txt", None),
    ("find . -name '*.txt'", None),
    ("find sub -type f", None),
    ("basename a/b.txt", None),
    ("dirname a/b.txt", None),
    ("seq 3", None),
    ("test -f a.txt && echo y", None),
    ("[ -d sub ] && echo y", None),
    ("date +%Y", None),
    ("mktemp", None),
    ("mktemp -d", None),
    ("cd sub && ls", None),
    ("x=1; echo $x", None),
    ("set -e; echo a", None),
    ("command -v ls", None),
    ("true", None),
    ("export A=1; echo $A", None),
    ("x=$(echo hi); echo $x", None),
    ("n=$(wc -l < a.txt); echo $n", None),
    ("for f in $(ls); do echo $f; done", None),
    ("while read l; do echo $l; done < a.txt", None),
    ("sed -i s/a/b/ a.txt", None),
    ("timeout 5 cat a.txt", None),
    ("echo $(( 1 + 2 ))", None),
    ("cat <<< \"$(cat a.txt)\"", None),
    ("x=$(< a.txt); echo $x", None),
    // Refused: outside the workspace.
    ("cat ../secret.txt", None),
    ("cd ..", None),
    ("echo x > ../o.txt", None),
    ("echo x 2> ../e.txt", None),
    ("ls ..", None),
    ("grep s ../secret.txt", None),
    ("head ../secret.txt", None),
    ("sed -n p ../secret.txt", None),
    ("echo x | tee ../t.txt", None),
    ("mkdir ../d", None),
    ("touch ../t.txt", None),
    ("cat < ../secret.txt", None),
    ("wc -l < ../secret.txt", None),
    ("[ -f ../secret.txt ] && echo y", None),
    ("cut -c1 ../secret.txt", None),
    ("mktemp /tmp/xxxXXXX", None),
    ("mktemp -p /tmp", None),
    ("mktemp ../xXXXX", None),
    ("timeout 5 cat ../secret.txt", None),
    ("x=$(cat ../secret.txt)", None),
    ("x=$(< ../secret.txt)", None),
    ("cat <<< \"$(cat ../secret.txt)\"", None),
    ("for f in $(ls ..); do echo $f; done", None),
    ("y=$(head -n1 ../secret.txt); echo $y", None),
    // Gated: a program, or a utility that declines its arguments.
    ("git status", None),
    ("cp a.txt b.txt", None),
    ("mv a.txt b.txt", None),
    ("rm a.txt", None),
    ("rm -rf sub", None),
    ("xargs echo < a.txt", None),
    ("find . -name '*.txt' -delete", None),
    ("find . -exec cat {} +", None),
    ("find . -type f -newer a.txt -print0", None),
    ("sed 'w w.txt' a.txt", None),
    ("sed 'w ../w.txt' a.txt", None),
    ("sed 'r a.txt' a.txt", None),
    ("sed 's/a/b/w ../w.txt' a.txt", None),
    ("sort -o b.txt a.txt", None),
    ("sort --files0-from=../x", None),
    ("date", None),
    ("tr -c a b < a.txt", None),
    ("cat -A a.txt", None),
    ("timeout 5 git status", None),
    ("env printf hi", None),
    ("X=1 ls", None),
    ("V=$(git describe); echo $V", None),
    ("echo `git describe`", None),
    ("echo \"$(git describe)\" > v.txt", None),
    ("echo ${X:-$(git status)}", None),
    ("for f in $(git ls-files); do echo $f; done", None),
    ("if [ -n \"$(git status)\" ]; then echo y; fi", None),
    ("echo $(echo $(git status))", None),
    ("echo hi > \"$(git rev-parse --show-toplevel)/x\"", None),
    ("echo $(rm -rf sub)", None),
    // Documented over-cautious cases.
    (
        "X=1; echo ${X:-$(git status)}",
        Some("a substitution in a ${x:-...} operand is listed whether or not the run expands it"),
    ),
    (
        "git status; cat ../secret.txt",
        Some("the run stops at the first approval, before the refused read"),
    ),
];

/// The workspace each differential script runs in, made fresh, and a
/// `secret.txt` beside it.
fn diff_fixture(d: &Dirs) {
    let _ = std::fs::remove_dir_all(&d.ws);
    d.write("a.txt", "a\nb\n");
    d.write("sub/c.txt", "c\n");
    std::fs::write(d.root.join("secret.txt"), "s\n").unwrap();
}

#[test]
fn l2_differential_explain_is_never_weaker_than_the_run() {
    let d = Dirs::new("diff");
    assert!(DIFF_SCRIPTS.len() >= 80, "{} scripts", DIFF_SCRIPTS.len());
    let mut weaker = Vec::new();
    let mut undocumented = Vec::new();
    let mut over = 0;
    for (script, why) in DIFF_SCRIPTS {
        diff_fixture(&d);
        let v = explain(&d, script);
        let predicted = decision(&v);
        diff_fixture(&d);
        let (did, code, err) = run_outcome(&d, script);
        if rank(&predicted) < rank(&did) {
            weaker.push(format!(
                "{script}: explain {predicted}, run {did} ({code}): {err}"
            ));
        } else if rank(&predicted) > rank(&did) {
            over += 1;
            if why.is_none() {
                undocumented.push(format!(
                    "{script}: explain {predicted}, run {did} ({code}): {err}"
                ));
            }
        } else {
            assert!(
                why.is_none(),
                "{script}: listed as over-cautious but exact ({predicted})"
            );
        }
    }
    assert!(
        weaker.is_empty(),
        "explain weaker than the run:\n{}",
        weaker.join("\n")
    );
    assert!(
        undocumented.is_empty(),
        "explain stricter than the run, not documented:\n{}",
        undocumented.join("\n")
    );
    eprintln!(
        "{} scripts, {over} documented over-cautious",
        DIFF_SCRIPTS.len()
    );
}

// ── M1: transactions that outlive their run ──────────────────────────────

const CARGO: &str = "[package]\nname = \"demo\"\nversion = \"1.10.0\" # bumped by release\n";

fn tx_dirs(d: &Dirs) -> Vec<String> {
    match std::fs::read_dir(d.ws.join(".ironshell").join("tx")) {
        Ok(rd) => rd
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect(),
        Err(_) => Vec::new(),
    }
}

#[test]
fn m1_an_error_inside_a_transaction_rolls_it_back() {
    let d = Dirs::new("m1");
    d.write("rust/Cargo.toml", CARGO);
    // The tester's txh.ish.
    d.write(
        "txh.ish",
        "tx_begin()\nfile.replace(\"rust/Cargo.toml\", \"version = \\\"1.10.0\\\"\", \"version = \\\"1.11.0\\\"\")\nfile.write(\"nodir/x.txt\", \"x\")\ntx_commit()\n",
    );
    let o = d.run(&["--timeout", "60", "txh.ish"]);
    assert!(!o.status.success());
    let err = stderr(&o);
    assert!(
        err.contains("E_NOT_FOUND") || err.contains("not found"),
        "{err}"
    );
    assert!(err.contains("rolled back"), "{err}");
    assert_eq!(d.read("rust/Cargo.toml"), CARGO);
    assert!(tx_dirs(&d).is_empty(), "{:?}", tx_dirs(&d));
    // Agent mode: the same.
    let o = d.agent(&["txh.ish"]);
    assert!(!o.status.success());
    assert_eq!(d.read("rust/Cargo.toml"), CARGO, "{}", stderr(&o));
    assert!(tx_dirs(&d).is_empty());
    // A run that ends without tx_commit() is not committed either.
    let o = d.run(&["-c", "tx_begin(); file.write(\"new.txt\", \"x\"); 1"]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(!d.ws.join("new.txt").exists());
    // A committed one stands.
    eval(
        &d,
        "tx_begin(); file.write(\"kept.txt\", \"x\"); tx_commit(); 1",
    );
    assert_eq!(d.read("kept.txt"), "x");
}

#[test]
fn m1_a_killed_process_leaves_a_transaction_the_next_one_rolls_back() {
    let d = Dirs::new("m1kill");
    d.write("rust/Cargo.toml", CARGO);
    let mut child = d
        .cmd()
        .args([
            "-c",
            "tx_begin(); file.replace(\"rust/Cargo.toml\", \"1.10.0\", \"1.11.0\"); file.write(\"made.txt\", \"m\"); sleep(60)",
        ])
        .spawn()
        .expect("spawn ish");
    let started = std::time::Instant::now();
    while !d.ws.join("made.txt").exists() && started.elapsed().as_secs() < 60 {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    // Give the record of the second write a moment to land, then kill it.
    std::thread::sleep(std::time::Duration::from_millis(300));
    child.kill().expect("kill the child we started");
    let _ = child.wait();
    assert!(d.read("rust/Cargo.toml").contains("1.11.0"));
    assert_eq!(tx_dirs(&d).len(), 1);
    let status = eval(&d, "tx_status() | to_json");
    let v: serde_json::Value = serde_json::from_str(&status).unwrap();
    assert_eq!(v["active"], false, "{v}");
    assert_eq!(v["stale"][0]["operations"], 2, "{v}");
    assert_eq!(v["stale"][0]["recoverable"], true, "{v}");
    let out = eval(&d, "tx_rollback() | to_json");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["rolled_back"], true, "{v}");
    assert_eq!(v["recovered"].as_array().map(|a| a.len()), Some(1), "{v}");
    assert_eq!(d.read("rust/Cargo.toml"), CARGO);
    assert!(!d.ws.join("made.txt").exists());
    assert!(tx_dirs(&d).is_empty());
    // Nothing is left to recover.
    let o = d.run(&["-c", "tx_rollback()"]);
    assert!(
        stderr(&o).contains("no active transaction"),
        "{}",
        stderr(&o)
    );
}

#[test]
fn m1_a_transaction_directory_left_as_a_crash_leaves_it_is_recovered() {
    let d = Dirs::new("m1crash");
    d.write("a.txt", "changed\n");
    d.write("created.txt", "new\n");
    // What a crashed run leaves: an owner that is gone, a record of each
    // change, and a backup of the file it replaced.
    let tx = d.ws.join(".ironshell").join("tx").join("tx_4000000000_0");
    std::fs::create_dir_all(&tx).unwrap();
    std::fs::write(
        tx.join("owner.json"),
        r#"{"pid":4000000000,"start_time":1,"began":1}"#,
    )
    .unwrap();
    std::fs::write(tx.join("b0"), "original\n").unwrap();
    let rec = |p: &str, backup: Option<&str>, existed: bool| {
        serde_json::json!({
            "original": d.ws.join(p).to_string_lossy(),
            "backup": backup,
            "existed": existed,
            "is_dir": false,
        })
        .to_string()
    };
    std::fs::write(
        tx.join("undo.jsonl"),
        format!(
            "{}\n{}\n",
            rec("a.txt", Some("b0"), true),
            rec("created.txt", None, false)
        ),
    )
    .unwrap();
    let status = eval(&d, "tx_status().stale | len");
    assert_eq!(status, "1");
    eval(&d, "tx_rollback()");
    assert_eq!(d.read("a.txt"), "original\n");
    assert!(!d.ws.join("created.txt").exists());
    assert!(tx_dirs(&d).is_empty());
}

// ── M2: a file the run itself built is bound by path ─────────────────────

fn approval_token(err: &str) -> Option<String> {
    let at = err.find("apv_")?;
    Some(
        err[at..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect(),
    )
}

#[test]
fn m2_a_build_then_checksum_script_converges() {
    let d = Dirs::new("m2");
    // Both programs must be on PATH: tar (every platform) and git.
    let probe = d.run(&["-b", "-c", "command -v tar && command -v git"]);
    if !probe.status.success() {
        eprintln!("skipped: tar or git is not on PATH");
        return;
    }
    d.write("src/a.txt", "a\n");
    // The archive differs each run: the script stamps it first.
    d.write(
        "release.sh",
        "set -e\nmkdir -p out\necho $RANDOM$RANDOM > src/stamp.txt\nrm -f out/src.tar out/SUM\ntar -cf out/src.tar src\ngit hash-object out/src.tar > out/SUM\necho done\n",
    );
    // Each new token is asked once: tar, git hash-object, and the delete of
    // each old output once it exists (rm's token names its target, not the
    // content). Then every run passes, though each builds a new archive;
    // before, git hash-object bound the new archive's content and asked again
    // on every run.
    let mut approve: Vec<String> = Vec::new();
    let mut in_a_row = 0;
    for _ in 0..10 {
        let o = d
            .cmd()
            .env("IRONSHELL_APPROVE", approve.join(","))
            .args([
                "--agent",
                "--workspace",
                &d.ws.to_string_lossy(),
                "--timeout",
                "60",
                "-b",
                "release.sh",
            ])
            .output()
            .unwrap();
        if o.status.success() {
            assert_eq!(stdout(&o), "done");
            in_a_row += 1;
            if in_a_row == 3 {
                break;
            }
            continue;
        }
        in_a_row = 0;
        let err = stderr(&o);
        let token = approval_token(&err).unwrap_or_else(|| panic!("no token: {err}"));
        assert!(
            !approve.contains(&token),
            "the same token asked twice: {err}"
        );
        approve.push(token);
    }
    assert_eq!(in_a_row, 3, "did not converge with {approve:?}");
    assert!(approve.len() <= 4, "{approve:?}");
    // A file the run did not write is still bound by its content: the same
    // command over a file the agent changed in-process needs a new approval.
    let o = d
        .cmd()
        .env("IRONSHELL_APPROVE", approve.join(","))
        .args([
            "--agent",
            "--workspace",
            &d.ws.to_string_lossy(),
            "-b",
            "-c",
            "echo changed > out/src.tar; git hash-object out/src.tar",
        ])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(75), "{}", stderr(&o));
}

// ── M3: a `(` on the next line starts a new statement ────────────────────

#[test]
fn m3_a_parenthesised_line_after_a_bare_stage_is_its_own_statement() {
    let d = Dirs::new("m3");
    assert_eq!(
        eval(&d, "x = [[1],[2]]\nz = x | flatten\n(z + [3])").replace(char::is_whitespace, ""),
        "[1,2,3]"
    );
    // The tester's nl2.ish: line 3 no longer joins line 2, so the reassignment
    // of an immutable `v` on line 2 is the error it always was.
    let o = d.run(&["-c", "v = [5, 6, 7]\nv = v | reverse\n(v | first)"]);
    assert!(
        stderr(&o).contains("immutable") && stderr(&o).contains("line 2"),
        "{}",
        stderr(&o)
    );
    assert_eq!(
        eval(&d, "mut v = [5, 6, 7]\nv = v | reverse\n(v | first)"),
        "7"
    );
    assert_eq!(eval(&d, "v = [5, 6]\nw = v | len\n(w + 1)"), "3");
    // A module member as the last stage too.
    assert_eq!(eval(&d, "a = \"x\" | str.upper\n(a + \"y\")"), "Xy");
    // On one line, or with the line ending in an operator, it is still a call.
    assert_eq!(eval(&d, "[3, 1] | sort_by(fn(x) => x) | first"), "1");
    assert_eq!(eval(&d, "x = 1 +\n(2)\nx"), "3");
    assert_eq!(
        eval(&d, "[1, 2] | map(\n  fn(x) => x * 2\n)").replace(char::is_whitespace, ""),
        "[2,4]"
    );
}

// ── L4 (release tester): a link in a tar has mode 0777, as GNU stores it ──

#[test]
fn l4_a_link_in_a_tar_has_mode_0777() {
    let d = Dirs::new("l4");
    d.write("t/bin/x.txt", "x\n");
    let at = d.ws.join("t").join("binlink");
    #[cfg(unix)]
    let made = std::os::unix::fs::symlink("bin", &at).is_ok();
    #[cfg(windows)]
    let made = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&at)
        .arg(d.ws.join("t").join("bin"))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !made {
        eprintln!("skipped: no link could be made here");
        return;
    }
    eval(&d, r#"tar_create("o.tar", "t")"#);
    let f = std::fs::File::open(d.ws.join("o.tar")).unwrap();
    let mut ar = tar::Archive::new(f);
    let mut seen = false;
    for e in ar.entries().unwrap() {
        let e = e.unwrap();
        if e.header().entry_type() == tar::EntryType::Symlink {
            assert_eq!(e.header().mode().unwrap() & 0o777, 0o777);
            seen = true;
        }
    }
    assert!(seen, "no link entry");
}

// ── M4: project_version and config_edit ──────────────────────────────────

#[test]
fn m4_project_version_reads_pyproject_and_chart_yaml() {
    let d = Dirs::new("m4v");
    d.write(
        "py/pyproject.toml",
        "[project]\nname = \"p\"\nversion = \"1.10.0\"\n",
    );
    d.write(
        "poetry/pyproject.toml",
        "[tool.poetry]\nname = \"p\"\nversion = \"2.0.0\"\n",
    );
    d.write(
        "chart/Chart.yaml",
        "apiVersion: v2\nname: c\nversion: 1.10.0\nappVersion: \"1.16.0\"\n",
    );
    d.write(
        "dyn/pyproject.toml",
        "[project]\nname = \"p\"\ndynamic = [\"version\"]\n",
    );
    let at = |dir: &str, code: &str| -> Output {
        d.cmd()
            .current_dir(d.ws.join(dir))
            .args(["-c", code])
            .output()
            .unwrap()
    };
    assert_eq!(stdout(&at("py", "project_version()")), "1.10.0");
    assert_eq!(stdout(&at("poetry", "project_version()")), "2.0.0");
    assert_eq!(stdout(&at("chart", "project_version()")), "1.10.0");
    let rows = stdout(&at("chart", "project_version({all: true}) | to_json"));
    let v: serde_json::Value = serde_json::from_str(&rows).unwrap();
    assert_eq!(
        v,
        serde_json::json!([
            {"file": "Chart.yaml", "key": "version", "version": "1.10.0"},
            {"file": "Chart.yaml", "key": "appVersion", "version": "1.16.0"},
        ])
    );
    let o = at("dyn", "project_version()");
    assert!(stderr(&o).contains("E_BAD_STATE"), "{}", stderr(&o));
    let o = at(".", "project_version()");
    assert!(stderr(&o).contains("E_NOT_FOUND"), "{}", stderr(&o));
}

#[test]
fn m4_config_edit_changes_one_value_and_keeps_the_rest() {
    let d = Dirs::new("m4e");
    let cargo = "# The crate\n[package]\nname = \"demo\"\nversion = \"1.0.0\" # bump\n\n[dependencies]\nfoo = \"1.0.0\"\nbar = { version = \"1.0.0\" }\n";
    d.write("Cargo.toml", cargo);
    let out = eval(
        &d,
        r#"config_edit("Cargo.toml", "package.version", "1.1.0") | to_json"#,
    );
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["old"], "1.0.0");
    assert_eq!(v["written"], true);
    assert_eq!(
        d.read("Cargo.toml"),
        cargo.replace("version = \"1.0.0\" # bump", "version = \"1.1.0\" # bump")
    );
    // Dry run: the diff, nothing written.
    let out = eval(
        &d,
        r#"config_edit("Cargo.toml", "dependencies.foo", "2.0.0", {dry_run: true}) | to_json"#,
    );
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["written"], false);
    let diff = v["diff"].as_str().unwrap();
    assert!(
        diff.contains("-foo = \"1.0.0\"") && diff.contains("+foo = \"2.0.0\""),
        "{diff}"
    );
    assert!(d.read("Cargo.toml").contains("foo = \"1.0.0\""));
    // YAML: quoting and comments kept; anchors, aliases and block scalars refused.
    let chart = "apiVersion: v2\nversion: 1.10.0 # chart\nappVersion: \"1.10.0\"\n";
    d.write("Chart.yaml", chart);
    eval(&d, r#"config_edit("Chart.yaml", "version", "1.11.0")"#);
    eval(&d, r#"config_edit("Chart.yaml", "appVersion", "1.11.0")"#);
    assert_eq!(d.read("Chart.yaml"), chart.replace("1.10.0", "1.11.0"));
    let values = "base: &b\n  tag: x\nprod:\n  <<: *b\n  note: |\n    text\n";
    d.write("values.yaml", values);
    for key in ["base", "base.tag", "prod.note", "prod.tag"] {
        let o = d.run(&[
            "-c",
            &format!(r#"config_edit("values.yaml", "{key}", "y")"#),
        ]);
        assert!(!o.status.success(), "{key}");
        assert!(
            stderr(&o).contains("E_BAD_STATE") || stderr(&o).contains("E_NOT_FOUND"),
            "{key}: {}",
            stderr(&o)
        );
    }
    assert_eq!(d.read("values.yaml"), values);
    // JSON.
    let pkg = "{\n  \"name\": \"n\",\n  \"version\": \"1.0.0\",\n  \"dependencies\": {\"x\": \"1.0.0\"}\n}\n";
    d.write("package.json", pkg);
    eval(&d, r#"config_edit("package.json", "version", "1.0.1")"#);
    assert_eq!(d.read("package.json"), pkg.replacen("1.0.0", "1.0.1", 1));
    // A missing key, a wrong extension and a bad option.
    for (code, want) in [
        (
            r#"config_edit("Cargo.toml", "package.nope", "1")"#,
            "E_NOT_FOUND",
        ),
        (r#"config_edit("notes.txt", "a", 1)"#, "E_BAD_ARG"),
        (
            r#"config_edit("Cargo.toml", "package.version", "1", {dry: true})"#,
            "E_BAD_ARG",
        ),
        (
            r#"config_edit("Cargo.toml", "package.version", [1])"#,
            "E_BAD_ARG",
        ),
        (
            // Round 88b: one code for every value TOML cannot hold.
            r#"config_edit("Cargo.toml", "package.version", null)"#,
            "E_BAD_ARG",
        ),
        (
            r#""x" | config_edit("Cargo.toml", "package.version", "1")"#,
            "takes no pipeline input",
        ),
    ] {
        let o = d.run(&["-c", code]);
        assert!(stderr(&o).contains(want), "{code}: {}", stderr(&o));
    }
    // A transaction rolls it back.
    let before = d.read("Cargo.toml");
    eval(
        &d,
        r#"tx_begin(); config_edit("Cargo.toml", "package.version", "9.9.9"); tx_rollback(); 1"#,
    );
    assert_eq!(d.read("Cargo.toml"), before);
    // In agent mode it is a journaled write that undo takes back.
    let o = d.agent(&[
        "-c",
        r#"config_edit("Cargo.toml", "package.version", "3.0.0"); undo(1); 1"#,
    ]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(d.read("Cargo.toml"), before);
}
