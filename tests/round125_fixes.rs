//! Round 125: the known limit round 124 left.
//!
//! `cat` with standard input among files (`cat - f`, and `cat /dev/zero f`,
//! whose device is given on the pipe) in a pipeline whose stages run at the
//! same time was run as a filter that passes on complete lines, so an input
//! with no newline (`/dev/zero`) or an endless one (`yes`) grew to a quarter
//! of the memory budget and ended with E_BUDGET_EXCEEDED, where bash's
//! `head -c 3` has its three bytes. Each operand now takes its turn, a file
//! read whole and standard input passed on as it comes, as GNU cat does.

use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

struct Dirs {
    root: PathBuf,
    ws: PathBuf,
    session: PathBuf,
}

impl Dirs {
    fn new(tag: &str) -> Self {
        let id = uuid::Uuid::new_v4();
        let root = std::env::temp_dir().join(format!("ish-r125-{tag}-{id}"));
        let ws = root.join("ws");
        let session = root.join("session");
        for d in [&ws, &session] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(ws.join("f"), "x\n").unwrap();
        std::fs::write(ws.join("g"), "1\n2\n3\n").unwrap();
        Self { root, ws, session }
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_ish"))
            .args(["--timeout", "60"])
            .args(args)
            .current_dir(&self.ws)
            .env("IRONSHELL_SESSION_DIR", &self.session)
            .env("IRONSHELL_MEMORY_LIMIT_MB", "1024")
            .env("NO_COLOR", "1")
            .env_remove("IRONSHELL_MODE")
            .env_remove("IRONSHELL_WORKSPACE")
            .env_remove("IRONSHELL_TIMEOUT")
            .env_remove("IRONSHELL_DETERMINISTIC")
            .env_remove("IRONSHELL_ALLOW_SH")
            .stdin(Stdio::null())
            .output()
            .expect("run ish")
    }

    fn sh(&self, script: &str) -> (Option<i32>, String, String) {
        let out = self.run(&["-b", "-c", script]);
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }
}

impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// Each case and what bash 5.2 with GNU tools prints for it (its stdout;
/// each must exit 0).
#[test]
fn r125_posix_cat_of_stdin_among_files_streams() {
    let d = Dirs::new("cat");
    let cases: &[(&str, &str)] = &[
        ("cat /dev/zero f | head -c 3 | env wc -c", "3\n"),
        ("cat - f < /dev/zero | head -c 3 | env wc -c", "3\n"),
        ("cat f /dev/zero | head -c 3 | env wc -c", "3\n"),
        ("cat f /dev/urandom | head -c 2 | env wc -c", "2\n"),
        (
            "set -o pipefail; cat /dev/zero f | head -c 3 | env wc -c; echo st=$?",
            "3\nst=141\n",
        ),
        ("yes | cat - f | head -2 | env cat", "y\ny\n"),
        ("seq 1 200000 | cat - f | head -2 | env cat", "1\n2\n"),
        ("seq 1 200000 | cat - f | tail -1", "x\n"),
        ("yes | head -c 100000 | cat - f | env wc -c", "100002\n"),
        ("printf 'a\\nb\\n' | cat - f | env cat", "a\nb\nx\n"),
        ("printf 'a\\nb\\n' | cat f - | env cat", "x\na\nb\n"),
        ("cat f - f < f | env cat", "x\nx\nx\n"),
        ("cat - - < f | env cat", "x\n"),
        (
            "cat f nosuch - f < f 2>&1 | env cat",
            "x\ncat: nosuch: No such file or directory\nx\nx\n",
        ),
        (
            "printf 'a\\nb\\n' | { read x; cat - f; } | env cat",
            "b\nx\n",
        ),
        ("{ cat - f; cat; } < g | env cat", "1\n2\n3\nx\n"),
        (
            "while read l; do echo \"<$l>\"; cat - f; done < g",
            "<1>\n2\n3\nx\n",
        ),
    ];
    let mut bad = Vec::new();
    for (script, want) in cases {
        let (code, out, err) = d.sh(script);
        // BSD `wc` (macOS) pads its count, GNU's does not: the leading
        // blanks of a line are not compared.
        let out: String = out
            .split_inclusive('\n')
            .map(|l| l.trim_start_matches(' '))
            .collect();
        if out != *want || code != Some(0) {
            bad.push(format!(
                "{script}\n  want {want:?}\n  got {out:?} status {code:?} stderr {err:?}"
            ));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// The bytes themselves: `head` takes the device's NULs, then the file.
#[test]
fn r125_posix_cat_of_a_device_and_a_file_gives_its_bytes() {
    let d = Dirs::new("bytes");
    let out = d.run(&["-b", "-c", "cat /dev/zero f | head -c 3 | env cat"]);
    assert_eq!(
        out.stdout,
        b"\0\0\0",
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = d.run(&["-b", "-c", "cat f /dev/zero | head -c 3 | env cat"]);
    assert_eq!(
        out.stdout,
        b"x\n\0",
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A stage that reads all of an endless input is still refused, and a
/// planner run (only in-process stages) is not taken for the file's text.
#[test]
fn r125_posix_cat_endless_without_a_reader_is_still_refused() {
    let d = Dirs::new("refuse");
    for script in ["cat /dev/zero f | wc -c", "yes | cat - f | grep -m1 x"] {
        let (code, out, err) = d.sh(script);
        assert_eq!(code, Some(1), "{script}: {out:?} {err:?}");
        assert_eq!(out, "", "{script}");
        assert!(err.contains("endless input"), "{script}: {err:?}");
    }
}
