//! Round 121: a test pass over the round 120 fixes, and what it found.
//!
//! 1. `ish -b`: `read -n N` ended at a newline whatever `-d` named, so
//!    `read -r -d , -n 5 x` of `ab,cd` was `ab,cd`, a newline cut a `-d ,`
//!    read short, `-d ''` read past the NUL, and a read that came to the end
//!    of its input before the delimiter had status 0 when a newline came
//!    last (bash: 1). The delimiter of `-d` now ends the read, as in bash.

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
        let root = std::env::temp_dir().join(format!("ish-r121-{tag}-{id}"));
        let ws = root.join("ws");
        let session = root.join("session");
        for d in [&ws, &session] {
            std::fs::create_dir_all(d).unwrap();
        }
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

#[test]
fn r121_posix_read_n_ends_at_the_delimiter_of_d() {
    let d = Dirs::new("readnd");
    for (script, want) in [
        (
            r#"printf 'ab,cd' | { read -r -d , -n 5 x; echo "[$x]"; read -r y; echo "[$y]"; }"#,
            "[ab]\n[cd]\n",
        ),
        (
            r#"printf 'a\nb,c' | { read -r -d , -n 5 x; printf '[%s]\n' "$x"; }"#,
            "[a\nb]\n",
        ),
        (
            r#"printf 'ab\0cd' | { read -r -d '' -n 5 x; echo "[$x]"; read -r y; echo "[$y]"; }"#,
            "[ab]\n[cd]\n",
        ),
        (
            r#"printf 'a,b' | { read -r -d , -n 1 x; echo "[$x]"; read -r -d , -n 1 y; echo "[$y]"; read -r -d , -n 1 z; echo "[$z] $?"; }"#,
            "[a]\n[]\n[b] 0\n",
        ),
        (
            r#"printf 'abc\n' | { read -r -d x -n 9 v; printf '[%s] %s\n' "$v" $?; }"#,
            "[abc] 1\n",
        ),
        (
            r#"printf 'x;y;z' | { while read -r -d ';' -n 4 f; do echo "<$f>"; done; echo "<$f>"; }"#,
            "<x>\n<y>\n<z>\n",
        ),
        (
            r#"printf 'a\303,b' | { read -r -d , -n 3 x; printf '%q\n' "$x"; read -r y; echo "[$y]"; }"#,
            "$'a\\303'\n[b]\n",
        ),
        (
            r#"printf 'abc' > f; { read -r -d c -n 5 x; echo "[$x] $?"; } < f"#,
            "[ab] 0\n",
        ),
    ] {
        let (code, out, err) = d.sh(script);
        assert_eq!((code, out.as_str()), (Some(0), want), "{script}: {err}");
    }
}
