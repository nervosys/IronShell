//! The installed-curl check of `tool_exec`'s curl option table. It lives here,
//! not in `src/`, because only a test may spawn a program directly.

use std::process::{Command, Stdio};

// ── The installed-curl table check, moved out of `src/` ───────────────────

/// curl's option table in `tool_exec` agrees with the `curl` on PATH: each
/// option both know takes a value in both or in neither. An option takes a
/// value when its help line has an argument after the option name: `<x>`,
/// `[x]`, or a bare word before the description (macOS prints
/// `--preproxy [protocol://]host[:port]`). Skipped without curl.
#[test]
fn curl_table_agrees_with_installed_curl() {
    use ironshell::builtins::{curl_table_long_takes_value, curl_table_short_takes_value};
    let Ok(out) = Command::new("curl")
        .args(["--help", "all"])
        .stdin(Stdio::null())
        .output()
    else {
        eprintln!("skipped: no curl on PATH");
        return;
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut checked = 0usize;
    for line in text.lines() {
        let trimmed = line.trim_start();
        let (short, rest) = match trimmed.split_once(' ') {
            Some((w, r)) if w.len() == 3 && w.starts_with('-') && w.ends_with(',') => {
                (w.chars().nth(1), r.trim_start())
            }
            _ => (None, trimmed),
        };
        let Some(after) = rest.strip_prefix("--") else {
            continue;
        };
        let name_end = after.find(char::is_whitespace).unwrap_or(after.len());
        let long = &after[..name_end];
        let tail = &after[name_end..];
        // The argument, if any, comes before the description's column (two
        // or more spaces) and is not a capitalised word of the description.
        let arg_part = if tail.starts_with("  ") {
            ""
        } else {
            let t = tail.trim_start();
            t.split("  ").next().unwrap_or(t)
        };
        let first = arg_part.split_whitespace().next().unwrap_or("");
        let takes = first.starts_with('<')
            || first.starts_with('[')
            || (!first.is_empty() && !first.starts_with(|c: char| c.is_ascii_uppercase()));
        if let Some(t) = curl_table_long_takes_value(long) {
            assert_eq!(t, takes, "--{long}: {line}");
            checked += 1;
        }
        if let Some(c) = short {
            if let Some(t) = curl_table_short_takes_value(c) {
                assert_eq!(t, takes, "-{c}: {line}");
            }
        }
    }
    if out.status.success() && !text.trim().is_empty() {
        assert!(checked > 100, "parsed only {checked} options:\n{text}");
    }
}
