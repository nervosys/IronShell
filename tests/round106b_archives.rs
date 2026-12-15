//! Round 106b: archives, transactions and secret-entry lows.
//!
//! - D-M3 / D-L3: `tar_list` reads `ar` (GNU with a long-name table, BSD) and
//!   cpio (`newc`, `crc`, `odc`) through the member reader `tar_extract` uses,
//!   with the same names, sizes and kinds; a file that is no archive it reads
//!   is E_BAD_ARG naming what it is, not a tar header error.
//! - D-M4: one link rule for tar, zip, ar and cpio: a link that would leave the
//!   destination, or that a later entry goes through, is refused before
//!   anything is written; any other link is made only by `tar_extract` of a
//!   plain or gzip tar in human mode, and is otherwise skipped with a note
//!   naming it (it refused the whole archive in agent mode).
//! - S-L2: a stale transaction whose change was recorded without a backup (it
//!   held a secret) is `recoverable: false` with a reason, and `tx_rollback`
//!   rolls back the rest and names it instead of failing with E_IO.
//! - S-L5: a `file://` URL or a `%2f` separator in a path argument is E_BAD_ARG
//!   naming the path to write, and `--explain` agrees.
//! - Info: `env("IRONSHELL_APPROVE")` is hidden from an agent.
//! - S-L3: a registered non-ASCII secret is scrubbed in the form a child's code
//!   page leaves it in (Windows).

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

struct Dirs {
    root: PathBuf,
    ws: PathBuf,
    session: PathBuf,
}

impl Dirs {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!("ish-r106b-{tag}-{}", uuid::Uuid::new_v4()));
        let ws = root.join("ws");
        let session = root.join("session");
        for d in [&ws, &session, &root.join("outside")] {
            std::fs::create_dir_all(d).unwrap();
        }
        Self { root, ws, session }
    }

    fn cmd(&self, agent: bool, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ish"));
        cmd.args(["--timeout", "60"])
            .args(args)
            .current_dir(&self.ws)
            .env("IRONSHELL_SESSION_DIR", &self.session)
            .env("NO_COLOR", "1")
            .env_remove("IRONSHELL_POLICY")
            .env_remove("IRONSHELL_SECRETS")
            .env_remove("IRONSHELL_REDACT")
            .env_remove("IRONSHELL_APPROVE")
            .env_remove("IRONSHELL_APPROVE_ALL")
            .env_remove("IRONSHELL_TIMEOUT")
            .env_remove("IRONSHELL_DETERMINISTIC")
            .env_remove("IRONSHELL_HANDLE_BYTES")
            .stdin(Stdio::null());
        if agent {
            cmd.env("IRONSHELL_MODE", "agent")
                .env("IRONSHELL_WORKSPACE", &self.ws);
        } else {
            cmd.env_remove("IRONSHELL_MODE")
                .env_remove("IRONSHELL_WORKSPACE");
        }
        cmd
    }

    fn run(&self, agent: bool, code: &str) -> Output {
        self.cmd(agent, &["--deterministic", "-c", code])
            .output()
            .expect("run ish")
    }

    /// The JSON value a run printed, or a panic naming what it said.
    fn json(&self, agent: bool, code: &str) -> serde_json::Value {
        let out = self.run(agent, code);
        assert!(out.status.success(), "{code}: {}", combined(&out));
        let text = String::from_utf8_lossy(&out.stdout);
        let last = text.lines().last().unwrap_or("");
        serde_json::from_str(last).unwrap_or_else(|e| panic!("{code}: {e}: {}", combined(&out)))
    }

    fn explain(&self, code: &str) -> String {
        let ws = self.ws.to_string_lossy().into_owned();
        let out = self
            .cmd(
                false,
                &[
                    "--agent",
                    "--workspace",
                    ws.as_str(),
                    "--deterministic",
                    "--explain",
                    "-c",
                    code,
                ],
            )
            .output()
            .expect("run ish --explain");
        let v: serde_json::Value = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|e| panic!("{code}: explain JSON ({e}): {}", combined(&out)));
        v["decision"].as_str().unwrap_or("?").to_string()
    }

    fn write(&self, rel: &str, bytes: &[u8]) {
        let p = self.ws.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(p, bytes).unwrap();
    }
}

impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn combined(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// The error code of a failed `--deterministic` run (stderr JSON).
fn error_code(out: &Output) -> String {
    let err = String::from_utf8_lossy(&out.stderr);
    err.lines()
        .rev()
        .find_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .and_then(|v| v["error"]["code"].as_str().map(str::to_string))
        .unwrap_or_else(|| format!("no code: {}", combined(out)))
}

// ── archive writers ──────────────────────────────────────────────────────────

/// A member of a test archive: name, content, and a symlink target.
struct M<'a> {
    name: &'a str,
    data: &'a [u8],
    link: Option<&'a str>,
    dir: bool,
}

fn file<'a>(name: &'a str, data: &'a [u8]) -> M<'a> {
    M {
        name,
        data,
        link: None,
        dir: false,
    }
}

fn link<'a>(name: &'a str, target: &'a str) -> M<'a> {
    M {
        name,
        data: b"",
        link: Some(target),
        dir: false,
    }
}

fn dir(name: &str) -> M<'_> {
    M {
        name,
        data: b"",
        link: None,
        dir: true,
    }
}

fn mode_of(m: &M) -> u32 {
    if m.dir {
        0o040755
    } else if m.link.is_some() {
        0o120777
    } else {
        0o100644
    }
}

fn body_of<'a>(m: &'a M) -> &'a [u8] {
    m.link.map(str::as_bytes).unwrap_or(m.data)
}

#[derive(Clone, Copy)]
enum Cpio {
    Newc,
    Crc,
    Odc,
}

fn cpio(kind: Cpio, members: &[M]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut put = |name: &str, mode: u32, body: &[u8]| {
        let namesize = name.len() + 1;
        match kind {
            Cpio::Newc | Cpio::Crc => {
                let check: u32 = if matches!(kind, Cpio::Crc) {
                    body.iter().map(|&b| u32::from(b)).sum()
                } else {
                    0
                };
                let magic = if matches!(kind, Cpio::Crc) {
                    "070702"
                } else {
                    "070701"
                };
                let fields = [
                    1,
                    mode,
                    0,
                    0,
                    1,
                    0,
                    body.len() as u32,
                    0,
                    0,
                    0,
                    0,
                    namesize as u32,
                    check,
                ];
                out.extend_from_slice(magic.as_bytes());
                for f in fields {
                    out.extend_from_slice(format!("{f:08x}").as_bytes());
                }
                out.extend_from_slice(name.as_bytes());
                out.push(0);
                while out.len() % 4 != 0 {
                    out.push(0);
                }
                out.extend_from_slice(body);
                while out.len() % 4 != 0 {
                    out.push(0);
                }
            }
            Cpio::Odc => {
                out.extend_from_slice(
                    format!(
                        "070707{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:011o}{:06o}{:011o}",
                        0,
                        1,
                        mode,
                        0,
                        0,
                        1,
                        0,
                        0,
                        namesize,
                        body.len()
                    )
                    .as_bytes(),
                );
                out.extend_from_slice(name.as_bytes());
                out.push(0);
                out.extend_from_slice(body);
            }
        }
    };
    for m in members {
        put(m.name, mode_of(m), body_of(m));
    }
    put("TRAILER!!!", 0, b"");
    out
}

/// An `ar` archive: GNU (names ending `/`, long names in a `//` table) or BSD
/// (`#1/N`, the name at the start of the data).
fn ar(gnu: bool, members: &[M]) -> Vec<u8> {
    let mut out = b"!<arch>\n".to_vec();
    let header = |out: &mut Vec<u8>, name: &str, size: usize| {
        out.extend_from_slice(
            format!(
                "{name:<16}{:<12}{:<6}{:<6}{:<8}{size:<10}`\n",
                0, 0, 0, "100644"
            )
            .as_bytes(),
        );
    };
    let mut table = Vec::new();
    let mut offsets = Vec::new();
    if gnu {
        for m in members {
            if m.name.len() > 15 {
                offsets.push(Some(table.len()));
                table.extend_from_slice(format!("{}/\n", m.name).as_bytes());
            } else {
                offsets.push(None);
            }
        }
        if !table.is_empty() {
            header(&mut out, "//", table.len());
            out.extend_from_slice(&table);
            if table.len() % 2 == 1 {
                out.push(b'\n');
            }
        }
    }
    for (i, m) in members.iter().enumerate() {
        let start = out.len();
        if gnu {
            match offsets[i] {
                Some(off) => header(&mut out, &format!("/{off}"), m.data.len()),
                None => header(&mut out, &format!("{}/", m.name), m.data.len()),
            }
            out.extend_from_slice(m.data);
        } else {
            header(
                &mut out,
                &format!("#1/{}", m.name.len()),
                m.name.len() + m.data.len(),
            );
            out.extend_from_slice(m.name.as_bytes());
            out.extend_from_slice(m.data);
        }
        if (out.len() - start) % 2 == 1 {
            out.push(b'\n');
        }
    }
    out
}

fn tar_with(members: &[M]) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    for m in members {
        let mut h = tar::Header::new_gnu();
        h.set_path(m.name).unwrap();
        h.set_mtime(0);
        if let Some(t) = m.link {
            h.set_entry_type(tar::EntryType::Symlink);
            h.set_link_name(t).unwrap();
            h.set_size(0);
            h.set_mode(0o777);
            h.set_cksum();
            b.append(&h, std::io::empty()).unwrap();
        } else if m.dir {
            h.set_entry_type(tar::EntryType::Directory);
            h.set_size(0);
            h.set_mode(0o755);
            h.set_cksum();
            b.append(&h, std::io::empty()).unwrap();
        } else {
            h.set_size(m.data.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            b.append(&h, m.data).unwrap();
        }
    }
    b.into_inner().unwrap()
}

fn zip_with(members: &[M]) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let opts =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    for m in members {
        if let Some(t) = m.link {
            w.add_symlink(m.name, t, opts).unwrap();
        } else if m.dir {
            w.add_directory(m.name, opts).unwrap();
        } else {
            w.start_file(m.name, opts).unwrap();
            w.write_all(m.data).unwrap();
        }
    }
    w.finish().unwrap().into_inner()
}

/// `tar_list` rows as `path:kind:size`, in order.
fn listed(d: &Dirs, archive: &str) -> Vec<String> {
    let v = d.json(false, &format!("tar_list(\"{archive}\")"));
    v.as_array()
        .unwrap_or_else(|| panic!("{archive}: {v}"))
        .iter()
        .map(|r| {
            format!(
                "{}:{}:{}",
                r["path"].as_str().unwrap(),
                r["kind"].as_str().unwrap(),
                r["size"]
            )
        })
        .collect()
}

// ── D-M3 / D-L3 ──────────────────────────────────────────────────────────────

#[test]
fn tar_list_reads_ar_and_cpio_with_the_members_tar_extract_writes() {
    let d = Dirs::new("list");
    let long = "a-member-with-a-long-name.txt";
    let flat = [file("a.txt", b"hi\n"), file(long, b"long name\n")];
    d.write("gnu.a", &ar(true, &flat));
    d.write("bsd.a", &ar(false, &flat));
    let want_ar = vec!["a.txt:file:3".to_string(), format!("{long}:file:10")];
    for archive in ["gnu.a", "bsd.a"] {
        assert_eq!(listed(&d, archive), want_ar, "{archive}");
        // The same members, written where the listing says.
        let out = d.run(
            false,
            &format!("tar_extract(\"{archive}\", \"x_{archive}\")"),
        );
        assert!(out.status.success(), "{archive}: {}", combined(&out));
        let x = d.ws.join(format!("x_{archive}"));
        assert_eq!(std::fs::read(x.join("a.txt")).unwrap(), b"hi\n");
        assert_eq!(std::fs::read(x.join(long)).unwrap(), b"long name\n");
    }
    let tree = [
        dir("."),
        dir("./sub"),
        file("./sub/b.txt", b"bee\n"),
        file("./a.txt", b"hi\n"),
        link("./l", "a.txt"),
    ];
    let want_cpio = vec![
        "sub:dir:0".to_string(),
        "sub/b.txt:file:4".to_string(),
        "a.txt:file:3".to_string(),
        "l:link:0".to_string(),
    ];
    for (name, kind) in [
        ("n.cpio", Cpio::Newc),
        ("c.cpio", Cpio::Crc),
        ("o.cpio", Cpio::Odc),
    ] {
        d.write(name, &cpio(kind, &tree));
        assert_eq!(listed(&d, name), want_cpio, "{name}");
        // A link row names its target.
        let v = d.json(
            false,
            &format!("tar_list(\"{name}\") | where(.kind == \"link\")"),
        );
        assert_eq!(v[0]["target"], "a.txt", "{name}: {v}");
        let out = d.run(false, &format!("tar_extract(\"{name}\", \"x_{name}\")"));
        assert!(out.status.success(), "{name}: {}", combined(&out));
        let x = d.ws.join(format!("x_{name}"));
        assert_eq!(std::fs::read(x.join("sub/b.txt")).unwrap(), b"bee\n");
        assert_eq!(std::fs::read(x.join("a.txt")).unwrap(), b"hi\n");
    }
    // A gzip tar is found by its bytes, whatever its name says.
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(&tar_with(&[file("t.txt", b"tee")])).unwrap();
    d.write("plain-name.bin", &gz.finish().unwrap());
    assert_eq!(listed(&d, "plain-name.bin"), vec!["t.txt:file:3"]);
}

#[test]
fn a_file_that_is_no_archive_is_named_as_such() {
    let d = Dirs::new("notarc");
    d.write(
        "notes.txt",
        "hello, this is text and not an archive\n"
            .repeat(20)
            .as_bytes(),
    );
    d.write("x.7z", b"7z\xbc\xaf\x27\x1c\x00\x04rest-of-a-7z-header");
    for (archive, what) in [
        ("notes.txt", "not a tar, ar or cpio archive"),
        ("x.7z", "a 7z archive"),
    ] {
        for call in [
            format!("tar_list(\"{archive}\")"),
            format!("tar_extract(\"{archive}\", \"o\")"),
        ] {
            for agent in [false, true] {
                let out = d.run(agent, &call);
                let text = combined(&out);
                assert!(!out.status.success(), "{call}: {text}");
                assert_eq!(error_code(&out), "E_BAD_ARG", "{call}: {text}");
                assert!(text.contains(what), "{call}: {text}");
                assert!(
                    !text.contains("checksum") && !text.contains("numeric field"),
                    "{call}: {text}"
                );
            }
        }
    }
    assert!(!d.ws.join("o").exists());
}

// ── D-M4 ─────────────────────────────────────────────────────────────────────

#[test]
fn a_link_inside_the_tree_is_skipped_with_a_note_in_agent_mode_for_every_format() {
    let d = Dirs::new("links");
    let members = [file("a.txt", b"a\n"), link("l", "a.txt")];
    d.write("c.cpio", &cpio(Cpio::Newc, &members));
    d.write("t.tar", &tar_with(&members));
    d.write("z.zip", &zip_with(&members));
    for (archive, call) in [
        ("c.cpio", "tar_extract"),
        ("t.tar", "tar_extract"),
        ("z.zip", "zip_extract"),
    ] {
        let dest = format!("x_{archive}");
        let out = d.run(true, &format!("{call}(\"{archive}\", \"{dest}\")"));
        let text = combined(&out);
        assert!(out.status.success(), "{archive}: {text}");
        let x = d.ws.join(&dest);
        assert_eq!(std::fs::read(x.join("a.txt")).unwrap(), b"a\n", "{archive}");
        assert!(
            std::fs::symlink_metadata(x.join("l")).is_err(),
            "{archive}: link made"
        );
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("not created") && err.contains("`l`"),
            "{archive}: {err}"
        );
        assert_eq!(
            d.explain(&format!("{call}(\"{archive}\", \"{dest}2\")")),
            "allow",
            "{archive}"
        );
    }
    // A zip's link is skipped in human mode too, and the archive tests clean.
    let out = d.run(false, "zip_extract(\"z.zip\", \"hz\")");
    assert!(out.status.success(), "{}", combined(&out));
    assert!(d.ws.join("hz/a.txt").is_file());
    assert_eq!(
        d.json(false, "archive_test(\"z.zip\")"),
        serde_json::json!(true)
    );
}

#[test]
fn a_link_out_of_the_destination_or_a_chain_through_a_link_is_refused() {
    let d = Dirs::new("escape");
    let escape = [file("a.txt", b"a\n"), link("up", "../../outside/x")];
    let chain = [
        file("a.txt", b"a\n"),
        link("l", "sub"),
        file("l/pwn.txt", b"p"),
    ];
    d.write("e.cpio", &cpio(Cpio::Newc, &escape));
    d.write("e.tar", &tar_with(&escape));
    d.write("e.zip", &zip_with(&escape));
    d.write("ch.cpio", &cpio(Cpio::Newc, &chain));
    d.write("ch.tar", &tar_with(&chain));
    d.write("ch.zip", &zip_with(&chain));
    for archive in ["e.cpio", "e.tar", "e.zip", "ch.cpio", "ch.tar", "ch.zip"] {
        let call = if archive.ends_with(".zip") {
            "zip_extract"
        } else {
            "tar_extract"
        };
        for agent in [true, false] {
            let dest = format!("x_{archive}_{agent}");
            let out = d.run(agent, &format!("{call}(\"{archive}\", \"{dest}\")"));
            let text = combined(&out);
            assert!(!out.status.success(), "{archive} agent={agent}: {text}");
            assert_eq!(
                error_code(&out),
                "E_POLICY_DENY",
                "{archive} agent={agent}: {text}"
            );
            assert!(
                !d.ws.join(&dest).join("a.txt").exists(),
                "{archive}: written"
            );
        }
        assert_eq!(
            d.explain(&format!("{call}(\"{archive}\", \"y\")")),
            "deny",
            "{archive}"
        );
    }
    assert!(!d.root.join("outside/x").exists());
    assert_eq!(
        d.json(false, "archive_test(\"ch.zip\")"),
        serde_json::json!(false)
    );
    assert_eq!(
        d.json(false, "archive_test(\"e.zip\")"),
        serde_json::json!(false)
    );
}

// ── S-L2 ─────────────────────────────────────────────────────────────────────

#[test]
fn a_stale_transaction_with_a_withheld_backup_says_what_it_cannot_restore() {
    let d = Dirs::new("tx");
    d.write("a.txt", b"changed\n");
    d.write("secret.txt", b"changed too\n");
    let tx = d.ws.join(".ironshell").join("tx").join("tx_4000000001_0");
    std::fs::create_dir_all(&tx).unwrap();
    std::fs::write(
        tx.join("owner.json"),
        r#"{"pid":4000000001,"start_time":1,"began":1}"#,
    )
    .unwrap();
    std::fs::write(tx.join("b0"), "original\n").unwrap();
    let path = |p: &str| d.ws.join(p).to_string_lossy().into_owned();
    let lines = [
        serde_json::json!({"original": path("a.txt"), "backup": "b0", "existed": true, "is_dir": false}),
        serde_json::json!({"original": path("secret.txt"), "backup": null, "existed": true, "is_dir": false,
            "withheld": "the file's earlier contents held a secret entered privately"}),
        serde_json::json!({"original": "", "backup": null, "existed": true, "is_dir": false,
            "withheld": "the path held a secret entered privately"}),
    ];
    std::fs::write(
        tx.join("undo.jsonl"),
        lines.iter().map(|l| format!("{l}\n")).collect::<String>(),
    )
    .unwrap();
    let status = d.json(false, "tx_status().stale");
    let row = &status[0];
    assert_eq!(row["recoverable"], false, "{status}");
    let why = row["not_restorable"].as_array().unwrap();
    assert_eq!(why.len(), 2, "{status}");
    assert!(why[0].as_str().unwrap().contains("secret.txt"), "{status}");
    let done = d.json(false, "tx_rollback()");
    assert_eq!(done["rolled_back"], true, "{done}");
    assert_eq!(done["restored"], 1, "{done}");
    assert_eq!(
        done["not_restored"].as_array().map(Vec::len),
        Some(2),
        "{done}"
    );
    assert_eq!(
        std::fs::read_to_string(d.ws.join("a.txt")).unwrap(),
        "original\n"
    );
    assert_eq!(
        std::fs::read_to_string(d.ws.join("secret.txt")).unwrap(),
        "changed too\n"
    );
    // Nothing left that a later rollback could do.
    assert!(!tx.exists());
}

// ── S-L5 ─────────────────────────────────────────────────────────────────────

#[test]
fn a_file_url_or_an_escaped_separator_is_not_taken_as_a_name() {
    let d = Dirs::new("spell");
    let ws = d.ws.to_string_lossy().replace('\\', "/");
    let url = if ws.starts_with('/') {
        format!("file://{ws}/made")
    } else {
        format!("file:///{ws}/made")
    };
    for call in [
        format!("mkdir(\"{url}\")"),
        "file.write(\"..%2foutside/x.txt\", \"x\")".to_string(),
        "file.write(\"sub%5Cx.txt\", \"x\")".to_string(),
        "cat(\"a%2Fb.txt\")".to_string(),
    ] {
        for agent in [true, false] {
            let out = d.run(agent, &call);
            let text = combined(&out);
            assert!(!out.status.success(), "{call}: {text}");
            assert_eq!(error_code(&out), "E_BAD_ARG", "{call}: {text}");
            assert!(text.contains("write the path itself"), "{call}: {text}");
        }
        assert_eq!(d.explain(&call), "deny", "{call}");
    }
    // Nothing was made under a literal name.
    let names: Vec<String> = std::fs::read_dir(&d.ws)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n != ".ironshell")
        .collect();
    assert!(names.is_empty(), "{names:?}");
    // A file that really has the escape in its name is read as it is.
    d.write("saved%2Fpage.html", b"page");
    let out = d.run(true, "cat(\"saved%2Fpage.html\")");
    assert!(out.status.success(), "{}", combined(&out));
    assert!(String::from_utf8_lossy(&out.stdout).contains("page"));
}

// ── IRONSHELL_APPROVE ───────────────────────────────────────────────────────

#[test]
fn the_approval_list_is_hidden_from_an_agent() {
    let d = Dirs::new("approve");
    let token = "apv_0123456789abcdef";
    for code in [
        "env(\"IRONSHELL_APPROVE\")",
        "env_var(\"ironshell_approve\")",
        "env_vars().IRONSHELL_APPROVE",
        "sys_env_all().IRONSHELL_APPROVE",
    ] {
        let out = d
            .cmd(true, &["-c", code])
            .env("IRONSHELL_APPROVE", token)
            .output()
            .unwrap();
        let text = combined(&out);
        assert!(!text.contains(token), "{code}: {text}");
        // A lower-case name names the variable only where names ignore case.
        if code.contains("ironshell_approve") && !cfg!(windows) {
            continue;
        }
        let out = d
            .cmd(false, &["-c", code])
            .env("IRONSHELL_APPROVE", token)
            .output()
            .unwrap();
        assert!(
            combined(&out).contains(token),
            "{code}: human mode reads it"
        );
    }
}

// ── S-L3 ─────────────────────────────────────────────────────────────────────

/// A non-ASCII secret that a child wrote in a single-byte code page reaches
/// the shell as text with U+FFFD in place of each non-ASCII byte; that reading
/// is scrubbed as the secret is. Windows only: elsewhere a child's text is
/// UTF-8 (and the form is not registered).
#[cfg(windows)]
#[test]
fn a_secret_mangled_by_a_child_code_page_is_scrubbed() {
    let secret = "pässwörd-Zk3p9";
    assert!(ironshell::secret_input::register(secret));
    // One byte per non-ASCII character, read as UTF-8 by `from_utf8_lossy`.
    let mangled: Vec<u8> = secret
        .chars()
        .map(|c| if c.is_ascii() { c as u8 } else { 0xe4 })
        .collect();
    let text = format!(
        "error: cannot open {}: no such file",
        String::from_utf8_lossy(&mangled)
    );
    let shown = ironshell::secret_input::scrub_text(&text).into_owned();
    ironshell::secret_input::forget(secret);
    assert!(!shown.contains("ssw"), "{shown}");
    assert!(shown.contains("[REDACTED]"), "{shown}");
    // A reading that kept almost nothing of the secret is not a form: plain
    // question marks are left alone.
    assert!(ironshell::secret_input::register("кошка-секрет"));
    let plain = "what? who?? why????? ok";
    let shown = ironshell::secret_input::scrub_text(plain).into_owned();
    ironshell::secret_input::forget("кошка-секрет");
    assert_eq!(shown, plain);
}

#[allow(dead_code)]
fn exists(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok()
}
