//! Run the worked examples of `glab_issue` and `glab_mr` with the real GitLab CLI
//! against a REST endpoint on loopback.
//!
//! `glab` is pointed at the host `127.0.0.1:PORT` (`GITLAB_HOST`), with a config
//! that sets that host's `api_protocol` to http, so every request goes to the
//! listener and nothing leaves the machine. The listener checks each request: an
//! example that omits the subcommand or the flags must send glab's defaults (open
//! items, 30 a page), and one that supplies them must send them.
//!
//! Neither the config nor the environment turns glab's usage telemetry off: the
//! builtins do that themselves, and a usage-telemetry post fails the test.
//!
//! The examples run in a fresh Git clone whose `origin` names
//! `127.0.0.1:PORT/octo/example`, which is how `glab` finds the project when no
//! `--repo` is given. When `glab` is not on PATH the test says so and passes.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use iron_shell::signature::signature_of;
use serde_json::{json, Value as Json};

const DEADLINE: Duration = Duration::from_secs(60);
const TOKEN: &str = "example-token";
const PROJECT: &str = "/api/v4/projects/octo%2Fexample";

fn glab_present() -> bool {
    Command::new("glab")
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

struct Fixture(PathBuf);

impl Fixture {
    fn new(name: &str, host: &str) -> Self {
        let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("forge-{name}-{}", uuid::Uuid::new_v4()));
        let clone = root.join("example");
        std::fs::create_dir_all(&clone).unwrap();
        std::fs::create_dir_all(root.join("glab-config")).unwrap();
        std::fs::write(
            root.join("glab-config").join("config.yml"),
            format!(
                "check_update: false\nhosts:\n  {host}:\n    token: {TOKEN}\n    \
                 api_host: {host}\n    api_protocol: http\n    git_protocol: http\n"
            ),
        )
        .unwrap();
        let remote = format!("http://{host}/octo/example.git");
        for args in [
            &["init", "-q"][..],
            &["remote", "add", "origin", remote.as_str()][..],
        ] {
            let status = Command::new("git")
                .args(args)
                .current_dir(&clone)
                .stdin(Stdio::null())
                .status()
                .expect("git is needed to make the example clone");
            assert!(status.success(), "git {args:?}");
        }
        Self(root)
    }

    fn clone(&self) -> PathBuf {
        self.0.join("example")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// One REST request the CLI sent: its path and query parameters.
#[derive(Debug, Clone)]
struct Sent {
    path: String,
    query: BTreeMap<String, String>,
}

fn read_request(stream: &mut TcpStream) -> (String, String, Option<String>, Vec<u8>) {
    let timeout = Some(Duration::from_secs(5));
    stream.set_nonblocking(false).unwrap();
    stream.set_read_timeout(timeout).unwrap();
    stream.set_write_timeout(timeout).unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let mut words = line.split_whitespace();
    let method = words.next().expect("HTTP method").to_string();
    let target = words.next().expect("HTTP target").to_string();
    let mut length = 0;
    let mut token = None;
    let mut header = String::new();
    loop {
        header.clear();
        assert_ne!(reader.read_line(&mut header).unwrap(), 0, "HTTP headers");
        if header == "\r\n" {
            break;
        }
        if let Some((name, value)) = header.split_once(':') {
            if name.eq_ignore_ascii_case("Content-Length") {
                length = value.trim().parse().unwrap();
            } else if name.eq_ignore_ascii_case("Private-Token") {
                token = Some(value.trim().to_string());
            }
        }
    }
    assert!(length <= 64 * 1024, "unexpected request body size");
    let mut body = vec![0; length];
    reader.read_exact(&mut body).unwrap();
    (method, target, token, body)
}

fn parse_target(target: &str) -> Sent {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let query = query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (k.to_string(), v.to_string())
        })
        .collect();
    Sent {
        path: path.to_string(),
        query,
    }
}

fn person() -> Json {
    json!({"id": 1, "username": "octo", "name": "Octo", "state": "active",
           "web_url": "http://127.0.0.1/octo"})
}

fn issue(iid: u64, title: &str, state: &str) -> Json {
    json!({
        "id": 100 + iid, "iid": iid, "project_id": 7, "title": title, "state": state,
        "description": "", "labels": [], "author": person(), "assignees": [],
        "created_at": "2026-11-28T09:00:00Z", "updated_at": "2026-11-30T12:00:00Z",
        "web_url": format!("http://127.0.0.1/octo/example/-/issues/{iid}"),
        "references": {"short": format!("#{iid}"), "relative": format!("#{iid}"),
                       "full": format!("octo/example#{iid}")},
    })
}

fn merge_request(iid: u64, title: &str, state: &str) -> Json {
    json!({
        "id": 200 + iid, "iid": iid, "project_id": 7, "title": title, "state": state,
        "description": "", "labels": [], "author": person(), "assignees": [], "reviewers": [],
        "source_branch": "retry-uploads", "target_branch": "main",
        "source_project_id": 7, "target_project_id": 7, "draft": false,
        "created_at": "2026-11-29T09:00:00Z", "updated_at": "2026-11-30T12:00:00Z",
        "web_url": format!("http://127.0.0.1/octo/example/-/merge_requests/{iid}"),
        "references": {"short": format!("!{iid}"), "relative": format!("!{iid}"),
                       "full": format!("octo/example!{iid}")},
    })
}

/// The answer to one request, after checking its parameters.
fn answer(sent: &Sent) -> Json {
    let q = |k: &str| sent.query.get(k).map(String::as_str);
    let issues = format!("{PROJECT}/issues");
    let mrs = format!("{PROJECT}/merge_requests");
    let mr7 = format!("{PROJECT}/merge_requests/7");
    match sent.path.as_str() {
        p if p == issues => match (q("state"), q("per_page")) {
            (Some("opened"), Some("30")) => {
                json!([issue(12, "Login times out after an hour", "opened")])
            }
            (Some("closed"), Some("1")) => json!([issue(
                9,
                "Release notes miss the Windows installer",
                "closed"
            )]),
            _ => panic!("unexpected issue listing: {sent:?}"),
        },
        p if p == mrs => {
            assert_eq!(
                (q("state"), q("per_page")),
                (Some("opened"), Some("30")),
                "{sent:?}"
            );
            json!([merge_request(8, "Retry uploads after a timeout", "opened")])
        }
        p if p == mr7 => merge_request(7, "Document the upload limits", "merged"),
        _ => panic!("unexpected GitLab request: {sent:?}"),
    }
}

fn serve(mut stream: TcpStream, log: &Mutex<Vec<Sent>>) {
    let (method, target, token, _body) = read_request(&mut stream);
    assert_ne!(
        target.split('?').next(),
        Some("/api/v4/usage_data/track_event"),
        "glab sent usage telemetry, which the glab builtins turn off"
    );
    assert_eq!(method, "GET", "the examples only read: {target}");
    assert_eq!(token.as_deref(), Some(TOKEN), "{target}");
    let sent = parse_target(&target);
    let response = answer(&sent).to_string();
    log.lock().unwrap().push(sent);
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{response}",
        response.len()
    )
    .unwrap();
}

struct Run {
    success: bool,
    stdout: String,
    stderr: String,
}

fn run_example(fixture: &Fixture, host: &str, code: &str) -> Run {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ish"));
    cmd.current_dir(fixture.clone());
    for (name, _) in std::env::vars_os() {
        let upper = name.to_string_lossy().to_ascii_uppercase();
        if upper.starts_with("GITLAB_")
            || upper.starts_with("GLAB_")
            || upper.starts_with("GL_")
            || upper.starts_with("CI_")
            || upper.ends_with("_PROXY")
            || upper.starts_with("IRONSHELL_")
            || upper == "NO_PROMPT"
        {
            cmd.env_remove(&name);
        }
    }
    let mut child = cmd
        .env("GLAB_CONFIG_DIR", fixture.0.join("glab-config"))
        .env("GITLAB_HOST", host)
        .env("GLAB_NO_PROMPT", "1")
        .env("GLAB_CHECK_UPDATE", "false")
        .env("NO_COLOR", "1")
        .env("IRONSHELL_WORKSPACE", fixture.clone())
        .env("IRONSHELL_SESSION_DIR", fixture.0.join("session"))
        .env("IRONSHELL_AUDIT_LOG", fixture.0.join("audit.jsonl"))
        .env("IRONSHELL_DATA_HOME", fixture.0.join("data"))
        .args(["--deterministic", "-c", code])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start ish");
    let stdout = drain(child.stdout.take());
    let stderr = drain(child.stderr.take());
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if started.elapsed() > DEADLINE {
            let _ = child.kill();
            let _ = child.wait();
            panic!("ish did not finish within {DEADLINE:?}: {code}");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    Run {
        success: status.success(),
        stdout: stdout.join().unwrap(),
        stderr: stderr.join().unwrap(),
    }
}

fn drain<R: Read + Send + 'static>(pipe: Option<R>) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || {
        let mut text = String::new();
        if let Some(mut pipe) = pipe {
            let _ = pipe.read_to_string(&mut text);
        }
        text
    })
}

/// Run every worked example of `builtin` that claims a result, and return the
/// paths each one requested.
fn run_worked_examples(builtin: &str) -> Vec<Vec<String>> {
    let examples: Vec<_> = signature_of(builtin)
        .unwrap()
        .examples
        .iter()
        .filter(|(_, expected)| !expected.starts_with("E_"))
        .collect();
    assert_eq!(
        examples.len(),
        2,
        "{builtin}: one omitted and one supplied form"
    );
    let mut requests = Vec::new();
    for (index, &&(code, expected)) in examples.iter().enumerate() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let host = listener.local_addr().unwrap().to_string();
        let fixture = Fixture::new(&format!("{builtin}-{index}"), &host);
        let log = Arc::new(Mutex::new(Vec::new()));
        let run = std::thread::scope(|scope| {
            let (stop, stopped) = mpsc::channel::<()>();
            let server_log = Arc::clone(&log);
            let server = scope.spawn(move || {
                while stopped.try_recv() == Err(mpsc::TryRecvError::Empty) {
                    match listener.accept() {
                        Ok((stream, _)) => serve(stream, &server_log),
                        Err(err) if err.kind() == ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(err) => panic!("accept glab connection: {err}"),
                    }
                }
            });
            let run = run_example(&fixture, &host, code);
            stop.send(()).unwrap();
            if let Err(panic) = server.join() {
                std::panic::resume_unwind(panic);
            }
            run
        });
        assert!(
            run.success,
            "{builtin}: {code}\nstdout: {}\nstderr: {}",
            run.stdout, run.stderr
        );
        let actual: Json = serde_json::from_str(run.stdout.trim()).unwrap_or_else(|e| {
            panic!(
                "{builtin}: {code}: output is not JSON ({e}): {}",
                run.stdout
            )
        });
        let expected = serde_json::from_str(expected).unwrap_or_else(|_| json!(expected));
        assert_eq!(actual, expected, "{builtin}: {code}");
        let sent: Vec<String> = log
            .lock()
            .unwrap()
            .iter()
            .map(|s| s.path.trim_start_matches(PROJECT).to_string())
            .collect();
        requests.push(sent);
    }
    requests
}

#[test]
fn gitlab_worked_examples_send_the_documented_requests() {
    if !glab_present() {
        eprintln!("glab is not on PATH; the GitLab worked examples were not run");
        return;
    }
    assert_eq!(
        run_worked_examples("glab_issue"),
        [vec!["/issues"], vec!["/issues"]]
    );
    assert_eq!(
        run_worked_examples("glab_mr"),
        [vec!["/merge_requests"], vec!["/merge_requests/7"]]
    );
}

#[test]
fn non_vacuity_an_unexpected_listing_is_refused_by_the_fixture() {
    // The fixture must fail an omitted form that does not send glab's defaults.
    let sent = parse_target(&format!("{PROJECT}/issues?state=opened&per_page=5"));
    assert!(std::panic::catch_unwind(|| answer(&sent)).is_err());
}
