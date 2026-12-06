//! Run the worked examples of `gh_issue`, `gh_pr` and `gh_repo_cmd` with the real
//! GitHub CLI against a GraphQL endpoint on loopback.
//!
//! `gh` speaks plain HTTP to the host `github.localhost` (`http://api.github.localhost/graphql`).
//! The child's `HTTP_PROXY` names a listener on 127.0.0.1, so every request goes
//! there and nothing leaves the machine. The listener checks the operation and its
//! variables: an example that omits the subcommand or the flags must send gh's
//! defaults (open items, 30 at a time), and one that supplies them must send them.
//!
//! The examples run in a fresh Git clone whose `origin` names
//! `github.localhost/octo/example`, which is how `gh` finds the repository when
//! no `--repo` is given. When `gh` is not on PATH the test says so and passes.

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

fn gh_present() -> bool {
    Command::new("gh")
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
    fn new(name: &str) -> Self {
        let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("forge-{name}-{}", uuid::Uuid::new_v4()));
        let clone = root.join("example");
        std::fs::create_dir_all(&clone).unwrap();
        std::fs::create_dir_all(root.join("gh-config")).unwrap();
        for args in [
            &["init", "-q"][..],
            &[
                "remote",
                "add",
                "origin",
                "https://github.localhost/octo/example.git",
            ][..],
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

/// One GraphQL request the CLI sent: its operation name and variables.
#[derive(Debug, Clone)]
struct Sent {
    operation: String,
    variables: Json,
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
    let mut auth = None;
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
            } else if name.eq_ignore_ascii_case("Authorization") {
                auth = Some(value.trim().to_string());
            }
        }
    }
    assert!(length <= 64 * 1024, "unexpected request body size");
    let mut body = vec![0; length];
    reader.read_exact(&mut body).unwrap();
    (method, target, auth, body)
}

/// The operation name of a GraphQL document: the word after `query`.
fn operation_name(query: &str) -> String {
    let at = query.find("query ").expect("a named GraphQL query") + "query ".len();
    query[at..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect()
}

fn issue(number: u64, title: &str, state: &str) -> Json {
    json!({
        "number": number, "title": title, "state": state,
        "url": format!("http://github.localhost/octo/example/issues/{number}"),
        "createdAt": "2026-11-28T09:00:00Z", "updatedAt": "2026-11-30T12:00:00Z",
        "labels": {"nodes": [], "totalCount": 0}, "stateReason": null,
    })
}

fn pull_request(number: u64, title: &str, state: &str) -> Json {
    json!({
        "id": format!("PR_{number}"), "number": number, "title": title, "state": state,
        "url": format!("http://github.localhost/octo/example/pull/{number}"),
        "headRefName": "retry-uploads", "isCrossRepository": false, "isDraft": false,
        "headRepositoryOwner": {"id": "U_1", "login": "octo", "name": "Octo"},
        "createdAt": "2026-11-29T09:00:00Z",
    })
}

fn page(nodes: Vec<Json>) -> Json {
    json!({
        "totalCount": nodes.len(), "nodes": nodes,
        "pageInfo": {"hasNextPage": false, "endCursor": null},
    })
}

/// The answer to one operation, after checking the variables it was sent with.
fn answer(sent: &Sent) -> Json {
    let vars = &sent.variables;
    let repo_is_example = || {
        assert_eq!(vars["owner"], "octo", "{sent:?}");
        assert_eq!(vars.get("repo").or(vars.get("name")).unwrap(), "example");
    };
    match sent.operation.as_str() {
        "IssueList" => {
            repo_is_example();
            let nodes = match (vars["states"].clone(), vars["limit"].as_u64()) {
                (states, Some(30)) if states == json!(["OPEN"]) => {
                    vec![issue(12, "Login times out after an hour", "OPEN")]
                }
                (states, Some(1)) if states == json!(["CLOSED"]) => {
                    vec![issue(
                        9,
                        "Release notes miss the Windows installer",
                        "CLOSED",
                    )]
                }
                _ => panic!("unexpected issue listing: {sent:?}"),
            };
            json!({"repository": {"hasIssuesEnabled": true, "issues": page(nodes)}})
        }
        "PullRequestList" => {
            repo_is_example();
            assert_eq!(vars["state"], json!(["OPEN"]), "{sent:?}");
            assert_eq!(vars["limit"], 30, "{sent:?}");
            let nodes = vec![pull_request(8, "Retry uploads after a timeout", "OPEN")];
            json!({"repository": {"pullRequests": page(nodes)}})
        }
        "PullRequestByNumber" => {
            repo_is_example();
            assert_eq!(vars["pr_number"], 7, "{sent:?}");
            json!({"repository": {"pullRequest":
                pull_request(7, "Document the upload limits", "MERGED")}})
        }
        "RepositoryList" => {
            assert_eq!(vars["perPage"], 30, "{sent:?}");
            let node = json!({
                "nameWithOwner": "octo/upload-service", "description": "Upload service",
                "isPrivate": false, "isFork": false, "isArchived": false,
                "createdAt": "2026-01-05T09:00:00Z", "pushedAt": "2026-11-30T12:00:00Z",
                "visibility": "PUBLIC",
            });
            json!({"repositoryOwner": {"login": "octo", "repositories": page(vec![node])}})
        }
        "RepositoryInfo" => {
            repo_is_example();
            json!({"repository": {
                "id": "R_1", "name": "example", "description": "Example upload service",
                "owner": {"login": "octo"},
            }})
        }
        other => panic!("unexpected GitHub operation {other}: {sent:?}"),
    }
}

fn serve(mut stream: TcpStream, log: &Mutex<Vec<Sent>>) {
    let (method, target, auth, body) = read_request(&mut stream);
    // Through a proxy the request line carries the absolute URL.
    assert_eq!(
        (method.as_str(), target.as_str()),
        ("POST", "http://api.github.localhost/graphql"),
        "gh must reach only the loopback GraphQL endpoint"
    );
    assert_eq!(auth.as_deref(), Some(&*format!("token {TOKEN}")));
    let request: Json = serde_json::from_slice(&body).unwrap();
    let sent = Sent {
        operation: operation_name(request["query"].as_str().unwrap()),
        variables: request["variables"].clone(),
    };
    let data = answer(&sent);
    log.lock().unwrap().push(sent);
    let response = json!({"data": data}).to_string();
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

fn run_example(fixture: &Fixture, proxy: &str, code: &str) -> Run {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ish"));
    cmd.current_dir(fixture.clone());
    for (name, _) in std::env::vars_os() {
        let upper = name.to_string_lossy().to_ascii_uppercase();
        if upper.starts_with("GH_")
            || upper.starts_with("GITHUB_")
            || upper.ends_with("_PROXY")
            || upper.starts_with("IRONSHELL_")
        {
            cmd.env_remove(&name);
        }
    }
    let mut child = cmd
        .env("GH_CONFIG_DIR", fixture.0.join("gh-config"))
        .env("GH_HOST", "github.localhost")
        .env("GH_TOKEN", TOKEN)
        .env("GH_ENTERPRISE_TOKEN", TOKEN)
        .env("GH_PROMPT_DISABLED", "1")
        .env("GH_NO_UPDATE_NOTIFIER", "1")
        .env("NO_COLOR", "1")
        .env("HTTP_PROXY", proxy)
        .env("http_proxy", proxy)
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
/// operations each one sent.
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
    let mut operations = Vec::new();
    for (index, &&(code, expected)) in examples.iter().enumerate() {
        let fixture = Fixture::new(&format!("{builtin}-{index}"));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let proxy = format!("http://{}", listener.local_addr().unwrap());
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
                        Err(err) => panic!("accept gh connection: {err}"),
                    }
                }
            });
            let run = run_example(&fixture, &proxy, code);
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
            .map(|s| s.operation.clone())
            .collect();
        operations.push(sent);
    }
    operations
}

#[test]
fn github_worked_examples_send_the_documented_requests() {
    if !gh_present() {
        eprintln!("gh is not on PATH; the GitHub worked examples were not run");
        return;
    }
    assert_eq!(
        run_worked_examples("gh_issue"),
        [vec!["IssueList"], vec!["IssueList"]]
    );
    assert_eq!(
        run_worked_examples("gh_pr"),
        [vec!["PullRequestList"], vec!["PullRequestByNumber"]]
    );
    assert_eq!(
        run_worked_examples("gh_repo_cmd"),
        [vec!["RepositoryList"], vec!["RepositoryInfo"]]
    );
}

#[test]
fn non_vacuity_an_unexpected_listing_is_refused_by_the_fixture() {
    // The fixture must fail an omitted form that does not send gh's defaults.
    let sent = Sent {
        operation: "IssueList".into(),
        variables: json!({"owner": "octo", "repo": "example", "states": ["OPEN"], "limit": 5}),
    };
    assert!(std::panic::catch_unwind(|| answer(&sent)).is_err());
}
