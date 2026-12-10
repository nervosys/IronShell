//! Contracts for the Kubernetes and Helm builtins.
//!
//! Client processes use disposable kubeconfigs, pointing to an unreachable port
//! for failure tests and loopback fixtures for worked examples. Each child has
//! a 30 second deadline.
//!
//! In-process calls are made only for refusals whose body returns before any
//! process is spawned; the tests say so where they are made.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use ironshell::builtins::{call, call_with_input};
use ironshell::env::Env;
use ironshell::signature::signature_of;
use ironshell::value::Value;
use serde_json::{json, Value as Json};

#[path = "fixtures/helm_examples.rs"]
mod helm_examples;
#[path = "fixtures/k8s_lifecycle_examples.rs"]
mod k8s_lifecycle_examples;

const DEADLINE: Duration = Duration::from_secs(30);

/// The unreachable server used by the failure fixtures.
const DEAD_SERVER: &str = "127.0.0.1:1";

/// A kubeconfig with one context, `dead-ctx`, on the dead server.
const KUBECONFIG: &str = r#"apiVersion: v1
kind: Config
clusters:
- name: dead
  cluster:
    server: https://127.0.0.1:1
contexts:
- name: dead-ctx
  context:
    cluster: dead
    user: nobody
current-context: dead-ctx
users:
- name: nobody
  user:
    token: unused
"#;

const MANIFEST: &str = "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: ae-test\n";

/// One test's temporary world. Removed when the test ends.
struct Fixture {
    root: PathBuf,
    kubeconfig: PathBuf,
    workspace: PathBuf,
    session: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Fixture {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!("ae_k8s_{}_{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let workspace = root.join("ws");
        let session = root.join("session");
        std::fs::create_dir_all(&workspace).expect("create workspace");
        std::fs::create_dir_all(&session).expect("create session directory");
        let kubeconfig = root.join("kubeconfig");
        std::fs::write(&kubeconfig, KUBECONFIG).expect("write temporary kubeconfig");
        Self {
            root,
            kubeconfig,
            workspace,
            session,
        }
    }
}

struct Run {
    success: bool,
    output: String,
}

fn drain<R: std::io::Read + Send + 'static>(pipe: Option<R>) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        if let Some(mut pipe) = pipe {
            let _ = pipe.read_to_end(&mut bytes);
        }
        String::from_utf8_lossy(&bytes).into_owned()
    })
}

/// Run `ish -c <expr>` in the fixture's workspace, against the dead kubeconfig,
/// with an optional IRONSHELL_MODE. Stdout and stderr come back together.
fn ae(fx: &Fixture, mode: Option<&str>, expr: &str) -> Run {
    run_ish(fx, mode, &["-c", expr])
}

fn run_ish(fx: &Fixture, mode: Option<&str>, args: &[&str]) -> Run {
    run_ish_configured(fx, mode, args, |_| {})
}

fn run_ish_configured(
    fx: &Fixture,
    mode: Option<&str>,
    args: &[&str],
    configure: impl FnOnce(&mut Command),
) -> Run {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ish"));
    cmd.current_dir(&fx.workspace)
        .args(args)
        .env("KUBECONFIG", &fx.kubeconfig)
        .env("HOME", &fx.root)
        .env("USERPROFILE", &fx.root)
        .env("KUBECACHEDIR", fx.root.join("cache"))
        .env("NO_PROXY", "127.0.0.1")
        .env("IRONSHELL_SESSION_DIR", &fx.session)
        .env("IRONSHELL_WORKSPACE", &fx.workspace)
        .env("IRONSHELL_AUDIT_LOG", fx.root.join("audit.jsonl"))
        .env("IRONSHELL_DATA_HOME", fx.root.join("data"))
        .env_remove("IRONSHELL_MODE")
        .env_remove("IRONSHELL_AGENT")
        .env_remove("IRONSHELL_NET_ALLOW")
        .env_remove("IRONSHELL_POLICY")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(mode) = mode {
        cmd.env("IRONSHELL_MODE", mode);
    }
    configure(&mut cmd);
    let mut child = cmd.spawn().expect("spawn ae");
    let out = drain(child.stdout.take());
    let err = drain(child.stderr.take());
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll ae") {
            break status;
        }
        if started.elapsed() > DEADLINE {
            let _ = child.kill();
            let _ = child.wait();
            panic!("ae did not finish within 30 s: {args:?}");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let stdout = out.join().unwrap_or_default();
    let stderr = err.join().unwrap_or_default();
    Run {
        success: status.success(),
        output: format!("{stdout}{stderr}"),
    }
}

fn run_namespace_example(
    fixture: &Fixture,
    builtin: &str,
    index: usize,
    configure: impl FnOnce(&mut Command),
) {
    let examples: Vec<_> = signature_of(builtin)
        .unwrap()
        .examples
        .iter()
        .filter(|(_, expected)| !expected.starts_with("E_"))
        .collect();
    assert_eq!(examples.len(), 2, "{builtin} namespace examples");
    let &(code, expected) = examples[index];
    let run = run_ish_configured(fixture, None, &["--deterministic", "-c", code], configure);
    assert!(run.success, "{builtin}: {code}\n{}", run.output);
    let actual: Json = serde_json::from_str(&run.output).unwrap();
    let expected = serde_json::from_str(expected).unwrap_or_else(|_| json!(expected));
    assert_eq!(actual, expected, "{builtin}: {code}");
}

/// An API group: its path, its apiVersion, and its (resource, kind) pairs.
type ApiGroup = (
    &'static str,
    &'static str,
    &'static [(&'static str, &'static str)],
);

const EXAMPLE_GROUPS: &[ApiGroup] = &[
    (
        "/api/v1",
        "v1",
        &[
            ("pods", "Pod"),
            ("services", "Service"),
            ("configmaps", "ConfigMap"),
            ("events", "Event"),
        ],
    ),
    ("/apis/apps/v1", "apps/v1", &[("deployments", "Deployment")]),
    (
        "/apis/networking.k8s.io/v1",
        "networking.k8s.io/v1",
        &[("ingresses", "Ingress")],
    ),
];

fn example_kubeconfig(address: std::net::SocketAddr) -> String {
    format!(
        "apiVersion: v1\nkind: Config\ncurrent-context: example-default\n\
         clusters:\n- name: fixture\n  cluster:\n    server: http://{address}\n\
         contexts:\n- name: example-default\n  context:\n    cluster: fixture\n    namespace: default\n\
         - name: example-staging\n  context:\n    cluster: fixture\n    namespace: staging\n"
    )
}

fn example_api_json(path: &str, describe: bool) -> Option<Json> {
    match path {
        "/api" => {
            return Some(json!({"apiVersion": "v1", "kind": "APIVersions", "versions": ["v1"]}))
        }
        "/apis" => {
            let groups: Vec<_> = ["apps", "networking.k8s.io"]
                .iter()
                .map(|name| {
                    let version = json!({"groupVersion": format!("{name}/v1"), "version": "v1"});
                    json!({"name": name, "versions": [version], "preferredVersion": version})
                })
                .collect();
            return Some(json!({"apiVersion": "v1", "kind": "APIGroupList", "groups": groups}));
        }
        _ => {}
    }
    for (base, api, kinds) in EXAMPLE_GROUPS {
        if path == *base {
            let resources: Vec<_> = kinds
                .iter()
                .map(|(plural, kind)| {
                    json!({"name": plural, "singularName": kind.to_lowercase(), "kind": kind,
                           "namespaced": true, "verbs": ["get", "list"]})
                })
                .collect();
            return Some(
                json!({"apiVersion": "v1", "kind": "APIResourceList", "groupVersion": api,
                               "resources": resources}),
            );
        }
        let Some(rest) = path.strip_prefix(&format!("{base}/namespaces/")) else {
            continue;
        };
        let mut parts = rest.split('/');
        let namespace = parts.next()?;
        let plural = parts.next()?;
        let (_, kind) = kinds.iter().find(|(resource, _)| *resource == plural)?;
        let name = if *kind == "Pod" {
            "example-pod"
        } else {
            "example-item"
        };
        let mut item = json!({"apiVersion": api, "kind": kind, "metadata": {
            "name": name, "namespace": namespace, "resourceVersion": "1"
        }});
        if *kind == "Pod" {
            item["spec"] = json!({"containers": [{"name": "main", "image": "fixture"}]});
            item["status"] = json!({"phase": "Running"});
        }
        return match parts.next() {
            Some("example-pod") if *kind == "Pod" && parts.next().is_none() => Some(item),
            None => {
                let items = if describe && plural == "events" {
                    vec![]
                } else {
                    vec![item]
                };
                Some(json!({"apiVersion": api, "kind": format!("{kind}List"),
                            "metadata": {"resourceVersion": "1"}, "items": items}))
            }
            _ => None,
        };
    }
    None
}

struct ApiRequest {
    method: String,
    target: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

fn read_api_request(stream: &mut TcpStream) -> ApiRequest {
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut reader = BufReader::new(stream);
    let mut request = String::new();
    reader.read_line(&mut request).unwrap();
    let mut words = request.split_whitespace();
    let method = words.next().expect("Kubernetes HTTP method").to_owned();
    let target = words
        .next()
        .expect("Kubernetes HTTP request target")
        .to_owned();
    let mut headers = BTreeMap::new();
    let mut line = String::new();
    loop {
        line.clear();
        assert_ne!(reader.read_line(&mut line).unwrap(), 0, "HTTP headers");
        if line == "\r\n" {
            break;
        }
        let (name, value) = line.split_once(':').expect("Kubernetes HTTP header");
        headers.insert(name.to_ascii_lowercase(), value.trim().to_owned());
    }
    let content_length = headers
        .get("content-length")
        .map_or(0, |length| length.parse().expect("HTTP content length"));
    assert!(
        content_length <= 1024 * 1024,
        "oversized Kubernetes fixture request"
    );
    let mut body = vec![0; content_length];
    reader.read_exact(&mut body).unwrap();
    ApiRequest {
        method,
        target,
        headers,
        body,
    }
}

fn write_api_response(stream: &mut TcpStream, status: &str, content_type: &str, body: &str) {
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
}

fn serve_api(
    listener: TcpListener,
    stopped: mpsc::Receiver<()>,
    mut handle: impl FnMut(TcpStream),
) {
    listener.set_nonblocking(true).unwrap();
    while stopped.try_recv() == Err(mpsc::TryRecvError::Empty) {
        match listener.accept() {
            Ok((stream, _)) => handle(stream),
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(err) => panic!("accept Kubernetes fixture request: {err}"),
        }
    }
}

fn serve_example_request(mut stream: TcpStream, describe: bool) -> String {
    let request = read_api_request(&mut stream);
    assert_eq!(request.method, "GET");
    let uri = request.target.as_str();
    let (path, query) = uri.split_once('?').unwrap_or((uri, ""));
    let (status, content_type, body) = match path {
        "/api/v1/namespaces/default/pods/example-pod/log"
        | "/api/v1/namespaces/staging/pods/example-pod/log" => {
            let (tail, text) = if path.contains("/default/") {
                ("200", "starting\nready\n")
            } else {
                ("1", "ready\n")
            };
            assert!(
                url::form_urlencoded::parse(query.as_bytes())
                    .any(|(key, value)| key == "tailLines" && value == tail),
                "expected tailLines={tail} in {query}"
            );
            ("200 OK", "text/plain", text.to_string())
        }
        _ => match example_api_json(path, describe) {
            Some(response) => ("200 OK", "application/json", response.to_string()),
            None => (
                "404 Not Found",
                "application/json",
                json!({"apiVersion": "v1", "kind": "Status", "status": "Failure",
                       "reason": "NotFound", "code": 404})
                .to_string(),
            ),
        },
    };
    write_api_response(&mut stream, status, content_type, &body);
    path.to_owned()
}

#[test]
fn worked_examples_use_the_documented_context_and_namespace() {
    if !kubectl_present() {
        eprintln!("kubectl is required for the loopback example fixture");
        return;
    }
    for (builtin, resource) in [
        ("k8s_context", ""),
        ("k8s_get", "pods"),
        ("k8s_pods", "pods"),
        ("k8s_services", "services"),
        ("k8s_configmaps", "configmaps"),
        ("k8s_events", "events"),
        ("k8s_deployments", "deployments"),
        ("k8s_ingresses", "ingresses"),
        ("k8s_logs", "pods"),
        ("k8s_describe", "pods"),
    ] {
        for (index, &(code, expected)) in signature_of(builtin)
            .unwrap()
            .examples
            .iter()
            .filter(|(_, expected)| !expected.starts_with("E_"))
            .enumerate()
        {
            let fixture = Fixture::new(&format!("{builtin}-example-{index}"));
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            std::fs::write(
                &fixture.kubeconfig,
                example_kubeconfig(listener.local_addr().unwrap()),
            )
            .unwrap();
            let (run, requests) = std::thread::scope(|scope| {
                let (stop, stopped) = mpsc::channel::<()>();
                let server = scope.spawn(move || {
                    let mut requests = Vec::new();
                    serve_api(listener, stopped, |stream| {
                        requests.push(serve_example_request(stream, builtin == "k8s_describe"));
                    });
                    requests
                });
                let run = run_ish(&fixture, None, &["--deterministic", "-c", code]);
                drop(stop);
                (run, server.join().expect("finish loopback API fixture"))
            });
            assert!(run.success, "{builtin}: {code}\n{}", run.output);
            let actual: Json = serde_json::from_str(&run.output).unwrap();
            let expected = serde_json::from_str(expected).unwrap_or_else(|_| json!(expected));
            assert_eq!(actual, expected, "{builtin}: {code}");
            if resource.is_empty() {
                assert!(
                    requests.is_empty(),
                    "context lookup contacted the API: {requests:?}"
                );
            } else {
                let namespace = if index == 0 { "default" } else { "staging" };
                let path = format!("/namespaces/{namespace}/{resource}");
                assert!(
                    requests.iter().any(|req| req.contains(&path)),
                    "{builtin}: {requests:?}"
                );
            }
        }
    }
}

/// Whether kubectl is installed. `kubectl version --client` contacts no server.
fn kubectl_present() -> bool {
    Command::new("kubectl")
        .args(["version", "--client"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// A path written into an `ish` string literal: forward slashes, no quotes.
fn path_literal(path: &Path) -> String {
    path.display().to_string().replace('\\', "/")
}

/// The refusal message for a call that must not succeed. Used only for
/// refusals whose body returns before any spawn.
fn refused(name: &str, args: Vec<Value>) -> String {
    let mut env = Env::new();
    match call(name, args, &mut env) {
        Ok(v) => panic!("{name} accepted a call it must refuse, and answered {v:?}"),
        Err(e) => e.to_string(),
    }
}

fn s(text: &str) -> Value {
    Value::Str(text.to_string())
}

// ---------------------------------------------------------------------------
// In-process: refusals that return before any process is spawned.
// ---------------------------------------------------------------------------

#[test]
fn argument_refusals_come_before_any_kubectl_call() {
    let cases: Vec<(&str, Vec<Value>)> = vec![
        // An option-looking resource, namespace or name is refused, never passed on.
        ("k8s_get", vec![s("-o")]),
        ("k8s_get", vec![s("pods"), s("-A")]),
        ("k8s_get", vec![s("pods"), s("a b")]),
        ("k8s_get", vec![s("pods"), s("")]),
        ("k8s_get", vec![s("pods"), s("ns"), s("extra")]),
        ("k8s_pods", vec![s("--all-namespaces")]),
        ("k8s_pods", vec![Value::Int(1)]),
        ("k8s_namespaces", vec![s("x")]),
        ("k8s_nodes", vec![s("x")]),
        ("k8s_events", vec![s("ns"), s("extra")]),
        ("k8s_secrets", vec![s("-A")]),
        ("k8s_top_pods", vec![s("-A")]),
        ("k8s_top_nodes", vec![s("x")]),
        ("k8s_contexts", vec![s("x")]),
        ("k8s_cluster_info", vec![s("x")]),
        // A manifest is a local file; a URL and an option are refused.
        ("k8s_apply", vec![s("--validate=false")]),
        ("k8s_apply", vec![s("https://example.invalid/app.yaml")]),
        // Delete names are checked before the destructive guard runs.
        ("k8s_delete", vec![s("pods"), s("-x")]),
        ("k8s_describe", vec![s("pods"), s("p"), s("-n")]),
        // Logs are bounded: the tail is 1 to 10000 lines.
        ("k8s_logs", vec![s("-p")]),
        ("k8s_logs", vec![s("p"), s("ns"), Value::Int(0)]),
        ("k8s_logs", vec![s("p"), s("ns"), Value::Int(10_001)]),
        // Exec takes argv, never a shell string, and never an empty argv.
        ("k8s_exec", vec![s("p"), s("id")]),
        ("k8s_exec", vec![s("p"), Value::Array(vec![])]),
        ("k8s_exec", vec![s("p"), Value::Array(vec![Value::Int(1)])]),
        ("k8s_exec", vec![s("-p"), Value::Array(vec![s("id")])]),
        // Replica counts are bounded to 0..=1000.
        ("k8s_scale", vec![s("web"), Value::Int(-1)]),
        ("k8s_scale", vec![s("web"), Value::Int(1_001)]),
        ("k8s_scale", vec![s("web"), s("3")]),
        ("k8s_scale", vec![s("--web"), Value::Int(1)]),
        ("k8s_rollout_status", vec![s("--watch")]),
        ("k8s_rollout_restart", vec![s("")]),
        ("k8s_context", vec![s("-x")]),
        ("k8s_context", vec![Value::Int(1)]),
    ];
    for (name, args) in cases {
        let msg = refused(name, args);
        assert!(
            msg.contains("E_BAD_ARG"),
            "{name} must refuse with E_BAD_ARG before kubectl runs: {msg}"
        );
    }
}

#[test]
fn piped_input_is_refused_by_every_builtin_that_takes_none() {
    let cases: Vec<(&str, Vec<Value>)> = vec![
        ("k8s_pods", vec![]),
        ("k8s_nodes", vec![]),
        ("k8s_contexts", vec![]),
        ("k8s_context", vec![]),
        ("k8s_cluster_info", vec![]),
        ("k8s_top_nodes", vec![]),
        ("k8s_get", vec![s("pods")]),
        ("k8s_delete", vec![s("pods"), s("web")]),
        ("k8s_exec", vec![s("web"), Value::Array(vec![s("id")])]),
    ];
    for (name, args) in cases {
        let mut env = Env::new();
        let err = call_with_input(name, args, Some(s("subject")), &mut env)
            .expect_err(&format!("{name} must refuse a pipeline subject it ignores"));
        let msg = format!("{err}");
        assert!(
            msg.contains("E_BAD_ARG") && msg.contains("pipeline input"),
            "{name}: {msg}"
        );
    }
}

#[test]
fn kubectl_spellings_are_declared_under_the_k8s_name() {
    for (alias, canonical) in [
        ("kubectl_get", "k8s_get"),
        ("kubectl_apply", "k8s_apply"),
        ("kubectl_delete", "k8s_delete"),
        ("kubectl_describe", "k8s_describe"),
        ("kubectl_logs", "k8s_logs"),
        ("kubectl_exec", "k8s_exec"),
    ] {
        let sig = signature_of(alias)
            .unwrap_or_else(|| panic!("{alias} is dispatched but has no declaration"));
        assert_eq!(sig.name, canonical, "{alias} must resolve to {canonical}");
    }
}

// ---------------------------------------------------------------------------
// Through the `ish` binary, against the dead server.
// ---------------------------------------------------------------------------

#[test]
fn the_kubeconfig_names_its_one_context() {
    let fx = Fixture::new("contexts");
    let present = kubectl_present();

    let run = ae(&fx, None, "k8s_contexts()");
    if !present {
        assert!(run.output.contains("E_TOOL_MISSING"), "{}", run.output);
        return;
    }
    assert!(run.success, "{}", run.output);
    assert!(run.output.contains("dead-ctx"), "{}", run.output);

    let run = ae(&fx, None, "k8s_context()");
    assert!(run.success, "{}", run.output);
    assert!(run.output.contains("dead-ctx"), "{}", run.output);

    let run = ae(&fx, None, "k8s_context(\"dead-ctx\")");
    assert!(run.success, "{}", run.output);

    let run = ae(&fx, None, "k8s_context(\"no-such-context\")");
    assert!(!run.success, "{}", run.output);
    assert!(run.output.contains("E_TOOL_FAILED"), "{}", run.output);
}

#[test]
fn every_cluster_call_fails_coded_against_the_dead_server() {
    let fx = Fixture::new("dead");
    let present = kubectl_present();
    let calls = [
        "k8s_get(\"pods\", \"default\")",
        "k8s_pods()",
        "k8s_services(\"default\")",
        "k8s_deployments()",
        "k8s_namespaces()",
        "k8s_nodes()",
        "k8s_events(\"default\")",
        "k8s_configmaps()",
        "k8s_secrets()",
        "k8s_ingresses()",
        "k8s_describe(\"pod\", \"web\")",
        "k8s_logs(\"web\", \"default\", 5)",
        "k8s_exec(\"web\", [\"id\"])",
        "k8s_delete(\"pod\", \"web\")",
        "k8s_scale(\"web\", 1)",
        "k8s_rollout_status(\"web\")",
        "k8s_rollout_restart(\"web\")",
        "k8s_top_pods()",
        "k8s_top_nodes()",
        "k8s_cluster_info()",
    ];
    for expr in calls {
        let run = ae(&fx, None, expr);
        if !present {
            assert!(
                run.output.contains("E_TOOL_MISSING"),
                "{expr}: {}",
                run.output
            );
            continue;
        }
        assert!(
            !run.success,
            "{expr} must fail against {DEAD_SERVER}: {}",
            run.output
        );
        assert!(
            run.output.contains("E_TOOL_FAILED"),
            "{expr} must fail coded: {}",
            run.output
        );
    }
}

#[test]
fn agent_mode_asks_for_approval_before_kubectl_is_run() {
    let fx = Fixture::new("approval");
    for expr in [
        "k8s_delete(\"pods\", \"web\")",
        "k8s_exec(\"web\", [\"id\"])",
        "k8s_rollout_restart(\"web\")",
    ] {
        let run = ae(&fx, Some("agent"), expr);
        assert!(
            !run.success && run.output.contains("E_NEEDS_APPROVAL"),
            "{expr} must need approval in agent mode: {}",
            run.output
        );
        assert!(
            !run.output.contains(DEAD_SERVER),
            "{expr} reached kubectl before approval: {}",
            run.output
        );
    }
}

#[test]
fn apply_reads_only_a_manifest_inside_the_workspace() {
    let fx = Fixture::new("apply");
    let outside = fx.root.join("outside.yaml");
    std::fs::write(&outside, MANIFEST).expect("write outside manifest");
    std::fs::write(fx.workspace.join("inside.yaml"), MANIFEST).expect("write inside manifest");

    // A manifest outside the workspace is refused by the read guard, before kubectl.
    let run = ae(
        &fx,
        None,
        &format!("k8s_apply(\"{}\")", path_literal(&outside)),
    );
    assert!(
        !run.success && run.output.contains("E_OUTSIDE_WORKSPACE"),
        "{}",
        run.output
    );
    assert!(!run.output.contains(DEAD_SERVER), "{}", run.output);

    if !kubectl_present() {
        return;
    }
    let run = ae(&fx, None, "k8s_apply(\"inside.yaml\")");
    assert!(!run.success, "{}", run.output);
    assert!(run.output.contains("E_TOOL_FAILED"), "{}", run.output);
    assert!(run.output.contains(DEAD_SERVER), "{}", run.output);
}
