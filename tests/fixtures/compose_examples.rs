use std::collections::BTreeMap;
use std::fs;
use std::net::TcpStream;

use serde_json::{json, Value};

use super::{
    assert_example_result, isolated_container_command, read_engine_request, run_ish, signature_of,
    with_example_engine, write_engine_response, EngineRequest, Fixture,
};

const IMAGE: &str = "example-compose:local";
const IMAGE_ID: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const PROJECTS: [(&str, &str, &str); 2] = [
    (
        "compose.yaml",
        "sample-default",
        "1111111111111111111111111111111111111111111111111111111111111111",
    ),
    (
        "alternate.yaml",
        "sample-explicit",
        "2222222222222222222222222222222222222222222222222222222222222222",
    ),
];
const PROJECT_LABEL: &str = "com.docker.compose.project";

struct Container {
    name: String,
    labels: Value,
    state: &'static str,
}

#[derive(Default)]
struct ComposeEngine {
    containers: BTreeMap<&'static str, Container>,
    started: Vec<&'static str>,
    removed: Vec<&'static str>,
}

impl ComposeEngine {
    fn request(&mut self, mut stream: TcpStream) {
        let request = read_engine_request(&mut stream);
        let (status, body) = match (request.method.as_str(), request.path.as_str()) {
            ("HEAD", "/_ping") => ("200 OK", Vec::new()),
            ("GET", "/_ping") => ("200 OK", b"OK".to_vec()),
            _ => {
                let (status, value) = self.respond(&request);
                (
                    status,
                    value.map_or_else(Vec::new, |value| serde_json::to_vec(&value).unwrap()),
                )
            }
        };
        write_engine_response(&mut stream, "1.48", status, "application/json", &body);
    }

    fn respond(&mut self, request: &EngineRequest) -> (&'static str, Option<Value>) {
        let method = request.method.as_str();
        let path = request.path.as_str();
        let query: BTreeMap<_, _> = url::form_urlencoded::parse(request.query.as_bytes()).collect();
        match (method, path) {
            ("GET", "/version") => (
                "200 OK",
                Some(json!({
                    "Version": "28.0.0",
                    "ApiVersion": "1.48",
                    "MinAPIVersion": "1.24",
                    "Os": "linux",
                    "Arch": "amd64",
                })),
            ),
            ("GET", "/info") => (
                "200 OK",
                Some(json!({
                    "ID": "fixture-engine",
                    "OSType": "linux",
                    "Architecture": "x86_64",
                    "ServerVersion": "28.0.0",
                    "NCPU": 2,
                    "MemTotal": 1_073_741_824,
                })),
            ),
            ("GET", "/images/example-compose:local/json") => (
                "200 OK",
                Some(json!({
                    "Id": IMAGE_ID, "RepoTags": [IMAGE], "Os": "linux", "Architecture": "amd64",
                    "Config": {"Cmd": ["true"]},
                })),
            ),
            ("GET", "/networks") => ("200 OK", Some(json!([]))),
            ("GET", "/volumes") => ("200 OK", Some(json!({"Volumes": [], "Warnings": []}))),
            ("GET", "/containers/json") => {
                let filters: Value = serde_json::from_str(&query["filters"]).unwrap();
                let labels = match &filters["label"] {
                    Value::Object(labels) => labels.keys().map(String::as_str).collect::<Vec<_>>(),
                    Value::Array(labels) => {
                        labels.iter().map(|label| label.as_str().unwrap()).collect()
                    }
                    _ => panic!("missing Compose label filters: {filters}"),
                };
                assert!(
                    labels
                        .iter()
                        .any(|label| label.starts_with("com.docker.compose.project=")),
                    "missing Compose project filter: {filters}"
                );
                let all = query
                    .get("all")
                    .is_some_and(|all| matches!(all.as_ref(), "1" | "true"));
                let rows: Vec<_> = self.containers.iter().filter(|(_, container)| {
                    (all || container.state == "running") && labels.iter().all(|label| {
                        if let Some((key, value)) = label.split_once('=') {
                            container.labels[key] == value
                        } else {
                            container.labels.get(*label).is_some()
                        }
                    })
                }).map(|(id, container)| json!({
                    "Id": id, "Names": [format!("/{}", container.name)], "Image": IMAGE,
                    "ImageID": IMAGE_ID, "Command": "true", "Created": 1700000000,
                    "Labels": container.labels, "State": container.state, "Status": container.state,
                    "Ports": [], "Mounts": [], "NetworkSettings": {"Networks": {}},
                    "HostConfig": {"NetworkMode": "none"},
                })).collect();
                ("200 OK", Some(json!(rows)))
            }
            ("POST", "/containers/create") => {
                let config: Value = serde_json::from_slice(&request.body).unwrap();
                assert_eq!(config["Image"], IMAGE);
                assert_eq!(config["HostConfig"]["NetworkMode"], "none");
                let labels = &config["Labels"];
                let (file, project, id) = PROJECTS
                    .into_iter()
                    .find(|(_, project, _)| labels[PROJECT_LABEL] == *project)
                    .expect("registered Compose project");
                assert_eq!(labels["com.docker.compose.service"], "demo");
                let config_file = labels["com.docker.compose.project.config_files"]
                    .as_str()
                    .unwrap();
                assert_eq!(config_file.rsplit(['/', '\\']).next(), Some(file));
                let name = format!("{project}-demo-1");
                assert_eq!(query["name"], name);
                assert!(self
                    .containers
                    .insert(
                        id,
                        Container {
                            name,
                            labels: labels.clone(),
                            state: "created"
                        }
                    )
                    .is_none());
                ("201 Created", Some(json!({"Id": id, "Warnings": []})))
            }
            (_, path) if path.starts_with("/containers/") => {
                let resource = path.trim_start_matches("/containers/");
                let (id, action) = resource.split_once('/').unwrap_or((resource, ""));
                let (&id, container) = self
                    .containers
                    .get_key_value(id)
                    .expect("fixture container");
                match (method, action) {
                    ("GET", "json") => (
                        "200 OK",
                        Some(json!({
                            "Id": id, "Name": format!("/{}", container.name), "Image": IMAGE_ID,
                            "Created": "2023-11-14T22:13:20Z",
                            "Config": {"Image": IMAGE, "Labels": container.labels, "Cmd": ["true"]},
                            "State": {"Status": container.state, "Running": container.state == "running", "ExitCode": 0},
                            "HostConfig": {"NetworkMode": "none"},
                            "NetworkSettings": {"Networks": {}, "Ports": {}}, "Mounts": [],
                        })),
                    ),
                    ("POST", "start") => {
                        assert_eq!(container.state, "created");
                        self.containers.get_mut(id).unwrap().state = "running";
                        self.started.push(id);
                        ("204 No Content", None)
                    }
                    ("POST", "stop") => {
                        assert_eq!(container.state, "running");
                        self.containers.get_mut(id).unwrap().state = "exited";
                        ("204 No Content", None)
                    }
                    ("DELETE", "") => {
                        assert_eq!(container.state, "exited");
                        self.containers.remove(id);
                        self.removed.push(id);
                        ("204 No Content", None)
                    }
                    _ => panic!("unexpected Compose fixture request: {method} {path}"),
                }
            }
            _ => panic!("unexpected Compose fixture request: {method} {path}"),
        }
    }
}

#[test]
fn docker_compose_worked_examples_use_the_documented_arguments() {
    let fixture = Fixture::new("compose-examples");
    for (file, project, _) in PROJECTS {
        fs::write(fixture.root.join(file), format!(
            "name: {project}\nservices:\n  demo:\n    image: {IMAGE}\n    pull_policy: never\n    network_mode: none\n"
        )).unwrap();
    }
    // The optional plugin can live in an explicit test directory while the
    // CLI reads an empty config instead of developer contexts or credentials.
    let plugin_dir = std::env::var_os("IRONSHELL_TEST_COMPOSE_PLUGIN_DIR");
    if let Some(dir) = &plugin_dir {
        let dir = fs::canonicalize(dir).expect("resolve test Compose plugin directory");
        fs::write(
            fixture.root.join("docker-config/config.json"),
            json!({"cliPluginsExtraDirs": [dir]}).to_string(),
        )
        .unwrap();
    }

    let mut engine = ComposeEngine::default();
    let exercised = with_example_engine(
        |stream| engine.request(stream),
        |endpoint| {
            let version = isolated_container_command("docker", &fixture, &endpoint)
                .env("NO_PROXY", "127.0.0.1")
                .args(["compose", "version", "--short"])
                .output();
            if !version.as_ref().is_ok_and(|output| output.status.success()) {
                assert!(
                    plugin_dir.is_none(),
                    "configured Docker Compose plugin unavailable: {version:?}"
                );
                eprintln!(
                    "Docker Compose plugin unavailable under isolated Docker config: {version:?}"
                );
                return false;
            }
            let env = [
                ("DOCKER_HOST", endpoint),
                ("NO_PROXY", "127.0.0.1".into()),
                ("COMPOSE_ANSI", "never".into()),
                ("COMPOSE_PROGRESS", "plain".into()),
                ("IRONSHELL_WORKSPACE", fixture.ish_path("")),
                ("IRONSHELL_AUDIT_LOG", fixture.ish_path("audit.jsonl")),
                ("IRONSHELL_DATA_HOME", fixture.ish_path("data")),
            ];
            for name in [
                "docker_compose_up",
                "docker_compose_ps",
                "docker_compose_down",
            ] {
                for &(code, expected) in signature_of(name).unwrap().examples {
                    if !expected.starts_with("E_") {
                        let run = run_ish(&fixture, &["--deterministic", "-c", code], &env);
                        assert_example_result(name, code, expected, run);
                    }
                }
            }
            true
        },
    );
    if exercised {
        let ids = PROJECTS.map(|(_, _, id)| id);
        assert_eq!(engine.started, ids);
        assert_eq!(engine.removed, ids);
        assert!(engine.containers.is_empty());
    }
}
