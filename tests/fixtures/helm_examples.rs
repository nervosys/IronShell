//! Run the worked Helm lifecycle against a local release store.

use super::{
    example_kubeconfig, read_api_request, run_ish_configured, serve_api, write_api_response,
    ApiRequest, Fixture,
};
use iron_shell::signature::signature_of;
use serde_json::{json, Value as Json};
use std::collections::BTreeMap;
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::mpsc;

fn read_varint(bytes: &mut &[u8]) -> u64 {
    let mut value = 0;
    for shift in (0..64).step_by(7) {
        let (&byte, rest) = bytes.split_first().expect("complete protobuf varint");
        *bytes = rest;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return value;
        }
    }
    panic!("oversized protobuf varint");
}

fn byte_fields(mut bytes: &[u8]) -> impl Iterator<Item = (u64, &[u8])> {
    std::iter::from_fn(move || {
        while !bytes.is_empty() {
            let tag = read_varint(&mut bytes);
            match tag & 7 {
                0 => {
                    read_varint(&mut bytes);
                }
                1 => bytes = &bytes[8..],
                2 => {
                    let length = usize::try_from(read_varint(&mut bytes)).unwrap();
                    let (value, rest) = bytes.split_at(length);
                    bytes = rest;
                    return Some((tag >> 3, value));
                }
                5 => bytes = &bytes[4..],
                wire => panic!("unexpected protobuf wire type {wire}"),
            }
        }
        None
    })
}

fn field_bytes(bytes: &[u8], number: u64) -> &[u8] {
    byte_fields(bytes)
        .find_map(|(field, value)| (field == number).then_some(value))
        .unwrap_or_else(|| panic!("missing protobuf field {number}"))
}

fn field_text(bytes: &[u8], number: u64) -> &str {
    std::str::from_utf8(field_bytes(bytes, number)).expect("protobuf string")
}

fn string_map(bytes: &[u8], number: u64) -> Json {
    Json::Object(
        byte_fields(bytes)
            .filter(|(field, _)| *field == number)
            .map(|(_, entry)| (field_text(entry, 1).to_owned(), json!(field_text(entry, 2))))
            .collect(),
    )
}

fn configmap_from_wire(body: &[u8]) -> Json {
    let Some(envelope) = body.strip_prefix(b"k8s\0") else {
        return serde_json::from_slice(body).expect("JSON ConfigMap");
    };
    // runtime.Unknown.raw wraps v1.ConfigMap. Its ObjectMeta supplies the
    // release name and selectors; the data map holds Helm's encoded release.
    let object = field_bytes(envelope, 2);
    let metadata = field_bytes(object, 1);
    json!({
        "apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": field_text(metadata, 1), "labels": string_map(metadata, 11)},
        "data": string_map(object, 2),
    })
}

struct HelmApi {
    namespace: &'static str,
    configmaps: BTreeMap<String, Json>,
    created: usize,
}

impl HelmApi {
    fn serve(&mut self, mut stream: TcpStream) {
        let request = read_api_request(&mut stream);
        let (status, body) = self.respond(&request);
        write_api_response(&mut stream, status, "application/json", &body.to_string());
    }

    fn respond(&mut self, request: &ApiRequest) -> (&'static str, Json) {
        let (path, query) = request
            .target
            .split_once('?')
            .unwrap_or((&request.target, ""));
        let path = path.trim_end_matches('/');
        let method = request.method.as_str();
        if let Some(rest) = path.strip_prefix("/api/v1/namespaces/") {
            let (namespace, resource) = rest.split_once('/').expect("namespaced resource path");
            assert_eq!(
                namespace, self.namespace,
                "Helm addressed the wrong namespace"
            );
            let (plural, name) = resource.split_once('/').unwrap_or((resource, ""));
            assert_eq!(
                plural, "configmaps",
                "the chart only uses Helm's release storage"
            );
            return self.configmap(method, name, query, &request.body);
        }

        assert_eq!(method, "GET", "Helm discovery is read-only");
        let response = match path {
            "/version" => json!({"major": "1", "minor": "34", "gitVersion": "v1.34.0"}),
            "/api" => json!({"apiVersion": "v1", "kind": "APIVersions", "versions": ["v1"]}),
            "/apis" => json!({"apiVersion": "v1", "kind": "APIGroupList", "groups": []}),
            "/api/v1" => json!({
                "apiVersion": "v1", "kind": "APIResourceList", "groupVersion": "v1",
                "resources": [{"name": "configmaps", "singularName": "configmap",
                               "namespaced": true, "kind": "ConfigMap",
                               "verbs": ["get", "list", "create", "update", "delete"]}],
            }),
            _ => return not_found(path),
        };
        ("200 OK", response)
    }

    fn configmap(
        &mut self,
        method: &str,
        name: &str,
        query: &str,
        body: &[u8],
    ) -> (&'static str, Json) {
        match (method, name) {
            ("GET", "") => {
                let selector = url::form_urlencoded::parse(query.as_bytes())
                    .find_map(|(key, value)| (key == "labelSelector").then(|| value.into_owned()))
                    .unwrap_or_default();
                let labels: Vec<_> = selector
                    .split(',')
                    .filter(|term| !term.is_empty())
                    .map(|term| term.split_once('=').expect("Helm equality selector"))
                    .collect();
                let items: Vec<_> = self
                    .configmaps
                    .values()
                    .filter(|entry| {
                        labels
                            .iter()
                            .all(|(key, value)| entry["metadata"]["labels"][*key] == *value)
                    })
                    .collect();
                (
                    "200 OK",
                    json!({"apiVersion": "v1", "kind": "ConfigMapList",
                                 "metadata": {"resourceVersion": "1"}, "items": items}),
                )
            }
            ("GET", name) => self
                .configmaps
                .get(name)
                .map(|record| ("200 OK", record.clone()))
                .unwrap_or_else(|| not_found(name)),
            ("POST", "") | ("PUT", _) => {
                let mut record = configmap_from_wire(body);
                let key = record["metadata"]["name"]
                    .as_str()
                    .expect("release key")
                    .to_owned();
                assert_eq!(record["metadata"]["labels"]["owner"], "helm");
                record["metadata"]["namespace"] = json!(self.namespace);
                record["metadata"]["resourceVersion"] = json!("1");
                let status = if method == "POST" {
                    assert!(
                        !self.configmaps.contains_key(&key),
                        "duplicate release {key}"
                    );
                    self.created += 1;
                    "201 Created"
                } else {
                    assert_eq!(key, name);
                    if !self.configmaps.contains_key(name) {
                        return not_found(name);
                    }
                    "200 OK"
                };
                self.configmaps.insert(key, record.clone());
                (status, record)
            }
            ("DELETE", name) if self.configmaps.remove(name).is_some() => (
                "200 OK",
                json!({"apiVersion": "v1", "kind": "Status", "status": "Success"}),
            ),
            _ => not_found(name),
        }
    }
}

fn not_found(name: &str) -> (&'static str, Json) {
    (
        "404 Not Found",
        json!({
            "apiVersion": "v1", "kind": "Status", "status": "Failure", "reason": "NotFound",
            "code": 404, "message": format!("Unrecognized Helm fixture request: {name}"),
        }),
    )
}

fn write_chart(fixture: &Fixture) {
    let chart = fixture.workspace.join("chart");
    std::fs::create_dir_all(chart.join("templates")).unwrap();
    std::fs::write(
        chart.join("Chart.yaml"),
        "apiVersion: v2\nname: example\nversion: 0.1.0\n",
    )
    .unwrap();
    std::fs::write(chart.join("values.yaml"), "greeting: Hello\n").unwrap();
    std::fs::write(
        chart.join("templates/NOTES.txt"),
        "{{ .Values.greeting }} from {{ .Release.Namespace }} revision {{ .Release.Revision }}\n",
    )
    .unwrap();
}

fn configure_helm(command: &mut Command, fixture: &Fixture) {
    for (name, _) in std::env::vars_os() {
        if name
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with("HELM_")
        {
            command.env_remove(name);
        }
    }
    command
        .env("HELM_DRIVER", "configmap")
        .env("HELM_CACHE_HOME", fixture.root.join("helm-cache"))
        .env("HELM_CONFIG_HOME", fixture.root.join("helm-config"))
        .env("HELM_DATA_HOME", fixture.root.join("helm-data"));
}

#[test]
fn worked_examples_use_the_documented_helm_namespaces_and_values() {
    if !Command::new("helm")
        .args(["version", "--short"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
    {
        eprintln!("helm is required for the loopback example fixture");
        return;
    }

    for (index, namespace) in ["default", "staging"].into_iter().enumerate() {
        let fixture = Fixture::new(&format!("helm-examples-{namespace}"));
        write_chart(&fixture);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        std::fs::write(
            &fixture.kubeconfig,
            example_kubeconfig(listener.local_addr().unwrap()),
        )
        .unwrap();
        let api = std::thread::scope(|scope| {
            let (stop, stopped) = mpsc::channel();
            let server = scope.spawn(move || {
                let mut api = HelmApi {
                    namespace,
                    configmaps: BTreeMap::new(),
                    created: 0,
                };
                serve_api(listener, stopped, |stream| api.serve(stream));
                api
            });
            for builtin in [
                "helm_install",
                "helm_list",
                "helm_status",
                "helm_upgrade",
                "helm_uninstall",
            ] {
                let examples: Vec<_> = signature_of(builtin)
                    .unwrap()
                    .examples
                    .iter()
                    .filter(|(_, expected)| !expected.starts_with("E_"))
                    .collect();
                assert_eq!(examples.len(), 2, "{builtin} namespace examples");
                let &(code, expected) = examples[index];
                let run = run_ish_configured(
                    &fixture,
                    None,
                    &["--deterministic", "-c", code],
                    |command| configure_helm(command, &fixture),
                );
                assert!(run.success, "{builtin}: {code}\n{}", run.output);
                let actual: Json = serde_json::from_str(&run.output).unwrap();
                let expected = serde_json::from_str(expected).unwrap_or_else(|_| json!(expected));
                assert_eq!(actual, expected, "{builtin}: {code}");
            }
            drop(stop);
            server.join().expect("finish Helm loopback fixture")
        });
        assert_eq!(api.created, 2, "Helm should store both revisions");
        assert!(
            api.configmaps.is_empty(),
            "Helm should remove the release history"
        );
    }
}
