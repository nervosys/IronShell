//! Run the Kubernetes lifecycle examples against synthetic objects on loopback.

use super::{
    example_kubeconfig, kubectl_present, read_api_request, run_namespace_example, serve_api,
    write_api_response, ApiRequest, Fixture,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value as Json};
use sha1::{Digest, Sha1};
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;

const MANIFEST: &str =
    "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: example-config\ndata:\n  greeting: Hello\n";

struct Lifecycle {
    namespace: &'static str,
    replicas: u64,
    annotations: Json,
    configmap: Option<Json>,
}

impl Lifecycle {
    fn deployment(&self) -> Json {
        json!({
            "apiVersion": "apps/v1", "kind": "Deployment",
            "metadata": {"name": "example-web", "namespace": self.namespace,
                         "generation": 1, "resourceVersion": "1"},
            "spec": {
                "replicas": self.replicas,
                "selector": {"matchLabels": {"app": "example"}},
                "template": {
                    "metadata": {"labels": {"app": "example"}, "annotations": self.annotations},
                    "spec": {"containers": [{"name": "main", "image": "fixture"}]},
                },
            },
            "status": {"observedGeneration": 1, "replicas": self.replicas,
                       "updatedReplicas": self.replicas, "availableReplicas": self.replicas},
        })
    }

    fn serve(&mut self, mut stream: TcpStream) {
        let request = read_api_request(&mut stream);
        let target = request.target.as_str();
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let path = path.trim_end_matches('/');
        if let Some((base, rest)) = path.split_once("/namespaces/") {
            let (namespace, resource) = rest.split_once('/').unwrap_or((rest, ""));
            assert_eq!(
                namespace, self.namespace,
                "kubectl addressed the wrong namespace"
            );
            if resource == "pods/example-pod/exec" {
                assert_eq!(base, "/api/v1");
                reply_exec(&mut stream, &request, query, self.namespace);
                return;
            }
            if (base, resource, request.method.as_str()) == ("/apis/apps/v1", "deployments", "GET")
                && url::form_urlencoded::parse(query.as_bytes())
                    .any(|(key, value)| key == "watch" && value == "true")
            {
                self.watch_deployment(&mut stream, query);
                return;
            }
            let (status, body) = self.namespaced(&request, base, resource);
            write_api_response(&mut stream, status, "application/json", &body.to_string());
        } else {
            assert_eq!(request.method, "GET", "Kubernetes discovery is read-only");
            let (status, body) = discovery(path);
            write_api_response(&mut stream, status, "application/json", &body.to_string());
        }
    }

    fn watch_deployment(&self, stream: &mut TcpStream, query: &str) {
        assert!(
            url::form_urlencoded::parse(query.as_bytes()).any(|(key, value)| {
                key == "fieldSelector" && value == "metadata.name=example-web"
            })
        );
        let event = json!({"type": "ADDED", "object": self.deployment()});
        let bookmark = json!({"type": "BOOKMARK", "object": {
            "apiVersion": "apps/v1", "kind": "Deployment",
            "metadata": {"resourceVersion": "1", "annotations": {"k8s.io/initial-events-end": "true"}},
        }});
        write_api_response(
            stream,
            "200 OK",
            "application/json",
            &format!("{event}\n{bookmark}\n"),
        );
    }

    fn namespaced(
        &mut self,
        request: &ApiRequest,
        base: &str,
        resource: &str,
    ) -> (&'static str, Json) {
        let ns = self.namespace;
        let reply = match (request.method.as_str(), base, resource) {
            ("GET", "/api/v1", "") => json!({
                "apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns},
                "status": {"phase": "Active"},
            }),
            ("GET", "/api/v1", "secrets") => json!({
                "apiVersion": "v1", "kind": "SecretList", "items": [{
                    "apiVersion": "v1", "kind": "Secret", "type": "Opaque",
                    "metadata": {"name": format!("{ns}-demo-secret"), "namespace": ns},
                    "data": {"fixture": "bm90LWEtdG9rZW4="},
                }],
            }),
            ("GET", "/api/v1", "pods/example-pod") => json!({
                "apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": "example-pod", "namespace": ns},
                "spec": {"containers": [{"name": "main", "image": "fixture"}]},
                "status": {"phase": "Running"},
            }),
            ("GET", "/apis/metrics.k8s.io/v1beta1", "pods") => {
                let (cpu, memory) = if ns == "default" {
                    ("10m", "32Mi")
                } else {
                    ("25m", "64Mi")
                };
                json!({"apiVersion": "metrics.k8s.io/v1beta1", "kind": "PodMetricsList", "items": [{
                    "apiVersion": "metrics.k8s.io/v1beta1", "kind": "PodMetrics",
                    "metadata": {"name": format!("{ns}-demo-pod"), "namespace": ns},
                    "timestamp": "2026-12-04T12:00:00Z", "window": "30s",
                    "containers": [{"name": "main", "usage": {"cpu": cpu, "memory": memory}}],
                }]})
            }
            ("GET", "/apis/apps/v1", "deployments") => json!({
                "apiVersion": "apps/v1", "kind": "DeploymentList",
                "metadata": {"resourceVersion": "1"}, "items": [self.deployment()],
            }),
            ("GET", "/apis/apps/v1", "deployments/example-web") => self.deployment(),
            ("PATCH", "/apis/apps/v1", "deployments/example-web") => {
                let patch: Json = serde_json::from_slice(&request.body).expect("restart patch");
                self.annotations = patch["spec"]["template"]["metadata"]["annotations"].clone();
                assert!(self.annotations["kubectl.kubernetes.io/restartedAt"].is_string());
                self.deployment()
            }
            (
                method @ ("GET" | "PATCH" | "PUT"),
                "/apis/apps/v1",
                "deployments/example-web/scale",
            ) => {
                if method != "GET" {
                    let scale: Json = serde_json::from_slice(&request.body).expect("scale update");
                    self.replicas = scale["spec"]["replicas"].as_u64().expect("replica count");
                }
                json!({"apiVersion": "autoscaling/v1", "kind": "Scale",
                       "metadata": {"name": "example-web", "namespace": ns, "resourceVersion": "1"},
                       "spec": {"replicas": self.replicas}, "status": {"replicas": self.replicas}})
            }
            ("POST", "/api/v1", "configmaps") => {
                let mut record: Json =
                    serde_json::from_slice(&request.body).expect("applied ConfigMap");
                assert_eq!(record["kind"], "ConfigMap");
                assert_eq!(record["metadata"]["name"], "example-config");
                assert_eq!(record["metadata"]["namespace"], ns);
                assert_eq!(record["data"]["greeting"], "Hello");
                assert!(self.configmap.is_none(), "expected a ConfigMap creation");
                record["metadata"]["uid"] = json!(format!("{ns}-config"));
                record["metadata"]["resourceVersion"] = json!("1");
                self.configmap = Some(record.clone());
                return ("201 Created", record);
            }
            ("GET", "/api/v1", "configmaps/example-config") => {
                let Some(record) = &self.configmap else {
                    return not_found(resource);
                };
                record.clone()
            }
            ("DELETE", "/api/v1", "configmaps/example-config") => {
                assert!(
                    self.configmap.take().is_some(),
                    "expected an applied ConfigMap"
                );
                json!({"apiVersion": "v1", "kind": "Status", "status": "Success"})
            }
            _ => return not_found(&request.target),
        };
        ("200 OK", reply)
    }
}

fn reply_exec(stream: &mut TcpStream, request: &ApiRequest, query: &str, namespace: &str) {
    assert_eq!(request.method, "GET");
    assert_eq!(request.headers["upgrade"], "websocket");
    assert!(request.headers["sec-websocket-protocol"]
        .split(',')
        .any(|protocol| { protocol.trim() == "v5.channel.k8s.io" }));
    let output = format!("{namespace} pod ready");
    let argv: Vec<_> = url::form_urlencoded::parse(query.as_bytes())
        .filter_map(|(key, value)| (key == "command").then_some(value.into_owned()))
        .collect();
    assert_eq!(argv, ["printf", output.as_str()]);

    let key = &request.headers["sec-websocket-key"];
    let accept = STANDARD.encode(Sha1::digest(format!(
        "{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
    )));
    write!(
        stream,
        "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
         Sec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: v5.channel.k8s.io\r\n\r\n"
    )
    .unwrap();

    // Send a fixed stdout message (channel 1) and a successful exit status
    // (channel 3). The fixture never executes the supplied argv.
    let status = json!({"apiVersion": "v1", "kind": "Status", "status": "Success"}).to_string();
    for (channel, payload) in [(1, output.as_str()), (3, status.as_str())] {
        let len = u8::try_from(1 + payload.len()).expect("short WebSocket message");
        assert!(len < 126);
        stream.write_all(&[0x82, len, channel]).unwrap();
        stream.write_all(payload.as_bytes()).unwrap();
    }
    stream.write_all(&[0x88, 0x02, 0x03, 0xe8]).unwrap();
}

fn resource(name: &str, kind: &str, verbs: &[&str]) -> Json {
    json!({"name": name, "singularName": name.trim_end_matches('s'),
           "kind": kind, "namespaced": true, "verbs": verbs})
}

fn resource_list(group_version: &str, resources: &[Json]) -> Json {
    json!({"apiVersion": "v1", "kind": "APIResourceList",
           "groupVersion": group_version, "resources": resources})
}

fn discovery(path: &str) -> (&'static str, Json) {
    let response = match path {
        "/version" => json!({"major": "1", "minor": "37", "gitVersion": "v1.37.3"}),
        "/api" => json!({"apiVersion": "v1", "kind": "APIVersions", "versions": ["v1"]}),
        "/apis" => {
            let groups: Vec<_> = [("apps", "v1"), ("metrics.k8s.io", "v1beta1")]
                .into_iter()
                .map(|(name, version)| {
                    let info =
                        json!({"groupVersion": format!("{name}/{version}"), "version": version});
                    json!({"name": name, "versions": [info], "preferredVersion": info})
                })
                .collect();
            json!({"apiVersion": "v1", "kind": "APIGroupList", "groups": groups})
        }
        "/api/v1" => resource_list(
            "v1",
            &[
                resource(
                    "configmaps",
                    "ConfigMap",
                    &["get", "list", "create", "delete"],
                ),
                resource("secrets", "Secret", &["get", "list"]),
                resource("pods", "Pod", &["get", "list"]),
                json!({"name": "namespaces", "singularName": "namespace", "kind": "Namespace",
                   "namespaced": false, "verbs": ["get"]}),
            ],
        ),
        "/apis/apps/v1" => resource_list(
            "apps/v1",
            &[
                resource(
                    "deployments",
                    "Deployment",
                    &["get", "list", "watch", "patch"],
                ),
                json!({"name": "deployments/scale", "kind": "Scale", "namespaced": true,
                   "group": "autoscaling", "version": "v1", "verbs": ["get", "patch", "update"]}),
            ],
        ),
        "/apis/metrics.k8s.io/v1beta1" => resource_list(
            "metrics.k8s.io/v1beta1",
            &[resource("pods", "PodMetrics", &["get", "list"])],
        ),
        "/openapi/v3" => json!({"paths": {"api/v1": {"serverRelativeURL": "/openapi/v3/api/v1"}}}),
        "/openapi/v3/api/v1" => json!({
            "openapi": "3.0.0", "info": {"title": "Fixture", "version": "1"}, "paths": {
                "/api/v1/namespaces/{namespace}/configmaps/{name}": {"patch": {
                    "x-kubernetes-group-version-kind": {"group": "", "version": "v1", "kind": "ConfigMap"},
                    "parameters": [{"name": "fieldValidation", "in": "query", "schema": {"type": "string"}}],
                    "responses": {"200": {"description": "OK"}},
                }},
            },
        }),
        _ => return not_found(path),
    };
    ("200 OK", response)
}

fn not_found(path: &str) -> (&'static str, Json) {
    (
        "404 Not Found",
        json!({
            "apiVersion": "v1", "kind": "Status", "status": "Failure",
            "reason": "NotFound", "code": 404, "message": format!("Unknown fixture route: {path}"),
        }),
    )
}

#[test]
fn worked_lifecycle_examples_address_the_documented_namespace() {
    if !kubectl_present() {
        eprintln!("kubectl is required for the lifecycle loopback fixture");
        return;
    }
    for (index, namespace) in ["default", "staging"].into_iter().enumerate() {
        let fixture = Fixture::new(&format!("k8s-lifecycle-{namespace}"));
        std::fs::write(fixture.workspace.join("example-config.yaml"), MANIFEST).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        std::fs::write(
            &fixture.kubeconfig,
            example_kubeconfig(listener.local_addr().unwrap()),
        )
        .unwrap();
        let state = std::thread::scope(|scope| {
            let (stop, stopped) = mpsc::channel();
            let server = scope.spawn(move || {
                let mut state = Lifecycle {
                    namespace,
                    replicas: 1,
                    annotations: json!({}),
                    configmap: None,
                };
                serve_api(listener, stopped, |stream| state.serve(stream));
                state
            });
            for builtin in [
                "k8s_secrets",
                "k8s_top_pods",
                "k8s_scale",
                "k8s_rollout_restart",
                "k8s_rollout_status",
                "k8s_apply",
                "k8s_delete",
                "k8s_exec",
            ] {
                run_namespace_example(&fixture, builtin, index, |command| {
                    command.env("KUBECTL_REMOTE_COMMAND_WEBSOCKETS", "true");
                });
            }
            drop(stop);
            server.join().expect("finish Kubernetes lifecycle fixture")
        });
        assert_eq!(state.replicas, if namespace == "default" { 2 } else { 3 });
        assert!(state.annotations["kubectl.kubernetes.io/restartedAt"].is_string());
        assert!(
            state.configmap.is_none(),
            "deletion should remove the applied ConfigMap"
        );
    }
}
