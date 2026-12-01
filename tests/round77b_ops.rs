//! Round 77b: net_ports typed fields and UDP rows (round 76 ops M7), and the
//! gzip messages of `tail` and the gzip readers (ops L3, L4).

use iron_shell::builtins::call;
use iron_shell::env::Env;
use iron_shell::value::Value;
use std::io::Write;
use std::net::{TcpListener, UdpSocket};

fn call_builtin(name: &str, args: Vec<Value>) -> anyhow::Result<Value> {
    let mut env = Env::new();
    call(name, args, &mut env)
}

fn rows_of(name: &str) -> Option<Vec<Value>> {
    match call_builtin(name, vec![]) {
        Ok(Value::Array(rows)) => Some(rows),
        Ok(other) => panic!("{name} answered {other:?}"),
        // A host without the tool: the coded absence, tested elsewhere.
        Err(e) if e.to_string().contains("E_TOOL_MISSING") => None,
        Err(e) => panic!("{name} failed: {e}"),
    }
}

fn get<'a>(row: &'a Value, key: &str) -> &'a Value {
    match row {
        Value::Record(m) => m.get(key).unwrap_or_else(|| panic!("no {key} in {row:?}")),
        other => panic!("not a record: {other:?}"),
    }
}

#[test]
fn net_ports_rows_carry_typed_port_and_pid() {
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = tcp.local_addr().unwrap().port() as i64;
    let Some(rows) = rows_of("net_ports") else {
        return;
    };
    let row = rows
        .iter()
        .find(|r| {
            matches!(get(r, "port"), Value::Int(p) if *p == port)
                && get(r, "protocol") == &Value::Str("tcp".into())
        })
        .expect("the TCP listener is listed by its port");
    assert_eq!(get(row, "address"), &Value::Str("127.0.0.1".into()));
    assert_eq!(get(row, "state"), &Value::Str("LISTEN".into()));
    assert_eq!(get(row, "local"), &Value::Str(format!("127.0.0.1:{port}")));
    assert!(matches!(get(row, "peer_port"), Value::Null | Value::Int(0)));
    // The pid is known on Windows and, for our own sockets, on Linux.
    if cfg!(any(windows, target_os = "linux")) {
        assert_eq!(get(row, "pid"), &Value::Int(std::process::id() as i64));
        assert!(matches!(get(row, "process"), Value::Str(s) if !s.is_empty()));
    }
}

#[test]
fn net_ports_lists_udp_endpoints() {
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = udp.local_addr().unwrap().port() as i64;
    let Some(rows) = rows_of("net_ports") else {
        return;
    };
    let row = rows
        .iter()
        .find(|r| {
            matches!(get(r, "port"), Value::Int(p) if *p == port)
                && get(r, "protocol") == &Value::Str("udp".into())
        })
        .expect("the UDP socket is listed by its port");
    assert_eq!(get(row, "state"), &Value::Str("UNCONN".into()));
    if cfg!(any(windows, target_os = "linux")) {
        assert_eq!(get(row, "pid"), &Value::Int(std::process::id() as i64));
    }
}

#[test]
fn net_connections_rows_have_the_same_typed_fields() {
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let _ = tcp.local_addr().unwrap();
    let Some(rows) = rows_of("net_connections") else {
        return;
    };
    assert!(!rows.is_empty());
    for r in &rows {
        for key in [
            "address",
            "port",
            "peer_address",
            "peer_port",
            "pid",
            "process",
        ] {
            get(r, key);
        }
    }
}

fn temp(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("r77b-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(name)
}

fn gz(bytes: &[u8]) -> Vec<u8> {
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(bytes).unwrap();
    enc.finish().unwrap()
}

#[test]
fn tail_of_a_gz_file_names_gzip_read() {
    let p = temp("x.gz");
    std::fs::write(&p, gz(b"a\nb\nc\n")).unwrap();
    let e = call_builtin(
        "tail",
        vec![Value::Str(p.display().to_string()), Value::Int(2)],
    )
    .expect_err("tail of gzip bytes is refused");
    let text = format!("{e:?}");
    assert!(text.contains("gzip"), "{text}");
    assert!(text.contains("gzip_read"), "{text}");
}

#[test]
fn truncated_and_non_gzip_data_read_differently() {
    let whole = gz(&b"line\n".repeat(5000));
    let cut = temp("cut.gz");
    std::fs::write(&cut, &whole[..whole.len() / 2]).unwrap();
    let e = call_builtin("gzip_read", vec![Value::Str(cut.display().to_string())])
        .expect_err("truncated gzip");
    let text = format!("{e:?}");
    assert!(text.contains("ends early"), "{text}");

    let bad = temp("bad.gz");
    std::fs::write(&bad, b"this is plain text, not gzip at all").unwrap();
    let e = call_builtin("gzip_read", vec![Value::Str(bad.display().to_string())])
        .expect_err("not gzip");
    let text = format!("{e:?}");
    assert!(text.contains("not gzip data"), "{text}");
}
