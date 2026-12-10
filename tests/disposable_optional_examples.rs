//! Run the worked examples of builtins that need root, change the system or
//! need a Linux tool, as root in the disposable distro.
//!
//! The ordinary declaration tests skip these examples (`uses_fixture` in
//! `tests/fixtures/optional_example_projects.rs` lists every builtin here),
//! because each one captures packets, profiles a program, opens a network test,
//! logs in over ssh, creates accounts, services or mounts, installs packages,
//! builds and runs containers, debugs a program, installs a tool version, runs a
//! workflow, scans for vulnerabilities or opens a terminal UI. They need podman,
//! buildah, nftables, gdb, mtr-tiny and busybox-static installed in the distro
//! with apt, and lazygit, trivy, act and asdf from their GitHub releases in
//! /usr/local/bin, besides what it carries (tcpdump, perf, iperf3, sudo, sshd).
//! trivy downloads its vulnerability database on first use.
//! The tests below are `#[ignore]`d and call `disposable::require` first, so they
//! run only through `scripts/disposable_linux_tests.sh`. Each one builds what its
//! examples assume (the traffic, the server, the account, the disk image), runs
//! every worked example of its builtins in this process, compares the result with
//! the one the example claims, and removes what it built, also when it fails.

#[path = "support/disposable.rs"]
mod disposable;

use ironshell::env::Env;
use ironshell::signature::signature_of;
use ironshell::value::Value;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Every builtin whose worked examples run here, with the number of them.
const BUILTINS: &[(&str, usize)] = &[
    ("monitor_tcpdump", 2),
    ("monitor_perf_record", 2),
    ("monitor_perf_stat", 2),
    ("iperf3_client", 2),
    ("iperf3_server", 2),
    ("sudo_exec", 2),
    ("ssh_exec", 2),
    ("scp_download", 2),
    ("scp_upload", 2),
    ("ssh_copy_id", 2),
    ("group_add", 2),
    ("user_add", 2),
    ("user_del", 2),
    ("svc_create", 2),
    ("fs_mount", 2),
    ("fs_unmount", 2),
    ("pkg_install", 2),
    ("pkg_remove", 2),
    ("pkg_add_source", 2),
    ("pkg_upgrade", 2),
    ("podman_build", 2),
    ("podman_run", 2),
    ("podman_ps", 2),
    ("podman_logs", 2),
    ("podman_rm", 2),
    ("buildah_build", 2),
    ("gdb_run", 2),
    ("mtr_trace", 2),
    ("asdf_install", 2),
    ("asdf_list", 2),
    ("act_run", 2),
    ("trivy_scan", 2),
    ("lazygit_open", 2),
];

fn worked_examples(builtin: &str) -> Vec<(&'static str, &'static str)> {
    signature_of(builtin)
        .unwrap_or_else(|| panic!("unknown builtin {builtin}"))
        .examples
        .iter()
        .copied()
        .filter(|(_, expected)| !expected.starts_with("E_"))
        .collect()
}

/// Whether a result is the one an example claims. The claim is the result as
/// `ish --deterministic` prints it, compared as JSON; a String result may also be
/// claimed as its bare text (`root`, `22`).
fn claimed(got: &Value, want: &str) -> bool {
    let expected: serde_json::Value =
        serde_json::from_str(want).unwrap_or_else(|_| serde_json::Value::from(want));
    got.to_json() == expected || matches!(got, Value::Str(text) if text == want)
}

/// A scratch working directory, and the shell's session state kept in it.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "ironshell-disposable-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("work")).unwrap();
        std::env::set_var("IRONSHELL_SESSION_DIR", root.join("session"));
        std::env::set_var("IRONSHELL_AUDIT_LOG", root.join("audit.jsonl"));
        std::env::set_current_dir(root.join("work")).unwrap();
        Self(root)
    }

    fn work(&self) -> PathBuf {
        self.0.join("work")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::env::set_current_dir("/");
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Run every worked example of `builtin` and return the ones whose result
/// differs from the claim.
fn wrong_results(builtin: &str) -> Vec<String> {
    let examples = worked_examples(builtin);
    let expected = BUILTINS
        .iter()
        .find(|(name, _)| *name == builtin)
        .map(|(_, n)| *n)
        .unwrap_or_else(|| panic!("{builtin} is not listed in BUILTINS"));
    assert_eq!(examples.len(), expected, "{builtin}: worked examples");
    let mut wrong = Vec::new();
    for (code, want) in examples {
        let stmts = ironshell::parser::parse_program(code)
            .unwrap_or_else(|e| panic!("{builtin}: {code}: {e}"));
        let got = match ironshell::eval::eval_program(&stmts, &mut Env::new()) {
            Ok(value) => value,
            Err(e) => {
                wrong.push(format!("{builtin}: {code}\n    failed: {e}"));
                continue;
            }
        };
        if !claimed(&got, want) {
            wrong.push(format!(
                "{builtin}: {code}\n    claims {want}, gives {}",
                got.to_json()
            ));
        }
    }
    wrong
}

fn check(builtins: &[&str]) {
    let wrong: Vec<String> = builtins.iter().flat_map(|b| wrong_results(b)).collect();
    assert!(
        wrong.is_empty(),
        "{} examples claim the wrong result:\n  {}",
        wrong.len(),
        wrong.join("\n  ")
    );
}

/// Run a fixture command through `sh -c`; it must succeed.
fn sh(script: &str) {
    let out = Command::new("sh")
        .args(["-c", script])
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("sh -c {script}: {e}"));
    assert!(
        out.status.success(),
        "sh -c {script}\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Run a cleanup command; its failure is ignored (the thing may not exist).
fn sh_quiet(script: &str) {
    let _ = Command::new("sh")
        .args(["-c", script])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// A program the fixture started, killed when the guard goes.
struct Peer(Child);

impl Peer {
    fn start(program: &str, args: &[&str]) -> Self {
        Self(
            Command::new(program)
                .args(args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap_or_else(|e| panic!("start {program}: {e}")),
        )
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Whether a TCP socket listens on `port`, read from `ss` rather than by
/// connecting: iperf3's one-test server (`-1`) takes any connection as its one
/// client, so a probe would use it up.
fn listening(port: u16) -> bool {
    Command::new("ss")
        .args(["-ltnH", &format!("sport = :{port}")])
        .stdin(Stdio::null())
        .output()
        .map(|out| !out.stdout.is_empty())
        .unwrap_or(false)
}

fn wait_for_port(port: u16) {
    let started = Instant::now();
    while !listening(port) {
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "nothing listens on 127.0.0.1:{port}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A thread that does `work` until the guard goes.
struct Background {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Background {
    fn start(work: impl Fn(&AtomicBool) + Send + 'static) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let thread = std::thread::spawn(move || work(&flag));
        Self {
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for Background {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[test]
fn every_listed_builtin_is_skipped_by_the_ordinary_declaration_tests() {
    // The examples change the machine, so the ordinary suites must not run them:
    // `uses_fixture` names each builtin. This reads the source, since that
    // function belongs to another test crate.
    let source = include_str!("fixtures/optional_example_projects.rs").replace("\r\n", "\n");
    let start = source.find("fn uses_fixture").expect("uses_fixture");
    let body = &source[start..start + source[start..].find("\n}\n").unwrap()];
    for (builtin, count) in BUILTINS {
        assert!(
            body.contains(&format!("\"{builtin}\"")),
            "{builtin} is not listed in uses_fixture"
        );
        assert_eq!(worked_examples(builtin).len(), *count, "{builtin}");
    }
}

#[test]
#[ignore = "disposable environment only: scripts/disposable_linux_tests.sh"]
fn packet_capture_examples() {
    disposable::require();
    let _scratch = Scratch::new("tcpdump");
    // Datagrams to the discard port on loopback, 50 a second, so every capture
    // has packets to count.
    let _traffic = Background::start(|stop| {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        while !stop.load(Ordering::SeqCst) {
            let _ = socket.send_to(b"example", "127.0.0.1:9");
            std::thread::sleep(Duration::from_millis(20));
        }
    });
    check(&["monitor_tcpdump"]);
}

#[test]
#[ignore = "disposable environment only: scripts/disposable_linux_tests.sh"]
fn profiling_examples() {
    disposable::require();
    let _scratch = Scratch::new("perf");
    check(&["monitor_perf_record", "monitor_perf_stat"]);
}

#[test]
#[ignore = "disposable environment only: scripts/disposable_linux_tests.sh"]
fn bandwidth_examples() {
    disposable::require();
    let _scratch = Scratch::new("iperf3");
    {
        // Servers for the client examples: one test each, on 5201 and 5202.
        let _default = Peer::start("iperf3", &["-s", "-1", "-p", "5201"]);
        let _other = Peer::start("iperf3", &["-s", "-1", "-p", "5202"]);
        wait_for_port(5201);
        wait_for_port(5202);
        check(&["iperf3_client"]);
    }
    // Clients for the server examples: each sends 1 MiB once its port answers.
    let clients: Vec<Background> = ["5201", "5202"]
        .into_iter()
        .map(|port| {
            Background::start(move |stop| {
                let deadline = Instant::now() + Duration::from_secs(60);
                while !stop.load(Ordering::SeqCst) && Instant::now() < deadline {
                    if listening(port.parse().unwrap()) {
                        let sent = Command::new("iperf3")
                            .args(["-c", "127.0.0.1", "-p", port, "-n", "1M"])
                            .stdin(Stdio::null())
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .status()
                            .map(|s| s.success())
                            .unwrap_or(false);
                        if sent {
                            return;
                        }
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            })
        })
        .collect();
    check(&["iperf3_server"]);
    drop(clients);
}

#[test]
#[ignore = "disposable environment only: scripts/disposable_linux_tests.sh"]
fn sudo_examples() {
    disposable::require();
    let _scratch = Scratch::new("sudo");
    check(&["sudo_exec"]);
}

/// The ssh examples' world: the account `deploy` on the host `build-host`
/// (127.0.0.1), reached on port 22 (the distro's sshd) and 2222 (a second sshd),
/// with this account's keys. Everything it changes is put back on drop.
struct SshWorld {
    dir: PathBuf,
    hosts: String,
    root_ssh: Vec<(PathBuf, Vec<u8>)>,
    _sshd: Option<Peer>,
}

const SSH_DIR: &str = "/root/.ssh";

/// Remove the `deploy` account. The distro's sshd (with PAM) leaves the
/// account's session processes for a moment after a login ends, and userdel
/// refuses an account that is running anything, so they are ended first and the
/// removal is retried for a few seconds.
fn remove_deploy() {
    for _ in 0..20 {
        sh_quiet("pkill -KILL -u deploy");
        let removed = Command::new("sh")
            .args(["-c", "userdel -r deploy"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        let gone = !Command::new("getent")
            .args(["passwd", "deploy"])
            .stdout(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if removed || gone {
            return;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

impl SshWorld {
    fn new(work: &Path) -> Self {
        let dir = PathBuf::from("/tmp/ironshell-example-ssh");
        sh_quiet(&format!("rm -rf {}", dir.display()));
        std::fs::create_dir_all(&dir).unwrap();
        let hosts = std::fs::read_to_string("/etc/hosts").unwrap();
        std::fs::create_dir_all(SSH_DIR).unwrap();
        let root_ssh = std::fs::read_dir(SSH_DIR)
            .unwrap()
            .map(|e| {
                let path = e.unwrap().path();
                let bytes = std::fs::read(&path).unwrap();
                (path, bytes)
            })
            .collect();
        let mut world = Self {
            dir,
            hosts,
            root_ssh,
            _sshd: None,
        };
        remove_deploy();
        // useradd leaves the password locked (`!`), and an sshd without PAM refuses
        // a locked account even for a key: `*` is no usable password, not a lock.
        sh("useradd -m -s /bin/sh deploy && usermod -p '*' deploy");
        std::fs::write(
            "/etc/hosts",
            format!("{}127.0.0.1 build-host\n", world.hosts),
        )
        .unwrap();
        // Two identities: id_ecdsa is already authorized for deploy, and is what
        // the examples log in with; id_ed25519 is the key ssh_copy_id installs
        // when no key file is named.
        let d = world.dir.display().to_string();
        sh(&format!(
            "rm -f {SSH_DIR}/id_ecdsa* {SSH_DIR}/id_ed25519* && \
             ssh-keygen -q -t ecdsa -N '' -C admin@example -f {SSH_DIR}/id_ecdsa && \
             ssh-keygen -q -t ed25519 -N '' -C ci@example -f {SSH_DIR}/id_ed25519 && \
             ssh-keygen -q -t ed25519 -N '' -C release@example -f {d}/release_key && \
             install -d -m 700 -o deploy -g deploy /home/deploy/.ssh && \
             install -m 600 -o deploy -g deploy {SSH_DIR}/id_ecdsa.pub /home/deploy/.ssh/authorized_keys && \
             ssh-keygen -q -t ed25519 -N '' -f {d}/host_key && \
             mkdir -p /run/sshd /srv/reports && \
             echo 'builds: 12 passed' > /srv/reports/summary.txt && chmod 644 /srv/reports/summary.txt"
        ));
        std::fs::write(
            world.dir.join("sshd_config"),
            format!(
                "Port 2222\nListenAddress 127.0.0.1\nHostKey {d}/host_key\nPidFile {d}/sshd.pid\n\
                 PasswordAuthentication no\nKbdInteractiveAuthentication no\nUsePAM no\n\
                 AuthorizedKeysFile .ssh/authorized_keys\n\
                 Subsystem sftp /usr/lib/openssh/sftp-server\n"
            ),
        )
        .unwrap();
        world._sshd = Some(Peer::start(
            "/usr/sbin/sshd",
            &["-D", "-e", "-f", &format!("{d}/sshd_config")],
        ));
        wait_for_port(2222);
        wait_for_port(22);
        sh(&format!(
            "ssh-keyscan -p 22 build-host > {SSH_DIR}/known_hosts 2>/dev/null && \
             ssh-keyscan -p 2222 build-host >> {SSH_DIR}/known_hosts 2>/dev/null && \
             test -s {SSH_DIR}/known_hosts"
        ));
        std::fs::copy(
            world.dir.join("release_key.pub"),
            work.join("release_key.pub"),
        )
        .unwrap();
        std::fs::write(work.join("notes.txt"), "release notes draft\n").unwrap();
        world
    }
}

impl Drop for SshWorld {
    fn drop(&mut self) {
        self._sshd = None;
        let _ = std::fs::write("/etc/hosts", &self.hosts);
        if let Ok(entries) = std::fs::read_dir(SSH_DIR) {
            for entry in entries.flatten() {
                let _ = std::fs::remove_file(entry.path());
            }
        }
        for (path, bytes) in &self.root_ssh {
            let _ = std::fs::write(path, bytes);
        }
        remove_deploy();
        sh_quiet("rm -rf /srv/reports");
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
#[ignore = "disposable environment only: scripts/disposable_linux_tests.sh"]
fn ssh_examples() {
    disposable::require();
    let scratch = Scratch::new("ssh");
    let world = SshWorld::new(&scratch.work());
    check(&["ssh_exec", "scp_download", "scp_upload", "ssh_copy_id"]);
    drop(world);
    let left = Command::new("getent")
        .args(["passwd", "deploy"])
        .stdout(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    assert!(!left, "the deploy account outlived the fixture");
}

const ACCOUNTS: &[&str] = &["example-ci", "example-svc", "example-old", "example-temp"];
const GROUPS: &[&str] = &["example-builders", "example-release"];

fn remove_accounts() {
    for name in ACCOUNTS {
        sh_quiet(&format!("userdel -r {name}"));
    }
    for name in GROUPS {
        sh_quiet(&format!("groupdel {name}"));
    }
}

struct Accounts;

impl Drop for Accounts {
    fn drop(&mut self) {
        remove_accounts();
    }
}

#[test]
#[ignore = "disposable environment only: scripts/disposable_linux_tests.sh"]
fn account_examples() {
    disposable::require();
    let _scratch = Scratch::new("accounts");
    remove_accounts();
    let _accounts = Accounts;
    check(&["group_add", "user_add", "user_del"]);
}

const UNITS: &[&str] = &["ironshell-example-ticker", "ironshell-example-worker"];

struct Units;

impl Drop for Units {
    fn drop(&mut self) {
        for unit in UNITS {
            sh_quiet(&format!(
                "systemctl disable --now {unit}.service; rm -f /etc/systemd/system/{unit}.service"
            ));
        }
        sh_quiet("systemctl daemon-reload");
    }
}

#[test]
#[ignore = "disposable environment only: scripts/disposable_linux_tests.sh"]
fn service_examples() {
    disposable::require();
    let _scratch = Scratch::new("services");
    drop(Units);
    let _units = Units;
    check(&["svc_create"]);
}

const MOUNTS: &[&str] = &[
    "/mnt/example-data",
    "/mnt/example-archive",
    "/mnt/example-scratch",
];

struct Disks;

impl Disks {
    fn new() -> Self {
        drop(Disks);
        let mut script = String::from("mkdir -p /srv/disks");
        for image in ["data", "archive", "scratch"] {
            script.push_str(&format!(
                " && truncate -s 16M /srv/disks/{image}.img && mkfs.ext4 -q -F /srv/disks/{image}.img"
            ));
        }
        for mount in MOUNTS {
            script.push_str(&format!(" && mkdir -p {mount}"));
        }
        sh(&script);
        Disks
    }
}

impl Drop for Disks {
    fn drop(&mut self) {
        for mount in MOUNTS {
            sh_quiet(&format!(
                "while mountpoint -q {mount}; do umount -l {mount} || break; done; rmdir {mount}"
            ));
        }
        sh_quiet("rm -rf /srv/disks");
    }
}

#[test]
#[ignore = "disposable environment only: scripts/disposable_linux_tests.sh"]
fn mount_examples() {
    disposable::require();
    let _scratch = Scratch::new("mounts");
    let _disks = Disks::new();
    check(&["fs_mount", "fs_unmount"]);
}

const PACKAGES: &[&str] = &["hello", "figlet"];
const SOURCES: &[&str] = &["example-backports", "example-updates"];

struct Packages;

impl Drop for Packages {
    fn drop(&mut self) {
        sh_quiet(&format!(
            "DEBIAN_FRONTEND=noninteractive apt-get purge -y -q {}",
            PACKAGES.join(" ")
        ));
        let mut changed = false;
        for source in SOURCES {
            let path = format!("/etc/apt/sources.list.d/ironshell-{source}.list");
            changed |= std::fs::remove_file(path).is_ok();
        }
        if changed {
            sh_quiet("apt-get update -q");
        }
    }
}

#[test]
#[ignore = "disposable environment only: scripts/disposable_linux_tests.sh"]
fn package_examples() {
    disposable::require();
    let _scratch = Scratch::new("packages");
    drop(Packages);
    let _packages = Packages;
    check(&["pkg_install", "pkg_remove", "pkg_add_source", "pkg_upgrade"]);
}

/// The images the container examples build or run, all local: each is a static
/// busybox copied into an empty image, so no registry is reached.
const IMAGES: &[&str] = &[
    "localhost/example-tools:1",
    "localhost/example-tools:2",
    "localhost/example-notes:1",
    "localhost/example-notes:2",
];

const CONTAINERFILE: &str =
    "FROM scratch\nCOPY busybox /bin/busybox\nCMD [\"/bin/busybox\", \"echo\", \"ready\"]\n";

fn podman(args: &[&str]) {
    let out = Command::new("podman")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("podman {args:?}: {e}"));
    assert!(
        out.status.success(),
        "podman {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Remove every container. The disposable distro runs none but these.
fn remove_containers() {
    sh_quiet("podman rm -af -t 0");
}

/// The container examples' world: a Containerfile in the working directory and
/// in `tools/`, and the containers each builtin's examples name.
struct Containers;

impl Containers {
    fn new(work: &Path) -> Self {
        Self::remove();
        for dir in [work.to_path_buf(), work.join("tools")] {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("Containerfile"), CONTAINERFILE).unwrap();
            std::fs::copy("/usr/bin/busybox", dir.join("busybox")).unwrap();
        }
        Containers
    }

    fn remove() {
        remove_containers();
        sh_quiet(&format!("podman rmi -f {}", IMAGES.join(" ")));
    }
}

impl Drop for Containers {
    fn drop(&mut self) {
        Self::remove();
    }
}

#[test]
#[ignore = "disposable environment only: scripts/disposable_linux_tests.sh"]
fn container_examples() {
    disposable::require();
    let scratch = Scratch::new("containers");
    let _containers = Containers::new(&scratch.work());
    check(&["podman_build", "buildah_build"]);
    let image = IMAGES[0];
    podman(&["build", "-q", "-t", image, "."]);
    check(&["podman_run"]);

    remove_containers();
    let sleep = ["/bin/busybox", "sleep", "600"];
    podman(&[&["run", "-d", "--name", "example-web", image][..], &sleep].concat());
    podman(&[
        "run",
        "--name",
        "example-job",
        image,
        "/bin/busybox",
        "true",
    ]);
    check(&["podman_ps"]);

    remove_containers();
    podman(&[
        "run",
        "--name",
        "example-logs",
        image,
        "/bin/busybox",
        "sh",
        "-c",
        "echo preparing; echo ready",
    ]);
    check(&["podman_logs"]);

    remove_containers();
    podman(&[
        "run",
        "--name",
        "example-stopped",
        image,
        "/bin/busybox",
        "true",
    ]);
    podman(
        &[
            &[
                "run",
                "-d",
                "--stop-timeout",
                "1",
                "--name",
                "example-running",
                image,
            ][..],
            &sleep,
        ]
        .concat(),
    );
    check(&["podman_rm"]);
}

#[test]
#[ignore = "disposable environment only: scripts/disposable_linux_tests.sh"]
fn debugger_examples() {
    disposable::require();
    let _scratch = Scratch::new("gdb");
    check(&["gdb_run"]);
}

#[test]
#[ignore = "disposable environment only: scripts/disposable_linux_tests.sh"]
fn route_examples() {
    disposable::require();
    let _scratch = Scratch::new("mtr");
    check(&["mtr_trace"]);
}

/// Commit everything in the working directory to a new Git repository.
fn commit_work(message: &str) {
    sh(&format!(
        "git init -q && git add -A && git -c user.name=Example \
         -c user.email=example@example.invalid commit -qm '{message}'"
    ));
}

#[test]
#[ignore = "disposable environment only: scripts/disposable_linux_tests.sh"]
fn version_manager_examples() {
    disposable::require();
    let scratch = Scratch::new("asdf");
    // asdf keeps its plugins and installs here, inside the scratch directory.
    std::env::set_var("ASDF_DATA_DIR", scratch.0.join("asdf-data"));
    // A plugin of its own, in a local Git repository: it lists 1.0.0 and 1.1.0
    // and installs a script that prints its version. Nothing is downloaded.
    let plugin = scratch.0.join("example-tool-plugin");
    std::fs::create_dir_all(plugin.join("bin")).unwrap();
    std::fs::write(
        plugin.join("bin/list-all"),
        "#!/bin/sh\necho \"1.0.0 1.1.0\"\n",
    )
    .unwrap();
    std::fs::write(
        plugin.join("bin/install"),
        "#!/bin/sh\nmkdir -p \"$ASDF_INSTALL_PATH/bin\"\n\
         printf '#!/bin/sh\\necho \"example-tool %s\"\\n' \"$ASDF_INSTALL_VERSION\" \
         > \"$ASDF_INSTALL_PATH/bin/example-tool\"\n\
         chmod +x \"$ASDF_INSTALL_PATH/bin/example-tool\"\n",
    )
    .unwrap();
    sh(&format!(
        "chmod +x {p}/bin/list-all {p}/bin/install && cd {p} && \
         git init -q && git add -A && git -c user.name=Example \
         -c user.email=example@example.invalid commit -qm plugin && \
         asdf plugin add example-tool {p}",
        p = plugin.display()
    ));
    check(&["asdf_install", "asdf_list"]);
    std::env::remove_var("ASDF_DATA_DIR");
}

#[test]
#[ignore = "disposable environment only: scripts/disposable_linux_tests.sh"]
fn workflow_examples() {
    disposable::require();
    let scratch = Scratch::new("act");
    let work = scratch.work();
    std::fs::create_dir_all(work.join(".github/workflows")).unwrap();
    std::fs::write(
        work.join(".github/workflows/ci.yml"),
        "on: [push, workflow_dispatch]\njobs:\n  report:\n    runs-on: ubuntu-latest\n    \
         steps:\n      - run: echo \"event=$GITHUB_EVENT_NAME\"\n",
    )
    .unwrap();
    commit_work("ci");
    // act's own config maps ubuntu-latest to this machine, so the job runs
    // without Docker; with no config file act would ask which image to use.
    let config = scratch.0.join("config");
    std::fs::create_dir_all(config.join("act")).unwrap();
    std::fs::write(config.join("act/actrc"), "-P ubuntu-latest=-self-hosted\n").unwrap();
    std::env::set_var("XDG_CONFIG_HOME", &config);
    check(&["act_run"]);
    std::env::remove_var("XDG_CONFIG_HOME");
}

#[test]
#[ignore = "disposable environment only: scripts/disposable_linux_tests.sh"]
fn scan_examples() {
    disposable::require();
    let scratch = Scratch::new("trivy");
    let work = scratch.work();
    std::fs::create_dir_all(work.join("service")).unwrap();
    std::fs::write(work.join("requirements.txt"), "django==1.11.0\n").unwrap();
    std::fs::write(work.join("service/requirements.txt"), "flask==0.12\n").unwrap();
    check(&["trivy_scan"]);
}

/// Set in the copy of this test that runs one lazygit example inside a pseudo
/// terminal: the index of the example.
const TERMINAL_CASE: &str = "IRONSHELL_DISPOSABLE_TERMINAL_CASE";

/// The answer a VT220 gives to the primary device-attributes query (ESC [ c).
/// lazygit asks it at start and draws nothing until it is answered.
const DEVICE_ATTRIBUTES: &[u8] = b"\x1b[?62;22c";

#[test]
#[ignore = "disposable environment only: scripts/disposable_linux_tests.sh"]
fn terminal_examples() {
    disposable::require();
    let examples = worked_examples("lazygit_open");
    if let Ok(case) = std::env::var(TERMINAL_CASE) {
        // Inside the pseudo terminal: run the one example in this process.
        let (code, want) = examples[case.parse::<usize>().unwrap()];
        let stmts = ironshell::parser::parse_program(code).unwrap();
        let got = ironshell::eval::eval_program(&stmts, &mut Env::new())
            .unwrap_or_else(|e| panic!("lazygit_open: {code}: {e}"));
        assert!(
            claimed(&got, want),
            "lazygit_open: {code}\n    claims {want}, gives {}",
            got.to_json()
        );
        println!("terminal-example-ok");
        return;
    }
    let scratch = Scratch::new("lazygit");
    let work = scratch.work();
    std::fs::write(work.join("README.md"), "# example\n").unwrap();
    commit_work("readme");
    // A second repository inside the first, for the example that names a path.
    let lib = work.join("vendor/lib");
    std::fs::create_dir_all(&lib).unwrap();
    std::fs::write(lib.join("lib.go"), "package lib\n").unwrap();
    sh(&format!(
        "cd {} && git init -q && git add -A && git -c user.name=Example \
         -c user.email=example@example.invalid commit -qm lib",
        lib.display()
    ));
    let config = scratch.0.join("lazygit.yml");
    std::fs::write(&config, "disableStartupPopups: true\n").unwrap();
    let exe = std::env::current_exe().unwrap();
    for case in 0..examples.len() {
        let typescript = scratch.0.join(format!("typescript-{case}"));
        let command = format!(
            "stty rows 40 cols 120; {} --ignored --exact terminal_examples --nocapture",
            exe.display()
        );
        let mut child = Command::new("script")
            .args(["-q", "-e", "-c", &command])
            .arg(&typescript)
            .env(TERMINAL_CASE, case.to_string())
            .env("LG_CONFIG_FILE", &config)
            .env("TERM", "xterm-256color")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start script");
        let mut keys = child.stdin.take().unwrap();
        // The keys wait in the terminal until lazygit reads them: the answer
        // to its query, then q until it has quit.
        use std::io::Write;
        std::thread::sleep(Duration::from_secs(2));
        let _ = keys.write_all(DEVICE_ATTRIBUTES);
        let deadline = Instant::now() + Duration::from_secs(60);
        let status = loop {
            std::thread::sleep(Duration::from_secs(2));
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                break child.wait().unwrap();
            }
            let _ = keys.write_all(b"q");
        };
        drop(keys);
        let screen =
            String::from_utf8_lossy(&std::fs::read(&typescript).unwrap_or_default()).into_owned();
        assert!(
            status.success() && screen.contains("terminal-example-ok"),
            "lazygit_open example {case} ({status}):\n{}",
            screen
                .chars()
                .filter(|c| !c.is_control() || *c == '\n')
                .collect::<String>()
        );
    }
}
