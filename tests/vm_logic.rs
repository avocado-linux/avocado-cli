//! Pure logic of `utils::vm`: routing decisions, the 9p share and path
//! translation, the Rubicon hub requests, the QEMU command line, endpoints,
//! the docker socket forwarder and the state directory.
//!
//! Nothing here starts a real QEMU, a real ssh or touches the network beyond
//! loopback. The code under test spawns `ssh` and `qemu-system-*` by name, so a
//! test that needs one puts a small recording shell script first on PATH. PATH,
//! HOME and a few `AVOCADO_*` variables are process-wide, so every test takes
//! one lock through [`Fixture`], which restores the environment on drop.

#![cfg(unix)]

use avocado_cli::utils::vm::config::VmConfig;
use avocado_cli::utils::vm::endpoint::Endpoint;
use avocado_cli::utils::vm::fdt::{self, Fdt, Node};
use avocado_cli::utils::vm::forward;
use avocado_cli::utils::vm::hub::{self, RubiconEntry};
use avocado_cli::utils::vm::manifest::Manifest;
use avocado_cli::utils::vm::qemu::{self, QemuConfig, VarSeed};
use avocado_cli::utils::vm::route::{ensure_routed_for_process, resolve_mode, RoutingMode};
use avocado_cli::utils::vm::share;
use avocado_cli::utils::vm::ssh::SshTarget;
use avocado_cli::utils::vm::state::{self, VmPaths};
use serde_json::json;
use std::ffi::OsString;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

static LOCK: Mutex<()> = Mutex::new(());

const UUID: &str = "0190c3a2-7b1e-7000-8000-000000000001";

/// One test's sandbox: a tempdir, the process-wide lock, and an environment
/// that is put back when the test ends.
struct Fixture {
    tmp: tempfile::TempDir,
    saved: Vec<(String, Option<OsString>)>,
    _guard: MutexGuard<'static, ()>,
}

impl Fixture {
    fn new() -> Self {
        let guard = LOCK.lock().unwrap_or_else(|p| p.into_inner());
        Self {
            tmp: tempfile::tempdir().unwrap(),
            saved: Vec::new(),
            _guard: guard,
        }
    }

    fn dir(&self) -> &Path {
        self.tmp.path()
    }

    fn set_env(&mut self, key: &str, value: impl AsRef<std::ffi::OsStr>) {
        self.saved.push((key.to_string(), std::env::var_os(key)));
        std::env::set_var(key, value);
    }

    fn set_home(&mut self) {
        let dir = self.dir().to_path_buf();
        self.set_env("HOME", dir);
    }

    fn unset_env(&mut self, key: &str) {
        self.saved.push((key.to_string(), std::env::var_os(key)));
        std::env::remove_var(key);
    }

    /// Put `bin_dir` first on PATH, keeping the rest so `cat`, `cp`, `sleep`
    /// stay reachable for the fake scripts.
    fn prepend_path(&mut self, bin_dir: &Path) {
        let old = std::env::var_os("PATH").unwrap_or_default();
        let mut parts = vec![bin_dir.to_path_buf()];
        parts.extend(std::env::split_paths(&old));
        self.set_env("PATH", std::env::join_paths(parts).unwrap());
    }

    /// A VmPaths rooted in this fixture's tempdir, created.
    fn paths(&self) -> VmPaths {
        let paths = VmPaths::at(self.dir().join("vm"));
        paths.ensure().unwrap();
        paths
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        for (key, value) in self.saved.drain(..).rev() {
            match value {
                Some(v) => std::env::set_var(&key, v),
                None => std::env::remove_var(&key),
            }
        }
    }
}

fn run<F: Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(f)
}

fn write_script(path: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, format!("#!/bin/sh\n{body}")).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// A fake `ssh` that records each call (argv one per line, stdin) under
/// `<dir>/ssh/` and answers from `reply.N` / `exit.N` files of the same dir.
/// Returns the directory the calls land in.
fn install_fake_ssh(fx: &mut Fixture) -> PathBuf {
    let bin = fx.dir().join("bin");
    let rec = fx.dir().join("ssh");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::create_dir_all(&rec).unwrap();
    write_script(
        &bin.join("ssh"),
        &format!(
            "d={}\n\
             n=$(( $(cat $d/count 2>/dev/null || echo 0) + 1 ))\n\
             echo $n > $d/count\n\
             printf '%s\\n' \"$@\" > $d/argv.$n\n\
             cat > $d/stdin.$n\n\
             [ -f $d/reply.$n ] && cat $d/reply.$n\n\
             exit $(cat $d/exit.$n 2>/dev/null || echo 0)\n",
            rec.display()
        ),
    );
    fx.prepend_path(&bin);
    rec
}

fn script_reply(rec: &Path, n: u32, stdout: &str, exit: i32) {
    std::fs::write(rec.join(format!("reply.{n}")), stdout).unwrap();
    std::fs::write(rec.join(format!("exit.{n}")), exit.to_string()).unwrap();
}

fn ssh_call(rec: &Path, n: u32) -> (Vec<String>, String) {
    let argv = std::fs::read_to_string(rec.join(format!("argv.{n}"))).unwrap();
    let stdin = std::fs::read_to_string(rec.join(format!("stdin.{n}"))).unwrap();
    (argv.lines().map(str::to_string).collect(), stdin)
}

fn ssh_call_count(rec: &Path) -> u32 {
    std::fs::read_to_string(rec.join("count"))
        .map(|s| s.trim().parse().unwrap())
        .unwrap_or(0)
}

// ---------------------------------------------------------------- route

#[test]
fn routing_is_not_applicable_on_a_host_without_docker_desktop() {
    let mut fx = Fixture::new();
    fx.set_env("AVOCADO_VM_AUTO_START", "0");
    // Whatever the flags, a Linux host never routes: not even the opt-outs
    // are reported, because the host check comes first.
    assert_eq!(resolve_mode(false, false), RoutingMode::NotApplicable);
    assert_eq!(resolve_mode(true, false), RoutingMode::NotApplicable);
    assert_eq!(resolve_mode(false, true), RoutingMode::NotApplicable);
}

#[test]
fn ensure_routed_leaves_docker_host_alone_on_a_linux_host() {
    let mut fx = Fixture::new();
    fx.unset_env("DOCKER_HOST");
    fx.set_home();
    let mode = run(ensure_routed_for_process(false, false)).unwrap();
    assert_eq!(mode, RoutingMode::NotApplicable);
    assert!(std::env::var_os("DOCKER_HOST").is_none());
    // Nothing was created in the (would-be) VM state dir either.
    assert!(!fx.dir().join(".avocado").exists());
}

// ---------------------------------------------------------------- state

#[test]
fn resolve_puts_the_state_dir_under_home() {
    let mut fx = Fixture::new();
    fx.set_home();
    let paths = VmPaths::resolve().unwrap();
    assert_eq!(paths.root, fx.dir().join(".avocado").join("vm"));
}

#[test]
fn ensure_creates_the_nested_state_dir_and_is_idempotent() {
    let fx = Fixture::new();
    let paths = VmPaths::at(fx.dir().join("a").join("b"));
    assert!(!paths.root.exists());
    paths.ensure().unwrap();
    assert!(paths.root.is_dir());
    paths.ensure().unwrap();
}

#[test]
fn ensure_names_the_directory_it_could_not_create() {
    let fx = Fixture::new();
    std::fs::write(fx.dir().join("file"), "x").unwrap();
    let paths = VmPaths::at(fx.dir().join("file").join("vm"));
    let err = format!("{:#}", paths.ensure().unwrap_err());
    assert!(err.contains("failed to create"), "{err}");
    assert!(err.contains("file/vm"), "{err}");
}

#[test]
fn every_state_file_has_its_documented_name() {
    let p = VmPaths::at("/s");
    let expected: Vec<(PathBuf, &str)> = vec![
        (p.manifest(), "/s/manifest.json"),
        (p.install_dir(), "/s/install"),
        (p.install_manifest(), "/s/install/manifest.json"),
        (p.rootfs(), "/s/rootfs.img"),
        (p.data_disk(), "/s/data.qcow2"),
        (p.var_disk(), "/s/var.btrfs"),
        (p.kernel(), "/s/kernel"),
        (p.initramfs(), "/s/initramfs"),
        (p.ssh_key(), "/s/ssh-key"),
        (p.ssh_pubkey(), "/s/ssh-key.pub"),
        (p.ssh_config(), "/s/ssh-config"),
        (p.known_hosts(), "/s/known_hosts"),
        (p.qmp_socket(), "/s/qmp.sock"),
        (p.qga_socket(), "/s/qga.sock"),
        (p.control_socket(), "/s/control.sock"),
        (p.serial_log(), "/s/serial.log"),
        (p.pid_file(), "/s/qemu.pid"),
        (p.tpm_dir(), "/s/tpm"),
        (p.tpm_socket(), "/s/tpm/swtpm-sock"),
        (p.lock_file(), "/s/lock"),
        (p.ssh_port_file(), "/s/ssh-port"),
        (p.docker_socket(), "/s/docker.sock"),
        (p.docker_port_file(), "/s/docker.port"),
        (p.docker_socket_internal(), "/s/docker.sock.internal"),
        (p.forwarder_pid(), "/s/forwarder.pid"),
        (p.supervisor_pid(), "/s/supervisor.pid"),
        (p.supervisor_log(), "/s/supervisor.log"),
        (p.internal_ssh_port_file(), "/s/internal-ssh-port"),
        (p.infra_ssh_port_file(), "/s/infra-ssh-port"),
        (p.docker_socket_stream(), "/s/docker-stream.sock"),
        (p.artifact_dir_file(), "/s/artifact-dir"),
        (p.config_file(), "/s/config.yaml"),
        (p.dtb_cache_dir(), "/s/dtb"),
        (p.instance_id_file(), "/s/instance-id"),
    ];
    for (got, want) in expected {
        assert_eq!(got, Path::new(want));
    }
    // The chardev endpoints are the Unix sockets on this host.
    assert_eq!(
        p.qmp_endpoint(),
        Endpoint::Unix(PathBuf::from("/s/qmp.sock"))
    );
    assert_eq!(
        p.qga_endpoint(),
        Endpoint::Unix(PathBuf::from("/s/qga.sock"))
    );
    assert_eq!(
        p.control_endpoint(),
        Endpoint::Unix(PathBuf::from("/s/control.sock"))
    );
    assert_eq!(p.docker_host().as_deref(), Some("unix:///s/docker.sock"));
}

#[test]
fn default_vm_source_prefers_the_last_chosen_dir_over_the_install() {
    let fx = Fixture::new();
    let paths = fx.paths();
    let dev = fx.dir().join("dev");
    std::fs::create_dir_all(paths.install_dir()).unwrap();
    std::fs::create_dir_all(&dev).unwrap();
    assert_eq!(paths.default_vm_source(), None);

    std::fs::write(paths.install_manifest(), "{}").unwrap();
    assert_eq!(paths.default_vm_source(), Some(paths.install_dir()));

    // A pointer to a dir without a manifest is ignored.
    paths.record_source(&dev);
    assert_eq!(paths.default_vm_source(), Some(paths.install_dir()));

    std::fs::write(dev.join("manifest.json"), "{}").unwrap();
    assert_eq!(paths.default_vm_source(), Some(dev.clone()));

    // A blank pointer falls back to the install too.
    std::fs::write(paths.artifact_dir_file(), "  \n").unwrap();
    assert_eq!(paths.default_vm_source(), Some(paths.install_dir()));
}

#[test]
fn select_install_points_the_source_at_the_install_only_when_it_has_a_manifest() {
    let fx = Fixture::new();
    let paths = fx.paths();
    std::fs::create_dir_all(paths.install_dir()).unwrap();
    paths.select_install();
    assert!(!paths.artifact_dir_file().exists());

    std::fs::write(paths.install_manifest(), "{}").unwrap();
    paths.select_install();
    assert_eq!(
        std::fs::read_to_string(paths.artifact_dir_file()).unwrap(),
        paths.install_dir().display().to_string()
    );
}

#[test]
fn a_relative_source_is_recorded_as_an_absolute_path() {
    let fx = Fixture::new();
    let paths = fx.paths();
    paths.record_source(Path::new("build"));
    let saved = std::fs::read_to_string(paths.artifact_dir_file()).unwrap();
    assert_eq!(
        PathBuf::from(saved),
        std::env::current_dir().unwrap().join("build")
    );
}

#[test]
fn instance_id_is_created_once_then_stable_across_cleanup() {
    let fx = Fixture::new();
    let paths = VmPaths::at(fx.dir().join("fresh"));
    let first = state::instance_id(&paths).unwrap();
    assert!(uuid::Uuid::parse_str(&first).is_ok(), "{first}");
    assert_eq!(
        std::fs::read_to_string(paths.instance_id_file()).unwrap(),
        format!("{first}\n")
    );
    assert_eq!(state::instance_id(&paths).unwrap(), first);
    state::cleanup_transient(&paths);
    assert_eq!(state::instance_id(&paths).unwrap(), first);
}

#[test]
fn instance_id_normalizes_an_uppercase_uuid_without_rewriting_the_file() {
    let fx = Fixture::new();
    let paths = fx.paths();
    std::fs::write(
        paths.instance_id_file(),
        "0190C3A2-7B1E-7000-8000-000000000001\n",
    )
    .unwrap();
    assert_eq!(state::instance_id(&paths).unwrap(), UUID);
}

#[test]
fn instance_id_rejects_a_garbage_file_and_leaves_it_alone() {
    let fx = Fixture::new();
    let paths = fx.paths();
    std::fs::write(paths.instance_id_file(), "not-a-uuid\n").unwrap();
    let err = format!("{:#}", state::instance_id(&paths).unwrap_err());
    assert!(err.contains("does not hold a UUID"), "{err}");
    assert_eq!(
        std::fs::read_to_string(paths.instance_id_file()).unwrap(),
        "not-a-uuid\n"
    );
}

#[test]
fn instance_id_reports_a_file_it_cannot_read() {
    let fx = Fixture::new();
    let paths = fx.paths();
    std::fs::create_dir(paths.instance_id_file()).unwrap();
    let err = format!("{:#}", state::instance_id(&paths).unwrap_err());
    assert!(err.contains("failed to read"), "{err}");
}

#[test]
fn concurrent_first_use_of_instance_id_agrees() {
    let fx = Fixture::new();
    let paths = VmPaths::at(fx.dir().join("race"));
    let ids: Vec<String> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..8)
            .map(|_| s.spawn(|| state::instance_id(&paths).unwrap()))
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert!(ids.iter().all(|id| *id == ids[0]), "{ids:?}");
    assert_eq!(state::instance_id(&paths).unwrap(), ids[0]);
}

#[test]
fn ssh_port_is_none_until_written_then_round_trips() {
    let fx = Fixture::new();
    let paths = VmPaths::at(fx.dir().join("lazy"));
    assert_eq!(state::read_ssh_port(&paths).unwrap(), None);
    state::write_ssh_port(&paths, 51234).unwrap();
    assert_eq!(
        std::fs::read_to_string(paths.ssh_port_file()).unwrap(),
        "51234\n"
    );
    assert_eq!(state::read_ssh_port(&paths).unwrap(), Some(51234));
}

#[test]
fn an_invalid_ssh_port_file_is_an_error_naming_the_file() {
    let fx = Fixture::new();
    let paths = fx.paths();
    std::fs::write(paths.ssh_port_file(), "70000\n").unwrap();
    let err = format!("{:#}", state::read_ssh_port(&paths).unwrap_err());
    assert!(err.contains("has invalid content"), "{err}");
    assert!(err.contains("ssh-port"), "{err}");
}

#[test]
fn read_pid_parses_the_pidfile_and_rejects_garbage() {
    let fx = Fixture::new();
    let paths = fx.paths();
    assert_eq!(state::read_pid(&paths).unwrap(), None);
    std::fs::write(paths.pid_file(), "4242\n").unwrap();
    assert_eq!(state::read_pid(&paths).unwrap(), Some(4242));
    std::fs::write(paths.pid_file(), "pid\n").unwrap();
    let err = format!("{:#}", state::read_pid(&paths).unwrap_err());
    assert!(err.contains("pidfile"), "{err}");
    assert!(err.contains("has invalid content"), "{err}");
}

#[test]
fn pid_alive_is_true_for_this_process_and_false_for_an_unused_pid() {
    assert!(state::pid_alive(std::process::id()));
    assert!(!state::pid_alive(0xFFFF_FFFE));
}

#[test]
fn cleanup_transient_removes_runtime_files_and_keeps_persistent_ones() {
    let fx = Fixture::new();
    let paths = fx.paths();
    let transient = [
        paths.qmp_socket(),
        paths.qga_socket(),
        paths.control_socket(),
        paths.pid_file(),
        paths.ssh_port_file(),
        paths.lock_file(),
        paths.docker_socket(),
        paths.docker_port_file(),
        paths.docker_socket_internal(),
        paths.docker_socket_stream(),
        paths.forwarder_pid(),
        paths.supervisor_pid(),
        paths.internal_ssh_port_file(),
        paths.infra_ssh_port_file(),
    ];
    let persistent = [
        paths.manifest(),
        paths.data_disk(),
        paths.var_disk(),
        paths.ssh_key(),
        paths.config_file(),
        paths.instance_id_file(),
    ];
    for p in transient.iter().chain(persistent.iter()) {
        std::fs::write(p, "x").unwrap();
    }
    state::cleanup_transient(&paths);
    for p in &transient {
        assert!(!p.exists(), "{} should be removed", p.display());
    }
    for p in &persistent {
        assert!(p.exists(), "{} should survive", p.display());
    }
}

// ------------------------------------------------------------- endpoint

#[test]
fn for_socket_is_the_unix_socket_on_this_host() {
    let e = Endpoint::for_socket(Path::new("/s/qmp.sock"));
    assert_eq!(e, Endpoint::Unix(PathBuf::from("/s/qmp.sock")));
    assert_eq!(e.file(), Path::new("/s/qmp.sock"));
    assert_eq!(e.to_string(), "/s/qmp.sock");
}

#[test]
fn a_unix_endpoint_exists_when_its_socket_file_does() {
    let fx = Fixture::new();
    let sock = fx.dir().join("q.sock");
    let e = Endpoint::Unix(sock.clone());
    assert!(!e.exists());
    std::fs::write(&sock, "").unwrap();
    assert!(e.exists());
}

#[test]
fn allocating_a_unix_endpoint_creates_nothing() {
    let fx = Fixture::new();
    let sock = fx.dir().join("q.sock");
    Endpoint::Unix(sock.clone()).allocate().unwrap();
    assert!(!sock.exists());
}

#[test]
fn a_unix_endpoint_renders_a_path_chardev_address() {
    let e = Endpoint::Unix(PathBuf::from("/s/qmp.sock"));
    assert_eq!(e.chardev_addr().unwrap(), "path=/s/qmp.sock");
}

#[test]
fn allocating_a_tcp_endpoint_records_a_free_loopback_port() {
    let fx = Fixture::new();
    let file = fx.dir().join("qmp.port");
    let e = Endpoint::TcpPortFile(file.clone());
    assert_eq!(e.to_string(), format!("tcp port in {}", file.display()));
    assert!(!e.exists());
    e.allocate().unwrap();
    assert!(e.exists());
    let port: u16 = std::fs::read_to_string(&file).unwrap().parse().unwrap();
    assert!(port > 0);
    assert_eq!(
        e.chardev_addr().unwrap(),
        format!("host=127.0.0.1,port={port}")
    );
}

#[test]
fn allocating_a_tcp_endpoint_in_a_missing_dir_names_the_file() {
    let fx = Fixture::new();
    let e = Endpoint::TcpPortFile(fx.dir().join("nope").join("qmp.port"));
    let err = format!("{:#}", e.allocate().unwrap_err());
    assert!(err.contains("writing"), "{err}");
    assert!(err.contains("qmp.port"), "{err}");
}

#[test]
fn a_tcp_port_file_with_junk_is_reported_by_chardev_addr() {
    let fx = Fixture::new();
    let file = fx.dir().join("qmp.port");
    std::fs::write(&file, "not a port").unwrap();
    let err = format!(
        "{:#}",
        Endpoint::TcpPortFile(file).chardev_addr().unwrap_err()
    );
    assert!(err.contains("has invalid content"), "{err}");
}

#[test]
fn a_missing_tcp_port_file_is_reported_by_chardev_addr() {
    let fx = Fixture::new();
    let e = Endpoint::TcpPortFile(fx.dir().join("absent.port"));
    let err = format!("{:#}", e.chardev_addr().unwrap_err());
    assert!(err.contains("reading"), "{err}");
}

#[test]
fn connecting_a_tcp_endpoint_reaches_the_loopback_listener() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let fx = Fixture::new();
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        use std::io::{Read, Write};
        let (mut s, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4];
        s.read_exact(&mut buf).unwrap();
        s.write_all(&buf.map(|b| b.to_ascii_uppercase())).unwrap();
    });
    let file = fx.dir().join("qmp.port");
    std::fs::write(&file, port.to_string()).unwrap();
    let echoed = run(async {
        let (mut r, mut w) = Endpoint::TcpPortFile(file).connect().await.unwrap();
        w.write_all(b"ping").await.unwrap();
        let mut out = [0u8; 4];
        r.read_exact(&mut out).await.unwrap();
        out
    });
    server.join().unwrap();
    assert_eq!(&echoed, b"PING");
}

#[test]
fn connecting_a_tcp_endpoint_with_no_listener_names_the_address() {
    let fx = Fixture::new();
    // Bind then drop to get a port nobody listens on.
    let port = qemu::pick_free_port().unwrap();
    let file = fx.dir().join("qmp.port");
    std::fs::write(&file, port.to_string()).unwrap();
    let err = run(async { Endpoint::TcpPortFile(file).connect().await.err().unwrap() });
    assert!(
        format!("{err:#}").contains(&format!("connect to 127.0.0.1:{port}")),
        "{err:#}"
    );
}

#[test]
fn connecting_a_unix_endpoint_reaches_the_socket() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let fx = Fixture::new();
    let sock = fx.dir().join("q.sock");
    let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    let server = std::thread::spawn(move || {
        use std::io::{Read, Write};
        let (mut s, _) = listener.accept().unwrap();
        let mut buf = [0u8; 3];
        s.read_exact(&mut buf).unwrap();
        s.write_all(b"ack").unwrap();
    });
    let reply = run(async {
        let (mut r, mut w) = Endpoint::Unix(sock).connect().await.unwrap();
        w.write_all(b"hey").await.unwrap();
        let mut out = [0u8; 3];
        r.read_exact(&mut out).await.unwrap();
        out
    });
    server.join().unwrap();
    assert_eq!(&reply, b"ack");
}

#[test]
fn connecting_a_missing_unix_socket_names_the_path() {
    let fx = Fixture::new();
    let sock = fx.dir().join("gone.sock");
    let err = run(async { Endpoint::Unix(sock).connect().await.err().unwrap() });
    let msg = format!("{err:#}");
    assert!(msg.contains("connect to"), "{msg}");
    assert!(msg.contains("gone.sock"), "{msg}");
}

// ---------------------------------------------------------------- share

#[test]
fn an_explicit_workspace_wins_and_is_canonicalized() {
    let mut fx = Fixture::new();
    let real = fx.dir().join("real");
    std::fs::create_dir(&real).unwrap();
    std::os::unix::fs::symlink(&real, fx.dir().join("link")).unwrap();
    fx.set_env("AVOCADO_VM_WORKSPACE", fx.dir().join("ignored"));
    let got = share::resolve_workspace(Some(&fx.dir().join("link"))).unwrap();
    assert_eq!(got, real.canonicalize().unwrap());
}

#[test]
fn the_workspace_env_is_used_when_no_override_is_given() {
    let mut fx = Fixture::new();
    let ws = fx.dir().join("ws");
    std::fs::create_dir(&ws).unwrap();
    fx.set_env("AVOCADO_VM_WORKSPACE", &ws);
    assert_eq!(
        share::resolve_workspace(None).unwrap(),
        ws.canonicalize().unwrap()
    );
}

#[test]
fn a_missing_workspace_is_an_error_naming_the_path() {
    let fx = Fixture::new();
    let err = share::resolve_workspace(Some(&fx.dir().join("nope"))).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("does not exist"), "{msg}");
    assert!(msg.contains("nope"), "{msg}");
}

#[test]
fn the_default_workspace_is_home() {
    let mut fx = Fixture::new();
    fx.unset_env("AVOCADO_VM_WORKSPACE");
    fx.set_home();
    assert_eq!(share::resolve_workspace(None).unwrap(), fx.dir());
}

#[test]
fn the_recorded_workspace_round_trips_through_the_state_dir() {
    let fx = Fixture::new();
    let paths = VmPaths::at(fx.dir().join("vm"));
    assert_eq!(share::read_recorded_workspace(&paths).unwrap(), None);
    share::record_workspace(&paths, Path::new("/home/foo/src")).unwrap();
    assert_eq!(
        std::fs::read_to_string(paths.root.join("workspace")).unwrap(),
        "/home/foo/src"
    );
    // Trailing whitespace in the file is not part of the path.
    std::fs::write(paths.root.join("workspace"), "/home/foo/src\n").unwrap();
    assert_eq!(
        share::read_recorded_workspace(&paths).unwrap().as_deref(),
        Some(Path::new("/home/foo/src"))
    );
}

#[test]
fn this_host_exports_the_workspace_over_9p() {
    assert!(share::host_supports_9p());
}

#[test]
fn the_qemu_share_args_carry_tag_path_and_security_model() {
    assert_eq!(
        share::qemu_args_for(Path::new("/Users/foo")),
        vec![
            "-fsdev",
            "local,id=workspace,path=/Users/foo,security_model=mapped-xattr",
            "-device",
            "virtio-9p-pci,fsdev=workspace,mount_tag=workspace",
        ]
    );
}

#[test]
fn the_guest_mount_options_use_the_page_cache_without_a_metadata_cache() {
    assert_eq!(
        share::MOUNT_OPTS,
        "trans=virtio,version=9p2000.L,access=any,msize=512000,cache=mmap"
    );
    assert_eq!(share::VM_MOUNT_POINT, "/run/workspace");
}

#[test]
fn a_host_path_under_the_workspace_maps_below_the_guest_mount_point() {
    let fx = Fixture::new();
    let ws = fx.dir().canonicalize().unwrap();
    let nested = ws.join("project-a").join("src");
    std::fs::create_dir_all(&nested).unwrap();
    assert_eq!(
        share::translate_to_vm(&nested, &ws).unwrap(),
        Path::new("/run/workspace/project-a/src")
    );
    // The workspace root itself maps to the mount point.
    assert_eq!(
        share::translate_to_vm(&ws, &ws).unwrap(),
        Path::new("/run/workspace")
    );
}

#[test]
fn a_symlinked_path_is_translated_by_its_target() {
    let fx = Fixture::new();
    let ws = fx.dir().canonicalize().unwrap();
    std::fs::create_dir_all(ws.join("real")).unwrap();
    std::os::unix::fs::symlink(ws.join("real"), ws.join("alias")).unwrap();
    assert_eq!(
        share::translate_to_vm(&ws.join("alias"), &ws).unwrap(),
        Path::new("/run/workspace/real")
    );
}

#[test]
fn a_host_path_outside_the_workspace_is_refused_with_the_remedy() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    let err = share::translate_to_vm(b.path(), &a.path().canonicalize().unwrap()).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("is not under workspace root"), "{msg}");
    assert!(msg.contains("AVOCADO_VM_WORKSPACE"), "{msg}");
}

#[test]
fn a_host_path_that_does_not_exist_cannot_be_translated() {
    let fx = Fixture::new();
    let err = share::translate_to_vm(&fx.dir().join("missing"), fx.dir()).unwrap_err();
    assert!(format!("{err:#}").contains("canonicalizing"), "{err:#}");
}

#[test]
fn the_smb_guest_script_mounts_the_one_share_and_is_idempotent() {
    let script = share::smb::guest_mount_script("MY-PC", "s3cr3t");
    assert!(
        script.starts_with("set -e\nmkdir -p /run/workspace\n"),
        "{script}"
    );
    assert!(script.contains("mountpoint -q /run/workspace && exit 0\n"));
    assert!(script.contains(
        "mount -t cifs //10.0.2.2/avocado-workspace /run/workspace -o username=avocado-vm,password=s3cr3t,domain=MY-PC,vers=3.1.1,"
    ));
    assert!(script.ends_with(&format!("{}\n", share::smb::MOUNT_OPTS)));
}

#[test]
fn the_smb_share_path_is_read_from_the_registry_record() {
    let record = |entries: &[&str]| -> Vec<u16> {
        entries
            .iter()
            .flat_map(|e| e.encode_utf16().chain([0]))
            .chain([0])
            .collect()
    };
    let value = record(&["CATimeout=0", r"Path=C:\Users\me\Avocado", "Type=0"]);
    assert_eq!(
        share::smb::share_path_from_registry_value(&value),
        Some(PathBuf::from(r"C:\Users\me\Avocado"))
    );
    let value = record(&[r"Path=D:\Проекты\Avocado"]);
    assert_eq!(
        share::smb::share_path_from_registry_value(&value),
        Some(PathBuf::from(r"D:\Проекты\Avocado"))
    );
    // No Path entry, an empty one, a key that merely starts with it, no data.
    assert_eq!(
        share::smb::share_path_from_registry_value(&record(&["Type=0"])),
        None
    );
    assert_eq!(
        share::smb::share_path_from_registry_value(&record(&["Path="])),
        None
    );
    assert_eq!(
        share::smb::share_path_from_registry_value(&record(&["Pathological=x"])),
        None
    );
    assert_eq!(share::smb::share_path_from_registry_value(&[]), None);
}

#[test]
fn an_already_mounted_workspace_is_left_alone() {
    let mut fx = Fixture::new();
    let rec = install_fake_ssh(&mut fx);
    script_reply(&rec, 1, "MOUNTED\n", 0);
    let paths = fx.paths();
    let target = SshTarget::local(&paths, 2222);
    run(share::ensure_mounted_in_guest(&target)).unwrap();
    assert_eq!(ssh_call_count(&rec), 1);
    let (argv, _) = ssh_call(&rec, 1);
    assert_eq!(
        argv.last().unwrap(),
        "if mountpoint -q /run/workspace; then echo MOUNTED; else echo MISSING; fi"
    );
}

#[test]
fn a_missing_workspace_mount_is_made_with_the_9p_options() {
    let mut fx = Fixture::new();
    let rec = install_fake_ssh(&mut fx);
    script_reply(&rec, 1, "MISSING\n", 0);
    let paths = fx.paths();
    let target = SshTarget::local(&paths, 2222);
    run(share::ensure_mounted_in_guest(&target)).unwrap();
    assert_eq!(ssh_call_count(&rec), 2);
    let (argv, _) = ssh_call(&rec, 2);
    assert_eq!(
        argv.last().unwrap(),
        &format!(
            "mkdir -p /run/workspace && mount -t 9p -o {} workspace /run/workspace",
            share::MOUNT_OPTS
        )
    );
}

#[test]
fn a_refused_9p_mount_names_the_mount_point() {
    let mut fx = Fixture::new();
    let rec = install_fake_ssh(&mut fx);
    script_reply(&rec, 1, "MISSING\n", 0);
    script_reply(&rec, 2, "", 1);
    let paths = fx.paths();
    let target = SshTarget::local(&paths, 2222);
    let err = run(share::ensure_mounted_in_guest(&target)).unwrap_err();
    assert!(
        format!("{err:#}").contains("failed to mount workspace at /run/workspace in VM"),
        "{err:#}"
    );
}

/// A fake `powershell` for the SMB workspace share flow. It records each call
/// (argv one per line, stdin) under `<dir>/ps/` and plays the three roles the
/// code gives it, picked by what the `-Command` text mentions:
///   - storing the password (`ReadLine`): fails when `store_fail` exists;
///   - the elevated setup (`Start-Process`): keeps a copy of the secret file
///     as `secret.copy`, then installs `setup_result` as the result file;
///   - reading the credential back (`Get-Content`): prints `cred_out`.
fn install_fake_powershell(fx: &mut Fixture, state_root: &Path) -> PathBuf {
    let bin = fx.dir().join("bin");
    let rec = fx.dir().join("ps");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::create_dir_all(&rec).unwrap();
    write_script(
        &bin.join("powershell"),
        &format!(
            "d={rec}\n\
             n=$(( $(cat $d/count 2>/dev/null || echo 0) + 1 ))\n\
             echo $n > $d/count\n\
             printf '%s\\n' \"$@\" > $d/argv.$n\n\
             cat > $d/stdin.$n\n\
             case \"$6\" in\n\
             *ReadLine*)\n\
               if [ -f $d/store_fail ]; then echo 'disk full' >&2; exit 1; fi ;;\n\
             *Start-Process*)\n\
               cp {root}/share-setup.secret $d/secret.copy\n\
               if [ -f $d/setup_result ]; then cp $d/setup_result {root}/share-setup.result; fi\n\
               if [ -f $d/setup_stderr ]; then cat $d/setup_stderr >&2; fi ;;\n\
             *Get-Content*)\n\
               cat $d/cred_out 2>/dev/null ;;\n\
             esac\n\
             exit 0\n",
            rec = rec.display(),
            root = state_root.display()
        ),
    );
    fx.prepend_path(&bin);
    rec
}

/// A host with a recorded workspace, the fake ssh and the fake powershell, the
/// way a Windows host looks to `mount_in_guest`.
struct SmbHost {
    _fx: Fixture,
    ssh: PathBuf,
    ps: PathBuf,
    paths: VmPaths,
}

fn smb_host(computer: Option<&str>) -> SmbHost {
    let mut fx = Fixture::new();
    fx.set_home();
    match computer {
        Some(name) => fx.set_env("COMPUTERNAME", name),
        None => fx.unset_env("COMPUTERNAME"),
    }
    let paths = VmPaths::resolve().unwrap();
    paths.ensure().unwrap();
    share::record_workspace(&paths, Path::new(r"C:\Users\me\Avocado")).unwrap();
    let ssh = install_fake_ssh(&mut fx);
    let ps = install_fake_powershell(&mut fx, &paths.root);
    std::fs::write(ps.join("setup_result"), "ok\n").unwrap();
    std::fs::write(ps.join("cred_out"), "pw-from-cred\r\n").unwrap();
    SmbHost {
        _fx: fx,
        ssh,
        ps,
        paths,
    }
}

fn mount_smb(host: &SmbHost) -> anyhow::Result<()> {
    let target = SshTarget::local(&host.paths, 2222);
    run(share::smb::mount_in_guest(&target))
}

fn ps_call_count(host: &SmbHost) -> u32 {
    std::fs::read_to_string(host.ps.join("count"))
        .map(|s| s.trim().parse().unwrap())
        .unwrap_or(0)
}

#[test]
fn smb_mount_stores_a_password_runs_the_setup_and_mounts_with_the_stored_one() {
    let host = smb_host(Some("TESTPC"));
    mount_smb(&host).unwrap();

    // 1: store, 2: elevated setup, 3: read back.
    assert_eq!(ps_call_count(&host), 3);
    let stored = std::fs::read_to_string(host.ps.join("stdin.1")).unwrap();
    let password = stored.trim_end();
    assert!(password.ends_with("Aa1!"), "{password}");
    assert!(password.len() > 60, "{password}");
    // The elevated setup was handed the very password that was stored.
    assert_eq!(
        std::fs::read_to_string(host.ps.join("secret.copy")).unwrap(),
        password
    );
    // The password never rides a powershell command line.
    for n in 1..=3 {
        let argv = std::fs::read_to_string(host.ps.join(format!("argv.{n}"))).unwrap();
        assert!(!argv.contains(password), "call {n}: {argv}");
    }
    // The setup is an elevated child whose script travels encoded.
    let setup_argv = std::fs::read_to_string(host.ps.join("argv.2")).unwrap();
    assert!(setup_argv.contains("Start-Process powershell -Verb RunAs -Wait -WindowStyle Hidden"));
    assert!(setup_argv.contains("-EncodedCommand"));

    // Nothing secret or transient stays in the state dir.
    assert!(!host.paths.root.join("share-setup.secret").exists());
    assert!(!host.paths.root.join("share-setup.result").exists());

    // The guest mounts with the credential read back, over stdin, as one `sh -s`.
    assert_eq!(ssh_call_count(&host.ssh), 1);
    let (argv, stdin) = ssh_call(&host.ssh, 1);
    assert_eq!(argv.last().unwrap(), "sh -s");
    assert_eq!(
        stdin,
        share::smb::guest_mount_script("TESTPC", "pw-from-cred")
    );
    assert!(argv.iter().all(|a| !a.contains("pw-from-cred")), "{argv:?}");
}

#[test]
fn smb_mount_without_a_computer_name_mounts_in_the_local_domain() {
    let host = smb_host(None);
    mount_smb(&host).unwrap();
    let (_, stdin) = ssh_call(&host.ssh, 1);
    assert_eq!(stdin, share::smb::guest_mount_script(".", "pw-from-cred"));
}

#[test]
fn smb_mount_after_a_fresh_setup_does_not_retry_a_refused_guest_mount() {
    let host = smb_host(Some("TESTPC"));
    script_reply(&host.ssh, 1, "", 1);
    let err = mount_smb(&host).unwrap_err();
    assert!(
        format!("{err:#}").contains("mounting the workspace share at /run/workspace"),
        "{err:#}"
    );
    // One setup, one guest attempt: a fresh password is not re-minted.
    assert_eq!(ps_call_count(&host), 3);
    assert_eq!(ssh_call_count(&host.ssh), 1);
}

#[test]
fn smb_mount_reports_a_declined_administrator_prompt() {
    let host = smb_host(Some("TESTPC"));
    std::fs::remove_file(host.ps.join("setup_result")).unwrap();
    std::fs::write(host.ps.join("setup_stderr"), "The operation was canceled\n").unwrap();
    let err = mount_smb(&host).unwrap_err();
    assert_eq!(
        err.to_string(),
        "workspace share setup did not run (was the administrator prompt declined?): \
         The operation was canceled"
    );
    // Even a failed setup removes the secret it was handed.
    assert!(!host.paths.root.join("share-setup.secret").exists());
    assert_eq!(ssh_call_count(&host.ssh), 0);
}

#[test]
fn smb_mount_reports_a_failed_setup_with_its_message() {
    let host = smb_host(Some("TESTPC"));
    std::fs::write(host.ps.join("setup_result"), "error: access denied\n").unwrap();
    let err = mount_smb(&host).unwrap_err();
    assert_eq!(
        err.to_string(),
        "workspace share setup failed: error: access denied"
    );
    assert!(!host.paths.root.join("share-setup.result").exists());
    assert_eq!(ssh_call_count(&host.ssh), 0);
}

#[test]
fn smb_mount_stops_when_the_password_cannot_be_stored() {
    let host = smb_host(Some("TESTPC"));
    std::fs::write(host.ps.join("store_fail"), "").unwrap();
    let err = mount_smb(&host).unwrap_err();
    assert_eq!(
        err.to_string(),
        "could not store the workspace share credential: disk full"
    );
    // The setup never ran and no secret file was written.
    assert_eq!(ps_call_count(&host), 1);
    assert!(!host.paths.root.join("share-setup.secret").exists());
}

#[test]
fn smb_mount_reports_an_unreadable_credential() {
    let host = smb_host(Some("TESTPC"));
    std::fs::remove_file(host.ps.join("cred_out")).unwrap();
    let err = mount_smb(&host).unwrap_err();
    assert_eq!(
        err.to_string(),
        "could not read the workspace share credential"
    );
    assert_eq!(ssh_call_count(&host.ssh), 0);
}

#[test]
fn smb_mount_needs_a_recorded_workspace() {
    let host = smb_host(Some("TESTPC"));
    std::fs::remove_file(host.paths.root.join("workspace")).unwrap();
    let err = mount_smb(&host).unwrap_err();
    assert_eq!(err.to_string(), "no workspace recorded for the running VM");
    assert_eq!(ps_call_count(&host), 0);
}

// ----------------------------------------------------------------- hub

#[test]
fn guest_api_url_rewrites_only_an_exact_loopback_host() {
    let cases = [
        ("http://localhost:3001", "http://10.0.2.2:3001"),
        ("http://127.0.0.1:3001/x", "http://10.0.2.2:3001/x"),
        ("http://localhost", "http://10.0.2.2"),
        ("http://localhost/p?q=1#f", "http://10.0.2.2/p?q=1#f"),
        ("http://localhost?q=1", "http://10.0.2.2?q=1"),
        ("https://connect.peridio.com", "https://connect.peridio.com"),
        (
            "http://localhost.example.com/x",
            "http://localhost.example.com/x",
        ),
        ("http://example.com:8080", "http://example.com:8080"),
        ("no-scheme-at-all", "no-scheme-at-all"),
    ];
    for (input, want) in cases {
        assert_eq!(hub::guest_api_url(input), want, "{input}");
    }
}

#[test]
fn conn_config_claims_by_instance_id_and_bridges_to_the_agent() {
    let c = hub::conn_config("http://localhost:3001", "tok");
    assert_eq!(
        c,
        "# Written by `avocado vm connect`.\n\
         api_url = \"http://10.0.2.2:3001\"\n\
         claim_token = \"tok\"\n\
         device_id_source = \"file:/var/lib/avocado-conn/device-id\"\n\
         data_dir = \"/var/lib/avocado-conn\"\n\
         \n\
         [local_handler]\n\
         socket = \"/run/avocado-vm-agent/api.sock\"\n"
    );
}

#[test]
fn rubicons_are_empty_by_default_and_round_trip_through_the_config() {
    let mut cfg = VmConfig::default();
    assert!(hub::rubicons(&cfg).unwrap().is_empty());
    let list = vec![
        RubiconEntry {
            address: "192.168.1.52".into(),
            label: Some("jetson".into()),
        },
        RubiconEntry {
            address: "192.168.1.69".into(),
            label: None,
        },
    ];
    hub::set_rubicons(&mut cfg, &list).unwrap();
    let yaml = serde_yaml::to_string(&cfg).unwrap();
    // A missing label is omitted, not written as null.
    assert!(yaml.contains("address: 192.168.1.69\n"), "{yaml}");
    assert_eq!(yaml.matches("label:").count(), 1, "{yaml}");
    let back: VmConfig = serde_yaml::from_str(&yaml).unwrap();
    assert_eq!(hub::rubicons(&back).unwrap(), list);
    hub::set_rubicons(&mut cfg, &[]).unwrap();
    assert!(!cfg.extra.contains_key("rubicons"));
}

#[test]
fn a_malformed_rubicons_entry_is_reported_by_config_key() {
    let cfg: VmConfig = serde_yaml::from_str("rubicons: not-a-list\n").unwrap();
    let err = format!("{:#}", hub::rubicons(&cfg).unwrap_err());
    assert!(err.contains("invalid `rubicons` in config.yaml"), "{err}");
}

#[test]
fn host_facts_report_the_vm_version_from_the_recorded_manifest() {
    let fx = Fixture::new();
    let paths = fx.paths();
    let none = hub::host_facts(&paths);
    assert_eq!(none["vm_version"], json!(null));
    assert_eq!(none["avocado_version"], json!(env!("AVOCADO_CLI_VERSION")));

    write_manifest(&paths.manifest(), "x86_64", Some("1.2.3"));
    let facts = hub::host_facts(&paths);
    assert_eq!(facts["vm_version"], json!("1.2.3"));
    let hostname = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .unwrap()
        .trim()
        .to_string();
    assert_eq!(facts["hostname"], json!(hostname));
    assert!(facts["host_os"].as_str().is_some_and(|s| !s.is_empty()));
}

#[test]
fn an_agent_request_goes_to_the_guest_on_stdin_and_returns_the_reply() {
    let mut fx = Fixture::new();
    let rec = install_fake_ssh(&mut fx);
    script_reply(&rec, 1, "{\"ok\":true,\"n\":7}\n", 0);
    let paths = fx.paths();
    let target = SshTarget::local(&paths, 2222);
    let req = json!({"op": "rubicon_add", "token": "s3cret-token"});
    let reply = run(hub::agent_request(&target, &req)).unwrap();
    assert_eq!(reply, json!({"ok": true, "n": 7}));
    let (argv, stdin) = ssh_call(&rec, 1);
    assert_eq!(argv.last().unwrap(), hub::AGENT_CTL);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&stdin).unwrap(),
        req
    );
    // The token must never reach the host's command line.
    assert!(argv.iter().all(|a| !a.contains("s3cret-token")), "{argv:?}");
}

#[test]
fn an_agent_that_refuses_surfaces_its_error() {
    let mut fx = Fixture::new();
    let rec = install_fake_ssh(&mut fx);
    script_reply(&rec, 1, "{\"ok\":false,\"error\":\"bad address\"}\n", 0);
    let paths = fx.paths();
    let target = SshTarget::local(&paths, 2222);
    let err = run(hub::agent_request(&target, &json!({"op": "x"}))).unwrap_err();
    assert_eq!(err.to_string(), "agent refused: \"bad address\"");
}

#[test]
fn a_refusal_without_an_error_field_shows_the_whole_reply() {
    let mut fx = Fixture::new();
    let rec = install_fake_ssh(&mut fx);
    script_reply(&rec, 1, "{\"ok\":false}\n", 0);
    let paths = fx.paths();
    let target = SshTarget::local(&paths, 2222);
    let err = run(hub::agent_request(&target, &json!({"op": "x"}))).unwrap_err();
    assert_eq!(err.to_string(), "agent refused: {\"ok\":false}");
}

#[test]
fn a_reply_that_is_not_json_is_reported_with_its_text() {
    let mut fx = Fixture::new();
    let rec = install_fake_ssh(&mut fx);
    script_reply(&rec, 1, "no hub here\n", 0);
    let paths = fx.paths();
    let target = SshTarget::local(&paths, 2222);
    let err = run(hub::agent_request(&target, &json!({"op": "x"}))).unwrap_err();
    assert!(
        format!("{err:#}").contains("unexpected agent reply: no hub here"),
        "{err:#}"
    );
}

#[test]
fn an_ssh_failure_is_reported_as_an_agent_that_did_not_answer() {
    let mut fx = Fixture::new();
    let rec = install_fake_ssh(&mut fx);
    script_reply(&rec, 1, "", 255);
    let paths = fx.paths();
    let target = SshTarget::local(&paths, 2222);
    let err = run(hub::agent_request(&target, &json!({"op": "x"}))).unwrap_err();
    assert_eq!(
        err.to_string(),
        "the VM agent did not answer (is it running a hub-capable build?)"
    );
}

#[test]
fn push_configure_sends_host_facts_and_the_saved_rubicons() {
    let mut fx = Fixture::new();
    let rec = install_fake_ssh(&mut fx);
    script_reply(&rec, 1, "{\"ok\":true}\n", 0);
    let paths = fx.paths();
    let mut cfg = VmConfig::default();
    hub::set_rubicons(
        &mut cfg,
        &[RubiconEntry {
            address: "10.1.1.9".into(),
            label: Some("bench".into()),
        }],
    )
    .unwrap();
    cfg.save(&paths).unwrap();
    let target = SshTarget::local(&paths, 2222);
    run(hub::push_configure(&paths, &target)).unwrap();
    let (_, stdin) = ssh_call(&rec, 1);
    let sent: serde_json::Value = serde_json::from_str(&stdin).unwrap();
    assert_eq!(sent["op"], json!("configure"));
    assert_eq!(
        sent["rubicons"],
        json!([{"address": "10.1.1.9", "label": "bench"}])
    );
    assert_eq!(sent["host"], hub::host_facts(&paths));
}

#[test]
fn push_configure_fails_when_the_agent_refuses() {
    let mut fx = Fixture::new();
    let rec = install_fake_ssh(&mut fx);
    script_reply(&rec, 1, "{\"ok\":false,\"error\":\"old agent\"}\n", 0);
    let paths = fx.paths();
    let target = SshTarget::local(&paths, 2222);
    let err = run(hub::push_configure(&paths, &target)).unwrap_err();
    assert_eq!(err.to_string(), "agent refused: \"old agent\"");
}

#[test]
fn a_board_token_is_stashed_over_stdin_and_the_guest_path_returned() {
    let mut fx = Fixture::new();
    let rec = install_fake_ssh(&mut fx);
    script_reply(&rec, 1, "/run/avocado-vm-agent/secret.AbC123\n", 0);
    let paths = fx.paths();
    let target = SshTarget::local(&paths, 2222);
    let path = hub::stash_secret(&target, "board-token-xyz").unwrap();
    assert_eq!(path, "/run/avocado-vm-agent/secret.AbC123");
    let (argv, stdin) = ssh_call(&rec, 1);
    assert_eq!(stdin, "board-token-xyz");
    assert!(argv
        .last()
        .unwrap()
        .starts_with("umask 077; f=$(mktemp /run/avocado-vm-agent/secret."));
    assert!(
        argv.iter().all(|a| !a.contains("board-token-xyz")),
        "{argv:?}"
    );
}

#[test]
fn a_failed_stash_reports_the_exit_status_without_the_token() {
    let mut fx = Fixture::new();
    let rec = install_fake_ssh(&mut fx);
    script_reply(&rec, 1, "", 3);
    let paths = fx.paths();
    let target = SshTarget::local(&paths, 2222);
    let err = hub::stash_secret(&target, "board-token-xyz").unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.starts_with("could not hand the board token to the VM ("),
        "{msg}"
    );
    assert!(msg.contains("3"), "{msg}");
    assert!(!msg.contains("board-token-xyz"));
}

// -------------------------------------------------------------- forward

/// A fake long-lived `ssh -L`: records argv, creates the local socket file the
/// forward is asked for, then stays up.
fn install_forwarding_ssh(fx: &mut Fixture) -> PathBuf {
    let bin = fx.dir().join("fbin");
    std::fs::create_dir_all(&bin).unwrap();
    let argv = fx.dir().join("forward-argv");
    write_script(
        &bin.join("ssh"),
        &format!(
            "printf '%s\\n' \"$@\" > {}\n\
             prev=\"\"\n\
             for a in \"$@\"; do [ \"$prev\" = -L ] && spec=$a; prev=$a; done\n\
             : > \"${{spec%:/run/docker.sock}}\"\n\
             exec sleep 60\n",
            argv.display()
        ),
    );
    fx.prepend_path(&bin);
    argv
}

#[test]
fn the_forwarder_is_spawned_with_the_managed_key_and_socket_and_recorded() {
    let mut fx = Fixture::new();
    let argv_file = install_forwarding_ssh(&mut fx);
    let paths = fx.paths();
    let pid = run(async {
        let pid = forward::start(&paths, 2345).await.unwrap();
        assert!(forward::is_alive(&paths));
        forward::stop(&paths).await.unwrap();
        pid
    });
    let argv: Vec<String> = std::fs::read_to_string(&argv_file)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    let want = [
        "-N",
        "-T",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "ExitOnForwardFailure=yes",
        "-o",
        "ServerAliveInterval=30",
        "-o",
        "ServerAliveCountMax=3",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
    ];
    assert_eq!(&argv[..want.len()], &want);
    let tail = &argv[want.len()..];
    assert_eq!(
        tail[0],
        format!("UserKnownHostsFile={}", paths.known_hosts().display())
    );
    assert_eq!(
        &tail[1..5],
        ["-o", "PasswordAuthentication=no", "-o", "BatchMode=yes"]
    );
    assert_eq!(&tail[5..8], ["-o", "LogLevel=ERROR", "-i"]);
    assert_eq!(tail[8], paths.ssh_key().display().to_string());
    assert_eq!(&tail[9..11], ["-p", "2345"]);
    assert_eq!(tail[11], "-L");
    assert_eq!(
        tail[12],
        format!("{}:/run/docker.sock", paths.docker_socket().display())
    );
    assert_eq!(tail[13], "root@127.0.0.1");
    assert!(pid > 1);
    // stop() cleans every trace of the forward.
    assert!(!paths.forwarder_pid().exists());
    assert!(!paths.docker_socket().exists());
}

#[test]
fn start_records_the_forwarder_pid_before_it_returns() {
    let mut fx = Fixture::new();
    install_forwarding_ssh(&mut fx);
    let paths = fx.paths();
    run(async {
        let pid = forward::start(&paths, 2345).await.unwrap();
        let recorded = std::fs::read_to_string(paths.forwarder_pid()).unwrap();
        assert_eq!(recorded, pid.to_string());
        assert!(state::pid_alive(pid));
        forward::stop(&paths).await.unwrap();
    });
}

#[test]
fn a_forwarder_that_exits_early_is_reported_and_its_pidfile_removed() {
    let mut fx = Fixture::new();
    let bin = fx.dir().join("deadbin");
    std::fs::create_dir_all(&bin).unwrap();
    write_script(&bin.join("ssh"), "exit 255\n");
    fx.prepend_path(&bin);
    let paths = fx.paths();
    // A stale socket from an earlier run must not be mistaken for success.
    std::fs::write(paths.docker_socket(), "").unwrap();
    let err = run(forward::start(&paths, 2345)).unwrap_err();
    assert!(
        err.to_string()
            .contains("ssh forwarder exited before the local docker socket appeared"),
        "{err:#}"
    );
    assert!(!paths.forwarder_pid().exists());
    assert!(!paths.docker_socket().exists());
}

#[test]
fn stop_without_a_forwarder_removes_leftover_files_and_succeeds() {
    let fx = Fixture::new();
    let paths = fx.paths();
    std::fs::write(paths.docker_socket(), "").unwrap();
    std::fs::write(paths.docker_port_file(), "1234").unwrap();
    std::fs::write(paths.forwarder_pid(), "not-a-pid").unwrap();
    run(forward::stop(&paths)).unwrap();
    assert!(!paths.docker_socket().exists());
    assert!(!paths.docker_port_file().exists());
    assert!(!paths.forwarder_pid().exists());
    assert!(!forward::is_alive(&paths));
}

#[test]
fn a_dead_forwarder_pid_reads_as_not_alive_and_stop_does_not_signal_it() {
    let fx = Fixture::new();
    let paths = fx.paths();
    std::fs::write(paths.forwarder_pid(), "4294967294\n").unwrap();
    assert!(!forward::is_alive(&paths));
    run(forward::stop(&paths)).unwrap();
    assert!(!paths.forwarder_pid().exists());
}

#[test]
fn a_forward_that_never_appears_times_out_and_the_forwarder_is_terminated() {
    let mut fx = Fixture::new();
    let bin = fx.dir().join("slowbin");
    let pidlog = fx.dir().join("slow-pid");
    std::fs::create_dir_all(&bin).unwrap();
    // Stays up, never creates the socket.
    write_script(
        &bin.join("ssh"),
        &format!("echo $$ > {}\nexec sleep 60\n", pidlog.display()),
    );
    fx.prepend_path(&bin);
    let paths = fx.paths();
    let started = std::time::Instant::now();
    let err = run(forward::start(&paths, 2345)).unwrap_err();
    assert!(started.elapsed() >= std::time::Duration::from_secs(10));
    assert_eq!(
        err.to_string(),
        format!(
            "timed out waiting for {} to appear (ssh forward not established)",
            paths.docker_socket().display()
        )
    );
    assert!(!paths.forwarder_pid().exists());
    // The straggler was sent SIGTERM rather than leaked: it is gone or a zombie.
    let pid: u32 = std::fs::read_to_string(&pidlog)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let mut state = String::new();
    for _ in 0..40 {
        state = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        if state.is_empty() || state.contains(") Z ") {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(
        state.is_empty() || state.contains(") Z "),
        "still running: {state}"
    );
}

#[test]
fn stop_kills_a_forwarder_that_ignores_sigterm() {
    let mut fx = Fixture::new();
    let bin = fx.dir().join("stubbornbin");
    std::fs::create_dir_all(&bin).unwrap();
    // Ignored signals stay ignored across exec, so `sleep` itself shrugs off TERM.
    write_script(
        &bin.join("ssh"),
        "prev=\"\"\n\
         for a in \"$@\"; do [ \"$prev\" = -L ] && spec=$a; prev=$a; done\n\
         : > \"${spec%:/run/docker.sock}\"\n\
         trap '' TERM\n\
         exec sleep 60\n",
    );
    fx.prepend_path(&bin);
    let paths = fx.paths();
    run(async {
        let pid = forward::start(&paths, 2345).await.unwrap();
        forward::stop(&paths).await.unwrap();
        // After TERM was ignored for the whole grace period, KILL ended it.
        let mut gone = false;
        for _ in 0..40 {
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
            if stat.is_empty() || stat.contains(") Z ") {
                gone = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(gone, "forwarder {pid} survived stop()");
    });
    assert!(!paths.forwarder_pid().exists());
}

// ----------------------------------------------------------------- qemu

fn manifest_json(arch: &str, version: Option<&str>) -> serde_json::Value {
    let mut m = json!({
        "format": "avocado-direct",
        "format_version": 1,
        "platform": format!("avocado-qemu{arch}"),
        "architecture": arch,
        "artifacts": {
            "kernel":    { "file": "Image",     "sha256": "00", "type": "kernel" },
            "initramfs": { "file": "initramfs", "sha256": "00", "type": "initramfs-cpio-zst" },
            "rootfs":    { "file": "rootfs",    "sha256": "00", "type": "erofs-lz4" },
            "var":       { "file": "var",       "sha256": "00", "type": "btrfs" }
        },
        "cmdline_default": "  console=ttyS0 root=/dev/vda rw  "
    });
    if let Some(v) = version {
        m["version"] = json!(v);
    }
    m
}

fn write_manifest(path: &Path, arch: &str, version: Option<&str>) {
    std::fs::write(path, manifest_json(arch, version).to_string()).unwrap();
}

fn manifest_for(fx: &Fixture, arch: &str) -> Manifest {
    let path = fx.dir().join("manifest.json");
    write_manifest(&path, arch, None);
    Manifest::load(&path).unwrap()
}

fn qemu_cfg(fx: &Fixture) -> QemuConfig {
    QemuConfig {
        memory_mib: 2048,
        cpus: 2,
        ssh_port: 51234,
        cmdline_extra: None,
        artifact_dir: fx.dir().join("art"),
        workspace: fx.dir().join("ws"),
        var_seed: None,
        uuid: UUID.to_string(),
    }
}

/// The index of the first element of `args` equal to `flag` followed by
/// `value`.
fn pair_at(args: &[String], flag: &str, value: &str) -> Option<usize> {
    args.windows(2).position(|w| w[0] == flag && w[1] == value)
}

#[test]
fn the_qemu_binary_follows_the_manifest_architecture() {
    let fx = Fixture::new();
    for (arch, bin) in [
        ("arm64", "qemu-system-aarch64"),
        ("aarch64", "qemu-system-aarch64"),
        ("x86_64", "qemu-system-x86_64"),
    ] {
        assert_eq!(
            qemu::qemu_binary_for(&manifest_for(&fx, arch)).unwrap(),
            bin
        );
    }
    let err = qemu::qemu_binary_for(&manifest_for(&fx, "riscv64")).unwrap_err();
    assert_eq!(
        err.to_string(),
        "unsupported manifest architecture 'riscv64'"
    );
}

#[test]
fn an_x86_64_command_line_is_exactly_the_recipe_pinned_argv() {
    let mut fx = Fixture::new();
    fx.unset_env("AVOCADO_VM_DTB");
    let paths = fx.paths();
    let cfg = qemu_cfg(&fx);
    let args = qemu::build_qemu_args(&manifest_for(&fx, "x86_64"), &paths, &cfg).unwrap();
    let root = paths.root.display().to_string();
    let art = cfg.artifact_dir.display().to_string();
    let ws = cfg.workspace.display().to_string();
    let want: Vec<String> = [
        "-machine".to_string(),
        "q35".into(),
        "-uuid".into(),
        UUID.into(),
        "-accel".into(),
        "kvm".into(),
        "-cpu".into(),
        "host".into(),
        "-smp".into(),
        "2".into(),
        "-m".into(),
        "2048M".into(),
        "-nographic".into(),
        "-kernel".into(),
        format!("{art}/Image"),
        "-initrd".into(),
        format!("{art}/initramfs"),
        "-append".into(),
        // The default is trimmed; no swtpm socket, so the guest is told not to wait.
        "console=ttyS0 root=/dev/vda rw systemd.tpm2_wait=false".into(),
        "-drive".into(),
        format!("file={art}/rootfs,if=virtio,format=raw,readonly=on"),
        "-netdev".into(),
        "user,id=net0,hostfwd=tcp:127.0.0.1:51234-:22".into(),
        "-device".into(),
        "virtio-net-pci,netdev=net0".into(),
        "-device".into(),
        "qemu-xhci,id=xhci".into(),
        "-fsdev".into(),
        format!("local,id=workspace,path={ws},security_model=mapped-xattr"),
        "-device".into(),
        "virtio-9p-pci,fsdev=workspace,mount_tag=workspace".into(),
        "-chardev".into(),
        format!("socket,id=qmp,path={root}/qmp.sock,server=on,wait=off"),
        "-mon".into(),
        "chardev=qmp,mode=control".into(),
        "-chardev".into(),
        format!("socket,id=qga,path={root}/qga.sock,server=on,wait=off"),
        "-device".into(),
        "virtio-serial".into(),
        "-device".into(),
        "virtserialport,chardev=qga,name=org.qemu.guest_agent.0".into(),
        "-chardev".into(),
        format!("socket,id=avocadoctl,path={root}/control.sock,server=on,wait=off"),
        "-device".into(),
        "virtserialport,chardev=avocadoctl,name=avocado.control".into(),
        "-serial".into(),
        format!("file:{root}/serial.log"),
        "-pidfile".into(),
        format!("{root}/qemu.pid"),
    ]
    .into();
    assert_eq!(args, want);
}

#[test]
fn a_missing_artifact_role_is_named_in_the_error() {
    let fx = Fixture::new();
    let paths = fx.paths();
    let cfg = qemu_cfg(&fx);
    for role in ["kernel", "initramfs", "rootfs"] {
        let mut raw = manifest_json("x86_64", None);
        raw["artifacts"].as_object_mut().unwrap().remove(role);
        let path = fx.dir().join(format!("no-{role}.json"));
        std::fs::write(&path, raw.to_string()).unwrap();
        let m = Manifest::load(&path).unwrap();
        let err = qemu::build_qemu_args(&m, &paths, &cfg).unwrap_err();
        assert_eq!(
            err.to_string(),
            format!("manifest has no `{role}` artifact")
        );
    }
}

#[test]
fn with_a_tpm_socket_the_tpm_is_wired_and_the_guest_is_not_told_to_skip_it() {
    let fx = Fixture::new();
    let paths = fx.paths();
    std::fs::create_dir_all(paths.tpm_dir()).unwrap();
    std::fs::write(paths.tpm_socket(), "").unwrap();
    let args = qemu::build_qemu_args(&manifest_for(&fx, "x86_64"), &paths, &qemu_cfg(&fx)).unwrap();
    let append = pair_at(&args, "-append", "console=ttyS0 root=/dev/vda rw");
    assert!(append.is_some(), "no tpm2_wait flag expected: {args:?}");
    let tpm = pair_at(
        &args,
        "-chardev",
        &format!("socket,id=chrtpm,path={}", paths.tpm_socket().display()),
    )
    .expect("tpm chardev");
    assert_eq!(args[tpm + 2], "-tpmdev");
    assert_eq!(args[tpm + 3], "emulator,id=tpm0,chardev=chrtpm");
    assert_eq!(args[tpm + 4], "-device");
    assert_eq!(args[tpm + 5], "tpm-tis,tpmdev=tpm0");
    // The TPM comes before the serial console.
    assert!(
        tpm < pair_at(
            &args,
            "-serial",
            &format!("file:{}", paths.serial_log().display())
        )
        .unwrap()
    );
}

#[test]
fn an_arm64_guest_gets_the_sysbus_tpm_device() {
    let mut fx = Fixture::new();
    fx.set_env("AVOCADO_VM_DTB", "/x/override.dtb");
    let paths = fx.paths();
    std::fs::create_dir_all(paths.tpm_dir()).unwrap();
    std::fs::write(paths.tpm_socket(), "").unwrap();
    let args = qemu::build_qemu_args(&manifest_for(&fx, "arm64"), &paths, &qemu_cfg(&fx)).unwrap();
    assert!(pair_at(&args, "-device", "tpm-tis-device,tpmdev=tpm0").is_some());
    assert!(pair_at(&args, "-machine", "virt").is_some());
    assert!(pair_at(&args, "-cpu", "host").is_some());
}

#[test]
fn the_extra_cmdline_is_appended_trimmed_and_the_data_disks_attached() {
    let fx = Fixture::new();
    let paths = fx.paths();
    std::fs::write(paths.var_disk(), "").unwrap();
    std::fs::write(paths.data_disk(), "").unwrap();
    let mut cfg = qemu_cfg(&fx);
    cfg.cmdline_extra = Some("  init=/sbin/init quiet \n".into());
    let args = qemu::build_qemu_args(&manifest_for(&fx, "x86_64"), &paths, &cfg).unwrap();
    assert!(pair_at(
        &args,
        "-append",
        "console=ttyS0 root=/dev/vda rw init=/sbin/init quiet systemd.tpm2_wait=false"
    )
    .is_some());
    let rootfs = pair_at(
        &args,
        "-drive",
        &format!(
            "file={}/rootfs,if=virtio,format=raw,readonly=on",
            cfg.artifact_dir.display()
        ),
    )
    .unwrap();
    let var = pair_at(
        &args,
        "-drive",
        &format!("file={},if=virtio,format=raw", paths.var_disk().display()),
    )
    .expect("var drive");
    let data = pair_at(
        &args,
        "-drive",
        &format!(
            "file={},if=virtio,format=qcow2",
            paths.data_disk().display()
        ),
    )
    .expect("data drive");
    // Order pins the guest's /dev/vdN numbering: rootfs, var, data.
    assert!(rootfs < var && var < data, "{args:?}");
}

#[test]
fn a_pending_var_seed_is_named_on_the_cmdline_and_attached_last_read_only() {
    let fx = Fixture::new();
    let paths = fx.paths();
    std::fs::write(paths.var_disk(), "").unwrap();
    std::fs::write(paths.data_disk(), "").unwrap();
    let seed_path = fx.dir().join("var-new.btrfs");
    let mut cfg = qemu_cfg(&fx);
    cfg.var_seed = Some(VarSeed {
        sha256: "deadbeef".into(),
        fsid: "fed386a1-f288-4748-8c91-f614242e0410".into(),
        path: seed_path.clone(),
    });
    let args = qemu::build_qemu_args(&manifest_for(&fx, "x86_64"), &paths, &cfg).unwrap();
    assert!(pair_at(
        &args,
        "-append",
        "console=ttyS0 root=/dev/vda rw systemd.tpm2_wait=false \
         avocado.seed_sha=deadbeef avocado.seed_fsid=fed386a1-f288-4748-8c91-f614242e0410"
    )
    .is_some());
    let seed = pair_at(
        &args,
        "-drive",
        &format!(
            "file={},if=virtio,format=raw,readonly=on",
            seed_path.display()
        ),
    )
    .expect("seed drive");
    let data = pair_at(
        &args,
        "-drive",
        &format!(
            "file={},if=virtio,format=qcow2",
            paths.data_disk().display()
        ),
    )
    .unwrap();
    assert!(
        data < seed,
        "the seed must follow every drive the guest pins"
    );
    // Attaching the seed adds a drive; it never becomes an explicit device.
    assert!(!args.iter().any(|a| a.contains("virtio-blk-pci")));
    // The first drive is still the rootfs.
    let first_drive = args.iter().position(|a| a == "-drive").unwrap();
    assert!(args[first_drive + 1].contains("/rootfs,"));
}

#[test]
fn an_arm64_dtb_override_is_passed_through_untouched() {
    let mut fx = Fixture::new();
    fx.set_env("AVOCADO_VM_DTB", "/custom/virt.dtb");
    // No qemu on PATH: the override must not need it.
    let empty = fx.dir().join("empty");
    std::fs::create_dir(&empty).unwrap();
    fx.set_env("PATH", &empty);
    let paths = fx.paths();
    let args =
        qemu::build_qemu_args(&manifest_for(&fx, "aarch64"), &paths, &qemu_cfg(&fx)).unwrap();
    assert_eq!(&args[args.len() - 2..], ["-dtb", "/custom/virt.dtb"]);
    assert!(!fx.dir().join("vm").join("dtb").exists());
}

#[test]
fn an_arm64_launch_without_qemu_degrades_to_the_auto_generated_dtb() {
    let mut fx = Fixture::new();
    // An empty override counts as unset.
    fx.set_env("AVOCADO_VM_DTB", "");
    let empty = fx.dir().join("empty");
    std::fs::create_dir(&empty).unwrap();
    fx.set_env("PATH", &empty);
    let paths = fx.paths();
    let args = qemu::build_qemu_args(&manifest_for(&fx, "arm64"), &paths, &qemu_cfg(&fx)).unwrap();
    assert!(!args.iter().any(|a| a == "-dtb"), "{args:?}");
    assert_eq!(
        args.last().unwrap(),
        &paths.pid_file().display().to_string()
    );
}

/// A fake `qemu-system-aarch64` that copies `dtb` to the `dumpdtb=` target,
/// counting runs and recording argv under `<dir>/qemu-run*`.
fn install_dtb_qemu(fx: &mut Fixture, dtb: &Path) -> PathBuf {
    let bin = fx.dir().join("qbin");
    std::fs::create_dir_all(&bin).unwrap();
    let runs = fx.dir().join("qemu-runs");
    let argv = fx.dir().join("qemu-argv");
    write_script(
        &bin.join("qemu-system-aarch64"),
        &format!(
            "echo run >> {runs}\n\
             printf '%s\\n' \"$@\" > {argv}\n\
             for a in \"$@\"; do case \"$a\" in virt,dumpdtb=*) cp {dtb} \"${{a#virt,dumpdtb=}}\";; esac; done\n",
            runs = runs.display(),
            argv = argv.display(),
            dtb = dtb.display()
        ),
    );
    fx.prepend_path(&bin);
    bin.join("qemu-system-aarch64")
}

fn be32(v: u32) -> Vec<u8> {
    v.to_be_bytes().to_vec()
}

fn synthetic_dtb(smp: u32) -> Vec<u8> {
    let mut root = Node::new("");
    root.set_prop("#address-cells", be32(2));
    let mut cpus = Node::new("cpus");
    for i in 0..smp {
        let mut cpu = Node::new(format!("cpu@{i}"));
        cpu.set_prop("reg", be32(i));
        cpu.set_prop("phandle", be32(0x8000 + i));
        cpus.children.push(cpu);
    }
    root.children.push(cpus);
    fdt::serialize(&Fdt {
        root,
        mem_rsv: vec![],
        boot_cpuid_phys: 0,
    })
}

#[test]
fn an_arm64_launch_dumps_patches_and_caches_the_idle_states_dtb() {
    let mut fx = Fixture::new();
    fx.unset_env("AVOCADO_VM_DTB");
    let src = fx.dir().join("base.dtb");
    std::fs::write(&src, synthetic_dtb(2)).unwrap();
    let qemu_bin = install_dtb_qemu(&mut fx, &src);
    let paths = fx.paths();
    let cfg = qemu_cfg(&fx);
    let manifest = manifest_for(&fx, "arm64");

    let args = qemu::build_qemu_args(&manifest, &paths, &cfg).unwrap();

    let mtime = std::fs::metadata(&qemu_bin)
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let cached = paths
        .dtb_cache_dir()
        .join(format!("virt-smp2-m2048-qm{mtime}-idle3.dtb"));
    assert_eq!(
        &args[args.len() - 2..],
        ["-dtb".to_string(), cached.display().to_string()]
    );

    // QEMU was asked for the same machine the real launch will use.
    let asked = std::fs::read_to_string(fx.dir().join("qemu-argv")).unwrap();
    let asked: Vec<&str> = asked.lines().collect();
    assert_eq!(asked[0], "-machine");
    assert!(asked[1].starts_with("virt,dumpdtb="), "{asked:?}");
    assert_eq!(
        &asked[2..],
        [
            "-accel",
            "kvm",
            "-cpu",
            "host",
            "-smp",
            "2",
            "-m",
            "2048M",
            "-nographic"
        ]
    );

    // The cached tree is the dumped one plus the idle-states node, linked from
    // every cpu through the next free phandle.
    let patched = fdt::parse(&std::fs::read(&cached).unwrap()).unwrap();
    let idle = patched
        .root
        .children
        .iter()
        .find(|n| n.name == "idle-states")
        .expect("idle-states node");
    assert_eq!(idle.children[0].name, "cpu-sleep-0");
    let cpus = patched
        .root
        .children
        .iter()
        .find(|n| n.name == "cpus")
        .unwrap();
    for cpu in &cpus.children {
        let prop = cpu
            .props
            .iter()
            .find(|p| p.name == "cpu-idle-states")
            .unwrap();
        assert_eq!(prop.value, be32(0x8002), "{}", cpu.name);
    }

    // A second launch is served from the cache without running QEMU again.
    let again = qemu::build_qemu_args(&manifest, &paths, &cfg).unwrap();
    assert_eq!(again, args);
    let runs = std::fs::read_to_string(fx.dir().join("qemu-runs")).unwrap();
    assert_eq!(runs.lines().count(), 1);
}

#[test]
fn a_different_cpu_count_gets_its_own_cached_dtb() {
    let mut fx = Fixture::new();
    fx.unset_env("AVOCADO_VM_DTB");
    let src = fx.dir().join("base.dtb");
    std::fs::write(&src, synthetic_dtb(4)).unwrap();
    install_dtb_qemu(&mut fx, &src);
    let paths = fx.paths();
    let manifest = manifest_for(&fx, "arm64");
    let mut cfg = qemu_cfg(&fx);
    qemu::build_qemu_args(&manifest, &paths, &cfg).unwrap();
    cfg.cpus = 4;
    qemu::build_qemu_args(&manifest, &paths, &cfg).unwrap();
    let mut names: Vec<String> = std::fs::read_dir(paths.dtb_cache_dir())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names.len(), 2, "{names:?}");
    assert!(names[0].starts_with("virt-smp2-m2048-"), "{names:?}");
    assert!(names[1].starts_with("virt-smp4-m2048-"), "{names:?}");
}

#[test]
fn a_qemu_that_fails_the_dtb_dump_leaves_the_launch_without_a_dtb() {
    let mut fx = Fixture::new();
    fx.unset_env("AVOCADO_VM_DTB");
    let bin = fx.dir().join("qbin");
    std::fs::create_dir_all(&bin).unwrap();
    write_script(
        &bin.join("qemu-system-aarch64"),
        "echo 'machine virt not supported' >&2\nexit 1\n",
    );
    fx.prepend_path(&bin);
    let paths = fx.paths();
    let args = qemu::build_qemu_args(&manifest_for(&fx, "arm64"), &paths, &qemu_cfg(&fx)).unwrap();
    assert!(!args.iter().any(|a| a == "-dtb"), "{args:?}");
    // Nothing half-written is left in the cache.
    let cached = std::fs::read_dir(paths.dtb_cache_dir())
        .map(|d| d.count())
        .unwrap_or(0);
    assert_eq!(cached, 0);
}

#[test]
fn a_qemu_that_dumps_garbage_leaves_the_launch_without_a_dtb() {
    let mut fx = Fixture::new();
    fx.unset_env("AVOCADO_VM_DTB");
    let src = fx.dir().join("garbage.dtb");
    std::fs::write(&src, b"this is not a device tree blob").unwrap();
    install_dtb_qemu(&mut fx, &src);
    let paths = fx.paths();
    let args = qemu::build_qemu_args(&manifest_for(&fx, "arm64"), &paths, &qemu_cfg(&fx)).unwrap();
    assert!(!args.iter().any(|a| a == "-dtb"), "{args:?}");
    assert_eq!(std::fs::read_dir(paths.dtb_cache_dir()).unwrap().count(), 0);
}

#[test]
fn ensure_qemu_available_finds_the_binary_on_path_and_names_the_missing_one() {
    let mut fx = Fixture::new();
    let bin = fx.dir().join("qbin");
    std::fs::create_dir_all(&bin).unwrap();
    fx.set_env("PATH", &bin);
    let m = manifest_for(&fx, "x86_64");
    let err = qemu::ensure_qemu_available(&m).unwrap_err();
    assert!(
        err.to_string()
            .starts_with("qemu-system-x86_64 not found in $PATH; install QEMU"),
        "{err}"
    );
    write_script(&bin.join("qemu-system-x86_64"), "exit 0\n");
    qemu::ensure_qemu_available(&m).unwrap();
    // The other architecture's binary does not satisfy this manifest.
    let arm = manifest_for(&fx, "arm64");
    assert!(qemu::ensure_qemu_available(&arm).is_err());
}

#[test]
fn ensure_qemu_available_rejects_an_unsupported_architecture() {
    let fx = Fixture::new();
    let err = qemu::ensure_qemu_available(&manifest_for(&fx, "mips")).unwrap_err();
    assert_eq!(err.to_string(), "unsupported manifest architecture 'mips'");
}

#[test]
fn spawn_detached_launches_the_arch_binary_with_the_built_argv() {
    let mut fx = Fixture::new();
    fx.unset_env("AVOCADO_VM_DTB");
    let bin = fx.dir().join("qbin");
    std::fs::create_dir_all(&bin).unwrap();
    let argv = fx.dir().join("spawned-argv");
    write_script(
        &bin.join("qemu-system-x86_64"),
        &format!("printf '%s\\n' \"$@\" > {}\n", argv.display()),
    );
    fx.prepend_path(&bin);
    let paths = fx.paths();
    let cfg = qemu_cfg(&fx);
    let manifest = manifest_for(&fx, "x86_64");
    let pid = run(qemu::spawn_detached(&manifest, &paths, &cfg)).unwrap();
    assert!(pid > 1);
    let want = qemu::build_qemu_args(&manifest, &paths, &cfg).unwrap();
    let mut got = String::new();
    for _ in 0..100 {
        got = std::fs::read_to_string(&argv).unwrap_or_default();
        if got.lines().count() == want.len() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!(got.lines().map(str::to_string).collect::<Vec<_>>(), want);
}

#[test]
fn spawn_detached_without_the_binary_names_it() {
    let mut fx = Fixture::new();
    let empty = fx.dir().join("empty");
    std::fs::create_dir(&empty).unwrap();
    fx.set_env("PATH", &empty);
    let paths = fx.paths();
    let err = run(qemu::spawn_detached(
        &manifest_for(&fx, "x86_64"),
        &paths,
        &qemu_cfg(&fx),
    ))
    .unwrap_err();
    assert_eq!(err.to_string(), "failed to spawn qemu-system-x86_64");
}

#[test]
fn spawn_detached_rejects_an_unsupported_architecture_before_spawning() {
    let fx = Fixture::new();
    let paths = fx.paths();
    let err = run(qemu::spawn_detached(
        &manifest_for(&fx, "sparc"),
        &paths,
        &qemu_cfg(&fx),
    ))
    .unwrap_err();
    assert_eq!(err.to_string(), "unsupported manifest architecture 'sparc'");
}

#[test]
fn an_unlisted_architecture_gets_the_generic_virt_machine_and_max_cpu() {
    let mut fx = Fixture::new();
    fx.unset_env("AVOCADO_VM_DTB");
    let paths = fx.paths();
    let args =
        qemu::build_qemu_args(&manifest_for(&fx, "riscv64"), &paths, &qemu_cfg(&fx)).unwrap();
    assert!(pair_at(&args, "-machine", "virt").is_some());
    assert!(pair_at(&args, "-cpu", "max").is_some());
    // Only arm64 gets the idle-states DTB.
    assert!(!args.iter().any(|a| a == "-dtb"));
}

#[test]
fn pick_free_port_returns_a_port_nobody_is_listening_on() {
    let port = qemu::pick_free_port().unwrap();
    assert!(port > 0);
    // Free means a listener can take it right now.
    std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
}

#[test]
fn render_args_quotes_only_arguments_with_spaces_or_equals() {
    let args: Vec<String> = [
        "-m",
        "2048M",
        "-append",
        "a b",
        "-drive",
        "file=x,if=virtio",
    ]
    .map(String::from)
    .into();
    assert_eq!(
        qemu::render_args(&args),
        "-m 2048M -append \"a b\" -drive \"file=x,if=virtio\""
    );
}
