//! `src/utils/runs_on.rs` (the `--runs-on` context: setup, remote container
//! commands, teardown) and `src/utils/nfs_server.rs` (the Ganesha NFS file
//! server it starts in a local container).
//!
//! Two kinds of test share the file. CLI tests run the built binary against
//! the recording fake `docker` and fake `ssh` in tests/support. The remote host
//! is `127.0.0.2`, a literal address that is not `localhost`, so the remote
//! version check runs and the ssh call order is: 1 ControlMaster, 2
//! connectivity, 3 version check, then the volume steps; calls whose number is
//! not stable are answered by `@NEEDLE` rules (see tests/support/fake-ssh).
//! Library tests call the public API of `nfs_server` in this process with a
//! container tool that is a script in a tempdir, so they touch no environment
//! variable.

#![cfg(unix)]

#[path = "common/fake_engine.rs"]
mod fake_engine;

use avocado_cli::utils::nfs_server::{
    find_available_port, get_docker_volume_mountpoint, is_port_available, NfsExport, NfsServer,
    NfsServerConfig, DEFAULT_NFS_PORT_RANGE,
};
use fake_engine::{Call, FakeEngine};
use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Output;

const CONFIG: &str = "default_target: x86_64-unknown-linux-gnu
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
  packages:
    avocado-sdk-toolchain: '*'
runtimes:
  default:
    target: x86_64-unknown-linux-gnu
extensions: {}
";

const SIGNING_CONFIG: &str = "default_target: x86_64-unknown-linux-gnu
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
  packages:
    avocado-sdk-toolchain: '*'
runtimes:
  default:
    target: x86_64-unknown-linux-gnu
    signing:
      key: k1
extensions: {}
";

const IMAGE: &str = "ghcr.io/avocado-framework/avocado-sdk:latest";
const HOST: &str = "user@127.0.0.2";

/// What the remote `avocado --version` prints: a version no local build is newer than.
const REMOTE_VERSION: &str = "avocado 999.0.0\n";

// ===========================================================================
// The fake ssh, as the CLI tests script and read it
// ===========================================================================

/// One test's `$FAKE_SSH_DIR`: the rules the fake answers from and the calls it
/// recorded. See the header of tests/support/fake-ssh for the file formats.
struct Ssh {
    dir: tempfile::TempDir,
    rules: Vec<String>,
}

impl Ssh {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().expect("create fake ssh tempdir"),
            rules: Vec::new(),
        }
    }

    fn rule(&mut self, selector: &str, exit: i32, stdout: &str, stderr: &str) -> &mut Self {
        let n = self.rules.len();
        let field = |kind: &str, text: &str| {
            if text.is_empty() {
                return "-".to_string();
            }
            let name = format!("rule{n}.{kind}");
            fs::write(self.dir.path().join(&name), text).expect("write ssh output");
            name
        };
        let line = format!(
            "{selector}\t{exit}\t{}\t{}",
            field("out", stdout),
            field("err", stderr)
        );
        self.rules.push(line);
        let mut body = self.rules.join("\n");
        body.push('\n');
        fs::write(self.dir.path().join("script"), body).expect("write ssh script");
        self
    }

    /// Answer ssh call number `n`.
    fn on_call(&mut self, n: usize, exit: i32, stdout: &str, stderr: &str) -> &mut Self {
        self.rule(&n.to_string(), exit, stdout, stderr)
    }

    /// Answer every call whose argv or stdin contains `needle`.
    fn on_match(&mut self, needle: &str, exit: i32, stdout: &str, stderr: &str) -> &mut Self {
        self.rule(&format!("@{needle}"), exit, stdout, stderr)
    }

    /// Recorded ssh invocations, each as its argument list. A call directory
    /// can exist for an instant before its `argv` does, so a read that races
    /// it is retried.
    fn calls(&self) -> Vec<Vec<String>> {
        let Ok(entries) = fs::read_dir(self.dir.path().join("calls")) else {
            return Vec::new();
        };
        let mut dirs: Vec<PathBuf> = entries.map(|e| e.unwrap().path()).collect();
        dirs.sort();
        dirs.into_iter()
            .map(|call| {
                let mut raw = fs::read(call.join("argv"));
                for _ in 0..50 {
                    if raw.as_ref().is_ok_and(|r| !r.is_empty()) {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    raw = fs::read(call.join("argv"));
                }
                let mut argv: Vec<String> = raw
                    .expect("read ssh argv")
                    .split(|b| *b == 0)
                    .map(|a| String::from_utf8_lossy(a).into_owned())
                    .collect();
                argv.pop();
                argv
            })
            .collect()
    }

    /// The remote command of every call (the last argument), in call order.
    fn remote_commands(&self) -> Vec<String> {
        self.calls()
            .iter()
            .filter_map(|argv| argv.last().cloned())
            .collect()
    }
}

/// An engine that answers the local volume lookup and the NFS container
/// liveness probe, as the success path needs.
fn engine() -> FakeEngine {
    let mut engine = FakeEngine::new();
    engine
        .rule(
            "volume inspect",
            0,
            "/var/lib/docker/volumes/avo-fake/_data\n",
            "",
        )
        .rule("inspect", 0, "true\n", "");
    engine
}

/// An ssh whose version check passes and whose `uname -m` says x86_64; every
/// other call exits 0 silently.
fn healthy_ssh() -> Ssh {
    let mut ssh = Ssh::new();
    ssh.on_call(3, 0, REMOTE_VERSION, "")
        .on_match("user@127.0.0.2 uname -m", 0, "x86_64\n", "");
    ssh
}

fn avocado(engine: &FakeEngine, ssh: &Ssh, project: &Path, args: &[&str]) -> Output {
    let yaml = project.join("avocado.yaml");
    if !yaml.exists() {
        fs::write(&yaml, CONFIG).expect("write avocado.yaml");
    }
    engine
        .command(env!("CARGO_BIN_EXE_avocado"), args)
        .env("AVOCADO_REPO_URL", "http://127.0.0.1:9")
        .env("FAKE_SSH_DIR", ssh.dir.path())
        .current_dir(project)
        .output()
        .expect("run avocado")
}

/// `avocado --runs-on HOST [global] sdk run [flags] -- echo "hi there"`.
fn sdk_run_on(
    host: &str,
    engine: &FakeEngine,
    ssh: &Ssh,
    project: &Path,
    global: &[&str],
    flags: &[&str],
) -> Output {
    let mut args = vec!["--offline", "--no-stamps", "--runs-on", host];
    args.extend_from_slice(global);
    args.extend(["sdk", "run"]);
    args.extend_from_slice(flags);
    args.extend(["--", "echo", "hi there"]);
    avocado(engine, ssh, project, &args)
}

fn sdk_run(
    engine: &FakeEngine,
    ssh: &Ssh,
    project: &Path,
    global: &[&str],
    flags: &[&str],
) -> Output {
    sdk_run_on(HOST, engine, ssh, project, global, flags)
}

fn sdk_install(engine: &FakeEngine, ssh: &Ssh, project: &Path, flags: &[&str]) -> Output {
    let mut args = vec![
        "--offline",
        "--no-stamps",
        "--runs-on",
        HOST,
        "sdk",
        "install",
    ];
    args.extend_from_slice(flags);
    avocado(engine, ssh, project, &args)
}

#[test]
fn runs_on_with_a_host_that_looks_like_an_ssh_option_is_refused_before_any_ssh_call() {
    let engine = FakeEngine::new();
    let ssh = healthy_ssh();
    let project = tempfile::tempdir().unwrap();
    let out = avocado(
        &engine,
        &ssh,
        project.path(),
        &[
            "--offline",
            "--no-stamps",
            "--runs-on=-oProxyCommand=touch /tmp/pwned",
            "sdk",
            "run",
            "--",
            "true",
        ],
    );
    assert_ne!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(
        stderr(&out).contains(
            "Invalid remote host '-oProxyCommand=touch /tmp/pwned': must not start with '-'"
        ),
        "{}",
        stderr(&out)
    );
    assert_eq!(ssh.calls(), Vec::<Vec<String>>::new());
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn is_cmd(call: &Call, words: &[&str]) -> bool {
    call.argv.len() >= words.len() && call.argv.iter().zip(words).all(|(a, w)| a == w)
}

/// The NFS container start: the one local `run` call carrying `--privileged`.
fn nfs_start(calls: &[Call]) -> &Call {
    let starts: Vec<&Call> = calls
        .iter()
        .filter(|c| is_cmd(c, &["run"]) && c.argv.iter().any(|a| a == "--privileged"))
        .collect();
    assert_eq!(
        starts.len(),
        1,
        "one NFS container start expected: {calls:?}"
    );
    starts[0]
}

fn no_nfs_container_started(calls: &[Call]) -> bool {
    !calls
        .iter()
        .any(|c| is_cmd(c, &["run"]) && c.argv.iter().any(|a| a == "--privileged"))
}

fn arg_after<'a>(call: &'a Call, flag: &str) -> &'a str {
    let at = call
        .argv
        .iter()
        .position(|a| a == flag)
        .unwrap_or_else(|| panic!("{flag} missing in {:?}", call.argv));
    &call.argv[at + 1]
}

/// The port from the `NFS server started on port N` line.
fn announced_port(stdout: &str) -> u16 {
    let rest = stdout
        .split("NFS server started on port ")
        .nth(1)
        .unwrap_or_else(|| panic!("no NFS port announcement in: {stdout}"));
    rest.split(|c: char| !c.is_ascii_digit())
        .next()
        .unwrap()
        .parse()
        .unwrap()
}

/// The suffix of the remote volume names (`avocado-src-<id>`).
fn session_id(ssh: &Ssh) -> String {
    let create = ssh
        .remote_commands()
        .into_iter()
        .find(|c| c.contains("volume create") && c.contains("device=:/src"))
        .expect("a remote src volume create");
    create.rsplit("avocado-src-").next().unwrap().to_string()
}

/// The remote container runs: `docker run` with the NFS volumes mounted.
fn remote_container_runs(ssh: &Ssh) -> Vec<String> {
    ssh.remote_commands()
        .into_iter()
        .filter(|c| c.starts_with("docker run --rm -v avocado-src-") && c.contains(":/mnt/src:rw"))
        .collect()
}

fn remote_volume_create(port: u16, export: &str, volume: &str) -> String {
    format!(
        "docker volume create --driver local --opt type=nfs --opt o=addr=127.0.0.1,rw,nfsvers=4,port={port},hard,timeo=600,retrans=5,actimeo=3,lookupcache=positive,noatime,nconnect=4 --opt device=:{export} {volume}"
    )
}

fn remote_volume_check(volume: &str) -> String {
    format!(
        "docker run --rm -v {volume}:/test:rw alpine:latest sh -c 'touch /test/.nfs-health-check && rm /test/.nfs-health-check'"
    )
}

// ===========================================================================
// A remote `sdk run`: setup, the container, teardown
// ===========================================================================

#[test]
fn sdk_run_on_a_remote_host_mounts_nfs_volumes_runs_the_container_and_tears_everything_down() {
    let engine = engine();
    let ssh = healthy_ssh();
    let project = tempfile::tempdir().unwrap();

    let out = sdk_run(&engine, &ssh, project.path(), &[], &[]);

    let text = stdout(&out);
    assert_eq!(out.status.code(), Some(0), "{text}\n{}", stderr(&out));
    for line in [
        "Remote execution mode: running on user@127.0.0.2",
        "Remote avocado version: 999.0.0",
        "Remote NFS volumes ready.",
        "_avocado: /var/lib/docker/volumes/avo-fake/_data -> remote:/opt/_avocado",
        "Remote resources cleaned up on user@127.0.0.2.",
        "SDK command completed successfully.",
    ] {
        assert!(text.contains(line), "missing {line:?} in: {text}");
    }
    assert!(
        text.contains(&format!(
            "src_dir: {} -> remote:/opt/src",
            project.path().display()
        )),
        "src_dir line, got: {text}"
    );
    let port = announced_port(&text);
    assert!(
        DEFAULT_NFS_PORT_RANGE.contains(&port),
        "auto-selected port {port} is outside {DEFAULT_NFS_PORT_RANGE:?}"
    );

    // ssh: the ControlMaster, the connectivity probe and version check, both
    // NFS volumes (each followed by its health check), the architecture probe,
    // the container, then the volumes removed and the ControlMaster told to exit.
    let id = session_id(&ssh);
    let src = format!("avocado-src-{id}");
    let state = format!("avocado-state-{id}");
    let calls = ssh.calls();
    assert!(
        calls[0].iter().any(|a| a == "-M") && calls[0].iter().any(|a| a == "-N"),
        "first ssh call starts the ControlMaster: {:?}",
        calls[0]
    );
    assert_eq!(calls[0].last().map(String::as_str), Some(HOST));
    let cmds = ssh.remote_commands();
    assert_eq!(cmds[1], "ok", "connectivity probe");
    assert!(
        cmds[2].contains("avocado --version"),
        "version check: {}",
        cmds[2]
    );
    assert_eq!(cmds[3], remote_volume_create(port, "/src", &src));
    assert_eq!(cmds[4], remote_volume_check(&src));
    assert_eq!(cmds[5], remote_volume_create(port, "/state", &state));
    assert_eq!(cmds[6], remote_volume_check(&state));
    assert_eq!(cmds[7], "uname -m");
    assert!(
        cmds[8].starts_with(&format!(
            "docker run --rm -v {src}:/mnt/src:rw -v {state}:/opt/_avocado:rw --device /dev/fuse --cap-add SYS_ADMIN --security-opt label=disable"
        )),
        "container run: {}",
        cmds[8]
    );
    assert_eq!(cmds[9], format!("docker volume rm -f {src}"));
    assert_eq!(cmds[10], format!("docker volume rm -f {state}"));
    assert_eq!(cmds.len(), 12, "no other ssh call: {cmds:?}");
    let last = &calls[11];
    assert_eq!(
        &last[last.len() - 4..],
        ["-O", "exit", "--", HOST],
        "the ControlMaster is stopped last: {last:?}"
    );

    // The container run carries the env, the platform from `uname -m`, the
    // image and the quoted command.
    let run = &cmds[8];
    for part in [
        " -e AVOCADO_TARGET='x86_64-unknown-linux-gnu'",
        " -e AVOCADO_HOST_PLATFORM='linux'",
        " -e AVOCADO_SRC_DIR='/opt/src'",
        " --platform linux/amd64",
        &format!(" {IMAGE} bash -c "),
        "'\\''hi there'\\''",
    ] {
        assert!(run.contains(part), "missing {part:?} in: {run}");
    }

    // The NFS container: started privileged on the host network with the
    // config and the two exported paths mounted, probed, then stopped and removed.
    let docker = engine.calls();
    let start = nfs_start(&docker);
    let name = arg_after(start, "--name").to_string();
    assert!(name.starts_with("avocado-nfs-"), "container name: {name}");
    assert_eq!(&start.argv[..4], ["run", "--rm", "-d", "--name"]);
    assert_eq!(arg_after(start, "--network"), "host");
    let mounts: Vec<&String> = start
        .argv
        .iter()
        .zip(start.argv.iter().skip(1))
        .filter(|(flag, _)| *flag == "-v")
        .map(|(_, v)| v)
        .collect();
    assert_eq!(mounts.len(), 4, "config, pid dir, src, state: {mounts:?}");
    assert!(mounts[0].ends_with("/ganesha.conf:/etc/ganesha/ganesha.conf:ro"));
    assert!(mounts[1].ends_with(":/var/run/ganesha"));
    let src_dir = project.path().display().to_string();
    assert_eq!(*mounts[2], format!("{src_dir}:{src_dir}"));
    let state_dir = "/var/lib/docker/volumes/avo-fake/_data";
    assert_eq!(*mounts[3], format!("{state_dir}:{state_dir}"));
    assert_eq!(
        &start.argv[start.argv.len() - 7..],
        [
            IMAGE,
            "ganesha.nfsd",
            "-f",
            "/etc/ganesha/ganesha.conf",
            "-F",
            "-L",
            "/dev/stderr"
        ]
    );
    let after: Vec<&Vec<String>> = docker
        .iter()
        .skip_while(|c| !std::ptr::eq(*c, start))
        .skip(1)
        .map(|c| &c.argv)
        .collect();
    assert_eq!(
        after,
        vec![
            &vec![
                "inspect".to_string(),
                "-f".to_string(),
                "{{.State.Running}}".to_string(),
                name.clone()
            ],
            &vec![
                "stop".to_string(),
                "-t".to_string(),
                "2".to_string(),
                name.clone()
            ],
            &vec!["rm".to_string(), "-f".to_string(), name.clone()],
        ],
        "container calls after the start"
    );
}

#[test]
fn sdk_run_verbose_reports_each_setup_and_teardown_step_in_order() {
    let engine = engine();
    let ssh = healthy_ssh();
    let project = tempfile::tempdir().unwrap();

    let out = sdk_run(&engine, &ssh, project.path(), &[], &["-v"]);

    let text = stdout(&out);
    assert_eq!(out.status.code(), Some(0), "{text}\n{}", stderr(&out));
    let steps = [
        "Using NFS port ",
        "Local IP for NFS: 127.0.0.1",
        "Local volume mountpoint: /var/lib/docker/volumes/avo-fake/_data",
        "Running on remote: docker run --rm -v avocado-src-",
        "Removing remote volume: avocado-src-",
        "Removing remote volume: avocado-state-",
        "Stopping NFS server...",
        "Closing SSH connection...",
        "Remote resources cleaned up on user@127.0.0.2.",
    ];
    let mut from = 0;
    for step in steps {
        let at = text[from..].find(step).unwrap_or_else(|| {
            panic!("{step:?} missing or out of order after byte {from}:\n{text}")
        });
        from += at + step.len();
    }
}

#[test]
fn explicit_nfs_port_already_in_use_aborts_before_any_nfs_container_or_remote_volume() {
    let engine = engine();
    let ssh = healthy_ssh();
    let project = tempfile::tempdir().unwrap();
    let busy = TcpListener::bind("0.0.0.0:0").unwrap();
    let port = busy.local_addr().unwrap().port().to_string();

    let out = sdk_run(&engine, &ssh, project.path(), &["--nfs-port", &port], &[]);

    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(
        stderr(&out).contains(&format!("Specified NFS port {port} is not available")),
        "stderr: {}",
        stderr(&out)
    );
    assert!(no_nfs_container_started(&engine.calls()));
    assert!(
        !ssh.remote_commands()
            .iter()
            .any(|c| c.contains("volume create")),
        "no remote volume was created: {:?}",
        ssh.remote_commands()
    );
}

#[test]
fn explicit_free_nfs_port_is_the_one_the_remote_volumes_mount() {
    let engine = engine();
    let ssh = healthy_ssh();
    let project = tempfile::tempdir().unwrap();
    let free = TcpListener::bind("0.0.0.0:0").unwrap();
    let port = free.local_addr().unwrap().port();
    drop(free);

    let out = sdk_run(
        &engine,
        &ssh,
        project.path(),
        &["--nfs-port", &port.to_string()],
        &[],
    );

    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(announced_port(&stdout(&out)), port);
    let id = session_id(&ssh);
    assert!(
        ssh.remote_commands().contains(&remote_volume_create(
            port,
            "/src",
            &format!("avocado-src-{id}")
        )),
        "src volume mounts port {port}: {:?}",
        ssh.remote_commands()
    );
}

#[test]
fn unresolvable_remote_host_aborts_naming_the_failed_local_ip_lookup() {
    let engine = engine();
    let ssh = healthy_ssh();
    let project = tempfile::tempdir().unwrap();

    let out = sdk_run_on(
        "user@no-such-host.invalid",
        &engine,
        &ssh,
        project.path(),
        &[],
        &[],
    );

    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(
        err.contains("Failed to determine local IP for NFS server"),
        "stderr: {err}"
    );
    assert!(
        err.contains("Failed to resolve remote host 'no-such-host.invalid'"),
        "stderr: {err}"
    );
    assert!(no_nfs_container_started(&engine.calls()));
}

#[test]
fn remote_that_refuses_the_connectivity_probe_aborts_with_the_ssh_error() {
    let engine = engine();
    let mut ssh = healthy_ssh();
    ssh.on_call(2, 255, "", "Permission denied (publickey).");
    let project = tempfile::tempdir().unwrap();

    let out = sdk_run(&engine, &ssh, project.path(), &[], &[]);

    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(
        err.contains("Cannot connect to 'user@127.0.0.2' via SSH"),
        "stderr: {err}"
    );
    assert!(
        err.contains("Permission denied (publickey)."),
        "stderr: {err}"
    );
    assert!(no_nfs_container_started(&engine.calls()));
}

#[test]
fn remote_older_than_the_local_cli_aborts_before_starting_the_nfs_server() {
    let engine = engine();
    let mut ssh = Ssh::new();
    ssh.on_call(3, 0, "avocado 0.0.1\n", "");
    let project = tempfile::tempdir().unwrap();

    let out = sdk_run(&engine, &ssh, project.path(), &[], &[]);

    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(
        err.contains("Remote avocado version '0.0.1' is older than local version"),
        "stderr: {err}"
    );
    assert!(no_nfs_container_started(&engine.calls()));
}

#[test]
fn unreadable_remote_version_warns_and_never_prints_the_green_version_line() {
    let engine = engine();
    let mut ssh = healthy_ssh();
    ssh.rules.clear();
    ssh.on_call(3, 0, "not a version banner\n", "").on_match(
        "user@127.0.0.2 uname -m",
        0,
        "x86_64\n",
        "",
    );
    let project = tempfile::tempdir().unwrap();

    let out = sdk_run(&engine, &ssh, project.path(), &[], &[]);

    let all = format!("{}\n{}", stdout(&out), stderr(&out));
    assert_eq!(out.status.code(), Some(0), "{all}");
    assert!(
        all.contains("so the version check was skipped"),
        "the skipped check is announced: {all}"
    );
    assert!(
        !all.contains("Remote avocado version:"),
        "a skipped check must not render as a verified version: {all}"
    );
}

#[test]
fn localhost_target_skips_the_version_check_without_a_notice() {
    let engine = engine();
    let mut ssh = Ssh::new();
    ssh.on_match("user@localhost uname -m", 0, "x86_64\n", "");
    let project = tempfile::tempdir().unwrap();

    let out = sdk_run_on("user@localhost", &engine, &ssh, project.path(), &[], &[]);

    let text = stdout(&out);
    assert_eq!(out.status.code(), Some(0), "{text}\n{}", stderr(&out));
    assert!(!text.contains("Remote avocado version"), "stdout: {text}");
    assert!(
        !ssh.remote_commands()
            .iter()
            .any(|c| c.contains("avocado --version")),
        "no version probe on localhost: {:?}",
        ssh.remote_commands()
    );
}

#[test]
fn nfs_container_that_cannot_start_aborts_setup_with_the_engine_message() {
    let mut engine = FakeEngine::new();
    engine
        .rule("run", 125, "", "port is already allocated")
        .rule(
            "volume inspect",
            0,
            "/var/lib/docker/volumes/avo-fake/_data\n",
            "",
        );
    let ssh = healthy_ssh();
    let project = tempfile::tempdir().unwrap();

    let out = sdk_run(&engine, &ssh, project.path(), &[], &[]);

    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(
        err.contains("Failed to start NFS server")
            && err.contains("Failed to start NFS server container: port is already allocated"),
        "stderr: {err}"
    );
    assert!(
        !ssh.remote_commands()
            .iter()
            .any(|c| c.contains("volume create")),
        "no remote volume without the NFS server: {:?}",
        ssh.remote_commands()
    );
}

#[test]
fn local_volume_whose_mountpoint_cannot_be_read_aborts_setup_naming_the_volume() {
    let mut engine = FakeEngine::new();
    engine.rule("volume inspect", 1, "", "Error: No such volume");
    let ssh = healthy_ssh();
    let project = tempfile::tempdir().unwrap();

    let out = sdk_run(&engine, &ssh, project.path(), &[], &[]);

    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(
        err.contains("Failed to get mountpoint for volume 'avo-"),
        "stderr: {err}"
    );
    assert!(err.contains("Error: No such volume"), "stderr: {err}");
    assert!(no_nfs_container_started(&engine.calls()));
}

#[test]
fn remote_volume_failure_after_the_nfs_server_started_removes_the_container_and_reports_the_step() {
    let engine = engine();
    let mut ssh = healthy_ssh();
    // `volume create` is tried three times; fail every attempt.
    for n in 4..=6 {
        ssh.on_call(n, 1, "", "volume create exploded");
    }
    let project = tempfile::tempdir().unwrap();

    let out = sdk_run(&engine, &ssh, project.path(), &[], &[]);

    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(
        err.contains("Failed to create NFS volume 'avocado-src-"),
        "stderr: {err}"
    );
    let docker = engine.calls();
    let name = arg_after(nfs_start(&docker), "--name").to_string();
    assert!(
        docker.iter().any(|c| is_cmd(c, &["rm", "-f", &name])),
        "container {name} removed: {docker:?}"
    );
    let cmds = ssh.remote_commands();
    assert!(
        cmds.last()
            .is_some_and(|_| ssh.calls().last().is_some_and(|argv| argv.ends_with(&[
                "-O".into(),
                "exit".into(),
                "--".into(),
                HOST.into()
            ]))),
        "the ControlMaster is stopped after the failed setup: {cmds:?}"
    );
}

#[test]
fn architecture_probe_failure_aborts_the_remote_run_and_still_tears_down() {
    let engine = engine();
    let mut ssh = Ssh::new();
    ssh.on_call(3, 0, REMOTE_VERSION, "")
        .on_match("user@127.0.0.2 uname -m", 1, "", "uname: boom");
    let project = tempfile::tempdir().unwrap();

    let out = sdk_run(&engine, &ssh, project.path(), &[], &[]);

    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(err.contains("Remote container execution failed"), "{err}");
    assert!(
        err.contains("Failed to get architecture from 'user@127.0.0.2': uname: boom"),
        "{err}"
    );
    assert!(remote_container_runs(&ssh).is_empty(), "no container ran");
    let id = session_id(&ssh);
    let cmds = ssh.remote_commands();
    assert!(cmds.contains(&format!("docker volume rm -f avocado-src-{id}")));
    assert!(cmds.contains(&format!("docker volume rm -f avocado-state-{id}")));
}

#[test]
fn failing_remote_container_exits_nonzero_and_still_removes_volumes_and_the_nfs_container() {
    let engine = engine();
    let mut ssh = healthy_ssh();
    ssh.on_match(" -tt -- user@127.0.0.2 docker run", 3, "", "");
    let project = tempfile::tempdir().unwrap();

    let out = sdk_run(&engine, &ssh, project.path(), &[], &[]);

    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("SDK command failed"),
        "{}",
        stderr(&out)
    );
    assert_eq!(remote_container_runs(&ssh).len(), 1);
    let id = session_id(&ssh);
    let cmds = ssh.remote_commands();
    assert!(cmds.contains(&format!("docker volume rm -f avocado-src-{id}")));
    assert!(cmds.contains(&format!("docker volume rm -f avocado-state-{id}")));
    let docker = engine.calls();
    let name = arg_after(nfs_start(&docker), "--name").to_string();
    assert!(docker
        .iter()
        .any(|c| is_cmd(c, &["stop", "-t", "2", &name])));
    assert!(docker.iter().any(|c| is_cmd(c, &["rm", "-f", &name])));
}

// ===========================================================================
// Signing through the remote container
// ===========================================================================

#[test]
fn signing_runtime_tunnels_the_socket_installs_the_helper_and_mounts_both_in_the_remote_container()
{
    let engine = engine();
    let ssh = healthy_ssh();
    let project = tempfile::tempdir().unwrap();
    fs::write(project.path().join("avocado.yaml"), SIGNING_CONFIG).unwrap();
    let key = avocado(
        &engine,
        &ssh,
        project.path(),
        &["signing-keys", "create", "k1"],
    );
    assert_eq!(key.status.code(), Some(0), "{}", stderr(&key));
    let ssh = {
        // Count only the calls of the run under test.
        let fresh = healthy_ssh();
        drop(ssh);
        fresh
    };

    let out = sdk_run(&engine, &ssh, project.path(), &[], &["-v", "-r", "default"]);

    let text = stdout(&out);
    assert_eq!(out.status.code(), Some(0), "{text}\n{}", stderr(&out));
    let id = session_id(&ssh);
    let remote_socket = format!("/tmp/avocado-sign-{id}.sock");
    let helper = format!("/tmp/avocado-sign-request-{id}");
    assert!(
        text.contains(&format!("Setting up signing tunnel: {remote_socket} -> ")),
        "stdout: {text}"
    );
    assert!(
        text.contains(&format!("Created signing helper script at {helper}")),
        "stdout: {text}"
    );

    // The tunnel is an `ssh -R REMOTE:LOCAL` to the host.
    let tunnel = ssh
        .calls()
        .into_iter()
        .find(|argv| argv.iter().any(|a| a == "-R"))
        .expect("an ssh -R tunnel call");
    let spec = arg_after_in(&tunnel, "-R");
    assert!(
        spec.starts_with(&format!("{remote_socket}:")) && spec.ends_with("/sign.sock"),
        "tunnel spec: {spec}"
    );
    assert!(tunnel.iter().any(|a| a == "ExitOnForwardFailure=yes"));
    assert_eq!(tunnel.last().map(String::as_str), Some(HOST));

    // The helper script is written and made executable on the remote.
    let cmds = ssh.remote_commands();
    let write_helper = cmds
        .iter()
        .find(|c| c.starts_with("printf '%s' '"))
        .expect("the helper script is written on the remote");
    assert!(
        write_helper.ends_with(&format!("> {helper} && chmod +x {helper}")),
        "helper write: {}",
        &write_helper[write_helper.len().saturating_sub(120)..]
    );

    // The container mounts the socket and the helper and is told to sign.
    let runs = remote_container_runs(&ssh);
    assert_eq!(runs.len(), 1, "{cmds:?}");
    for part in [
        format!(" -v {remote_socket}:{remote_socket} -e AVOCADO_SIGNING_SOCKET={remote_socket}"),
        format!(" -v {helper}:/usr/local/bin/avocado-sign-request:ro"),
        " -e AVOCADO_SIGNING_ENABLED='1'".to_string(),
        " -e AVOCADO_SIGNING_KEY_NAME='k1'".to_string(),
        " -e AVOCADO_SIGNING_CHECKSUM='sha256'".to_string(),
    ] {
        assert!(runs[0].contains(&part), "missing {part:?} in: {}", runs[0]);
    }

    // Teardown removes the helper before the volumes.
    let rm_helper = cmds
        .iter()
        .position(|c| *c == format!("rm -f {helper}"))
        .expect("the remote helper is removed");
    let rm_volume = cmds
        .iter()
        .position(|c| *c == format!("docker volume rm -f avocado-src-{id}"))
        .expect("the src volume is removed");
    assert!(rm_helper < rm_volume, "{cmds:?}");
}

fn arg_after_in<'a>(argv: &'a [String], flag: &str) -> &'a str {
    let at = argv
        .iter()
        .position(|a| a == flag)
        .unwrap_or_else(|| panic!("{flag} missing in {argv:?}"));
    &argv[at + 1]
}

// ===========================================================================
// Captured container commands (`sdk install` reads kernels and packages)
// ===========================================================================

/// An ssh that answers the kernel repoquery and the rpm queries `sdk install`
/// makes inside the remote container.
fn installing_ssh() -> Ssh {
    let mut ssh = healthy_ssh();
    ssh.on_match("repoquery --whatprovides", 0, "avocado-kernel-6.6.1\n", "")
        .on_match(
            "%{NAME} %{VERSION}-%{RELEASE}.%{ARCH}",
            0,
            "avocado-pkg 1.0-r0.x86_64\n",
            "",
        );
    ssh
}

#[test]
fn sdk_install_on_a_remote_host_resolves_the_kernel_from_the_remote_repoquery_output() {
    let engine = engine();
    let ssh = installing_ssh();
    let project = tempfile::tempdir().unwrap();

    let out = sdk_install(&engine, &ssh, project.path(), &[]);

    let text = stdout(&out);
    assert_eq!(out.status.code(), Some(0), "{text}\n{}", stderr(&out));
    assert!(
        text.contains("Resolved kernel version: 6.6.1 (sysroot: target-sysroot)"),
        "the kernel came from the remote output: {text}"
    );
    assert!(text.contains("Installed SDK dependencies."), "{text}");
    let queries: Vec<String> = remote_container_runs(&ssh)
        .into_iter()
        .filter(|c| c.contains("repoquery --whatprovides"))
        .collect();
    assert!(!queries.is_empty(), "the kernel query ran on the remote");
    let id = session_id(&ssh);
    let cmds = ssh.remote_commands();
    assert!(cmds.contains(&format!("docker volume rm -f avocado-src-{id}")));
    assert!(cmds.contains(&format!("docker volume rm -f avocado-state-{id}")));
}

#[test]
fn remote_container_command_failure_prints_the_stderr_tail_and_the_install_reports_no_kernels() {
    let engine = engine();
    let mut ssh = healthy_ssh();
    ssh.on_match(
        "repoquery --whatprovides",
        1,
        "",
        "dnf exploded on the remote",
    );
    let project = tempfile::tempdir().unwrap();

    let out = sdk_install(&engine, &ssh, project.path(), &[]);

    let all = format!("{}\n{}", stdout(&out), stderr(&out));
    assert_eq!(out.status.code(), Some(1), "{all}");
    assert!(
        all.contains("Remote container command failed:\ndnf exploded on the remote"),
        "the remote stderr is surfaced: {all}"
    );
    assert!(
        !all.contains("docker run --rm -v avocado-src-"),
        "the docker command line (it carries -e KEY=value pairs) is not printed: {all}"
    );
    assert!(
        all.contains("no kernel versions found in the repository to choose from"),
        "{all}"
    );
}

#[test]
fn verbose_remote_container_command_failure_prints_the_whole_remote_stderr() {
    let engine = engine();
    let mut ssh = healthy_ssh();
    ssh.on_match(
        "repoquery --whatprovides",
        1,
        "",
        "line one of dnf output\nline two of dnf output\n",
    );
    let project = tempfile::tempdir().unwrap();

    let out = sdk_install(&engine, &ssh, project.path(), &["-v"]);

    let all = format!("{}\n{}", stdout(&out), stderr(&out));
    assert_eq!(out.status.code(), Some(1), "{all}");
    assert!(
        all.contains(
            "Remote container command failed:\nline one of dnf output\nline two of dnf output"
        ),
        "{all}"
    );
    assert!(
        all.contains("Running on remote (capturing output): docker run --rm -v avocado-src-"),
        "verbose names the captured remote run: {all}"
    );
}

// ===========================================================================
// nfs_server: the pure pieces
// ===========================================================================

#[test]
fn nfs_export_renders_the_exact_ganesha_export_block() {
    let export = NfsExport::new(7, PathBuf::from("/home/u/project"), "/src".to_string());

    assert_eq!(
        export.to_ganesha_config(),
        r#"EXPORT {
  Export_Id = 7;
  Path = "/home/u/project";
  Pseudo = "/src";
  SecType = sys,none;
  Access_Type = RW;
  Squash = No_Root_Squash;
  FSAL {
    name = VFS;
  }
  CLIENT {
    Clients = *;
    Access_Type = RW;
  }
}
"#
    );
}

#[test]
fn nfs_server_config_defaults_to_the_first_auto_port_with_no_exports() {
    let config = NfsServerConfig::default();

    assert_eq!(config.port, 12050);
    assert!(config.exports.is_empty());
    assert!(!config.verbose);
    assert_eq!(config.bind_addr, "0.0.0.0");
    assert_eq!(DEFAULT_NFS_PORT_RANGE, 12050..=12099);
}

#[test]
fn add_export_numbers_exports_from_one_in_the_order_added() {
    let mut config = NfsServerConfig::new(13000);
    config
        .add_export(PathBuf::from("/a"), "/src".to_string())
        .add_export(PathBuf::from("/b"), "/state".to_string());

    let ids: Vec<(u32, String, String)> = config
        .exports
        .iter()
        .map(|e| {
            (
                e.export_id,
                e.local_path.display().to_string(),
                e.pseudo_path.clone(),
            )
        })
        .collect();
    assert_eq!(
        ids,
        vec![
            (1, "/a".to_string(), "/src".to_string()),
            (2, "/b".to_string(), "/state".to_string())
        ]
    );
}

#[test]
fn ganesha_config_carries_port_bind_address_log_level_and_every_export_in_order() {
    let mut config = NfsServerConfig::new(13001).with_verbose(true);
    config.bind_addr = "10.1.2.3".to_string();
    config.add_export(PathBuf::from("/a"), "/src".to_string());
    config.add_export(PathBuf::from("/b"), "/state".to_string());

    let text = config.generate_ganesha_config();

    assert!(text.contains("Default_Log_Level = DEBUG;"), "{text}");
    assert!(text.contains("  NFS_Port = 13001;"), "{text}");
    assert!(text.contains("  Bind_addr = 10.1.2.3;"), "{text}");
    assert!(text.contains("  Protocols = 4;"), "{text}");
    let src = text.find("Pseudo = \"/src\"").expect("src export");
    let state = text.find("Pseudo = \"/state\"").expect("state export");
    let defaults = text.find("EXPORT_DEFAULTS {").expect("defaults block");
    assert!(defaults < src && src < state, "export order: {text}");
    assert!(text.ends_with("}\n\n") || text.ends_with("}\n"), "{text}");
}

#[test]
fn ganesha_config_without_verbose_logs_at_event_level() {
    let text = NfsServerConfig::new(13002).generate_ganesha_config();

    assert!(text.contains("Default_Log_Level = EVENT;"), "{text}");
    assert!(!text.contains("DEBUG"), "{text}");
    assert!(!text.contains("EXPORT {"), "no export blocks: {text}");
}

#[test]
fn a_bound_port_is_unavailable_and_a_released_one_is_available_again() {
    let listener = TcpListener::bind("0.0.0.0:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    assert!(!is_port_available(port));
    assert_eq!(find_available_port(port..=port), None);

    drop(listener);
    assert!(is_port_available(port));
    assert_eq!(find_available_port(port..=port), Some(port));
}

// ===========================================================================
// nfs_server: the container, through a scripted container tool
// ===========================================================================

/// One script serves every test: the tool a test passes is a symlink to it in
/// that test's own directory, so the script finds its state with `dirname $0`.
/// Writing it once keeps a file open for writing from racing the exec of
/// another test's tool in this multi-threaded process.
fn tool_script() -> &'static Path {
    static SCRIPT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    SCRIPT.get_or_init(|| {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("create tool script dir").keep();
        let path = dir.join("fake-tool");
        fs::write(&path, TOOL_SCRIPT).expect("write tool script");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod tool script");
        path
    })
}

/// Logs each call as one line in `calls.log`; for `run` it copies the mounted
/// ganesha.conf to `ganesha.conf.copy`. A call exits `exit_<cmd>` (default 0),
/// prints `out_<cmd>` to stdout and `err_<cmd>` to stderr, where `<cmd>` is the
/// first argument.
const TOOL_SCRIPT: &str = r#"#!/bin/sh
dir=$(dirname "$0")
printf '%s\n' "$*" >>"$dir/calls.log"
cmd=$1
if [ "$cmd" = run ]; then
  prev=
  for a in "$@"; do
    if [ "$prev" = -v ]; then
      case "$a" in
        *:/etc/ganesha/ganesha.conf:ro)
          cp "${a%:/etc/ganesha/ganesha.conf:ro}" "$dir/ganesha.conf.copy" ;;
      esac
    fi
    prev=$a
  done
fi
if [ -f "$dir/out_$cmd" ]; then cat "$dir/out_$cmd"; fi
if [ -f "$dir/err_$cmd" ]; then cat "$dir/err_$cmd" >&2; fi
code=0
if [ -f "$dir/exit_$cmd" ]; then code=$(cat "$dir/exit_$cmd"); fi
exit "$code"
"#;

struct FakeTool {
    dir: tempfile::TempDir,
}

impl FakeTool {
    /// A tool that starts containers and reports them running.
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("create fake tool dir");
        std::os::unix::fs::symlink(tool_script(), dir.path().join("tool"))
            .expect("link the tool script");
        let tool = Self { dir };
        tool.set("out_inspect", "true\n");
        tool
    }

    fn path(&self) -> String {
        self.dir.path().join("tool").display().to_string()
    }

    /// Script one answer: `exit_<cmd>`, `out_<cmd>` or `err_<cmd>`.
    fn set(&self, file: &str, text: &str) -> &Self {
        fs::write(self.dir.path().join(file), text).expect("write tool answer");
        self
    }

    /// Each call as its space-joined arguments.
    fn calls(&self) -> Vec<String> {
        fs::read_to_string(self.dir.path().join("calls.log"))
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }

    /// The ganesha.conf the container was started with, as it was on disk then.
    fn config_seen_by_the_container(&self) -> String {
        fs::read_to_string(self.dir.path().join("ganesha.conf.copy"))
            .expect("the container start mounted a ganesha.conf")
    }
}

/// A port with a listener on it, so the readiness poll connects at once.
fn listening_port() -> (TcpListener, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

fn start_args(call: &str) -> Vec<&str> {
    call.split(' ').collect()
}

fn mounts_of<'a>(args: &[&'a str]) -> Vec<&'a str> {
    args.iter()
        .zip(args.iter().skip(1))
        .filter(|(flag, _)| **flag == "-v")
        .map(|(_, v)| *v)
        .collect()
}

#[tokio::test]
async fn start_in_container_runs_ganesha_with_the_written_config_and_deduplicated_mounts() {
    let tool = FakeTool::new();
    let (_listener, port) = listening_port();
    let mut config = NfsServerConfig::new(port);
    config.add_export(PathBuf::from("/work/src"), "/src".to_string());
    config.add_export(PathBuf::from("/opt/nfs-state"), "/state".to_string());
    let expected_config = config.generate_ganesha_config();

    let server = NfsServer::start_in_container(
        config,
        &tool.path(),
        "sdk:img",
        vec![("state-vol".to_string(), "/opt/nfs-state".to_string())],
    )
    .await
    .expect("the NFS container starts");

    let calls = tool.calls();
    assert_eq!(calls.len(), 2, "run then inspect: {calls:?}");
    let args = start_args(&calls[0]);
    assert_eq!(&args[..4], ["run", "--rm", "-d", "--name"]);
    let name = args[4];
    assert!(
        name.len() == "avocado-nfs-".len() + 8
            && name.starts_with("avocado-nfs-")
            && name["avocado-nfs-".len()..]
                .chars()
                .all(|c| c.is_ascii_hexdigit()),
        "container name: {name}"
    );
    assert_eq!(&args[5..8], ["--privileged", "--network", "host"]);
    let mounts = mounts_of(&args);
    assert_eq!(mounts.len(), 4, "{mounts:?}");
    assert!(mounts[0].ends_with("/ganesha.conf:/etc/ganesha/ganesha.conf:ro"));
    assert!(mounts[1].ends_with(":/var/run/ganesha"));
    assert_eq!(
        &mounts[2..],
        ["state-vol:/opt/nfs-state", "/work/src:/work/src"],
        "the export already mounted as a volume is not mounted a second time"
    );
    assert_eq!(
        &args[args.len() - 7..],
        [
            "sdk:img",
            "ganesha.nfsd",
            "-f",
            "/etc/ganesha/ganesha.conf",
            "-F",
            "-L",
            "/dev/stderr"
        ]
    );
    assert_eq!(
        calls[1],
        format!("inspect -f {{{{.State.Running}}}} {name}"),
        "liveness probe"
    );
    assert_eq!(tool.config_seen_by_the_container(), expected_config);
    let conf_dir = Path::new(mounts[0].split(':').next().unwrap())
        .parent()
        .unwrap()
        .to_path_buf();
    assert!(conf_dir.exists(), "config dir lives while the server runs");

    server.stop().await.expect("stop succeeds");

    let calls = tool.calls();
    assert_eq!(calls[2], format!("stop -t 2 {name}"));
    assert_eq!(calls[3], format!("rm -f {name}"));
    assert_eq!(calls.len(), 4, "{calls:?}");
    assert!(!conf_dir.exists(), "config dir is removed with the server");
}

#[tokio::test]
async fn start_in_container_verbose_still_starts_and_stops_the_same_container() {
    let tool = FakeTool::new();
    let (_listener, port) = listening_port();
    let mut config = NfsServerConfig::new(port).with_verbose(true);
    config.add_export(PathBuf::from("/work/src"), "/src".to_string());

    let server = NfsServer::start_in_container(config, &tool.path(), "sdk:img", Vec::new())
        .await
        .expect("the NFS container starts");
    server.stop().await.expect("stop succeeds");

    let calls = tool.calls();
    assert_eq!(calls.len(), 4, "{calls:?}");
    let args = start_args(&calls[0]);
    let name = args[4];
    assert_eq!(calls[2], format!("stop -t 2 {name}"));
    assert_eq!(calls[3], format!("rm -f {name}"));
    assert!(
        tool.config_seen_by_the_container()
            .contains("Default_Log_Level = DEBUG;"),
        "verbose reaches the ganesha config"
    );
}

#[tokio::test]
async fn start_in_container_gives_up_waiting_for_the_port_after_two_seconds_and_continues() {
    let tool = FakeTool::new();
    // Nothing listens on this port.
    let free = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = free.local_addr().unwrap().port();
    drop(free);
    let config = NfsServerConfig::new(port).with_verbose(true);

    let began = std::time::Instant::now();
    let server = NfsServer::start_in_container(config, &tool.path(), "sdk:img", Vec::new())
        .await
        .expect("a silent port is not fatal while the container reports running");
    let waited = began.elapsed();

    assert!(
        waited >= std::time::Duration::from_millis(1900),
        "waited only {waited:?} for the port"
    );
    assert_eq!(
        tool.calls().len(),
        2,
        "run then inspect: {:?}",
        tool.calls()
    );
    drop(server);
}

#[tokio::test]
async fn start_in_container_reports_the_engine_stderr_when_the_container_cannot_start() {
    let tool = FakeTool::new();
    tool.set("exit_run", "125")
        .set("err_run", "docker: port is already allocated.\n");

    let err = NfsServer::start_in_container(
        NfsServerConfig::new(13100),
        &tool.path(),
        "sdk:img",
        Vec::new(),
    )
    .await
    .err()
    .expect("a failed start is an error");

    assert_eq!(
        err.to_string(),
        "Failed to start NFS server container: docker: port is already allocated."
    );
    let calls = tool.calls();
    assert_eq!(
        calls.len(),
        1,
        "nothing is probed after a failed start: {calls:?}"
    );
}

#[tokio::test]
async fn start_in_container_that_is_not_running_includes_the_container_logs() {
    let tool = FakeTool::new();
    tool.set("out_inspect", "false\n")
        .set("err_logs", "ganesha: bind failed\n");
    let (_listener, port) = listening_port();

    let err = NfsServer::start_in_container(
        NfsServerConfig::new(port),
        &tool.path(),
        "sdk:img",
        Vec::new(),
    )
    .await
    .err()
    .expect("a stopped container is an error");

    assert_eq!(
        err.to_string(),
        "NFS server container failed to start. Logs:\nganesha: bind failed\n"
    );
    let calls = tool.calls();
    assert_eq!(calls.len(), 3, "run, inspect, logs: {calls:?}");
    let name = start_args(&calls[0])[4].to_string();
    assert_eq!(calls[2], format!("logs {name}"));
}

#[tokio::test]
async fn start_in_container_whose_inspect_fails_includes_the_container_logs() {
    let tool = FakeTool::new();
    tool.set("exit_inspect", "1")
        .set("out_inspect", "")
        .set("err_logs", "ganesha: no such container\n");
    let (_listener, port) = listening_port();

    let err = NfsServer::start_in_container(
        NfsServerConfig::new(port),
        &tool.path(),
        "sdk:img",
        Vec::new(),
    )
    .await
    .err()
    .expect("a failed inspect is an error");

    assert_eq!(
        err.to_string(),
        "NFS server container failed to start. Logs:\nganesha: no such container\n"
    );
}

#[tokio::test]
#[ignore = "bug: start_in_container leaks the started container when the liveness inspect fails; nothing stops or removes it"]
async fn start_in_container_whose_inspect_fails_stops_or_removes_the_container_it_started() {
    let tool = FakeTool::new();
    tool.set("exit_inspect", "1").set("out_inspect", "");
    let (_listener, port) = listening_port();

    let result = NfsServer::start_in_container(
        NfsServerConfig::new(port),
        &tool.path(),
        "sdk:img",
        Vec::new(),
    )
    .await;

    assert!(result.is_err());
    let calls = tool.calls();
    let name = start_args(&calls[0])[4].to_string();
    assert!(
        calls.contains(&format!("rm -f {name}")) || calls.contains(&format!("stop -t 2 {name}")),
        "container {name} was started and then abandoned: {calls:?}"
    );
}

#[tokio::test]
async fn start_in_container_with_a_tool_that_does_not_exist_names_the_failed_start() {
    let err = NfsServer::start_in_container(
        NfsServerConfig::new(13101),
        "/nonexistent/container-tool",
        "sdk:img",
        Vec::new(),
    )
    .await
    .err()
    .expect("a missing tool is an error");

    let chain = format!("{err:#}");
    assert!(
        chain.starts_with("Failed to start NFS server container: "),
        "{chain}"
    );
    assert!(chain.contains("No such file or directory"), "{chain}");
}

#[tokio::test]
async fn volume_mountpoint_is_the_trimmed_inspect_output() {
    let tool = FakeTool::new();
    tool.set("out_volume", "/var/lib/docker/volumes/v1/_data\n");

    let path = get_docker_volume_mountpoint(&tool.path(), "v1")
        .await
        .expect("mountpoint");

    assert_eq!(path, PathBuf::from("/var/lib/docker/volumes/v1/_data"));
    assert_eq!(
        tool.calls(),
        vec!["volume inspect v1 --format {{.Mountpoint}}".to_string()]
    );
}

#[tokio::test]
async fn volume_mountpoint_failure_names_the_volume_and_carries_the_engine_stderr() {
    let tool = FakeTool::new();
    tool.set("exit_volume", "1")
        .set("err_volume", "Error: No such volume: v1\n");

    let err = get_docker_volume_mountpoint(&tool.path(), "v1")
        .await
        .expect_err("a failed inspect is an error");

    assert_eq!(
        err.to_string(),
        "Failed to get mountpoint for volume 'v1': Error: No such volume: v1\n"
    );
}

#[tokio::test]
async fn volume_with_an_empty_mountpoint_is_an_error() {
    let tool = FakeTool::new();
    tool.set("out_volume", "  \n");

    let err = get_docker_volume_mountpoint(&tool.path(), "v1")
        .await
        .expect_err("an empty mountpoint is an error");

    assert_eq!(err.to_string(), "Docker volume 'v1' has no mountpoint");
}

#[tokio::test]
async fn volume_inspect_with_a_tool_that_does_not_exist_names_the_volume() {
    let err = get_docker_volume_mountpoint("/nonexistent/container-tool", "v1")
        .await
        .expect_err("a missing tool is an error");

    assert_eq!(err.to_string(), "Failed to inspect Docker volume 'v1'");
}
