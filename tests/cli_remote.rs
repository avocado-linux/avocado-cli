//! `src/utils/remote.rs` (the ssh client behind `--runs-on`, `var-key enroll`
//! and `container dev`) and `src/commands/provision_remote.rs` (provisioning
//! and driving a Rubicon through a hub), run against the recording fake `ssh`
//! in tests/support/fake-ssh (its header documents the script format).
//!
//! Two kinds of test share the file. Library tests call the public API of the
//! two modules in this process, with the fake `ssh` first on PATH and HOME
//! pointed at a tempdir; they change process-wide environment, so every one of
//! them is `#[serial]`. CLI tests run the built binary and read what it left
//! behind. Nothing here reaches a real host, VM, Rubicon or network.

#![cfg(unix)]

#[path = "support/fake_connect.rs"]
mod fake_connect;
#[path = "common/fake_engine.rs"]
mod fake_engine;

use avocado_cli::utils::remote::{
    get_local_ip_for_remote, RemoteHost, RemoteVersionCheck, RemoteVolumeManager, SshClient,
    SshControlMaster, SshTunnel,
};
use serial_test::serial;
use std::fs;
use std::path::{Path, PathBuf};

// ===========================================================================
// The fake ssh, as the tests script and read it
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

    /// Put the fake first on this process's PATH and aim it at this directory.
    /// `record_stdin` makes it read and keep each call's stdin, which blocks on
    /// a call that inherits an open one: leave it off for an interactive call.
    fn activate(&self, record_stdin: bool) {
        let support = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support");
        let path = format!(
            "{}:{}",
            support.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        std::env::set_var("PATH", path);
        std::env::set_var("FAKE_SSH_DIR", self.dir.path());
        if record_stdin {
            std::env::set_var("FAKE_SSH_RECORD_STDIN", "1");
        } else {
            std::env::remove_var("FAKE_SSH_RECORD_STDIN");
        }
    }

    fn call_dirs(&self) -> Vec<PathBuf> {
        let Ok(entries) = fs::read_dir(self.dir.path().join("calls")) else {
            return Vec::new();
        };
        let mut dirs: Vec<PathBuf> = entries.map(|e| e.unwrap().path()).collect();
        dirs.sort();
        dirs
    }

    /// Recorded ssh invocations, each as its argument list. A call directory
    /// can exist for an instant before its `argv` does, so a read that races
    /// it is retried.
    fn calls(&self) -> Vec<Vec<String>> {
        self.call_dirs()
            .into_iter()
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

    /// What call number `n` (1-based) read on stdin.
    fn stdin_of(&self, n: usize) -> Vec<u8> {
        fs::read(self.dir.path().join(format!("calls/{n:04}/stdin"))).expect("read ssh stdin")
    }
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

fn host(spec: &str) -> RemoteHost {
    RemoteHost::parse(spec).unwrap()
}

fn client(spec: &str) -> SshClient {
    SshClient::new(host(spec))
}

/// The non-interactive ssh options every `SshClient` call starts with.
fn batch_args() -> Vec<String> {
    [
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=accept-new",
    ]
    .map(String::from)
    .to_vec()
}

fn argv(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| s.to_string()).collect()
}

// ===========================================================================
// RemoteHost
// ===========================================================================

#[test]
fn host_spec_with_a_user_splits_at_the_first_at_sign() {
    let h = host("  root@board.local  ");
    assert_eq!(h.user.as_deref(), Some("root"));
    assert_eq!(h.host, "board.local");
    assert_eq!(h.ssh_target(), "root@board.local");
    let odd = host("a@b@c");
    assert_eq!(odd.user.as_deref(), Some("a"));
    assert_eq!(odd.host, "b@c");
}

#[test]
fn host_spec_without_a_user_leaves_the_user_to_ssh() {
    let h = host("board.local");
    assert_eq!(h.user, None);
    assert_eq!(h.ssh_target(), "board.local");
}

#[test]
fn malformed_host_specs_are_refused_with_the_reason() {
    let refused = |spec: &str| RemoteHost::parse(spec).unwrap_err().to_string();
    assert_eq!(refused("   "), "Remote host specification cannot be empty");
    assert_eq!(refused("@box"), "Username cannot be empty in '@box'");
    assert_eq!(refused("root@"), "Hostname cannot be empty in 'root@'");
}

#[test]
fn a_host_spec_that_could_be_an_ssh_option_is_refused() {
    let refused = |spec: &str| RemoteHost::parse(spec).unwrap_err().to_string();
    assert_eq!(
        refused("-oProxyCommand=x"),
        "Invalid remote host '-oProxyCommand=x': must not start with '-'"
    );
    assert_eq!(
        refused("-x@host"),
        "Invalid remote host '-x@host': must not start with '-'"
    );
    assert_eq!(
        refused("user@-host"),
        "Invalid remote host 'user@-host': the hostname must not start with '-'"
    );
}

// ===========================================================================
// SshClient
// ===========================================================================

#[test]
#[serial]
fn run_command_sends_batch_options_target_then_command_and_trims_stdout() {
    let mut ssh = Ssh::new();
    ssh.on_call(1, 0, "  hello \n\n", "");
    ssh.activate(false);
    let out = rt()
        .block_on(client("root@box").run_command("echo hello"))
        .unwrap();
    assert_eq!(out, "hello");
    let mut want = batch_args();
    want.extend(argv(&["--", "root@box", "echo hello"]));
    assert_eq!(ssh.calls(), vec![want]);
}

#[test]
#[serial]
fn run_command_failure_names_the_command_and_the_trimmed_stderr() {
    let mut ssh = Ssh::new();
    ssh.on_call(1, 7, "ignored", "boom: no such thing\n");
    ssh.activate(false);
    let err = rt()
        .block_on(client("box").run_command("false"))
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "Remote command failed: false\nError: boom: no such thing"
    );
}

#[test]
#[serial]
fn run_command_with_a_control_path_reuses_that_connection() {
    let mut ssh = Ssh::new();
    ssh.on_call(1, 0, "", "");
    ssh.activate(false);
    let c = client("box")
        .with_verbose(true)
        .with_control_path(PathBuf::from("/tmp/cm.sock"));
    rt().block_on(c.run_command("true")).unwrap();
    let mut want = batch_args();
    want.extend(argv(&[
        "-o",
        "ControlPath=/tmp/cm.sock",
        "--",
        "box",
        "true",
    ]));
    assert_eq!(ssh.calls(), vec![want]);
}

#[test]
#[serial]
fn captured_command_failure_keeps_both_streams_and_hides_the_command() {
    let mut ssh = Ssh::new();
    ssh.on_call(1, 3, "\n out line \n", "err line\n");
    ssh.activate(false);
    let secret = "docker run -e TOKEN=hunter2 img";
    let out = rt()
        .block_on(client("box").run_command_captured(secret))
        .unwrap();
    assert!(!out.success);
    assert_eq!(out.stdout, "out line");
    assert_eq!(out.stderr, "err line\n");
}

#[test]
#[serial]
fn captured_command_success_with_verbose_runs_the_same_command() {
    let mut ssh = Ssh::new();
    ssh.on_call(1, 0, "ok\n", "");
    ssh.activate(false);
    let out = rt()
        .block_on(
            client("u@box")
                .with_verbose(true)
                .run_command_captured("uname"),
        )
        .unwrap();
    assert!(out.success);
    assert_eq!(out.stdout, "ok");
    let mut want = batch_args();
    want.extend(argv(&["--", "u@box", "uname"]));
    assert_eq!(ssh.calls(), vec![want]);
}

#[test]
#[serial]
fn captured_output_that_is_mostly_padding_is_trimmed_and_the_buffer_given_back() {
    let mut ssh = Ssh::new();
    let padded = format!("{}payload{}", " ".repeat(200_000), "\n".repeat(10));
    ssh.on_call(1, 0, &padded, "");
    ssh.activate(false);
    let out = rt()
        .block_on(client("box").run_command_captured("cat big"))
        .unwrap();
    assert_eq!(out.stdout, "payload");
    assert!(
        out.stdout.capacity() < 1024,
        "the 200 KB of padding must not stay allocated: {}",
        out.stdout.capacity()
    );
}

#[test]
#[serial]
fn captured_output_with_a_little_padding_keeps_its_buffer() {
    let mut ssh = Ssh::new();
    ssh.on_call(1, 0, "  small\n", "");
    ssh.activate(false);
    let out = rt()
        .block_on(client("box").run_command_captured("echo small"))
        .unwrap();
    assert_eq!(out.stdout, "small");
}

#[test]
#[serial]
fn command_with_stdin_delivers_the_bytes_untouched() {
    let mut ssh = Ssh::new();
    ssh.on_call(1, 0, " enrolled \n", "");
    ssh.activate(true);
    let payload: Vec<u8> = vec![0, 1, 2, b'\n', 255, b'$', b'`', b'\'', b'"'];
    let out = rt()
        .block_on(client("root@dev").run_command_with_stdin("cat > /tmp/x", &payload))
        .unwrap();
    assert_eq!(out, "enrolled");
    assert_eq!(ssh.stdin_of(1), payload);
    let mut want = batch_args();
    want.extend(argv(&["--", "root@dev", "cat > /tmp/x"]));
    assert_eq!(ssh.calls(), vec![want]);
}

#[test]
#[serial]
fn command_with_stdin_failure_names_the_command_and_stderr() {
    let mut ssh = Ssh::new();
    ssh.on_call(1, 1, "", "sh: base64: not found\n");
    ssh.activate(true);
    let err = rt()
        .block_on(
            client("dev")
                .with_verbose(true)
                .run_command_with_stdin("decode", b"data"),
        )
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "Remote command failed: decode\nError: sh: base64: not found"
    );
}

#[test]
#[serial]
fn interactive_command_allocates_a_tty_and_reports_the_remote_exit() {
    let mut ssh = Ssh::new();
    ssh.on_call(1, 0, "", "");
    ssh.on_call(2, 1, "", "");
    ssh.activate(false);
    let c = client("u@box")
        .with_verbose(true)
        .with_control_path(PathBuf::from("/tmp/cm.sock"));
    assert!(rt().block_on(c.run_command_interactive("make")).unwrap());
    assert!(!rt()
        .block_on(client("box").run_command_interactive("make"))
        .unwrap());
    assert_eq!(
        ssh.calls(),
        vec![
            argv(&[
                "-o",
                "StrictHostKeyChecking=accept-new",
                "-o",
                "ControlPath=/tmp/cm.sock",
                "-tt",
                "--",
                "u@box",
                "make"
            ]),
            argv(&[
                "-o",
                "StrictHostKeyChecking=accept-new",
                "-tt",
                "--",
                "box",
                "make"
            ]),
        ],
        "an interactive call must not set BatchMode, which breaks signal forwarding"
    );
}

#[test]
#[serial]
fn architecture_is_what_uname_prints() {
    let mut ssh = Ssh::new();
    ssh.on_call(1, 0, "aarch64\n", "");
    ssh.activate(false);
    let arch = rt()
        .block_on(client("u@box").with_verbose(true).get_architecture())
        .unwrap();
    assert_eq!(arch, "aarch64");
    let mut want = batch_args();
    want.extend(argv(&[
        "-o",
        "ConnectTimeout=10",
        "--",
        "u@box",
        "uname -m",
    ]));
    assert_eq!(ssh.calls(), vec![want]);
}

#[test]
#[serial]
fn architecture_failure_names_the_host_and_the_ssh_error() {
    let mut ssh = Ssh::new();
    ssh.on_call(1, 255, "", "ssh: connect to host box port 22: refused\n");
    ssh.activate(false);
    let err = rt()
        .block_on(client("u@box").get_architecture())
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "Failed to get architecture from 'u@box': ssh: connect to host box port 22: refused"
    );
}

#[test]
#[serial]
fn connectivity_probe_runs_echo_ok_with_a_connect_timeout() {
    let mut ssh = Ssh::new();
    ssh.on_call(1, 0, "ok\n", "");
    ssh.activate(false);
    rt().block_on(client("u@box").with_verbose(true).check_connectivity())
        .unwrap();
    let mut want = batch_args();
    want.extend(argv(&[
        "-o",
        "ConnectTimeout=10",
        "--",
        "u@box",
        "echo",
        "ok",
    ]));
    assert_eq!(ssh.calls(), vec![want]);
}

#[test]
#[serial]
fn connectivity_failure_lists_the_three_things_to_check() {
    let mut ssh = Ssh::new();
    ssh.on_call(1, 255, "", "Permission denied (publickey).\n");
    ssh.activate(false);
    let err = rt()
        .block_on(client("u@box").check_connectivity())
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "Cannot connect to 'u@box' via SSH. Ensure:\n\
         1. SSH key-based authentication is configured\n\
         2. The remote host is reachable\n\
         3. The username is correct\n\
         Error: Permission denied (publickey)."
    );
}

// ---------------------------------------------------------------------------
// check_cli_version
// ---------------------------------------------------------------------------

const LOCAL: &str = env!("CARGO_PKG_VERSION");

fn version_check(spec: &str, ssh: &Ssh) -> anyhow::Result<RemoteVersionCheck> {
    ssh.activate(false);
    rt().block_on(client(spec).with_verbose(true).check_cli_version())
}

#[test]
#[serial]
fn version_check_skips_the_local_machine_without_calling_ssh() {
    let ssh = Ssh::new();
    for spec in ["localhost", "127.0.0.1"] {
        assert_eq!(
            version_check(spec, &ssh).unwrap(),
            RemoteVersionCheck::Skipped(None),
            "{spec}"
        );
    }
    assert_eq!(ssh.calls(), Vec::<Vec<String>>::new());
}

#[test]
#[serial]
fn version_check_accepts_a_remote_that_is_newer_behind_a_login_banner() {
    let mut ssh = Ssh::new();
    ssh.on_call(
        1,
        0,
        "Welcome to the board!\navocado 999.1.0 (abc1234 2026-01-01)\n",
        "",
    );
    let got = version_check("u@10.0.0.9", &ssh).unwrap();
    assert_eq!(got, RemoteVersionCheck::Verified("999.1.0".to_string()));
    let calls = ssh.calls();
    assert_eq!(calls.len(), 1);
    let call = &calls[0];
    assert_eq!(&call[..4], batch_args().as_slice());
    assert_eq!(&call[4..6], argv(&["-o", "ConnectTimeout=10"]).as_slice());
    assert_eq!(call[6], "--");
    assert_eq!(call[7], "u@10.0.0.9");
    assert_eq!(
        call[8],
        "test -f ~/.profile && . ~/.profile; test -f ~/.bashrc && . ~/.bashrc; \
         avocado --version 2>/dev/null || echo 'not-installed'"
    );
}

#[test]
#[serial]
fn version_check_accepts_an_equal_version() {
    let mut ssh = Ssh::new();
    ssh.on_call(1, 0, &format!("avocado {LOCAL} (abc 2026-01-01)\n"), "");
    assert_eq!(
        version_check("u@10.0.0.9", &ssh).unwrap(),
        RemoteVersionCheck::Verified(LOCAL.to_string())
    );
}

#[test]
#[serial]
fn version_check_refuses_an_older_remote_and_says_what_to_upgrade() {
    let mut ssh = Ssh::new();
    ssh.on_call(1, 0, "avocado 0.0.1 (abc 2020-01-01)\n", "");
    let err = version_check("u@10.0.0.9", &ssh).unwrap_err();
    assert_eq!(
        err.to_string(),
        format!(
            "Remote avocado version '0.0.1' is older than local version '{LOCAL}'. \
             Please upgrade avocado on 'u@10.0.0.9' to version {LOCAL} or later."
        )
    );
}

#[test]
#[serial]
fn version_check_refuses_a_remote_without_avocado() {
    for out in ["not-installed\n", "\n"] {
        let mut ssh = Ssh::new();
        ssh.on_call(1, 0, out, "");
        let err = version_check("u@10.0.0.9", &ssh).unwrap_err();
        assert_eq!(
            err.to_string(),
            format!("avocado CLI is not installed on 'u@10.0.0.9'. Please install avocado {LOCAL} or later."),
            "{out:?}"
        );
    }
}

#[test]
#[serial]
fn version_check_that_cannot_read_the_version_skips_with_a_warning() {
    let mut ssh = Ssh::new();
    ssh.on_call(1, 0, "avocado nightly (abc 2026-01-01)\n", "");
    let got = version_check("u@10.0.0.9", &ssh).unwrap();
    assert_eq!(
        got,
        RemoteVersionCheck::Skipped(Some(format!(
            "Could not read the avocado version on 'u@10.0.0.9' from 'nightly', so the \
             version check was skipped. If this command fails oddly, confirm the remote \
             has avocado {LOCAL} or later."
        )))
    );
}

#[test]
#[serial]
fn version_check_reports_an_ssh_failure_with_its_stderr() {
    let mut ssh = Ssh::new();
    ssh.on_call(1, 255, "", "Connection timed out\n");
    let err = version_check("u@10.0.0.9", &ssh).unwrap_err();
    assert_eq!(
        err.to_string(),
        "Failed to check avocado version on 'u@10.0.0.9': Connection timed out"
    );
}

// ===========================================================================
// SshControlMaster and SshTunnel
// ===========================================================================

#[test]
#[serial]
fn control_master_starts_a_background_master_and_stop_closes_it() {
    let ssh = Ssh::new();
    ssh.activate(false);
    let r = rt();
    let mut master = r
        .block_on(SshControlMaster::start(host("u@10.0.0.9"), true))
        .unwrap();
    let path = master.control_path().to_path_buf();
    let name = path.file_name().unwrap().to_string_lossy().into_owned();
    assert!(
        name.starts_with("avocado-ssh-10.0.0.9-")
            && name.len() == "avocado-ssh-10.0.0.9-".len() + 8,
        "control socket name: {name}"
    );
    assert_eq!(path.parent().unwrap(), Path::new("/tmp"));

    let master_call = &ssh.calls()[0];
    assert_eq!(
        master_call,
        &argv(&[
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            "ConnectTimeout=10",
            "-M",
            "-N",
            "-o",
            &format!("ControlPath={}", path.display()),
            "-o",
            "ControlPersist=yes",
            "--",
            "u@10.0.0.9",
        ])
    );

    // A client made from the master rides its socket.
    r.block_on(master.create_client().run_command("true"))
        .unwrap();
    assert!(ssh.calls()[1].contains(&format!("ControlPath={}", path.display())));

    // `stop` asks the master to exit and removes the socket file it left.
    fs::write(&path, "").unwrap();
    r.block_on(master.stop()).unwrap();
    assert_eq!(
        ssh.calls()[2],
        argv(&[
            "-o",
            &format!("ControlPath={}", path.display()),
            "-O",
            "exit",
            "--",
            "u@10.0.0.9"
        ])
    );
    assert!(!path.exists(), "the control socket file must be removed");
}

#[test]
#[serial]
fn dropping_a_control_master_removes_its_socket_file() {
    let ssh = Ssh::new();
    ssh.activate(false);
    let master = rt()
        .block_on(SshControlMaster::start(host("10.0.0.8"), false))
        .unwrap();
    let path = master.control_path().to_path_buf();
    fs::write(&path, "").unwrap();
    drop(master);
    assert!(!path.exists());
}

#[test]
#[serial]
fn tunnel_forwards_the_remote_socket_to_the_local_one() {
    let ssh = Ssh::new();
    ssh.activate(false);
    let dir = tempfile::tempdir().unwrap();
    let local = dir.path().join("sign.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&local).unwrap();
    let r = rt();
    let tunnel = r
        .block_on(SshTunnel::create(
            &host("u@10.0.0.9"),
            &local,
            "/tmp/remote.sock",
        ))
        .unwrap();
    assert_eq!(tunnel.remote_socket(), "/tmp/remote.sock");
    assert_eq!(
        ssh.calls(),
        vec![argv(&[
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            "ExitOnForwardFailure=yes",
            "-N",
            "-R",
            &format!("/tmp/remote.sock:{}", local.display()),
            "--",
            "u@10.0.0.9",
        ])]
    );
    r.block_on(tunnel.close()).unwrap();
}

#[test]
#[serial]
fn dropping_a_tunnel_does_not_need_close() {
    let ssh = Ssh::new();
    ssh.activate(false);
    let dir = tempfile::tempdir().unwrap();
    let local = dir.path().join("sign.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&local).unwrap();
    let tunnel = rt()
        .block_on(SshTunnel::create(&host("10.0.0.9"), &local, "/tmp/r.sock"))
        .unwrap();
    drop(tunnel);
    assert_eq!(ssh.calls().len(), 1);
}

#[test]
#[serial]
fn tunnel_to_a_missing_local_socket_fails_before_running_ssh() {
    let ssh = Ssh::new();
    ssh.activate(false);
    let dir = tempfile::tempdir().unwrap();
    let local = dir.path().join("absent.sock");
    let err = rt()
        .block_on(SshTunnel::create(&host("box"), &local, "/tmp/r.sock"))
        .err()
        .expect("must fail");
    assert_eq!(
        err.to_string(),
        format!("Local socket does not exist: {}", local.display())
    );
    assert_eq!(ssh.calls(), Vec::<Vec<String>>::new());
}

// ===========================================================================
// RemoteVolumeManager
// ===========================================================================

fn volumes(spec: &str) -> RemoteVolumeManager {
    RemoteVolumeManager::new(client(spec), "docker".to_string())
}

const CREATE: &str = "docker volume create --driver local --opt type=nfs \
--opt o=addr=10.1.2.3,rw,nfsvers=4,port=12050,hard,timeo=600,retrans=5,actimeo=3,lookupcache=positive,noatime,nconnect=4 \
--opt device=:/src avo-src";

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[test]
#[serial]
fn nfs_volume_is_created_then_proven_by_a_write_test() {
    let ssh = Ssh::new();
    ssh.activate(false);
    rt().block_on(volumes("u@box").create_nfs_volume("avo-src", "10.1.2.3", 12050, "/src"))
        .unwrap();
    let cmds: Vec<String> = ssh
        .calls()
        .iter()
        .map(|c| collapse_ws(c.last().unwrap()))
        .collect();
    assert_eq!(
        cmds,
        vec![
            collapse_ws(CREATE),
            "docker run --rm -v avo-src:/test:rw alpine:latest sh -c \
             'touch /test/.nfs-health-check && rm /test/.nfs-health-check'"
                .to_string()
        ]
    );
}

#[test]
#[serial]
fn nfs_volume_creation_retries_a_transient_failure() {
    let mut ssh = Ssh::new();
    ssh.on_call(1, 1, "", "network blip");
    ssh.activate(false);
    let mgr = RemoteVolumeManager::new(client("box").with_verbose(true), "docker".to_string());
    rt().block_on(mgr.create_nfs_volume("avo-src", "10.1.2.3", 12050, "/src"))
        .unwrap();
    let calls = ssh.calls();
    assert_eq!(calls.len(), 3, "failed create, create again, health check");
    assert_eq!(collapse_ws(calls[0].last().unwrap()), collapse_ws(CREATE));
    assert_eq!(collapse_ws(calls[1].last().unwrap()), collapse_ws(CREATE));
}

#[test]
#[serial]
fn nfs_volume_creation_gives_up_after_three_attempts_with_the_last_error() {
    let mut ssh = Ssh::new();
    for n in 1..=3 {
        ssh.on_call(n, 1, "", &format!("attempt {n} failed"));
    }
    ssh.activate(false);
    let err = rt()
        .block_on(volumes("box").create_nfs_volume("avo-src", "10.1.2.3", 12050, "/src"))
        .unwrap_err();
    assert!(
        err.to_string().ends_with("Error: attempt 3 failed"),
        "{err}"
    );
    assert_eq!(ssh.calls().len(), 3);
}

#[test]
#[serial]
fn nfs_volume_whose_write_test_fails_is_reported_not_retried() {
    let mut ssh = Ssh::new();
    ssh.on_call(2, 1, "", "Read-only file system");
    ssh.activate(false);
    let err = rt()
        .block_on(volumes("box").create_nfs_volume("avo-src", "10.1.2.3", 12050, "/src"))
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "NFS volume health check failed - mount may not be functional"
    );
    assert_eq!(ssh.calls().len(), 2);
}

#[test]
#[serial]
fn removing_a_volume_ignores_a_remote_failure() {
    let mut ssh = Ssh::new();
    ssh.on_call(1, 1, "", "no such volume");
    ssh.activate(false);
    rt().block_on(
        RemoteVolumeManager::new(client("box").with_verbose(true), "podman".to_string())
            .remove_volume("avo-src"),
    )
    .unwrap();
    assert_eq!(
        ssh.calls()[0].last().unwrap(),
        "podman volume rm -f avo-src"
    );
}

#[test]
#[serial]
fn volume_existence_follows_what_the_remote_echoes() {
    let mut ssh = Ssh::new();
    ssh.on_call(1, 0, "exists\n", "");
    ssh.on_call(2, 0, "not found\n", "");
    ssh.activate(false);
    let r = rt();
    let mgr = volumes("box");
    assert!(r.block_on(mgr.volume_exists("v1")).unwrap());
    assert!(!r.block_on(mgr.volume_exists("v2")).unwrap());
    assert_eq!(
        ssh.calls()[1].last().unwrap(),
        "docker volume inspect v2 >/dev/null 2>&1 && echo 'exists' || echo 'not found'"
    );
}

#[test]
#[serial]
fn container_run_builds_one_quoted_docker_command_and_runs_it_on_a_tty() {
    let mut ssh = Ssh::new();
    ssh.on_call(1, 0, "", "");
    ssh.activate(false);
    let ok = rt()
        .block_on(volumes("u@box").run_container(
            "img:1",
            &[("src", "/opt/src"), ("st", "/opt/st")],
            &[("A", "1"), ("B", "x y")],
            "echo 'hi' && exit 3",
            &["--net=host"],
        ))
        .unwrap();
    assert!(ok);
    let call = &ssh.calls()[0];
    assert_eq!(call[2], "-tt");
    assert_eq!(call[3], "--");
    assert_eq!(call[4], "u@box");
    assert_eq!(
        call[5],
        "docker run --rm -v src:/opt/src -v st:/opt/st -e A=1 -e B=x y --net=host \
         img:1 bash -c 'echo '\\''hi'\\'' && exit 3'"
    );
}

// ===========================================================================
// get_local_ip_for_remote
// ===========================================================================

#[test]
fn local_ip_toward_the_loopback_is_the_loopback() {
    let ip = rt().block_on(get_local_ip_for_remote("127.0.0.1")).unwrap();
    assert_eq!(ip.to_string(), "127.0.0.1");
}

#[test]
fn local_ip_for_an_unresolvable_spec_names_the_host() {
    let err = rt()
        .block_on(get_local_ip_for_remote("not a host"))
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "Failed to resolve remote host 'not a host'"
    );
}

// ===========================================================================
// A host spec is data, never an ssh option
// ===========================================================================

/// `--runs-on` and `--device` take whatever the user typed. A spec such as
/// `-oProxyCommand=...` placed after the options and before the command is read
/// by ssh as an option and runs the command it names, so the host must either
/// be refused or follow `--`. This pins that for every way the client spawns ssh.
#[test]
#[serial]
fn a_host_argument_never_reaches_ssh_as_an_option() {
    let spec = "-oProxyCommand=touch /tmp/pwned";
    let Ok(h) = RemoteHost::parse(spec) else {
        return; // refused outright: no ssh call can carry it
    };
    let mut ssh = Ssh::new();
    ssh.on_match("avocado --version", 0, "avocado 999.0.0\n", "");
    ssh.activate(false);
    let c = SshClient::new(h);
    let r = rt();
    let _ = r.block_on(c.run_command("true"));
    let _ = r.block_on(c.run_command_captured("true"));
    let _ = r.block_on(c.run_command_interactive("true"));
    let _ = r.block_on(c.get_architecture());
    let _ = r.block_on(c.check_connectivity());
    let _ = r.block_on(c.check_cli_version());
    ssh.activate(true);
    let _ = r.block_on(c.run_command_with_stdin("cat", b"x"));
    let calls = ssh.calls();
    assert_eq!(calls.len(), 7, "{calls:?}");
    for call in &calls {
        let at = call
            .iter()
            .position(|a| a == spec)
            .unwrap_or_else(|| panic!("the host is missing from {call:?}"));
        assert!(
            at > 0 && call[at - 1] == "--",
            "host {spec:?} reached ssh as an option, with no `--` before it: {call:?}"
        );
    }
}

/// The `--` is a second line of defence behind `RemoteHost::parse`: it holds
/// even for a host built without going through the parser.
#[test]
#[serial]
fn ssh_calls_put_dashdash_before_a_host_built_without_the_parser() {
    let spec = "-oProxyCommand=x";
    let h = RemoteHost {
        user: None,
        host: spec.to_string(),
    };
    let mut ssh = Ssh::new();
    ssh.on_match("avocado --version", 0, "avocado 999.0.0\n", "");
    ssh.activate(false);
    let c = SshClient::new(h);
    let r = rt();
    let _ = r.block_on(c.run_command("true"));
    let _ = r.block_on(c.run_command_captured("true"));
    let _ = r.block_on(c.run_command_interactive("true"));
    let _ = r.block_on(c.get_architecture());
    let _ = r.block_on(c.check_connectivity());
    let _ = r.block_on(c.check_cli_version());
    ssh.activate(true);
    let _ = r.block_on(c.run_command_with_stdin("cat", b"x"));
    let calls = ssh.calls();
    assert_eq!(calls.len(), 7, "{calls:?}");
    for call in &calls {
        let at = call.iter().position(|a| a == spec).expect("host in argv");
        assert_eq!(call[at - 1], "--", "{call:?}");
    }
}

// ===========================================================================
// provision_remote: boards, tokens and hub commands (library API)
// ===========================================================================

use avocado_cli::commands::provision_remote::{
    connect_boards, console_writer, default_board, local_boards, local_instance, pick, queue_entry,
    queue_of, report, requester, resolve, run_command, unix_now, Board, Hub, Scope, Via,
};
use fake_connect::{write_credentials, FakeConnect, Reply};
use serde_json::{json, Value};

const ORG: &str = "org-1";

/// A HOME with an avocado-vm in it, the fake ssh standing in for the VM, and
/// optionally a fake Connect the saved login points at.
struct World {
    home: tempfile::TempDir,
    ssh: Ssh,
}

impl World {
    fn new() -> Self {
        let home = tempfile::tempdir().unwrap();
        std::env::set_var("HOME", home.path());
        std::env::set_var("XDG_CONFIG_HOME", home.path().join(".config"));
        std::env::remove_var("AVOCADO_VM_WORKSPACE");
        let world = World {
            home,
            ssh: Ssh::new(),
        };
        world.ssh.activate(true);
        world
    }

    fn vm_dir(&self) -> PathBuf {
        let dir = self.home.path().join(".avocado/vm");
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// The VM is up: a pidfile naming a live process (this one) and an ssh port.
    fn vm_running(&self) {
        fs::write(
            self.vm_dir().join("qemu.pid"),
            std::process::id().to_string(),
        )
        .unwrap();
        fs::write(self.vm_dir().join("ssh-port"), "2222").unwrap();
    }

    /// The VM's configured Rubicon list.
    fn rubicons(&self, list: &[(&str, Option<&str>)]) {
        let mut yaml = String::from("rubicons:\n");
        for (address, label) in list {
            yaml.push_str(&format!("  - address: \"{address}\"\n"));
            if let Some(label) = label {
                yaml.push_str(&format!("    label: \"{label}\"\n"));
            }
        }
        fs::write(self.vm_dir().join("config.yaml"), yaml).unwrap();
    }

    fn login(&self, api: &FakeConnect) {
        write_credentials(
            &self.home.path().join(".config"),
            &api.base_url(),
            "tok-1",
            Some(ORG),
        );
    }
}

fn board(address: &str, name: Option<&str>, label: Option<&str>, hub: Hub) -> Board {
    Board {
        address: address.to_string(),
        name: name.map(String::from),
        label: label.map(String::from),
        hub,
        info: json!({}),
        vm_instance: None,
    }
}

fn connect_hub(vm: &str, name: &str) -> Hub {
    Hub::Connect {
        vm: vm.to_string(),
        vm_name: name.to_string(),
    }
}

fn data(v: Value) -> Reply {
    Reply::json(200, json!({ "data": v }))
}

const VMS: &str = "/api/orgs/org-1/vms";

#[test]
fn a_board_is_described_by_name_label_address_and_hub() {
    let local = board("10.0.0.5", Some("thor"), Some("bench"), Hub::Local);
    assert_eq!(
        local.describe(),
        "thor (bench) at 10.0.0.5 on this machine's VM"
    );
    let remote = board("10.0.0.6", None, None, connect_hub("vm1", "labbox"));
    assert_eq!(remote.describe(), "10.0.0.6 at 10.0.0.6 on VM labbox");
}

#[test]
fn picking_a_board_matches_label_name_or_address_ignoring_case() {
    let boards = || {
        vec![
            board("10.0.0.5", Some("thor"), Some("Bench"), Hub::Local),
            board("10.0.0.6", Some("loki"), None, Hub::Local),
        ]
    };
    for wanted in ["bench", "  THOR ", "10.0.0.5"] {
        let got = pick(wanted, boards()).unwrap().expect(wanted);
        assert_eq!(got.address, "10.0.0.5", "{wanted}");
    }
    assert!(pick("odin", boards()).unwrap().is_none());
}

#[test]
fn picking_a_name_that_matches_several_boards_lists_them_and_never_guesses() {
    let two_local = vec![
        board("10.0.0.5", Some("thor"), Some("bench"), Hub::Local),
        board("10.0.0.6", Some("bench"), None, Hub::Local),
    ];
    let err = pick("bench", two_local).unwrap_err().to_string();
    assert_eq!(
        err,
        "\"bench\" matches several Rubicons; name one by its name or address:\n  \
         thor (bench) at 10.0.0.5 on this machine's VM\n  \
         bench at 10.0.0.6 on this machine's VM"
    );
    let mixed = vec![
        board("10.0.0.5", Some("a"), Some("x"), connect_hub("v1", "one")),
        board("10.0.0.5", Some("a"), Some("x"), connect_hub("v2", "two")),
    ];
    let err = pick("x", mixed).unwrap_err().to_string();
    assert!(err.ends_with("\n(--vm picks the VM)"), "{err}");
    assert!(
        err.contains("a (x) at 10.0.0.5 on VM one\n  a (x) at 10.0.0.5 on VM two"),
        "{err}"
    );
}

#[test]
fn queue_entries_show_what_who_and_how_long_each_has_waited() {
    let e = json!({"id": "abcdef0123456789", "what": "provision",
                   "requested_by": "josh@riptide", "since": 1_000});
    assert_eq!(
        queue_entry(&e, 1_000 + 12 * 60),
        "provision abcdef01 by josh@riptide, 12m"
    );
    assert_eq!(
        queue_entry(&e, 1_000 + 3 * 3600 + 5 * 60),
        "provision abcdef01 by josh@riptide, 3h05m"
    );
    let bare = json!({"id": "ab"});
    assert_eq!(queue_entry(&bare, 50), "? ab");
    // A `since` in the future or zero says nothing about the wait.
    let future = json!({"id": "abcdefghi", "what": "run", "since": 99});
    assert_eq!(queue_entry(&future, 50), "run abcdefgh");
}

#[test]
fn a_boards_queue_comes_from_either_hubs_record() {
    let mut b = board("a", None, None, Hub::Local);
    b.info = json!({"queue": [{"id": "1"}]});
    assert_eq!(queue_of(&b), vec![json!({"id": "1"})]);
    b.info = json!({"state": {"queue": [{"id": "2"}, {"id": "3"}]}});
    assert_eq!(queue_of(&b).len(), 2);
    b.info = json!({});
    assert!(queue_of(&b).is_empty());
}

#[test]
fn the_console_writer_is_reported_apart_from_the_queue() {
    let mut b = board("a", None, None, Hub::Local);
    b.info = json!({"console_writer": {"requested_by": "justin@mac", "since": 100}});
    assert_eq!(
        console_writer(&b, 100 + 50 * 60).as_deref(),
        Some("console (writer) by justin@mac, 50m")
    );
    b.info = json!({"state": {"console_writer": {"requested_by": "a@b"}}});
    assert_eq!(
        console_writer(&b, 10).as_deref(),
        Some("console (writer) by a@b")
    );
    b.info = json!({"console_writer": null});
    assert_eq!(console_writer(&b, 10), None);
}

#[test]
fn the_clock_is_the_unix_epoch_in_seconds() {
    let before = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let now = unix_now();
    assert!(now >= before && now <= before + 5, "{now} vs {before}");
}

#[test]
#[serial]
fn the_requester_is_user_at_host_with_a_fallback_user() {
    let host = fs::read_to_string("/proc/sys/kernel/hostname").unwrap();
    std::env::set_var("USER", "alice");
    assert_eq!(requester(), format!("alice@{}", host.trim()));
    std::env::remove_var("USER");
    std::env::set_var("USERNAME", "bob");
    assert_eq!(requester(), format!("bob@{}", host.trim()));
    std::env::remove_var("USERNAME");
    assert_eq!(requester(), format!("someone@{}", host.trim()));
}

#[test]
fn a_report_prints_when_the_job_completed_and_passed_and_names_why_otherwise() {
    let pass = json!({"status": "completed", "result": {"status": "pass",
                      "checks": [{"name": "boot", "status": "pass"}, {}]}});
    report(&pass, "provision").unwrap();
    let fail = json!({"status": "completed", "result": {"status": "fail", "error": "no boot"}});
    assert_eq!(
        report(&fail, "provision job").unwrap_err().to_string(),
        "provision job did not pass: no boot"
    );
    let no_error = json!({"status": "completed", "result": {"status": "fail"}});
    assert_eq!(
        report(&no_error, "x").unwrap_err().to_string(),
        "x did not pass: fail"
    );
    let failed = json!({"status": "failed", "result": {}});
    assert_eq!(
        report(&failed, "x").unwrap_err().to_string(),
        "x did not pass: failed"
    );
    assert_eq!(
        report(&json!({}), "x").unwrap_err().to_string(),
        "x did not pass: failed"
    );
}

const PROJECT: &str = "default_target: x86_64-unknown-linux-gnu
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
runtimes:
  default:
    target: x86_64-unknown-linux-gnu
extensions: {}
";

#[test]
fn the_default_board_comes_from_the_project_with_the_target_interpolated() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("avocado.yaml");
    fs::write(
        &cfg,
        format!("{PROJECT}rubicon:\n  default: \"lab-{{{{ avocado.target }}}}\"\n"),
    )
    .unwrap();
    assert_eq!(
        default_board(cfg.to_str().unwrap(), Some("qemux86-64")).unwrap(),
        "lab-qemux86-64"
    );
}

#[test]
fn no_default_board_in_the_project_says_how_to_name_one() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("avocado.yaml");
    fs::write(&cfg, PROJECT).unwrap();
    assert_eq!(
        default_board(cfg.to_str().unwrap(), None)
            .unwrap_err()
            .to_string(),
        "no Rubicon named, and the project sets no `rubicon.default`; \
         name one (`avocado rubicon list` shows them)"
    );
}

#[test]
#[serial]
fn local_instance_is_the_vms_recorded_id_lowercased() {
    let w = World::new();
    assert_eq!(local_instance(), None);
    fs::write(w.vm_dir().join("instance-id"), "  I-ABC123\n").unwrap();
    assert_eq!(local_instance().as_deref(), Some("i-abc123"));
}

// ---------------------------------------------------------------------------
// local_boards
// ---------------------------------------------------------------------------

#[test]
#[serial]
fn a_machine_with_no_vm_has_no_local_boards() {
    let _w = World::new();
    assert!(rt().block_on(local_boards()).unwrap().is_empty());
}

#[test]
#[serial]
fn a_malformed_rubicon_list_in_the_vm_config_is_an_error() {
    let w = World::new();
    fs::write(w.vm_dir().join("config.yaml"), "rubicons: 7\n").unwrap();
    let err = rt().block_on(local_boards()).unwrap_err();
    assert_eq!(err.to_string(), "invalid `rubicons` in config.yaml");
}

#[test]
#[serial]
fn local_boards_carry_the_live_state_the_hub_reports() {
    let mut w = World::new();
    w.rubicons(&[("10.0.0.5", Some("bench")), ("10.0.0.6", None)]);
    w.vm_running();
    w.ssh.on_match(
        "\"op\":\"inventory\"",
        0,
        &json!({"ok": true, "now": 5000, "inventory": {"rubicons": [
            {"address": "10.0.0.5", "name": "thor", "claimed": true}]}})
        .to_string(),
        "",
    );
    let boards = rt().block_on(local_boards()).unwrap();
    assert_eq!(boards.len(), 2);
    assert_eq!(boards[0].address, "10.0.0.5");
    assert_eq!(boards[0].name.as_deref(), Some("thor"));
    assert_eq!(boards[0].label.as_deref(), Some("bench"));
    assert_eq!(boards[0].hub, Hub::Local);
    assert_eq!(boards[0].info["claimed"], true);
    assert_eq!(
        boards[0].info["hub_now"], 5000,
        "the hub's clock rides along"
    );
    assert_eq!(boards[1].name, None);
    assert_eq!(
        boards[1].info,
        json!({"unknown": "the hub doesn't list this board yet"})
    );
    // The inventory request went over ssh to the agent, on stdin.
    assert_eq!(w.ssh.stdin_of(1), br#"{"op":"inventory"}"#.to_vec());
}

#[test]
#[serial]
fn local_boards_say_why_they_have_no_live_state() {
    let mut w = World::new();
    w.rubicons(&[("10.0.0.5", None)]);
    let boards = rt().block_on(local_boards()).unwrap();
    assert_eq!(boards[0].info, json!({"unknown": "VM not running"}));

    w.vm_running();
    w.ssh
        .on_match("inventory", 0, r#"{"ok":false,"error":"hub down"}"#, "");
    let boards = rt().block_on(local_boards()).unwrap();
    assert_eq!(
        boards[0].info["unknown"],
        "the hub didn't answer: agent refused: \"hub down\""
    );
}

// ---------------------------------------------------------------------------
// connect_boards and resolve
// ---------------------------------------------------------------------------

fn vms_reply() -> Reply {
    data(json!([
        {"id": "vm1", "name": "Lab", "vm": {"hostname": "labhost", "instance_id": "i-1"},
         "rubicons": [{"address": "10.0.0.7", "name": "thor", "label": "bench"}]},
        {"id": "vm2", "name": "Roof", "vm": {},
         "rubicons": [{"address": "10.0.0.8"}, {"address": "10.0.0.9", "name": "loki"}]},
        {"id": "vm3", "vm": {}, "rubicons": []},
        {"id": "vm4", "rubicons": [{}]},
    ]))
}

#[test]
#[serial]
fn connect_boards_name_each_vm_by_hostname_then_name_then_id() {
    let w = World::new();
    let api = FakeConnect::start();
    api.on("GET", VMS, vms_reply());
    w.login(&api);
    let boards = rt().block_on(connect_boards(None, None)).unwrap();
    let got: Vec<_> = boards
        .into_iter()
        .map(|b| (b.address, b.name, b.label, b.hub, b.vm_instance))
        .collect();
    assert_eq!(
        got,
        vec![
            (
                "10.0.0.7".into(),
                Some("thor".into()),
                Some("bench".into()),
                connect_hub("vm1", "labhost"),
                Some("i-1".into())
            ),
            (
                "10.0.0.8".into(),
                None,
                None,
                connect_hub("vm2", "Roof"),
                None
            ),
            (
                "10.0.0.9".into(),
                Some("loki".into()),
                None,
                connect_hub("vm2", "Roof"),
                None
            ),
            (String::new(), None, None, connect_hub("vm4", "vm4"), None),
        ]
    );
}

#[test]
#[serial]
fn connect_boards_can_be_limited_to_one_vm() {
    let w = World::new();
    let api = FakeConnect::start();
    api.on("GET", VMS, vms_reply());
    w.login(&api);
    let boards = rt().block_on(connect_boards(None, Some("vm2"))).unwrap();
    let addresses: Vec<&str> = boards.iter().map(|b| b.address.as_str()).collect();
    assert_eq!(addresses, ["10.0.0.8", "10.0.0.9"]);
}

#[test]
#[serial]
fn connect_boards_without_a_login_say_to_log_in() {
    let _w = World::new();
    let err = rt().block_on(connect_boards(None, None)).unwrap_err();
    assert_eq!(
        err.to_string(),
        "Not logged in. Run 'avocado connect auth login'"
    );
}

fn scope(via: Via) -> Scope<'static> {
    Scope {
        via,
        vm: None,
        connect_profile: None,
    }
}

fn inventory_with(name: &str) -> String {
    json!({"ok": true, "now": 1, "inventory": {"rubicons": [{"address": "10.0.0.5", "name": name}]}})
        .to_string()
}

#[test]
#[serial]
fn resolving_prefers_this_machines_running_vm() {
    let mut w = World::new();
    w.rubicons(&[("10.0.0.5", Some("bench"))]);
    w.vm_running();
    w.ssh.on_match("inventory", 0, &inventory_with("thor"), "");
    let b = rt().block_on(resolve("bench", &scope(Via::Auto))).unwrap();
    assert_eq!((b.address.as_str(), b.hub), ("10.0.0.5", Hub::Local));
}

#[test]
#[serial]
fn resolving_a_local_board_needs_the_vm_running() {
    let w = World::new();
    w.rubicons(&[("10.0.0.5", Some("bench"))]);
    let err = rt()
        .block_on(resolve("bench", &scope(Via::Auto)))
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "Rubicon \"bench\" belongs to this machine's avocado-vm, which is not running (`avocado vm start`)"
    );
}

#[test]
#[serial]
fn resolving_with_via_local_never_falls_back_to_connect() {
    let w = World::new();
    w.rubicons(&[("10.0.0.5", Some("bench"))]);
    let err = rt()
        .block_on(resolve("odin", &scope(Via::Local)))
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "this machine's avocado-vm has no Rubicon \"odin\" (`avocado rubicon list`)"
    );
}

#[test]
#[serial]
fn resolving_falls_back_to_the_connect_org_and_via_connect_skips_the_vm() {
    let w = World::new();
    w.rubicons(&[("10.0.0.5", Some("bench"))]);
    w.vm_running();
    let api = FakeConnect::start();
    api.on("GET", VMS, vms_reply());
    w.login(&api);
    for via in [Via::Auto, Via::Connect] {
        let b = rt().block_on(resolve("loki", &scope(via))).unwrap();
        assert_eq!(b.address, "10.0.0.9");
        assert_eq!(b.hub, connect_hub("vm2", "Roof"));
    }
    // --via connect does not even ask the local hub, though it names the board.
    let inv_calls = w.ssh.calls().len();
    let b = rt()
        .block_on(resolve("thor", &scope(Via::Connect)))
        .unwrap();
    assert_eq!(b.address, "10.0.0.7");
    assert_eq!(w.ssh.calls().len(), inv_calls);
    // --vm narrows the Connect search.
    let narrowed = Scope {
        via: Via::Connect,
        vm: Some("vm2"),
        connect_profile: None,
    };
    let err = rt().block_on(resolve("thor", &narrowed)).unwrap_err();
    assert_eq!(
        err.to_string(),
        "no VM in this Connect org drives a Rubicon named \"thor\""
    );
}

// ---------------------------------------------------------------------------
// tokens and commands
// ---------------------------------------------------------------------------

fn claimed_local(name: Option<&str>) -> Board {
    let mut b = board("10.0.0.5", name, None, Hub::Local);
    b.info = json!({"claimed": true});
    b
}

#[test]
#[serial]
fn an_unclaimed_or_remote_board_needs_no_token() {
    use avocado_cli::commands::provision_remote::local_token;
    let _w = World::new();
    let r = rt();
    let unclaimed = board("a", Some("n"), None, Hub::Local);
    assert_eq!(
        r.block_on(local_token(&unclaimed, "provision", None))
            .unwrap(),
        None
    );
    let mut remote = claimed_local(Some("n"));
    remote.hub = connect_hub("v", "v");
    assert_eq!(
        r.block_on(local_token(&remote, "provision", None)).unwrap(),
        None
    );
}

#[test]
#[serial]
fn a_claimed_board_that_has_not_named_itself_yet_cannot_get_a_token() {
    use avocado_cli::commands::provision_remote::local_token;
    let _w = World::new();
    let err = rt()
        .block_on(local_token(&claimed_local(None), "provision", None))
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "the board is claimed but has not said its name yet"
    );
}

#[test]
#[serial]
fn a_claimed_board_without_a_connect_login_says_to_log_in() {
    use avocado_cli::commands::provision_remote::local_token;
    let _w = World::new();
    let err = rt()
        .block_on(local_token(&claimed_local(Some("thor")), "provision", None))
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "the board is claimed: commands need a token from Connect (`avocado connect auth login`)"
    );
}

#[test]
#[serial]
fn each_hub_command_asks_connect_for_the_scopes_it_needs() {
    use avocado_cli::commands::provision_remote::local_token;
    let w = World::new();
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/orgs/org-1/rubicon-tokens",
        data(json!({"token": "rt-9"})),
    );
    w.login(&api);
    let r = rt();
    let b = claimed_local(Some("thor"));
    for (command, scopes) in [
        ("rubicon_dut", json!(["dut"])),
        ("rubicon_update", json!(["update"])),
        ("rubicon_console", json!(["console"])),
        ("rubicon_claim", json!(["admin"])),
        ("provision", json!(["dut", "usbip", "console"])),
    ] {
        let tok = r.block_on(local_token(&b, command, None)).unwrap();
        assert_eq!(tok.as_deref(), Some("rt-9"), "{command}");
        let last = api.requests().pop().unwrap();
        assert_eq!(
            last.json(),
            json!({"name": "thor", "scopes": scopes}),
            "{command}"
        );
        assert_eq!(last.header("authorization"), Some("Bearer tok-1"));
    }
}

#[test]
#[serial]
fn a_token_answer_without_a_token_is_an_error_not_unclaimed() {
    use avocado_cli::commands::provision_remote::local_token;
    let w = World::new();
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/orgs/org-1/rubicon-tokens",
        data(json!({"token": ""})),
    );
    w.login(&api);
    let err = rt()
        .block_on(local_token(&claimed_local(Some("thor")), "provision", None))
        .unwrap_err();
    assert_eq!(err.to_string(), "Connect sent no token for thor");
}

#[test]
#[serial]
fn a_local_command_goes_to_the_agent_with_the_token_and_the_requester() {
    let mut w = World::new();
    w.vm_running();
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/orgs/org-1/rubicon-tokens",
        data(json!({"token": "rt-1"})),
    );
    w.login(&api);
    w.ssh.on_match(
        "\"command\":\"rubicon_dut\"",
        0,
        &[
            r#"{"type":"command_ack","id":"j1"}"#,
            "this line is not json",
            r#"{"type":"command_result","status":"completed","result":{"status":"pass"}}"#,
        ]
        .join("\n"),
        "",
    );
    let mut b = claimed_local(Some("thor"));
    b.address = "10.0.0.5".into();
    let r = rt()
        .block_on(run_command(&b, "rubicon_dut", json!({"op": "power"}), None))
        .unwrap();
    assert_eq!(
        r,
        json!({"status": "completed", "result": {"status": "pass"}})
    );
    let sent: Value = serde_json::from_slice(&w.ssh.stdin_of(1)).unwrap();
    assert_eq!(sent["type"], "command");
    assert_eq!(sent["command"], "rubicon_dut");
    assert_eq!(sent["params"]["op"], "power");
    assert_eq!(sent["params"]["rubicon_token"], "rt-1");
    assert_eq!(sent["params"]["requested_by"], requester());
    assert!(
        sent["id"].as_str().is_some_and(|id| id.len() == 36),
        "{sent}"
    );
}

#[test]
#[serial]
fn a_local_command_whose_hub_hangs_up_reports_that_the_job_keeps_running() {
    let mut w = World::new();
    w.vm_running();
    w.ssh.on_match(
        "\"command\":\"x\"",
        0,
        r#"{"type":"command_ack","id":"j1"}"#,
        "",
    );
    let b = board("10.0.0.5", Some("thor"), None, Hub::Local);
    let err = rt()
        .block_on(run_command(&b, "x", json!({}), None))
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "the hub connection closed before the job finished (it keeps running in the VM)"
    );
}

#[test]
#[serial]
fn a_command_through_connect_is_queued_and_followed_to_its_result() {
    let w = World::new();
    let api = FakeConnect::start();
    let cmd = "/api/orgs/org-1/vms/vm1/commands";
    api.on("POST", cmd, data(json!({"id": "c9"})));
    api.on(
        "GET",
        &format!("{cmd}/c9/logs"),
        Reply::json(
            200,
            json!({"data": [{"lines": ["first", "second"]}], "next_after_seq": 4}),
        ),
    );
    api.on(
        "GET",
        &format!("{cmd}/c9/logs"),
        Reply::json(200, json!({"data": []})),
    );
    api.on(
        "GET",
        &format!("{cmd}/c9"),
        data(json!({"state": "completed", "result": {"status": "pass"}})),
    );
    w.login(&api);
    let b = board("10.0.0.7", Some("thor"), None, connect_hub("vm1", "lab"));
    let r = rt()
        .block_on(run_command(&b, "rubicon_dut", json!({"op": "power"}), None))
        .unwrap();
    assert_eq!(
        r,
        json!({"status": "completed", "result": {"status": "pass"}})
    );
    let posted = api.requests_to("POST", cmd).pop().unwrap();
    assert_eq!(
        posted.json(),
        json!({"command": "rubicon_dut", "params": {"op": "power"}})
    );
    let log_queries: Vec<String> = api
        .requests_to("GET", &format!("{cmd}/c9/logs"))
        .into_iter()
        .map(|r| r.query)
        .collect();
    assert_eq!(
        log_queries,
        ["after_seq=-1", "after_seq=4", "after_seq=4"],
        "a page with a newer cursor is followed; the final read catches late lines"
    );
}

#[test]
#[serial]
fn a_command_through_connect_without_an_id_fails_clearly() {
    let w = World::new();
    let api = FakeConnect::start();
    api.on("POST", "/api/orgs/org-1/vms/vm1/commands", data(json!({})));
    w.login(&api);
    let b = board("a", None, None, connect_hub("vm1", "lab"));
    let err = rt()
        .block_on(run_command(&b, "x", json!({}), None))
        .unwrap_err();
    assert_eq!(err.to_string(), "no command id");
}

#[test]
#[serial]
fn a_connect_command_still_running_is_polled_again() {
    let w = World::new();
    let api = FakeConnect::start();
    let cmd = "/api/orgs/org-1/vms/vm1/commands";
    api.on("POST", cmd, data(json!({"id": "c1"})));
    api.on(
        "GET",
        &format!("{cmd}/c1/logs"),
        Reply::json(200, json!({"data": []})),
    );
    api.on(
        "GET",
        &format!("{cmd}/c1"),
        data(json!({"state": "running"})),
    );
    api.on(
        "GET",
        &format!("{cmd}/c1"),
        data(json!({"state": "expired"})),
    );
    w.login(&api);
    let b = board("a", None, None, connect_hub("vm1", "lab"));
    let r = rt()
        .block_on(run_command(&b, "x", json!({}), None))
        .unwrap();
    assert_eq!(r["status"], "expired");
}

// ===========================================================================
// avocado provision --rubicon (the binary, the fake engine and the fake ssh)
// ===========================================================================

use avocado_cli::commands::provision_bundle::{stage_dir, LARGE_FILE};
use avocado_cli::utils::lockfile::LockFile;
use fake_engine::FakeEngine;
use std::process::Output;

const TARGET: &str = "x86_64-unknown-linux-gnu";
const BLOB: &[u8] = b"boot image bytes";

fn sha_of(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A project the pack step can bundle, a fake engine, a fake ssh standing in
/// for the VM, and a HOME where the VM is (or is not) running.
struct Rig {
    engine: FakeEngine,
    project: tempfile::TempDir,
    ssh: Ssh,
}

impl Rig {
    fn new(extra_yaml: &str) -> Self {
        let mut engine = FakeEngine::new();
        engine
            .rule("exec", 0, "kernel-6.12\n", "")
            .rule("run", 0, "kernel-6.12\n", "");
        let project = tempfile::tempdir().unwrap();
        let root = project.path();
        fs::write(root.join("avocado.yaml"), format!("{PROJECT}{extra_yaml}")).unwrap();
        LockFile::load(root).unwrap().save_replacing(root).unwrap();
        // What the container's staging step leaves behind (the fake engine
        // runs no scripts): one big file, no small files, no extension sources.
        let stage = root.join(stage_dir("default", TARGET));
        fs::create_dir_all(stage.join("blobs")).unwrap();
        let sha = sha_of(BLOB);
        fs::write(stage.join("blobs").join(&sha), BLOB).unwrap();
        fs::write(
            stage.join("files.tsv"),
            format!(
                "{sha}\t{}\t640\t7\t8\toutput/runtimes/default/stone/boot.img\n",
                BLOB.len()
            ),
        )
        .unwrap();
        fs::write(stage.join("small.tsv"), "").unwrap();
        fs::write(stage.join("paths"), "output/runtimes/default/stone\n").unwrap();
        fs::write(stage.join("src_includes"), "").unwrap();
        Rig {
            engine,
            project,
            ssh: Ssh::new(),
        }
    }

    fn vm_dir(&self) -> PathBuf {
        let dir = self.engine.home().join(".avocado/vm");
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// The VM is up and lists the given boards.
    fn vm_with(&self, boards: &[(&str, Option<&str>)]) {
        fs::write(
            self.vm_dir().join("qemu.pid"),
            std::process::id().to_string(),
        )
        .unwrap();
        fs::write(self.vm_dir().join("ssh-port"), "2222").unwrap();
        let mut yaml = String::from("rubicons:\n");
        for (address, label) in boards {
            yaml.push_str(&format!("  - address: \"{address}\"\n"));
            if let Some(label) = label {
                yaml.push_str(&format!("    label: \"{label}\"\n"));
            }
        }
        fs::write(self.vm_dir().join("config.yaml"), yaml).unwrap();
    }

    fn login(&self, api: &FakeConnect) {
        write_credentials(
            &self.engine.home().join(".config"),
            &api.base_url(),
            "tok-1",
            Some(ORG),
        );
    }

    /// A set of SDK packages as the container's collection step leaves it, one
    /// large package and one small one, and a `createrepo_c` that only makes
    /// the index directory. Returns the large package's name and content.
    fn collected_set(&self) -> (&'static str, Vec<u8>) {
        use std::os::unix::fs::PermissionsExt;
        let large = "gcc-14-r0.x86_64.rpm";
        let small = "bash-5-r0.x86_64.rpm";
        let mut body = large.as_bytes().to_vec();
        body.resize(LARGE_FILE as usize, 0);
        let stage = self
            .project
            .path()
            .join(format!(".avocado/bundle-packages/default-{TARGET}"));
        fs::create_dir_all(stage.join("rpms")).unwrap();
        fs::write(stage.join("rpms").join(large), &body).unwrap();
        fs::write(stage.join("rpms").join(small), small).unwrap();
        let digest = sha_of(b"header");
        let list = format!("bash-5-r0.x86_64\t{digest}\ngcc-14-r0.x86_64\t{digest}\n");
        fs::write(stage.join("installed.tsv"), &list).unwrap();
        fs::write(stage.join("packed.tsv"), &list).unwrap();
        fs::write(stage.join("missing-ext"), "").unwrap();
        fs::write(stage.join("arch"), format!("{}\n", std::env::consts::ARCH)).unwrap();

        let bin = self.engine.home().join("bin");
        fs::create_dir_all(&bin).unwrap();
        let tool = bin.join("createrepo_c");
        fs::write(
            &tool,
            "#!/bin/sh\nset -e\nfor dir; do :; done\nmkdir \"$dir/repodata\"\n\
             echo index >\"$dir/repodata/repomd.xml\"\n",
        )
        .unwrap();
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
        (large, body)
    }

    /// Whether a container was given the script that collects the packages.
    fn collected(&self) -> bool {
        self.engine.calls().iter().any(|c| {
            c.argv.iter().any(|a| a.contains("--downloadonly"))
                || c.stdin_text().contains("--downloadonly")
        })
    }

    fn avocado(&self, args: &[&str]) -> Output {
        let mut argv = vec!["--offline", "--no-stamps"];
        argv.extend_from_slice(args);
        let mut cmd = self.engine.command(env!("CARGO_BIN_EXE_avocado"), &argv);
        let path = cmd
            .get_envs()
            .find_map(|(key, value)| value.filter(|_| key == "PATH"))
            .expect("the fake engine sets PATH");
        let path = format!(
            "{}:{}",
            self.engine.home().join("bin").display(),
            path.to_string_lossy()
        );
        cmd.env("PATH", path)
            .env("AVOCADO_REPO_URL", "http://127.0.0.1:9")
            .env("FAKE_SSH_DIR", self.ssh.dir.path())
            .env("FAKE_SSH_RECORD_STDIN", "1")
            .env_remove("AVOCADO_RUNTIME")
            .env_remove("AVOCADO_TARGET")
            .env_remove("AVOCADO_VM_WORKSPACE")
            .current_dir(self.project.path());
        cmd.output().expect("run avocado")
    }

    /// The request the agent received for `command`, from the recorded ssh stdin.
    fn agent_request(&self, command: &str) -> Value {
        let total = self.ssh.call_dirs().len();
        for n in 1..=total {
            let path = self.ssh.dir.path().join(format!("calls/{n:04}/stdin"));
            let Ok(text) = fs::read_to_string(path) else {
                continue;
            };
            if let Ok(v) = serde_json::from_str::<Value>(&text) {
                if v["command"] == command {
                    return v;
                }
            }
        }
        panic!("no agent request for {command}: {total} ssh calls");
    }

    /// The job directories a local provision left under the VM workspace.
    fn leftover_jobs(&self, address: &str) -> Vec<PathBuf> {
        let dir = self
            .engine
            .home()
            .join(".avocado/hub-bundles")
            .join(address);
        match fs::read_dir(dir) {
            Ok(entries) => entries.map(|e| e.unwrap().path()).collect(),
            Err(_) => Vec::new(),
        }
    }
}

fn out_text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

/// `user@host` as the child reports itself to the hub.
fn local_requester() -> String {
    let host = fs::read_to_string("/proc/sys/kernel/hostname").unwrap();
    let user = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "someone".into());
    format!("{user}@{}", host.trim())
}

const THOR_INVENTORY: &str = r#"{"ok":true,"now":4720,"inventory":{"rubicons":[{"address":"10.0.0.5","name":"thor","claimed":false}]}}"#;

fn job_stream(result: &str) -> String {
    [
        r#"{"type":"command_ack","id":"job-77"}"#,
        r#"{"type":"command_queued","position":2,"now":4720,"ahead":[{"id":"abcdef0123456789","what":"provision","requested_by":"josh@riptide","since":4000}]}"#,
        r#"{"type":"command_log","lines":["flashing boot.img","done flashing"]}"#,
        "not json at all",
        result,
    ]
    .join("\n")
}

#[test]
fn provision_through_this_machines_vm_packs_hands_the_job_to_the_agent_and_reports_the_result() {
    let mut rig = Rig::new("");
    rig.vm_with(&[("10.0.0.5", Some("bench"))]);
    rig.ssh
        .on_match("\"op\":\"inventory\"", 0, THOR_INVENTORY, "");
    rig.ssh.on_match(
        "\"command\":\"provision\"",
        0,
        &job_stream(
            r#"{"type":"command_result","status":"completed","result":{"status":"pass","checks":[{"name":"boot","status":"pass"}]}}"#,
        ),
        "",
    );
    let out = rig.avocado(&[
        "provision",
        "default",
        "--rubicon",
        "bench",
        "--profile",
        "usb",
        "--env",
        "ERASE_ALL=1",
        "--env",
        "AVOCADO_PROVISION_PROFILE=usb",
    ]);
    let text = out_text(&out);
    assert_eq!(out.status.code(), Some(0), "{text}");
    for line in [
        "Packing the provision for the hub...",
        "Provisioning through this machine's avocado-vm, Rubicon 10.0.0.5",
        "job job-77 accepted by the hub",
        "queued: position 2 on the board, behind provision abcdef01 by josh@riptide, 12m",
        "flashing boot.img\ndone flashing",
        "check boot: pass",
        "Provisioned through Rubicon 10.0.0.5",
    ] {
        assert!(text.contains(line), "missing {line:?} in:\n{text}");
    }

    let req = rig.agent_request("provision");
    let params = &req["params"];
    assert_eq!(req["type"], "command");
    assert_eq!(params["address"], "10.0.0.5");
    assert_eq!(params["profile"], "usb");
    assert_eq!(params["interactive"], false);
    assert_eq!(
        params["env"],
        json!({"ERASE_ALL": "1"}),
        "the profile travels as the job's own, not as an env value"
    );
    assert_eq!(params["rubicon_token"], Value::Null);
    assert_eq!(params["requested_by"], local_requester());
    let bundle = &params["bundle"];
    assert_eq!(bundle["name"], format!("default-{TARGET}.bundle"));
    assert_eq!(bundle["bundle_json"]["runtime"], "default");
    let blob = &bundle["blobs"][0];
    assert_eq!(blob["sha256"], sha_of(BLOB));
    assert_eq!(blob["size_bytes"], BLOB.len());
    let url = blob["url"].as_str().unwrap();
    let prefix = "/run/workspace/.avocado/hub-bundles/10.0.0.5/";
    assert!(url.starts_with(prefix), "{url}");
    assert!(
        url.ends_with(&format!("/default-{TARGET}.bundle/blobs/{}", sha_of(BLOB))),
        "{url}"
    );
    assert_eq!(
        rig.leftover_jobs("10.0.0.5"),
        Vec::<PathBuf>::new(),
        "a finished job's bundle is removed"
    );
}

#[test]
fn a_provision_job_that_fails_exits_nonzero_naming_the_hubs_error() {
    let mut rig = Rig::new("");
    rig.vm_with(&[("10.0.0.5", None)]);
    rig.ssh
        .on_match("\"op\":\"inventory\"", 0, THOR_INVENTORY, "");
    rig.ssh.on_match(
        "\"command\":\"provision\"",
        0,
        &job_stream(
            r#"{"type":"command_result","status":"completed","result":{"status":"fail","error":"flash verify mismatch","checks":[{"name":"boot","status":"fail"}]}}"#,
        ),
        "",
    );
    let out = rig.avocado(&["provision", "default", "--rubicon", "thor"]);
    let text = out_text(&out);
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert!(text.contains("check boot: fail"), "{text}");
    assert!(
        text.contains("provision on Rubicon 10.0.0.5 did not pass: flash verify mismatch"),
        "{text}"
    );
    assert!(!text.contains("Provisioned through Rubicon"), "{text}");
}

#[test]
fn a_hub_that_hangs_up_keeps_the_job_bundle_because_the_job_may_still_read_it() {
    let mut rig = Rig::new("");
    rig.vm_with(&[("10.0.0.5", None)]);
    rig.ssh
        .on_match("\"op\":\"inventory\"", 0, THOR_INVENTORY, "");
    rig.ssh.on_match(
        "\"command\":\"provision\"",
        0,
        r#"{"type":"command_ack","id":"job-1"}"#,
        "",
    );
    let out = rig.avocado(&["provision", "default", "--rubicon", "thor"]);
    let text = out_text(&out);
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert!(
        text.contains(
            "the hub connection closed before the job finished (it keeps running in the VM)"
        ),
        "{text}"
    );
    let left = rig.leftover_jobs("10.0.0.5");
    assert_eq!(left.len(), 1, "{left:?}");
    assert!(left[0]
        .join(format!("default-{TARGET}.bundle/bundle.json"))
        .is_file());
}

#[test]
fn provision_with_no_board_named_uses_the_projects_default_board() {
    let mut rig = Rig::new("rubicon:\n  default: \"{{ avocado.target }}-rig\"\n");
    rig.vm_with(&[("10.0.0.5", Some("x86_64-unknown-linux-gnu-rig"))]);
    rig.ssh
        .on_match("\"op\":\"inventory\"", 0, THOR_INVENTORY, "");
    rig.ssh.on_match(
        "\"command\":\"provision\"",
        0,
        r#"{"type":"command_result","status":"completed","result":{"status":"pass"}}"#,
        "",
    );
    let out = rig.avocado(&[
        "provision",
        "default",
        "--rubicon",
        "--interactive",
        "--target",
        TARGET,
    ]);
    let text = out_text(&out);
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert_eq!(
        rig.agent_request("provision")["params"]["interactive"],
        true
    );
}

#[test]
fn provision_to_a_board_nobody_drives_exits_naming_it() {
    let rig = Rig::new("");
    let api = FakeConnect::start();
    api.on("GET", VMS, data(json!([])));
    rig.login(&api);
    let out = rig.avocado(&["provision", "default", "--rubicon", "odin"]);
    let text = out_text(&out);
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert!(
        text.contains("no VM in this Connect org drives a Rubicon named \"odin\""),
        "{text}"
    );
}

const CMDS: &str = "/api/orgs/org-1/vms/vm1/commands";

fn connect_api(result: Value) -> FakeConnect {
    let api = FakeConnect::start();
    api.on(
        "GET",
        VMS,
        data(
            json!([{"id": "vm1", "name": "Lab", "vm": {"hostname": "labhost"},
                     "rubicons": [{"address": "10.0.0.7", "name": "thor"}]}]),
        ),
    );
    api.on(
        "POST",
        "/api/orgs/org-1/blobs/missing",
        Reply::json(200, json!({"missing": []})),
    );
    api.on(
        "POST",
        "/api/orgs/org-1/provision-bundles",
        data(json!({"id": "bundle-1"})),
    );
    api.on(
        "POST",
        "/api/orgs/org-1/provision-bundles/bundle-1/complete",
        data(json!({})),
    );
    api.on("POST", CMDS, data(json!({"id": "c1"})));
    api.on(
        "GET",
        &format!("{CMDS}/c1/logs"),
        Reply::json(200, json!({"data": [{"lines": ["remote log line"]}]})),
    );
    api.on(
        "GET",
        &format!("{CMDS}/c1"),
        data(json!({"state": "completed", "result": result})),
    );
    api
}

#[test]
fn provision_through_connect_uploads_the_bundle_and_queues_a_job_for_the_board() {
    let rig = Rig::new("");
    let api = connect_api(json!({"status": "pass"}));
    rig.login(&api);
    let out = rig.avocado(&[
        "provision",
        "default",
        "--rubicon",
        "thor",
        "--via",
        "connect",
        "--profile",
        "usb",
    ]);
    let text = out_text(&out);
    assert_eq!(out.status.code(), Some(0), "{text}");
    for line in [
        "Syncing to Connect for VM labhost, Rubicon 10.0.0.7...",
        "remote log line",
        "Provision job c1 queued",
        "job c1: completed, result pass",
    ] {
        assert!(text.contains(line), "missing {line:?} in:\n{text}");
    }
    let created = api
        .requests_to("POST", "/api/orgs/org-1/provision-bundles")
        .pop()
        .unwrap()
        .json();
    assert_eq!(
        created["bundle"]["name"],
        format!("default-{TARGET}.bundle")
    );
    let cmd = api.requests_to("POST", CMDS).pop().unwrap().json();
    assert_eq!(cmd["command"], "provision");
    assert_eq!(
        cmd["params"],
        json!({"address": "10.0.0.7", "bundle_id": "bundle-1", "runtime_id": null, "profile": "usb"})
    );
    let staged = rig.project.path().join(".avocado/rubicon-bundle/10.0.0.7");
    let remaining = fs::read_dir(&staged).map(|d| d.count()).unwrap_or(0);
    assert_eq!(
        remaining, 0,
        "the staged bundle is removed once Connect has it"
    );
}

#[test]
fn provision_through_connect_refuses_env_values_it_cannot_carry() {
    let rig = Rig::new("");
    let api = connect_api(json!({"status": "pass"}));
    rig.login(&api);
    let out = rig.avocado(&[
        "provision",
        "default",
        "--rubicon",
        "thor",
        "--via",
        "connect",
        "--env",
        "ERASE_ALL=1",
    ]);
    let text = out_text(&out);
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert!(
        text.contains("--env values can't go with a provision through Connect yet"),
        "{text}"
    );
    assert!(
        api.requests_to("POST", CMDS).is_empty(),
        "no job may be queued without what was asked for"
    );
}

#[test]
fn provision_through_connect_that_fails_reports_the_job_result() {
    let rig = Rig::new("");
    let api = connect_api(json!({"status": "fail", "error": "board offline"}));
    rig.login(&api);
    let out = rig.avocado(&[
        "provision",
        "default",
        "--rubicon",
        "thor",
        "--via",
        "connect",
    ]);
    let text = out_text(&out);
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert!(text.contains("job c1: completed, result fail"), "{text}");
    assert!(
        text.contains("provision job did not pass: board offline"),
        "{text}"
    );
}

// ===========================================================================
// avocado provision --carry-sdk
// ===========================================================================

const NEEDS_A_BUNDLE: &str = "--carry-sdk needs --pack <DIR> or --rubicon <BOARD>: \
                              it adds the SDK's packages to the bundle that they make";

/// `args` with `--carry-sdk` must fail with `message` before any program that
/// the provision would drive has run.
fn assert_carry_sdk_refused(args: &[&str], message: &str) {
    let rig = Rig::new("");
    let out = rig.avocado(args);
    let text = out_text(&out);
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert!(text.contains(message), "missing {message:?} in:\n{text}");
    assert_eq!(rig.engine.calls(), Vec::new(), "{text}");
    assert_eq!(rig.ssh.calls(), Vec::<Vec<String>>::new(), "{text}");
}

#[test]
fn carry_sdk_without_pack_or_rubicon_is_refused_before_a_provision_starts() {
    assert_carry_sdk_refused(&["provision", "default", "--carry-sdk"], NEEDS_A_BUNDLE);
}

#[test]
fn carry_sdk_with_list_is_refused_naming_pack_and_rubicon() {
    assert_carry_sdk_refused(&["provision", "--list", "--carry-sdk"], NEEDS_A_BUNDLE);
}

#[test]
fn carry_sdk_with_bundle_is_refused_naming_pack_and_rubicon() {
    assert_carry_sdk_refused(
        &["provision", "--bundle", "some.bundle", "--carry-sdk"],
        NEEDS_A_BUNDLE,
    );
}

#[test]
fn carry_sdk_with_runs_on_is_refused_without_calling_docker_or_ssh() {
    assert_carry_sdk_refused(
        &[
            "--runs-on",
            "user@builder",
            "provision",
            "default",
            "--pack",
            "out",
            "--carry-sdk",
        ],
        "--carry-sdk cannot be combined with --runs-on: the SDK is not on this machine",
    );
}

/// The bundle that a provision through Connect registered, and the digests it
/// asked Connect about.
fn provision_to_connect(rig: &Rig, extra: &[&str]) -> (Value, Vec<String>) {
    let api = connect_api(json!({"status": "pass"}));
    rig.login(&api);
    let mut args = vec![
        "provision",
        "default",
        "--rubicon",
        "thor",
        "--via",
        "connect",
    ];
    args.extend_from_slice(extra);
    let out = rig.avocado(&args);
    assert_eq!(out.status.code(), Some(0), "{}", out_text(&out));
    let created = api
        .requests_to("POST", "/api/orgs/org-1/provision-bundles")
        .pop()
        .unwrap()
        .json();
    let asked = api
        .requests_to("POST", "/api/orgs/org-1/blobs/missing")
        .pop()
        .unwrap()
        .json();
    let mut asked: Vec<String> = serde_json::from_value(asked["sha256"].clone()).unwrap();
    asked.sort();
    (created["bundle"]["bundle_json"].clone(), asked)
}

fn sorted<const N: usize>(mut digests: [String; N]) -> [String; N] {
    digests.sort();
    digests
}

#[test]
fn carry_sdk_through_connect_sends_a_format_3_bundle_with_every_package_blob() {
    let rig = Rig::new("");
    let (name, body) = rig.collected_set();

    let (bundle, asked) = provision_to_connect(&rig, &["--carry-sdk"]);

    assert!(rig.collected(), "the SDK packages were not collected");
    assert_eq!(bundle["format"], 3);
    let set = &bundle["sdk_packages"];
    assert_eq!(set["arch"], std::env::consts::ARCH);
    assert_eq!(
        set["files"],
        json!([{"name": name, "sha256": sha_of(&body), "size": body.len()}])
    );
    let archive = set["archive"]["sha256"].as_str().unwrap().to_string();
    assert_eq!(asked, sorted([sha_of(BLOB), sha_of(&body), archive]));
    assert!(!bundle.to_string().contains("127.0.0.1"), "{bundle}");
}

#[test]
fn carry_sdk_through_this_machines_vm_hands_the_agent_every_package_blob() {
    let mut rig = Rig::new("");
    let (_, body) = rig.collected_set();
    rig.vm_with(&[("10.0.0.5", None)]);
    rig.ssh
        .on_match("\"op\":\"inventory\"", 0, THOR_INVENTORY, "");
    rig.ssh.on_match(
        "\"command\":\"provision\"",
        0,
        r#"{"type":"command_result","status":"completed","result":{"status":"pass"}}"#,
        "",
    );

    let out = rig.avocado(&["provision", "default", "--rubicon", "thor", "--carry-sdk"]);

    assert_eq!(out.status.code(), Some(0), "{}", out_text(&out));
    let request = rig.agent_request("provision");
    let bundle = &request["params"]["bundle"];
    assert_eq!(bundle["bundle_json"]["format"], 3);
    let archive = bundle["bundle_json"]["sdk_packages"]["archive"]["sha256"]
        .as_str()
        .unwrap()
        .to_string();
    let blobs = bundle["blobs"].as_array().unwrap();
    let mut handed: Vec<&str> = blobs
        .iter()
        .map(|b| b["sha256"].as_str().unwrap())
        .collect();
    handed.sort();
    assert_eq!(handed, sorted([sha_of(BLOB), sha_of(&body), archive]));
    for blob in blobs {
        let url = blob["url"].as_str().unwrap();
        let file = format!("/blobs/{}", blob["sha256"].as_str().unwrap());
        assert!(url.ends_with(&file), "{url}");
    }
}

#[test]
fn carry_sdk_left_out_sends_a_format_2_bundle_and_collects_nothing() {
    let rig = Rig::new("");
    rig.collected_set();

    let (bundle, asked) = provision_to_connect(&rig, &[]);

    assert!(!rig.collected(), "packages were collected without the flag");
    assert_eq!(bundle["format"], 2);
    assert_eq!(bundle.get("sdk_packages"), None);
    assert_eq!(asked, [sha_of(BLOB)]);
}
