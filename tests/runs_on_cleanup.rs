//! A `--runs-on` setup that fails after the privileged NFS file-server
//! container has started must still remove that container (and any remote
//! volume it already created) and exit non-zero with the cause.
//!
//! The test runs the built `avocado` binary against the recording fake
//! `docker` and fake `ssh` in tests/support. The remote host is `127.0.0.2`,
//! a literal address that is not `localhost`, so the remote version check runs
//! and the ssh call order is: 1 ControlMaster, 2 connectivity, 3 version check,
//! then the NFS volume steps (create, with up to three attempts, then verify).

#[path = "common/fake_engine.rs"]
mod fake_engine;

use fake_engine::{Call, FakeEngine};
use std::fs;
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

/// What the remote `avocado --version` prints: a version no local build is newer than.
const REMOTE_VERSION: &str = "avocado 999.0.0\n";

struct FakeSsh {
    dir: tempfile::TempDir,
    script: Vec<String>,
}

impl FakeSsh {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().expect("create fake ssh tempdir"),
            script: Vec::new(),
        }
    }

    /// Answer ssh call number `n` with `exit`, `stdout` and `stderr`.
    fn on_call(&mut self, n: usize, exit: i32, stdout: &str, stderr: &str) -> &mut Self {
        let field = |kind: &str, text: &str| {
            if text.is_empty() {
                return "-".to_string();
            }
            let name = format!("call{n}.{kind}");
            fs::write(self.dir.path().join(&name), text).expect("write ssh output");
            name
        };
        let line = format!(
            "{n}\t{exit}\t{}\t{}",
            field("out", stdout),
            field("err", stderr)
        );
        self.script.push(line);
        let mut body = self.script.join("\n");
        body.push('\n');
        fs::write(self.dir.path().join("script"), body).expect("write ssh script");
        self
    }

    /// Recorded ssh invocations, each as its argument list.
    fn calls(&self) -> Vec<Vec<String>> {
        let dir = self.dir.path().join("calls");
        let Ok(entries) = fs::read_dir(&dir) else {
            return Vec::new();
        };
        let mut names: Vec<PathBuf> = entries.map(|e| e.unwrap().path()).collect();
        names.sort();
        names
            .into_iter()
            .map(|call| {
                let raw = fs::read(call.join("argv")).expect("read ssh argv");
                let mut argv: Vec<String> = raw
                    .split(|b| *b == 0)
                    .map(|a| String::from_utf8_lossy(a).into_owned())
                    .collect();
                argv.pop();
                argv
            })
            .collect()
    }
}

fn engine() -> FakeEngine {
    let mut engine = FakeEngine::new();
    engine
        .rule(
            "volume inspect",
            0,
            "/var/lib/docker/volumes/avo-fake/_data\n",
            "",
        )
        // Container liveness probe after the NFS server container starts.
        .rule("inspect", 0, "true\n", "");
    engine
}

fn avocado_install(engine: &FakeEngine, ssh: &FakeSsh, project: &Path) -> Output {
    fs::write(project.join("avocado.yaml"), CONFIG).expect("write avocado.yaml");
    engine
        .command(
            env!("CARGO_BIN_EXE_avocado"),
            &[
                "--offline",
                "--no-stamps",
                "--runs-on",
                "user@127.0.0.2",
                "install",
            ],
        )
        .env("AVOCADO_REPO_URL", "http://127.0.0.1:9")
        .env("FAKE_SSH_DIR", ssh.dir.path())
        .current_dir(project)
        .output()
        .expect("run avocado install")
}

fn is_cmd(call: &Call, words: &[&str]) -> bool {
    call.argv.len() >= words.len() && call.argv.iter().zip(words).all(|(a, w)| a == w)
}

/// The id-less name of the NFS container, taken from the one `run -d` call.
fn nfs_container_name(calls: &[Call]) -> String {
    let starts: Vec<&Call> = calls
        .iter()
        .filter(|c| is_cmd(c, &["run"]) && c.argv.iter().any(|a| a == "--privileged"))
        .collect();
    assert_eq!(
        starts.len(),
        1,
        "one NFS container start expected: {calls:?}"
    );
    let argv = &starts[0].argv;
    let at = argv.iter().position(|a| a == "--name").expect("--name");
    argv[at + 1].clone()
}

fn assert_container_removed(calls: &[Call], name: &str) {
    let start = calls
        .iter()
        .position(|c| is_cmd(c, &["run"]) && c.argv.iter().any(|a| a == "--privileged"))
        .expect("NFS container start");
    let removed = calls.iter().enumerate().any(|(i, c)| {
        i > start && (is_cmd(c, &["rm", "-f", name]) || is_cmd(c, &["stop", "-t", "2", name]))
    });
    assert!(
        removed,
        "NFS container {name} started but no removal was recorded: {calls:?}"
    );
}

#[test]
fn failure_creating_the_first_remote_volume_removes_the_nfs_container() {
    let engine = engine();
    let mut ssh = FakeSsh::new();
    ssh.on_call(3, 0, REMOTE_VERSION, "");
    // `volume create` is tried three times; fail every attempt.
    for n in 4..=6 {
        ssh.on_call(n, 1, "", "volume create exploded");
    }
    let project = tempfile::tempdir().unwrap();

    let out = avocado_install(&engine, &ssh, project.path());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_ne!(out.status.code(), Some(0), "stderr: {stderr}");
    assert!(
        stderr.contains("Failed to create NFS volume 'avocado-src-"),
        "error must name the failed step, stderr: {stderr}"
    );

    let calls = engine.calls();
    let name = nfs_container_name(&calls);
    assert_container_removed(&calls, &name);
}

#[test]
fn failure_creating_the_second_remote_volume_removes_container_and_first_volume() {
    let engine = engine();
    let mut ssh = FakeSsh::new();
    ssh.on_call(3, 0, REMOTE_VERSION, "");
    // 4: src volume create, 5: its health check; 6..8: state volume create.
    for n in 6..=8 {
        ssh.on_call(n, 1, "", "volume create exploded");
    }
    let project = tempfile::tempdir().unwrap();

    let out = avocado_install(&engine, &ssh, project.path());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_ne!(out.status.code(), Some(0), "stderr: {stderr}");
    assert!(
        stderr.contains("Failed to create NFS volume 'avocado-state-"),
        "error must name the failed step, stderr: {stderr}"
    );

    let calls = engine.calls();
    let name = nfs_container_name(&calls);
    assert_container_removed(&calls, &name);

    let created: Vec<String> = ssh
        .calls()
        .iter()
        .filter_map(|argv| argv.last().cloned())
        .filter(|cmd| cmd.contains("volume create") && cmd.contains("avocado-src-"))
        .collect();
    assert_eq!(created.len(), 1, "src volume must have been created once");
    let src = created[0].rsplit(' ').next().unwrap().to_string();
    let removed = ssh.calls().iter().any(|argv| {
        argv.last()
            .is_some_and(|cmd| cmd == &format!("docker volume rm -f {src}"))
    });
    assert!(removed, "remote volume {src} leaked: {:?}", ssh.calls());
}
