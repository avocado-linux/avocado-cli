//! `avocado container dev` through the built binary: `up` runs as a real
//! foreground process on loopback ports against the fake `ssh` (the device) and
//! the fake `docker` (the engine), and `status`, `sync`, `down` and `prune` act
//! on it from separate invocations, as an operator would.
//!
//! The listeners `up` binds are the production ones. The write listener is
//! loopback-only; the bulk and control listeners bind `0.0.0.0` because the
//! device must reach them, so every port here is ephemeral (`...PORT=0`) and no
//! test depends on a fixed port. Nothing reaches a real device or engine: the
//! bootstrap the device would receive is read back from the fake `ssh`'s
//! recorded stdin.

#![cfg(unix)]

#[path = "common/fake_engine.rs"]
mod fake_engine;

use fake_engine::{Call, FakeEngine};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

const CONFIG: &str = "default_target: x86_64-unknown-linux-gnu
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
runtimes:
  prod:
    target: x86_64-unknown-linux-gnu
    container_dev:
      images:
        - ref: registry.example/app:1
          service: app
";

const IMAGE: &str = "registry.example/app:1";
const ID_INSPECT: &str = "image inspect --format {{.Id}}";
const ARCH_INSPECT: &str = "image inspect --format {{.Architecture}}";
const WAIT: Duration = Duration::from_secs(20);

struct Env {
    engine: FakeEngine,
    project: tempfile::TempDir,
    ssh: tempfile::TempDir,
}

impl Env {
    fn new(config: &str, setup: impl FnOnce(&mut FakeEngine)) -> Self {
        let mut engine = FakeEngine::new();
        setup(&mut engine);
        let project = tempfile::tempdir().unwrap();
        std::fs::write(project.path().join("avocado.yaml"), config).unwrap();
        Self {
            engine,
            project,
            ssh: tempfile::tempdir().unwrap(),
        }
    }

    /// `avocado --offline container dev <args>` aimed at the fake device, on
    /// ephemeral ports, with the host pinned to loopback.
    fn cmd(&self, args: &[&str]) -> Command {
        let mut full = vec!["--offline", "container", "dev"];
        full.extend_from_slice(args);
        let mut cmd = self.engine.command(env!("CARGO_BIN_EXE_avocado"), &full);
        cmd.current_dir(self.project.path())
            .env("AVOCADO_CONTAINER_DEV_DEVICE", "root@127.0.0.1")
            .env("AVOCADO_CONTAINER_DEV_HOST", "127.0.0.1")
            .env("AVOCADO_CONTAINER_DEV_PORT", "0")
            .env("AVOCADO_CONTAINER_DEV_WS_PORT", "0")
            .env("FAKE_SSH_DIR", self.ssh.path())
            .env("FAKE_SSH_RECORD_STDIN", "1");
        cmd
    }

    fn run(&self, args: &[&str]) -> Done {
        Done::of(self.cmd(args).output().expect("run avocado"))
    }

    /// The per-project directory holding `session.json` and `session.lock`.
    fn session_dir(&self) -> PathBuf {
        self.engine
            .home()
            .join(".avocado")
            .join("container-dev")
            .join("prod")
    }

    fn state_file(&self) -> PathBuf {
        self.session_dir().join("session.json")
    }

    /// The `ssh` calls the fake recorded: (argv, stdin).
    fn ssh_calls(&self) -> Vec<(Vec<String>, String)> {
        let dir = self.ssh.path().join("calls");
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return Vec::new();
        };
        let mut names: Vec<_> = entries.map(|e| e.unwrap().file_name()).collect();
        names.sort();
        names
            .into_iter()
            .map(|n| {
                let call = dir.join(n);
                let raw = std::fs::read(call.join("argv")).unwrap_or_default();
                let mut argv: Vec<String> = raw
                    .split(|b| *b == 0)
                    .map(|a| String::from_utf8_lossy(a).into_owned())
                    .collect();
                argv.pop();
                let stdin = std::fs::read_to_string(call.join("stdin")).unwrap_or_default();
                (argv, stdin)
            })
            .collect()
    }

    /// Engine calls, retrying until `ready` holds: `FakeEngine::calls` panics
    /// on a call directory that is half written, and `up`'s own engine calls
    /// land after the command that triggered them returned.
    fn calls_until(&self, ready: impl Fn(&[Call]) -> bool) -> Vec<Call> {
        let deadline = Instant::now() + WAIT;
        loop {
            let read =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.engine.calls()));
            if let Ok(calls) = read {
                if ready(&calls) || Instant::now() >= deadline {
                    return calls;
                }
            } else if Instant::now() >= deadline {
                panic!("engine calls stayed unreadable");
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

struct Done {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Done {
    fn of(out: std::process::Output) -> Self {
        Self {
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    fn dump(&self) -> String {
        format!(
            "exit {:?}\nstdout:\n{}\nstderr:\n{}",
            self.code, self.stdout, self.stderr
        )
    }

    fn ok(&self, text: &str) {
        assert_eq!(self.code, Some(0), "{}", self.dump());
        assert!(
            self.stdout.contains(text),
            "stdout lacks {text:?}\n{}",
            self.dump()
        );
    }

    fn fails(&self, text: &str) {
        assert_eq!(self.code, Some(1), "{}", self.dump());
        assert!(
            self.stderr.contains(text),
            "stderr lacks {text:?}\n{}",
            self.dump()
        );
    }
}

/// A running `avocado container dev up`, killed on drop so a failing test never
/// leaves a foreground process holding the session behind.
struct Up {
    child: Child,
    lines: Receiver<String>,
    seen: Vec<String>,
}

impl Up {
    fn spawn(env: &Env) -> Self {
        let mut cmd = env.cmd(&["up"]);
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn up");
        let (tx, rx) = mpsc::channel();
        for stream in [
            Box::new(child.stdout.take().unwrap()) as Box<dyn Read + Send>,
            Box::new(child.stderr.take().unwrap()),
        ] {
            let tx = tx.clone();
            std::thread::spawn(move || {
                for line in BufReader::new(stream).lines().map_while(Result::ok) {
                    if tx.send(line).is_err() {
                        break;
                    }
                }
            });
        }
        Self {
            child,
            lines: rx,
            seen: Vec::new(),
        }
    }

    fn drain(&mut self) {
        while let Ok(line) = self.lines.try_recv() {
            self.seen.push(line);
        }
    }

    /// The first output line containing `needle`, waiting up to [`WAIT`].
    fn wait_for(&mut self, needle: &str) -> String {
        let deadline = Instant::now() + WAIT;
        loop {
            self.drain();
            if let Some(line) = self.seen.iter().find(|l| l.contains(needle)) {
                return line.clone();
            }
            if Instant::now() >= deadline {
                panic!(
                    "no output line with {needle:?}; saw:\n{}",
                    self.seen.join("\n")
                );
            }
            if let Ok(line) = self.lines.recv_timeout(Duration::from_millis(100)) {
                self.seen.push(line);
            }
        }
    }

    fn output(&mut self) -> String {
        self.drain();
        self.seen.join("\n")
    }

    fn wait_exit(&mut self) -> std::process::ExitStatus {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                self.drain();
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "up did not exit; saw:\n{}",
                self.output()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Up {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// The three listener addresses in `up`'s ready line.
struct Ports {
    bulk: SocketAddr,
    write: SocketAddr,
    ws: SocketAddr,
}

fn ports_of(ready: &str) -> Ports {
    let after = |marker: &str| -> SocketAddr {
        let rest = &ready[ready
            .find(marker)
            .unwrap_or_else(|| panic!("{marker} in {ready}"))
            + marker.len()..];
        rest.split([',', ';'])
            .next()
            .unwrap()
            .trim()
            .parse()
            .unwrap_or_else(|e| panic!("address after {marker:?} in {ready}: {e}"))
    };
    Ports {
        bulk: after("bulk listener on "),
        write: after("write listener loopback-only on "),
        ws: after("control WS on "),
    }
}

/// `GET path` over plain HTTP with no credentials; the status line.
fn http_status(addr: SocketAddr, path: &str) -> String {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut reply = String::new();
    let _ = stream.read_to_string(&mut reply);
    reply.lines().next().unwrap_or("").to_string()
}

fn tagged(calls: &[Call], verb: &str) -> Vec<Vec<String>> {
    calls
        .iter()
        .filter(|c| c.argv.first().map(String::as_str) == Some(verb))
        .map(|c| c.argv.clone())
        .collect()
}

fn id_and_arch(e: &mut FakeEngine) {
    e.rule(ID_INSPECT, 0, "sha256:feed1234\n", "");
    e.rule(ARCH_INSPECT, 0, "amd64\n", "");
}

// ---------------------------------------------------------------------------
// up / status / down
// ---------------------------------------------------------------------------

#[test]
fn up_delivers_the_bootstrap_serves_loopback_only_writes_and_down_tears_it_all_down() {
    let env = Env::new(CONFIG, |_| {});
    let mut up = Up::spawn(&env);
    let ready = up.wait_for("container dev up:");
    let ports = ports_of(&ready);
    assert!(ready.contains("device `127.0.0.1` bootstrapped"), "{ready}");

    // What the device was handed: exactly the four bootstrap fields, the
    // endpoints of the bulk and control listeners, never the write listener.
    let calls = env.ssh_calls();
    assert_eq!(calls.len(), 1, "one SSH round trip, at `up`: {calls:?}");
    let (argv, stdin) = &calls[0];
    assert_eq!(
        argv.last().unwrap(),
        "mkdir -p /var/lib/avocado/container-dev && (umask 077 && cat > \
         /var/lib/avocado/container-dev/bootstrap.json)",
        "the token file is created at mode 0600, not chmodded afterwards"
    );
    assert_eq!(argv[argv.len() - 2], "root@127.0.0.1");
    let boot: serde_json::Value = serde_json::from_str(stdin).unwrap();
    let mut keys: Vec<&str> = boot
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort();
    assert_eq!(
        keys,
        ["bulk_endpoint", "ca_cert_pem", "read_token", "ws_endpoint"]
    );
    assert_eq!(
        boot["bulk_endpoint"],
        format!("127.0.0.1:{}", ports.bulk.port())
    );
    assert_eq!(
        boot["ws_endpoint"],
        format!("127.0.0.1:{}", ports.ws.port())
    );
    assert!(boot["read_token"].as_str().unwrap().len() >= 16, "{boot}");
    assert!(
        boot["ca_cert_pem"]
            .as_str()
            .unwrap()
            .starts_with("-----BEGIN CERTIFICATE-----"),
        "{boot}"
    );
    assert!(
        !stdin.contains(&ports.write.port().to_string()),
        "the write listener's port must never reach the device: {stdin}"
    );

    // The write listener is loopback-only and refuses an unauthenticated push.
    assert_eq!(ports.write.ip().to_string(), "127.0.0.1");
    assert_eq!(
        http_status(ports.write, "/v2/"),
        "HTTP/1.1 401 Unauthorized"
    );

    // The record `status` reads names this process and the running registry.
    let record: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(env.state_file()).unwrap()).unwrap();
    assert_eq!(record["pid"], up.child.id());
    assert_eq!(record["status"]["registry_running"], true);
    env.run(&["status"])
        .ok("container dev status: registry_running=true");

    // A second `up` for the same project is refused while the first runs.
    env.run(&["up"]).fails(
        "another `avocado container dev up` is already running for this project; run \
         `avocado container dev down` first",
    );

    // `down` signals the foreground process, which removes its own state and
    // closes the write port.
    env.run(&["down"])
        .ok("container dev down: signaled the dev session to stop; listeners torn down.");
    let status = up.wait_exit();
    assert!(status.success(), "{status:?}\n{}", up.output());
    assert!(
        up.output()
            .contains("container dev down: listeners torn down."),
        "{}",
        up.output()
    );
    assert!(!env.state_file().exists(), "the session record is cleared");
    assert!(
        TcpStream::connect_timeout(&ports.write, Duration::from_secs(2)).is_err(),
        "no authenticated write port survives `down`"
    );
    env.run(&["status"])
        .ok("container dev: not running (no active `up` session).");
}

#[test]
fn status_reports_a_watcher_that_stopped_after_up_published_it_running() {
    // The fake `docker events` exits at once, so the event stream ends while
    // `up` is still serving: the record `status` reads must say so.
    let env = Env::new(CONFIG, |_| {});
    let mut up = Up::spawn(&env);
    up.wait_for("container dev up:");
    up.wait_for("events` stream ended");
    let deadline = Instant::now() + WAIT;
    loop {
        let status = env.run(&["status"]);
        if status.stdout.contains("watcher_running=false") {
            assert!(
                status.stdout.contains("registry_running=true"),
                "{}",
                status.dump()
            );
            assert!(
                status.stdout.contains("last_sync=<none>"),
                "{}",
                status.dump()
            );
            break;
        }
        assert!(Instant::now() < deadline, "{}", status.dump());
        std::thread::sleep(Duration::from_millis(100));
    }
    env.run(&["down"]).ok("signaled the dev session to stop");
    assert!(up.wait_exit().success());
}

#[test]
fn up_registers_the_engine_event_stream_and_scopes_it_to_image_tags() {
    let env = Env::new(CONFIG, |_| {});
    let mut up = Up::spawn(&env);
    up.wait_for("container dev up:");
    let calls = env.calls_until(|c| !tagged(c, "events").is_empty());
    assert_eq!(
        tagged(&calls, "events"),
        vec![[
            "events",
            "--filter",
            "type=image",
            "--filter",
            "event=tag",
            "--format",
            "{{json .}}"
        ]],
        "the watcher reads the engine CLI's event stream"
    );
    env.run(&["down"]).ok("signaled");
    assert!(up.wait_exit().success());
}

#[test]
fn up_fails_when_the_bootstrap_cannot_be_written_to_the_device() {
    let env = Env::new(CONFIG, |_| {});
    std::fs::write(env.ssh.path().join("script"), "1\t255\n").unwrap();
    let done = env.run(&["up"]);
    done.fails("writing the bootstrap file to the device writable partition");
    assert!(
        !done.stdout.contains("container dev up:"),
        "no ready line for a device that was never bootstrapped\n{}",
        done.dump()
    );
    // The aborted `up` released its lock, so its leftover record is not live.
    env.run(&["status"])
        .ok("container dev: not running (no active `up` session).");
    assert!(!env.state_file().exists(), "{}", done.dump());
}

#[test]
fn up_without_a_device_names_the_variable_to_set() {
    let env = Env::new(CONFIG, |_| {});
    let done = Done::of(
        env.cmd(&["up"])
            .env_remove("AVOCADO_CONTAINER_DEV_DEVICE")
            .output()
            .unwrap(),
    );
    done.fails(
        "set AVOCADO_CONTAINER_DEV_DEVICE=<user@host> to the dev device so `up` can bootstrap it",
    );
    assert!(env.ssh_calls().is_empty(), "nothing was sent anywhere");
}

#[test]
fn up_refuses_a_config_where_two_runtimes_enable_container_dev() {
    let two = format!(
        "{CONFIG}  staging:
    target: x86_64-unknown-linux-gnu
    container_dev:
      images:
        - ref: registry.example/other:1
          service: other
"
    );
    let env = Env::new(&two, |_| {});
    env.run(&["up"]).fails(
        "multiple runtimes enable Container Dev Mode (prod, staging); v1 supports a single dev \
         runtime per config",
    );
    env.run(&["status"])
        .fails("multiple runtimes enable Container Dev Mode");
}

#[test]
fn container_dev_without_a_config_file_names_the_file_it_looked_for() {
    let env = Env::new(CONFIG, |_| {});
    std::fs::remove_file(env.project.path().join("avocado.yaml")).unwrap();
    env.run(&["status"])
        .fails("loading Container Dev Mode config from avocado.yaml");
}

// ---------------------------------------------------------------------------
// sync
// ---------------------------------------------------------------------------

#[test]
fn sync_repushes_the_watched_image_through_the_running_session() {
    let env = Env::new(CONFIG, id_and_arch);
    let mut up = Up::spawn(&env);
    let ports = ports_of(&up.wait_for("container dev up:"));
    env.run(&["sync"])
        .ok("container dev sync: triggered a one-shot re-push + notify");

    let calls = env.calls_until(|c| !tagged(c, "push").is_empty());
    assert_eq!(
        tagged(&calls, "image")
            .into_iter()
            .map(|a| a[1..].join(" "))
            .collect::<Vec<_>>(),
        vec![
            format!("inspect --format {{{{.Id}}}} {IMAGE}"),
            format!("inspect --format {{{{.Architecture}}}} {IMAGE}"),
        ],
        "the image id is resolved first, then its architecture is checked before any push"
    );
    let target = format!("{}/app:1", ports.write);
    assert_eq!(
        tagged(&calls, "tag"),
        vec![vec!["tag".to_string(), IMAGE.to_string(), target.clone()]]
    );
    assert_eq!(
        tagged(&calls, "push"),
        vec![vec!["push".to_string(), target]]
    );

    // The fake push stores nothing, so the device notification cannot resolve
    // a manifest: the trigger reports it and keeps serving.
    up.wait_for("container dev sync of `registry.example/app:1` failed");
    assert!(up.output().contains("no manifest"), "{}", up.output());
    env.run(&["down"]).ok("signaled");
    assert!(up.wait_exit().success());
}

#[test]
fn sync_skips_an_image_the_engine_does_not_know_and_says_to_build_it() {
    let env = Env::new(CONFIG, |e| {
        e.rule(ID_INSPECT, 1, "", "Error: No such image");
    });
    let mut up = Up::spawn(&env);
    up.wait_for("container dev up:");
    env.run(&["sync"])
        .ok("triggered a one-shot re-push + notify");
    up.wait_for("`docker` does not know image `registry.example/app:1`; build it first");
    let calls = env.engine.calls();
    assert!(
        tagged(&calls, "push").is_empty(),
        "nothing is pushed for an unknown image"
    );
    assert!(tagged(&calls, "tag").is_empty());
    env.run(&["down"]).ok("signaled");
    assert!(up.wait_exit().success());
}

#[test]
fn sync_with_an_empty_image_id_answer_is_treated_as_an_unknown_image() {
    let env = Env::new(CONFIG, |e| {
        e.rule(ID_INSPECT, 0, "\n", "");
    });
    let mut up = Up::spawn(&env);
    up.wait_for("container dev up:");
    env.run(&["sync"]).ok("triggered");
    up.wait_for("does not know image `registry.example/app:1`");
    env.run(&["down"]).ok("signaled");
    assert!(up.wait_exit().success());
}

#[test]
fn a_tag_event_for_a_watched_image_pushes_it_and_an_unwatched_tag_is_ignored() {
    let events = concat!(
        r#"{"Type":"image","Action":"tag","Actor":{"ID":"sha256:aaaa","Attributes":{"name":"unrelated/other:9"}}}"#,
        "\n",
        r#"{"Type":"image","Action":"tag","Actor":{"ID":"sha256:bbbb","Attributes":{"name":"registry.example/app:1"}}}"#,
        "\n",
        "not json at all\n",
        r#"{"Type":"container","Action":"start","Actor":{"ID":"c1","Attributes":{"name":"registry.example/app:1"}}}"#,
        "\n"
    );
    let env = Env::new(CONFIG, |e| {
        e.rule("events", 0, events, "");
        e.rule(ARCH_INSPECT, 0, "amd64\n", "");
    });
    let mut up = Up::spawn(&env);
    let ports = ports_of(&up.wait_for("container dev up:"));
    let calls = env.calls_until(|c| !tagged(c, "push").is_empty());
    let target = format!("{}/app:1", ports.write);
    assert_eq!(
        tagged(&calls, "tag"),
        vec![vec!["tag".to_string(), IMAGE.to_string(), target.clone()]],
        "one retag, for the watched image only"
    );
    assert_eq!(
        tagged(&calls, "push"),
        vec![vec!["push".to_string(), target]]
    );
    let text: String = calls
        .iter()
        .map(|c| c.argv.join(" "))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !text.contains("unrelated/other"),
        "an unwatched tag never reaches the sync path:\n{text}"
    );
    env.run(&["down"]).ok("signaled");
    assert!(up.wait_exit().success());
}

#[test]
fn a_failed_push_is_reported_and_the_session_keeps_serving() {
    let events = r#"{"Type":"image","Action":"tag","Actor":{"ID":"sha256:bbbb","Attributes":{"name":"registry.example/app:1"}}}
"#;
    let env = Env::new(CONFIG, |e| {
        e.rule(
            "push",
            1,
            "",
            "denied: requested access to the resource is denied",
        );
        e.rule("events", 0, events, "");
        e.rule(ARCH_INSPECT, 0, "amd64\n", "");
    });
    let mut up = Up::spawn(&env);
    up.wait_for("container dev up:");
    up.wait_for("container dev: sync of `registry.example/app:1` failed");
    let out = up.output();
    assert!(
        out.contains("denied: requested access to the resource is denied"),
        "{out}"
    );
    env.run(&["status"]).ok("registry_running=true");
    env.run(&["down"]).ok("signaled");
    assert!(up.wait_exit().success());
}

// ---------------------------------------------------------------------------
// records left behind, and live sessions
// ---------------------------------------------------------------------------

fn write_record(env: &Env, pid: u32, last_sync: Option<&str>) {
    std::fs::create_dir_all(env.session_dir()).unwrap();
    let record = serde_json::json!({
        "pid": pid,
        "status": {
            "registry_running": true,
            "watcher_running": true,
            "last_sync": last_sync,
            "devices": []
        }
    });
    std::fs::write(env.state_file(), record.to_string()).unwrap();
}

/// Hold the session lock the way a live `up` does, for as long as the guard lives.
struct HeldLock {
    _file: std::fs::File,
}

fn hold_session_lock(env: &Env) -> HeldLock {
    use std::os::unix::io::AsRawFd;
    std::fs::create_dir_all(env.session_dir()).unwrap();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(env.session_dir().join("session.lock"))
        .unwrap();
    assert_eq!(
        unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    HeldLock { _file: file }
}

#[test]
fn a_record_whose_owner_is_gone_is_discarded_and_never_signalled() {
    // A pid nobody holds a lock for may belong to anything by now: `sync` and
    // `down` must report "no session" instead of signalling it.
    let env = Env::new(CONFIG, |_| {});
    let bystander = Command::new("sleep").arg("30").spawn().unwrap();
    let mut bystander = ChildGuard(bystander);
    write_record(&env, bystander.0.id(), None);

    env.run(&["status"])
        .ok("container dev: not running (no active `up` session).");
    assert!(
        !env.state_file().exists(),
        "the stale record is cleared by the probe"
    );

    write_record(&env, bystander.0.id(), None);
    env.run(&["down"])
        .ok("container dev: nothing to tear down (no active `up` session).");
    write_record(&env, bystander.0.id(), None);
    env.run(&["sync"])
        .fails("container dev: no active `up` session to sync");

    assert!(
        bystander.0.try_wait().unwrap().is_none(),
        "the process that inherited the pid was left alone"
    );
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn status_reads_the_record_of_a_session_whose_lock_is_held() {
    let env = Env::new(CONFIG, |_| {});
    let _lock = hold_session_lock(&env);
    write_record(&env, std::process::id(), Some("sha256:abc123"));
    env.run(&["status"]).ok(
        "container dev status: registry_running=true, watcher_running=true, \
         last_sync=sha256:abc123",
    );
}

#[test]
fn status_warns_when_a_device_presented_a_stale_token() {
    let env = Env::new(CONFIG, |_| {});
    let _lock = hold_session_lock(&env);
    std::fs::write(
        env.state_file(),
        r#"{"pid":1,"status":{"registry_running":true,"watcher_running":true,"last_sync":null,
            "devices":[{"device_id":"dev-1","token":"needs_re_bootstrap"}]}}"#,
    )
    .unwrap();
    let done = env.run(&["status"]);
    assert_eq!(done.code, Some(0), "{}", done.dump());
    assert!(
        done.stdout.contains("a device presented a stale token; re-run `avocado container dev up` to re-bootstrap it")
            || done.stderr.contains("a device presented a stale token; re-run `avocado container dev up` to re-bootstrap it"),
        "{}",
        done.dump()
    );
}

#[test]
fn down_terminates_the_process_the_live_record_names_and_clears_the_record() {
    let env = Env::new(CONFIG, |_| {});
    let _lock = hold_session_lock(&env);
    let mut holder = ChildGuard(Command::new("sleep").arg("30").spawn().unwrap());
    write_record(&env, holder.0.id(), None);
    env.run(&["down"])
        .ok("container dev down: signaled the dev session to stop");
    let status = wait_child(&mut holder.0);
    assert_eq!(
        std::os::unix::process::ExitStatusExt::signal(&status),
        Some(libc::SIGTERM),
        "down sends SIGTERM"
    );
    assert!(!env.state_file().exists());
}

#[test]
fn sync_signals_the_process_the_live_record_names_with_sigusr1() {
    let env = Env::new(CONFIG, |_| {});
    let _lock = hold_session_lock(&env);
    let mut holder = ChildGuard(Command::new("sleep").arg("30").spawn().unwrap());
    write_record(&env, holder.0.id(), None);
    env.run(&["sync"])
        .ok("container dev sync: triggered a one-shot re-push + notify");
    let status = wait_child(&mut holder.0);
    assert_eq!(
        std::os::unix::process::ExitStatusExt::signal(&status),
        Some(libc::SIGUSR1),
        "sync sends SIGUSR1"
    );
}

fn wait_child(child: &mut Child) -> std::process::ExitStatus {
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        assert!(
            Instant::now() < deadline,
            "the signalled process kept running"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

// ---------------------------------------------------------------------------
// prune
// ---------------------------------------------------------------------------

fn digest_of(bytes: &[u8]) -> String {
    use sha2::{Digest as _, Sha256};
    let hex: String = Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("sha256:{hex}")
}

#[test]
fn prune_sweeps_unreferenced_blobs_of_this_project_only() {
    use avocado_cli::utils::container_dev::store::BlobStore;
    let env = Env::new(CONFIG, |_| {});
    let avocado_dir = env.engine.home().join(".avocado");
    let ours = BlobStore::at(&avocado_dir, "prod").unwrap();
    let theirs = BlobStore::at(&avocado_dir, "other-project").unwrap();
    let digest = digest_of(b"orphan layer");
    ours.write_blob(&digest, b"orphan layer").unwrap();
    theirs.write_blob(&digest, b"orphan layer").unwrap();
    assert_eq!(ours.blob_size(&digest).unwrap(), Some(12));

    env.run(&["prune"]).ok(
        "container dev prune: swept 1 unreferenced blob(s) from the `prod` store; the session \
         token and CA material are left intact.",
    );
    assert_eq!(ours.blob_size(&digest).unwrap(), None, "the orphan is gone");
    assert_eq!(
        theirs.blob_size(&digest).unwrap(),
        Some(12),
        "another project's store is untouched"
    );
}

#[test]
fn prune_refuses_while_a_session_holds_the_lock() {
    use avocado_cli::utils::container_dev::store::BlobStore;
    let env = Env::new(CONFIG, |_| {});
    let store = BlobStore::at(&env.engine.home().join(".avocado"), "prod").unwrap();
    let digest = digest_of(b"in flight");
    store.write_blob(&digest, b"in flight").unwrap();
    let _lock = hold_session_lock(&env);

    env.run(&["prune"])
        .fails("pruning the Container Dev Mode store for project `prod`");
    assert_eq!(
        store.blob_size(&digest).unwrap(),
        Some(9),
        "a blob a live transfer may still need is not swept"
    );
}

// ---------------------------------------------------------------------------
// embedded registry: the write and read routes `up` serves
// ---------------------------------------------------------------------------

mod registry_routes {
    use super::digest_of;
    use avocado_cli::utils::container_dev::auth::{ReadToken, WriteToken, WRITE_USERNAME};
    use avocado_cli::utils::container_dev::registry::{read_router, write_router};
    use avocado_cli::utils::container_dev::store::BlobStore;
    use std::sync::Arc;

    const WRITE_SECRET: &str = "write-secret";
    const READ_SECRET: &str = "read-secret";

    struct Registry {
        write: String,
        read: String,
        client: reqwest::Client,
        _dir: tempfile::TempDir,
    }

    async fn serve(router: axum::Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        base
    }

    async fn registry() -> Registry {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(BlobStore::at(dir.path(), "proj").unwrap());
        Registry {
            write: serve(write_router(
                Arc::clone(&store),
                WriteToken::new(WRITE_SECRET),
            ))
            .await,
            read: serve(read_router(store, ReadToken::new(READ_SECRET))).await,
            client: reqwest::Client::new(),
            _dir: dir,
        }
    }

    impl Registry {
        fn put(&self, path: &str) -> reqwest::RequestBuilder {
            self.client
                .put(format!("{}{path}", self.write))
                .basic_auth(WRITE_USERNAME, Some(WRITE_SECRET))
        }
        fn post(&self, path: &str) -> reqwest::RequestBuilder {
            self.client
                .post(format!("{}{path}", self.write))
                .basic_auth(WRITE_USERNAME, Some(WRITE_SECRET))
        }
        fn patch(&self, path: &str) -> reqwest::RequestBuilder {
            self.client
                .patch(format!("{}{path}", self.write))
                .basic_auth(WRITE_USERNAME, Some(WRITE_SECRET))
        }
        fn head(&self, path: &str) -> reqwest::RequestBuilder {
            self.client
                .head(format!("{}{path}", self.write))
                .basic_auth(WRITE_USERNAME, Some(WRITE_SECRET))
        }
        fn get(&self, path: &str) -> reqwest::RequestBuilder {
            self.client
                .get(format!("{}{path}", self.read))
                .bearer_auth(READ_SECRET)
        }

        /// Open a chunked upload; the path of its session.
        async fn open_upload(&self) -> String {
            let resp = self.post("/v2/app/blobs/uploads/").send().await.unwrap();
            assert_eq!(resp.status().as_u16(), 202);
            let location = resp.headers()["location"].to_str().unwrap().to_string();
            assert!(
                location.starts_with("/v2/app/blobs/uploads/"),
                "the session path is relative to the registry: {location}"
            );
            location
        }

        /// A blob stored through the write listener; its digest.
        async fn store_blob(&self, bytes: &[u8]) -> String {
            let digest = digest_of(bytes);
            let resp = self
                .post(&format!("/v2/app/blobs/uploads/?digest={digest}"))
                .body(bytes.to_vec())
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status().as_u16(), 201);
            digest
        }
    }

    async fn error_code(resp: reqwest::Response) -> (u16, String) {
        let status = resp.status().as_u16();
        let body: serde_json::Value = resp.json().await.unwrap();
        (
            status,
            body["errors"][0]["code"].as_str().unwrap().to_string(),
        )
    }

    #[tokio::test]
    async fn a_chunked_upload_is_assembled_in_order_and_served_back_by_digest() {
        let r = registry().await;
        let session = r.open_upload().await;

        let first = r.patch(&session).body("hello ").send().await.unwrap();
        assert_eq!(first.status().as_u16(), 202);
        assert_eq!(first.headers()["range"], "0-5");
        let second = r.patch(&session).body("world").send().await.unwrap();
        assert_eq!(second.status().as_u16(), 202);
        assert_eq!(
            second.headers()["range"],
            "0-10",
            "the range covers every accepted byte"
        );

        let digest = digest_of(b"hello world");
        let done = r
            .put(&format!("{session}?digest={digest}"))
            .send()
            .await
            .unwrap();
        assert_eq!(done.status().as_u16(), 201);
        assert_eq!(done.headers()["docker-content-digest"], digest.as_str());

        let probe = r
            .head(&format!("/v2/app/blobs/{digest}"))
            .send()
            .await
            .unwrap();
        assert_eq!(probe.status().as_u16(), 200);
        assert_eq!(probe.headers()["content-length"], "11");
        let body = r
            .get(&format!("/v2/app/blobs/{digest}"))
            .send()
            .await
            .unwrap();
        assert_eq!(body.bytes().await.unwrap().as_ref(), b"hello world");
    }

    #[tokio::test]
    async fn the_closing_put_may_carry_the_last_chunk() {
        let r = registry().await;
        let session = r.open_upload().await;
        r.patch(&session).body("abc").send().await.unwrap();
        let digest = digest_of(b"abcdef");
        let done = r
            .put(&format!("{session}?digest={digest}"))
            .body("def")
            .send()
            .await
            .unwrap();
        assert_eq!(done.status().as_u16(), 201);
        let body = r
            .get(&format!("/v2/app/blobs/{digest}"))
            .send()
            .await
            .unwrap();
        assert_eq!(body.bytes().await.unwrap().as_ref(), b"abcdef");
    }

    #[tokio::test]
    async fn finalizing_without_a_digest_is_refused_and_keeps_the_session() {
        let r = registry().await;
        let session = r.open_upload().await;
        r.patch(&session).body("kept").send().await.unwrap();

        let refused = r.put(&session).send().await.unwrap();
        assert_eq!(
            error_code(refused).await,
            (400, "DIGEST_INVALID".to_string())
        );

        let digest = digest_of(b"kept");
        let done = r
            .put(&format!("{session}?digest={digest}"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            done.status().as_u16(),
            201,
            "the earlier chunk survived the refusal"
        );
    }

    #[tokio::test]
    async fn finalizing_content_that_does_not_match_the_digest_is_refused() {
        let r = registry().await;
        let session = r.open_upload().await;
        r.patch(&session).body("actual bytes").send().await.unwrap();
        let wrong = digest_of(b"other bytes");
        let refused = r
            .put(&format!("{session}?digest={wrong}"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            error_code(refused).await,
            (400, "DIGEST_INVALID".to_string())
        );
        let probe = r
            .head(&format!("/v2/app/blobs/{wrong}"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            probe.status().as_u16(),
            404,
            "nothing was stored under either digest"
        );
    }

    #[tokio::test]
    async fn a_malformed_digest_is_refused_as_invalid() {
        let r = registry().await;
        let session = r.open_upload().await;
        let refused = r
            .put(&format!("{session}?digest=not-a-digest"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            error_code(refused).await,
            (400, "DIGEST_INVALID".to_string())
        );
    }

    #[tokio::test]
    async fn an_unknown_upload_session_is_reported_for_patch_and_for_finalize() {
        let r = registry().await;
        let ghost = "/v2/app/blobs/uploads/00000000-0000-0000-0000-000000000000";
        let patched = r.patch(ghost).body("x").send().await.unwrap();
        assert_eq!(
            error_code(patched).await,
            (404, "BLOB_UPLOAD_UNKNOWN".to_string())
        );
        let digest = digest_of(b"x");
        let finished = r
            .put(&format!("{ghost}?digest={digest}"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            error_code(finished).await,
            (404, "BLOB_UPLOAD_UNKNOWN".to_string())
        );
    }

    #[tokio::test]
    async fn a_write_path_the_registry_does_not_know_is_unsupported_for_every_method() {
        let r = registry().await;
        for resp in [
            r.post("/v2/app/tags/list").send().await.unwrap(),
            r.patch("/v2/app/blobs/uploads")
                .body("x")
                .send()
                .await
                .unwrap(),
            r.put("/v2/app/tags/list").body("x").send().await.unwrap(),
            r.head("/v2/app/tags/list").send().await.unwrap(),
        ] {
            assert_eq!(resp.status().as_u16(), 404, "{:?}", resp.url());
        }
        let put = r.put("/v2/app/tags/list").body("x").send().await.unwrap();
        assert_eq!(error_code(put).await, (404, "UNSUPPORTED".to_string()));
    }

    #[tokio::test]
    async fn a_blob_probe_distinguishes_present_from_absent() {
        let r = registry().await;
        let digest = r.store_blob(b"layer").await;
        let present = r
            .head(&format!("/v2/app/blobs/{digest}"))
            .send()
            .await
            .unwrap();
        assert_eq!(present.status().as_u16(), 200);
        let absent = r
            .head(&format!("/v2/app/blobs/{}", digest_of(b"missing")))
            .send()
            .await
            .unwrap();
        assert_eq!(absent.status().as_u16(), 404);
    }

    #[tokio::test]
    async fn a_manifest_is_stored_under_its_digest_and_a_tag_points_at_it() {
        let r = registry().await;
        let manifest =
            br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json"}"#;
        let digest = digest_of(manifest);

        let by_digest = r
            .put(&format!("/v2/app/manifests/{digest}"))
            .body(manifest.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(by_digest.status().as_u16(), 201);
        let missing_tag = r.get("/v2/app/manifests/dev").send().await.unwrap();
        assert_eq!(
            error_code(missing_tag).await,
            (404, "MANIFEST_UNKNOWN".to_string()),
            "pushing by digest creates no tag"
        );

        let tagged = r
            .put("/v2/app/manifests/dev")
            .body(manifest.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(tagged.status().as_u16(), 201);
        assert_eq!(tagged.headers()["docker-content-digest"], digest.as_str());
        let pulled = r.get("/v2/app/manifests/dev").send().await.unwrap();
        assert_eq!(pulled.status().as_u16(), 200);
        assert_eq!(
            pulled.headers()["content-type"],
            "application/vnd.oci.image.manifest.v1+json"
        );
        assert_eq!(pulled.headers()["docker-content-digest"], digest.as_str());
        assert_eq!(pulled.bytes().await.unwrap().as_ref(), manifest);
    }

    #[tokio::test]
    async fn a_manifest_tag_the_store_rejects_is_refused_as_invalid() {
        let r = registry().await;
        let refused = r
            .put("/v2/app/manifests/a..b")
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(error_code(refused).await, (400, "TAG_INVALID".to_string()));
    }

    #[tokio::test]
    async fn a_manifest_larger_than_the_cap_is_refused_without_being_stored() {
        let r = registry().await;
        let oversized = vec![b' '; 33 * 1024 * 1024];
        let refused = r
            .put("/v2/app/manifests/dev")
            .body(oversized)
            .send()
            .await
            .unwrap();
        assert_eq!(
            error_code(refused).await,
            (400, "MANIFEST_INVALID".to_string())
        );
        let pulled = r.get("/v2/app/manifests/dev").send().await.unwrap();
        assert_eq!(pulled.status().as_u16(), 404);
    }

    #[tokio::test]
    async fn a_read_path_the_registry_does_not_know_is_reported_as_unknown_name() {
        let r = registry().await;
        let resp = r.get("/v2/app/tags/list").send().await.unwrap();
        assert_eq!(error_code(resp).await, (404, "NAME_UNKNOWN".to_string()));
    }

    #[tokio::test]
    async fn a_ranged_blob_read_serves_the_window_and_refuses_what_it_cannot_satisfy() {
        let r = registry().await;
        let digest = r.store_blob(b"hello world").await;
        let path = format!("/v2/app/blobs/{digest}");

        for (range, expect, content_range) in [
            ("bytes=0-4", "hello", "bytes 0-4/11"),
            ("bytes=6-", "world", "bytes 6-10/11"),
            ("bytes=-5", "world", "bytes 6-10/11"),
            ("bytes=6-99", "world", "bytes 6-10/11"),
        ] {
            let resp = r.get(&path).header("range", range).send().await.unwrap();
            assert_eq!(resp.status().as_u16(), 206, "{range}");
            assert_eq!(resp.headers()["content-range"], content_range, "{range}");
            assert_eq!(resp.text().await.unwrap(), expect, "{range}");
        }
        for range in [
            "bytes=0-1,3-4",
            "bytes=-0",
            "bytes=11-",
            "bytes=4-2",
            "bytes=x-y",
            "items=0-1",
        ] {
            let resp = r.get(&path).header("range", range).send().await.unwrap();
            assert_eq!(resp.status().as_u16(), 416, "{range}");
            assert_eq!(resp.headers()["content-range"], "bytes */11", "{range}");
        }
    }

    #[tokio::test]
    async fn the_two_credentials_are_not_interchangeable_between_the_listeners() {
        let r = registry().await;
        let write_with_bearer = r
            .client
            .post(format!("{}/v2/app/blobs/uploads/", r.write))
            .bearer_auth(READ_SECRET)
            .send()
            .await
            .unwrap();
        assert_eq!(write_with_bearer.status().as_u16(), 401);
        let read_with_basic = r
            .client
            .get(format!("{}/v2/", r.read))
            .basic_auth(WRITE_USERNAME, Some(WRITE_SECRET))
            .send()
            .await
            .unwrap();
        assert_eq!(read_with_basic.status().as_u16(), 401);
    }
}
