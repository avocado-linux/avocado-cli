//! Offline coverage of the avocado-vm runtime modules: ssh, qga, boot_sync,
//! tpm, supervisor and lifecycle (src/utils/vm/).
//!
//! No test touches QEMU, KVM, a real swtpm or a real sshd. The host binaries
//! the code spawns are replaced by recording fakes written into a per-test
//! directory that is put first on PATH:
//!
//! - `ssh`: logs argv (and stdin on request), answers commands from a rule
//!   list, and in `-N -L` mode serves an echo server on the forwarded Unix
//!   socket the way a live tunnel would.
//! - `qemu-system-x86_64`: logs argv, then serves what the CLI talks to: QMP
//!   and qga on the chardev Unix sockets and an sshd identification banner on
//!   the hostfwd port. `stop`, `cont`, `query-status` and `quit` behave.
//! - `swtpm` and `pkill`: log argv; swtpm leaves its control socket behind.
//!
//! The library-level tests call the modules in-process. `lifecycle::start`
//! re-executes the running binary as the supervisor, so those tests drive the
//! real `avocado vm ...` binary with `HOME` pointing at a tempdir.
#![cfg(unix)]

use std::ffi::OsString;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use avocado_cli::utils::vm::boot_sync;
use avocado_cli::utils::vm::endpoint::Endpoint;
use avocado_cli::utils::vm::qga::QgaClient;
use avocado_cli::utils::vm::ssh::SshTarget;
use avocado_cli::utils::vm::state::VmPaths;
use avocado_cli::utils::vm::supervisor::{self, RunArgs};
use avocado_cli::utils::vm::tpm;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};

// ─── fake host binaries ──────────────────────────────────────────────

const FAKE_SSH: &str = r##"
import json, os, signal, socket, sys, threading
argv = sys.argv[1:]
tunnel = "-N" in argv
stdin = None
if not tunnel and os.environ.get("FAKE_SSH_RECORD_STDIN") == "1":
    stdin = sys.stdin.read()
log = os.environ.get("FAKE_SSH_LOG")
if log:
    with open(log, "a") as f:
        f.write(json.dumps({"argv": argv, "stdin": stdin}) + "\n")
if tunnel:
    signal.alarm(120)
    mode = os.environ.get("FAKE_SSH_TUNNEL", "serve")
    if mode == "die":
        sys.exit(1)
    if mode == "hang":
        while True:
            signal.pause()
    spec = argv[argv.index("-L") + 1]
    path = spec[: -len(":/run/docker.sock")]
    srv = socket.socket(socket.AF_UNIX)
    srv.bind(path)
    srv.listen(8)
    def echo(c):
        while True:
            d = c.recv(4096)
            if not d:
                break
            c.sendall(d)
        c.close()
    while True:
        c, _ = srv.accept()
        threading.Thread(target=echo, args=(c,), daemon=True).start()
rules = json.loads(os.environ.get("FAKE_SSH_RULES", "[]"))
cmd = argv[-1] if argv else ""
for needle, code, out, err in rules:
    if needle in cmd:
        sys.stdout.write(out)
        sys.stderr.write(err)
        sys.exit(code)
sys.exit(0)
"##;

const FAKE_QEMU: &str = r##"
import json, os, re, signal, socket, sys, threading, time
args = sys.argv[1:]
log = os.environ.get("FAKE_QEMU_LOG")
lock = threading.Lock()
def rec(**kw):
    if log:
        with lock:
            with open(log, "a") as f:
                f.write(json.dumps(kw) + "\n")
signal.alarm(300)
rec(kind="argv", argv=args, pid=os.getpid())
chard = {}
pidfile = None
port = None
i = 0
while i < len(args):
    a = args[i]
    if a == "-chardev":
        parts = args[i + 1].split(",")
        kv = dict(p.split("=", 1) for p in parts[1:] if "=" in p)
        chard[kv["id"]] = kv.get("path")
    elif a == "-pidfile":
        pidfile = args[i + 1]
    elif a == "-netdev":
        m = re.search(r"hostfwd=tcp:[^:]*:(\d+)-:22", args[i + 1])
        if m:
            port = int(m.group(1))
    i += 1
def cleanup():
    if pidfile:
        try:
            os.unlink(pidfile)
        except OSError:
            pass
def on_term(*_):
    cleanup()
    os._exit(0)
if os.environ.get("FAKE_QEMU_IGNORE_TERM"):
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
else:
    signal.signal(signal.SIGTERM, on_term)
if pidfile and not os.environ.get("FAKE_QEMU_NO_PIDFILE"):
    with open(pidfile, "w") as f:
        f.write(str(os.getpid()))
state = {"running": True}
def serve_unix(path, handler):
    try:
        os.unlink(path)
    except OSError:
        pass
    s = socket.socket(socket.AF_UNIX)
    s.bind(path)
    s.listen(8)
    def loop():
        while True:
            c, _ = s.accept()
            threading.Thread(target=handler, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
def qmp(c):
    f = c.makefile("rw")
    f.write('{"QMP":{"version":{},"capabilities":[]}}\n')
    f.flush()
    for line in f:
        req = json.loads(line)
        cmd = req["execute"]
        if cmd != "qmp_capabilities":
            rec(kind="qmp", cmd=cmd)
        out = {"return": {}}
        if cmd == "query-status":
            out = {"return": {"status": "running" if state["running"] else "paused", "running": state["running"]}}
        elif cmd == "stop":
            state["running"] = False
        elif cmd == "cont":
            state["running"] = True
        f.write(json.dumps(out) + "\n")
        f.flush()
        if cmd == "quit" and not os.environ.get("FAKE_QEMU_IGNORE_QUIT"):
            cleanup()
            os._exit(0)
def qga(c):
    f = c.makefile("rw")
    for line in f:
        req = json.loads(line)
        cmd = req["execute"]
        rec(kind="qga", cmd=cmd)
        if cmd == "guest-sync":
            out = {"return": req["arguments"]["id"]}
        else:
            out = {"return": {}}
        f.write(json.dumps(out) + "\n")
        f.flush()
def sink(c):
    while c.recv(4096):
        pass
if chard.get("qmp"):
    serve_unix(chard["qmp"], qmp)
if chard.get("qga"):
    serve_unix(chard["qga"], qga)
if chard.get("avocadoctl"):
    serve_unix(chard["avocadoctl"], sink)
if port:
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(16)
    def greet(c):
        c.sendall(b"SSH-2.0-fake\r\n")
        while c.recv(4096):
            pass
        c.close()
    def banner():
        while True:
            c, _ = srv.accept()
            threading.Thread(target=greet, args=(c,), daemon=True).start()
    threading.Thread(target=banner, daemon=True).start()
while True:
    time.sleep(1)
"##;

const FAKE_SWTPM: &str = r##"
import json, os, socket, sys
a = sys.argv[1:]
log = os.environ.get("FAKE_SWTPM_LOG")
if log:
    with open(log, "a") as f:
        f.write(json.dumps(a) + "\n")
if a[:1] == ["--version"]:
    print("TPM emulator version 0.0-fake")
    sys.exit(int(os.environ.get("FAKE_SWTPM_VERSION_EXIT", "0")))
mode = os.environ.get("FAKE_SWTPM_MODE", "ok")
if mode == "fail":
    sys.exit(3)
if mode == "nosock":
    sys.exit(0)
path = a[a.index("--ctrl") + 1].split("path=", 1)[1]
s = socket.socket(socket.AF_UNIX)
s.bind(path)
sys.exit(0)
"##;

const FAKE_PKILL: &str = r##"
import json, os, sys
log = os.environ.get("FAKE_PKILL_LOG")
if log:
    with open(log, "a") as f:
        f.write(json.dumps(sys.argv[1:]) + "\n")
"##;

/// A short-lived process to take a pid from, by absolute path. `Fx::empty_path`
/// blanks the process-wide PATH for the tests that hold the env lock, and a test
/// that does not hold it can run at that moment, so a lookup by name fails.
const TRUE: &str = "/usr/bin/true";

fn python3() -> &'static str {
    static PY: OnceLock<String> = OnceLock::new();
    PY.get_or_init(|| {
        let path = std::env::var_os("PATH").unwrap_or_default();
        for dir in std::env::split_paths(&path) {
            let cand = dir.join("python3");
            if cand.is_file() {
                return cand.to_string_lossy().into_owned();
            }
        }
        // The process PATH may be blanked by a test holding the env lock.
        for dir in ["/usr/bin", "/usr/local/bin", "/bin"] {
            let cand = std::path::Path::new(dir).join("python3");
            if cand.is_file() {
                return cand.to_string_lossy().into_owned();
            }
        }
        panic!("python3 is needed to run the fake ssh/qemu/swtpm");
    })
}

fn install(bin: &Path, name: &str, body: &str) {
    let path = bin.join(name);
    std::fs::write(&path, format!("#!{}\n{}", python3(), body)).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn jsonl(path: &Path) -> Vec<Value> {
    match std::fs::read_to_string(path) {
        Ok(text) => text
            .lines()
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect(),
        Err(_) => Vec::new(),
    }
}

/// A loopback port nobody holds, never handed out twice in this process.
/// Drawn from below the kernel's ephemeral range: `avocado vm start` picks
/// its own ports with bind-to-0, and an ephemeral pick here could be
/// re-picked by a concurrently running start before the caller binds it.
fn free_port() -> u16 {
    use std::sync::atomic::AtomicU16;
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let low: u16 = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse().ok())
        .unwrap_or(32768);
    let base = low.saturating_sub(12_000).max(1024);
    loop {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let port = base + (n.wrapping_add(std::process::id() as u16) % 10_000);
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

async fn wait_until(what: &str, secs: u64, mut done: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(secs);
    while !done() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

// ─── in-process environment: fakes first on PATH ─────────────────────

static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static ORIG_PATH: OnceLock<OsString> = OnceLock::new();

/// Holds the process-wide env lock for one test and points PATH at that
/// test's fakes. Tests that spawn ssh/swtpm/pkill in-process take it.
struct Fx {
    _guard: tokio::sync::MutexGuard<'static, ()>,
    dir: tempfile::TempDir,
}

impl Fx {
    async fn new() -> Fx {
        let guard = ENV_LOCK.lock().await;
        let orig = ORIG_PATH
            .get_or_init(|| std::env::var_os("PATH").unwrap_or_default())
            .clone();
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        install(&bin, "ssh", FAKE_SSH);
        install(&bin, "swtpm", FAKE_SWTPM);
        install(&bin, "pkill", FAKE_PKILL);
        let mut dirs = vec![bin];
        dirs.extend(std::env::split_paths(&orig));
        std::env::set_var("PATH", std::env::join_paths(dirs).unwrap());
        for (key, file) in [
            ("FAKE_SSH_LOG", "ssh.log"),
            ("FAKE_SWTPM_LOG", "swtpm.log"),
            ("FAKE_PKILL_LOG", "pkill.log"),
        ] {
            std::env::set_var(key, dir.path().join(file));
        }
        for key in [
            "FAKE_SSH_RULES",
            "FAKE_SSH_TUNNEL",
            "FAKE_SSH_RECORD_STDIN",
            "FAKE_SWTPM_MODE",
            "FAKE_SWTPM_VERSION_EXIT",
        ] {
            std::env::remove_var(key);
        }
        Fx { _guard: guard, dir }
    }

    fn set(&self, key: &str, value: &str) {
        std::env::set_var(key, value);
    }

    /// PATH with nothing on it: every spawn by name fails.
    fn empty_path(&self) {
        let empty = self.dir.path().join("empty");
        std::fs::create_dir_all(&empty).unwrap();
        std::env::set_var("PATH", &empty);
    }

    fn ssh_calls(&self) -> Vec<Value> {
        jsonl(&self.dir.path().join("ssh.log"))
    }

    fn tunnel_calls(&self) -> Vec<Value> {
        self.ssh_calls()
            .into_iter()
            .filter(|c| c["argv"].as_array().unwrap().iter().any(|a| a == "-N"))
            .collect()
    }

    fn swtpm_calls(&self) -> Vec<Value> {
        jsonl(&self.dir.path().join("swtpm.log"))
    }

    fn pkill_calls(&self) -> Vec<Value> {
        jsonl(&self.dir.path().join("pkill.log"))
    }
}

fn argv_of(call: &Value) -> Vec<String> {
    call["argv"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a.as_str().unwrap().to_string())
        .collect()
}

// ─── ssh.rs ──────────────────────────────────────────────────────────

fn target() -> (VmPaths, SshTarget) {
    let paths = VmPaths::at("/state");
    let t = SshTarget::local(&paths, 2222);
    (paths, t)
}

#[tokio::test]
async fn ssh_target_pins_key_known_hosts_and_loopback_root() {
    let (paths, t) = target();
    assert_eq!(t.host, "127.0.0.1");
    assert_eq!(t.user, "root");
    assert_eq!(t.port, 2222);
    assert_eq!(
        t.base_args(),
        vec![
            "-p".to_string(),
            "2222".into(),
            "-i".into(),
            paths.ssh_key().to_string_lossy().into_owned(),
            "-o".into(),
            "StrictHostKeyChecking=no".into(),
            "-o".into(),
            format!("UserKnownHostsFile={}", paths.known_hosts().display()),
            "-o".into(),
            "PasswordAuthentication=no".into(),
            "-o".into(),
            "BatchMode=yes".into(),
            "-o".into(),
            "LogLevel=ERROR".into(),
            "root@127.0.0.1".into(),
        ]
    );
}

#[tokio::test]
async fn ssh_exec_returns_stdout_and_stderr_and_appends_the_command_last() {
    let fx = Fx::new().await;
    fx.set(
        "FAKE_SSH_RULES",
        &json!([["uname", 0, "Linux\n", "a warning\n"]]).to_string(),
    );
    let (_paths, t) = target();
    let (out, err) = t.exec("uname -a").await.unwrap();
    assert_eq!(out, "Linux\n");
    assert_eq!(err, "a warning\n");
    let calls = fx.ssh_calls();
    assert_eq!(calls.len(), 1);
    let mut want = t.base_args();
    want.push("uname -a".into());
    assert_eq!(argv_of(&calls[0]), want);
}

#[tokio::test]
async fn ssh_exec_failure_reports_status_stdout_and_stderr() {
    let fx = Fx::new().await;
    fx.set(
        "FAKE_SSH_RULES",
        &json!([["boom", 5, "partial\n", "denied\n"]]).to_string(),
    );
    let (_paths, t) = target();
    let err = t.exec("boom").await.unwrap_err().to_string();
    assert!(err.contains("ssh `boom` exited with status"), "{err}");
    assert!(err.contains("exit status: 5"), "{err}");
    assert!(err.contains("stdout: partial"), "{err}");
    assert!(err.contains("stderr: denied"), "{err}");
}

#[tokio::test]
async fn ssh_exec_without_an_ssh_binary_says_it_could_not_spawn() {
    let fx = Fx::new().await;
    fx.empty_path();
    let (_paths, t) = target();
    let err = format!("{:#}", t.exec("true").await.unwrap_err());
    assert!(err.contains("failed to spawn ssh"), "{err}");
}

#[tokio::test]
async fn ssh_exec_stdin_sends_the_secret_on_stdin_never_on_the_command_line() {
    let fx = Fx::new().await;
    fx.set("FAKE_SSH_RECORD_STDIN", "1");
    fx.set(
        "FAKE_SSH_RULES",
        &json!([["store", 0, "stored\n", ""]]).to_string(),
    );
    let (_paths, t) = target();
    let (out, _err) = t.exec_stdin("store", b"s3cret-token").await.unwrap();
    assert_eq!(out, "stored\n");
    let calls = fx.ssh_calls();
    assert_eq!(calls[0]["stdin"], "s3cret-token");
    assert!(
        !argv_of(&calls[0])
            .iter()
            .any(|a| a.contains("s3cret-token")),
        "the token must not appear in argv"
    );
}

#[tokio::test]
async fn ssh_exec_stdin_failure_reports_status_and_stderr() {
    let fx = Fx::new().await;
    fx.set("FAKE_SSH_RECORD_STDIN", "1");
    fx.set(
        "FAKE_SSH_RULES",
        &json!([["fail", 9, "", "no route\n"]]).to_string(),
    );
    let (_paths, t) = target();
    let err = t.exec_stdin("fail", b"x").await.unwrap_err().to_string();
    assert!(err.contains("ssh `fail` exited with status"), "{err}");
    assert!(err.contains("exit status: 9"), "{err}");
    assert!(err.contains("stderr: no route"), "{err}");
}

#[tokio::test]
async fn ssh_exec_stdin_without_an_ssh_binary_says_it_could_not_spawn() {
    let fx = Fx::new().await;
    fx.empty_path();
    let (_paths, t) = target();
    let err = format!("{:#}", t.exec_stdin("true", b"x").await.unwrap_err());
    assert!(err.contains("failed to spawn ssh"), "{err}");
}

#[tokio::test]
async fn ssh_interactive_appends_extra_args_and_returns_the_exit_status() {
    let fx = Fx::new().await;
    fx.set(
        "FAKE_SSH_RULES",
        &json!([["uptime", 7, "", ""]]).to_string(),
    );
    let (_paths, t) = target();
    let status = t
        .interactive(Some(&["-p".to_string(), "uptime".to_string()]))
        .await
        .unwrap();
    assert_eq!(status.code(), Some(7));
    let mut want = t.base_args();
    want.extend(["-p".to_string(), "uptime".to_string()]);
    assert_eq!(argv_of(&fx.ssh_calls()[0]), want);
}

#[tokio::test]
async fn ssh_interactive_without_a_command_runs_a_bare_login_shell() {
    let fx = Fx::new().await;
    let (_paths, t) = target();
    let status = t.interactive(None).await.unwrap();
    assert!(status.success());
    assert_eq!(argv_of(&fx.ssh_calls()[0]), t.base_args());
}

#[tokio::test]
async fn ssh_interactive_without_an_ssh_binary_says_it_could_not_spawn() {
    let fx = Fx::new().await;
    fx.empty_path();
    let (_paths, t) = target();
    let err = format!("{:#}", t.interactive(None).await.unwrap_err());
    assert!(err.contains("failed to spawn ssh"), "{err}");
}

// ─── qga.rs ──────────────────────────────────────────────────────────

enum Reply {
    Line(String),
    Close,
    Silent,
}

type Requests = Arc<Mutex<Vec<Value>>>;

/// A qga socket that answers every request through `handler`.
fn fake_qga(path: &Path, handler: impl Fn(&Value) -> Reply + Send + Sync + 'static) -> Requests {
    let listener = UnixListener::bind(path).unwrap();
    let seen: Requests = Arc::default();
    let seen_out = seen.clone();
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let seen = seen.clone();
            let handler = handler.clone();
            tokio::spawn(async move {
                let (rh, mut wh) = stream.into_split();
                let mut lines = BufReader::new(rh).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let req: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
                    seen.lock().unwrap().push(req.clone());
                    match handler(&req) {
                        Reply::Line(l) => {
                            wh.write_all(format!("{l}\n").as_bytes()).await.unwrap();
                        }
                        Reply::Close => return,
                        Reply::Silent => {}
                    }
                }
            });
        }
    });
    seen_out
}

fn echo_sync(req: &Value) -> Reply {
    Reply::Line(json!({"return": req["arguments"]["id"]}).to_string())
}

async fn qga_client(path: &Path) -> QgaClient {
    QgaClient::connect(&Endpoint::Unix(path.to_path_buf()))
        .await
        .unwrap()
}

#[tokio::test]
async fn qga_info_sends_a_bare_execute_and_returns_the_return_value() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("qga.sock");
    let seen = fake_qga(&sock, |_| {
        Reply::Line(json!({"return": {"version": "9.0"}}).to_string())
    });
    let mut c = qga_client(&sock).await;
    assert_eq!(c.info().await.unwrap(), json!({"version": "9.0"}));
    assert_eq!(
        *seen.lock().unwrap(),
        vec![json!({"execute": "guest-info"})]
    );
}

#[tokio::test]
async fn qga_execute_sends_arguments_and_a_missing_return_is_null() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("qga.sock");
    let seen = fake_qga(&sock, |_| Reply::Line("{}".into()));
    let mut c = qga_client(&sock).await;
    let got = c
        .execute("guest-exec", Some(json!({"path": "/bin/true"})))
        .await
        .unwrap();
    assert_eq!(got, Value::Null);
    assert_eq!(
        *seen.lock().unwrap(),
        vec![json!({"execute": "guest-exec", "arguments": {"path": "/bin/true"}})]
    );
}

#[tokio::test]
async fn qga_error_response_is_reported_with_the_command_name() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("qga.sock");
    fake_qga(&sock, |_| {
        Reply::Line(json!({"error": {"class": "CommandNotFound"}}).to_string())
    });
    let mut c = qga_client(&sock).await;
    let err = c.execute("guest-nope", None).await.unwrap_err().to_string();
    assert_eq!(
        err,
        r#"qga error from `guest-nope`: {"class":"CommandNotFound"}"#
    );
}

#[tokio::test]
async fn qga_connection_closed_mid_command_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("qga.sock");
    fake_qga(&sock, |_| Reply::Close);
    let mut c = qga_client(&sock).await;
    let err = c.execute("guest-sync", None).await.unwrap_err().to_string();
    assert_eq!(err, "qga connection closed during `guest-sync`");
}

#[tokio::test]
async fn qga_malformed_response_quotes_the_offending_line() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("qga.sock");
    fake_qga(&sock, |_| Reply::Line("not json".into()));
    let mut c = qga_client(&sock).await;
    let err = c.execute("guest-sync", None).await.unwrap_err().to_string();
    assert!(
        err.contains(r#"malformed qga response: "not json\n""#),
        "{err}"
    );
}

#[tokio::test]
async fn qga_silent_guest_times_out_with_the_command_name() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("qga.sock");
    fake_qga(&sock, |_| Reply::Silent);
    let mut c = qga_client(&sock).await;
    let err = c
        .execute_with_timeout("guest-sync", None, Duration::from_millis(200))
        .await
        .unwrap_err()
        .to_string();
    assert_eq!(err, "qga timeout on `guest-sync`");
}

#[tokio::test]
async fn qga_ping_succeeds_when_the_guest_echoes_the_random_token() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("qga.sock");
    let seen = fake_qga(&sock, echo_sync);
    let mut c = qga_client(&sock).await;
    c.ping().await.unwrap();
    let req = seen.lock().unwrap()[0].clone();
    assert_eq!(req["execute"], "guest-sync");
    assert!(req["arguments"]["id"].is_u64(), "{req}");
}

#[tokio::test]
async fn qga_ping_rejects_an_echo_of_the_wrong_token() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("qga.sock");
    let seen = fake_qga(&sock, |req| {
        let id = req["arguments"]["id"].as_u64().unwrap();
        Reply::Line(json!({"return": id + 1}).to_string())
    });
    let mut c = qga_client(&sock).await;
    let err = c.ping().await.unwrap_err().to_string();
    let id = seen.lock().unwrap()[0]["arguments"]["id"].as_u64().unwrap();
    assert_eq!(err, format!("guest-sync echoed {}, expected {id}", id + 1));
}

#[tokio::test]
async fn qga_connect_to_a_missing_socket_names_the_endpoint() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("absent.sock");
    let err = match QgaClient::connect(&Endpoint::Unix(sock.clone())).await {
        Ok(_) => panic!("connect must fail"),
        Err(e) => format!("{e:#}"),
    };
    assert!(
        err.contains(&format!("connect to qga {}", sock.display())),
        "{err}"
    );
}

// ─── boot_sync.rs ────────────────────────────────────────────────────

/// A TCP server that sends `banner` `delay` after each accept and holds the
/// connection open. Returns the port.
async fn banner_server(banner: &'static [u8], delay: Duration) -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let _ = s.write_all(banner).await;
                let mut sink = [0u8; 64];
                while s.read(&mut sink).await.map(|n| n > 0).unwrap_or(false) {}
            });
        }
    });
    port
}

#[tokio::test]
async fn boot_ssh_banner_alone_is_enough_and_reports_ssh() {
    let dir = tempfile::tempdir().unwrap();
    let port = banner_server(b"SSH-2.0-fake\r\n", Duration::ZERO).await;
    let qga = Endpoint::Unix(dir.path().join("missing.sock"));
    let winner = boot_sync::wait_for_guest_ready(&qga, port, Some(Duration::from_secs(10)))
        .await
        .unwrap();
    assert_eq!(winner, "ssh");
}

#[tokio::test]
async fn boot_qga_first_still_waits_for_the_ssh_banner_and_reports_qga() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("qga.sock");
    fake_qga(&sock, echo_sync);
    // The banner lags qga, so qga wins the race but ssh is confirmed after.
    let port = banner_server(b"SSH-2.0-fake\r\n", Duration::from_millis(700)).await;
    let winner =
        boot_sync::wait_for_guest_ready(&Endpoint::Unix(sock), port, Some(Duration::from_secs(10)))
            .await
            .unwrap();
    assert_eq!(winner, "qga");
}

#[tokio::test]
async fn boot_qga_up_but_sshd_never_ready_names_the_kex_stall() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("qga.sock");
    fake_qga(&sock, echo_sync);
    let port = free_port();
    let err =
        boot_sync::wait_for_guest_ready(&Endpoint::Unix(sock), port, Some(Duration::from_secs(1)))
            .await
            .unwrap_err();
    let text = format!("{err:#}");
    assert!(
        text.contains("qga came up but sshd never advanced past kex-init"),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "sshd on 127.0.0.1:{port} never sent its identification banner (waited 1s)"
        )),
        "{text}"
    );
}

#[tokio::test]
async fn boot_neither_signal_times_out_naming_the_wait() {
    let dir = tempfile::tempdir().unwrap();
    let err = boot_sync::wait_for_guest_ready(
        &Endpoint::Unix(dir.path().join("never.sock")),
        free_port(),
        Some(Duration::from_secs(1)),
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(err.contains("(waited 1s)"), "{err}");
    assert!(
        err.contains("never appeared") || err.contains("never sent its identification banner"),
        "{err}"
    );
}

#[tokio::test]
async fn boot_a_wrong_banner_is_not_ready() {
    let dir = tempfile::tempdir().unwrap();
    let port = banner_server(b"HTTP/1.1 200", Duration::ZERO).await;
    let err = boot_sync::wait_for_guest_ready(
        &Endpoint::Unix(dir.path().join("never.sock")),
        port,
        Some(Duration::from_secs(1)),
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(err.contains("(waited 1s)"), "{err}");
}

#[tokio::test]
async fn boot_a_present_but_unresponsive_qga_socket_times_out() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("qga.sock");
    fake_qga(&sock, |_| Reply::Silent);
    let err = boot_sync::wait_for_guest_ready(
        &Endpoint::Unix(sock),
        free_port(),
        Some(Duration::from_secs(1)),
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(err.contains("(waited 1s)"), "{err}");
    assert!(
        err.contains("guest-sync never responded")
            || err.contains("never sent its identification banner"),
        "{err}"
    );
}

#[tokio::test]
async fn boot_last_error_probe_is_ok_when_the_guest_answers() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("qga.sock");
    fake_qga(&sock, echo_sync);
    boot_sync::last_boot_error(&Endpoint::Unix(sock))
        .await
        .unwrap();
}

#[tokio::test]
async fn boot_last_error_probe_names_connect_and_ping_failures() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("none.sock");
    let err = boot_sync::last_boot_error(&Endpoint::Unix(missing))
        .await
        .unwrap_err()
        .to_string();
    assert_eq!(err, "qga connect");

    let sock = dir.path().join("qga.sock");
    fake_qga(&sock, |_| Reply::Close);
    let err = boot_sync::last_boot_error(&Endpoint::Unix(sock))
        .await
        .unwrap_err()
        .to_string();
    assert_eq!(err, "qga ping");
}

// ─── tpm.rs ──────────────────────────────────────────────────────────

#[tokio::test]
async fn tpm_swtpm_is_available_only_when_version_exits_zero() {
    let fx = Fx::new().await;
    assert!(tpm::swtpm_available());
    fx.set("FAKE_SWTPM_VERSION_EXIT", "1");
    assert!(!tpm::swtpm_available());
    fx.empty_path();
    assert!(!tpm::swtpm_available());
}

#[test]
fn tpm_qemu_args_pick_the_device_per_architecture() {
    let paths = VmPaths::at("/state");
    let sock = paths.tpm_socket().display().to_string();
    let args = |dev: &str| {
        vec![
            "-chardev".to_string(),
            format!("socket,id=chrtpm,path={sock}"),
            "-tpmdev".into(),
            "emulator,id=tpm0,chardev=chrtpm".into(),
            "-device".into(),
            dev.into(),
        ]
    };
    assert_eq!(
        tpm::qemu_tpm_args(&paths, "x86_64"),
        args("tpm-tis,tpmdev=tpm0")
    );
    assert_eq!(
        tpm::qemu_tpm_args(&paths, "arm64"),
        args("tpm-tis-device,tpmdev=tpm0")
    );
    assert_eq!(
        tpm::qemu_tpm_args(&paths, "aarch64"),
        args("tpm-tis-device,tpmdev=tpm0")
    );
}

#[tokio::test]
async fn tpm_spawn_swtpm_starts_a_daemon_on_the_state_dir_socket_after_killing_the_old_one() {
    let fx = Fx::new().await;
    let paths = VmPaths::at(fx.dir.path().join("state"));
    std::fs::create_dir_all(paths.tpm_dir()).unwrap();
    std::fs::write(paths.tpm_socket(), b"stale").unwrap();
    tpm::spawn_swtpm(&paths).unwrap();

    let dir = paths.tpm_dir();
    assert_eq!(
        fx.swtpm_calls(),
        vec![json!([
            "socket",
            "--tpmstate",
            format!("dir={}", dir.display()),
            "--ctrl",
            format!("type=unixio,path={}", paths.tpm_socket().display()),
            "--log",
            format!("file={},level=1", dir.join("swtpm.log").display()),
            "--tpm2",
            "--daemon"
        ])]
    );
    assert_eq!(
        fx.pkill_calls(),
        vec![json!(["-f", format!("swtpm socket.*{}", dir.display())])]
    );
    use std::os::unix::fs::FileTypeExt;
    assert!(
        std::fs::metadata(paths.tpm_socket())
            .unwrap()
            .file_type()
            .is_socket(),
        "the stale regular file must have been replaced by the control socket"
    );
}

#[tokio::test]
async fn tpm_spawn_swtpm_reports_a_nonzero_exit() {
    let fx = Fx::new().await;
    fx.set("FAKE_SWTPM_MODE", "fail");
    let paths = VmPaths::at(fx.dir.path().join("state"));
    let err = tpm::spawn_swtpm(&paths).unwrap_err().to_string();
    assert_eq!(err, "swtpm exited with Some(3)");
}

#[tokio::test]
async fn tpm_spawn_swtpm_without_the_binary_says_spawn_swtpm() {
    let fx = Fx::new().await;
    let paths = VmPaths::at(fx.dir.path().join("state"));
    fx.empty_path();
    let err = format!("{:#}", tpm::spawn_swtpm(&paths).unwrap_err());
    assert!(err.starts_with("spawn swtpm"), "{err}");
}

#[tokio::test]
async fn tpm_spawn_swtpm_cannot_create_a_state_dir_under_a_file() {
    let fx = Fx::new().await;
    let blocker = fx.dir.path().join("blocker");
    std::fs::write(&blocker, b"file").unwrap();
    let paths = VmPaths::at(&blocker);
    let err = format!("{:#}", tpm::spawn_swtpm(&paths).unwrap_err());
    assert!(
        err.contains(&format!(
            "create tpm state dir {}",
            paths.tpm_dir().display()
        )),
        "{err}"
    );
}

#[tokio::test]
async fn tpm_spawn_swtpm_gives_up_when_the_control_socket_never_appears() {
    let fx = Fx::new().await;
    fx.set("FAKE_SWTPM_MODE", "nosock");
    let paths = VmPaths::at(fx.dir.path().join("state"));
    let err = tpm::spawn_swtpm(&paths).unwrap_err().to_string();
    assert_eq!(
        err,
        format!(
            "swtpm control socket {} never appeared",
            paths.tpm_socket().display()
        )
    );
}

#[tokio::test]
async fn tpm_stop_swtpm_matches_on_this_vms_state_dir_only() {
    let fx = Fx::new().await;
    let paths = VmPaths::at("/vm/state");
    tpm::stop_swtpm(&paths);
    assert_eq!(
        fx.pkill_calls(),
        vec![json!(["-f", "swtpm socket.*/vm/state/tpm"])]
    );
}

// ─── supervisor.rs ───────────────────────────────────────────────────

/// A QMP server that records commands and models stop/cont.
#[derive(Clone)]
struct FakeQmp {
    log: Arc<Mutex<Vec<String>>>,
    running: Arc<AtomicBool>,
    fail_stop: Arc<AtomicBool>,
    fail_cont: Arc<AtomicBool>,
}

impl FakeQmp {
    fn start(path: &Path) -> FakeQmp {
        let q = FakeQmp {
            log: Arc::default(),
            running: Arc::new(AtomicBool::new(true)),
            fail_stop: Arc::default(),
            fail_cont: Arc::default(),
        };
        let listener = UnixListener::bind(path).unwrap();
        let q2 = q.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(q2.clone().serve(stream));
            }
        });
        q
    }

    async fn serve(self, stream: UnixStream) {
        let (rh, mut wh) = stream.into_split();
        let mut lines = BufReader::new(rh).lines();
        wh.write_all(b"{\"QMP\":{\"version\":{},\"capabilities\":[]}}\n")
            .await
            .unwrap();
        while let Ok(Some(line)) = lines.next_line().await {
            let req: Value = serde_json::from_str(&line).unwrap();
            let cmd = req["execute"].as_str().unwrap().to_string();
            if cmd != "qmp_capabilities" {
                self.log.lock().unwrap().push(cmd.clone());
            }
            let err = json!({"error": {"class": "GenericError", "desc": "refused"}});
            let reply = match cmd.as_str() {
                "stop" if self.fail_stop.load(Ordering::Relaxed) => err,
                "cont" if self.fail_cont.load(Ordering::Relaxed) => err,
                "stop" => {
                    self.running.store(false, Ordering::Relaxed);
                    json!({"return": {}})
                }
                "cont" => {
                    self.running.store(true, Ordering::Relaxed);
                    json!({"return": {}})
                }
                "query-status" => {
                    let running = self.running.load(Ordering::Relaxed);
                    json!({"return": {"status": if running {"running"} else {"paused"}, "running": running}})
                }
                _ => json!({"return": {}}),
            };
            wh.write_all(format!("{reply}\n").as_bytes()).await.unwrap();
        }
    }

    fn commands(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }

    fn has(&self, cmd: &str) -> bool {
        self.commands().iter().any(|c| c == cmd)
    }
}

/// A TCP echo server; its port stands in for QEMU's internal hostfwd.
async fn echo_server() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let (mut r, mut w) = s.into_split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    port
}

fn run_args(dir: &Path, internal_port: u16, idle: u64) -> RunArgs {
    let ports = [free_port(), free_port()];
    RunArgs {
        user_port: ports[0],
        internal_port,
        qmp_socket: dir.join("qmp.sock"),
        idle_after_secs: idle,
        pid_file: dir.join("supervisor.pid"),
        docker_socket: dir.join("docker.sock"),
        docker_socket_internal: dir.join("docker.sock.internal"),
        infra_port: ports[1],
        docker_socket_stream: dir.join("docker-stream.sock"),
        ssh_key: dir.join("ssh-key"),
        known_hosts: dir.join("known_hosts"),
    }
}

struct Sup {
    _dir: tempfile::TempDir,
    qmp: FakeQmp,
    args: RunArgs,
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
}

impl Drop for Sup {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn sup(idle: u64) -> Sup {
    let dir = tempfile::tempdir().unwrap();
    let qmp = FakeQmp::start(&dir.path().join("qmp.sock"));
    let internal = echo_server().await;
    // About one run in forty found its freshly probed port already taken by a
    // listener nobody in this process owns (not reproduced in isolation); a
    // fresh pair of ports is the remedy, and any other early exit is a failure.
    for attempt in 1..=5 {
        let args = run_args(dir.path(), internal, idle);
        let mut task = tokio::spawn(supervisor::run(args.clone()));
        let end = Instant::now() + Duration::from_secs(10);
        while !args.docker_socket_stream.exists() {
            if task.is_finished() {
                let res = (&mut task).await;
                let busy = format!("{res:?}").contains("Address already in use");
                assert!(
                    busy && attempt < 5,
                    "the supervisor stopped before binding: {res:?}"
                );
                break;
            }
            assert!(Instant::now() < end, "timed out waiting for the listeners");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        if args.docker_socket_stream.exists() && !task.is_finished() {
            return Sup {
                _dir: dir,
                qmp,
                args,
                task,
            };
        }
    }
    unreachable!("the last attempt either returns or fails the assertion")
}

async fn echo_tcp(port: u16, msg: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(msg).await.unwrap();
    let mut buf = vec![0u8; msg.len()];
    tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut buf))
        .await
        .expect("echo timed out")
        .unwrap();
    buf
}

async fn echo_unix(path: &Path, msg: &[u8]) -> Vec<u8> {
    let mut s = UnixStream::connect(path).await.unwrap();
    s.write_all(msg).await.unwrap();
    let mut buf = vec![0u8; msg.len()];
    tokio::time::timeout(Duration::from_secs(15), s.read_exact(&mut buf))
        .await
        .expect("echo timed out")
        .unwrap();
    buf
}

/// True when the peer closes the unix connection without sending anything.
async fn closes_without_data(path: &Path) -> bool {
    let mut s = UnixStream::connect(path).await.unwrap();
    let mut buf = [0u8; 8];
    matches!(
        tokio::time::timeout(Duration::from_secs(15), s.read(&mut buf)).await,
        Ok(Ok(0)) | Ok(Err(_))
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn supervisor_proxies_both_tcp_lanes_to_the_internal_port_and_writes_its_pid() {
    let s = sup(0).await;
    assert_eq!(echo_tcp(s.args.user_port, b"user-lane").await, b"user-lane");
    assert_eq!(
        echo_tcp(s.args.infra_port, b"infra-lane").await,
        b"infra-lane"
    );
    let pid = std::fs::read_to_string(&s.args.pid_file).unwrap();
    assert_eq!(pid, std::process::id().to_string());
    assert!(
        s.qmp.commands().is_empty(),
        "a running VM must not be sent QMP commands: {:?}",
        s.qmp.commands()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn supervisor_pauses_an_idle_vm_and_only_user_traffic_wakes_it() {
    let s = sup(1).await;
    wait_until("QMP stop", 10, || s.qmp.has("stop")).await;
    assert!(!s.qmp.running.load(Ordering::Relaxed));

    // The infrastructure lane proxies without waking the VM.
    assert_eq!(echo_tcp(s.args.infra_port, b"infra").await, b"infra");
    assert!(!s.qmp.has("cont"), "infra traffic woke the VM");

    // A user connection sends `cont` before the proxied bytes flow.
    assert_eq!(echo_tcp(s.args.user_port, b"user").await, b"user");
    assert!(s.qmp.has("cont"));
    assert!(s.qmp.running.load(Ordering::Relaxed));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn supervisor_keeps_proxying_when_the_wake_is_refused() {
    let s = sup(1).await;
    wait_until("QMP stop", 10, || s.qmp.has("stop")).await;
    s.qmp.fail_cont.store(true, Ordering::Relaxed);
    assert_eq!(
        echo_tcp(s.args.user_port, b"still-served").await,
        b"still-served"
    );
    assert!(s.qmp.has("cont"));
    assert!(!s.qmp.running.load(Ordering::Relaxed));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn supervisor_stays_awake_and_serves_when_the_pause_is_refused() {
    let s = sup(1).await;
    s.qmp.fail_stop.store(true, Ordering::Relaxed);
    wait_until("a refused QMP stop", 10, || s.qmp.has("stop")).await;
    assert!(s.qmp.running.load(Ordering::Relaxed));
    assert_eq!(echo_tcp(s.args.user_port, b"awake").await, b"awake");
    assert!(!s.qmp.has("cont"), "a VM that never paused needs no cont");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn supervisor_survives_a_client_that_resets_the_connection() {
    let s = sup(0).await;
    let stream = TcpStream::connect(("127.0.0.1", s.args.user_port))
        .await
        .unwrap();
    let std_stream = stream.into_std().unwrap();
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    use std::os::fd::AsRawFd;
    // SAFETY: setsockopt on a socket fd this test owns, with a correctly
    // sized `linger`; closing with linger 0 sends RST.
    let rc = unsafe {
        libc::setsockopt(
            std_stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            &linger as *const libc::linger as *const libc::c_void,
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        )
    };
    assert_eq!(rc, 0);
    drop(std_stream);
    assert_eq!(echo_tcp(s.args.user_port, b"next").await, b"next");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn supervisor_docker_lane_raises_one_ssh_tunnel_and_reuses_it() {
    let fx = Fx::new().await;
    let s = sup(0).await;

    assert_eq!(echo_unix(&s.args.docker_socket, b"first").await, b"first");
    let calls = fx.tunnel_calls();
    assert_eq!(calls.len(), 1);
    let argv = argv_of(&calls[0]);
    let a = &s.args;
    let pos = |flag: &str| argv.iter().position(|x| x == flag).unwrap();
    assert_eq!(argv[pos("-i") + 1], a.ssh_key.display().to_string());
    assert_eq!(argv[pos("-p") + 1], a.internal_port.to_string());
    assert_eq!(
        argv[pos("-L") + 1],
        format!("{}:/run/docker.sock", a.docker_socket_internal.display())
    );
    assert!(argv.contains(&format!("UserKnownHostsFile={}", a.known_hosts.display())));
    assert_eq!(argv.last().unwrap(), "root@127.0.0.1");

    // A second client, on the stream lane, rides the same tunnel.
    assert_eq!(
        echo_unix(&a.docker_socket_stream, b"second").await,
        b"second"
    );
    assert_eq!(fx.tunnel_calls().len(), 1);

    // A tunnel whose local socket vanished is replaced, not reused.
    std::fs::remove_file(&a.docker_socket_internal).unwrap();
    assert_eq!(echo_unix(&a.docker_socket, b"third").await, b"third");
    assert_eq!(fx.tunnel_calls().len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn supervisor_pause_tears_the_tunnel_down_and_a_docker_call_wakes_it_again() {
    let fx = Fx::new().await;
    let s = sup(1).await;
    assert_eq!(echo_unix(&s.args.docker_socket, b"up").await, b"up");
    assert!(s.args.docker_socket_internal.exists());

    wait_until("QMP stop", 10, || s.qmp.has("stop")).await;
    assert!(
        !s.args.docker_socket_internal.exists(),
        "pausing must remove the tunnel's local socket"
    );

    assert_eq!(echo_unix(&s.args.docker_socket, b"again").await, b"again");
    assert!(s.qmp.has("cont"));
    assert_eq!(fx.tunnel_calls().len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn supervisor_infra_docker_lane_fails_fast_then_brings_the_tunnel_up_for_the_retry() {
    let fx = Fx::new().await;
    let s = sup(0).await;
    assert!(closes_without_data(&s.args.docker_socket_stream).await);
    wait_until("the background tunnel", 10, || {
        s.args.docker_socket_internal.exists()
    })
    .await;
    assert_eq!(fx.tunnel_calls().len(), 1);
    assert_eq!(
        echo_unix(&s.args.docker_socket_stream, b"retry").await,
        b"retry"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn supervisor_infra_docker_lane_never_wakes_a_paused_vm_or_raises_a_tunnel() {
    let fx = Fx::new().await;
    let s = sup(1).await;
    wait_until("QMP stop", 10, || s.qmp.has("stop")).await;
    assert!(closes_without_data(&s.args.docker_socket_stream).await);
    assert!(s.qmp.has("query-status"));
    assert!(!s.qmp.has("cont"));
    assert!(fx.tunnel_calls().is_empty());
    assert!(!s.qmp.running.load(Ordering::Relaxed));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn supervisor_notices_a_vm_resumed_by_someone_else_and_serves_the_infra_lane() {
    let fx = Fx::new().await;
    let s = sup(1).await;
    wait_until("QMP stop", 10, || s.qmp.has("stop")).await;
    // The desktop resumes the VM with its own QMP cont.
    s.qmp.running.store(true, Ordering::Relaxed);
    assert!(closes_without_data(&s.args.docker_socket_stream).await);
    wait_until("the infra lane's tunnel", 10, || {
        !fx.tunnel_calls().is_empty()
    })
    .await;
    assert!(
        !s.qmp.has("cont"),
        "the supervisor must not resume it again"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn supervisor_gives_up_on_a_tunnel_that_never_materializes() {
    let fx = Fx::new().await;
    fx.set("FAKE_SSH_TUNNEL", "hang");
    let s = sup(0).await;
    let started = Instant::now();
    assert!(closes_without_data(&s.args.docker_socket).await);
    assert!(
        started.elapsed() >= Duration::from_secs(7),
        "the tunnel wait is 8s, gave up after {:?}",
        started.elapsed()
    );
    assert_eq!(fx.tunnel_calls().len(), 1);
    assert!(!s.args.docker_socket_internal.exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn supervisor_run_fails_when_it_cannot_write_its_pid_file() {
    let dir = tempfile::tempdir().unwrap();
    let mut args = run_args(dir.path(), free_port(), 0);
    args.pid_file = dir.path().join("no-such-dir").join("supervisor.pid");
    let err = format!("{:#}", supervisor::run(args.clone()).await.unwrap_err());
    assert!(
        err.contains(&format!("writing {}", args.pid_file.display())),
        "{err}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn supervisor_run_fails_when_the_user_port_is_taken() {
    let dir = tempfile::tempdir().unwrap();
    let taken = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let mut args = run_args(dir.path(), free_port(), 0);
    args.user_port = taken.local_addr().unwrap().port();
    let err = format!("{:#}", supervisor::run(args.clone()).await.unwrap_err());
    assert!(
        err.contains(&format!("binding 127.0.0.1:{}", args.user_port)),
        "{err}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn supervisor_run_fails_when_the_infra_port_is_taken() {
    let dir = tempfile::tempdir().unwrap();
    let taken = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let mut args = run_args(dir.path(), free_port(), 0);
    args.infra_port = taken.local_addr().unwrap().port();
    let err = format!("{:#}", supervisor::run(args.clone()).await.unwrap_err());
    assert!(
        err.contains(&format!("binding 127.0.0.1:{}", args.infra_port)),
        "{err}"
    );
    assert!(
        !args.pid_file.exists(),
        "published readiness after a failed bind"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn supervisor_run_fails_when_a_docker_socket_cannot_be_bound() {
    let dir = tempfile::tempdir().unwrap();
    let mut args = run_args(dir.path(), free_port(), 0);
    args.docker_socket = dir.path().join("missing").join("docker.sock");
    let err = format!("{:#}", supervisor::run(args.clone()).await.unwrap_err());
    assert!(
        err.contains(&format!("binding {}", args.docker_socket.display())),
        "{err}"
    );

    let mut args = run_args(dir.path(), free_port(), 0);
    args.docker_socket_stream = dir.path().join("missing").join("stream.sock");
    let err = format!("{:#}", supervisor::run(args.clone()).await.unwrap_err());
    assert!(
        err.contains(&format!("binding {}", args.docker_socket_stream.display())),
        "{err}"
    );
    assert!(
        !args.pid_file.exists(),
        "published readiness after a failed bind"
    );
}

// ─── supervisor as the real `avocado vm supervise` process ───────────

async fn spawn_supervise_binary(s: &Sup) -> std::process::Child {
    let a = &s.args;
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_avocado"));
    cmd.args(["vm", "supervise"])
        .args(["--user-port", &a.user_port.to_string()])
        .args(["--internal-port", &a.internal_port.to_string()])
        .args(["--infra-port", &a.infra_port.to_string()])
        .args(["--qmp-socket", &a.qmp_socket.to_string_lossy()])
        .args(["--idle-after-secs", &a.idle_after_secs.to_string()])
        .args(["--pid-file", &a.pid_file.to_string_lossy()])
        .args(["--docker-socket", &a.docker_socket.to_string_lossy()])
        .args([
            "--docker-socket-internal",
            &a.docker_socket_internal.to_string_lossy(),
        ])
        .args([
            "--docker-socket-stream",
            &a.docker_socket_stream.to_string_lossy(),
        ])
        .args(["--ssh-key", &a.ssh_key.to_string_lossy()])
        .args(["--known-hosts", &a.known_hosts.to_string_lossy()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd.spawn().unwrap()
}

async fn exit_code_within(child: &mut std::process::Child, secs: u64) -> Option<i32> {
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        if let Some(status) = child.try_wait().unwrap() {
            return status.code();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    None
}

/// A `Sup`-shaped fixture whose supervisor is NOT run in-process.
async fn sup_for_binary(idle: u64) -> Sup {
    let dir = tempfile::tempdir().unwrap();
    let qmp = FakeQmp::start(&dir.path().join("qmp.sock"));
    let internal = echo_server().await;
    let args = run_args(dir.path(), internal, idle);
    let task = tokio::spawn(async { Ok(()) });
    Sup {
        _dir: dir,
        qmp,
        args,
        task,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn supervise_binary_on_sigterm_resumes_a_paused_vm_and_exits_zero() {
    let s = sup_for_binary(1).await;
    let mut child = spawn_supervise_binary(&s).await;
    wait_until("QMP stop from the supervisor process", 15, || {
        s.qmp.has("stop")
    })
    .await;
    assert_eq!(
        std::fs::read_to_string(&s.args.pid_file).unwrap(),
        child.id().to_string()
    );
    // SAFETY: signalling a child this test spawned.
    unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
    assert_eq!(exit_code_within(&mut child, 15).await, Some(0));
    assert_eq!(s.qmp.commands().last().unwrap(), "cont");
    assert!(s.qmp.running.load(Ordering::Relaxed));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn supervise_binary_on_sigint_exits_zero_without_touching_a_running_vm() {
    let s = sup_for_binary(0).await;
    let mut child = spawn_supervise_binary(&s).await;
    let stream = s.args.docker_socket_stream.clone();
    wait_until("the supervisor's listeners", 15, || stream.exists()).await;
    // SAFETY: signalling a child this test spawned.
    unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGINT) };
    assert_eq!(exit_code_within(&mut child, 15).await, Some(0));
    assert!(s.qmp.commands().is_empty(), "{:?}", s.qmp.commands());
}

// ─── lifecycle.rs through the real binary ────────────────────────────

fn sha_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// btrfs superblock bytes: the fsid sits 0x10020 into the image.
fn var_image_with_fsid(fsid: [u8; 16]) -> Vec<u8> {
    let mut v = vec![0u8; 0x10020 + 16 + 8];
    v[0x10020..0x10020 + 16].copy_from_slice(&fsid);
    v
}

const FSID: [u8; 16] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
];
const FSID_TEXT: &str = "01234567-89ab-cdef-fedc-ba9876543210";

struct Vm {
    dir: tempfile::TempDir,
    home: PathBuf,
    bin: PathBuf,
    src: PathBuf,
    ws: PathBuf,
    var_sha: String,
    path_extra: String,
    env: Vec<(String, String)>,
    rules: Vec<Value>,
}

impl Drop for Vm {
    fn drop(&mut self) {
        let root = self.home.join(".avocado").join("vm");
        for name in ["qemu.pid", "supervisor.pid", "forwarder.pid"] {
            if let Ok(raw) = std::fs::read_to_string(root.join(name)) {
                if let Ok(pid) = raw.trim().parse::<i32>() {
                    // Only a process whose command line names this test's
                    // tempdir: a pidfile may hold the test's own pid or a
                    // recycled one.
                    let ours = std::fs::read(format!("/proc/{pid}/cmdline"))
                        .map(|c| {
                            String::from_utf8_lossy(&c)
                                .contains(&*self.dir.path().to_string_lossy())
                        })
                        .unwrap_or(false);
                    if ours {
                        // SAFETY: killing a leftover fake started by this test.
                        unsafe { libc::kill(pid, libc::SIGKILL) };
                    }
                }
            }
        }
    }
}

impl Vm {
    fn new() -> Vm {
        Vm::with_var(b"seed-var-image".to_vec())
    }

    fn with_var(var: Vec<u8>) -> Vm {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let bin = dir.path().join("bin");
        let src = dir.path().join("src");
        let ws = dir.path().join("ws");
        for d in [&home, &bin, &src, &ws, &dir.path().join("tmp")] {
            std::fs::create_dir_all(d).unwrap();
        }
        install(&bin, "ssh", FAKE_SSH);
        install(&bin, "qemu-system-x86_64", FAKE_QEMU);
        install(&bin, "swtpm", FAKE_SWTPM);
        install(&bin, "pkill", FAKE_PKILL);

        let files: [(&str, &str, &[u8], &str); 4] = [
            ("kernel", "bzImage", b"kernel-bytes", "kernel"),
            ("initramfs", "initramfs.cpio", b"initramfs-bytes", "cpio"),
            ("rootfs", "rootfs.erofs", b"rootfs-bytes", "erofs-lz4"),
            ("var", "var.btrfs", &var, "btrfs"),
        ];
        let mut artifacts = serde_json::Map::new();
        for (role, file, bytes, kind) in files {
            std::fs::write(src.join(file), bytes).unwrap();
            let mut art = json!({"file": file, "sha256": sha_hex(bytes), "type": kind});
            if role == "var" {
                art["update_policy"] = json!("seed_only");
            }
            artifacts.insert(role.into(), art);
        }
        let manifest = json!({
            "format": "avocado-direct",
            "format_version": 1,
            "version": "1.2.3",
            "platform": "avocado-qemux86-64",
            "architecture": "x86_64",
            "artifacts": artifacts,
            "cmdline_default": "console=ttyS0 quiet",
        });
        std::fs::write(src.join("manifest.json"), manifest.to_string()).unwrap();

        let mut vm = Vm {
            dir,
            home,
            bin,
            src,
            ws,
            var_sha: sha_hex(&var),
            path_extra: String::new(),
            env: vec![("AVOCADO_VM_IDLE_HIBERNATE_SECS".into(), "3600".into())],
            rules: Vec::new(),
        };
        vm.rule("mountpoint -q", 0, "MISSING\n", "");
        vm.rule("avocado-vm-agent/api.sock", 0, "{\"ok\":true}", "");
        vm
    }

    /// Add a fake-ssh rule. Rules added later win over earlier ones.
    fn rule(&mut self, needle: &str, code: i32, out: &str, err: &str) {
        self.rules.insert(0, json!([needle, code, out, err]));
    }

    fn set_env(&mut self, key: &str, value: &str) {
        self.env.retain(|(k, _)| k != key);
        self.env.push((key.into(), value.into()));
    }

    fn state(&self) -> PathBuf {
        self.home.join(".avocado").join("vm")
    }

    fn log(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut path = self.bin.to_string_lossy().into_owned();
        path.push_str(&self.path_extra);
        let mut c = Command::new(env!("CARGO_BIN_EXE_avocado"));
        c.env_clear()
            .env("HOME", &self.home)
            .env("PATH", path)
            .env("TMPDIR", self.dir.path().join("tmp"))
            .env("FAKE_QEMU_LOG", self.log("qemu.log"))
            .env("FAKE_SSH_LOG", self.log("ssh.log"))
            .env("FAKE_SWTPM_LOG", self.log("swtpm.log"))
            .env("FAKE_PKILL_LOG", self.log("pkill.log"))
            .env(
                "FAKE_SSH_RULES",
                Value::Array(self.rules.clone()).to_string(),
            )
            .envs(self.env.iter().map(|(k, v)| (k, v)))
            // Keep the coverage runtime writing profiles from the spawned
            // binary and from the supervisor it re-executes.
            .envs(std::env::vars().filter(|(k, _)| k.starts_with("LLVM_") || k == "RUST_MIN_STACK"))
            .args(args)
            .current_dir(self.dir.path())
            .stdin(Stdio::null());
        c
    }

    fn run(&self, args: &[&str]) -> Output {
        self.cmd(args).output().unwrap()
    }

    fn start(&self, extra: &[&str]) -> Output {
        let src = self.src.to_string_lossy().into_owned();
        let ws = self.ws.to_string_lossy().into_owned();
        let mut args = vec!["vm", "start", "--vm-source", &src];
        if !extra.contains(&"--workspace") {
            args.extend(["--workspace", &ws]);
        }
        if !extra.contains(&"--var-size") {
            args.extend(["--var-size", "8M"]);
        }
        // `vm start` draws its ports with bind-to-0 and only binds them
        // a moment later (QEMU, then the supervisor), so concurrent starts
        // can be handed the same port and one of them never boots. One start
        // at a time keeps that window to a single VM.
        static START_LOCK: Mutex<()> = Mutex::new(());
        let _one_at_a_time = START_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        args.extend_from_slice(extra);
        self.run(&args)
    }

    fn start_ok(&self, extra: &[&str]) -> Output {
        let out = self.start(extra);
        assert!(out.status.success(), "vm start failed:\n{}", text(&out));
        out
    }

    fn qemu_records(&self) -> Vec<Value> {
        jsonl(&self.log("qemu.log"))
    }

    fn qemu_argv(&self) -> Vec<String> {
        let recs = self.qemu_records();
        let last = recs.iter().rev().find(|r| r["kind"] == "argv").unwrap();
        argv_of(&json!({"argv": last["argv"]}))
    }

    /// Commands the fake qemu received on a channel, in order.
    fn qemu_cmds(&self, kind: &str) -> Vec<String> {
        self.qemu_records()
            .iter()
            .filter(|r| r["kind"] == kind)
            .map(|r| r["cmd"].as_str().unwrap().to_string())
            .collect()
    }

    fn ssh_calls(&self) -> Vec<Value> {
        jsonl(&self.log("ssh.log"))
    }

    /// The remote command of each non-tunnel ssh call, in order.
    fn ssh_commands(&self) -> Vec<String> {
        self.ssh_calls()
            .iter()
            .map(argv_of)
            .filter(|a| !a.iter().any(|x| x == "-N"))
            .map(|a| a.last().unwrap().clone())
            .collect()
    }

    fn ssh_port(&self) -> u16 {
        std::fs::read_to_string(self.state().join("ssh-port"))
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    }

    fn qemu_pid(&self) -> i32 {
        std::fs::read_to_string(self.state().join("qemu.pid"))
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    }

    fn supervisor_log(&self) -> String {
        std::fs::read_to_string(self.state().join("supervisor.log")).unwrap_or_default()
    }

    fn config_yaml(&self) -> String {
        std::fs::read_to_string(self.state().join("config.yaml")).unwrap_or_default()
    }

    fn write_config(&self, yaml: &str) {
        std::fs::create_dir_all(self.state()).unwrap();
        std::fs::write(self.state().join("config.yaml"), yaml).unwrap();
    }
}

fn text(out: &Output) -> String {
    format!(
        "exit: {:?}\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn pid_alive(pid: i32) -> bool {
    // SAFETY: signal 0 only checks that the pid exists.
    unsafe { libc::kill(pid, 0) == 0 }
}

fn ssh_banner(port: u16) -> String {
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut buf = [0u8; 4];
    s.read_exact(&mut buf).unwrap();
    String::from_utf8_lossy(&buf).into_owned()
}

#[test]
fn vm_start_boots_through_the_supervisor_and_records_its_state() {
    let vm = Vm::new();
    // A pidfile left by a dead VM must not block the start.
    let mut dead = Command::new(TRUE).spawn().unwrap();
    let dead_pid = dead.id();
    dead.wait().unwrap();
    std::fs::create_dir_all(vm.state()).unwrap();
    std::fs::write(vm.state().join("qemu.pid"), dead_pid.to_string()).unwrap();

    let out = vm.start_ok(&[
        "--cpus",
        "2",
        "--memory-mib",
        "1024",
        "--cmdline-extra",
        "foo=bar",
    ]);
    let state = vm.state();
    let port = vm.ssh_port();
    assert!(
        stdout(&out).contains(&format!(
            "avocado-vm running (pid {}) on ssh 127.0.0.1:{port}",
            vm.qemu_pid()
        )),
        "{}",
        text(&out)
    );

    // Identity: a real OpenSSH ed25519 pair, private half owner-only.
    let key = std::fs::read_to_string(state.join("ssh-key")).unwrap();
    assert!(key.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n"));
    assert!(key.ends_with("-----END OPENSSH PRIVATE KEY-----\n"));
    assert_eq!(
        std::fs::metadata(state.join("ssh-key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let pubkey = std::fs::read_to_string(state.join("ssh-key.pub")).unwrap();
    assert!(pubkey.starts_with("ssh-ed25519 ") && pubkey.ends_with(" avocado-vm\n"));

    // The manifest, the seeded and grown var disk, the workspace record.
    assert_eq!(
        std::fs::read(state.join("manifest.json")).unwrap(),
        std::fs::read(vm.src.join("manifest.json")).unwrap()
    );
    let var = std::fs::read(state.join("var.btrfs")).unwrap();
    assert_eq!(var.len(), 8 << 20);
    assert!(var.starts_with(b"seed-var-image"));
    assert_eq!(
        std::fs::read_to_string(state.join("artifact-dir"))
            .unwrap()
            .trim(),
        vm.src.to_string_lossy()
    );
    assert_eq!(
        std::fs::read_to_string(state.join("workspace"))
            .unwrap()
            .trim(),
        vm.ws.canonicalize().unwrap().to_string_lossy()
    );
    let config = std::fs::read_to_string(state.join("ssh-config")).unwrap();
    assert!(config.starts_with("Host avocado-vm\n  HostName 127.0.0.1\n  Port "));
    assert!(config.contains(&format!("  Port {port}\n")));
    assert!(config.contains(&format!(
        "  IdentityFile {}\n",
        state.join("ssh-key").display()
    )));
    let yaml = vm.config_yaml();
    assert!(
        yaml.contains("cpus: 2") && yaml.contains("memory_mib: 1024"),
        "{yaml}"
    );

    // QEMU was launched with what was asked for, with the swtpm wired in.
    let argv = vm.qemu_argv();
    let after = |flag: &str| argv[argv.iter().position(|a| a == flag).unwrap() + 1].clone();
    assert_eq!(after("-smp"), "2");
    assert_eq!(after("-m"), "1024M");
    assert_eq!(after("-append"), "console=ttyS0 quiet foo=bar");
    assert!(
        argv.contains(&"tpm-tis,tpmdev=tpm0".to_string()),
        "{argv:?}"
    );
    assert!(argv.iter().any(|a| a
        == &format!(
            "file={},if=virtio,format=raw",
            state.join("var.btrfs").display()
        )));

    // The ssh port is the supervisor's, proxying to the guest sshd banner.
    assert_eq!(ssh_banner(port), "SSH-");
    assert!(state.join("supervisor.pid").exists());

    // Guest-side setup ran over ssh: mount check, mount, btrfs grow, hub.
    let cmds = vm.ssh_commands();
    assert!(cmds[0].contains("mountpoint -q /run/workspace"), "{cmds:?}");
    assert!(
        cmds[1].starts_with("mkdir -p /run/workspace && mount -t 9p"),
        "{cmds:?}"
    );
    assert_eq!(cmds[2], "btrfs filesystem resize max /var");
    assert!(cmds[3].contains("avocado-vm-agent ctl"), "{cmds:?}");
    let first = argv_of(&vm.ssh_calls()[0]);
    assert!(first.contains(&"-p".to_string()) && first.contains(&port.to_string()));
    assert!(first.contains(&"root@127.0.0.1".to_string()));

    // Status reads it back.
    let st = vm.run(&["vm", "status"]);
    let so = stdout(&st);
    assert!(
        so.contains(&format!(
            "avocado-vm running (pid {}, ssh 127.0.0.1:{port})",
            vm.qemu_pid()
        )),
        "{so}"
    );
    assert!(so.contains("  platform: avocado-qemux86-64\n"), "{so}");
    assert!(so.contains("  architecture: x86_64\n"), "{so}");
    assert!(!so.contains("hibernated"), "{so}");
    assert!(
        so.contains(&format!("  state dir: {}\n", state.display())),
        "{so}"
    );

    vm.run(&["vm", "stop"]);
}

#[test]
fn vm_stop_flushes_the_guest_quits_qemu_and_cleans_up_then_restart_reuses_identity() {
    let mut vm = Vm::new();
    vm.start_ok(&["--cpus", "2", "--memory-mib", "1024"]);
    let state = vm.state();
    let key_before = std::fs::read(state.join("ssh-key")).unwrap();
    let id_before = std::fs::read(state.join("instance-id")).unwrap();
    let qemu_pid = vm.qemu_pid();
    let tpm_dir = state.join("tpm");

    let out = vm.run(&["vm", "stop"]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(
        stdout(&out).contains("avocado-vm stopped."),
        "{}",
        text(&out)
    );

    // Guest flushed (sync then freeze) before the power cut.
    let qga = vm.qemu_cmds("qga");
    assert!(qga.contains(&"guest-sync".to_string()), "{qga:?}");
    assert_eq!(qga.last().unwrap(), "guest-fsfreeze-freeze");
    assert_eq!(vm.qemu_cmds("qmp").last().unwrap(), "quit");
    assert_eq!(
        jsonl(&vm.log("pkill.log")).last().unwrap(),
        &json!(["-f", format!("swtpm socket.*{}", tpm_dir.display())])
    );
    assert!(!pid_alive(qemu_pid), "fake qemu must be gone");
    for gone in [
        "qemu.pid",
        "supervisor.pid",
        "ssh-port",
        "internal-ssh-port",
        "infra-ssh-port",
        "qmp.sock",
        "qga.sock",
    ] {
        assert!(!state.join(gone).exists(), "{gone} must be cleaned up");
    }
    let st = vm.run(&["vm", "status"]);
    assert!(
        stdout(&st).starts_with("avocado-vm is not running.\n"),
        "{}",
        text(&st)
    );

    // Second boot: key and instance id survive, flags persisted earlier apply,
    // an already-mounted workspace is not mounted again.
    vm.rules.clear();
    vm.rule("mountpoint -q", 0, "MOUNTED\n", "");
    vm.start_ok(&[]);
    assert_eq!(std::fs::read(state.join("ssh-key")).unwrap(), key_before);
    assert_eq!(std::fs::read(state.join("instance-id")).unwrap(), id_before);
    let argv = vm.qemu_argv();
    let after = |flag: &str| argv[argv.iter().position(|a| a == flag).unwrap() + 1].clone();
    assert_eq!(after("-smp"), "2");
    assert_eq!(after("-m"), "1024M");
    assert_eq!(after("-uuid"), String::from_utf8(id_before).unwrap().trim());
    let second_boot: Vec<String> = vm.ssh_commands().into_iter().skip(4).collect();
    assert!(
        !second_boot.iter().any(|c| c.contains("mount -t 9p")),
        "{second_boot:?}"
    );
    vm.run(&["vm", "stop"]);
}

#[test]
fn vm_stop_when_nothing_runs_cleans_stragglers_and_status_reports_not_running() {
    let vm = Vm::new();
    let state = vm.state();
    std::fs::create_dir_all(&state).unwrap();
    let mut dead = Command::new(TRUE).spawn().unwrap();
    let dead_pid = dead.id();
    dead.wait().unwrap();
    std::fs::write(state.join("qemu.pid"), dead_pid.to_string()).unwrap();
    std::fs::write(state.join("ssh-port"), "2222").unwrap();
    std::fs::write(state.join("docker.sock"), "").unwrap();
    std::fs::write(state.join("forwarder.pid"), dead_pid.to_string()).unwrap();
    std::fs::write(state.join("supervisor.pid"), dead_pid.to_string()).unwrap();
    std::fs::write(
        state.join("manifest.json"),
        std::fs::read(vm.src.join("manifest.json")).unwrap(),
    )
    .unwrap();

    let st = vm.run(&["vm", "status"]);
    let so = stdout(&st);
    assert!(so.starts_with("avocado-vm is not running.\n"), "{so}");
    assert!(so.contains("  platform: avocado-qemux86-64\n"), "{so}");
    assert!(so.contains("  architecture: x86_64\n"), "{so}");

    let out = vm.run(&["vm", "stop"]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(
        stdout(&out).contains("avocado-vm stopped."),
        "{}",
        text(&out)
    );
    for gone in [
        "qemu.pid",
        "ssh-port",
        "docker.sock",
        "forwarder.pid",
        "supervisor.pid",
    ] {
        assert!(!state.join(gone).exists(), "{gone} must be cleaned up");
    }
    // The swtpm for this state dir is still asked to go.
    assert_eq!(
        jsonl(&vm.log("pkill.log")),
        vec![json!([
            "-f",
            format!("swtpm socket.*{}", state.join("tpm").display())
        ])]
    );
}

#[test]
fn vm_status_with_a_corrupt_manifest_omits_platform_and_a_live_pid_without_qmp_is_not_hibernated() {
    let vm = Vm::new();
    let state = vm.state();
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(state.join("manifest.json"), "{ not json").unwrap();
    std::fs::write(state.join("qemu.pid"), std::process::id().to_string()).unwrap();
    std::fs::write(state.join("ssh-port"), "2222\n").unwrap();
    let st = vm.run(&["vm", "status"]);
    let so = stdout(&st);
    assert_eq!(
        so,
        format!(
            "avocado-vm running (pid {}, ssh 127.0.0.1:2222)\n  state dir: {}\n",
            std::process::id(),
            state.display()
        )
    );
}

#[test]
fn vm_start_refuses_when_a_vm_is_already_running() {
    let vm = Vm::new();
    std::fs::create_dir_all(vm.state()).unwrap();
    let me = std::process::id();
    std::fs::write(vm.state().join("qemu.pid"), me.to_string()).unwrap();
    let out = vm.start(&[]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains(&format!(
            "avocado-vm already running (pid {me}); use `avocado vm stop` first"
        )),
        "{}",
        text(&out)
    );
    assert!(
        vm.qemu_records().is_empty(),
        "nothing may have been launched"
    );
}

#[test]
fn vm_start_reports_each_precondition_and_dumps_the_serial_log_tail() {
    let mut vm = Vm::new();
    std::fs::create_dir_all(vm.state()).unwrap();
    let serial: String = (1..=50).map(|n| format!("line-{n}\n")).collect();
    std::fs::write(vm.state().join("serial.log"), serial).unwrap();

    // Source that is not a directory.
    let out = vm.run(&["vm", "start", "--vm-source", "/definitely/not/here"]);
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(
        err.contains("vm-source path /definitely/not/here is not a directory"),
        "{err}"
    );
    assert!(err.contains("--- last 40 lines of serial log ---"), "{err}");
    assert!(err.contains("line-50") && err.contains("line-11"), "{err}");
    assert!(!err.contains("line-10\n"), "only the last 40 lines: {err}");

    // Directory without a manifest.
    let empty = vm.dir.path().join("empty-src");
    std::fs::create_dir_all(&empty).unwrap();
    let out = vm.run(&["vm", "start", "--vm-source", &empty.to_string_lossy()]);
    assert!(
        stderr(&out).contains(&format!(
            "loading manifest at {}",
            empty.join("manifest.json").display()
        )),
        "{}",
        text(&out)
    );

    // An artifact that no longer matches its recorded sha256.
    std::fs::write(vm.src.join("bzImage"), b"tampered").unwrap();
    let out = vm.start(&[]);
    assert!(
        stderr(&out).contains("artifact sha256 verification failed"),
        "{}",
        text(&out)
    );
    assert!(
        stderr(&out).contains("sha256 mismatch for role 'kernel'"),
        "{}",
        text(&out)
    );
    std::fs::write(vm.src.join("bzImage"), b"kernel-bytes").unwrap();

    // QEMU missing from PATH.
    std::fs::remove_file(vm.bin.join("qemu-system-x86_64")).unwrap();
    let out = vm.start(&[]);
    assert!(
        stderr(&out).contains("qemu-system-x86_64 not found in $PATH"),
        "{}",
        text(&out)
    );
    install(&vm.bin, "qemu-system-x86_64", FAKE_QEMU);

    // A nonsense --var-size.
    let out = vm.start(&["--var-size", "12Q"]);
    assert!(
        stderr(&out).contains("invalid var size \"12Q\""),
        "{}",
        text(&out)
    );
    assert!(
        stderr(&out).contains("unknown size suffix \"Q\" in \"12Q\""),
        "{}",
        text(&out)
    );
    let out = vm.start(&["--var-size", ""]);
    assert!(
        stderr(&out).contains("size must not be empty"),
        "{}",
        text(&out)
    );
    let out = vm.start(&["--var-size", "G"]);
    assert!(
        stderr(&out).contains("can't parse number in size \"G\""),
        "{}",
        text(&out)
    );
    let out = vm.start(&["--var-size", "99999999999T"]);
    assert!(stderr(&out).contains("overflows u64"), "{}", text(&out));

    // A workspace that does not exist.
    let out = vm.start(&["--workspace", "/definitely/not/here"]);
    assert!(
        stderr(&out).contains("workspace path /definitely/not/here does not exist"),
        "{}",
        text(&out)
    );
    assert!(
        vm.qemu_records().is_empty(),
        "no precondition failure may launch QEMU"
    );

    // The rules stay usable afterwards.
    vm.rule("x", 0, "", "");
}

#[test]
fn vm_start_accepts_every_documented_size_suffix() {
    let vm = Vm::with_var(b"tiny".to_vec());
    // 1K and 1KiB are the same size; the smallest grow target that is still
    // larger than the 4-byte seed proves the suffix was understood.
    for (size, bytes) in [("2K", 2u64 << 10), ("3KiB", 3 << 10), ("1M", 1 << 20)] {
        let out = vm.start(&["--var-size", size]);
        assert!(out.status.success(), "{}", text(&out));
        let len = std::fs::metadata(vm.state().join("var.btrfs"))
            .unwrap()
            .len();
        assert!(len >= bytes, "{size}: {len} < {bytes}");
        vm.run(&["vm", "stop"]);
    }
    assert_eq!(
        std::fs::metadata(vm.state().join("var.btrfs"))
            .unwrap()
            .len(),
        1 << 20,
        "sizes only ever grow"
    );
}

#[test]
fn vm_start_never_shrinks_an_existing_var_disk_and_grows_a_smaller_one_in_place() {
    let vm = Vm::new();
    std::fs::create_dir_all(vm.state()).unwrap();
    // 2 MiB live disk with user data; ask for 1 MiB: refused silently.
    let mut live = vec![0u8; 2 << 20];
    live[..4].copy_from_slice(b"live");
    std::fs::write(vm.state().join("var.btrfs"), &live).unwrap();
    vm.start_ok(&["--var-size", "1M"]);
    let kept = std::fs::read(vm.state().join("var.btrfs")).unwrap();
    assert_eq!(kept.len(), live.len(), "a smaller request must not shrink");
    assert!(kept == live, "the live disk's contents must be untouched");
    vm.run(&["vm", "stop"]);

    // Ask for 4 MiB: grown, user data intact, the artifact seed not re-copied.
    vm.start_ok(&["--var-size", "4M"]);
    let grown = std::fs::read(vm.state().join("var.btrfs")).unwrap();
    assert_eq!(grown.len(), 4 << 20);
    assert_eq!(&grown[..4], b"live");
    assert!(
        grown[..2 << 20] == live[..],
        "existing blocks must be untouched"
    );
    vm.run(&["vm", "stop"]);
}

#[test]
fn vm_start_persisted_var_size_applies_when_no_flag_is_given() {
    let vm = Vm::new();
    vm.write_config("runtime:\n  var_size: 3M\n");
    let src = vm.src.to_string_lossy().into_owned();
    let ws = vm.ws.to_string_lossy().into_owned();
    vm.run(&["vm", "start", "--vm-source", &src, "--workspace", &ws]);
    assert_eq!(
        std::fs::metadata(vm.state().join("var.btrfs"))
            .unwrap()
            .len(),
        3 << 20
    );
    vm.run(&["vm", "stop"]);
}

#[test]
fn vm_start_workspace_mount_failure_is_fatal_and_named() {
    let mut vm = Vm::new();
    vm.rule("mount -t 9p", 1, "", "mount: wrong fs type\n");
    let out = vm.start(&[]);
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(err.contains("workspace mount in guest"), "{err}");
    assert!(err.contains("failed to mount"), "{err}");
    assert!(err.contains("mount: wrong fs type"), "{err}");
}

#[test]
fn vm_start_btrfs_resize_failure_only_warns() {
    let mut vm = Vm::new();
    vm.rule("btrfs filesystem resize", 1, "", "no btrfs\n");
    let out = vm.start_ok(&[]);
    assert!(
        stderr(&out).contains("btrfs resize on /var failed:"),
        "{}",
        text(&out)
    );
    assert!(
        stderr(&out).contains(&format!("/var size = {} bytes", 8u64 << 20)),
        "{}",
        text(&out)
    );
    vm.run(&["vm", "stop"]);
}

#[test]
fn vm_start_applies_persisted_dns_and_search_domains_inside_the_guest() {
    let vm = Vm::new();
    vm.write_config(
        "network:\n  dns: [1.1.1.1, 8.8.8.8]\n  dns_search: [corp.example, lab.test]\n",
    );
    let out = vm.start_ok(&[]);
    let cmds = vm.ssh_commands();
    assert!(
        cmds.contains(&"resolvectl dns eth0 1.1.1.1 8.8.8.8".to_string()),
        "{cmds:?}"
    );
    assert!(
        cmds.contains(&"resolvectl domain eth0 'corp.example' 'lab.test'".to_string()),
        "{cmds:?}"
    );
    assert!(
        stderr(&out).contains("applied guest DNS: 1.1.1.1, 8.8.8.8"),
        "{}",
        text(&out)
    );
    vm.run(&["vm", "stop"]);
}

#[test]
fn vm_start_dns_flag_beats_the_persisted_resolvers_and_defaults_the_search_to_root() {
    let vm = Vm::new();
    vm.write_config("network:\n  dns: [1.1.1.1]\n");
    vm.start_ok(&["--dns", "9.9.9.9", "--dns", "fe80::1%2"]);
    let cmds = vm.ssh_commands();
    assert!(
        cmds.contains(&"resolvectl dns eth0 9.9.9.9 fe80::1%2".to_string()),
        "{cmds:?}"
    );
    assert!(
        cmds.contains(&"resolvectl domain eth0 '~.'".to_string()),
        "{cmds:?}"
    );
    assert!(!cmds.iter().any(|c| c.contains("1.1.1.1")), "{cmds:?}");
    // The one-shot override is not persisted.
    assert!(vm.config_yaml().contains("1.1.1.1"), "{}", vm.config_yaml());
    vm.run(&["vm", "stop"]);
}

#[test]
fn vm_start_refuses_a_dns_entry_that_could_inject_shell_and_still_boots() {
    let vm = Vm::new();
    let out = vm.start_ok(&["--dns", "1.1.1.1;reboot"]);
    assert!(
        stderr(&out).contains("applying network config in guest failed:"),
        "{}",
        text(&out)
    );
    assert!(
        stderr(&out).contains("network.dns entry \"1.1.1.1;reboot\" is not an IPv4/IPv6 literal"),
        "{}",
        text(&out)
    );
    assert!(!vm.ssh_commands().iter().any(|c| c.contains("resolvectl")));
    vm.run(&["vm", "stop"]);
}

#[test]
fn vm_start_dns_failure_in_the_guest_only_warns() {
    let mut vm = Vm::new();
    vm.rule("resolvectl", 1, "", "Failed to set DNS\n");
    let out = vm.start_ok(&["--dns", "1.1.1.1"]);
    assert!(
        stderr(&out).contains("applying network config in guest failed:"),
        "{}",
        text(&out)
    );
    assert!(
        stderr(&out).contains("resolvectl dns eth0 1.1.1.1"),
        "{}",
        text(&out)
    );
    vm.run(&["vm", "stop"]);
}

#[test]
fn vm_start_attaches_a_pending_var_seed_and_clears_the_marker_once_the_guest_applied_it() {
    let mut vm = Vm::with_var(var_image_with_fsid(FSID));
    vm.rule(".avocado-seed-applied", 0, &format!("{}\n", vm.var_sha), "");
    // A live disk exists, and the config says a seed sync is owed.
    std::fs::create_dir_all(vm.state()).unwrap();
    std::fs::write(vm.state().join("var.btrfs"), b"live").unwrap();
    vm.write_config(&format!(
        "runtime:\n  pending_var_seed_sha: {}\n",
        vm.var_sha
    ));

    vm.start_ok(&[]);
    let argv = vm.qemu_argv();
    let append = argv[argv.iter().position(|a| a == "-append").unwrap() + 1].clone();
    assert!(
        append.ends_with(&format!(
            " avocado.seed_sha={} avocado.seed_fsid={FSID_TEXT}",
            vm.var_sha
        )),
        "{append}"
    );
    let seed_drive = format!(
        "file={},if=virtio,format=raw,readonly=on",
        vm.src.join("var.btrfs").display()
    );
    assert_eq!(
        argv.iter().rev().find(|a| a.contains("readonly=on")),
        Some(&seed_drive)
    );
    assert!(
        !vm.config_yaml().contains("pending_var_seed_sha"),
        "marker must be cleared: {}",
        vm.config_yaml()
    );
    vm.run(&["vm", "stop"]);
}

#[test]
fn vm_start_keeps_the_pending_marker_when_the_guest_reports_another_seed() {
    let mut vm = Vm::with_var(var_image_with_fsid(FSID));
    vm.rule(".avocado-seed-applied", 0, "someothersha\n", "");
    std::fs::create_dir_all(vm.state()).unwrap();
    std::fs::write(vm.state().join("var.btrfs"), b"live").unwrap();
    vm.write_config(&format!(
        "runtime:\n  pending_var_seed_sha: {}\n",
        vm.var_sha
    ));

    let out = vm.start_ok(&[]);
    assert!(
        stderr(&out).contains("the VM did not apply the new Avocado state this boot"),
        "{}",
        text(&out)
    );
    assert!(
        vm.config_yaml().contains(&vm.var_sha),
        "{}",
        vm.config_yaml()
    );
    vm.run(&["vm", "stop"]);
}

#[test]
fn vm_start_keeps_the_pending_marker_when_the_stamp_cannot_be_read() {
    let mut vm = Vm::with_var(var_image_with_fsid(FSID));
    vm.rule(".avocado-seed-applied", 1, "", "ssh: connect refused\n");
    std::fs::create_dir_all(vm.state()).unwrap();
    std::fs::write(vm.state().join("var.btrfs"), b"live").unwrap();
    vm.write_config(&format!(
        "runtime:\n  pending_var_seed_sha: {}\n",
        vm.var_sha
    ));
    let out = vm.start_ok(&[]);
    assert!(
        !stderr(&out).contains("did not apply"),
        "an unreadable stamp is silent: {}",
        text(&out)
    );
    assert!(
        vm.config_yaml().contains(&vm.var_sha),
        "{}",
        vm.config_yaml()
    );
    vm.run(&["vm", "stop"]);
}

#[test]
fn vm_start_skips_a_seed_with_no_readable_btrfs_uuid_and_says_so() {
    // The seed is shorter than the superblock offset: no fsid to hand the guest.
    let vm = Vm::with_var(b"truncated".to_vec());
    std::fs::create_dir_all(vm.state()).unwrap();
    std::fs::write(vm.state().join("var.btrfs"), b"live").unwrap();
    vm.write_config(&format!(
        "runtime:\n  pending_var_seed_sha: {}\n",
        vm.var_sha
    ));
    let out = vm.start_ok(&[]);
    assert!(
        stderr(&out)
            .contains("has no readable btrfs UUID (truncated or corrupt?); not attaching it."),
        "{}",
        text(&out)
    );
    let argv = vm.qemu_argv();
    assert!(
        !argv.iter().any(|a| a.contains("avocado.seed_sha")),
        "{argv:?}"
    );
    assert!(
        vm.config_yaml().contains(&vm.var_sha),
        "the marker stays so the next start retries"
    );
    vm.run(&["vm", "stop"]);
}

#[test]
fn vm_start_ignores_a_pending_marker_for_a_different_seed() {
    let vm = Vm::with_var(var_image_with_fsid(FSID));
    std::fs::create_dir_all(vm.state()).unwrap();
    std::fs::write(vm.state().join("var.btrfs"), b"live").unwrap();
    vm.write_config("runtime:\n  pending_var_seed_sha: deadbeef\n");
    vm.start_ok(&[]);
    assert!(!vm
        .qemu_argv()
        .iter()
        .any(|a| a.contains("avocado.seed_sha")));
    assert!(vm.config_yaml().contains("deadbeef"));
    vm.run(&["vm", "stop"]);
}

#[test]
fn vm_start_without_swtpm_tells_the_guest_not_to_wait_for_a_tpm() {
    let vm = Vm::new();
    std::fs::remove_file(vm.bin.join("swtpm")).unwrap();
    vm.start_ok(&[]);
    let argv = vm.qemu_argv();
    let append = argv[argv.iter().position(|a| a == "-append").unwrap() + 1].clone();
    assert!(append.ends_with(" systemd.tpm2_wait=false"), "{append}");
    assert!(
        !argv
            .iter()
            .any(|a| a.contains("tpmdev") || a.contains("chrtpm")),
        "{argv:?}"
    );
    vm.run(&["vm", "stop"]);
}

#[test]
fn vm_start_with_a_failing_swtpm_warns_and_boots_without_a_tpm() {
    let mut vm = Vm::new();
    vm.set_env("FAKE_SWTPM_MODE", "fail");
    let out = vm.start_ok(&[]);
    assert!(
        stderr(&out).contains(
            "warning: swtpm setup failed (swtpm exited with Some(3)); booting the VM without a TPM"
        ),
        "{}",
        text(&out)
    );
    let argv = vm.qemu_argv();
    assert!(
        argv.iter().any(|a| a.ends_with("systemd.tpm2_wait=false")),
        "{argv:?}"
    );
    vm.run(&["vm", "stop"]);
}

#[test]
fn vm_start_falls_back_to_the_spawn_pid_when_qemu_writes_no_pidfile() {
    let mut vm = Vm::new();
    vm.set_env("FAKE_QEMU_NO_PIDFILE", "1");
    vm.start_ok(&[]);
    let spawned = vm.qemu_records()[0]["pid"].as_i64().unwrap() as i32;
    assert_eq!(vm.qemu_pid(), spawned);
    vm.run(&["vm", "stop"]);
}

#[test]
fn vm_start_idle_timeout_comes_from_env_then_config_then_a_one_minute_default() {
    // Environment wins.
    let mut vm = Vm::new();
    vm.set_env("AVOCADO_VM_IDLE_HIBERNATE_SECS", "7");
    vm.write_config("idle:\n  hibernate_after_secs: 9\n");
    vm.start_ok(&[]);
    assert!(
        vm.supervisor_log().contains("(idle 7 s)"),
        "{}",
        vm.supervisor_log()
    );
    vm.run(&["vm", "stop"]);

    // An unparsable env value falls through to the persisted config.
    let mut vm = Vm::new();
    vm.set_env("AVOCADO_VM_IDLE_HIBERNATE_SECS", "soon");
    vm.write_config("idle:\n  hibernate_after_secs: 9\n");
    vm.start_ok(&[]);
    assert!(
        vm.supervisor_log().contains("(idle 9 s)"),
        "{}",
        vm.supervisor_log()
    );
    vm.run(&["vm", "stop"]);

    // Neither: 60 s.
    let mut vm = Vm::new();
    vm.env.clear();
    vm.start_ok(&[]);
    assert!(
        vm.supervisor_log().contains("(idle 60 s)"),
        "{}",
        vm.supervisor_log()
    );
    vm.run(&["vm", "stop"]);
}

#[test]
fn vm_start_without_hibernation_keeps_a_long_lived_docker_forwarder_until_stop() {
    let mut vm = Vm::new();
    vm.set_env("AVOCADO_VM_IDLE_HIBERNATE_SECS", "0");
    vm.start_ok(&[]);
    let state = vm.state();
    assert!(
        state.join("docker.sock").exists(),
        "forwarder socket must be up"
    );
    let pid: i32 = std::fs::read_to_string(state.join("forwarder.pid"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(pid_alive(pid));
    let tunnel = vm
        .ssh_calls()
        .iter()
        .map(argv_of)
        .find(|a| a.iter().any(|x| x == "-N"))
        .expect("an ssh -N forwarder call");
    let l = tunnel.iter().position(|a| a == "-L").unwrap();
    assert_eq!(
        tunnel[l + 1],
        format!("{}:/run/docker.sock", state.join("docker.sock").display())
    );

    vm.run(&["vm", "stop"]);
    assert!(!state.join("docker.sock").exists());
    assert!(!state.join("forwarder.pid").exists());
}

#[test]
fn vm_start_warns_and_carries_on_when_the_docker_forwarder_dies() {
    let mut vm = Vm::new();
    vm.set_env("AVOCADO_VM_IDLE_HIBERNATE_SECS", "0");
    vm.set_env("FAKE_SSH_TUNNEL", "die");
    let out = vm.start_ok(&[]);
    assert!(
        stderr(&out).contains("docker socket forward failed:"),
        "{}",
        text(&out)
    );
    assert!(
        stderr(&out).contains("ssh forwarder exited before the local docker socket appeared"),
        "{}",
        text(&out)
    );
    vm.run(&["vm", "stop"]);
}

#[test]
fn vm_start_fails_fast_when_the_supervisor_cannot_bind_the_ssh_port() {
    let vm = Vm::new();
    // A listener holds the port, so the supervisor's bind fails on every
    // platform, the state the CI flake hit when a probed port was taken
    // before the supervisor bound it.
    let held = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = held.local_addr().unwrap().port();
    let began = Instant::now();
    let out = vm.start(&["--ssh-port", &port.to_string()]);
    assert!(!out.status.success(), "{}", text(&out));
    assert!(
        stderr(&out).contains("hibernation supervisor exited before it listened"),
        "{}",
        text(&out)
    );
    assert!(
        began.elapsed() < Duration::from_secs(60),
        "failed after {:?}, not at once",
        began.elapsed()
    );
    assert_eq!(vm.qemu_cmds("qmp").last().unwrap(), "quit");
    assert!(!vm.state().join("qemu.pid").exists());
    assert!(!vm.state().join("supervisor.pid").exists());
    vm.start_ok(&[]);
    vm.run(&["vm", "stop"]);
}

#[test]
fn vm_start_warns_when_rubicons_are_configured_but_the_agent_refuses() {
    let mut vm = Vm::new();
    vm.rule("avocado-vm-agent/api.sock", 3, "", "no hub in this VM\n");
    vm.write_config("rubicons:\n  - address: 10.0.0.5:3240\n");
    let out = vm.start_ok(&[]);
    assert!(
        stderr(&out).contains("could not configure Rubicons in the VM agent:"),
        "{}",
        text(&out)
    );
    vm.run(&["vm", "stop"]);
}

#[test]
fn vm_start_is_silent_about_the_hub_when_no_rubicons_are_configured() {
    let mut vm = Vm::new();
    vm.rule("avocado-vm-agent/api.sock", 3, "", "no hub in this VM\n");
    let out = vm.start_ok(&[]);
    assert!(!stderr(&out).contains("Rubicons"), "{}", text(&out));
    vm.run(&["vm", "stop"]);
}

#[test]
fn vm_start_watch_tails_the_serial_log_while_booting() {
    let mut vm = Vm::new();
    vm.path_extra = ":/usr/bin:/bin".into();
    let out = vm.start_ok(&["--watch"]);
    assert!(
        stdout(&out).contains("Watching serial log at "),
        "{}",
        text(&out)
    );
    assert!(stdout(&out).contains("serial.log"), "{}", text(&out));
    vm.run(&["vm", "stop"]);
}

#[test]
fn vm_hibernates_when_idle_reports_it_in_status_and_wakes_on_connect() {
    let mut vm = Vm::new();
    vm.set_env("AVOCADO_VM_IDLE_HIBERNATE_SECS", "1");
    vm.start_ok(&[]);
    let deadline = Instant::now() + Duration::from_secs(15);
    while !vm.qemu_cmds("qmp").contains(&"stop".to_string()) {
        assert!(
            Instant::now() < deadline,
            "the VM never hibernated; supervisor log:\n{}",
            vm.supervisor_log()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    let st = vm.run(&["vm", "status"]);
    assert!(
        stdout(&st).contains(&format!(
            "avocado-vm running (pid {}, ssh 127.0.0.1:{}) (hibernated — wakes on next ssh/docker call)",
            vm.qemu_pid(),
            vm.ssh_port()
        )),
        "{}",
        text(&st)
    );

    assert_eq!(ssh_banner(vm.ssh_port()), "SSH-");
    assert!(vm.qemu_cmds("qmp").contains(&"cont".to_string()));
    vm.run(&["vm", "stop"]);
}

#[test]
fn vm_stop_force_skips_the_guest_flush_and_kills_a_qemu_that_ignores_quit() {
    let mut vm = Vm::new();
    vm.set_env("FAKE_QEMU_IGNORE_QUIT", "1");
    vm.start_ok(&[]);
    let pid = vm.qemu_pid();
    let guest_syncs = vm.qemu_cmds("qga").len();
    let out = vm.run(&["vm", "stop", "--force"]);
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(
        vm.qemu_cmds("qga").len(),
        guest_syncs,
        "--force must not freeze the guest filesystems"
    );
    assert_eq!(vm.qemu_cmds("qmp").last().unwrap(), "quit");
    wait_dead(pid);
    assert!(!vm.state().join("qemu.pid").exists());
}

#[test]
fn vm_stop_escalates_to_sigterm_when_qemu_ignores_quit() {
    let mut vm = Vm::new();
    vm.set_env("FAKE_QEMU_IGNORE_QUIT", "1");
    vm.start_ok(&[]);
    let pid = vm.qemu_pid();
    let out = vm.run(&["vm", "stop"]);
    assert!(out.status.success(), "{}", text(&out));
    wait_dead(pid);
    assert!(!vm.state().join("qemu.pid").exists());
}

#[test]
fn vm_stop_ends_with_sigkill_when_qemu_ignores_quit_and_sigterm() {
    let mut vm = Vm::new();
    vm.set_env("FAKE_QEMU_IGNORE_QUIT", "1");
    vm.set_env("FAKE_QEMU_IGNORE_TERM", "1");
    vm.start_ok(&[]);
    let pid = vm.qemu_pid();
    let out = vm.run(&["vm", "stop"]);
    assert!(out.status.success(), "{}", text(&out));
    wait_dead(pid);
    assert!(!vm.state().join("qemu.pid").exists());
}

fn wait_dead(pid: i32) {
    let end = Instant::now() + Duration::from_secs(10);
    while pid_alive(pid) && !is_zombie(pid) {
        assert!(Instant::now() < end, "pid {pid} is still running");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn is_zombie(pid: i32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .map(|s| s.rsplit(") ").next().unwrap_or("").starts_with('Z'))
        .unwrap_or(true)
}

#[test]
fn vm_shell_runs_ssh_against_the_recorded_port_and_passes_the_exit_status_through() {
    let mut vm = Vm::new();
    let state = vm.state();
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(state.join("qemu.pid"), std::process::id().to_string()).unwrap();
    std::fs::write(state.join("ssh-port"), "2299\n").unwrap();
    vm.rule("whoami", 4, "", "");
    let out = vm.run(&["vm", "shell", "--", "whoami"]);
    assert_eq!(out.status.code(), Some(4), "{}", text(&out));
    let argv = argv_of(&vm.ssh_calls()[0]);
    assert_eq!(argv.last().unwrap(), "whoami");
    assert_eq!(
        argv[argv.iter().position(|a| a == "-p").unwrap() + 1],
        "2299"
    );
    assert_eq!(
        argv[argv.iter().position(|a| a == "-i").unwrap() + 1],
        state.join("ssh-key").to_string_lossy()
    );
    let out = vm.run(&["vm", "shell"]);
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(
        argv_of(&vm.ssh_calls()[1]).last().unwrap(),
        "root@127.0.0.1"
    );
}

#[test]
fn vm_shell_explains_each_way_the_vm_can_be_unreachable() {
    let vm = Vm::new();
    let state = vm.state();
    std::fs::create_dir_all(&state).unwrap();

    let out = vm.run(&["vm", "shell"]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("avocado-vm is not running (no pidfile)"),
        "{}",
        text(&out)
    );

    let mut dead = Command::new(TRUE).spawn().unwrap();
    let dead_pid = dead.id();
    dead.wait().unwrap();
    std::fs::write(state.join("qemu.pid"), dead_pid.to_string()).unwrap();
    let out = vm.run(&["vm", "shell"]);
    assert!(
        stderr(&out).contains("avocado-vm pidfile is stale; run `avocado vm stop` to clean up"),
        "{}",
        text(&out)
    );

    std::fs::write(state.join("qemu.pid"), std::process::id().to_string()).unwrap();
    let out = vm.run(&["vm", "shell"]);
    assert!(
        stderr(&out).contains("avocado-vm ssh-port file missing"),
        "{}",
        text(&out)
    );
}
