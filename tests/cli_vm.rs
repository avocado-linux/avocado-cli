//! `avocado vm ...` through the binary: the command layer in
//! src/commands/vm/*.rs (argument handling, config, update, connect, rubicon,
//! service, reset, rebuild, logs and the start/stop/status/shell wrappers).
//!
//! The lifecycle itself (QEMU args, boot sync, supervisor, stop escalation) is
//! asserted in tests/vm_runtime.rs; here a VM is only booted where a command
//! needs a running one. Host binaries are recording fakes on PATH (ssh, qemu,
//! swtpm, pkill, tail, systemctl, loginctl); `vm update` and `vm connect` talk
//! to loopback servers; nothing leaves the machine.
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex, OnceLock};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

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

fn argv_of(call: &Value) -> Vec<String> {
    call["argv"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a.as_str().unwrap().to_string())
        .collect()
}

fn sha_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

struct Vm {
    dir: tempfile::TempDir,
    home: PathBuf,
    bin: PathBuf,
    src: PathBuf,
    ws: PathBuf,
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
        // One start at a time: see START_LOCK.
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

    fn config_yaml(&self) -> String {
        std::fs::read_to_string(self.state().join("config.yaml")).unwrap_or_default()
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

// ─── command-layer helpers ───────────────────────────────────────────

/// `vm start` draws its ports with bind-to-0 and binds them a moment later,
/// so concurrent starts can be handed the same port. One start at a time.
static START_LOCK: Mutex<()> = Mutex::new(());

const FAKE_TAIL: &str = r##"
import json, os, sys
log = os.environ.get("FAKE_TAIL_LOG")
if log:
    with open(log, "a") as f:
        f.write(json.dumps(sys.argv[1:]) + "\n")
sys.exit(int(os.environ.get("FAKE_TAIL_EXIT", "0")))
"##;

/// Records its argv, fails the verb named in FAKE_SYSTEMCTL_FAIL, and answers
/// `is-active` from FAKE_SYSTEMCTL_ACTIVE.
const FAKE_SYSTEMCTL: &str = r##"
echo "$*" >> "$FAKE_SYSTEMCTL_LOG"
if [ "$2" = "is-active" ]; then
    [ "$FAKE_SYSTEMCTL_ACTIVE" = "1" ]
    exit $?
fi
if [ "$2" = "status" ]; then
    echo "fake-unit-status"
fi
[ "$2" = "$FAKE_SYSTEMCTL_FAIL" ] && exit 1
exit 0
"##;

const FAKE_LOGINCTL: &str = r##"
echo "$FAKE_LOGINCTL_OUT"
"##;

fn install_sh(bin: &Path, name: &str, body: &str) {
    let path = bin.join(name);
    std::fs::write(&path, format!("#!/bin/sh\n{body}")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// Parsed NDJSON objects in a command's stdout; prose lines are skipped.
fn json_lines(out: &Output) -> Vec<Value> {
    stdout(out)
        .lines()
        .filter(|l| l.starts_with('{'))
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

impl Vm {
    /// A VM that `vm status` and `ssh_target_for_running` see as running: a
    /// live pid (this test process) and a recorded ssh port. No QEMU.
    fn fake_running(&self) {
        std::fs::create_dir_all(self.state()).unwrap();
        std::fs::write(
            self.state().join("qemu.pid"),
            std::process::id().to_string(),
        )
        .unwrap();
        std::fs::write(self.state().join("ssh-port"), "2299\n").unwrap();
    }

    fn start_args(&self, args: &[&str]) -> Output {
        let _one_at_a_time = START_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        self.run(args)
    }

    /// Run with `input` on stdin, as a user typing at a prompt.
    fn run_stdin(&self, args: &[&str], input: &str) -> Output {
        let mut child = self
            .cmd(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }

    fn bin_dir(&self) -> &Path {
        &self.bin
    }
}

fn ok(out: &Output) {
    assert!(out.status.success(), "{}", text(out));
}

fn fails(out: &Output, code: i32, needle: &str) {
    assert_eq!(out.status.code(), Some(code), "{}", text(out));
    assert!(stderr(out).contains(needle), "{}", text(out));
}

// ─── vm config ───────────────────────────────────────────────────────

#[test]
fn vm_config_set_then_get_prints_the_bare_scalar_and_json_wraps_it_with_its_key() {
    let vm = Vm::new();
    ok(&vm.run(&["vm", "config", "set", "runtime.cpus", "6"]));
    assert!(vm.config_yaml().contains("cpus: 6"), "{}", vm.config_yaml());

    let human = vm.run(&["vm", "config", "get", "runtime.cpus"]);
    ok(&human);
    assert_eq!(stdout(&human), "6\n");

    let json = vm.run(&["vm", "config", "get", "runtime.cpus", "--output", "json"]);
    ok(&json);
    assert_eq!(
        json_lines(&json),
        vec![json!({"key": "runtime.cpus", "value": 6})]
    );
}

#[test]
fn vm_config_get_renders_strings_bools_and_structures_the_way_a_script_can_read_them() {
    let vm = Vm::new();
    ok(&vm.run(&["vm", "config", "set", "runtime.var_size", "80G"]));
    ok(&vm.run(&["vm", "config", "set", "feature.enabled", "true"]));
    ok(&vm.run(&["vm", "config", "set", "network.dns", "1.1.1.1", "8.8.8.8"]));

    assert_eq!(
        stdout(&vm.run(&["vm", "config", "get", "runtime.var_size"])),
        "80G\n"
    );
    assert_eq!(
        stdout(&vm.run(&["vm", "config", "get", "feature.enabled"])),
        "true\n"
    );
    assert_eq!(
        stdout(&vm.run(&["vm", "config", "get", "network.dns"])),
        "- 1.1.1.1\n- 8.8.8.8\n"
    );
    let all = vm.run(&["vm", "config", "get", "network", "--output", "json"]);
    assert_eq!(
        json_lines(&all),
        vec![json!({"key": "network", "value": {"dns": ["1.1.1.1", "8.8.8.8"]}})]
    );
}

#[test]
fn vm_config_set_with_one_value_for_a_list_key_stores_a_one_element_list() {
    let vm = Vm::new();
    ok(&vm.run(&["vm", "config", "set", "network.dns", "9.9.9.9"]));
    let got = vm.run(&["vm", "config", "get", "network.dns", "--output", "json"]);
    assert_eq!(
        json_lines(&got),
        vec![json!({"key": "network.dns", "value": ["9.9.9.9"]})]
    );
}

#[test]
fn vm_config_get_of_an_unset_key_is_silent_on_stdout_and_json_says_null_with_exit_zero() {
    let vm = Vm::new();
    let human = vm.run(&["vm", "config", "get", "runtime.cpus"]);
    ok(&human);
    assert_eq!(stdout(&human), "");
    let json = vm.run(&["vm", "config", "get", "runtime.cpus", "--output", "json"]);
    ok(&json);
    assert_eq!(
        json_lines(&json),
        vec![json!({"key": "runtime.cpus", "value": null})]
    );
}

#[test]
fn vm_config_unset_removes_the_key_and_a_bad_key_is_refused_without_touching_the_file() {
    let vm = Vm::new();
    ok(&vm.run(&["vm", "config", "set", "runtime.cpus", "6"]));
    ok(&vm.run(&["vm", "config", "set", "runtime.memory_mib", "2048"]));
    ok(&vm.run(&["vm", "config", "unset", "runtime.cpus"]));
    let yaml = vm.config_yaml();
    assert!(!yaml.contains("cpus"), "{yaml}");
    assert!(yaml.contains("memory_mib: 2048"), "{yaml}");

    let before = vm.config_yaml();
    fails(
        &vm.run(&["vm", "config", "unset", "a..b"]),
        1,
        "invalid key \"a..b\": empty path segment",
    );
    fails(
        &vm.run(&["vm", "config", "set", "runtime.cpus", "many"]),
        1,
        "invalid value for runtime.cpus",
    );
    assert_eq!(vm.config_yaml(), before);
}

#[test]
fn vm_config_list_says_how_to_set_a_key_when_empty_then_prints_yaml_or_json() {
    let vm = Vm::new();
    let empty = vm.run(&["vm", "config", "list"]);
    ok(&empty);
    assert_eq!(
        stdout(&empty),
        "(no config set; use `avocado vm config set <key> <value>`)\n"
    );
    ok(&vm.run(&["vm", "config", "set", "runtime.cpus", "3"]));
    let human = vm.run(&["vm", "config", "list"]);
    assert_eq!(stdout(&human), "runtime:\n  cpus: 3\n");
    let json = vm.run(&["vm", "config", "list", "--output", "json"]);
    assert_eq!(json_lines(&json), vec![json!({"runtime": {"cpus": 3}})]);
}

// ─── vm logs ─────────────────────────────────────────────────────────

#[test]
fn vm_logs_without_a_serial_log_names_the_path_and_the_status_hint() {
    let vm = Vm::new();
    let out = vm.run(&["vm", "logs"]);
    fails(
        &out,
        1,
        &format!(
            "no serial log at {} (is the VM running? `avocado vm status`)",
            vm.state().join("serial.log").display()
        ),
    );
}

#[test]
fn vm_logs_prints_the_serial_log_verbatim() {
    let vm = Vm::new();
    std::fs::create_dir_all(vm.state()).unwrap();
    std::fs::write(vm.state().join("serial.log"), "boot line 1\nboot line 2").unwrap();
    let out = vm.run(&["vm", "logs"]);
    ok(&out);
    assert_eq!(stdout(&out), "boot line 1\nboot line 2");
}

#[test]
fn vm_logs_follow_runs_tail_dash_f_on_the_log_and_passes_its_exit_status_through() {
    let mut vm = Vm::new();
    install(vm.bin_dir(), "tail", FAKE_TAIL);
    let tail_log = vm.log("tail.log");
    vm.set_env("FAKE_TAIL_LOG", &tail_log.to_string_lossy());
    vm.set_env("FAKE_TAIL_EXIT", "7");
    std::fs::create_dir_all(vm.state()).unwrap();
    std::fs::write(vm.state().join("serial.log"), "x").unwrap();

    let out = vm.run(&["vm", "logs", "--follow"]);
    assert_eq!(out.status.code(), Some(7), "{}", text(&out));
    assert_eq!(
        jsonl(&tail_log),
        vec![json!([
            "-f",
            vm.state().join("serial.log").to_string_lossy()
        ])]
    );
}

// ─── vm start / status / stop / shell ────────────────────────────────

#[test]
fn vm_status_when_stopped_names_the_state_dir_and_no_platform() {
    let vm = Vm::new();
    let out = vm.run(&["vm", "status"]);
    ok(&out);
    assert_eq!(
        stdout(&out),
        format!(
            "avocado-vm is not running.\n  state dir: {}\n",
            vm.state().display()
        )
    );
}

#[test]
fn vm_start_without_any_source_asks_for_an_update_or_a_vm_source() {
    let vm = Vm::new();
    let out = vm.run(&["vm", "start"]);
    fails(
        &out,
        1,
        "no avocado-vm install found. Run `avocado vm update` to install the latest release, \
         or pass `--vm-source <dir>` for a local build.",
    );
}

#[test]
fn vm_start_takes_the_source_from_env_then_from_the_last_one_used_and_stop_reports_it() {
    let mut vm = Vm::new();
    let src = vm.src.to_string_lossy().into_owned();
    let ws = vm.ws.to_string_lossy().into_owned();
    vm.set_env("AVOCADO_VM_DIR", &src);

    let out = vm.start_args(&["vm", "start", "--workspace", &ws, "--var-size", "8M"]);
    ok(&out);
    assert!(
        stdout(&out).contains(&format!("Starting avocado-vm from {src}")),
        "{}",
        text(&out)
    );
    assert!(
        stdout(&out).contains(&format!(
            "avocado-vm running (pid {}) on ssh 127.0.0.1:{}",
            vm.qemu_pid(),
            vm.ssh_port()
        )),
        "{}",
        text(&out)
    );

    let running = vm.run(&["vm", "status"]);
    ok(&running);
    assert_eq!(
        stdout(&running),
        format!(
            "avocado-vm running (pid {}, ssh 127.0.0.1:{})\n  platform: avocado-qemux86-64\n  architecture: x86_64\n  state dir: {}\n",
            vm.qemu_pid(),
            vm.ssh_port(),
            vm.state().display()
        )
    );

    let stopped = vm.run(&["vm", "stop"]);
    ok(&stopped);
    assert!(
        stdout(&stopped).contains("avocado-vm stopped."),
        "{}",
        text(&stopped)
    );
    let status = vm.run(&["vm", "status"]);
    assert!(
        stdout(&status).starts_with("avocado-vm is not running.\n"),
        "{}",
        text(&status)
    );
    assert!(
        stdout(&status).contains("  platform: avocado-qemux86-64\n"),
        "{}",
        text(&status)
    );

    // No flag and no env now: the source the last start recorded is booted.
    vm.env.retain(|(k, _)| k != "AVOCADO_VM_DIR");
    let again = vm.start_args(&["vm", "start", "--workspace", &ws, "--var-size", "8M"]);
    ok(&again);
    assert!(
        stdout(&again).contains(&format!("Starting avocado-vm from {src}")),
        "{}",
        text(&again)
    );
    vm.run(&["vm", "stop"]);
}

#[test]
fn vm_status_tags_an_idle_vm_as_hibernated_once_the_supervisor_paused_it() {
    let mut vm = Vm::new();
    vm.set_env("AVOCADO_VM_IDLE_HIBERNATE_SECS", "1");
    vm.start_ok(&[]);
    let paused = |vm: &Vm| {
        vm.qemu_records()
            .iter()
            .any(|r| r["kind"] == "qmp" && r["cmd"] == "stop")
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    while !paused(&vm) {
        assert!(
            std::time::Instant::now() < deadline,
            "the VM never hibernated"
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let out = vm.run(&["vm", "status"]);
    assert!(
        stdout(&out).starts_with(&format!(
            "avocado-vm running (pid {}, ssh 127.0.0.1:{}) (hibernated — wakes on next ssh/docker call)\n",
            vm.qemu_pid(),
            vm.ssh_port()
        )),
        "{}",
        text(&out)
    );
    vm.run(&["vm", "stop"]);
}

#[test]
fn vm_start_hands_each_dns_flag_to_the_guest_resolver() {
    let vm = Vm::new();
    let out = vm.start_ok(&["--dns", "9.9.9.9", "--dns", "8.8.4.4"]);
    let cmds = vm.ssh_commands();
    assert!(
        cmds.contains(&"resolvectl dns eth0 9.9.9.9 8.8.4.4".to_string()),
        "{cmds:?}\n{}",
        text(&out)
    );
    vm.run(&["vm", "stop"]);
}

#[test]
fn vm_start_failure_prints_the_last_forty_serial_lines_but_watch_does_not_repeat_them() {
    let mut vm = Vm::new();
    std::fs::create_dir_all(vm.state()).unwrap();
    let serial: String = (1..=45).map(|n| format!("serial-{n}\n")).collect();
    std::fs::write(vm.state().join("serial.log"), serial).unwrap();

    let out = vm.run(&["vm", "start", "--vm-source", "/not/a/dir"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    let err = stderr(&out);
    assert!(err.contains("--- last 40 lines of serial log ---"), "{err}");
    assert!(
        err.contains("serial-45") && err.contains("serial-6\n"),
        "{err}"
    );
    assert!(!err.contains("serial-5\n"), "{err}");

    // With --watch the user already saw the log tail, so none is appended.
    install(vm.bin_dir(), "tail", FAKE_TAIL);
    let tail_log = vm.log("tail.log");
    vm.set_env("FAKE_TAIL_LOG", &tail_log.to_string_lossy());
    let out = vm.run(&["vm", "start", "--vm-source", "/not/a/dir", "--watch"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        !stderr(&out).contains("last 40 lines of serial log"),
        "{}",
        text(&out)
    );
    assert!(
        stdout(&out).contains(&format!(
            "Watching serial log at {}",
            vm.state().join("serial.log").display()
        )),
        "{}",
        text(&out)
    );
}

#[test]
fn vm_start_watch_follows_the_whole_serial_log_while_the_vm_boots() {
    let mut vm = Vm::new();
    install(vm.bin_dir(), "tail", FAKE_TAIL);
    let tail_log = vm.log("tail.log");
    vm.set_env("FAKE_TAIL_LOG", &tail_log.to_string_lossy());
    vm.start_ok(&["-w"]);
    assert_eq!(
        jsonl(&tail_log),
        vec![json!([
            "-F",
            "-n",
            "+0",
            vm.state().join("serial.log").to_string_lossy()
        ])]
    );
    vm.run(&["vm", "stop"]);
}

#[test]
fn vm_shell_passes_the_remote_command_and_its_exit_status_through() {
    let mut vm = Vm::new();
    vm.fake_running();
    vm.rule("-r", 5, "", "");
    let out = vm.run(&["vm", "shell", "--", "uname", "-r"]);
    assert_eq!(out.status.code(), Some(5), "{}", text(&out));
    let argv = argv_of(&vm.ssh_calls()[0]);
    assert!(
        argv.ends_with(&[
            "root@127.0.0.1".to_string(),
            "uname".to_string(),
            "-r".to_string()
        ]),
        "{argv:?}"
    );

    // No command: an interactive session, whose success is success.
    let out = vm.run(&["vm", "shell"]);
    ok(&out);
    assert_eq!(
        argv_of(&vm.ssh_calls()[1]).last().unwrap(),
        "root@127.0.0.1"
    );
}

#[test]
fn vm_shell_when_nothing_runs_says_so() {
    let vm = Vm::new();
    fails(
        &vm.run(&["vm", "shell"]),
        1,
        "avocado-vm is not running (no pidfile)",
    );
}

// ─── vm rebuild ──────────────────────────────────────────────────────

#[test]
fn vm_rebuild_records_the_manifest_from_the_env_source_and_keeps_the_disks() {
    let mut vm = Vm::new();
    let src = vm.src.to_string_lossy().into_owned();
    vm.set_env("AVOCADO_VM_DIR", &src);
    std::fs::create_dir_all(vm.state()).unwrap();
    std::fs::write(vm.state().join("var.btrfs"), b"user-state").unwrap();
    std::fs::write(vm.state().join("data.qcow2"), b"user-data").unwrap();

    let out = vm.run(&["vm", "rebuild"]);
    ok(&out);
    assert!(
        stdout(&out).contains(&format!(
            "Refreshed manifest -> {}",
            vm.state().join("manifest.json").display()
        )),
        "{}",
        text(&out)
    );
    assert!(
        stdout(&out).contains("avocado-vm rebuilt."),
        "{}",
        text(&out)
    );
    assert_eq!(
        std::fs::read(vm.state().join("manifest.json")).unwrap(),
        std::fs::read(vm.src.join("manifest.json")).unwrap()
    );
    assert_eq!(
        std::fs::read_to_string(vm.state().join("artifact-dir")).unwrap(),
        src
    );
    assert_eq!(
        std::fs::read(vm.state().join("var.btrfs")).unwrap(),
        b"user-state"
    );
    assert_eq!(
        std::fs::read(vm.state().join("data.qcow2")).unwrap(),
        b"user-data"
    );
    assert!(!stdout(&out).contains("Removed"), "{}", text(&out));
}

#[test]
fn vm_rebuild_reset_data_removes_both_disks_and_warns_about_build_volumes() {
    let vm = Vm::new();
    let src = vm.src.to_string_lossy().into_owned();
    std::fs::create_dir_all(vm.state()).unwrap();
    std::fs::write(vm.state().join("var.btrfs"), b"user-state").unwrap();
    std::fs::write(vm.state().join("data.qcow2"), b"user-data").unwrap();

    let out = vm.run(&["vm", "rebuild", "--vm-source", &src, "--reset-data"]);
    ok(&out);
    let so = stdout(&out);
    assert!(
        so.contains("Removed data.qcow2 (will be re-seeded from the artifact on next start)."),
        "{so}"
    );
    assert!(
        so.contains("Removed var.btrfs (will be re-seeded from the artifact on next start)."),
        "{so}"
    );
    assert!(
        so.contains("Build volumes were deleted: run `avocado clean` in each project built before, ahead of its next build."),
        "{so}"
    );
    assert!(!vm.state().join("var.btrfs").exists());
    assert!(!vm.state().join("data.qcow2").exists());
}

#[test]
fn vm_rebuild_reset_data_with_no_disks_says_nothing_about_volumes() {
    let vm = Vm::new();
    let src = vm.src.to_string_lossy().into_owned();
    let out = vm.run(&["vm", "rebuild", "--vm-source", &src, "--reset-data"]);
    ok(&out);
    assert!(!stdout(&out).contains("Removed"), "{}", text(&out));
    assert!(!stdout(&out).contains("Build volumes"), "{}", text(&out));
}

#[test]
fn vm_rebuild_refuses_while_the_vm_runs_but_not_for_a_stale_pidfile() {
    let vm = Vm::new();
    let src = vm.src.to_string_lossy().into_owned();
    vm.fake_running();
    fails(
        &vm.run(&["vm", "rebuild", "--vm-source", &src]),
        1,
        &format!(
            "avocado-vm is running (pid {}); run `avocado vm stop` before rebuild",
            std::process::id()
        ),
    );
    assert!(!vm.state().join("manifest.json").exists());

    let mut dead = Command::new("true").spawn().unwrap();
    let pid = dead.id();
    dead.wait().unwrap();
    std::fs::write(vm.state().join("qemu.pid"), pid.to_string()).unwrap();
    ok(&vm.run(&["vm", "rebuild", "--vm-source", &src]));
}

#[test]
fn vm_rebuild_rejects_a_source_whose_artifact_no_longer_matches_its_sha() {
    let vm = Vm::new();
    let src = vm.src.to_string_lossy().into_owned();
    std::fs::write(vm.src.join("rootfs.erofs"), b"tampered").unwrap();
    let out = vm.run(&["vm", "rebuild", "--vm-source", &src]);
    fails(&out, 1, "manifest sha256 verification");
    assert!(
        stderr(&out).contains("sha256 mismatch for role 'rootfs'"),
        "{}",
        text(&out)
    );
    assert!(!vm.state().join("manifest.json").exists());

    let empty = vm.dir.path().join("empty");
    std::fs::create_dir_all(&empty).unwrap();
    fails(
        &vm.run(&["vm", "rebuild", "--vm-source", &empty.to_string_lossy()]),
        1,
        &format!("load manifest at {}", empty.join("manifest.json").display()),
    );
}

// ─── vm reset ────────────────────────────────────────────────────────

fn seed_reset(vm: &Vm) {
    let src = vm.src.to_string_lossy().into_owned();
    ok(&vm.run(&["vm", "rebuild", "--vm-source", &src]));
    std::fs::write(
        vm.state().join("var.btrfs"),
        b"stale-user-state-longer-than-seed",
    )
    .unwrap();
}

#[test]
fn vm_reset_without_a_recorded_artifact_dir_says_which_commands_record_one() {
    let vm = Vm::new();
    fails(
        &vm.run(&["vm", "reset", "--yes"]),
        1,
        &format!(
            "no recorded artifact dir at {}. Run `avocado vm start --vm-source <dir>` or `avocado vm update` first.",
            vm.state().join("artifact-dir").display()
        ),
    );
    std::fs::create_dir_all(vm.state()).unwrap();
    std::fs::write(vm.state().join("artifact-dir"), "  \n").unwrap();
    fails(
        &vm.run(&["vm", "reset", "--yes"]),
        1,
        "no recorded artifact dir at",
    );
}

#[test]
fn vm_reset_names_a_manifest_without_a_var_artifact_and_a_missing_seed_file() {
    let vm = Vm::new();
    seed_reset(&vm);
    let manifest_path = vm.src.join("manifest.json");
    let original = std::fs::read_to_string(&manifest_path).unwrap();

    std::fs::remove_file(vm.src.join("var.btrfs")).unwrap();
    fails(
        &vm.run(&["vm", "reset", "--yes"]),
        1,
        &format!(
            "seed var artifact {} is missing — re-run `avocado vm update` to fetch it.",
            vm.src.join("var.btrfs").display()
        ),
    );
    assert_eq!(
        std::fs::read(vm.state().join("var.btrfs")).unwrap(),
        b"stale-user-state-longer-than-seed"
    );

    let mut manifest: Value = serde_json::from_str(&original).unwrap();
    manifest["artifacts"].as_object_mut().unwrap().remove("var");
    std::fs::write(&manifest_path, manifest.to_string()).unwrap();
    fails(
        &vm.run(&["vm", "reset", "--yes"]),
        1,
        &format!(
            "manifest at {} has no `var` artifact — nothing to reset to.",
            manifest_path.display()
        ),
    );
}

#[test]
fn vm_reset_yes_replaces_var_with_the_seed_and_leaves_a_stopped_vm_stopped() {
    let vm = Vm::new();
    seed_reset(&vm);
    let out = vm.run(&["vm", "reset", "--yes"]);
    ok(&out);
    let so = stdout(&out);
    assert!(
        so.contains("avocado vm reset: var.btrfs replaced with seed (14 bytes)."),
        "{so}"
    );
    assert!(
        so.contains("avocado vm reset: Build volumes were deleted: run `avocado clean`"),
        "{so}"
    );
    assert!(!so.contains("stopping VM"), "{so}");
    assert!(!so.contains("restarting VM"), "{so}");
    assert_eq!(
        std::fs::read(vm.state().join("var.btrfs")).unwrap(),
        b"seed-var-image"
    );
    assert!(vm.qemu_records().is_empty());
}

#[test]
fn vm_reset_asks_first_and_only_the_word_reset_proceeds() {
    let vm = Vm::new();
    seed_reset(&vm);
    let stale = std::fs::read(vm.state().join("var.btrfs")).unwrap();

    let out = vm.run_stdin(&["vm", "reset"], "no\n");
    fails(&out, 1, "aborted by user");
    let so = stdout(&out);
    assert!(
        so.contains(&format!(
            "  will delete  {}",
            vm.state().join("var.btrfs").display()
        )),
        "{so}"
    );
    assert!(
        so.contains(&format!(
            "  will seed from  {}",
            vm.src.join("var.btrfs").display()
        )),
        "{so}"
    );
    assert!(so.contains("Type 'reset' to confirm: "), "{so}");
    assert!(!so.contains("currently running"), "{so}");
    assert_eq!(std::fs::read(vm.state().join("var.btrfs")).unwrap(), stale);

    let out = vm.run_stdin(&["vm", "reset"], "reset\n");
    ok(&out);
    assert_eq!(
        std::fs::read(vm.state().join("var.btrfs")).unwrap(),
        b"seed-var-image"
    );
}

#[test]
fn vm_reset_of_a_running_vm_stops_it_swaps_var_and_boots_it_again() {
    let vm = Vm::new();
    vm.start_ok(&[]);
    std::fs::write(
        vm.state().join("var.btrfs"),
        b"dirty-state-in-the-running-vm",
    )
    .unwrap();
    let first_pid = vm.qemu_pid();

    let out = vm.run_stdin(&["vm", "reset"], "reset\n");
    ok(&out);
    let so = stdout(&out);
    assert!(
        so.contains("VM is currently running and will be stopped + restarted."),
        "{so}"
    );
    assert!(so.contains("avocado vm reset: stopping VM…"), "{so}");
    assert!(so.contains("avocado vm reset: restarting VM…"), "{so}");
    let argv_records = vm
        .qemu_records()
        .iter()
        .filter(|r| r["kind"] == "argv")
        .count();
    assert_eq!(
        argv_records, 2,
        "QEMU was launched once before and once after"
    );
    assert_ne!(vm.qemu_pid(), first_pid);
    // The disk is sparse and grown to the start's var size: read only the head.
    let mut head = [0u8; 14];
    std::fs::File::open(vm.state().join("var.btrfs"))
        .unwrap()
        .read_exact(&mut head)
        .unwrap();
    assert_eq!(&head, b"seed-var-image", "var was reseeded");
    vm.run(&["vm", "stop"]);
}

// ─── loopback HTTP ───────────────────────────────────────────────────

struct Seen {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

struct Http {
    base: String,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl Http {
    fn requests(&self) -> Vec<(String, String)> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .map(|s| (s.method.clone(), s.path.clone()))
            .collect()
    }

    fn paths(&self) -> Vec<String> {
        self.requests().into_iter().map(|(_, p)| p).collect()
    }

    fn header(&self, i: usize, name: &str) -> Option<String> {
        self.seen.lock().unwrap()[i]
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    }

    fn body(&self, i: usize) -> Value {
        serde_json::from_slice(&self.seen.lock().unwrap()[i].body).unwrap()
    }
}

/// Serve `path -> (status, body)` on a loopback port, one thread per
/// connection; unknown paths 404. `routes` gets the base URL, so a reply can
/// point back at this server.
fn serve(routes: impl FnOnce(&str) -> Vec<(String, u16, Vec<u8>)>) -> Http {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let routes = Arc::new(routes(&base));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    std::thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let routes = Arc::clone(&routes);
            let log = Arc::clone(&log);
            std::thread::spawn(move || handle(conn, &routes, &log));
        }
    });
    Http { base, seen }
}

fn handle(mut conn: TcpStream, routes: &[(String, u16, Vec<u8>)], log: &Mutex<Vec<Seen>>) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        match conn.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.lines();
    let mut first = lines.next().unwrap_or("").split_whitespace();
    let method = first.next().unwrap_or("").to_string();
    let path = first.next().unwrap_or("").to_string();
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    let want: usize = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < want {
        match conn.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
        }
    }
    log.lock().unwrap().push(Seen {
        method,
        path: path.clone(),
        headers,
        body,
    });
    let (status, payload) = routes
        .iter()
        .find(|(p, _, _)| *p == path)
        .map(|(_, s, b)| (*s, b.clone()))
        .unwrap_or((404, b"not found".to_vec()));
    let head = format!(
        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    let _ = conn.write_all(head.as_bytes());
    let _ = conn.write_all(&payload);
}

// ─── vm update ───────────────────────────────────────────────────────

fn host_platform() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "avocado-qemuarm64",
        _ => "avocado-qemux86-64",
    }
}

/// role, file, bytes, seed_only
type Files = Vec<(&'static str, &'static str, Vec<u8>, bool)>;

fn release_files(tag: &str) -> Files {
    vec![
        (
            "kernel",
            "bzImage",
            format!("kernel-{tag}").into_bytes(),
            false,
        ),
        (
            "initramfs",
            "initramfs.cpio",
            format!("initramfs-{tag}").into_bytes(),
            false,
        ),
        (
            "rootfs",
            "rootfs.erofs",
            format!("rootfs-{tag}").into_bytes(),
            false,
        ),
        ("var", "var.btrfs", format!("var-{tag}").into_bytes(), true),
    ]
}

fn manifest_json(version: &str, platform: &str, files: &Files) -> Value {
    let mut artifacts = serde_json::Map::new();
    for (role, file, bytes, seed_only) in files {
        let mut art =
            json!({"file": file, "sha256": sha_hex(bytes), "type": "blob", "size": bytes.len()});
        if *seed_only {
            art["update_policy"] = json!("seed_only");
        }
        artifacts.insert((*role).into(), art);
    }
    json!({
        "format": "avocado-direct",
        "format_version": 1,
        "version": version,
        "platform": platform,
        "architecture": "x86_64",
        "artifacts": artifacts,
        "cmdline_default": "console=ttyS0",
    })
}

fn pointer_json(base: &str, channel: &str, version: &str, min_cli: Option<&str>) -> Value {
    let mut p = json!({
        "channel": channel,
        "version": version,
        "released_at": "2026-08-14T00:00:00Z",
        "platforms": {
            host_platform(): {
                "manifest_url": format!("{base}/{version}/manifest.json"),
                "base_url": format!("{base}/{version}/files/"),
            }
        },
    });
    if let Some(m) = min_cli {
        p["min_cli_version"] = json!(m);
    }
    p
}

/// A release channel on loopback: `stable.json`, the version's manifest and
/// its artifact files.
fn channel(version: &'static str, files: Files, min_cli: Option<&'static str>) -> Http {
    serve(move |base| {
        let mut routes = vec![
            (
                "/stable.json".to_string(),
                200,
                pointer_json(base, "stable", version, min_cli)
                    .to_string()
                    .into_bytes(),
            ),
            (
                format!("/{version}/manifest.json"),
                200,
                manifest_json(version, host_platform(), &files)
                    .to_string()
                    .into_bytes(),
            ),
        ];
        for (_, file, bytes, _) in &files {
            routes.push((format!("/{version}/files/{file}"), 200, bytes.clone()));
        }
        routes
    })
}

/// A managed install already on disk at `version`, as an earlier `vm update`
/// would have left it.
fn preinstall(vm: &Vm, version: &str, files: &Files) {
    let dir = vm.state().join("install");
    std::fs::create_dir_all(&dir).unwrap();
    for (_, file, bytes, _) in files {
        std::fs::write(dir.join(file), bytes).unwrap();
    }
    std::fs::write(
        dir.join("manifest.json"),
        manifest_json(version, host_platform(), files).to_string(),
    )
    .unwrap();
}

fn update_vm(srv: &Http) -> Vm {
    let mut vm = Vm::new();
    vm.set_env("AVOCADO_VM_CHANNEL_URL_BASE", &srv.base);
    vm
}

#[test]
fn vm_update_check_reports_the_available_release_without_downloading_anything() {
    let srv = channel("2.0.0", release_files("v2"), None);
    let vm = update_vm(&srv);
    let out = vm.run(&["--offline", "vm", "update", "--check"]);
    ok(&out);
    let so = stdout(&out);
    assert!(
        so.contains("avocado vm: 2.0.0 available (you have (not installed))."),
        "{so}"
    );
    assert!(so.contains("  channel:      stable\n"), "{so}");
    assert!(
        so.contains("  released_at:  2026-08-14T00:00:00Z\n"),
        "{so}"
    );
    assert!(so.contains("Run `avocado vm update` to apply."), "{so}");
    assert_eq!(
        srv.paths(),
        vec!["/stable.json"],
        "only the channel pointer was fetched"
    );
    assert!(!vm.state().join("install").join("bzImage").exists());
}

#[test]
fn vm_update_check_json_carries_installed_and_remote_versions() {
    let srv = channel("2.0.0", release_files("v2"), None);
    let vm = update_vm(&srv);
    preinstall(&vm, "1.0.0", &release_files("v1"));
    let out = vm.run(&["--offline", "vm", "update", "--check", "--output", "json"]);
    ok(&out);
    assert_eq!(
        json_lines(&out),
        vec![json!({
            "channel": "stable",
            "installed": "1.0.0",
            "remote": "2.0.0",
            "released_at": "2026-08-14T00:00:00Z",
            "update_available": true,
        })]
    );
}

#[test]
fn vm_update_when_current_says_so_in_both_formats_and_selects_the_install_unless_checking() {
    let srv = channel("2.0.0", release_files("v2"), None);
    let vm = update_vm(&srv);
    preinstall(&vm, "2.0.0", &release_files("v2"));

    let human = vm.run(&["--offline", "vm", "update", "--check"]);
    ok(&human);
    assert!(
        stdout(&human).contains("avocado vm: 2.0.0 is current (channel stable)."),
        "{}",
        text(&human)
    );
    assert!(
        !vm.state().join("artifact-dir").exists(),
        "--check selects nothing"
    );

    let json = vm.run(&["--offline", "vm", "update", "--output", "json"]);
    ok(&json);
    assert_eq!(
        json_lines(&json),
        vec![
            json!({"channel": "stable", "installed": "2.0.0", "remote": null, "update_available": false})
        ]
    );
    assert_eq!(
        std::fs::read_to_string(vm.state().join("artifact-dir")).unwrap(),
        vm.state().join("install").to_string_lossy()
    );
}

#[test]
fn vm_update_with_an_unreachable_channel_reads_as_nothing_to_compare() {
    // Nothing listens on the discard port: the check cannot run.
    let mut vm = Vm::new();
    vm.set_env("AVOCADO_VM_CHANNEL_URL_BASE", "http://127.0.0.1:9");
    let out = vm.run(&["--offline", "vm", "update"]);
    ok(&out);
    assert_eq!(
        stdout(&out),
        "avocado vm: no installed manifest; nothing to compare against.\n"
    );
}

#[test]
fn vm_update_refuses_a_release_that_needs_a_newer_cli_and_json_says_why_first() {
    let srv = channel("2.0.0", release_files("v2"), Some("999.0.0"));
    let vm = update_vm(&srv);
    let human = vm.run(&["--offline", "vm", "update", "--yes"]);
    fails(
        &human,
        1,
        "VM release 2.0.0 requires avocado-cli >= 999.0.0",
    );
    assert!(
        stderr(&human).contains("Run `avocado upgrade` to update the CLI first."),
        "{}",
        text(&human)
    );

    let json = vm.run(&["--offline", "vm", "update", "--yes", "--output", "json"]);
    assert_eq!(json.status.code(), Some(1), "{}", text(&json));
    let lines = json_lines(&json);
    assert_eq!(lines.len(), 1, "{}", text(&json));
    assert_eq!(lines[0]["cli_too_old"], json!(true));
    assert_eq!(lines[0]["update_available"], json!(true));
    assert_eq!(lines[0]["remote"], json!("2.0.0"));
    assert_eq!(lines[0]["channel"], json!("stable"));
    assert!(lines[0]["message"].as_str().unwrap().contains("999.0.0"));
    assert!(
        stderr(&json).contains("requires avocado-cli >= 999.0.0"),
        "{}",
        text(&json)
    );
    assert!(!srv.paths().iter().any(|p| p.ends_with("manifest.json")));
}

#[test]
fn vm_update_first_install_downloads_every_artifact_verifies_and_records_the_install() {
    let files = release_files("v2");
    let srv = channel("2.0.0", files.clone(), None);
    let vm = update_vm(&srv);
    let out = vm.run(&["--offline", "vm", "update", "--yes"]);
    ok(&out);
    assert!(
        stdout(&out).contains("avocado vm update: updated to 2.0.0."),
        "{}",
        text(&out)
    );

    let install = vm.state().join("install");
    for (_, file, bytes, _) in &files {
        assert_eq!(&std::fs::read(install.join(file)).unwrap(), bytes, "{file}");
    }
    let installed: Value =
        serde_json::from_slice(&std::fs::read(install.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(installed, manifest_json("2.0.0", host_platform(), &files));
    assert_eq!(
        std::fs::read(vm.state().join("manifest.json")).unwrap(),
        std::fs::read(install.join("manifest.json")).unwrap()
    );
    assert_eq!(
        std::fs::read_to_string(vm.state().join("artifact-dir")).unwrap(),
        install.to_string_lossy()
    );
    // First install has nothing to carry forward: no state sync is owed.
    assert!(
        !vm.config_yaml().contains("pending_var_seed_sha"),
        "{}",
        vm.config_yaml()
    );
    assert!(
        !stdout(&out).contains("new Avocado extensions"),
        "{}",
        text(&out)
    );
    let mut leftovers: Vec<_> = std::fs::read_dir(&install)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    leftovers.sort();
    assert_eq!(
        leftovers,
        [
            "bzImage",
            "initramfs.cpio",
            "manifest.json",
            "rootfs.erofs",
            "staging",
            "var.btrfs"
        ]
    );
    assert_eq!(
        std::fs::read_dir(install.join("staging")).unwrap().count(),
        0,
        "the per-version staging dir was cleaned up"
    );
}

#[test]
fn vm_update_json_mode_streams_a_start_and_a_completion_event_per_artifact() {
    let files = release_files("v2");
    let srv = channel("2.0.0", files.clone(), None);
    let vm = update_vm(&srv);
    let out = vm.run(&["--offline", "vm", "update", "--yes", "--output", "json"]);
    ok(&out);
    let events = json_lines(&out);
    for (_, file, bytes, _) in &files {
        let started: Vec<_> = events
            .iter()
            .filter(|e| e["event"] == "download_started" && e["file"] == *file)
            .collect();
        assert_eq!(started.len(), 1, "{file}: {events:?}");
        assert_eq!(started[0]["size"], json!(bytes.len()));
        assert_eq!(started[0]["total"], json!(4));
        let done: Vec<_> = events
            .iter()
            .filter(|e| e["event"] == "download_completed" && e["file"] == *file)
            .collect();
        assert_eq!(done.len(), 1, "{file}: {events:?}");
        assert_eq!(done[0]["bytes"], json!(bytes.len()));
        assert_eq!(done[0]["total"], json!(4));
        assert!(started[0]["index"].as_u64().unwrap() >= 1);
    }
}

#[test]
fn vm_update_in_json_mode_never_prompts_and_changes_nothing_without_yes() {
    let srv = channel("2.0.0", release_files("v2"), None);
    let vm = update_vm(&srv);
    let out = vm.run(&["--offline", "vm", "update", "--output", "json"]);
    fails(
        &out,
        1,
        "refusing to prompt in --output json mode; re-run with --yes",
    );
    assert!(!vm.state().join("install").join("bzImage").exists());
    assert!(
        !srv.paths().iter().any(|p| p.contains("/files/")),
        "{:?}",
        srv.paths()
    );
}

#[test]
fn vm_update_prompt_aborts_on_anything_but_yes_and_proceeds_on_y() {
    let srv = channel("2.0.0", release_files("v2"), None);
    let vm = update_vm(&srv);

    let no = vm.run_stdin(&["--offline", "vm", "update"], "n\n");
    fails(&no, 1, "aborted by user");
    let so = stdout(&no);
    assert!(
        so.contains("avocado vm update: (not installed) -> 2.0.0"),
        "{so}"
    );
    assert!(so.contains("Proceed? [y/N] "), "{so}");
    assert!(!vm.state().join("install").join("bzImage").exists());

    let yes = vm.run_stdin(&["--offline", "vm", "update"], "Y\n");
    ok(&yes);
    assert_eq!(
        std::fs::read(vm.state().join("install").join("bzImage")).unwrap(),
        b"kernel-v2"
    );
}

#[test]
fn vm_update_fetches_only_changed_artifacts_and_schedules_a_var_seed_sync_when_the_disk_exists() {
    let mut v2 = release_files("v2");
    v2[2].2 = b"rootfs-v1".to_vec(); // rootfs unchanged between releases
    let srv = channel("2.0.0", v2.clone(), None);
    let vm = update_vm(&srv);
    preinstall(&vm, "1.0.0", &release_files("v1"));
    std::fs::write(vm.state().join("var.btrfs"), b"live-user-disk").unwrap();

    let out = vm.run_stdin(&["--offline", "vm", "update"], "y\n");
    ok(&out);
    let so = stdout(&out);
    assert!(so.contains("avocado vm update: 1.0.0 -> 2.0.0"), "{so}");
    assert!(
        so.contains("This release ships new system extensions."),
        "{so}"
    );
    assert!(
        so.contains("avocado vm update: the VM will pick up the new Avocado extensions on its next start; installed SDKs, Docker volumes and /data are kept."),
        "{so}"
    );
    let fetched: Vec<String> = srv
        .paths()
        .into_iter()
        .filter(|p| p.contains("/files/"))
        .collect();
    assert!(
        !fetched.iter().any(|p| p.ends_with("rootfs.erofs")),
        "{fetched:?}"
    );
    assert_eq!(fetched.len(), 3, "{fetched:?}");
    assert_eq!(
        std::fs::read(vm.state().join("var.btrfs")).unwrap(),
        b"live-user-disk"
    );
    assert_eq!(
        std::fs::read(vm.state().join("install").join("var.btrfs")).unwrap(),
        b"var-v2"
    );
    let cfg = vm.run(&["vm", "config", "get", "runtime.pending_var_seed_sha"]);
    assert_eq!(stdout(&cfg), format!("{}\n", sha_hex(b"var-v2")));
}

#[test]
fn vm_update_json_announces_a_pending_var_seed_sync_as_an_event() {
    let srv = channel("2.0.0", release_files("v2"), None);
    let vm = update_vm(&srv);
    preinstall(&vm, "1.0.0", &release_files("v1"));
    std::fs::write(vm.state().join("var.btrfs"), b"live-user-disk").unwrap();
    let out = vm.run(&["--offline", "vm", "update", "--yes", "--output", "json"]);
    ok(&out);
    assert!(
        json_lines(&out)
            .contains(&json!({"event": "var_seed_sync_pending", "reason": "vm_image_updated"})),
        "{}",
        text(&out)
    );
    assert!(!stdout(&out).contains("will pick up"), "{}", text(&out));
}

#[test]
fn vm_update_owes_no_var_sync_when_the_live_disk_does_not_exist_yet() {
    let srv = channel("2.0.0", release_files("v2"), None);
    let vm = update_vm(&srv);
    preinstall(&vm, "1.0.0", &release_files("v1"));
    let out = vm.run(&["--offline", "vm", "update", "--yes"]);
    ok(&out);
    assert!(
        !vm.config_yaml().contains("pending_var_seed_sha"),
        "{}",
        vm.config_yaml()
    );
    assert!(
        !stdout(&out).contains("new Avocado extensions"),
        "{}",
        text(&out)
    );
}

#[test]
fn vm_update_refetches_a_missing_seed_but_owes_no_sync_for_an_unchanged_one() {
    let srv = channel("2.0.1", release_files("v1"), None);
    let vm = update_vm(&srv);
    preinstall(&vm, "2.0.0", &release_files("v1"));
    std::fs::write(vm.state().join("var.btrfs"), b"live-user-disk").unwrap();
    std::fs::remove_file(vm.state().join("install").join("var.btrfs")).unwrap();

    let out = vm.run(&["--offline", "vm", "update", "--yes"]);
    ok(&out);
    let fetched: Vec<String> = srv
        .paths()
        .into_iter()
        .filter(|p| p.contains("/files/"))
        .collect();
    assert_eq!(fetched, vec!["/2.0.1/files/var.btrfs"]);
    assert_eq!(
        std::fs::read(vm.state().join("install").join("var.btrfs")).unwrap(),
        b"var-v1"
    );
    assert!(
        !vm.config_yaml().contains("pending_var_seed_sha"),
        "{}",
        vm.config_yaml()
    );
}

#[test]
fn vm_update_with_every_artifact_current_downloads_nothing_and_selects_the_install() {
    let srv = channel("2.0.1", release_files("v1"), None);
    let vm = update_vm(&srv);
    preinstall(&vm, "2.0.0", &release_files("v1"));
    let out = vm.run(&["--offline", "vm", "update", "--yes"]);
    ok(&out);
    assert!(
        stdout(&out)
            .contains("avocado vm update: nothing to download (all artifacts already current)."),
        "{}",
        text(&out)
    );
    assert!(!srv.paths().iter().any(|p| p.contains("/files/")));
    assert_eq!(
        std::fs::read_to_string(vm.state().join("artifact-dir")).unwrap(),
        vm.state().join("install").to_string_lossy()
    );
}

#[test]
fn vm_update_names_the_platforms_a_channel_does_advertise() {
    let srv = channel("2.0.0", release_files("v2"), None);
    let vm = update_vm(&srv);
    let files = release_files("v1");
    let dir = vm.state().join("install");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("manifest.json"),
        manifest_json("1.0.0", "avocado-other", &files).to_string(),
    )
    .unwrap();
    let out = vm.run(&["--offline", "vm", "update", "--yes"]);
    fails(
        &out,
        1,
        &format!(
            "channel 'stable' does not advertise platform 'avocado-other' (available: {})",
            host_platform()
        ),
    );
}

#[test]
fn vm_update_rejects_a_download_whose_sha_differs_and_keeps_the_install_untouched() {
    let files = release_files("v2");
    let mut served = files.clone();
    served[0].2 = b"corrupted-in-transit".to_vec();
    // The manifest promises `files`; the file route serves `served`.
    let srv = serve(|base| {
        let mut routes = vec![
            (
                "/stable.json".to_string(),
                200,
                pointer_json(base, "stable", "2.0.0", None)
                    .to_string()
                    .into_bytes(),
            ),
            (
                "/2.0.0/manifest.json".to_string(),
                200,
                manifest_json("2.0.0", host_platform(), &files)
                    .to_string()
                    .into_bytes(),
            ),
        ];
        for (_, file, bytes, _) in &served {
            routes.push((format!("/2.0.0/files/{file}"), 200, bytes.clone()));
        }
        routes
    });
    let vm = update_vm(&srv);
    preinstall(&vm, "1.0.0", &release_files("v1"));
    let out = vm.run(&["--offline", "vm", "update", "--yes"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        stderr(&out).contains("staged artifact sha256 mismatch"),
        "{}",
        text(&out)
    );
    assert_eq!(
        std::fs::read(vm.state().join("install").join("bzImage")).unwrap(),
        b"kernel-v1"
    );
    let installed: Value = serde_json::from_slice(
        &std::fs::read(vm.state().join("install").join("manifest.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(installed["version"], json!("1.0.0"));
}

#[test]
fn vm_update_names_the_artifact_whose_download_failed() {
    let files = release_files("v2");
    let srv = serve(|base| {
        vec![
            (
                "/stable.json".to_string(),
                200,
                pointer_json(base, "stable", "2.0.0", None)
                    .to_string()
                    .into_bytes(),
            ),
            (
                "/2.0.0/manifest.json".to_string(),
                200,
                manifest_json("2.0.0", host_platform(), &files)
                    .to_string()
                    .into_bytes(),
            ),
        ]
    });
    let vm = update_vm(&srv);
    let out = vm.run(&["--offline", "vm", "update", "--yes"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    let err = stderr(&out);
    assert!(err.contains("downloading "), "{err}");
    assert!(err.contains("404"), "{err}");
    assert!(
        !vm.state().join("manifest.json").exists(),
        "no install is recorded"
    );
}

#[test]
fn vm_update_reads_the_channel_from_the_user_config_and_the_flag_beats_it() {
    let srv = serve(|base| {
        vec![(
            "/beta.json".to_string(),
            200,
            pointer_json(base, "beta", "3.0.0", None)
                .to_string()
                .into_bytes(),
        )]
    });
    let vm = update_vm(&srv);
    std::fs::create_dir_all(vm.home.join(".avocado")).unwrap();
    std::fs::write(
        vm.home.join(".avocado").join("config.yaml"),
        "vm:\n  channel: beta\n",
    )
    .unwrap();
    let out = vm.run(&["--offline", "vm", "update", "--check"]);
    ok(&out);
    assert!(
        stdout(&out).contains("avocado vm: 3.0.0 available"),
        "{}",
        text(&out)
    );
    assert!(
        stdout(&out).contains("  channel:      beta\n"),
        "{}",
        text(&out)
    );
    assert_eq!(srv.paths(), vec!["/beta.json"]);

    let other = vm.run(&[
        "--offline",
        "vm",
        "update",
        "--check",
        "--channel",
        "stable",
    ]);
    ok(&other);
    assert_eq!(srv.paths(), vec!["/beta.json", "/stable.json"]);
    assert!(
        stdout(&other).contains("no installed manifest; nothing to compare against."),
        "stable 404s, so the check cannot run: {}",
        text(&other)
    );
}

#[test]
fn vm_update_of_a_running_vm_stops_it_swaps_the_install_and_boots_it_again() {
    // The artifacts the running VM booted from are the ones the channel serves.
    let mut vm = Vm::new();
    let files: Files = vec![
        ("kernel", "bzImage", b"kernel-bytes".to_vec(), false),
        (
            "initramfs",
            "initramfs.cpio",
            b"initramfs-bytes".to_vec(),
            false,
        ),
        ("rootfs", "rootfs.erofs", b"rootfs-bytes".to_vec(), false),
        ("var", "var.btrfs", b"seed-var-image".to_vec(), true),
    ];
    let srv = serve(|base| {
        let mut routes = vec![
            (
                "/stable.json".to_string(),
                200,
                pointer_json(base, "stable", "2.0.0", None)
                    .to_string()
                    .into_bytes(),
            ),
            (
                "/2.0.0/manifest.json".to_string(),
                200,
                // Same bytes as the installed boot set, but a new cmdline: the
                // sha of every artifact is unchanged so only a re-manifest follows.
                std::fs::read(vm.src.join("manifest.json")).unwrap(),
            ),
        ];
        for (_, file, bytes, _) in &files {
            routes.push((format!("/2.0.0/files/{file}"), 200, bytes.clone()));
        }
        routes
    });
    vm.set_env("AVOCADO_VM_CHANNEL_URL_BASE", &srv.base);
    vm.start_ok(&[]);
    let first_pid = vm.qemu_pid();
    // Make the installed manifest absent so every artifact is fetched.
    let out = vm.run(&["--offline", "vm", "update", "--yes"]);
    ok(&out);
    let so = stdout(&out);
    assert!(so.contains("avocado vm update: stopping VM…"), "{so}");
    assert!(so.contains("avocado vm update: restarting VM…"), "{so}");
    assert!(so.contains("avocado vm update: updated to 1.2.3."), "{so}");
    assert_ne!(vm.qemu_pid(), first_pid);
    assert_eq!(
        vm.qemu_records()
            .iter()
            .filter(|r| r["kind"] == "argv")
            .count(),
        2
    );
    assert_eq!(
        std::fs::read(vm.state().join("install").join("bzImage")).unwrap(),
        b"kernel-bytes"
    );
    vm.run(&["vm", "stop"]);
}

// ─── vm connect ──────────────────────────────────────────────────────

const STATE_FILE: &str = "/var/lib/avocado-conn/claimed_state.json";
const CLAIMED: &str = r#"{"device_id":"dev-9","claimed_at":"2026-12-01T10:00:00Z"}"#;

/// A VM that looks running, with ssh recording stdin and the Connect login
/// supplied through the environment (no credentials file).
fn connect_vm(api: &str) -> Vm {
    let mut vm = Vm::new();
    vm.fake_running();
    vm.set_env("FAKE_SSH_RECORD_STDIN", "1");
    vm.set_env("AVOCADO_CONNECT_TOKEN", "api-token");
    vm.set_env("AVOCADO_CONNECT_URL", api);
    vm
}

fn claim_token_reply(kind: Option<&str>, token: Option<&str>) -> Vec<(String, u16, Vec<u8>)> {
    let mut data = json!({"id": "ct-1", "name": "n"});
    if let Some(k) = kind {
        data["kind"] = json!(k);
    }
    if let Some(t) = token {
        data["token"] = json!(t);
    }
    vec![(
        "/api/orgs/org-1/claim_tokens".to_string(),
        201,
        json!({"data": data}).to_string().into_bytes(),
    )]
}

/// The remote command of the ssh call that installs avocado-conn's config.
fn install_call(vm: &Vm) -> Value {
    vm.ssh_calls()
        .into_iter()
        .find(|c| {
            argv_of(c)
                .last()
                .unwrap()
                .contains("mkdir -p /var/lib/avocado-conn")
        })
        .expect("an ssh call installed the avocado-conn config")
}

#[test]
fn vm_connect_commands_need_a_running_vm() {
    let vm = Vm::new();
    for args in [
        &["vm", "connect"][..],
        &["vm", "connect", "--status"],
        &["vm", "connect", "--disconnect"],
    ] {
        fails(
            &vm.run(args),
            1,
            "the VM is not running; start it first (`avocado vm start` or `avocado vm service install`)",
        );
    }
}

#[test]
fn vm_connect_status_reports_the_claimed_device_or_that_it_is_not_connected() {
    let mut vm = Vm::new();
    vm.fake_running();
    vm.rule(
        "systemctl is-active avocado-conn",
        0,
        &format!("active\n{CLAIMED}\n"),
        "",
    );
    let out = vm.run(&["vm", "connect", "--status"]);
    ok(&out);
    assert_eq!(
        stdout(&out),
        "connected: device dev-9 (avocado-conn active, claimed 2026-12-01T10:00:00Z)\n"
    );

    vm.rule("systemctl is-active avocado-conn", 0, "inactive\n", "");
    assert_eq!(
        stdout(&vm.run(&["vm", "connect", "--status"])),
        "not connected (avocado-conn inactive)\n"
    );
    vm.rule("systemctl is-active avocado-conn", 0, "", "");
    assert_eq!(
        stdout(&vm.run(&["vm", "connect", "--status"])),
        "not connected (avocado-conn inactive)\n"
    );
}

#[test]
fn vm_connect_disconnect_stops_avocado_conn_and_removes_only_its_credentials() {
    let vm = Vm::new();
    vm.fake_running();
    let out = vm.run(&["vm", "connect", "--disconnect"]);
    ok(&out);
    assert!(
        stdout(&out)
            .contains("VM disconnected locally. Delete its record in Connect to remove it there."),
        "{}",
        text(&out)
    );
    assert_eq!(
        vm.ssh_commands(),
        vec![format!(
            "systemctl stop avocado-conn 2>/dev/null; rm -f /var/lib/avocado-conn/config.toml {STATE_FILE}"
        )]
    );
}

#[test]
fn vm_connect_refuses_a_second_claim_unless_forced() {
    let api = serve(|_| claim_token_reply(Some("vm"), Some("CLAIM-SECRET")));
    let mut vm = connect_vm(&api.base);
    vm.rule(
        "test -f /var/lib/avocado-conn/claimed_state.json",
        0,
        "claimed\n",
        "",
    );
    let out = vm.run(&["vm", "connect", "--org", "org-1"]);
    fails(
        &out,
        1,
        "this VM is already connected (`avocado vm connect --status`); use --force to claim again",
    );
    assert!(api.requests().is_empty(), "no token was minted");

    vm.rule(
        "cat /var/lib/avocado-conn/claimed_state.json",
        0,
        CLAIMED,
        "",
    );
    let forced = vm.run(&["vm", "connect", "--org", "org-1", "--force"]);
    ok(&forced);
    assert_eq!(api.requests().len(), 1);
}

#[test]
fn vm_connect_without_a_login_says_how_to_log_in() {
    let mut vm = Vm::new();
    vm.fake_running();
    vm.set_env("FAKE_SSH_RECORD_STDIN", "1");
    fails(
        &vm.run(&["vm", "connect", "--org", "org-1"]),
        1,
        "Not logged in. Run 'avocado connect auth login'",
    );
}

#[test]
fn vm_connect_needs_an_org_when_the_profile_has_none() {
    let api = serve(|_| claim_token_reply(Some("vm"), Some("t")));
    let vm = connect_vm(&api.base);
    fails(
        &vm.run(&["vm", "connect"]),
        1,
        "no organization: pass --org or log in with an org-scoped profile",
    );
    assert!(api.requests().is_empty());
}

#[test]
fn vm_connect_claims_with_a_single_use_vm_token_and_puts_the_config_on_ssh_stdin_only() {
    let api = serve(|_| claim_token_reply(Some("vm"), Some("CLAIM-SECRET")));
    let mut vm = connect_vm(&api.base);
    vm.rule(
        "test -f /var/lib/avocado-conn/claimed_state.json",
        0,
        "",
        "",
    );
    vm.rule(
        "cat /var/lib/avocado-conn/claimed_state.json",
        0,
        CLAIMED,
        "",
    );

    let out = vm.run(&["vm", "connect", "--org", "org-1", "--name", "my-vm"]);
    ok(&out);
    assert!(
        stdout(&out).contains("VM connected as 'my-vm' (device dev-9)"),
        "{}",
        text(&out)
    );
    assert!(!text(&out).contains("CLAIM-SECRET"), "{}", text(&out));

    // The token request: who asked, for what.
    assert_eq!(
        api.requests(),
        vec![(
            "POST".to_string(),
            "/api/orgs/org-1/claim_tokens".to_string()
        )]
    );
    assert_eq!(
        api.header(0, "authorization").as_deref(),
        Some("Bearer api-token")
    );
    let body = api.body(0);
    let req = &body["claim_token"];
    assert_eq!(req["name"], json!("my-vm"));
    assert_eq!(req["max_uses"], json!(1));
    assert_eq!(req["kind"], json!("vm"));
    let expires = req["expires_at"].as_str().unwrap();
    assert!(expires.ends_with('Z') && expires.len() == 20, "{expires}");

    // The guest side: config on stdin (never in argv), identity from the
    // instance id file, loopback API rewritten to the host alias.
    let call = install_call(&vm);
    let cmd = argv_of(&call).last().unwrap().clone();
    assert!(!cmd.contains("CLAIM-SECRET"), "{cmd}");
    let id = std::fs::read_to_string(vm.state().join("instance-id")).unwrap();
    assert!(
        cmd.contains(&format!(
            "printf '%s\\n' {} > /var/lib/avocado-conn/device-id",
            id.trim()
        )),
        "{cmd}"
    );
    let cfg = call["stdin"].as_str().unwrap();
    assert!(cfg.contains("claim_token = \"CLAIM-SECRET\"\n"), "{cfg}");
    let port = api.base.rsplit(':').next().unwrap();
    assert!(
        cfg.contains(&format!("api_url = \"http://10.0.2.2:{port}\"\n")),
        "{cfg}"
    );
    assert!(
        cfg.contains("device_id_source = \"file:/var/lib/avocado-conn/device-id\"\n"),
        "{cfg}"
    );

    // On success the set-aside identity is dropped.
    assert_eq!(
        vm.ssh_commands().last().unwrap(),
        "rm -f /var/lib/avocado-conn/*.prev"
    );
}

#[test]
fn vm_connect_names_the_vm_after_the_host_when_no_name_is_given() {
    let api = serve(|_| claim_token_reply(Some("vm"), Some("CLAIM-SECRET")));
    let mut vm = connect_vm(&api.base);
    vm.rule(
        "test -f /var/lib/avocado-conn/claimed_state.json",
        0,
        "",
        "",
    );
    vm.rule(
        "cat /var/lib/avocado-conn/claimed_state.json",
        0,
        CLAIMED,
        "",
    );
    let out = vm.run(&["vm", "connect", "--org", "org-1"]);
    ok(&out);
    let host = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap();
    let want = format!("vm-{}", host.trim());
    assert_eq!(api.body(0)["claim_token"]["name"], json!(want));
    assert!(
        stdout(&out).contains(&format!("VM connected as '{want}'")),
        "{}",
        text(&out)
    );
}

#[test]
fn vm_connect_does_not_claim_with_a_server_that_issues_plain_device_tokens() {
    let api = serve(|_| claim_token_reply(None, Some("CLAIM-SECRET")));
    let mut vm = connect_vm(&api.base);
    vm.rule(
        "test -f /var/lib/avocado-conn/claimed_state.json",
        0,
        "",
        "",
    );
    let out = vm.run(&["vm", "connect", "--org", "org-1"]);
    fails(
        &out,
        1,
        "this Connect server does not issue VM claim tokens yet; not claiming (the unused token expires in 15 minutes)",
    );
    assert!(
        !vm.ssh_commands().iter().any(|c| c.contains("mkdir -p")),
        "nothing was written to the guest: {:?}",
        vm.ssh_commands()
    );
    assert!(!text(&out).contains("CLAIM-SECRET"), "{}", text(&out));
}

#[test]
fn vm_connect_reports_a_claim_reply_without_the_token_value() {
    let api = serve(|_| claim_token_reply(Some("vm"), None));
    let mut vm = connect_vm(&api.base);
    vm.rule(
        "test -f /var/lib/avocado-conn/claimed_state.json",
        0,
        "",
        "",
    );
    fails(
        &vm.run(&["vm", "connect", "--org", "org-1"]),
        1,
        "Connect did not return the claim token value",
    );
}

#[test]
fn vm_connect_surfaces_a_server_refusal_with_its_status() {
    let api = serve(|_| {
        vec![(
            "/api/orgs/org-1/claim_tokens".to_string(),
            403,
            b"forbidden for this org".to_vec(),
        )]
    });
    let mut vm = connect_vm(&api.base);
    vm.rule(
        "test -f /var/lib/avocado-conn/claimed_state.json",
        0,
        "",
        "",
    );
    fails(
        &vm.run(&["vm", "connect", "--org", "org-1"]),
        1,
        "Failed to create claim token (HTTP 403 Forbidden): forbidden for this org",
    );
}

#[test]
fn vm_connect_restores_the_previous_identity_when_the_guest_cannot_start_avocado_conn() {
    let api = serve(|_| claim_token_reply(Some("vm"), Some("CLAIM-SECRET")));
    let mut vm = connect_vm(&api.base);
    vm.rule(
        "test -f /var/lib/avocado-conn/claimed_state.json",
        0,
        "",
        "",
    );
    // The command that carries the token fails and echoes it, as a broken
    // remote shell might.
    vm.rule("mkdir -p /var/lib/avocado-conn", 1, "", "boom CLAIM-SECRET");
    let out = vm.run(&["vm", "connect", "--org", "org-1"]);
    fails(&out, 1, "could not start avocado-conn in the VM");
    assert!(
        stderr(&out).contains("previous connection restored, if any"),
        "{}",
        text(&out)
    );
    assert!(
        !text(&out).contains("CLAIM-SECRET"),
        "the token never reaches the user: {}",
        text(&out)
    );
    let last = vm.ssh_commands().last().unwrap().clone();
    assert!(
        last.starts_with("systemctl stop avocado-conn; cd /var/lib/avocado-conn && for f in config.toml claimed_state.json; do"),
        "{last}"
    );
    assert!(last.contains("[ -f $f.prev ] && mv $f.prev $f"), "{last}");
}

// ─── vm rubicon ──────────────────────────────────────────────────────

#[test]
fn vm_rubicon_add_records_the_board_and_says_the_change_waits_for_the_next_start() {
    let vm = Vm::new();
    let out = vm.run(&["vm", "rubicon", "add", "10.0.0.5", "--label", "lab"]);
    ok(&out);
    let so = stdout(&out);
    assert!(so.contains("Rubicon 10.0.0.5 added"), "{so}");
    assert!(
        so.contains("VM not running; the change applies on the next start."),
        "{so}"
    );
    let yaml = vm.config_yaml();
    assert!(
        yaml.contains("- address: 10.0.0.5\n  label: lab\n"),
        "{yaml}"
    );
    assert!(vm.ssh_calls().is_empty());

    // Adding it again keeps one entry; a bare re-add keeps its label.
    ok(&vm.run(&["vm", "rubicon", "add", "10.0.0.5"]));
    let yaml = vm.config_yaml();
    assert_eq!(yaml.matches("address: 10.0.0.5").count(), 1, "{yaml}");
    assert!(yaml.contains("label: lab"), "{yaml}");
    ok(&vm.run(&["vm", "rubicon", "add", "10.0.0.5", "--label", "bench"]));
    assert!(
        vm.config_yaml().contains("label: bench"),
        "{}",
        vm.config_yaml()
    );
}

#[test]
fn vm_rubicon_add_rejects_an_address_with_whitespace_or_nothing() {
    let vm = Vm::new();
    fails(
        &vm.run(&["vm", "rubicon", "add", "10.0.0.5 evil"]),
        1,
        "not an address: \"10.0.0.5 evil\"",
    );
    fails(
        &vm.run(&["vm", "rubicon", "add", ""]),
        1,
        "not an address: \"\"",
    );
    assert_eq!(vm.config_yaml(), "");
}

#[test]
fn vm_rubicon_remove_drops_one_board_and_the_last_removal_deletes_the_key() {
    let vm = Vm::new();
    ok(&vm.run(&["vm", "rubicon", "add", "10.0.0.5"]));
    ok(&vm.run(&["vm", "rubicon", "add", "10.0.0.6"]));
    fails(
        &vm.run(&["vm", "rubicon", "remove", "10.9.9.9"]),
        1,
        "no Rubicon 10.9.9.9 configured",
    );
    let out = vm.run(&["vm", "rubicon", "remove", "10.0.0.5"]);
    ok(&out);
    assert!(
        stdout(&out).contains("Rubicon 10.0.0.5 removed"),
        "{}",
        text(&out)
    );
    let yaml = vm.config_yaml();
    assert!(
        yaml.contains("10.0.0.6") && !yaml.contains("10.0.0.5"),
        "{yaml}"
    );
    ok(&vm.run(&["vm", "rubicon", "remove", "10.0.0.6"]));
    assert!(
        !vm.config_yaml().contains("rubicons"),
        "{}",
        vm.config_yaml()
    );
}

#[test]
fn vm_rubicon_change_on_a_running_vm_pushes_host_facts_and_the_list_to_the_agent() {
    let mut vm = Vm::new();
    vm.fake_running();
    vm.set_env("FAKE_SSH_RECORD_STDIN", "1");
    let out = vm.run(&["vm", "rubicon", "add", "10.0.0.5", "--label", "lab"]);
    ok(&out);
    assert!(!stdout(&out).contains("VM not running"), "{}", text(&out));
    let call = &vm.ssh_calls()[0];
    assert!(argv_of(call)
        .last()
        .unwrap()
        .contains("avocado-vm-agent ctl"));
    let req: Value = serde_json::from_str(call["stdin"].as_str().unwrap()).unwrap();
    assert_eq!(req["op"], json!("configure"));
    assert_eq!(
        req["rubicons"],
        json!([{"address": "10.0.0.5", "label": "lab"}])
    );
    assert!(
        req["host"]["avocado_version"]
            .as_str()
            .unwrap()
            .starts_with(env!("CARGO_PKG_VERSION")),
        "{req}"
    );

    vm.rule(
        "avocado-vm-agent ctl",
        0,
        r#"{"ok":false,"error":"nope"}"#,
        "",
    );
    let refused = vm.run(&["vm", "rubicon", "remove", "10.0.0.5"]);
    fails(&refused, 1, "agent refused: \"nope\"");
    assert!(
        !vm.config_yaml().contains("10.0.0.5"),
        "the config change was kept"
    );
}

#[test]
fn vm_rubicon_list_when_the_vm_is_stopped_shows_each_board_as_unknown() {
    let vm = Vm::new();
    ok(&vm.run(&["vm", "rubicon", "add", "10.0.0.5", "--label", "lab"]));
    ok(&vm.run(&["vm", "rubicon", "add", "10.0.0.6"]));
    let out = vm.run(&["vm", "rubicon", "list"]);
    ok(&out);
    assert_eq!(
        stdout(&out),
        "10.0.0.5 (lab): unknown (VM not running)\n10.0.0.6: unknown (VM not running)\n"
    );
}

#[test]
fn vm_rubicon_list_shows_live_state_per_board_from_the_hub_inventory() {
    let mut vm = Vm::new();
    ok(&vm.run(&["vm", "rubicon", "add", "10.0.0.5", "--label", "lab"]));
    ok(&vm.run(&["vm", "rubicon", "add", "10.0.0.6"]));
    ok(&vm.run(&["vm", "rubicon", "add", "10.0.0.7"]));
    vm.fake_running();
    vm.set_env("FAKE_SSH_RECORD_STDIN", "1");
    let inventory = json!({"ok": true, "inventory": {"rubicons": [
        {"address": "10.0.0.5", "online": true, "name": "rubicon-a", "fw": "1.4.0",
         "dut": {"power": "on", "recovery": "off"},
         "devices": [
            {"busid": "1-1", "vid": "0955", "pid": "7523", "exported": true},
            {"busid": "1-2", "vid": "0403", "pid": "6001", "exported": false}
         ]},
        {"address": "10.0.0.6", "online": false, "error": "no route"}
    ]}});
    vm.rule("avocado-vm-agent ctl", 0, &inventory.to_string(), "");
    let out = vm.run(&["vm", "rubicon", "list"]);
    ok(&out);
    assert_eq!(
        stdout(&out),
        "10.0.0.5 (lab): online  rubicon-a fw 1.4.0  dut power=\"on\" recovery=\"off\"\n\
         \x20   1-1  0955:7523  exported\n\
         \x20   1-2  0403:6001\n\
         10.0.0.6: offline (no route)\n\
         10.0.0.7: unknown (the hub doesn't list this board yet)\n"
    );
    let req: Value = serde_json::from_str(vm.ssh_calls()[0]["stdin"].as_str().unwrap()).unwrap();
    assert_eq!(req, json!({"op": "inventory"}));
}

#[test]
fn vm_rubicon_list_says_why_when_the_hub_does_not_answer() {
    let mut vm = Vm::new();
    ok(&vm.run(&["vm", "rubicon", "add", "10.0.0.5"]));
    vm.fake_running();
    vm.set_env("FAKE_SSH_RECORD_STDIN", "1");
    vm.rule("avocado-vm-agent ctl", 3, "", "no hub in this VM");
    let out = vm.run(&["vm", "rubicon", "list"]);
    ok(&out);
    assert!(
        stdout(&out).starts_with("10.0.0.5: unknown (the hub didn't answer: "),
        "{}",
        text(&out)
    );
}

// ─── vm service ──────────────────────────────────────────────────────

fn service_vm() -> Vm {
    let mut vm = Vm::new();
    install_sh(vm.bin_dir(), "systemctl", FAKE_SYSTEMCTL);
    install_sh(vm.bin_dir(), "loginctl", FAKE_LOGINCTL);
    let log = vm.log("systemctl.log");
    vm.set_env("FAKE_SYSTEMCTL_LOG", &log.to_string_lossy());
    vm.set_env("FAKE_LOGINCTL_OUT", "no");
    vm
}

fn systemctl_calls(vm: &Vm) -> Vec<String> {
    std::fs::read_to_string(vm.log("systemctl.log"))
        .unwrap_or_default()
        .lines()
        .map(str::to_string)
        .collect()
}

fn unit_file(vm: &Vm) -> PathBuf {
    vm.home
        .join(".config")
        .join("systemd")
        .join("user")
        .join("avocado-vm.service")
}

#[test]
fn vm_service_install_writes_the_unit_enables_it_and_hints_at_lingering() {
    let vm = service_vm();
    let out = vm.run(&["vm", "service", "install"]);
    ok(&out);
    let unit = unit_file(&vm);
    assert!(
        stdout(&out).contains(&format!(
            "avocado-vm.service installed and started ({})",
            unit.display()
        )),
        "{}",
        text(&out)
    );
    assert!(
        stdout(&out).contains("User lingering is off, so the VM stops at logout"),
        "{}",
        text(&out)
    );
    let body = std::fs::read_to_string(&unit).unwrap();
    assert!(
        body.contains(&format!(
            "ExecStart=\"{}\" vm start\n",
            env!("CARGO_BIN_EXE_avocado")
        )),
        "{body}"
    );
    assert!(
        body.contains(&format!(
            "PIDFile={}\n",
            vm.state().join("qemu.pid").display()
        )),
        "{body}"
    );
    assert!(
        body.contains("Environment=AVOCADO_VM_IDLE_HIBERNATE_SECS=0\n"),
        "{body}"
    );
    assert_eq!(
        systemctl_calls(&vm),
        vec![
            "--user daemon-reload".to_string(),
            "--user enable --now avocado-vm.service".to_string(),
        ]
    );
}

#[test]
fn vm_service_install_stays_quiet_about_lingering_when_it_is_on() {
    let mut vm = service_vm();
    vm.set_env("FAKE_LOGINCTL_OUT", "yes");
    let out = vm.run(&["vm", "service", "install"]);
    ok(&out);
    assert!(!stdout(&out).contains("lingering"), "{}", text(&out));
}

#[test]
fn vm_service_install_refuses_a_vm_started_outside_the_unit_but_takes_over_its_own() {
    let mut vm = service_vm();
    vm.fake_running();
    let out = vm.run(&["vm", "service", "install"]);
    fails(
        &out,
        1,
        "the VM is running outside the service; stop it first with `avocado vm stop`",
    );
    assert!(!unit_file(&vm).exists());
    assert!(!systemctl_calls(&vm).iter().any(|c| c.contains("enable")));

    vm.set_env("FAKE_SYSTEMCTL_ACTIVE", "1");
    ok(&vm.run(&["vm", "service", "install"]));
    assert!(unit_file(&vm).exists());
}

#[test]
fn vm_service_install_reports_the_systemctl_step_that_failed() {
    let mut vm = service_vm();
    vm.set_env("FAKE_SYSTEMCTL_FAIL", "enable");
    let out = vm.run(&["vm", "service", "install"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        stderr(&out).contains("systemctl --user enable --now avocado-vm.service failed"),
        "{}",
        text(&out)
    );
    assert!(
        !stdout(&out).contains("installed and started"),
        "{}",
        text(&out)
    );
}

#[test]
fn vm_service_uninstall_disables_removes_the_unit_and_reloads_in_that_order() {
    let vm = service_vm();
    let out = vm.run(&["vm", "service", "uninstall"]);
    ok(&out);
    assert!(
        stdout(&out).contains("service is not installed"),
        "{}",
        text(&out)
    );
    assert!(systemctl_calls(&vm).is_empty());

    ok(&vm.run(&["vm", "service", "install"]));
    let out = vm.run(&["vm", "service", "uninstall"]);
    ok(&out);
    assert!(
        stdout(&out).contains("avocado-vm.service removed"),
        "{}",
        text(&out)
    );
    assert!(!unit_file(&vm).exists());
    let calls = systemctl_calls(&vm);
    assert_eq!(
        &calls[calls.len() - 2..],
        [
            "--user disable --now avocado-vm.service",
            "--user daemon-reload"
        ]
    );
}

#[test]
fn vm_service_status_reports_not_installed_or_the_unit_with_its_linger_state() {
    let mut vm = service_vm();
    let out = vm.run(&["vm", "service", "status"]);
    ok(&out);
    assert_eq!(
        stdout(&out),
        format!(
            "service: not installed\navocado-vm is not running.\n  state dir: {}\n",
            vm.state().display()
        )
    );

    ok(&vm.run(&["vm", "service", "install"]));
    vm.set_env("FAKE_LOGINCTL_OUT", "yes");
    let out = vm.run(&["vm", "service", "status"]);
    ok(&out);
    let so = stdout(&out);
    assert!(so.contains("fake-unit-status\n"), "{so}");
    assert!(so.contains("linger: on\n"), "{so}");
    assert!(
        systemctl_calls(&vm)
            .contains(&"--user status --no-pager --lines=0 avocado-vm.service".to_string()),
        "{:?}",
        systemctl_calls(&vm)
    );
    vm.set_env("FAKE_LOGINCTL_OUT", "no");
    assert!(stdout(&vm.run(&["vm", "service", "status"])).contains("linger: off\n"));
}
