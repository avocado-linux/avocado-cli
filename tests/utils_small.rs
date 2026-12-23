//! The small `utils` helpers: `user_config`, `host_copy`, `prerequisites`,
//! `update_check` and `kernel_resolver`.
//!
//! `user_config`, `host_copy` and `prerequisites` are library calls that read
//! process-wide state (HOME, the working directory, the container engine on
//! PATH), so every test here takes one lock and a test that calls the library
//! points the process at a throwaway fake engine first. The binary-driven
//! tests (`update_check`, `kernel_resolver`) take the same lock so a parallel
//! test never reads an environment another one is half way through changing.

#![cfg(unix)]

#[path = "common/fake_engine.rs"]
mod fake_engine;

use avocado_cli::utils::container::{ensure_cross_arch_emulation, SdkContainer, SessionContainers};
use avocado_cli::utils::host_copy::copy_volume_path_to_host;
use avocado_cli::utils::lockfile::{LockFile, SysrootType};
use avocado_cli::utils::prerequisites::{
    check_prerequisites, read_stamps_batch, TaskPrerequisites,
};
use avocado_cli::utils::stamps::{Stamp, StampInputs, StampOutputs, StampRequirement};
use avocado_cli::utils::user_config::{UserConfig, DEFAULT_VM_CHANNEL};
use fake_engine::{Call, FakeEngine};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

static LOCK: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// The fake `docker` reads its stdin to the end unless it is a terminal, and an
/// in-process engine call inherits the test harness's, which can stay open for
/// as long as the harness runs. Point it at /dev/null once, as the spawned
/// calls of `FakeEngine::command` already have.
fn detach_stdin() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        use std::os::fd::AsRawFd;
        let null = std::fs::File::open("/dev/null").unwrap();
        // SAFETY: dup2 onto fd 0 with a valid descriptor; nothing here reads fd 0.
        assert_eq!(unsafe { libc::dup2(null.as_raw_fd(), 0) }, 0);
    });
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// The process wired to a fake engine, in a throwaway working directory.
struct Scope {
    _guard: MutexGuard<'static, ()>,
    engine: FakeEngine,
    cwd: tempfile::TempDir,
    previous_cwd: PathBuf,
    previous_env: Vec<(std::ffi::OsString, Option<std::ffi::OsString>)>,
}

impl Scope {
    fn new(engine: FakeEngine) -> Self {
        let guard = serial();
        detach_stdin();
        let wiring = engine.command("true", &[]);
        let mut previous_env = Vec::new();
        for (key, value) in wiring.get_envs() {
            if let Some(value) = value {
                previous_env.push((key.to_os_string(), std::env::var_os(key)));
                std::env::set_var(key, value);
            }
        }
        let cwd = tempfile::tempdir().unwrap();
        let previous_cwd = std::env::current_dir().unwrap();
        std::env::set_current_dir(cwd.path()).unwrap();
        Self {
            _guard: guard,
            engine,
            cwd,
            previous_cwd,
            previous_env,
        }
    }

    fn path(&self) -> &Path {
        self.cwd.path()
    }

    fn calls(&self) -> Vec<Call> {
        calls_of(&self.engine)
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        SessionContainers::shutdown("docker");
        let _ = std::env::set_current_dir(&self.previous_cwd);
        // TMPDIR pointed into the engine's directory, which goes with it.
        for (key, value) in self.previous_env.drain(..) {
            match value {
                Some(value) => std::env::set_var(&key, value),
                None => std::env::remove_var(&key),
            }
        }
    }
}

fn calls_of(engine: &FakeEngine) -> Vec<Call> {
    for _ in 0..50 {
        let read = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| engine.calls()));
        if let Ok(calls) = read {
            return calls;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    panic!("the recorded calls stayed unreadable");
}

fn plain(text: &[u8]) -> String {
    let text = String::from_utf8_lossy(text);
    let mut out = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            for n in chars.by_ref() {
                if n == 'm' {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// user_config
// ---------------------------------------------------------------------------

fn user_config_file(scope: &Scope) -> PathBuf {
    scope.engine.home().join(".avocado/config.yaml")
}

#[test]
fn user_config_default_path_is_config_yaml_under_dot_avocado_in_home() {
    let scope = Scope::new(FakeEngine::new());
    assert_eq!(
        UserConfig::default_path().unwrap(),
        scope.engine.home().join(".avocado").join("config.yaml")
    );
}

#[test]
fn user_config_without_a_file_is_all_defaults() {
    let _scope = Scope::new(FakeEngine::new());
    let config = UserConfig::load().unwrap();
    assert_eq!(config.vm.channel, None);
    assert_eq!(config.vm_channel(None), DEFAULT_VM_CHANNEL);
    assert_eq!(DEFAULT_VM_CHANNEL, "stable");
}

#[test]
fn user_config_reads_the_vm_section_from_the_file() {
    let scope = Scope::new(FakeEngine::new());
    let path = user_config_file(&scope);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(
        &path,
        "vm:\n  channel: beta\n  dir: /opt/dev-vm\n  auto_update: false\n",
    )
    .unwrap();
    let config = UserConfig::load().unwrap();
    assert_eq!(config.vm.channel.as_deref(), Some("beta"));
    assert_eq!(config.vm.dir, Some(PathBuf::from("/opt/dev-vm")));
    assert_eq!(config.vm.auto_update, Some(false));
    assert_eq!(config.vm_channel(None), "beta");
}

#[test]
fn user_config_flag_beats_file_channel_beats_default() {
    let scope = Scope::new(FakeEngine::new());
    let path = user_config_file(&scope);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, "vm:\n  channel: beta\n").unwrap();
    let with_file = UserConfig::load().unwrap();
    assert_eq!(with_file.vm_channel(Some("nightly")), "nightly");
    assert_eq!(with_file.vm_channel(None), "beta");
    assert_eq!(UserConfig::default().vm_channel(None), "stable");
}

#[test]
fn user_config_names_the_file_when_it_does_not_parse() {
    let scope = Scope::new(FakeEngine::new());
    let path = user_config_file(&scope);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, "vm: [not, a, mapping]\n").unwrap();
    let err = UserConfig::load().unwrap_err();
    assert_eq!(err.to_string(), format!("parsing {}", path.display()));
}

#[test]
fn user_config_names_the_file_when_it_cannot_be_read() {
    let scope = Scope::new(FakeEngine::new());
    let path = user_config_file(&scope);
    // A directory where the file belongs: it exists, but reading it fails.
    std::fs::create_dir_all(&path).unwrap();
    let err = UserConfig::load().unwrap_err();
    assert_eq!(err.to_string(), format!("reading {}", path.display()));
}

// ---------------------------------------------------------------------------
// host_copy
// ---------------------------------------------------------------------------

/// The name given to the session container the `run -d` call created.
fn session_name(calls: &[Call], volume: &str) -> String {
    let run = calls
        .iter()
        .find(|c| {
            c.argv.first().map(String::as_str) == Some("run")
                && c.argv
                    .iter()
                    .any(|a| a == &format!("{volume}:/opt/_avocado:ro"))
        })
        .unwrap_or_else(|| panic!("no session container was started for {volume}: {calls:?}"));
    let at = run.argv.iter().position(|a| a == "--name").unwrap();
    run.argv[at + 1].clone()
}

#[test]
fn copy_volume_path_to_host_copies_out_of_the_volume_session_container() {
    let mut engine = FakeEngine::new();
    engine.rule("cp", 0, "", "");
    let scope = Scope::new(engine);
    let dest = scope.path().join("out/nested/kernel.img");

    rt().block_on(copy_volume_path_to_host(
        "docker",
        "avo-hc-ok",
        "registry/sdk:1",
        "/opt/_avocado/qemux86-64/output/images/kernel.img",
        &dest,
    ))
    .unwrap();

    assert!(
        dest.parent().unwrap().is_dir(),
        "the destination's parent is created"
    );
    let calls = scope.calls();
    let name = session_name(&calls, "avo-hc-ok");
    let run = calls.iter().find(|c| c.argv[0] == "run").unwrap();
    assert!(
        run.argv.iter().any(|a| a == "registry/sdk:1"),
        "the session runs the project's SDK image: {:?}",
        run.argv
    );
    let copies: Vec<&Call> = calls.iter().filter(|c| c.argv[0] == "cp").collect();
    assert_eq!(copies.len(), 1, "{calls:?}");
    assert_eq!(
        copies[0].argv,
        vec![
            "cp".to_string(),
            format!("{name}:/opt/_avocado/qemux86-64/output/images/kernel.img"),
            dest.to_str().unwrap().to_string(),
        ]
    );
}

#[test]
fn copy_volume_path_to_host_reuses_one_container_for_two_copies_of_a_volume() {
    let mut engine = FakeEngine::new();
    // The reuse probe asks the engine whether the session container is up.
    engine.rule("inspect", 0, "true\n", "");
    let scope = Scope::new(engine);
    let a = scope.path().join("a.bin");
    let b = scope.path().join("b.bin");
    rt().block_on(async {
        for (container_path, dest) in [("/opt/_avocado/x/a", &a), ("/opt/_avocado/x/b", &b)] {
            copy_volume_path_to_host("docker", "avo-hc-reuse", "img:1", container_path, dest)
                .await
                .unwrap();
        }
    });
    let calls = scope.calls();
    let started = calls
        .iter()
        .filter(|c| {
            c.argv[0] == "run" && c.argv.iter().any(|a| a == "avo-hc-reuse:/opt/_avocado:ro")
        })
        .count();
    assert_eq!(started, 1, "{calls:?}");
    assert_eq!(calls.iter().filter(|c| c.argv[0] == "cp").count(), 2);
}

#[test]
fn copy_volume_path_to_host_reports_the_engines_stderr_when_cp_fails() {
    let mut engine = FakeEngine::new();
    engine.rule("cp", 1, "", "no such file in container\n");
    let scope = Scope::new(engine);
    let err = rt()
        .block_on(copy_volume_path_to_host(
            "docker",
            "avo-hc-fail",
            "img:1",
            "/opt/_avocado/missing",
            &scope.path().join("missing"),
        ))
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "docker cp failed: no such file in container\n"
    );
}

#[test]
fn copy_volume_path_to_host_fails_before_cp_when_the_session_container_cannot_start() {
    let mut engine = FakeEngine::new();
    engine.rule("run", 125, "", "no space left on device\n");
    let scope = Scope::new(engine);
    let err = rt()
        .block_on(copy_volume_path_to_host(
            "docker",
            "avo-hc-norun",
            "img:1",
            "/opt/_avocado/x",
            &scope.path().join("x"),
        ))
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "could not start session container: no space left on device"
    );
    assert!(scope.calls().iter().all(|c| c.argv[0] != "cp"));
}

#[test]
fn copy_volume_path_to_host_fails_when_the_parent_directory_cannot_be_made() {
    let scope = Scope::new(FakeEngine::new());
    let blocker = scope.path().join("blocker");
    std::fs::write(&blocker, "a file, not a directory").unwrap();
    let err = rt()
        .block_on(copy_volume_path_to_host(
            "docker",
            "avo-hc-mkdir",
            "img:1",
            "/opt/_avocado/x",
            &blocker.join("sub/file"),
        ))
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        format!(
            "copy_volume_path_to_host: mkdir -p {}",
            blocker.join("sub").display()
        )
    );
    assert!(scope.calls().is_empty(), "no engine call before the mkdir");
}

// ---------------------------------------------------------------------------
// prerequisites
// ---------------------------------------------------------------------------

const TARGET: &str = "qemux86-64";
const IMAGE: &str = "ghcr.io/avocado-framework/avocado-sdk:latest";

struct Task {
    reqs: Vec<StampRequirement>,
}

impl TaskPrerequisites for Task {
    fn required_stamps(&self) -> Vec<StampRequirement> {
        self.reqs.clone()
    }

    fn task_description(&self) -> String {
        "Cannot upload runtime 'dev'".to_string()
    }
}

fn runtime_build_stamp() -> Stamp {
    Stamp::runtime_build(
        "dev",
        TARGET,
        StampInputs::new("h".to_string()),
        StampOutputs::default(),
    )
}

fn stamp_line(req: &StampRequirement, json: &str) -> String {
    // The read script strips newlines (`tr -d '\n'`), so one stamp is one line.
    format!("{}:::{}\n", req.relative_path(), json.replace('\n', ""))
}

/// A fake engine whose every container run and exec prints `stdout`.
fn engine_printing(stdout: &str) -> FakeEngine {
    let mut engine = FakeEngine::new();
    engine.rule("run", 0, stdout, "");
    engine.rule("exec", 0, stdout, "");
    engine
}

#[test]
fn check_prerequisites_passes_and_reads_the_stamp_files_in_one_container_call() {
    let req = StampRequirement::runtime_build("dev");
    let line = stamp_line(&req, &runtime_build_stamp().to_json().unwrap());
    let scope = Scope::new(engine_printing(&line));
    let task = Task {
        reqs: vec![req.clone()],
    };
    let container = SdkContainer::new();

    rt().block_on(check_prerequisites(&task, TARGET, &container, IMAGE))
        .unwrap();

    let calls = scope.calls();
    let reads: Vec<&Call> = calls
        .iter()
        .filter(|c| {
            c.argv
                .iter()
                .any(|a| a.contains(&format!(".stamps/{}", req.relative_path())))
        })
        .collect();
    assert_eq!(reads.len(), 1, "one batched stamp read: {calls:?}");
    assert!(
        calls.iter().any(|c| c.argv.iter().any(|a| a == IMAGE)),
        "the read runs in the SDK image"
    );
}

#[test]
fn check_prerequisites_with_nothing_required_never_touches_the_engine() {
    let scope = Scope::new(FakeEngine::new());
    let container = SdkContainer::new();
    rt().block_on(check_prerequisites(
        &Task { reqs: vec![] },
        TARGET,
        &container,
        IMAGE,
    ))
    .unwrap();
    assert!(scope.calls().is_empty());
}

const CHILD_ENV: &str = "AVOCADO_UTILS_SMALL_CHILD";

#[test]
fn check_prerequisites_exits_one_naming_the_task_and_the_missing_step() {
    let req = StampRequirement::runtime_build("dev");
    if std::env::var_os(CHILD_ENV).is_some() {
        // The re-run of this test inside a child process: the call must end
        // the process, so reaching the line after it is the failure.
        let task = Task { reqs: vec![req] };
        let container = SdkContainer::new();
        let _ = rt().block_on(check_prerequisites(&task, TARGET, &container, IMAGE));
        std::process::exit(99);
    }
    let _guard = serial();
    // Every read prints no stamp, so the requirement is missing.
    let engine = engine_printing("");
    let cwd = tempfile::tempdir().unwrap();
    let out = engine
        .command(
            std::env::current_exe().unwrap(),
            &[
                "--exact",
                "check_prerequisites_exits_one_naming_the_task_and_the_missing_step",
                "--nocapture",
                "--test-threads=1",
            ],
        )
        .env(CHILD_ENV, "1")
        .current_dir(cwd.path())
        .output()
        .unwrap();
    let stdout = plain(&out.stdout);
    let stderr = plain(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stderr.contains("Cannot upload runtime 'dev' - dependencies not satisfied"),
        "{stderr}"
    );
    assert!(stdout.contains("Missing steps:"), "{stdout}");
    assert!(
        stdout.contains(&format!("({})", req.relative_path())),
        "{stdout}"
    );
}

#[test]
fn read_stamps_batch_returns_valid_stamps_and_treats_garbage_and_absent_as_missing() {
    let ok = StampRequirement::runtime_build("dev");
    let garbage = StampRequirement::runtime_build("garbled");
    let absent = StampRequirement::runtime_build("absent");
    let output = format!(
        "{}{}{}",
        stamp_line(&ok, &runtime_build_stamp().to_json().unwrap()),
        stamp_line(&garbage, "{this is not a stamp"),
        stamp_line(&absent, "null"),
    );
    let scope = Scope::new(engine_printing(&output));
    let container = SdkContainer::new();
    let reqs = [ok.clone(), garbage.clone(), absent.clone()];

    let batch = rt()
        .block_on(read_stamps_batch(
            &reqs,
            &container,
            avocado_cli::utils::container::RunConfig {
                container_image: IMAGE.to_string(),
                target: TARGET.to_string(),
                ..Default::default()
            },
            None,
        ))
        .unwrap();

    let stamp = batch.stamp_for(&ok).expect("the valid stamp is returned");
    assert_eq!(stamp.target, TARGET);
    assert_eq!(stamp.component_name.as_deref(), Some("dev"));
    assert!(
        batch.stamp_for(&garbage).is_none(),
        "an unparseable stamp is missing, not trusted"
    );
    assert!(batch.stamp_for(&absent).is_none());

    let validation = batch.validate(&reqs, &[]);
    assert!(!validation.is_satisfied());
    drop(scope);
}

#[test]
fn read_stamps_batch_treats_a_failed_container_read_as_no_stamps() {
    let req = StampRequirement::runtime_build("dev");
    let mut engine = FakeEngine::new();
    engine.rule("run", 0, "", "");
    engine.rule("exec", 3, "", "container blew up\n");
    let _scope = Scope::new(engine);
    let container = SdkContainer::new();
    let batch = rt()
        .block_on(read_stamps_batch(
            std::slice::from_ref(&req),
            &container,
            avocado_cli::utils::container::RunConfig {
                container_image: IMAGE.to_string(),
                target: TARGET.to_string(),
                ..Default::default()
            },
            None,
        ))
        .unwrap();
    assert!(batch.stamp_for(&req).is_none());
}

// ---------------------------------------------------------------------------
// update_check (through the binary, loopback only)
// ---------------------------------------------------------------------------

fn cache_file(engine: &FakeEngine) -> PathBuf {
    engine.home().join(".cache/avocado/update_check.json")
}

fn write_cache(engine: &FakeEngine, age_secs: u64, version: &str) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let path = cache_file(engine);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(
        path,
        format!(
            "{{\"last_checked_secs\":{},\"latest_version\":\"{version}\"}}",
            now - age_secs
        ),
    )
    .unwrap();
}

/// How the fake release server answers the lookup it is tunnelled.
#[derive(Clone)]
enum Reply {
    /// Hang up on the CONNECT, so the fetch fails at once.
    Hangup,
    /// Complete the TLS handshake as api.github.com and answer the request
    /// with this status line and body.
    Respond(&'static str, &'static str),
}

/// A loopback "HTTPS proxy" standing in for api.github.com: it records what
/// each client sends (the `CONNECT` line, then the tunnelled request head)
/// and answers per [`Reply`]. The server certificate is generated per run and
/// handed to the binary through `SSL_CERT_FILE`, so nothing leaves loopback.
struct FakeGithub {
    port: u16,
    seen: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
    cert_dir: tempfile::TempDir,
}

fn read_head(stream: &mut impl Read) -> String {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte) {
            Ok(1) => head.push(byte[0]),
            _ => break,
        }
    }
    String::from_utf8_lossy(&head).into_owned()
}

impl FakeGithub {
    fn start(reply: Reply) -> Self {
        use std::io::Write;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();

        let key = rcgen::generate_simple_self_signed(vec!["api.github.com".to_string()]).unwrap();
        let cert_dir = tempfile::tempdir().unwrap();
        std::fs::write(cert_dir.path().join("ca.pem"), key.cert.pem()).unwrap();
        let tls = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![key.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(key.signing_key.serialize_der()).into(),
            )
            .unwrap(),
        );

        let seen = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (seen2, stop2) = (seen.clone(), stop.clone());
        let thread = std::thread::spawn(move || {
            while !stop2.load(Ordering::Relaxed) {
                let Ok((mut stream, _)) = listener.accept() else {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                    continue;
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                    .unwrap();
                let connect = read_head(&mut stream);
                seen2
                    .lock()
                    .unwrap()
                    .push(connect.lines().next().unwrap_or("").to_string());
                let Reply::Respond(status, body) = reply.clone() else {
                    continue;
                };
                stream
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .unwrap();
                let conn = rustls::ServerConnection::new(tls.clone()).unwrap();
                let mut tunnel = rustls::StreamOwned::new(conn, stream);
                let request = read_head(&mut tunnel);
                seen2.lock().unwrap().push(request);
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = tunnel.write_all(response.as_bytes());
                tunnel.conn.send_close_notify();
                let _ = tunnel.flush();
            }
        });
        Self {
            port,
            seen,
            stop,
            thread: Some(thread),
            cert_dir,
        }
    }

    fn hangup() -> Self {
        Self::start(Reply::Hangup)
    }

    fn finish(mut self) -> Vec<String> {
        self.stop.store(true, Ordering::Relaxed);
        self.thread.take().unwrap().join().unwrap();
        let seen = self.seen.lock().unwrap().clone();
        seen
    }
}

/// `avocado <args>` with the update check enabled, and any HTTPS proxy
/// pointed at `proxy` (or nowhere when `None`).
fn update_run(
    engine: &FakeEngine,
    dir: &Path,
    args: &[&str],
    proxy: Option<&FakeGithub>,
) -> Output {
    let mut cmd = engine.command(env!("CARGO_BIN_EXE_avocado"), args);
    cmd.current_dir(dir);
    for var in [
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
    ] {
        cmd.env_remove(var);
    }
    if let Some(proxy) = proxy {
        let url = format!("http://127.0.0.1:{}", proxy.port);
        cmd.env("HTTPS_PROXY", &url)
            .env("https_proxy", &url)
            .env("SSL_CERT_FILE", proxy.cert_dir.path().join("ca.pem"))
            .env_remove("SSL_CERT_DIR");
    }
    cmd.output().unwrap()
}

fn banner(version: &str) -> String {
    format!(
        "[UPDATE] avocado {version} is available (you have {}).",
        env!("CARGO_PKG_VERSION")
    )
}

#[test]
fn a_fresh_cached_newer_version_prints_the_update_banner_without_fetching() {
    let _guard = serial();
    let engine = FakeEngine::new();
    write_cache(&engine, 60, "99.0.0");
    let proxy = FakeGithub::hangup();
    let dir = tempfile::tempdir().unwrap();
    let out = update_run(&engine, dir.path(), &["config", "schema"], Some(&proxy));
    assert_eq!(out.status.code(), Some(0));
    let stderr = plain(&out.stderr);
    assert!(stderr.contains(&banner("99.0.0")), "{stderr}");
    assert!(
        stderr.contains("Run 'avocado upgrade' to update."),
        "{stderr}"
    );
    assert_eq!(
        proxy.finish(),
        Vec::<String>::new(),
        "a fresh cache means no fetch"
    );
}

#[test]
fn a_cached_tag_with_a_v_prefix_is_shown_without_it() {
    let _guard = serial();
    let engine = FakeEngine::new();
    write_cache(&engine, 60, "v99.1.2");
    let dir = tempfile::tempdir().unwrap();
    let out = update_run(&engine, dir.path(), &["config", "schema"], None);
    assert!(
        plain(&out.stderr).contains(&banner("99.1.2")),
        "{}",
        plain(&out.stderr)
    );
}

#[test]
fn a_cached_version_that_is_not_newer_prints_no_banner() {
    let _guard = serial();
    let engine = FakeEngine::new();
    let dir = tempfile::tempdir().unwrap();
    for cached in [env!("CARGO_PKG_VERSION"), "0.0.1", "not-a-version"] {
        write_cache(&engine, 60, cached);
        let out = update_run(&engine, dir.path(), &["config", "schema"], None);
        assert_eq!(out.status.code(), Some(0));
        assert!(
            !plain(&out.stderr).contains("[UPDATE]"),
            "cached {cached}: {}",
            plain(&out.stderr)
        );
    }
}

#[test]
fn the_banner_is_suppressed_for_json_output_offline_and_the_opt_out_variable() {
    let _guard = serial();
    let engine = FakeEngine::new();
    write_cache(&engine, 60, "99.0.0");
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("avocado.yaml"),
        "default_target: qemux86-64\n",
    )
    .unwrap();

    let json = update_run(
        &engine,
        dir.path(),
        &["config", "show", "-c", "avocado.yaml", "--output", "json"],
        None,
    );
    assert_eq!(json.status.code(), Some(0));
    assert!(
        !plain(&json.stderr).contains("[UPDATE]"),
        "json output stays machine-readable"
    );

    let offline = update_run(
        &engine,
        dir.path(),
        &["--offline", "config", "schema"],
        None,
    );
    assert!(!plain(&offline.stderr).contains("[UPDATE]"));

    let mut cmd = engine.command(env!("CARGO_BIN_EXE_avocado"), &["config", "schema"]);
    let opted_out = cmd
        .env("AVOCADO_NO_UPDATE_CHECK", "1")
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(!plain(&opted_out.stderr).contains("[UPDATE]"));
}

#[test]
fn a_stale_cache_triggers_a_fetch_from_github_and_a_failed_fetch_is_silent() {
    let _guard = serial();
    let engine = FakeEngine::new();
    // Past the 24 hour window: the cached 99.0.0 must not be believed.
    write_cache(&engine, 25 * 3600, "99.0.0");
    let before = std::fs::read_to_string(cache_file(&engine)).unwrap();
    let proxy = FakeGithub::hangup();
    let dir = tempfile::tempdir().unwrap();
    let out = update_run(&engine, dir.path(), &["config", "schema"], Some(&proxy));
    assert_eq!(out.status.code(), Some(0), "{}", plain(&out.stderr));
    assert!(!plain(&out.stderr).contains("[UPDATE]"));
    let seen = proxy.finish();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert!(
        seen[0].starts_with("CONNECT api.github.com:443"),
        "the release lookup goes to api.github.com: {seen:?}"
    );
    assert_eq!(
        std::fs::read_to_string(cache_file(&engine)).unwrap(),
        before,
        "a failed fetch leaves the cache alone"
    );
}

#[test]
fn a_corrupt_cache_is_treated_as_stale() {
    let _guard = serial();
    let engine = FakeEngine::new();
    let path = cache_file(&engine);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, "{ not json").unwrap();
    let proxy = FakeGithub::hangup();
    let dir = tempfile::tempdir().unwrap();
    let out = update_run(&engine, dir.path(), &["config", "schema"], Some(&proxy));
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(proxy.finish().len(), 1, "an unreadable cache means a fetch");
}

#[test]
fn the_opt_out_variable_skips_the_fetch_for_a_stale_cache() {
    let _guard = serial();
    let engine = FakeEngine::new();
    write_cache(&engine, 25 * 3600, "99.0.0");
    let proxy = FakeGithub::hangup();
    let dir = tempfile::tempdir().unwrap();
    let mut cmd = engine.command(env!("CARGO_BIN_EXE_avocado"), &["config", "schema"]);
    let url = format!("http://127.0.0.1:{}", proxy.port);
    cmd.env("HTTPS_PROXY", &url)
        .env("https_proxy", &url)
        .env("AVOCADO_NO_UPDATE_CHECK", "1")
        .current_dir(dir.path());
    let out = cmd.output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(proxy.finish(), Vec::<String>::new());
}

#[test]
fn a_successful_lookup_prints_the_banner_and_caches_the_tag_for_a_day() {
    let _guard = serial();
    let engine = FakeEngine::new();
    let github = FakeGithub::start(Reply::Respond("200 OK", "{\"tag_name\": \"v99.2.0\"}"));
    let dir = tempfile::tempdir().unwrap();
    let out = update_run(&engine, dir.path(), &["config", "schema"], Some(&github));
    assert_eq!(out.status.code(), Some(0), "{}", plain(&out.stderr));
    assert!(
        plain(&out.stderr).contains(&banner("99.2.0")),
        "{}",
        plain(&out.stderr)
    );

    let seen = github.finish();
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert!(
        seen[0].starts_with("CONNECT api.github.com:443"),
        "{seen:?}"
    );
    let request = seen[1].to_lowercase();
    assert!(
        request.starts_with("get /repos/avocado-linux/avocado-cli/releases/latest http/1.1"),
        "{request}"
    );
    assert!(
        request.contains("accept: application/vnd.github+json"),
        "{request}"
    );
    assert!(
        request.contains("user-agent: avocado-linux/avocado-cli"),
        "{request}"
    );

    let cache: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(cache_file(&engine)).unwrap()).unwrap();
    assert_eq!(cache["latest_version"], "v99.2.0");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let stamped = cache["last_checked_secs"].as_u64().unwrap();
    assert!(now - stamped < 120, "stamped {stamped}, now {now}");

    // The next run reads the cache: no server, same banner.
    let again = update_run(&engine, dir.path(), &["config", "schema"], None);
    assert!(plain(&again.stderr).contains(&banner("99.2.0")));
}

#[test]
fn a_lookup_that_is_not_a_success_or_not_json_is_silent_and_not_cached() {
    let _guard = serial();
    let engine = FakeEngine::new();
    let dir = tempfile::tempdir().unwrap();
    for (status, body) in [
        ("500 Internal Server Error", "{\"tag_name\": \"v99.0.0\"}"),
        ("200 OK", "<html>rate limited</html>"),
        ("200 OK", "{\"no_tag\": true}"),
    ] {
        let github = FakeGithub::start(Reply::Respond(status, body));
        let out = update_run(&engine, dir.path(), &["config", "schema"], Some(&github));
        assert_eq!(
            out.status.code(),
            Some(0),
            "{status}: {}",
            plain(&out.stderr)
        );
        assert!(!plain(&out.stderr).contains("[UPDATE]"), "{status} {body}");
        assert_eq!(
            github.finish().len(),
            2,
            "{status} {body}: the request was made"
        );
        assert!(
            !cache_file(&engine).exists(),
            "{status} {body}: nothing is cached"
        );
    }
}

// ---------------------------------------------------------------------------
// kernel_resolver (through `avocado install`)
// ---------------------------------------------------------------------------

const KTARGET: &str = "x86_64-unknown-linux-gnu";

fn kernel_project(extra: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("avocado.yaml"),
        format!(
            "default_target: {KTARGET}
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
  packages:
    avocado-sdk-toolchain: '*'
runtimes:
  default:
    target: {KTARGET}
extensions: {{}}
{extra}"
        ),
    )
    .unwrap();
    dir
}

/// What the repoquery prints: kernels by both contracts, plus lines the
/// parser must ignore.
const FEED: &str = "avocado-kernel-6.6.10
avocado-kernel-6.12.3 = 6.12.3-r0
kernel-6.1.5
kernel-module-x-6.6.10
kernel-devsrc-6.12.3
config(kernel-base) = 1
avocado-sdk-toolchain 1.0-r0.x86_64
";

fn install(engine: &FakeEngine, dir: &Path, extra: &[&str]) -> Output {
    let mut args = vec!["--offline", "install"];
    args.extend_from_slice(extra);
    engine
        .command(env!("CARGO_BIN_EXE_avocado"), &args)
        .env("AVOCADO_NO_UPDATE_CHECK", "1")
        .env("AVOCADO_REPO_URL", "http://127.0.0.1:9")
        .current_dir(dir)
        .output()
        .expect("run avocado install")
}

fn pinned(dir: &Path) -> Option<String> {
    LockFile::load(dir)
        .unwrap()
        .get_kernel_version(KTARGET, &SysrootType::Rootfs)
        .cloned()
}

fn call_texts(engine: &FakeEngine) -> Vec<String> {
    calls_of(engine)
        .iter()
        .map(|c| format!("{}\n{}", c.argv.join("\n"), c.stdin_text()))
        .collect()
}

#[test]
fn install_pins_the_highest_available_kernel_and_excludes_the_others() {
    let _guard = serial();
    let engine = engine_printing(FEED);
    let dir = kernel_project("");
    let out = install(&engine, dir.path(), &[]);
    let stdout = plain(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", plain(&out.stderr));
    assert!(
        stdout.contains("Resolved kernel version: 6.12.3 (sysroot: rootfs)"),
        "{stdout}"
    );
    assert_eq!(pinned(dir.path()).as_deref(), Some("6.12.3"));

    let texts = call_texts(&engine);
    // The repoquery asks for both contracts in one container call.
    let queries: Vec<&String> = texts
        .iter()
        .filter(|t| t.contains("repoquery --whatprovides 'avocado-kernel-*' --provides"))
        .collect();
    assert!(!queries.is_empty(), "{texts:?}");
    assert!(queries
        .iter()
        .all(|t| t.contains("repoquery 'kernel-*' --qf")));
    // The older kernels' packages are hidden from the solver, the chosen one's are not.
    let excluded = |kver: &str| {
        texts
            .iter()
            .any(|t| t.contains(&format!("--exclude='kernel-*{kver}'")))
    };
    assert!(excluded("6.6.10"), "{texts:?}");
    assert!(excluded("6.1.5"), "{texts:?}");
    assert!(!excluded("6.12.3"), "the chosen kernel must stay visible");
    assert!(
        texts
            .iter()
            .any(|t| t.contains("--exclude='nv-kernel-module-*6.6.10'")
                && t.contains("--exclude='*-6.6.10'")),
        "every per-kernel package family of an off kernel is excluded"
    );
}

#[test]
fn install_honors_a_kernel_version_spec_over_the_highest_kernel() {
    let _guard = serial();
    let engine = engine_printing(FEED);
    let dir = kernel_project("kernel:\n  version: \"6.6.*\"\n");
    let out = install(&engine, dir.path(), &[]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", plain(&out.stderr));
    assert_eq!(pinned(dir.path()).as_deref(), Some("6.6.10"));
}

#[test]
fn install_keeps_a_locked_kernel_that_still_satisfies_the_spec() {
    let _guard = serial();
    let engine = engine_printing(FEED);
    let dir = kernel_project("");
    let mut lock = LockFile::new();
    for sysroot in [
        SysrootType::Rootfs,
        SysrootType::Initramfs,
        SysrootType::TargetSysroot,
    ] {
        lock.set_kernel_version(KTARGET, &sysroot, "6.6.10");
    }
    lock.save(dir.path()).unwrap();

    let out = install(&engine, dir.path(), &[]);
    let stdout = plain(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", plain(&out.stderr));
    assert_eq!(
        pinned(dir.path()).as_deref(),
        Some("6.6.10"),
        "the pin holds"
    );
    assert!(
        !stdout.contains("Resolved kernel version:"),
        "a kept pin is not re-resolved: {stdout}"
    );
    // The excludes follow the pinned kernel: the newer one is now the off kernel.
    assert!(call_texts(&engine)
        .iter()
        .any(|t| t.contains("--exclude='kernel-*6.12.3'")),);
}

#[test]
fn install_re_resolves_a_locked_kernel_the_spec_no_longer_allows() {
    let _guard = serial();
    let engine = engine_printing(FEED);
    let dir = kernel_project("kernel:\n  version: \"6.12.*\"\n");
    let mut lock = LockFile::new();
    lock.set_kernel_version(KTARGET, &SysrootType::Rootfs, "6.6.10");
    lock.save(dir.path()).unwrap();

    let out = install(&engine, dir.path(), &["-v"]);
    let stdout = plain(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", plain(&out.stderr));
    assert!(
        stdout.contains(
            "Lockfile-pinned kernel '6.6.10' no longer satisfies the configured kernel spec; re-resolving (sysroot: rootfs)"
        ),
        "{stdout}"
    );
    assert!(
        stdout.contains("Resolved kernel version: 6.12.3 (sysroot: rootfs)"),
        "{stdout}"
    );
    assert_eq!(pinned(dir.path()).as_deref(), Some("6.12.3"));
}

#[test]
fn install_fails_when_the_feed_has_no_kernels() {
    let _guard = serial();
    let engine = engine_printing("avocado-sdk-toolchain 1.0-r0.x86_64\n");
    let dir = kernel_project("");
    let out = install(&engine, dir.path(), &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        plain(&out.stderr).contains("no kernel versions found in the repository to choose from"),
        "{}",
        plain(&out.stderr)
    );
    assert_eq!(pinned(dir.path()), None);
}

#[test]
fn install_fails_listing_the_available_kernels_when_none_satisfies_the_spec() {
    let _guard = serial();
    let engine = engine_printing(FEED);
    let dir = kernel_project("kernel:\n  version: \"9.*\"\n");
    let out = install(&engine, dir.path(), &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        plain(&out.stderr).contains("available: 6.1.5, 6.12.3, 6.6.10"),
        "{}",
        plain(&out.stderr)
    );
    assert_eq!(pinned(dir.path()), None);
}

#[test]
fn install_runs_the_kernel_repoquery_once_per_feed_not_once_per_sysroot() {
    let _guard = serial();
    let engine = engine_printing(FEED);
    let dir = kernel_project("");
    let out = install(&engine, dir.path(), &[]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", plain(&out.stderr));
    let queries = call_texts(&engine)
        .iter()
        .filter(|t| t.contains("repoquery --whatprovides 'avocado-kernel-*' --provides"))
        .count();
    assert_eq!(
        queries, 1,
        "the available-kernel list is memoized per process"
    );
}

/// An architecture the machine running the test is not, and the arch name the
/// `tonistiigi/binfmt` image takes for it.
fn foreign_arch() -> (&'static str, &'static str) {
    if std::env::consts::ARCH == "x86_64" {
        ("aarch64", "arm64")
    } else {
        ("x86_64", "amd64")
    }
}

#[test]
fn cross_arch_emulation_is_left_alone_when_the_handler_is_registered() {
    let scope = Scope::new(FakeEngine::new());
    let (arch, _) = foreign_arch();

    rt().block_on(ensure_cross_arch_emulation("docker", arch))
        .unwrap();

    assert!(scope.calls().is_empty(), "{:?}", scope.calls());
}

#[test]
fn cross_arch_emulation_registers_a_missing_handler_and_checks_it_appeared() {
    let scope = Scope::new(FakeEngine::new());
    let (arch, docker_arch) = foreign_arch();
    let dir = PathBuf::from(std::env::var_os("AVOCADO_BINFMT_MISC_DIR").unwrap());
    std::fs::remove_file(dir.join(format!("qemu-{arch}"))).unwrap();

    let err = rt()
        .block_on(ensure_cross_arch_emulation("docker", arch))
        .unwrap_err();

    // The fake docker exits 0 but creates nothing, which is exactly the case the
    // post-registration check exists for.
    assert!(
        err.to_string().contains("registration appeared to succeed"),
        "{err}"
    );
    let calls = scope.calls();
    assert_eq!(calls.len(), 1, "{calls:?}");
    assert_eq!(
        calls[0].argv,
        [
            "run",
            "--privileged",
            "--rm",
            "tonistiigi/binfmt",
            "--install",
            docker_arch
        ]
    );
}
