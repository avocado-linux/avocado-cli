//! Dispatch through the binary: every subcommand parses and reaches its own
//! command with the options it was given.
//!
//! The built `avocado` runs against the recording fake `docker` in tests/support
//! and a loopback Connect API that records every request and answers 404. A case
//! passes when the command it names left its own mark: a message only that
//! command prints, the container call it made (target and container arguments
//! included), or the API request it sent. Where a command needs a project, the
//! tests below use CONFIG (one runtime `prod`, one extension `myext`); the
//! command-specific behavior itself is covered by the other `cli_*` targets.
//!
//! `--offline` plus a loopback `AVOCADO_REPO_URL` keeps the feed preflight off
//! the network.

#[path = "common/fake_engine.rs"]
mod fake_engine;

use fake_engine::{Call, FakeEngine};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const CONFIG: &str = "default_target: x86_64-unknown-linux-gnu
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
  packages:
    avocado-sdk-toolchain: '*'
runtimes:
  prod:
    target: x86_64-unknown-linux-gnu
    packages:
      avocado-runtime: '*'
extensions:
  myext:
    version: 1.0.0
    types: [sysext]
";

/// CONFIG with a Container Dev Mode block on `prod`.
const CONFIG_CONTAINER_DEV: &str = "default_target: x86_64-unknown-linux-gnu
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

/// What every container run prints: a kernel package name for the kernel
/// version choice, and `NAME VERSION` rows for the installed-package query.
const RUN_STDOUT: &str = "kernel-6.12\navocado-sdk-toolchain 1.0-r0.x86_64\n";

const TARGET: &str = "aarch64-unknown-linux-gnu";
const TARGET_ENV: &str = "AVOCADO_TARGET=aarch64-unknown-linux-gnu";
const CAP: &str = "--cap-add=NET_ADMIN";

// ---------------------------------------------------------------------------
// Loopback Connect API
// ---------------------------------------------------------------------------

/// Answers every request with `404 {"error":"nope"}` and records
/// `METHOD /path` plus the request body.
struct Api {
    url: String,
    stop: Arc<AtomicBool>,
    seen: Arc<Mutex<Vec<(String, String)>>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Api {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (stop2, seen2) = (stop.clone(), seen.clone());
        let thread = std::thread::spawn(move || {
            while !stop2.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = serve(stream, &seen2);
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                }
            }
        });
        Self {
            url,
            stop,
            seen,
            thread: Some(thread),
        }
    }

    fn requests(&self) -> Vec<(String, String)> {
        self.seen.lock().unwrap().clone()
    }
}

impl Drop for Api {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn serve(mut stream: TcpStream, seen: &Mutex<Vec<(String, String)>>) -> std::io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let line = head.lines().next().unwrap_or("");
    let mut parts = line.split_whitespace();
    let request = format!(
        "{} {}",
        parts.next().unwrap_or(""),
        parts.next().unwrap_or("")
    );
    let length = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())?
        })
        .unwrap_or(0);
    while buf.len() < head_end + length {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body = String::from_utf8_lossy(&buf[head_end..]).into_owned();
    seen.lock().unwrap().push((request, body));
    let reply = "{\"error\":\"nope\"}";
    write!(
        stream,
        "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
        reply.len()
    )
}

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

struct Outcome {
    code: Option<i32>,
    stdout: String,
    stderr: String,
    calls: Vec<Call>,
    requests: Vec<(String, String)>,
    project: tempfile::TempDir,
    // Kept so the engine's state directory outlives the assertions.
    _engine: FakeEngine,
}

impl Outcome {
    fn docker_text(&self) -> String {
        self.calls
            .iter()
            .map(|c| format!("{} {}", c.argv.join(" "), c.stdin_text()))
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn dump(&self) -> String {
        format!(
            "exit: {:?}\nstdout:\n{}\nstderr:\n{}\ndocker calls:\n{}\nrequests: {:?}",
            self.code,
            self.stdout,
            self.stderr,
            self.docker_text().chars().take(3000).collect::<String>(),
            self.requests
        )
    }
}

/// `FakeEngine::calls` panics when it reads a call directory that is half
/// written; retry until a read succeeds.
fn calls_after(engine: &FakeEngine) -> Vec<Call> {
    for _ in 0..20 {
        if let Ok(calls) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| engine.calls()))
        {
            return calls;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    engine.calls()
}

fn run_in(config: &str, args: &[&str]) -> Outcome {
    let mut engine = FakeEngine::new();
    engine.rule("run", 0, RUN_STDOUT, "");
    let project = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("avocado.yaml"), config).unwrap();
    let api = Api::start();
    let mut full = vec!["--offline"];
    full.extend_from_slice(args);
    let out = engine
        .command(env!("CARGO_BIN_EXE_avocado"), &full)
        .env("AVOCADO_REPO_URL", "http://127.0.0.1:9")
        .env("AVOCADO_CONNECT_URL", &api.url)
        .env("AVOCADO_CONNECT_TOKEN", "test-token")
        // `upgrade` looks up releases here instead of on api.github.com.
        .env("AVOCADO_UPGRADE_TEST_BASE_URL", &api.url)
        .current_dir(project.path())
        .output()
        .expect("run avocado");
    let calls = calls_after(&engine);
    let requests = api.requests();
    Outcome {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        calls,
        requests,
        project,
        _engine: engine,
    }
}

fn run(args: &[&str]) -> Outcome {
    run_in(CONFIG, args)
}

/// The expectations of one case.
#[derive(Default)]
struct Want {
    code: i32,
    out: Vec<&'static str>,
    err: Vec<&'static str>,
    docker: Vec<&'static str>,
    no_docker: Vec<&'static str>,
    reqs: Vec<&'static str>,
    body: Vec<&'static str>,
}

fn exits(code: i32) -> Want {
    Want {
        code,
        ..Want::default()
    }
}

impl Want {
    fn out(mut self, s: &'static str) -> Self {
        self.out.push(s);
        self
    }
    fn err(mut self, s: &'static str) -> Self {
        self.err.push(s);
        self
    }
    fn docker(mut self, s: &'static str) -> Self {
        self.docker.push(s);
        self
    }
    fn no_docker(mut self, s: &'static str) -> Self {
        self.no_docker.push(s);
        self
    }
    fn req(mut self, s: &'static str) -> Self {
        self.reqs.push(s);
        self
    }
    fn body(mut self, s: &'static str) -> Self {
        self.body.push(s);
        self
    }
}

fn check_outcome(o: &Outcome, want: &Want, args: &[&str]) {
    let ctx = || format!("args: {args:?}\n{}", o.dump());
    assert_eq!(o.code, Some(want.code), "exit code\n{}", ctx());
    for s in &want.out {
        assert!(o.stdout.contains(s), "stdout lacks {s:?}\n{}", ctx());
    }
    for s in &want.err {
        assert!(o.stderr.contains(s), "stderr lacks {s:?}\n{}", ctx());
    }
    let docker = o.docker_text();
    for s in &want.docker {
        assert!(docker.contains(s), "no docker call has {s:?}\n{}", ctx());
    }
    for s in &want.no_docker {
        assert!(!docker.contains(s), "a docker call has {s:?}\n{}", ctx());
    }
    for r in &want.reqs {
        assert!(
            o.requests.iter().any(|(line, _)| line == r),
            "no API request {r:?}\n{}",
            ctx()
        );
    }
    for b in &want.body {
        assert!(
            o.requests.iter().any(|(_, body)| body.contains(b)),
            "no API request body has {b:?}\n{}",
            ctx()
        );
    }
}

fn check(args: &[&str], want: Want) -> Outcome {
    let o = run(args);
    check_outcome(&o, &want, args);
    o
}

fn check_in(config: &str, args: &[&str], want: Want) -> Outcome {
    let o = run_in(config, args);
    check_outcome(&o, &want, args);
    o
}

fn cap_arg() -> String {
    format!("--container-arg={CAP}")
}

macro_rules! case {
    ($name:ident, [$($a:expr),* $(,)?], $want:expr) => {
        #[test]
        fn $name() {
            check(&[$($a),*], $want);
        }
    };
}

// ---------------------------------------------------------------------------
// Top-level commands
// ---------------------------------------------------------------------------

#[test]
fn init_creates_the_project_in_the_named_directory_for_the_given_target() {
    let o = check(
        &["init", "--target", TARGET, "--name", "demo", "newproj"],
        exits(0).out("Created config at"),
    );
    let config = std::fs::read_to_string(o.project.path().join("newproj/demo/avocado.yaml"))
        .expect("init writes avocado.yaml into the named directory");
    assert!(
        config.contains(TARGET),
        "the target option reaches the config, got:\n{config}"
    );
}

#[test]
fn init_minimal_writes_a_smaller_config_than_the_default() {
    let full = check(&["init", "full"], exits(0));
    let minimal = check(&["init", "--minimal", "small"], exits(0));
    let size = |o: &Outcome, d: &str| {
        std::fs::metadata(o.project.path().join(d).join("avocado.yaml"))
            .unwrap()
            .len()
    };
    assert!(
        size(&minimal, "small") < size(&full, "full"),
        "--minimal reaches InitCommand::with_minimal"
    );
}

#[test]
fn clean_without_state_reports_no_volume_to_remove() {
    check(
        &["clean", "--verbose"],
        exits(0)
            .out("No volume state found, skipping volume cleanup.")
            .out("No .avocado-state file found."),
    );
}

#[test]
fn clean_stamps_with_a_config_runs_the_stamp_cleanup_in_the_sdk_container_for_the_target() {
    check(
        &[
            "clean",
            "--stamps",
            "--config",
            "avocado.yaml",
            "--target",
            TARGET,
            "--force",
        ],
        exits(0).docker(TARGET_ENV),
    );
}

#[test]
fn clean_stamps_without_a_config_is_refused() {
    check(
        &["clean", "--stamps"],
        exits(1).err("--stamps requires a config file to be specified with -c/--config"),
    );
}

#[test]
fn install_without_packages_syncs_the_configured_runtime() {
    check(
        &["install"],
        exits(0).out("Installing packages and dependencies for 'prod' runtime"),
    );
}

#[test]
fn install_forwards_target_and_container_arguments_to_the_container_runs() {
    let cap = cap_arg();
    check(
        &["install", "--target", TARGET, &cap, "--dnf-arg=dnfflag"],
        exits(0).docker(TARGET_ENV).docker(CAP).docker("dnfflag"),
    );
}

#[test]
fn install_packages_without_a_scope_asks_for_one() {
    check(
        &["install", "curl"],
        exits(1).err("When installing packages, specify a scope"),
    );
}

#[test]
fn install_packages_with_two_scopes_is_refused() {
    check(
        &["install", "--sdk", "-e", "myext", "curl"],
        exits(1).err("Specify only one scope"),
    );
}

#[test]
fn install_packages_into_the_sdk_adds_them_to_the_config_and_installs() {
    let o = check(
        &["install", "--sdk", "curl"],
        exits(0)
            .out("Added 1 package(s) to SDK: curl")
            .out("Installing SDK dependencies."),
    );
    let config = std::fs::read_to_string(o.project.path().join("avocado.yaml")).unwrap();
    assert!(
        config.contains("curl"),
        "the package is saved to avocado.yaml, got:\n{config}"
    );
}

#[test]
fn install_packages_with_no_save_leaves_the_config_unchanged() {
    let o = check(
        &["install", "--sdk", "--no-save", "curl"],
        exits(0).out("Installing SDK dependencies."),
    );
    let config = std::fs::read_to_string(o.project.path().join("avocado.yaml")).unwrap();
    assert_eq!(config, CONFIG, "--no-save keeps avocado.yaml as it was");
}

#[test]
fn uninstall_without_a_scope_asks_for_one() {
    check(
        &["uninstall", "curl"],
        exits(1).err("When uninstalling packages, specify a scope"),
    );
}

#[test]
fn uninstall_with_two_scopes_is_refused() {
    check(
        &["uninstall", "--sdk", "-e", "myext", "curl"],
        exits(1).err("Specify only one scope"),
    );
}

#[test]
fn uninstall_from_the_sdk_reports_the_package_missing() {
    check(
        &["uninstall", "--sdk", "curl"],
        exits(0).err("None of the specified packages found in SDK."),
    );
}

#[test]
fn uninstall_from_an_extension_without_packages_names_the_extension() {
    check(
        &["uninstall", "-e", "myext", "curl"],
        exits(1).err("No 'packages:' block found in the extension 'myext' section"),
    );
}

#[test]
fn build_uses_the_given_target_and_builds_the_config_runtimes() {
    check(
        &["build", "--target", TARGET],
        exits(0).out("Using target: aarch64-unknown-linux-gnu (from CLI argument (--target))"),
    );
}

#[test]
fn build_runtime_option_selects_that_runtime() {
    check(
        &["build", "--runtime", "prod"],
        exits(1).out("Building 'prod' runtime"),
    );
}

#[test]
fn build_with_an_unknown_runtime_is_refused_before_any_container_call() {
    let o = check(
        &["build", "--runtime", "ghost"],
        exits(1).err("ghost").no_docker("run"),
    );
    assert!(
        o.calls.is_empty(),
        "no container call, got {}",
        o.docker_text()
    );
}

#[test]
fn fetch_forwards_target_and_container_arguments() {
    let cap = cap_arg();
    check(
        &["fetch", "--target", TARGET, &cap, "--dnf-arg=dnfflag"],
        exits(0)
            .out("Fetching repository metadata for all sysroots")
            .docker(TARGET_ENV)
            .docker(CAP)
            .docker("dnfflag"),
    );
}

#[test]
fn fetch_with_an_unknown_runtime_is_refused() {
    check(&["fetch", "--runtime", "ghost"], exits(1).err("ghost"));
}

#[test]
fn upgrade_with_an_unmatched_version_reports_no_release() {
    // The fake API answers every path with 404, so the lookup for this tag
    // reaches the "no release" branch, not a DNS error that happens to
    // mention the version.
    check(
        &["upgrade", "--version", "0.0.0"],
        exits(1)
            .err("No releases match version '0.0.0'")
            .req("GET /releases/tags/0.0.0"),
    );
}

#[test]
fn completion_prints_the_registration_wrapper_for_the_shell() {
    check(
        &["completion", "bash"],
        exits(0)
            .out("_clap_complete_avocado()")
            .out("complete -o nospace -o bashdefault -F _clap_complete_avocado avocado"),
    );
}

#[test]
fn completion_for_zsh_prints_the_zsh_wrapper() {
    check(&["completion", "zsh"], exits(0).out("#compdef avocado"));
}

#[test]
fn provision_dry_run_names_the_missing_sdk_install() {
    check(
        &["provision", "prod", "--dry-run"],
        exits(1)
            .out("Using runtime: prod (from CLI argument (--runtime))")
            .err("--dry-run cannot be verified, stone manifest could not be read"),
    );
}

#[test]
fn provision_rubicon_cannot_be_combined_with_out() {
    check(
        &["provision", "prod", "--rubicon", "r1", "--out", "x"],
        exits(1).err("--rubicon cannot be combined with --list, --pack, --bundle or --out"),
    );
}

#[test]
fn provision_rubicon_with_json_output_is_refused() {
    check(
        &["provision", "prod", "--rubicon", "r1", "--output", "json"],
        exits(1).err("--output json is not supported with --bundle or --rubicon"),
    );
}

#[test]
fn provision_bundle_reads_the_bundle_source() {
    check(
        &["provision", "--bundle", "no-such-bundle.tar"],
        exits(1).err("No such file or directory"),
    );
}

#[test]
fn provision_list_reads_the_profiles_of_the_sdk_volume() {
    check(
        &["provision", "--list"],
        exits(0).out("SDK not yet installed for this project. Run `avocado install` first."),
    );
}

#[test]
fn deploy_requires_a_device() {
    check(&["deploy", "prod"], exits(2).err("--device <DEVICE>"));
}

#[test]
fn deploy_resolves_the_runtime_and_checks_the_stamps() {
    check(
        &["deploy", "prod", "--device", "dev1", "--target", TARGET],
        exits(1).out("Using runtime: prod").out(TARGET),
    );
}

#[test]
fn deploy_with_an_unknown_runtime_names_it() {
    check(
        &["deploy", "ghost", "--device", "dev1"],
        exits(1).err("ghost"),
    );
}

#[test]
fn var_key_derive_reports_the_missing_recovery_secret_for_the_runtime() {
    check(
        &["var-key", "derive", "prod", "--uid", "1"],
        exits(1).err("runtimes.prod.var.recovery is not set in avocado.yaml"),
    );
}

#[test]
fn var_key_enroll_reports_the_missing_recovery_secret_for_the_runtime() {
    check(
        &["var-key", "enroll", "prod", "--device", "d1"],
        exits(1).err("runtimes.prod.var.recovery is not set in avocado.yaml"),
    );
}

#[test]
fn signing_keys_list_reports_an_empty_registry() {
    check(
        &["signing-keys", "list"],
        exits(0).out("No signing keys registered."),
    );
}

#[test]
fn signing_keys_remove_names_the_missing_key() {
    check(
        &["signing-keys", "remove", "nokey"],
        exits(1).err("No signing key found with name or key ID 'nokey'"),
    );
}

#[test]
fn signing_keys_create_rejects_a_non_pkcs11_uri() {
    check(
        &["signing-keys", "create", "k1", "--uri", "file:///x"],
        exits(1).err("Invalid URI: 'file:///x'. Expected a pkcs11: URI"),
    );
}

#[test]
fn signing_keys_import_reads_the_given_key_file() {
    check(
        &[
            "signing-keys",
            "import",
            "k1",
            "--key",
            "/nonexistent-key.pem",
            "--cert",
            "/nonexistent-cert.pem",
        ],
        exits(1).err("/nonexistent-key.pem"),
    );
}

#[test]
fn sign_without_signing_config_reports_no_runtimes_to_sign() {
    check(
        &["sign"],
        exits(0).out("No runtimes with signing configuration found."),
    );
}

#[test]
fn sign_with_an_unknown_runtime_name_is_refused() {
    check(
        &["sign", "ghost"],
        exits(1).err("Invalid runtime specified: 'ghost'"),
    );
}

#[test]
fn prune_dry_run_scans_for_abandoned_volumes() {
    check(
        &["prune", "--dry-run"],
        exits(0)
            .out("Scanning for abandoned Docker volumes...")
            .out("No Avocado-related volumes found."),
    );
}

#[test]
fn save_without_state_asks_for_an_install_first() {
    check(
        &["save", "--output", "out.tar"],
        exits(1).err("No .avocado-state found. Run 'avocado install' or 'avocado build' first."),
    );
}

#[test]
fn load_names_the_missing_input_file() {
    check(
        &["load", "--input", "missing.tar"],
        exits(1).err("Input file not found: missing.tar"),
    );
}

#[test]
fn unlock_with_an_empty_lock_has_nothing_to_unlock() {
    check(
        &["unlock", "--sdk"],
        exits(0).out("Lock file is empty, nothing to unlock."),
    );
}

#[test]
fn unlock_with_an_unknown_runtime_is_refused() {
    check(&["unlock", "--runtime", "ghost"], exits(1).err("ghost"));
}

#[test]
fn update_offline_refuses_to_look_up_the_snapshot() {
    check(
        &["update"],
        exits(1).err("`avocado update` looks up the channel's latest snapshot over the network"),
    );
}

// ---------------------------------------------------------------------------
// runtime
// ---------------------------------------------------------------------------

#[test]
fn runtime_list_lists_the_config_runtimes() {
    check(
        &["runtime", "list"],
        exits(0).out("prod").out("Listed 1 runtime(s)."),
    );
}

#[test]
fn runtime_deps_lists_the_runtime_packages() {
    check(
        &["runtime", "deps", "prod"],
        exits(0)
            .out("Using runtime: prod")
            .out("(pkg) avocado-runtime (*)"),
    );
}

#[test]
fn runtime_install_forwards_target_and_container_arguments() {
    let cap = cap_arg();
    check(
        &["runtime", "install", "prod", "--target", TARGET, &cap],
        exits(1)
            .out("Installing dependencies for runtime 'prod'")
            .docker(TARGET_ENV)
            .docker(CAP),
    );
}

#[test]
fn runtime_build_names_the_missing_steps_for_the_runtime() {
    let cap = cap_arg();
    check(
        &["runtime", "build", "prod", "--target", TARGET, &cap],
        exits(1)
            .out("Using runtime: prod")
            .out("Missing steps:")
            .docker(TARGET_ENV)
            .docker(CAP),
    );
}

#[test]
fn runtime_clean_cleans_the_named_runtime_in_the_container() {
    let cap = cap_arg();
    check(
        &["runtime", "clean", "prod", "--target", TARGET, &cap],
        exits(0)
            .out("Cleaning runtime 'prod'...")
            .out("Successfully cleaned runtime 'prod'.")
            .docker(TARGET_ENV)
            .docker(CAP),
    );
}

#[test]
fn runtime_sign_names_the_runtime_in_the_missing_steps() {
    check(
        &["runtime", "sign", "prod", "--target", TARGET],
        exits(1)
            .out("runtime 'prod' build (runtime/prod/build.stamp)")
            .out(TARGET),
    );
}

#[test]
fn runtime_dnf_passes_the_command_and_options_to_the_container() {
    let cap = cap_arg();
    check(
        &[
            "runtime",
            "dnf",
            "--runtime",
            "prod",
            "--target",
            TARGET,
            &cap,
            "search",
            "tool",
        ],
        exits(0)
            .out("DNF command completed successfully.")
            .docker(TARGET_ENV)
            .docker(CAP)
            .docker("'search' 'tool'"),
    );
}

#[test]
fn runtime_dnf_with_an_unknown_runtime_is_refused() {
    check(
        &["runtime", "dnf", "--runtime", "ghost", "search", "tool"],
        exits(1).err("ghost"),
    );
}

#[test]
fn runtime_deploy_requires_a_device() {
    check(
        &["runtime", "deploy", "prod"],
        exits(2).err("--device <DEVICE>"),
    );
}

#[test]
fn runtime_deploy_checks_the_stamps_of_the_named_runtime() {
    check(
        &["runtime", "deploy", "prod", "--device", "dev1"],
        exits(1).out("Using runtime: prod").out("Missing steps:"),
    );
}

#[test]
fn runtime_provision_dry_run_names_the_missing_sdk_install() {
    check(
        &["runtime", "provision", "prod", "--dry-run"],
        exits(1)
            .out("Using runtime: prod")
            .err("--dry-run cannot be verified, stone manifest could not be read"),
    );
}

// ---------------------------------------------------------------------------
// ext
// ---------------------------------------------------------------------------

#[test]
fn ext_list_lists_the_config_extensions() {
    check(
        &["ext", "list"],
        exits(0).out("myext").out("Listed 1 extension(s)."),
    );
}

#[test]
fn ext_deps_prints_the_named_extension() {
    check(
        &["ext", "deps", "myext"],
        exits(0).out("Extension: myext").out("No dependencies"),
    );
}

#[test]
fn ext_install_resolves_the_sole_runtime_and_forwards_options() {
    let cap = cap_arg();
    check(
        &["ext", "install", "myext", "--target", TARGET, &cap],
        exits(0)
            .out("Using runtime: prod (from sole runtime in config)")
            .out("Installed 1 extension(s).")
            .docker(TARGET_ENV)
            .docker(CAP),
    );
}

#[test]
fn ext_install_names_the_extension_given_with_the_flag() {
    check(
        &["ext", "install", "--extension", "myext"],
        exits(0).out("Installing 1 extension(s): myext."),
    );
}

#[test]
fn ext_fetch_without_remote_extensions_says_so() {
    check(
        &["ext", "fetch", "myext"],
        exits(0).out("No remote extensions found in configuration."),
    );
}

#[test]
fn ext_build_resolves_the_runtime_and_asks_for_the_lock_state() {
    check(
        &["ext", "build", "myext"],
        exits(1)
            .out("Using runtime: prod (from sole runtime in config)")
            .err("No lockfile state for target 'x86_64-unknown-linux-gnu'"),
    );
}

#[test]
fn ext_build_without_a_name_asks_for_one() {
    check(
        &["ext", "build"],
        exits(1).err("extension name is required"),
    );
}

#[test]
fn ext_checkout_names_the_missing_extension_install() {
    check(
        &[
            "ext",
            "checkout",
            "myext",
            "--ext-path",
            "a",
            "--src-path",
            "b",
            "--target",
            TARGET,
        ],
        exits(1)
            .out("extension 'myext' install (ext/myext/install.stamp)")
            .out(TARGET),
    );
}

#[test]
fn ext_dnf_passes_the_command_and_options_to_the_container() {
    let cap = cap_arg();
    check(
        &[
            "ext",
            "dnf",
            "--extension",
            "myext",
            "--target",
            TARGET,
            &cap,
            "search",
            "tool",
        ],
        exits(0)
            .out("DNF command completed successfully.")
            .docker(TARGET_ENV)
            .docker(CAP)
            .docker("'search' 'tool'"),
    );
}

#[test]
fn ext_clean_cleans_the_named_extension_in_the_container() {
    let cap = cap_arg();
    check(
        &["ext", "clean", "myext", "--target", TARGET, &cap],
        exits(0)
            .out("Cleaning extension 'myext'...")
            .out("Successfully cleaned extension 'myext'.")
            .docker(TARGET_ENV)
            .docker(CAP),
    );
}

#[test]
fn ext_image_asks_for_the_lock_state() {
    check(
        &["ext", "image", "myext"],
        exits(1).err("No lockfile state for target 'x86_64-unknown-linux-gnu'"),
    );
}

#[test]
fn ext_package_builds_the_rpm_for_the_extension() {
    let cap = cap_arg();
    check(
        &["ext", "package", "myext", "--target", TARGET, &cap],
        exits(0)
            .out("Successfully created RPM package:")
            .out("myext-1.0.0")
            .docker(TARGET_ENV)
            .docker(CAP),
    );
}

// ---------------------------------------------------------------------------
// rootfs, initramfs, kernel, sbom
// ---------------------------------------------------------------------------

#[test]
fn rootfs_install_forwards_target_and_container_arguments() {
    let cap = cap_arg();
    check(
        &["rootfs", "install", "--target", TARGET, &cap],
        exits(1)
            .out("Installing rootfs sysroot.")
            .docker(TARGET_ENV)
            .docker(CAP),
    );
}

#[test]
fn rootfs_image_builds_the_image_in_the_container() {
    let cap = cap_arg();
    check(
        &["rootfs", "image", "--target", TARGET, &cap],
        exits(0)
            .out("Building rootfs image.")
            .out("Built rootfs image.")
            .docker(TARGET_ENV)
            .docker(CAP),
    );
}

#[test]
fn rootfs_clean_cleans_the_sysroot_in_the_container() {
    let cap = cap_arg();
    check(
        &["rootfs", "clean", "--target", TARGET, &cap],
        exits(0)
            .out("Cleaning rootfs sysroot.")
            .out("Cleaned rootfs sysroot.")
            .docker(TARGET_ENV)
            .docker(CAP),
    );
}

#[test]
fn initramfs_install_forwards_target_and_container_arguments() {
    let cap = cap_arg();
    check(
        &["initramfs", "install", "--target", TARGET, &cap],
        exits(1)
            .out("Installing initramfs sysroot.")
            .docker(TARGET_ENV)
            .docker(CAP),
    );
}

#[test]
fn initramfs_image_builds_the_image_in_the_container() {
    let cap = cap_arg();
    check(
        &["initramfs", "image", "--target", TARGET, &cap],
        exits(0)
            .out("Building initramfs image.")
            .out("Built initramfs image.")
            .docker(TARGET_ENV)
            .docker(CAP),
    );
}

#[test]
fn initramfs_clean_cleans_the_sysroot_in_the_container() {
    let cap = cap_arg();
    check(
        &["initramfs", "clean", "--target", TARGET, &cap],
        exits(0)
            .out("Cleaning initramfs sysroot.")
            .out("Cleaned initramfs sysroot.")
            .docker(TARGET_ENV)
            .docker(CAP),
    );
}

#[test]
fn kernel_image_builds_the_kernel_image_in_the_container() {
    let cap = cap_arg();
    check(
        &["kernel", "image", "--target", TARGET, &cap],
        exits(0)
            .out("Building kernel image.")
            .out("Built kernel image.")
            .docker(TARGET_ENV)
            .docker(CAP),
    );
}

#[test]
fn sbom_reads_the_installed_packages_of_the_target() {
    let cap = cap_arg();
    check(
        &["sbom", "--target", TARGET, &cap],
        exits(1)
            .err("No installed package was found in any sysroot for target 'aarch64-unknown-linux-gnu'")
            .docker(TARGET_ENV)
            .docker(CAP),
    );
}

// ---------------------------------------------------------------------------
// sdk
// ---------------------------------------------------------------------------

#[test]
fn sdk_install_forwards_target_and_container_arguments() {
    let cap = cap_arg();
    check(
        &[
            "sdk",
            "install",
            "--target",
            TARGET,
            &cap,
            "--dnf-arg=dnfflag",
        ],
        exits(0)
            .out("Installed SDK for target 'aarch64-unknown-linux-gnu'.")
            .docker(TARGET_ENV)
            .docker(CAP)
            .docker("dnfflag"),
    );
}

#[test]
fn sdk_run_executes_the_command_in_the_container() {
    let cap = cap_arg();
    check(
        &[
            "sdk",
            "run",
            "--target",
            TARGET,
            &cap,
            "--",
            "echo",
            "hello-dispatch",
        ],
        exits(0)
            .out("SDK command completed successfully.")
            .docker(TARGET_ENV)
            .docker(CAP)
            .docker("'echo' 'hello-dispatch'"),
    );
}

#[test]
fn sdk_deps_lists_the_sdk_packages() {
    check(
        &["sdk", "deps"],
        exits(0)
            .out("SDK Dependencies")
            .out("(pkg) avocado-sdk-toolchain (*)"),
    );
}

#[test]
fn sdk_compile_names_the_missing_sdk_install() {
    let cap = cap_arg();
    check(
        &["sdk", "compile", "--target", TARGET, &cap],
        exits(1)
            .err("Cannot run SDK compile - dependencies not satisfied")
            .docker(TARGET_ENV)
            .docker(CAP),
    );
}

#[test]
fn sdk_dnf_passes_the_command_and_options_to_the_container() {
    let cap = cap_arg();
    check(
        &["sdk", "dnf", "--target", TARGET, &cap, "search", "tool"],
        exits(0)
            .out("DNF command completed successfully.")
            .docker(TARGET_ENV)
            .docker(CAP)
            .docker("'search' 'tool'"),
    );
}

#[test]
fn sdk_clean_removes_the_sdk_directory_in_the_container() {
    let cap = cap_arg();
    check(
        &["sdk", "clean", "--target", TARGET, &cap],
        exits(0)
            .out("Successfully removed SDK directory.")
            .docker(TARGET_ENV)
            .docker(CAP),
    );
}

#[test]
fn sdk_package_names_the_section_in_the_missing_steps() {
    let cap = cap_arg();
    check(
        &["sdk", "package", "prod", "--target", TARGET, &cap],
        exits(1)
            .out("Missing steps:")
            .docker(TARGET_ENV)
            .docker(CAP),
    );
}

// ---------------------------------------------------------------------------
// config, feed, container dev
// ---------------------------------------------------------------------------

#[test]
fn config_show_prints_the_runtime_target_pairs() {
    check(
        &["config", "show"],
        exits(0)
            .out("Config: ./avocado.yaml")
            .out("- prod → x86_64-unknown-linux-gnu"),
    );
}

#[test]
fn config_schema_prints_the_json_schema() {
    check(
        &["config", "schema"],
        exits(0).out("\"$schema\": \"https://json-schema.org/draft/2020-12/schema\""),
    );
}

#[test]
fn config_validate_accepts_the_project_config() {
    check(
        &["config", "validate"],
        exits(0).out("./avocado.yaml is valid"),
    );
}

#[test]
fn feed_index_walks_the_given_directory() {
    let o = check(
        &["feed", "index", "."],
        exits(0).out("Directory walk done - 0 packages"),
    );
    assert!(
        o.project.path().join("repodata").exists(),
        "the repository metadata is written into the directory"
    );
}

#[test]
fn container_dev_status_reports_no_session() {
    check_in(
        CONFIG_CONTAINER_DEV,
        &["container", "dev", "status"],
        exits(0).out("container dev: not running (no active `up` session)."),
    );
}

#[test]
fn container_dev_down_reports_nothing_to_tear_down() {
    check_in(
        CONFIG_CONTAINER_DEV,
        &["container", "dev", "down"],
        exits(0).out("container dev: nothing to tear down (no active `up` session)."),
    );
}

#[test]
fn container_dev_sync_requires_an_active_session() {
    check_in(
        CONFIG_CONTAINER_DEV,
        &["container", "dev", "sync"],
        exits(1).err("container dev: no active `up` session to sync"),
    );
}

#[test]
fn container_dev_prune_sweeps_the_project_store() {
    check_in(
        CONFIG_CONTAINER_DEV,
        &["container", "dev", "prune"],
        exits(0).out("container dev prune: swept 0 unreferenced blob(s)"),
    );
}

#[test]
fn container_dev_up_is_refused_without_the_container_dev_block() {
    check(
        &["container", "dev", "up"],
        exits(1).err("no runtime has a `container_dev` block"),
    );
}

// ---------------------------------------------------------------------------
// hitl
// ---------------------------------------------------------------------------

#[test]
fn hitl_status_reports_no_servers() {
    check(
        &["hitl", "status"],
        exits(0).out("No HITL servers. Start one with `avocado hitl start -e <extension>`."),
    );
}

#[test]
fn hitl_stop_all_reports_no_servers() {
    check(
        &["hitl", "stop", "--all"],
        exits(0).out("No HITL servers to stop."),
    );
}

#[test]
fn hitl_stop_for_the_project_stops_the_server_of_its_target() {
    check(
        &["hitl", "stop", "--target", TARGET],
        exits(0).out("Stopped and removed avocado-hitl-aarch64-unknown-linux-gnu-"),
    );
}

#[test]
fn hitl_logs_resolves_the_target_before_reading_the_logs() {
    check(
        &["hitl", "logs", "--target", TARGET],
        exits(0).out("Using target: aarch64-unknown-linux-gnu (from CLI argument (--target))"),
    );
}

#[test]
fn hitl_server_without_extensions_is_refused() {
    check(
        &["hitl", "server"],
        exits(1).err("No extensions given. Pass one or more with -e <name>"),
    );
}

#[test]
fn hitl_start_names_the_missing_extension_stamps() {
    check(
        &["hitl", "start", "-e", "myext", "--target", TARGET],
        exits(1)
            .out("Validating extension stamps...")
            .out("Missing steps:"),
    );
}

#[test]
fn hitl_server_runs_the_same_extension_validation_in_the_foreground() {
    check(
        &["hitl", "server", "-e", "myext", "--target", TARGET],
        exits(1)
            .out("Validating extension stamps...")
            .out("Missing steps:"),
    );
}

#[test]
fn hitl_sync_requires_a_device() {
    check(&["hitl", "sync"], exits(2).err("--device <DEVICE>"));
}

#[test]
fn hitl_sync_refreshes_extensions_on_the_given_device() {
    check(
        &["hitl", "sync", "--device", "dev1"],
        exits(1).out("Refreshing extensions on dev1 (avocadoctl ext refresh)..."),
    );
}

// ---------------------------------------------------------------------------
// rubicon
// ---------------------------------------------------------------------------

#[test]
fn rubicon_list_without_boards_says_none_are_added() {
    check(
        &["rubicon", "--via", "local", "list"],
        exits(0)
            .out("No Rubicons. Add one to this machine's VM with `avocado rubicon add <address>`."),
    );
}

#[test]
fn rubicon_add_stores_the_board_and_list_shows_it() {
    let args_add = [
        "--offline",
        "rubicon",
        "--via",
        "local",
        "add",
        "127.0.0.1:1",
        "--label",
        "lab",
    ];
    let mut engine = FakeEngine::new();
    engine.rule("run", 0, RUN_STDOUT, "");
    let project = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("avocado.yaml"), CONFIG).unwrap();
    let exec = |args: &[&str]| {
        engine
            .command(env!("CARGO_BIN_EXE_avocado"), args)
            .current_dir(project.path())
            .output()
            .expect("run avocado")
    };
    let add = exec(&args_add);
    assert_eq!(add.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&add.stdout).contains("Rubicon 127.0.0.1:1 added"));
    let list = exec(&["--offline", "rubicon", "--via", "local", "list"]);
    let text = String::from_utf8_lossy(&list.stdout);
    assert_eq!(
        list.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&list.stderr)
    );
    assert!(
        text.contains("lab") && text.contains("127.0.0.1:1"),
        "list shows the added board with its label, got:\n{text}"
    );
    let remove = exec(&["--offline", "rubicon", "--via", "local", "remove", "lab"]);
    assert!(
        String::from_utf8_lossy(&remove.stderr).contains("no Rubicon \"lab\"")
            || remove.status.code() == Some(0),
        "remove addresses the board by label"
    );
}

#[test]
fn rubicon_show_for_an_unknown_board_names_it() {
    check(
        &["rubicon", "--via", "local", "show", "b1"],
        exits(1).err("this machine's avocado-vm has no Rubicon \"b1\""),
    );
}

#[test]
fn rubicon_remove_for_an_unknown_board_names_it() {
    check(
        &["rubicon", "--via", "local", "remove", "b1"],
        exits(1).err("this machine's avocado-vm has no Rubicon \"b1\""),
    );
}

#[test]
fn rubicon_label_for_an_unknown_board_names_it() {
    check(
        &["rubicon", "--via", "local", "label", "b1", "new"],
        exits(1).err("this machine's avocado-vm has no Rubicon \"b1\""),
    );
}

#[test]
fn rubicon_run_names_the_missing_profile() {
    check(
        &["rubicon", "run", "nightly"],
        exits(1).err("no run profile \"nightly\" under rubicon.run (defined: none)"),
    );
}

#[test]
fn rubicon_console_for_an_unknown_board_names_it() {
    check(
        &[
            "rubicon",
            "--via",
            "local",
            "console",
            "b1",
            "--read-only",
            "--for",
            "1",
        ],
        exits(1).err("this machine's avocado-vm has no Rubicon \"b1\""),
    );
}

#[test]
fn rubicon_logs_for_an_unknown_board_names_it() {
    check(
        &["rubicon", "--via", "local", "logs", "b1"],
        exits(1).err("this machine's avocado-vm has no Rubicon \"b1\""),
    );
}

#[test]
fn rubicon_cancel_without_a_board_or_default_asks_for_one() {
    check(
        &["rubicon", "cancel", "job1"],
        exits(1).err("no Rubicon named, and the project sets no `rubicon.default`"),
    );
}

#[test]
fn rubicon_claim_for_an_unknown_board_names_it() {
    check(
        &["rubicon", "--via", "local", "claim", "b1"],
        exits(1).err("this machine's avocado-vm has no Rubicon \"b1\""),
    );
}

#[test]
fn rubicon_update_reads_the_given_firmware_file() {
    check(
        &[
            "rubicon",
            "--via",
            "local",
            "update",
            "b1",
            "--file",
            "missing.bin",
        ],
        exits(1).err("read missing.bin"),
    );
}

#[test]
fn rubicon_update_without_a_source_asks_for_file_or_version() {
    check(
        &["rubicon", "--via", "local", "update", "--all"],
        exits(1).err("give exactly one of --file or --version"),
    );
}

// ---------------------------------------------------------------------------
// vm
// ---------------------------------------------------------------------------

#[test]
fn vm_status_reports_a_stopped_vm() {
    check(
        &["vm", "status"],
        exits(0).out("avocado-vm is not running."),
    );
}

#[test]
fn vm_start_without_an_install_asks_for_an_update() {
    check(
        &["vm", "start"],
        exits(1).err("no avocado-vm install found. Run `avocado vm update`"),
    );
}

#[test]
fn vm_stop_reports_the_vm_stopped() {
    check(&["vm", "stop"], exits(0).out("avocado-vm stopped."));
}

#[test]
fn vm_shell_requires_a_running_vm() {
    check(
        &["vm", "shell"],
        exits(1).err("avocado-vm is not running (no pidfile)"),
    );
}

#[test]
fn vm_logs_names_the_missing_serial_log() {
    check(&["vm", "logs"], exits(1).err("no serial log at"));
}

#[test]
fn vm_rebuild_without_a_source_names_the_missing_directory() {
    check(
        &["vm", "rebuild"],
        exits(1).err("--vm-source not given and AVOCADO_VM_DIR is unset"),
    );
}

#[test]
fn vm_reset_without_a_recorded_artifact_dir_is_refused() {
    check(
        &["vm", "reset", "--yes"],
        exits(1).err("no recorded artifact dir at"),
    );
}

#[test]
fn vm_connect_status_requires_a_running_vm() {
    check(
        &["vm", "connect", "--status"],
        exits(1).err("the VM is not running; start it first"),
    );
}

#[test]
fn vm_connect_disconnect_requires_a_running_vm() {
    check(
        &["vm", "connect", "--disconnect"],
        exits(1).err("the VM is not running; start it first"),
    );
}

#[test]
fn vm_supervise_requires_its_ports() {
    check(
        &["vm", "supervise"],
        exits(2).err("--user-port <USER_PORT>"),
    );
}

#[test]
fn vm_rubicon_list_without_boards_says_none_are_configured() {
    check(
        &["vm", "rubicon", "list"],
        exits(0).out("No Rubicons configured. Add one with `avocado vm rubicon add <address>`."),
    );
}

#[test]
fn vm_rubicon_remove_names_the_missing_address() {
    check(
        &["vm", "rubicon", "remove", "1.2.3.4"],
        exits(1).err("no Rubicon 1.2.3.4 configured"),
    );
}

#[test]
fn vm_rubicon_add_records_the_address() {
    check(
        &["vm", "rubicon", "add", "1.2.3.4"],
        exits(0).out("Rubicon 1.2.3.4 added"),
    );
}

#[test]
fn vm_service_status_reports_not_installed() {
    check(
        &["vm", "service", "status"],
        exits(0).out("service: not installed"),
    );
}

#[test]
fn vm_config_list_reports_empty_config() {
    check(
        &["vm", "config", "list"],
        exits(0).out("(no config set; use `avocado vm config set <key> <value>`)"),
    );
}

#[test]
fn vm_config_get_prints_the_key_as_json() {
    check(
        &["vm", "config", "get", "--output", "json", "somekey"],
        exits(0).out("{\"key\":\"somekey\",\"value\":null}"),
    );
}

#[test]
fn vm_config_set_then_get_returns_the_value() {
    let mut engine = FakeEngine::new();
    engine.rule("run", 0, RUN_STDOUT, "");
    let project = tempfile::tempdir().unwrap();
    let exec = |args: &[&str]| {
        engine
            .command(env!("CARGO_BIN_EXE_avocado"), args)
            .current_dir(project.path())
            .output()
            .expect("run avocado")
    };
    let set = exec(&["--offline", "vm", "config", "set", "memory_mib", "2048"]);
    assert_eq!(
        set.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&set.stderr)
    );
    let get = exec(&[
        "--offline",
        "vm",
        "config",
        "get",
        "--output",
        "json",
        "memory_mib",
    ]);
    assert_eq!(
        String::from_utf8_lossy(&get.stdout).trim(),
        "{\"key\":\"memory_mib\",\"value\":2048}"
    );
    let unset = exec(&["--offline", "vm", "config", "unset", "memory_mib"]);
    assert_eq!(unset.status.code(), Some(0));
    let again = exec(&[
        "--offline",
        "vm",
        "config",
        "get",
        "--output",
        "json",
        "memory_mib",
    ]);
    assert_eq!(
        String::from_utf8_lossy(&again.stdout).trim(),
        "{\"key\":\"memory_mib\",\"value\":null}"
    );
}

// ---------------------------------------------------------------------------
// connect: each command is told apart by the request it sends
// ---------------------------------------------------------------------------

#[test]
fn connect_auth_status_reports_not_logged_in() {
    check(
        &["connect", "auth", "status"],
        exits(0).out("Not logged in."),
    );
}

#[test]
fn connect_auth_logout_reports_not_logged_in() {
    check(
        &["connect", "auth", "logout"],
        exits(0).out("Not logged in."),
    );
}

case!(
    connect_orgs_list_asks_the_api_who_is_logged_in,
    ["connect", "orgs", "list"],
    exits(1).req("GET /api/me")
);

case!(
    connect_projects_list_requests_the_projects_of_the_org,
    ["connect", "projects", "list", "--org", "o1"],
    exits(1).req("GET /api/orgs/o1/projects")
);

case!(
    connect_projects_create_posts_the_name,
    ["connect", "projects", "create", "--org", "o1", "--name", "nm"],
    exits(1)
        .req("POST /api/orgs/o1/projects")
        .body("\"name\":\"nm\"")
);

case!(
    connect_projects_delete_deletes_the_project_after_confirmation,
    ["connect", "projects", "delete", "--org", "o1", "--id", "p1", "--yes"],
    exits(1).req("DELETE /api/orgs/o1/projects/p1")
);

case!(
    connect_devices_list_requests_the_devices_of_the_org,
    ["connect", "devices", "list", "--org", "o1"],
    exits(1).req("GET /api/orgs/o1/devices")
);

case!(
    connect_devices_create_posts_name_and_identifier,
    [
        "connect",
        "devices",
        "create",
        "--org",
        "o1",
        "--name",
        "dn",
        "--identifier",
        "ident1"
    ],
    exits(1)
        .req("POST /api/orgs/o1/devices")
        .body("dn")
        .body("ident1")
);

case!(
    connect_devices_delete_deletes_the_device_after_confirmation,
    ["connect", "devices", "delete", "--org", "o1", "--id", "d1", "--yes"],
    exits(1).req("DELETE /api/orgs/o1/devices/d1")
);

case!(
    connect_devices_reclaim_list_filters_pending_requests,
    ["connect", "devices", "reclaim", "list", "--org", "o1"],
    exits(1).req("GET /api/orgs/o1/reclaim-requests?status=pending")
);

case!(
    connect_devices_reclaim_approve_posts_the_approval,
    ["connect", "devices", "reclaim", "approve", "--org", "o1", "--yes", "r1"],
    exits(1).req("POST /api/orgs/o1/reclaim-requests/r1/approve")
);

case!(
    connect_devices_reclaim_deny_posts_the_denial,
    ["connect", "devices", "reclaim", "deny", "--org", "o1", "--yes", "r1"],
    exits(1).req("POST /api/orgs/o1/reclaim-requests/r1/deny")
);

case!(
    connect_devices_reclaim_delete_deletes_the_request,
    ["connect", "devices", "reclaim", "delete", "--org", "o1", "--yes", "r1"],
    exits(1).req("DELETE /api/orgs/o1/reclaim-requests/r1")
);

case!(
    connect_cohorts_list_requests_the_cohorts_of_the_project,
    [
        "connect",
        "cohorts",
        "list",
        "--org",
        "o1",
        "--project",
        "p1"
    ],
    exits(1).req("GET /api/orgs/o1/projects/p1/cohorts")
);

case!(
    connect_cohorts_create_posts_the_name,
    [
        "connect",
        "cohorts",
        "create",
        "--org",
        "o1",
        "--project",
        "p1",
        "--name",
        "nm"
    ],
    exits(1)
        .req("POST /api/orgs/o1/projects/p1/cohorts")
        .body("\"name\":\"nm\"")
);

case!(
    connect_cohorts_delete_deletes_the_cohort_after_confirmation,
    [
        "connect",
        "cohorts",
        "delete",
        "--org",
        "o1",
        "--project",
        "p1",
        "--id",
        "c1",
        "--yes"
    ],
    exits(1).req("DELETE /api/orgs/o1/projects/p1/cohorts/c1")
);

case!(
    connect_runtimes_list_requests_the_runtimes_of_the_project,
    [
        "connect",
        "runtimes",
        "list",
        "--org",
        "o1",
        "--project",
        "p1"
    ],
    exits(1).req("GET /api/orgs/o1/projects/p1/runtimes")
);

case!(
    connect_claim_tokens_list_requests_the_claim_tokens_of_the_org,
    ["connect", "claim-tokens", "list", "--org", "o1"],
    exits(1).req("GET /api/orgs/o1/claim_tokens")
);

case!(
    connect_claim_tokens_create_first_looks_up_the_projects,
    [
        "connect",
        "claim-tokens",
        "create",
        "--org",
        "o1",
        "--name",
        "nm"
    ],
    exits(1).req("GET /api/orgs/o1/projects")
);

case!(
    connect_claim_tokens_delete_deletes_the_token_after_confirmation,
    [
        "connect",
        "claim-tokens",
        "delete",
        "--org",
        "o1",
        "--id",
        "t1",
        "--yes"
    ],
    exits(1).req("DELETE /api/orgs/o1/claim_tokens/t1")
);

case!(
    connect_keys_list_requests_the_delegate_keys,
    ["connect", "keys", "list", "--org", "o1"],
    exits(1).req("GET /api/orgs/o1/signing/keys")
);

case!(
    connect_keys_register_looks_the_key_up_in_the_registry,
    ["connect", "keys", "register", "--org", "o1", "--type", "delegate", "--key", "nokey"],
    exits(1).err("Signing key 'nokey' not found")
);

case!(
    connect_keys_approve_posts_the_key_id,
    ["connect", "keys", "approve", "--org", "o1", "k1"],
    exits(1)
        .out("Approving key k1 in org o1...")
        .req("POST /api/orgs/o1/signing/keys/approve")
        .body("\"keyid\":\"k1\"")
);

case!(
    connect_keys_retire_discards_the_staged_key,
    ["connect", "keys", "retire", "--org", "o1", "k1"],
    exits(1)
        .out("Discarding key k1 in org o1...")
        .req("DELETE /api/orgs/o1/signing/keys/staged?keyid=k1")
);

case!(
    connect_trust_status_requests_the_trust_status,
    ["connect", "trust", "status", "--org", "o1"],
    exits(1).req("GET /api/orgs/o1/trust/status")
);

case!(
    connect_trust_promote_root_looks_the_key_up_in_the_registry,
    [
        "connect",
        "trust",
        "promote-root",
        "--org",
        "o1",
        "--key",
        "nokey"
    ],
    exits(1).err("Signing key 'nokey' not found in registry")
);

case!(
    connect_trust_rotate_server_key_first_fetches_the_trust_status,
    ["connect", "trust", "rotate-server-key", "--org", "o1"],
    exits(1).req("GET /api/orgs/o1/trust/status")
);

case!(
    connect_server_key_requests_the_server_key,
    ["connect", "server-key", "--org", "o1"],
    exits(1).req("GET /api/orgs/o1/signing/server-key")
);

case!(
    connect_ext_list_requests_the_extension_catalog,
    ["connect", "ext", "list"],
    exits(1).req("GET /api/admin/extensions")
);

case!(
    connect_ext_status_requests_the_named_extension,
    ["connect", "ext", "status", "ext1"],
    exits(1).req("GET /api/admin/extensions/ext1")
);

case!(
    connect_ext_publish_reads_the_rpm_file,
    ["connect", "ext", "publish", "missing.rpm"],
    exits(1).err("Failed to read missing.rpm")
);

case!(
    connect_init_requires_a_login,
    ["connect", "init", "--org", "o1"],
    exits(1).err("Not logged in. Run 'avocado connect auth login'")
);

case!(
    connect_clean_without_a_connect_section_has_nothing_to_clean,
    ["connect", "clean"],
    exits(0).out("Nothing to clean")
);

case!(
    connect_upload_checks_the_runtime_build_stamps_before_uploading,
    [
        "connect",
        "upload",
        "--org",
        "o1",
        "--project",
        "p1",
        "--version",
        "1",
        "prod"
    ],
    exits(1).out("runtime 'prod' build (runtime/prod/build.stamp)")
);

case!(
    connect_deploy_requests_the_published_runtimes_of_the_project,
    ["connect", "deploy", "--org", "o1", "--project", "p1"],
    exits(1).req("GET /api/orgs/o1/projects/p1/runtimes?status=published")
);

case!(
    connect_bundle_upload_needs_an_organization,
    ["connect", "bundle", "upload", "missing.tar"],
    exits(1).err("no organization: pass --org or use an org-scoped profile")
);

case!(
    connect_provision_requires_vm_and_rubicon,
    ["connect", "provision"],
    exits(2).err("--vm <VM>")
);
