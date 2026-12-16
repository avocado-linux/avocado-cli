//! `avocado fetch`, `avocado save` and `avocado update` run as the built binary
//! against the recording fake `docker` in tests/support. Each test asserts the
//! exit code, the message the user sees and the container calls (or the archive
//! and lock file) the command produced.
//!
//! `fetch` runs with `--offline` plus a loopback `AVOCADO_REPO_URL`, so the
//! snapshot and feed preflight stay off the network. `update` looks the channel's
//! latest snapshot up over HTTP, so it talks to a loopback server started here.

#![cfg(unix)]

#[path = "common/fake_engine.rs"]
mod fake_engine;

use avocado_cli::utils::lockfile::{LockFile, RepoSnapshot, SysrootType};
use fake_engine::{Call, FakeEngine};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

const IMAGE: &str = "ghcr.io/avocado-framework/avocado-sdk:latest";
const TARGET: &str = "x86_64-unknown-linux-gnu";

/// One scripted fake-docker answer. `needle` narrows a rule to the calls whose
/// arguments (or stdin) contain it, so one script can fail among many `run`s.
struct Rule<'a> {
    prefix: &'a str,
    exit: i32,
    stdout: &'a [u8],
    stderr: &'a str,
    needle: &'a str,
}

fn rule<'a>(prefix: &'a str, exit: i32, stderr: &'a str, needle: &'a str) -> Rule<'a> {
    Rule {
        prefix,
        exit,
        stdout: b"",
        stderr,
        needle,
    }
}

/// Write the fake's rules file. First match wins; no match exits 0.
fn set_rules(engine: &FakeEngine, rules: &[Rule]) {
    let dir = engine.state_dir();
    let mut body = String::new();
    for (n, r) in rules.iter().enumerate() {
        let out = if r.stdout.is_empty() {
            "-".to_string()
        } else {
            let name = format!("r{n}.out");
            std::fs::write(dir.join(&name), r.stdout).unwrap();
            name
        };
        let err = if r.stderr.is_empty() {
            "-".to_string()
        } else {
            let name = format!("r{n}.err");
            std::fs::write(dir.join(&name), r.stderr).unwrap();
            name
        };
        let needle = if r.needle.is_empty() { "-" } else { r.needle };
        body.push_str(&format!(
            "{}\t{}\t{out}\t{err}\t{needle}\n",
            r.prefix, r.exit
        ));
    }
    std::fs::write(dir.join("rules"), body).unwrap();
}

/// Calls can be read while the fake is half way through writing one; retry.
fn calls_after(engine: &FakeEngine) -> Vec<Call> {
    for _ in 0..20 {
        if let Ok(c) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| engine.calls())) {
            return c;
        }
        thread::sleep(Duration::from_millis(50));
    }
    engine.calls()
}

fn config(extra: &str) -> String {
    format!(
        "default_target: {TARGET}
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: {IMAGE}
runtimes:
  rt:
    target: {TARGET}
extensions:
  demo:
    version: 1.0.0
    types:
      - sysext
{extra}"
    )
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn avocado(engine: &FakeEngine, project: &Path, args: &[&str]) -> Command {
    let mut cmd = engine.command(env!("CARGO_BIN_EXE_avocado"), args);
    cmd.env("AVOCADO_REPO_URL", "http://127.0.0.1:9")
        .current_dir(project);
    cmd
}

fn project_with(cfg: &str) -> tempfile::TempDir {
    let project = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("avocado.yaml"), cfg).unwrap();
    project
}

fn fetch(engine: &FakeEngine, project: &Path, args: &[&str]) -> Output {
    let mut all = vec!["--offline", "fetch"];
    all.extend_from_slice(args);
    avocado(engine, project, &all)
        .output()
        .expect("run avocado fetch")
}

/// The container `exec` calls into the session container (each carries the
/// shell command it runs as one argument), in order.
fn scripts(calls: &[Call]) -> Vec<String> {
    calls
        .iter()
        .filter(|c| c.argv.first().map(String::as_str) == Some("exec"))
        .map(|c| c.argv.join("\n"))
        .collect()
}

fn script_with<'a>(scripts: &'a [String], needle: &str) -> Vec<&'a String> {
    scripts.iter().filter(|s| s.contains(needle)).collect()
}

// ---------------------------------------------------------------- fetch

#[test]
fn fetch_extension_pulls_the_sdk_image_checks_the_sysroot_then_runs_makecache_in_it() {
    let engine = FakeEngine::new();
    let project = project_with(&config(""));

    let out = fetch(&engine, project.path(), &["-e", "demo"]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let so = stdout(&out);
    assert!(so.contains("Fetching repository metadata for extension 'demo'"));
    assert!(so.contains("Successfully fetched metadata for extension 'demo'"));
    assert!(so.contains("Repository metadata fetch completed."));

    let calls = engine.calls();
    assert_eq!(
        calls[0].argv,
        vec!["pull", IMAGE],
        "the image is pulled first"
    );
    let s = scripts(&calls);
    let check = script_with(&s, "[ -d $AVOCADO_EXT_SYSROOTS/demo ]");
    assert_eq!(check.len(), 1, "one sysroot existence check");
    assert!(check[0].contains(IMAGE), "the check runs in the SDK image");
    let cache = script_with(&s, "--installroot=$AVOCADO_EXT_SYSROOTS/demo");
    assert_eq!(cache.len(), 1, "one makecache against the ext sysroot");
    assert!(cache[0].contains("makecache"));
    assert!(cache[0].contains("RPM_CONFIGDIR=$AVOCADO_SDK_PREFIX/ext-rpm-config"));
    let check_pos = s.iter().position(|x| x == check[0]).unwrap();
    let cache_pos = s.iter().position(|x| x == cache[0]).unwrap();
    assert!(
        check_pos < cache_pos,
        "the existence check precedes makecache"
    );
}

#[test]
fn fetch_extension_passes_dnf_args_into_the_makecache_command() {
    let engine = FakeEngine::new();
    let project = project_with(&config(""));

    let out = fetch(
        &engine,
        project.path(),
        &["-e", "demo", "--dnf-arg", "--nogpgcheck", "--dnf-arg", "-q"],
    );

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let s = scripts(&engine.calls());
    let cache = script_with(&s, "--installroot=$AVOCADO_EXT_SYSROOTS/demo");
    assert_eq!(cache.len(), 1);
    assert!(
        cache[0].contains("--nogpgcheck -q"),
        "dnf args are joined into the dnf command, got: {}",
        cache[0]
    );
}

#[test]
fn fetch_extension_verbose_prints_the_makecache_command() {
    let engine = FakeEngine::new();
    let project = project_with(&config(""));

    let out = fetch(&engine, project.path(), &["-e", "demo", "--verbose"]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let so = stdout(&out);
    assert!(so.contains("Running command: "), "stdout: {so}");
    assert!(so.contains("--installroot=$AVOCADO_EXT_SYSROOTS/demo"));
    assert!(so.contains(&format!("Running command: docker pull {IMAGE}")));
}

#[test]
fn fetch_extension_not_in_the_config_fails_without_running_makecache() {
    let engine = FakeEngine::new();
    let project = project_with(&config(""));

    let out = fetch(&engine, project.path(), &["-e", "ghost"]);

    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("Extension 'ghost' not found in configuration"),
        "stderr: {}",
        stderr(&out)
    );
    let s = scripts(&engine.calls());
    assert!(script_with(&s, "makecache").is_empty(), "no makecache ran");
    assert!(script_with(&s, "[ -d").is_empty(), "no sysroot check ran");
}

#[test]
fn fetch_extension_with_no_sysroot_tells_the_user_to_install_and_skips_makecache() {
    let engine = FakeEngine::new();
    set_rules(
        &engine,
        &[rule("exec", 1, "", "[ -d $AVOCADO_EXT_SYSROOTS/demo ]")],
    );
    let project = project_with(&config(""));

    let out = fetch(&engine, project.path(), &["-e", "demo"]);

    assert_eq!(out.status.code(), Some(1));
    let se = stderr(&out);
    assert!(
        se.contains(
            "Extension sysroot 'demo' does not exist. Run 'avocado ext install demo' first."
        ),
        "stderr: {se}"
    );
    assert!(se.contains("Extension sysroot not found"), "stderr: {se}");
    assert!(
        !stdout(&out).contains("Repository metadata fetch completed."),
        "a failed fetch does not report completion"
    );
    assert!(script_with(&scripts(&engine.calls()), "makecache").is_empty());
}

#[test]
fn fetch_extension_reports_the_failed_makecache() {
    let engine = FakeEngine::new();
    set_rules(&engine, &[rule("exec", 1, "", "makecache")]);
    let project = project_with(&config(""));

    let out = fetch(&engine, project.path(), &["-e", "demo"]);

    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("Failed to fetch metadata for extension 'demo'"),
        "stderr: {}",
        stderr(&out)
    );
    assert!(!stdout(&out).contains("Successfully fetched metadata for extension"));
}

#[test]
fn fetch_runtime_runs_makecache_against_the_runtime_installroot() {
    let engine = FakeEngine::new();
    let project = project_with(&config(""));

    let out = fetch(&engine, project.path(), &["-r", "rt"]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let so = stdout(&out);
    assert!(so.contains("Fetching repository metadata for runtime 'rt'"));
    assert!(so.contains("Successfully fetched metadata for runtime 'rt'"));
    let s = scripts(&engine.calls());
    assert_eq!(
        script_with(&s, "[ -d $AVOCADO_PREFIX/runtimes/rt ]").len(),
        1
    );
    let cache = script_with(&s, "--installroot=$AVOCADO_PREFIX/runtimes/rt");
    assert_eq!(cache.len(), 1);
    assert!(cache[0].contains("makecache"));
}

#[test]
fn fetch_runtime_not_defined_is_rejected_before_any_container_call() {
    let engine = FakeEngine::new();
    let project = project_with(&config(""));

    let out = fetch(&engine, project.path(), &["-r", "ghost"]);

    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("Invalid runtime specified: 'ghost'"),
        "stderr: {}",
        stderr(&out)
    );
    assert!(engine.calls().is_empty(), "nothing reached the engine");
}

#[test]
fn fetch_runtime_with_no_sysroot_tells_the_user_to_install_and_skips_makecache() {
    let engine = FakeEngine::new();
    set_rules(
        &engine,
        &[rule("exec", 1, "", "[ -d $AVOCADO_PREFIX/runtimes/rt ]")],
    );
    let project = project_with(&config(""));

    let out = fetch(&engine, project.path(), &["-r", "rt"]);

    assert_eq!(out.status.code(), Some(1));
    let se = stderr(&out);
    assert!(
        se.contains("Runtime sysroot 'rt' does not exist. Run 'avocado runtime install rt' first."),
        "stderr: {se}"
    );
    assert!(se.contains("Runtime sysroot not found"));
    assert!(script_with(&scripts(&engine.calls()), "makecache").is_empty());
}

#[test]
fn fetch_runtime_reports_the_failed_makecache() {
    let engine = FakeEngine::new();
    set_rules(&engine, &[rule("exec", 1, "", "makecache")]);
    let project = project_with(&config(""));

    let out = fetch(&engine, project.path(), &["-r", "rt", "--dnf-arg=--x"]);

    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("Failed to fetch metadata for runtime 'rt'"),
        "stderr: {}",
        stderr(&out)
    );
}

#[test]
fn fetch_runtime_verbose_prints_the_makecache_command() {
    let engine = FakeEngine::new();
    let project = project_with(&config(""));

    let out = fetch(&engine, project.path(), &["-r", "rt", "-v"]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        stdout(&out).contains("Running command: \nRPM_ETCCONFIGDIR=\"$DNF_SDK_TARGET_PREFIX\""),
        "stdout: {}",
        stdout(&out)
    );
}

#[test]
fn fetch_with_both_extension_and_runtime_is_refused() {
    let engine = FakeEngine::new();
    let project = project_with(&config(""));

    let out = fetch(&engine, project.path(), &["-e", "demo", "-r", "rt"]);

    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("Cannot specify both --extension and --runtime."),
        "stderr: {}",
        stderr(&out)
    );
    assert!(script_with(&scripts(&engine.calls()), "makecache").is_empty());
}

#[test]
fn fetch_all_refreshes_sdk_host_rootfs_target_sysroot_extensions_and_runtimes_in_order() {
    let engine = FakeEngine::new();
    let project = project_with(&config(""));

    let out = fetch(&engine, project.path(), &["--dnf-arg=--nogpgcheck"]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let so = stdout(&out);
    for line in [
        "Fetching repository metadata for all sysroots",
        "Successfully fetched SDK host metadata",
        "Successfully fetched rootfs metadata",
        "Successfully fetched SDK target sysroot metadata",
        "Successfully fetched metadata for extension 'demo'",
        "Successfully fetched metadata for runtime 'rt'",
        "Repository metadata fetch completed.",
    ] {
        assert!(so.contains(line), "missing {line:?} in:\n{so}");
    }
    let order: Vec<usize> = [
        "Successfully fetched SDK host metadata",
        "Successfully fetched rootfs metadata",
        "Successfully fetched SDK target sysroot metadata",
        "Successfully fetched metadata for extension 'demo'",
        "Successfully fetched metadata for runtime 'rt'",
    ]
    .iter()
    .map(|l| so.find(l).unwrap())
    .collect();
    assert!(order.windows(2).all(|w| w[0] < w[1]), "order: {order:?}");

    let s = scripts(&engine.calls());
    let host = script_with(&s, "Auto-initialize minimal SDK environment");
    assert_eq!(host.len(), 1);
    assert!(host[0].contains("RPM_ETCCONFIGDIR=\"$AVOCADO_SDK_PREFIX\""));
    assert!(host[0].contains("--nogpgcheck"));
    assert_eq!(
        script_with(&s, "--installroot=$AVOCADO_PREFIX/rootfs").len(),
        1
    );
    assert_eq!(
        script_with(&s, "--installroot=$AVOCADO_PREFIX/sdk/target-sysroot").len(),
        1
    );
}

#[test]
fn fetch_all_skips_rootfs_and_target_sysroot_that_do_not_exist_yet_and_still_succeeds() {
    let engine = FakeEngine::new();
    set_rules(
        &engine,
        &[
            rule("exec", 1, "", "[ -d $AVOCADO_PREFIX/rootfs ]"),
            rule("exec", 1, "", "[ -d $AVOCADO_PREFIX/sdk/target-sysroot ]"),
        ],
    );
    let project = project_with(&config(""));

    let out = fetch(&engine, project.path(), &[]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let so = stdout(&out);
    assert!(so.contains(
        "Rootfs sysroot does not exist yet. Skipping metadata fetch. Run 'avocado sdk install' to create it."
    ));
    assert!(so.contains(
        "SDK target sysroot does not exist yet. Skipping metadata fetch. Run 'avocado sdk install' to create it."
    ));
    assert!(!so.contains("Successfully fetched rootfs metadata"));
    let s = scripts(&engine.calls());
    assert!(script_with(&s, "--installroot=$AVOCADO_PREFIX/rootfs").is_empty());
    assert!(script_with(&s, "--installroot=$AVOCADO_PREFIX/sdk/target-sysroot").is_empty());
}

#[test]
fn fetch_all_fails_when_the_sdk_host_makecache_fails_and_runs_nothing_after_it() {
    let engine = FakeEngine::new();
    set_rules(
        &engine,
        &[rule("exec", 1, "", "Auto-initialize minimal SDK")],
    );
    let project = project_with(&config(""));

    let out = fetch(&engine, project.path(), &[]);

    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("Failed to fetch SDK host metadata"),
        "stderr: {}",
        stderr(&out)
    );
    assert!(!stdout(&out).contains("Repository metadata fetch completed."));
    assert!(script_with(&scripts(&engine.calls()), "$AVOCADO_PREFIX/rootfs").is_empty());
}

#[test]
fn fetch_all_keeps_going_when_rootfs_and_target_sysroot_makecache_fail() {
    let engine = FakeEngine::new();
    set_rules(
        &engine,
        &[
            rule("exec", 1, "", "--installroot=$AVOCADO_PREFIX/rootfs"),
            rule(
                "exec",
                1,
                "",
                "--installroot=$AVOCADO_PREFIX/sdk/target-sysroot",
            ),
        ],
    );
    let project = project_with(&config(""));

    let out = fetch(&engine, project.path(), &[]);

    assert_eq!(
        out.status.code(),
        Some(0),
        "non-fatal failures: {}",
        stderr(&out)
    );
    let se = stderr(&out);
    assert!(se.contains("Failed to fetch rootfs metadata: Failed to fetch rootfs metadata"));
    assert!(se.contains(
        "Failed to fetch SDK target sysroot metadata: Failed to fetch SDK target sysroot metadata"
    ));
    let so = stdout(&out);
    assert!(
        so.contains("Successfully fetched metadata for extension 'demo'"),
        "later sysroots are still fetched: {so}"
    );
    assert!(so.contains("Successfully fetched metadata for runtime 'rt'"));
    assert!(so.contains("Repository metadata fetch completed."));
}

#[test]
fn fetch_all_keeps_going_past_an_extension_and_a_runtime_that_fail() {
    let engine = FakeEngine::new();
    set_rules(
        &engine,
        &[
            rule("exec", 1, "", "[ -d $AVOCADO_EXT_SYSROOTS/demo ]"),
            rule("exec", 1, "", "[ -d $AVOCADO_PREFIX/runtimes/rt ]"),
        ],
    );
    let project = project_with(&config(""));

    let out = fetch(&engine, project.path(), &[]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let se = stderr(&out);
    assert!(
        se.contains("Failed to fetch metadata for extension 'demo': Extension sysroot not found")
    );
    assert!(se.contains("Failed to fetch metadata for runtime 'rt': Runtime sysroot not found"));
    assert!(stdout(&out).contains("Repository metadata fetch completed."));
}

#[test]
fn fetch_exits_nonzero_when_the_image_pull_fails_and_runs_no_container() {
    let engine = FakeEngine::new();
    set_rules(&engine, &[rule("pull", 1, "denied: no such image\n", "")]);
    let project = project_with(&config(""));

    let out = fetch(&engine, project.path(), &[]);

    assert_eq!(out.status.code(), Some(1));
    let se = stderr(&out);
    assert!(
        se.contains("Failed to pull SDK container image: denied: no such image"),
        "stderr: {se}"
    );
    assert!(
        scripts(&engine.calls()).is_empty(),
        "no container run after a failed pull"
    );
}

#[test]
fn fetch_pulls_with_the_container_tool_named_in_the_environment() {
    let engine = FakeEngine::new();
    let project = project_with(&config(""));
    // `podman` is the fake under another name that also records which name ran.
    let bin = tempfile::tempdir().unwrap();
    let marker = bin.path().join("names");
    let shim = bin.path().join("podman");
    std::fs::write(
        &shim,
        format!(
            "#!/bin/sh\necho \"podman $1\" >> {}\nexec {} \"$@\"\n",
            marker.display(),
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/support/fake-docker")
                .display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&shim, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();

    let mut cmd = avocado(
        &engine,
        project.path(),
        &["--offline", "fetch", "-e", "demo"],
    );
    let path = format!("{}:{}", bin.path().display(), cmd_path(&engine));
    let out = cmd
        .env("AVOCADO_CONTAINER_TOOL", "podman")
        .env("PATH", path)
        .output()
        .unwrap();

    let names = std::fs::read_to_string(&marker).unwrap_or_default();
    assert!(
        names.lines().any(|l| l == "podman pull"),
        "the image pull must go through the tool named in AVOCADO_CONTAINER_TOOL, calls: {names:?}, stderr: {}",
        stderr(&out)
    );
    assert!(
        stdout(&out).contains(&format!("Pulling latest SDK container image: {IMAGE}")),
        "stdout: {}",
        stdout(&out)
    );
}

/// The PATH `FakeEngine::command` hands its children.
fn cmd_path(engine: &FakeEngine) -> String {
    let cmd = engine.command("true", &[]);
    cmd.get_envs()
        .find(|(k, _)| *k == "PATH")
        .and_then(|(_, v)| v.map(|v| v.to_string_lossy().into_owned()))
        .unwrap()
}

#[test]
fn fetch_without_an_sdk_image_in_the_config_fails_before_pulling() {
    let engine = FakeEngine::new();
    let project = project_with(&format!(
        "default_target: {TARGET}\ndistro:\n  channel: apollo-edge\n  version: 0.1.0\n"
    ));

    let out = fetch(&engine, project.path(), &[]);

    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("No SDK container image specified in configuration."),
        "stderr: {}",
        stderr(&out)
    );
    assert!(engine.calls().is_empty());
}

#[test]
fn fetch_with_a_missing_config_file_names_the_path() {
    let engine = FakeEngine::new();
    let project = tempfile::tempdir().unwrap();

    let out = fetch(&engine, project.path(), &["-C", "nope.yaml"]);

    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("Failed to load config from nope.yaml"),
        "stderr: {}",
        stderr(&out)
    );
}

#[test]
fn fetch_with_no_target_anywhere_fails_naming_the_missing_target() {
    let engine = FakeEngine::new();
    let project = project_with(&format!(
        "distro:\n  channel: apollo-edge\n  version: 0.1.0\nsdk:\n  image: {IMAGE}\n"
    ));

    let out = fetch(&engine, project.path(), &[]);

    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).to_lowercase().contains("target"),
        "stderr: {}",
        stderr(&out)
    );
    assert!(engine.calls().is_empty());
}

#[test]
fn fetch_forwards_container_args_and_sdk_arch_to_the_container_runs() {
    let engine = FakeEngine::new();
    let project = project_with(&config(""));

    let out = avocado(
        &engine,
        project.path(),
        &[
            "--offline",
            "--sdk-arch",
            "aarch64",
            "fetch",
            "-e",
            "demo",
            "--container-arg=--cap-add=SYS_ADMIN",
        ],
    )
    .output()
    .unwrap();

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let runs: Vec<Call> = engine
        .calls()
        .into_iter()
        .filter(|c| c.argv.first().map(String::as_str) == Some("run"))
        .collect();
    assert!(!runs.is_empty());
    for c in &runs {
        assert!(
            c.argv.iter().any(|a| a == "--cap-add=SYS_ADMIN"),
            "container arg missing from {:?}",
            c.argv
        );
        assert!(
            c.argv.iter().any(|a| a.contains("linux/arm64")),
            "sdk arch missing from {:?}",
            c.argv
        );
    }
}

// --------------------------------------------------------------- update

/// Serve `snapshots-latest.json` for any channel with `body`, 404 elsewhere;
/// record every request path.
struct Feed {
    base: String,
    hits: Arc<Mutex<Vec<String>>>,
}

fn serve_pointer(status: u16, body: &'static str) -> Feed {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let hits = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&hits);
    thread::spawn(move || {
        for mut conn in listener.incoming().flatten() {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 1024];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                match conn.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            }
            let text = String::from_utf8_lossy(&buf).into_owned();
            let path = text
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("")
                .to_string();
            seen.lock().unwrap().push(path.clone());
            let (code, payload) = if path.ends_with("snapshots-latest.json") {
                (status, body)
            } else {
                (404, "not found")
            };
            let head = format!(
                "HTTP/1.1 {code} X\r\nContent-Length: {}\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n",
                payload.len()
            );
            let _ = conn.write_all(head.as_bytes());
            let _ = conn.write_all(payload.as_bytes());
        }
    });
    Feed { base, hits }
}

fn update(engine: &FakeEngine, project: &Path, feed: &Feed, args: &[&str]) -> Output {
    let mut all = vec!["update"];
    all.extend_from_slice(args);
    avocado(engine, project, &all)
        .env("AVOCADO_REPO_URL", &feed.base)
        .output()
        .expect("run avocado update")
}

fn old_pin() -> RepoSnapshot {
    RepoSnapshot {
        release: "0.1.0".into(),
        channel: "apollo-edge".into(),
        snapshot: "snap-old".into(),
        repo_url: None,
        created: None,
        org: None,
    }
}

/// A lock holding an SDK package pin, a kernel pin and (optionally) a snapshot pin.
fn seed_lock(dir: &Path, pin: Option<RepoSnapshot>) {
    let mut lock = LockFile::load(dir).unwrap();
    lock.set_locked_version(TARGET, &SysrootType::Rootfs, "bash", "5.2-r0");
    lock.set_kernel_version(TARGET, &SysrootType::Rootfs, "6.1.0");
    if let Some(p) = pin {
        lock.set_repo_snapshot(TARGET, p);
    }
    lock.save_replacing(dir).unwrap();
}

#[test]
fn update_advances_the_snapshot_pin_and_drops_the_package_and_kernel_pins() {
    let engine = FakeEngine::new();
    let feed = serve_pointer(200, r#"{"id":"snap-new","created":"2026-12-01T00:00:00Z"}"#);
    let project = project_with(&config(""));
    seed_lock(project.path(), Some(old_pin()));

    let out = update(&engine, project.path(), &feed, &[]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let so = stdout(&out);
    assert!(
        so.contains("Advanced 0.1.0/apollo-edge snapshot 'snap-old' -> 'snap-new' for 'x86_64-unknown-linux-gnu'."),
        "stdout: {so}"
    );
    assert!(so.contains(
        "Updated 'x86_64-unknown-linux-gnu'. Run 'avocado install' to resolve and lock the latest package versions within snapshot 'snap-new'."
    ));
    let hits = feed.hits.lock().unwrap().clone();
    assert_eq!(
        hits,
        vec![format!(
            "/0.1.0/apollo-edge/target/{TARGET}/snapshots-latest.json"
        )]
    );

    let lock = LockFile::load(project.path()).unwrap();
    let pin = lock.get_repo_snapshot(TARGET).expect("new pin recorded");
    assert_eq!(pin.snapshot, "snap-new");
    assert_eq!(pin.created.as_deref(), Some("2026-12-01T00:00:00Z"));
    assert_eq!(pin.repo_url.as_deref(), Some(feed.base.as_str()));
    assert_eq!(
        lock.get_locked_version(TARGET, &SysrootType::Rootfs, "bash"),
        None,
        "package pins are cleared"
    );
    assert_eq!(
        lock.get_kernel_version(TARGET, &SysrootType::Rootfs),
        None,
        "kernel pins are cleared"
    );
}

#[test]
fn update_with_no_prior_pin_reports_pinning_to_the_latest_snapshot() {
    let engine = FakeEngine::new();
    let feed = serve_pointer(200, r#"{"id":"snap-new"}"#);
    let project = project_with(&config(""));
    seed_lock(project.path(), None);

    let out = update(&engine, project.path(), &feed, &[]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        stdout(&out).contains(
            "Pinned 0.1.0/apollo-edge to latest snapshot 'snap-new' for 'x86_64-unknown-linux-gnu'."
        ),
        "stdout: {}",
        stdout(&out)
    );
    let lock = LockFile::load(project.path()).unwrap();
    assert_eq!(lock.get_repo_snapshot(TARGET).unwrap().snapshot, "snap-new");
}

#[test]
fn update_on_the_latest_snapshot_says_so_and_still_clears_package_pins() {
    let engine = FakeEngine::new();
    let feed = serve_pointer(200, r#"{"id":"snap-old"}"#);
    let project = project_with(&config(""));
    seed_lock(project.path(), Some(old_pin()));

    let out = update(&engine, project.path(), &feed, &[]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        stdout(&out).contains("Already on the latest 0.1.0/apollo-edge snapshot 'snap-old'."),
        "stdout: {}",
        stdout(&out)
    );
    let lock = LockFile::load(project.path()).unwrap();
    assert_eq!(lock.get_repo_snapshot(TARGET).unwrap().snapshot, "snap-old");
    assert_eq!(
        lock.get_locked_version(TARGET, &SysrootType::Rootfs, "bash"),
        None
    );
}

#[test]
fn update_against_a_feed_without_snapshots_clears_pins_and_drops_the_snapshot_pin() {
    let engine = FakeEngine::new();
    let feed = serve_pointer(404, "not found");
    let project = project_with(&config(""));
    seed_lock(project.path(), Some(old_pin()));

    let out = update(&engine, project.path(), &feed, &["--verbose"]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let so = stdout(&out);
    assert!(so.contains(
        "Feed serves no snapshots (or releasever is overridden); no snapshot pin to advance."
    ));
    assert!(so.contains(
        "Cleared package pins for 'x86_64-unknown-linux-gnu'. Run 'avocado install' to resolve and lock the latest available versions."
    ));
    let lock = LockFile::load(project.path()).unwrap();
    assert!(lock.get_repo_snapshot(TARGET).is_none(), "old pin dropped");
    assert_eq!(
        lock.get_locked_version(TARGET, &SysrootType::Rootfs, "bash"),
        None
    );
}

#[test]
fn update_without_verbose_does_not_print_the_no_snapshots_note() {
    let engine = FakeEngine::new();
    let feed = serve_pointer(404, "not found");
    let project = project_with(&config(""));
    seed_lock(project.path(), None);

    let out = update(&engine, project.path(), &feed, &[]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(!stdout(&out).contains("Feed serves no snapshots"));
    assert!(stdout(&out).contains("Cleared package pins for"));
}

#[test]
fn update_drops_the_install_stamps_in_the_sdk_container() {
    let engine = FakeEngine::new();
    let feed = serve_pointer(200, r#"{"id":"snap-new"}"#);
    let project = project_with(&config(""));
    seed_lock(project.path(), None);

    let out = update(&engine, project.path(), &feed, &["--verbose"]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("Dropped the install stamps."));
    let s = scripts(&engine.calls());
    let drops = script_with(&s, "rm -rf \"$AVOCADO_PREFIX/.stamps\"");
    assert_eq!(drops.len(), 1, "one stamp-drop run");
    assert!(drops[0].contains(IMAGE));
}

#[test]
fn update_reports_but_survives_a_failed_stamp_drop() {
    let engine = FakeEngine::new();
    set_rules(&engine, &[rule("exec", 1, "", ".stamps")]);
    let feed = serve_pointer(200, r#"{"id":"snap-new"}"#);
    let project = project_with(&config(""));
    seed_lock(project.path(), None);

    let out = update(&engine, project.path(), &feed, &[]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        stdout(&out).contains(
            "Could not drop the install stamps; the next install may skip dnf and keep the previous feed contents."
        ),
        "stdout: {}",
        stdout(&out)
    );
    let lock = LockFile::load(project.path()).unwrap();
    assert_eq!(lock.get_repo_snapshot(TARGET).unwrap().snapshot, "snap-new");
}

#[test]
fn update_without_an_sdk_image_skips_the_stamp_drop_and_says_so_when_verbose() {
    let engine = FakeEngine::new();
    let feed = serve_pointer(200, r#"{"id":"snap-new"}"#);
    let project = project_with(&format!(
        "default_target: {TARGET}\ndistro:\n  channel: apollo-edge\n  version: 0.1.0\n"
    ));
    seed_lock(project.path(), None);

    let out = update(&engine, project.path(), &feed, &["-v"]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("No SDK image configured; not dropping the install stamps."));
    assert!(
        engine.calls().is_empty(),
        "no container call without an image"
    );
}

#[test]
fn update_without_an_sdk_image_is_quiet_about_the_skipped_stamp_drop_when_not_verbose() {
    let engine = FakeEngine::new();
    let feed = serve_pointer(200, r#"{"id":"snap-new"}"#);
    let project = project_with(&format!(
        "default_target: {TARGET}\ndistro:\n  channel: apollo-edge\n  version: 0.1.0\n"
    ));
    seed_lock(project.path(), None);

    let out = update(&engine, project.path(), &feed, &[]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(!stdout(&out).contains("No SDK image configured"));
}

#[test]
fn update_offline_refuses_because_the_latest_snapshot_needs_the_network() {
    let engine = FakeEngine::new();
    let feed = serve_pointer(200, r#"{"id":"snap-new"}"#);
    let project = project_with(&config(""));
    seed_lock(project.path(), Some(old_pin()));

    let out = update(&engine, project.path(), &feed, &["--target", TARGET]);
    assert_eq!(out.status.code(), Some(0));
    let out = avocado(&engine, project.path(), &["--offline", "update"])
        .env("AVOCADO_REPO_URL", &feed.base)
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains(
            "--offline: `avocado update` looks up the channel's latest snapshot over the network"
        ),
        "stderr: {}",
        stderr(&out)
    );
    let lock = LockFile::load(project.path()).unwrap();
    assert_eq!(
        lock.get_repo_snapshot(TARGET).unwrap().snapshot,
        "snap-new",
        "a refused update leaves the earlier lock untouched"
    );
}

#[test]
fn update_with_an_unreachable_feed_fails_and_leaves_the_lock_alone() {
    let engine = FakeEngine::new();
    let project = project_with(&config(""));
    seed_lock(project.path(), Some(old_pin()));

    let out = avocado(&engine, project.path(), &["update"])
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("Failed to fetch snapshot pointer"),
        "stderr: {}",
        stderr(&out)
    );
    let lock = LockFile::load(project.path()).unwrap();
    assert_eq!(lock.get_repo_snapshot(TARGET).unwrap().snapshot, "snap-old");
    assert_eq!(
        lock.get_locked_version(TARGET, &SysrootType::Rootfs, "bash")
            .map(String::as_str),
        Some("5.2-r0"),
        "pins survive a failed lookup"
    );
}

#[test]
fn update_with_a_missing_config_names_the_path() {
    let engine = FakeEngine::new();
    let feed = serve_pointer(200, r#"{"id":"snap-new"}"#);
    let project = tempfile::tempdir().unwrap();

    let out = update(&engine, project.path(), &feed, &["-C", "nope.yaml"]);

    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("Failed to load config from nope.yaml"),
        "stderr: {}",
        stderr(&out)
    );
}

// ----------------------------------------------------------------- save

fn volume_tar() -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    let mut dir = tar::Header::new_gnu();
    dir.set_entry_type(tar::EntryType::Directory);
    dir.set_size(0);
    dir.set_mode(0o755);
    b.append_data(&mut dir, "sub/", std::io::empty()).unwrap();
    let body = b"hello volume";
    let mut file = tar::Header::new_gnu();
    file.set_size(body.len() as u64);
    file.set_mode(0o644);
    b.append_data(&mut file, "sub/hello.txt", &body[..])
        .unwrap();
    let mut sym = tar::Header::new_gnu();
    sym.set_entry_type(tar::EntryType::Symlink);
    sym.set_size(0);
    sym.set_mode(0o777);
    b.append_link(&mut sym, "sub/link", "hello.txt").unwrap();
    let mut hard = tar::Header::new_gnu();
    hard.set_entry_type(tar::EntryType::Link);
    hard.set_size(0);
    hard.set_mode(0o644);
    b.append_link(&mut hard, "sub/hard", "sub/hello.txt")
        .unwrap();
    b.into_inner().unwrap()
}

/// The fake answers `du` with a size and `tar cf` with the volume stream.
fn volume_rules(engine: &FakeEngine, tar_exit: i32, tar_stderr: &str) {
    let stream = volume_tar();
    set_rules(
        engine,
        &[
            Rule {
                prefix: "exec",
                exit: 0,
                stdout: b"2048\t/data\n",
                stderr: "",
                needle: "du -sb",
            },
            Rule {
                prefix: "exec",
                exit: tar_exit,
                stdout: if tar_exit == 0 { &stream } else { b"" },
                stderr: tar_stderr,
                needle: "tar cf",
            },
        ],
    );
}

fn write_state(project: &Path) {
    std::fs::write(
        project.join(".avocado-state"),
        format!(
            r#"{{"volume_name":"avocado-vol-test","source_path":"{}","container_tool":"docker"}}"#,
            project.display()
        ),
    )
    .unwrap();
}

fn save(engine: &FakeEngine, project: &Path, args: &[&str]) -> Output {
    let mut all = vec!["save"];
    all.extend_from_slice(args);
    avocado(engine, project, &all).output().expect("run save")
}

/// (path, bytes, link target) for every entry of the saved archive.
fn read_archive(path: &Path) -> Vec<(String, Vec<u8>, Option<String>)> {
    let gz = flate2::read::GzDecoder::new(std::fs::File::open(path).unwrap());
    let mut ar = tar::Archive::new(gz);
    let mut out = Vec::new();
    for e in ar.entries().unwrap() {
        let mut e = e.unwrap();
        let p = e.path().unwrap().to_string_lossy().into_owned();
        let link = e
            .link_name()
            .unwrap()
            .map(|l| l.to_string_lossy().into_owned());
        let mut data = Vec::new();
        e.read_to_end(&mut data).unwrap();
        out.push((p, data, link));
    }
    out
}

fn entry<'a>(
    entries: &'a [(String, Vec<u8>, Option<String>)],
    path: &str,
) -> &'a (String, Vec<u8>, Option<String>) {
    entries
        .iter()
        .find(|(p, _, _)| p.trim_end_matches('/') == path)
        .unwrap_or_else(|| {
            panic!(
                "no {path} in archive: {:?}",
                entries.iter().map(|e| &e.0).collect::<Vec<_>>()
            )
        })
}

#[test]
fn save_writes_an_archive_with_manifest_config_and_the_reprefixed_volume() {
    let mut engine = FakeEngine::new();
    engine.rule("run", 0, "", "");
    volume_rules(&engine, 0, "");
    let project = project_with(&config(""));
    write_state(project.path());
    let archive = project.path().join("state.tar.gz");

    let out = save(&engine, project.path(), &["-o", archive.to_str().unwrap()]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        stdout(&out).contains(&format!("Saved to {} (", archive.display())),
        "stdout: {}",
        stdout(&out)
    );
    let entries = read_archive(&archive);

    let manifest: serde_json::Value =
        serde_json::from_slice(&entry(&entries, "avocado-state/manifest.json").1).unwrap();
    assert_eq!(manifest["version"], 1);
    assert_eq!(manifest["target"], TARGET);
    assert_eq!(manifest["container_tool"], "docker");
    assert_eq!(manifest["volume_contents_path"], "volume");
    assert_eq!(manifest["include_src"], false);
    assert_eq!(manifest["cli_version"], env!("CARGO_PKG_VERSION"));
    assert!(manifest["created_at"].as_str().unwrap().contains('T'));

    assert_eq!(
        entry(&entries, "avocado-state/config/avocado.yaml").1,
        config("").into_bytes(),
        "the config is archived verbatim"
    );
    assert_eq!(
        entry(&entries, "avocado-state/volume/sub/hello.txt").1,
        b"hello volume"
    );
    assert_eq!(
        entry(&entries, "avocado-state/volume/sub/link")
            .2
            .as_deref(),
        Some("hello.txt"),
        "symlink targets are filesystem paths and keep their value"
    );
    assert_eq!(
        entry(&entries, "avocado-state/volume/sub/hard")
            .2
            .as_deref(),
        Some("avocado-state/volume/sub/hello.txt"),
        "hardlink targets are re-prefixed into the archive layout"
    );
    assert!(
        entries.iter().all(|(p, _, _)| !p.contains("/src/")),
        "src is not included by default"
    );

    let calls = calls_after(&engine);
    let exec_tar = calls
        .iter()
        .find(|c| c.argv.iter().any(|a| a == "tar"))
        .expect("the volume is exported with tar");
    assert_eq!(
        &exec_tar.argv[2..],
        ["tar", "cf", "-", "-C", "/data", "."],
        "argv: {:?}",
        exec_tar.argv
    );
    let create = calls
        .iter()
        .find(|c| c.argv.iter().any(|a| a == "avocado-vol-test:/data:ro"))
        .expect("the session container mounts the volume read-only");
    assert!(create.argv.iter().any(|a| a == IMAGE));
}

#[test]
fn save_without_a_state_file_tells_the_user_to_install_or_build_first() {
    let engine = FakeEngine::new();
    let project = project_with(&config(""));
    let archive = project.path().join("state.tar.gz");

    let out = save(&engine, project.path(), &["-o", archive.to_str().unwrap()]);

    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out)
            .contains("No .avocado-state found. Run 'avocado install' or 'avocado build' first."),
        "stderr: {}",
        stderr(&out)
    );
    assert!(!archive.exists(), "no archive is created");
}

#[test]
fn save_reports_the_volume_export_failure_with_the_tool_stderr() {
    let mut engine = FakeEngine::new();
    engine.rule("run", 0, "", "");
    volume_rules(&engine, 2, "tar: /data: Permission denied\n");
    let project = project_with(&config(""));
    write_state(project.path());
    let archive = project.path().join("state.tar.gz");

    let out = save(&engine, project.path(), &["-o", archive.to_str().unwrap()]);

    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("Volume export failed: tar: /data: Permission denied"),
        "stderr: {}",
        stderr(&out)
    );
    assert!(!stdout(&out).contains("Saved to"));
}

#[test]
fn save_include_src_archives_the_src_dir_and_marks_the_manifest() {
    let mut engine = FakeEngine::new();
    engine.rule("run", 0, "", "");
    volume_rules(&engine, 0, "");
    let project = project_with(&config("src_dir: ./code\n"));
    write_state(project.path());
    std::fs::create_dir_all(project.path().join("code/inner")).unwrap();
    std::fs::write(project.path().join("code/inner/main.c"), "int main;").unwrap();
    let archive = project.path().join("state.tar.gz");

    let out = save(
        &engine,
        project.path(),
        &["-o", archive.to_str().unwrap(), "--include-src", "-v"],
    );

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let so = stdout(&out);
    assert!(so.contains("Saving volume 'avocado-vol-test' for target 'x86_64-unknown-linux-gnu'"));
    assert!(so.contains("Including src_dir: "));
    let entries = read_archive(&archive);
    assert_eq!(
        entry(&entries, "avocado-state/src/inner/main.c").1,
        b"int main;"
    );
    let manifest: serde_json::Value =
        serde_json::from_slice(&entry(&entries, "avocado-state/manifest.json").1).unwrap();
    assert_eq!(manifest["include_src"], true);
}

#[test]
fn save_include_src_with_a_missing_src_dir_fails_before_writing_an_archive() {
    let engine = FakeEngine::new();
    let project = project_with(&config("src_dir: ./nowhere\n"));
    write_state(project.path());
    let archive = project.path().join("state.tar.gz");

    let out = save(
        &engine,
        project.path(),
        &["-o", archive.to_str().unwrap(), "--include-src"],
    );

    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("src_dir '") && stderr(&out).contains("nowhere' does not exist"),
        "stderr: {}",
        stderr(&out)
    );
    assert!(!archive.exists());
}

#[test]
fn save_include_src_without_a_src_dir_setting_archives_the_config_directory() {
    let mut engine = FakeEngine::new();
    engine.rule("run", 0, "", "");
    volume_rules(&engine, 0, "");
    let project = project_with(&config(""));
    write_state(project.path());
    std::fs::write(project.path().join("note.txt"), "keep me").unwrap();
    let out_dir = tempfile::tempdir().unwrap();
    let archive = out_dir.path().join("state.tar.gz");

    let out = save(
        &engine,
        project.path(),
        &["-o", archive.to_str().unwrap(), "--include-src"],
    );

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let entries = read_archive(&archive);
    assert_eq!(entry(&entries, "avocado-state/src/note.txt").1, b"keep me");
}

#[test]
fn save_archives_the_avocado_dir_and_the_lock_file() {
    let mut engine = FakeEngine::new();
    engine.rule("run", 0, "", "");
    volume_rules(&engine, 0, "");
    let project = project_with(&config(""));
    write_state(project.path());
    std::fs::create_dir_all(project.path().join(".avocado/cache")).unwrap();
    std::fs::write(project.path().join(".avocado/cache/x.bin"), "cached").unwrap();
    seed_lock(project.path(), None);
    let lock_text = std::fs::read(project.path().join("avocado.lock")).unwrap();
    let out_dir = tempfile::tempdir().unwrap();
    let archive = out_dir.path().join("state.tar.gz");

    let out = save(&engine, project.path(), &["-o", archive.to_str().unwrap()]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let entries = read_archive(&archive);
    assert_eq!(
        entry(&entries, "avocado-state/config/.avocado/cache/x.bin").1,
        b"cached"
    );
    assert_eq!(
        entry(&entries, "avocado-state/config/avocado.lock").1,
        lock_text,
        "the canonical lock ships exactly as on disk"
    );
}

#[test]
fn save_migrates_a_legacy_lock_so_the_archive_carries_one_canonical_lock() {
    let mut engine = FakeEngine::new();
    engine.rule("run", 0, "", "");
    volume_rules(&engine, 0, "");
    let project = project_with(&config(""));
    write_state(project.path());
    seed_lock(project.path(), None);
    // Move the canonical lock to the legacy location.
    std::fs::create_dir_all(project.path().join(".avocado")).unwrap();
    let legacy = LockFile::legacy_path(project.path());
    std::fs::rename(LockFile::get_path(project.path()), &legacy).unwrap();
    let out_dir = tempfile::tempdir().unwrap();
    let archive = out_dir.path().join("state.tar.gz");

    let out = save(&engine, project.path(), &["-o", archive.to_str().unwrap()]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let entries = read_archive(&archive);
    let lock = entry(&entries, "avocado-state/config/avocado.lock");
    assert!(
        String::from_utf8_lossy(&lock.1).contains("bash"),
        "the migrated lock keeps the package pin"
    );
    assert!(
        !entries
            .iter()
            .any(|(p, _, _)| p.ends_with(".avocado/lock.json")),
        "the legacy lock is not shipped next to the canonical one"
    );
    assert!(!legacy.exists(), "the legacy file is dropped on disk");
}

#[test]
fn save_to_an_unwritable_output_path_names_the_path() {
    let engine = FakeEngine::new();
    let project = project_with(&config(""));
    write_state(project.path());
    let archive: PathBuf = project.path().join("missing-dir/state.tar.gz");

    let out = save(&engine, project.path(), &["-o", archive.to_str().unwrap()]);

    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains(&format!("Failed to create {}", archive.display())),
        "stderr: {}",
        stderr(&out)
    );
}

#[test]
fn save_with_a_missing_config_names_the_path() {
    let engine = FakeEngine::new();
    let project = tempfile::tempdir().unwrap();

    let out = save(
        &engine,
        project.path(),
        &["-o", "x.tar.gz", "-C", "nope.yaml"],
    );

    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("Failed to load config from nope.yaml"),
        "stderr: {}",
        stderr(&out)
    );
}
