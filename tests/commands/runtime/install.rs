//! In-process tests for `RuntimeInstallCommand::execute`.
//!
//! The command runs in this test process, so each test serializes on the
//! process environment: the config lives in a tempdir (so `.avocado-state`
//! never lands in the crate root) and the container engine is the recording
//! fake in tests/support. A test that must not start a container asserts the fake
//! recorded no call.

#![cfg(unix)]

use std::fs;

use serial_test::serial;
use tempfile::TempDir;

use avocado_cli::commands::runtime::RuntimeInstallCommand;

use crate::common::fake_engine::{Call, FakeEngine};

/// Only the variables that route the engine to the fake. Tests outside this
/// module run concurrently in this process, so anything they read as a
/// directory (TMPDIR, HOME) must stay untouched; cwd moves to a tempdir only
/// for the duration of a serial test.
const ENV_KEYS: [&str; 4] = [
    "PATH",
    "AVOCADO_DOCKER_CLI",
    "FAKE_DOCKER_DIR",
    "DOCKER_HOST",
];

/// Points the process at the fake engine; restores the environment on drop.
struct Harness {
    engine: FakeEngine,
    work: TempDir,
    saved_env: Vec<(&'static str, Option<std::ffi::OsString>)>,
    saved_cwd: std::path::PathBuf,
}

impl Harness {
    fn new() -> Self {
        // The fake `docker` records its stdin with `cat` unless stdin is a
        // terminal, so a call that inherits an open pipe blocks forever.
        {
            use std::os::fd::AsRawFd;
            let null = fs::File::open("/dev/null").unwrap();
            // SAFETY: dup2 onto fd 0 with a valid open descriptor.
            assert_eq!(unsafe { libc::dup2(null.as_raw_fd(), 0) }, 0);
        }
        let engine = FakeEngine::new();
        let saved_cwd = std::env::current_dir().unwrap();
        let work = TempDir::new().unwrap();
        let saved_env: Vec<_> = ENV_KEYS.iter().map(|k| (*k, std::env::var_os(k))).collect();

        // The engine's own wiring (PATH, AVOCADO_DOCKER_CLI, FAKE_DOCKER_DIR, HOME,
        // XDG_*) is the single source of truth: copy it from a Command it builds.
        let probe = engine.command("true", &[]);
        for (k, v) in probe.get_envs() {
            if let (true, Some(v)) = (ENV_KEYS.iter().any(|e| k == *e), v) {
                std::env::set_var(k, v);
            }
        }
        // The SDK volume state file is written relative to the cwd.
        std::env::set_current_dir(work.path()).unwrap();
        Self {
            engine,
            work,
            saved_env,
            saved_cwd,
        }
    }

    fn config(&self, yaml: &str) -> String {
        let path = self.work.path().join("avocado.yaml");
        fs::write(&path, yaml).unwrap();
        path.to_string_lossy().to_string()
    }

    fn calls(&self) -> Vec<Call> {
        self.engine.calls()
    }

    /// Every recorded call flattened into one searchable string (argv plus stdin).
    fn call_text(&self) -> String {
        self.calls()
            .iter()
            .map(|c| format!("{}\n{}", c.argv.join(" "), c.stdin_text()))
            .collect::<Vec<_>>()
            .join("\n---\n")
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::env::set_current_dir(&self.saved_cwd);
        for (k, v) in &self.saved_env {
            match v {
                Some(v) => std::env::set_var(k, v),
                None => std::env::remove_var(k),
            }
        }
    }
}

fn command(
    runtime: Option<&str>,
    config_path: String,
    container_args: Option<Vec<String>>,
    dnf_args: Option<Vec<String>>,
) -> RuntimeInstallCommand {
    RuntimeInstallCommand::new(
        runtime.map(str::to_string),
        config_path,
        false,
        Some("x86_64".to_string()),
        container_args,
        dnf_args,
    )
}

#[tokio::test]
#[serial]
async fn test_execute_no_runtimes_section_succeeds_without_starting_a_container() {
    let h = Harness::new();
    let config = h.config("sdk:\n  image: test-image\n");

    let result = command(Some("test-runtime"), config, None, None)
        .execute()
        .await;

    assert!(result.is_ok(), "{result:?}");
    assert_eq!(h.calls(), Vec::<Call>::new());
}

#[tokio::test]
#[serial]
async fn test_execute_all_runtimes_with_no_runtimes_section_succeeds_without_a_container() {
    let h = Harness::new();
    let config = h.config("sdk:\n  image: test-image\n");

    let result = command(None, config, None, None).execute().await;

    assert!(result.is_ok(), "{result:?}");
    assert_eq!(h.calls(), Vec::<Call>::new());
}

#[tokio::test]
#[serial]
async fn test_execute_runtime_not_found_succeeds_without_starting_a_container() {
    let h = Harness::new();
    let config =
        h.config("sdk:\n  image: test-image\nruntimes:\n  other-runtime:\n    target: x86_64\n");

    let result = command(Some("test-runtime"), config, None, None)
        .execute()
        .await;

    assert!(result.is_ok(), "{result:?}");
    assert_eq!(h.calls(), Vec::<Call>::new());
}

#[tokio::test]
#[serial]
async fn test_execute_missing_config_file_names_the_path() {
    let h = Harness::new();
    let missing = h
        .work
        .path()
        .join("nope.yaml")
        .to_string_lossy()
        .to_string();

    let err = command(Some("test-runtime"), missing.clone(), None, None)
        .execute()
        .await
        .unwrap_err();

    assert!(
        err.to_string()
            .contains(&format!("Failed to load composed config from {missing}")),
        "{err:#}"
    );
    assert_eq!(h.calls(), Vec::<Call>::new());
}

#[tokio::test]
#[serial]
async fn test_execute_no_sdk_section_fails_for_missing_image() {
    let h = Harness::new();
    let config = h.config("runtimes:\n  test-runtime:\n    target: x86_64\n");

    let err = command(Some("test-runtime"), config, None, None)
        .execute()
        .await
        .unwrap_err();

    assert!(
        err.to_string()
            .contains("No SDK container image specified in configuration"),
        "{err:#}"
    );
    assert_eq!(h.calls(), Vec::<Call>::new());
}

#[tokio::test]
#[serial]
async fn test_execute_sdk_without_image_fails_for_missing_image() {
    let h = Harness::new();
    let config = h.config("sdk: {}\nruntimes:\n  test-runtime:\n    target: x86_64\n");

    let err = command(Some("test-runtime"), config, None, None)
        .execute()
        .await
        .unwrap_err();

    assert!(
        err.to_string()
            .contains("No SDK container image specified in configuration"),
        "{err:#}"
    );
    assert_eq!(h.calls(), Vec::<Call>::new());
}

/// A runtime with a compiled kernel skips repo-based kernel resolution, which
/// the fake engine cannot answer.
fn runtime_yaml(name: &str, package: &str) -> String {
    format!(
        "  {name}:\n    target: x86_64\n    kernel:\n      compile: kbuild\n      install: kinst\n    packages:\n      {package}: '11.0'\n"
    )
}

fn config_with_runtimes(runtimes: &[(&str, &str)]) -> String {
    let mut yaml = "sdk:\n  image: test-image\nruntimes:\n".to_string();
    for (name, package) in runtimes {
        yaml.push_str(&runtime_yaml(name, package));
    }
    yaml
}

#[tokio::test]
#[serial]
async fn test_execute_installs_runtime_packages_inside_the_sdk_image() {
    let h = Harness::new();
    let config = h.config(&config_with_runtimes(&[("test-runtime", "gcc")]));

    let result = command(Some("test-runtime"), config, None, None)
        .execute()
        .await;

    assert!(result.is_ok(), "{result:?}");
    let calls = h.calls();
    assert!(
        calls
            .iter()
            .any(|c| c.argv.first().map(String::as_str) == Some("run")
                && c.argv.contains(&"test-image".to_string())),
        "no `run` of test-image in {calls:#?}"
    );
    let text = h.call_text();
    assert!(text.contains("gcc-11.0"), "{text}");
    assert!(text.contains("AVOCADO_RUNTIME=test-runtime"), "{text}");
}

#[tokio::test]
#[serial]
async fn test_execute_passes_dnf_args_to_the_install() {
    let h = Harness::new();
    let config = h.config(&config_with_runtimes(&[("test-runtime", "gcc")]));

    let result = command(
        Some("test-runtime"),
        config,
        None,
        Some(vec!["--nogpgcheck".to_string()]),
    )
    .execute()
    .await;

    assert!(result.is_ok(), "{result:?}");
    let text = h.call_text();
    assert!(text.contains("AVOCADO_DNF_ARGS=--nogpgcheck"), "{text}");
    assert!(
        text.contains("--refresh  '--nogpgcheck'  --exclude=gcc -y"),
        "{text}"
    );
}

#[tokio::test]
#[serial]
async fn test_execute_passes_container_args_to_the_sdk_container() {
    let h = Harness::new();
    let config = h.config(&config_with_runtimes(&[("test-runtime", "gcc")]));

    let result = command(
        Some("test-runtime"),
        config,
        Some(vec!["--cap-add=NET_ADMIN".to_string()]),
        None,
    )
    .execute()
    .await;

    assert!(result.is_ok(), "{result:?}");
    assert!(
        h.calls().iter().any(|c| {
            c.argv.first().map(String::as_str) == Some("run")
                && c.argv.contains(&"--cap-add=NET_ADMIN".to_string())
        }),
        "no `run` carried --cap-add=NET_ADMIN in {:#?}",
        h.calls()
    );
}

#[tokio::test]
#[serial]
async fn test_execute_without_a_runtime_name_installs_every_runtime() {
    let h = Harness::new();
    let config = h.config(&config_with_runtimes(&[
        ("runtime-a", "gcc"),
        ("runtime-b", "curl"),
    ]));

    let result = command(None, config, None, None).execute().await;

    assert!(result.is_ok(), "{result:?}");
    let text = h.call_text();
    assert!(text.contains("AVOCADO_RUNTIME=runtime-a"), "{text}");
    assert!(text.contains("AVOCADO_RUNTIME=runtime-b"), "{text}");
    assert!(text.contains("gcc-11.0"), "{text}");
    assert!(text.contains("curl-11.0"), "{text}");
}
