//! The first CLI-level tests: they run the built `avocado` binary against the
//! recording fake `docker` in tests/support and assert on what it was asked to
//! run, and on how a failing engine call is reported.
//!
//! `--offline` plus a loopback `AVOCADO_REPO_URL` keeps the snapshot and feed
//! preflight off the network: a non-default feed with no pin is used as is.

#[path = "common/fake_engine.rs"]
mod fake_engine;

use fake_engine::{Call, FakeEngine};
use std::path::Path;
use std::process::Output;

const IMAGE: &str = "ghcr.io/avocado-framework/avocado-sdk:latest";

const CONFIG: &str = "default_target: x86_64-unknown-linux-gnu
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
  packages:
    avocado-sdk-toolchain: '*'
    seam-probe-pkg: '*'
runtimes:
  default:
    target: x86_64-unknown-linux-gnu
extensions: {}
";

/// What every container run prints: a kernel package name for the kernel
/// version choice, and `NAME VERSION` rows for the installed-package query.
const RUN_STDOUT: &str =
    "kernel-6.12\navocado-sdk-toolchain 1.0-r0.x86_64\nseam-probe-pkg 2.0-r0.x86_64\n";

fn avocado_install(engine: &FakeEngine, project: &Path) -> Output {
    std::fs::write(project.join("avocado.yaml"), CONFIG).expect("write avocado.yaml");
    engine
        .command(env!("CARGO_BIN_EXE_avocado"), &["--offline", "install"])
        .env("AVOCADO_REPO_URL", "http://127.0.0.1:9")
        .current_dir(project)
        .output()
        .expect("run avocado install")
}

/// Container runs whose script ends a dnf `install` command with exactly these
/// packages. Package order follows a map, so compare as a set.
fn sdk_install_calls<'a>(calls: &'a [Call], packages: &[&str]) -> Vec<&'a Call> {
    let mut want: Vec<&str> = packages.to_vec();
    want.sort_unstable();
    calls
        .iter()
        .filter(|c| c.argv.first().map(String::as_str) == Some("run"))
        .filter(|c| {
            c.argv.iter().any(|a| {
                let lines: Vec<&str> = a.lines().collect();
                lines.windows(2).any(|w| {
                    let mut got: Vec<&str> = w[1].split_whitespace().collect();
                    got.sort_unstable();
                    w[0].trim() == "install \\" && got == want
                })
            })
        })
        .collect()
}

#[test]
fn install_records_the_sdk_install_step_with_its_packages() {
    let mut engine = FakeEngine::new();
    engine.rule("run", 0, RUN_STDOUT, "");
    let project = tempfile::tempdir().unwrap();

    let out = avocado_install(&engine, project.path());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "stderr: {stderr}");

    let calls = engine.calls();
    let installs = sdk_install_calls(&calls, &["avocado-sdk-toolchain", "seam-probe-pkg"]);
    assert_eq!(installs.len(), 1, "one SDK package install expected");
    let argv = &installs[0].argv;
    assert!(
        argv.iter().any(|a| a == IMAGE),
        "the install runs in the configured SDK image, argv: {argv:?}"
    );
    assert!(
        argv.iter().any(|a| a.contains("-y \\\n    install \\\n")),
        "the install is non-interactive dnf install"
    );

    let lock = std::fs::read_to_string(project.path().join("avocado.lock"))
        .expect("a successful install writes avocado.lock");
    assert!(
        lock.contains("seam-probe-pkg") && lock.contains("2.0-r0.x86_64"),
        "the lock records the installed package version, got:\n{lock}"
    );
}

#[test]
fn install_exits_nonzero_naming_the_failed_phase_when_the_engine_fails() {
    let mut engine = FakeEngine::new();
    engine.rule("run", 3, "", "boom\n");
    let project = tempfile::tempdir().unwrap();

    let out = avocado_install(&engine, project.path());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "stderr: {stderr}");
    assert!(stderr.contains("boom"), "engine stderr is shown: {stderr}");
    assert!(
        stderr.contains("Error: Failed to install SDK dependencies"),
        "the failed phase is named: {stderr}"
    );
    assert!(
        stderr.contains("Failed to initialize SDK environment."),
        "the failing step is named: {stderr}"
    );
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains("Installed SDK dependencies"),
        "a failed install must not report success"
    );

    let calls = engine.calls();
    assert!(
        sdk_install_calls(&calls, &["avocado-sdk-toolchain", "seam-probe-pkg"]).is_empty(),
        "the package install must not run after the init step failed"
    );
    assert!(
        !project.path().join("avocado.lock").exists(),
        "no lock is written for a failed install"
    );
}
