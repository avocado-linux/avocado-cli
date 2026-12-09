//! A `--runtime` that the project does not define must fail an `ext`
//! subcommand instead of quietly selecting the legacy per-target layout.
//!
//! Seven `ext` subcommands accept `--runtime` and resolve it up front; each
//! used to discard the resolution error, so a mistyped name exited 0 as if the
//! command had worked on the intended runtime.

#[path = "common/fake_engine.rs"]
mod fake_engine;

use fake_engine::FakeEngine;
use std::path::Path;
use std::process::Output;

const CONFIG: &str = "default_target: x86_64-unknown-linux-gnu
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
runtimes:
  rt:
    target: x86_64-unknown-linux-gnu
extensions:
  myext:
    version: 1.0.0
    types:
      - sysext
";

const CONFIG_NO_RUNTIMES: &str = "default_target: x86_64-unknown-linux-gnu
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
extensions:
  myext:
    version: 1.0.0
    types:
      - sysext
";

/// The seven `ext` subcommands whose handlers resolve `--runtime`.
const SUBCOMMANDS: [&str; 7] = [
    "install", "build", "checkout", "dnf", "clean", "image", "package",
];

fn run_ext(
    engine: &FakeEngine,
    project: &Path,
    config: &str,
    subcommand: &str,
    runtime: Option<&str>,
) -> Output {
    run_ext_env(engine, project, config, subcommand, runtime, None)
}

/// `run_ext` with `AVOCADO_RUNTIME` set to `env_runtime` when given.
fn run_ext_env(
    engine: &FakeEngine,
    project: &Path,
    config: &str,
    subcommand: &str,
    runtime: Option<&str>,
    env_runtime: Option<&str>,
) -> Output {
    std::fs::write(project.join("avocado.yaml"), config).expect("write avocado.yaml");
    let mut args = vec!["--offline", "--no-stamps", "ext", subcommand];
    // `dnf` takes the extension through -e and requires a dnf command; every
    // other subcommand takes the name positionally.
    if subcommand == "dnf" {
        args.extend(["-e", "myext"]);
    } else {
        args.push("myext");
    }
    if subcommand == "checkout" {
        args.extend(["--ext-path", "ext", "--src-path", "src"]);
    }
    if let Some(rt) = runtime {
        args.extend(["--runtime", rt]);
    }
    if subcommand == "dnf" {
        args.extend(["--", "list"]);
    }
    let mut cmd = engine.command(env!("CARGO_BIN_EXE_avocado"), &args);
    cmd.env("AVOCADO_REPO_URL", "http://127.0.0.1:9");
    match env_runtime {
        Some(name) => cmd.env("AVOCADO_RUNTIME", name),
        None => cmd.env_remove("AVOCADO_RUNTIME"),
    };
    cmd.current_dir(project).output().expect("run avocado ext")
}

fn assert_unknown_runtime_fails(subcommand: &str) {
    let engine = FakeEngine::new();
    let project = tempfile::tempdir().unwrap();

    let out = run_ext(&engine, project.path(), CONFIG, subcommand, Some("nosuch"));

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_ne!(
        out.status.code(),
        Some(0),
        "`ext {subcommand} --runtime nosuch` exited 0; stderr: {stderr}"
    );
    assert!(
        stderr.contains(
            "Runtime 'nosuch' (from CLI argument (--runtime)) is not defined. Available: rt"
        ),
        "`ext {subcommand}` error does not name the runtime and the available ones: {stderr}"
    );
    assert!(
        engine.calls().is_empty(),
        "`ext {subcommand}` reached the container engine despite the unknown runtime: {:?}",
        engine.calls()
    );
}

#[test]
fn ext_install_rejects_an_unknown_runtime() {
    assert_unknown_runtime_fails("install");
}

#[test]
fn ext_build_rejects_an_unknown_runtime() {
    assert_unknown_runtime_fails("build");
}

#[test]
fn ext_checkout_rejects_an_unknown_runtime() {
    assert_unknown_runtime_fails("checkout");
}

#[test]
fn ext_dnf_rejects_an_unknown_runtime() {
    assert_unknown_runtime_fails("dnf");
}

#[test]
fn ext_clean_rejects_an_unknown_runtime() {
    assert_unknown_runtime_fails("clean");
}

#[test]
fn ext_image_rejects_an_unknown_runtime() {
    assert_unknown_runtime_fails("image");
}

#[test]
fn ext_package_rejects_an_unknown_runtime() {
    assert_unknown_runtime_fails("package");
}

#[test]
fn a_defined_runtime_is_not_rejected_by_any_ext_subcommand() {
    for subcommand in SUBCOMMANDS {
        let engine = FakeEngine::new();
        let project = tempfile::tempdir().unwrap();

        let out = run_ext(&engine, project.path(), CONFIG, subcommand, Some("rt"));

        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains("is not defined"),
            "`ext {subcommand} --runtime rt` rejected a defined runtime: {stderr}"
        );
    }
}

#[test]
fn no_runtime_requested_and_none_defined_keeps_the_legacy_resolution() {
    for subcommand in SUBCOMMANDS {
        let engine = FakeEngine::new();
        let project = tempfile::tempdir().unwrap();

        let out = run_ext(
            &engine,
            project.path(),
            CONFIG_NO_RUNTIMES,
            subcommand,
            None,
        );

        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains("No runtime specified") && !stderr.contains("is not defined"),
            "`ext {subcommand}` with no runtime and none defined failed on runtime resolution: {stderr}"
        );
    }
}

#[test]
fn an_unknown_runtime_from_the_environment_fails_every_ext_subcommand() {
    for subcommand in SUBCOMMANDS {
        let engine = FakeEngine::new();
        let project = tempfile::tempdir().unwrap();

        let out = run_ext_env(
            &engine,
            project.path(),
            CONFIG,
            subcommand,
            None,
            Some("nosuch"),
        );

        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_ne!(
            out.status.code(),
            Some(0),
            "`ext {subcommand}` with AVOCADO_RUNTIME=nosuch exited 0; stderr: {stderr}"
        );
        assert!(
            stderr.contains(
                "Runtime 'nosuch' (from environment variable (AVOCADO_RUNTIME)) is not defined. Available: rt"
            ),
            "`ext {subcommand}` error does not name the runtime and its source: {stderr}"
        );
        assert!(
            engine.calls().is_empty(),
            "`ext {subcommand}` reached the container engine despite the unknown runtime"
        );
    }
}

#[test]
fn an_unknown_default_runtime_in_the_config_fails_every_ext_subcommand() {
    let config = format!("{CONFIG}default_runtime: nosuch\n");
    for subcommand in SUBCOMMANDS {
        let engine = FakeEngine::new();
        let project = tempfile::tempdir().unwrap();

        let out = run_ext(&engine, project.path(), &config, subcommand, None);

        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_ne!(
            out.status.code(),
            Some(0),
            "`ext {subcommand}` with default_runtime: nosuch exited 0; stderr: {stderr}"
        );
        assert!(
            stderr.contains(
                "`default_runtime: nosuch` does not match any defined runtime. Available: rt"
            ),
            "`ext {subcommand}` error does not name the runtime and the available ones: {stderr}"
        );
        assert!(
            engine.calls().is_empty(),
            "`ext {subcommand}` reached the container engine despite the unknown runtime"
        );
    }
}
