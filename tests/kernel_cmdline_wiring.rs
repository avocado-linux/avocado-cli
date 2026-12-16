//! Guard: both lifecycle runs actually hand the project's kernel command line
//! to the container.
//!
//! `kernel.cmdline` / `kernel.cmdline_extra` are only useful if they reach the
//! SDK's platform hook, and on a UKI target it is the *build* hook that bakes
//! the line into the image. That build-side call was deleted by an unrelated
//! merge and the whole suite stayed green for three weeks: the resolver is
//! unit-tested, the provision call site survived, and nothing covered the
//! connection.
//!
//! These tests run the built `avocado` binary against the recording fake
//! `docker` in tests/support and read the `-e NAME=value` arguments of the
//! recorded container calls, so they hold for any code shape that exports the
//! variable and fail for any that does not. `--no-stamps` skips the stamp
//! dependency check, which would otherwise need a populated SDK volume.

#[path = "common/fake_engine.rs"]
mod fake_engine;

use fake_engine::FakeEngine;

const TARGET: &str = "x86_64-unknown-linux-gnu";

/// Config skeleton; `kernel` is the top-level `kernel:` block and
/// `runtime_kernel` the runtime's, each already indented for its place.
fn config(kernel: &str, runtime_kernel: &str) -> String {
    format!(
        "default_target: {TARGET}
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
  packages:
    avocado-sdk-toolchain: '*'
{kernel}runtimes:
  default:
    target: {TARGET}
{runtime_kernel}extensions: {{}}
"
    )
}

/// Run `avocado --offline --no-stamps <args>` in a fresh project holding `yaml`
/// and return every value the recorded container calls were given for the
/// environment variable `name`.
fn exported(args: &[&str], yaml: &str, name: &str) -> Vec<String> {
    let mut engine = FakeEngine::new();
    engine.rule(
        "run",
        0,
        "kernel-6.12\navocado-sdk-toolchain 1.0-r0.x86_64\n",
        "",
    );
    let project = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("avocado.yaml"), yaml).unwrap();

    let mut argv = vec!["--offline", "--no-stamps"];
    argv.extend_from_slice(args);
    let out = engine
        .command(env!("CARGO_BIN_EXE_avocado"), &argv)
        .env("AVOCADO_REPO_URL", "http://127.0.0.1:9")
        .current_dir(project.path())
        .output()
        .expect("run avocado");
    assert_eq!(
        out.status.code(),
        Some(0),
        "`avocado {args:?}` stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let prefix = format!("{name}=");
    let mut found = Vec::new();
    for call in engine.calls() {
        for pair in call.argv.windows(2) {
            if pair[0] == "-e" {
                if let Some(value) = pair[1].strip_prefix(&prefix) {
                    found.push(value.to_string());
                }
            }
        }
    }
    found
}

const BUILD: [&str; 3] = ["runtime", "build", "default"];
const PROVISION: [&str; 3] = ["runtime", "provision", "default"];

fn runtime_cmdline() -> String {
    config("", "    kernel:\n      cmdline: console=runtime\n")
}

#[test]
fn runtime_build_exports_kernel_cmdline() {
    // The UKI is assembled by the build hook, before `stone bundle`, so a
    // provision-only export never reaches it.
    assert_eq!(
        exported(&BUILD, &runtime_cmdline(), "AVOCADO_KERNEL_CMDLINE"),
        ["console=runtime"]
    );
}

#[test]
fn runtime_provision_exports_kernel_cmdline() {
    assert_eq!(
        exported(&PROVISION, &runtime_cmdline(), "AVOCADO_KERNEL_CMDLINE"),
        ["console=runtime"]
    );
}

#[test]
fn runtime_build_exports_cmdline_extra_apart_from_cmdline() {
    let yaml = config("", "    kernel:\n      cmdline_extra: quiet\n");
    assert_eq!(
        exported(&BUILD, &yaml, "AVOCADO_KERNEL_CMDLINE_EXTRA"),
        ["quiet"]
    );
    assert!(
        exported(&BUILD, &yaml, "AVOCADO_KERNEL_CMDLINE").is_empty(),
        "an append-only line must not be exported as a replacement"
    );
}

#[test]
fn runtime_build_exports_nothing_without_a_kernel_cmdline() {
    assert!(exported(&BUILD, &config("", ""), "AVOCADO_KERNEL_CMDLINE").is_empty());
}

/// A `target-<name>:` override inside the top-level `kernel:` block. The typed
/// config strips those sub-keys, so only a call that is handed the raw composed
/// document sees this one.
fn top_level_target_override() -> String {
    config(
        &format!(
            "kernel:\n  cmdline: console=base\n  target-{TARGET}:\n    cmdline: console=top-target\n"
        ),
        "",
    )
}

#[test]
fn runtime_build_resolves_a_top_level_target_override() {
    assert_eq!(
        exported(
            &BUILD,
            &top_level_target_override(),
            "AVOCADO_KERNEL_CMDLINE"
        ),
        ["console=top-target"]
    );
}

#[test]
fn runtime_provision_resolves_a_top_level_target_override() {
    assert_eq!(
        exported(
            &PROVISION,
            &top_level_target_override(),
            "AVOCADO_KERNEL_CMDLINE"
        ),
        ["console=top-target"]
    );
}

/// The same override one level down: a `target-<name>:` block on the runtime,
/// merged into it by `get_merged_runtime_config`, which only the merged runtime
/// section carries resolved for this target.
fn runtime_target_override() -> String {
    config(
        "",
        &format!(
            "    kernel:\n      cmdline: console=base\n    target-{TARGET}:\n      kernel:\n        cmdline: console=runtime-target\n"
        ),
    )
}

#[test]
fn runtime_build_resolves_a_runtime_target_override() {
    assert_eq!(
        exported(&BUILD, &runtime_target_override(), "AVOCADO_KERNEL_CMDLINE"),
        ["console=runtime-target"]
    );
}

#[test]
fn runtime_provision_resolves_a_runtime_target_override() {
    assert_eq!(
        exported(
            &PROVISION,
            &runtime_target_override(),
            "AVOCADO_KERNEL_CMDLINE"
        ),
        ["console=runtime-target"]
    );
}
