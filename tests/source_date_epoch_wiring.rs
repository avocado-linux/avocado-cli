//! Guard: the image runs actually hand `SOURCE_DATE_EPOCH` to the container.
//!
//! Both halves of this feature are unit-tested -- `inject_source_date_epoch`'s
//! three-way `Option` behavior in `utils::container`, and the rootfs script's
//! `mkfs.erofs -T "${SOURCE_DATE_EPOCH:-0}"` in `rootfs::image` -- but the call
//! that connects them was covered by neither. Deleting it leaves the unit
//! tests green while a configured epoch silently stops reaching the container,
//! which is the exact regression the feature exists to prevent.
//!
//! These tests run the built `avocado` binary against the recording fake
//! `docker` in tests/support and read the `-e NAME=value` arguments of the
//! recorded container calls. `--no-stamps` skips the stamp dependency check,
//! which would otherwise need a populated SDK volume.

#[path = "common/fake_engine.rs"]
mod fake_engine;

use fake_engine::FakeEngine;

/// `epoch` is the whole `source_date_epoch:` line, or nothing.
fn config(epoch: &str) -> String {
    format!(
        "default_target: x86_64-unknown-linux-gnu
{epoch}distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
  packages:
    avocado-sdk-toolchain: '*'
runtimes:
  default:
    target: x86_64-unknown-linux-gnu
extensions: {{}}
"
    )
}

/// Run `avocado --offline --no-stamps <args>` in a fresh project holding `yaml`
/// and return every value the recorded container calls were given for
/// `SOURCE_DATE_EPOCH`.
fn exported_epochs(args: &[&str], yaml: &str) -> Vec<String> {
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

    let mut found = Vec::new();
    for call in engine.calls() {
        for pair in call.argv.windows(2) {
            if pair[0] == "-e" {
                if let Some(value) = pair[1].strip_prefix("SOURCE_DATE_EPOCH=") {
                    found.push(value.to_string());
                }
            }
        }
    }
    found
}

const EPOCH: &str = "source_date_epoch: 1700000000\n";

#[test]
fn rootfs_image_run_exports_source_date_epoch() {
    assert_eq!(
        exported_epochs(&["rootfs", "image"], &config(EPOCH)),
        ["1700000000"]
    );
}

#[test]
fn initramfs_image_run_exports_source_date_epoch() {
    // Inert on this base -- the initramfs script has no reader until the
    // mtime-normalization pass lands -- so a deletion here would be entirely
    // invisible without this.
    assert_eq!(
        exported_epochs(&["initramfs", "image"], &config(EPOCH)),
        ["1700000000"]
    );
}

#[test]
fn runtime_build_exports_source_date_epoch() {
    // One export covers the rootfs and initramfs image sections it runs.
    assert_eq!(
        exported_epochs(&["runtime", "build", "default"], &config(EPOCH)),
        ["1700000000"]
    );
}

#[test]
fn an_unset_epoch_is_not_exported_as_zero() {
    // SOURCE_DATE_EPOCH is honored by gzip, tar and python bytecode as well;
    // defaulting it would change behavior for projects that never opted in.
    for args in [
        &["rootfs", "image"][..],
        &["initramfs", "image"],
        &["runtime", "build", "default"],
    ] {
        assert!(
            exported_epochs(args, &config("")).is_empty(),
            "`avocado {args:?}` exported an epoch nobody configured"
        );
    }
}
