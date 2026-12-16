//! Guard: an SDK container sees no signing-key material unless its step signs,
//! and a signing step sees only the one key it names, read-only.
//!
//! Every SDK container used to get the whole signing-keys directory at
//! `/opt/signing-keys`, so a package script or build hook in a step that never
//! signs could read every private key. These tests run the built `avocado`
//! binary against the recording fake `docker` and read the `-v` arguments of
//! the recorded container calls, so they hold for any code shape that mounts a
//! key and fail for any that mounts the wrong one.

#[path = "common/fake_engine.rs"]
mod fake_engine;

use fake_engine::FakeEngine;
use std::path::{Path, PathBuf};

const TARGET: &str = "x86_64-unknown-linux-gnu";

fn config() -> String {
    format!(
        "default_target: {TARGET}
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
  packages:
    avocado-sdk-toolchain: '*'
runtimes:
  default:
    target: {TARGET}
    signing:
      key: k1
extensions: {{}}
"
    )
}

fn run(engine: &FakeEngine, project: &Path, args: &[&str]) -> std::process::Output {
    engine
        .command(env!("CARGO_BIN_EXE_avocado"), args)
        .env("AVOCADO_REPO_URL", "http://127.0.0.1:9")
        .current_dir(project)
        .output()
        .expect("run avocado")
}

/// The keys directory the CLI under test resolves inside the confined HOME.
fn keys_dir(engine: &FakeEngine) -> PathBuf {
    engine.home().join(".config/avocado/signing-keys")
}

/// A fresh project, two registered keys, and every `-v` value the container
/// calls of `args` were given.
fn mounts(args: &[&str]) -> (Vec<String>, PathBuf, String, String) {
    let mut engine = FakeEngine::new();
    engine.rule(
        "run",
        0,
        "kernel-6.12\navocado-sdk-toolchain 1.0-r0.x86_64\n",
        "",
    );
    let project = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("avocado.yaml"), config()).unwrap();

    for name in ["k1", "k2"] {
        let out = run(&engine, project.path(), &["signing-keys", "create", name]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "signing-keys create {name} stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let registry: serde_json::Value =
        serde_json::from_slice(&std::fs::read(keys_dir(&engine).join("keys.json")).unwrap())
            .unwrap();
    let keyid = |name: &str| {
        registry["keys"][name]["keyid"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let (k1, k2) = (keyid("k1"), keyid("k2"));

    let before = engine.calls().len();
    let out = run(&engine, project.path(), args);
    assert_eq!(
        out.status.code(),
        Some(0),
        "`avocado {args:?}` stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut found = Vec::new();
    for call in engine.calls().into_iter().skip(before) {
        for pair in call.argv.windows(2) {
            if pair[0] == "-v" {
                found.push(pair[1].clone());
            }
        }
    }
    let dir = keys_dir(&engine);
    // Keep the engine (and its HOME) alive until the mounts are collected.
    drop(engine);
    (found, dir, k1, k2)
}

#[test]
fn a_step_that_does_not_sign_mounts_no_signing_key_material() {
    let (found, dir, k1, k2) = mounts(&["--offline", "--no-stamps", "sdk", "run", "-c", ":"]);
    assert!(!found.is_empty(), "the step recorded no mounts at all");
    for mount in &found {
        let source = mount.split(':').next().unwrap();
        assert!(
            !source.starts_with(dir.to_str().unwrap()),
            "non-signing step mounted key material: {mount}"
        );
        assert!(!mount.contains(&k1) && !mount.contains(&k2), "{mount}");
        assert!(!mount.contains("/opt/signing-keys"), "{mount}");
    }
}

#[test]
fn a_signing_step_mounts_only_its_own_key_read_only() {
    let (found, dir, k1, k2) = mounts(&[
        "--offline",
        "--no-stamps",
        "sdk",
        "run",
        "-r",
        "default",
        "-c",
        ":",
    ]);
    let key_mounts: Vec<&String> = found
        .iter()
        .filter(|m| m.contains("/opt/signing-keys") || m.starts_with(dir.to_str().unwrap()))
        .collect();
    assert!(
        !key_mounts.is_empty(),
        "the signing step mounted no key; mounts: {found:?}"
    );
    for mount in &key_mounts {
        assert!(
            mount.ends_with(":ro"),
            "key mount is not read-only: {mount}"
        );
        assert!(
            !mount.contains(&k2),
            "other key's material mounted: {mount}"
        );
        // The whole directory (which holds k2) must never be the source.
        let source = mount.split(':').next().unwrap();
        assert_ne!(Path::new(source), dir, "whole keys dir mounted: {mount}");
    }
    assert!(
        key_mounts.iter().any(|m| m.contains(&k1)),
        "k1 was not mounted: {key_mounts:?}"
    );
}
