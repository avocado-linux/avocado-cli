//! Flag contracts between a shortcut and the command it stands for, and between
//! a flag and the work it gates.
//!
//! `avocado sign` is documented as a shortcut for `avocado runtime sign`, but it
//! used to drop `--no-stamps` and `--sdk-arch`, so the two behaved differently
//! for the same flags. And `avocado connect upload` with a `--deploy-*` option
//! but no `--deploy-cohort` must refuse before it talks to the server instead
//! of uploading and quietly skipping the deploy. These tests run the built
//! binary: sign against the recording fake `docker`, upload against a loopback
//! listener that counts connections.

#[path = "common/fake_engine.rs"]
mod fake_engine;

use fake_engine::FakeEngine;
use std::net::TcpListener;
use std::path::Path;
use std::process::Output;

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

fn run(engine: &FakeEngine, project: &Path, args: &[&str]) -> Output {
    engine
        .command(env!("CARGO_BIN_EXE_avocado"), args)
        .env("AVOCADO_REPO_URL", "http://127.0.0.1:9")
        .current_dir(project)
        .output()
        .expect("run avocado")
}

/// What one sign invocation did: its exit code, every container call (with the
/// engine's and project's temp paths made comparable), and whether it left
/// stamp state in the project directory.
struct SignRun {
    code: Option<i32>,
    stderr: String,
    calls: Vec<(Vec<String>, String)>,
    stamp_state_in_project: bool,
}

fn sign(args: &[&str]) -> SignRun {
    let mut engine = FakeEngine::new();
    engine.rule(
        "run",
        0,
        "kernel-6.12\navocado-sdk-toolchain 1.0-r0.x86_64\n",
        "",
    );
    let project = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("avocado.yaml"), config()).unwrap();
    let out = run(&engine, project.path(), &["signing-keys", "create", "k1"]);
    assert_eq!(out.status.code(), Some(0), "signing-keys create");

    let before = engine.calls().len();
    let out = run(&engine, project.path(), args);
    let home = engine.home().display().to_string();
    let proj = project.path().display().to_string();
    // Container, volume and scratch-dir names are random per run.
    let random = regex::Regex::new(
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|\.tmp[A-Za-z0-9]{6}",
    )
    .unwrap();
    let norm = |s: &str| {
        let s = s.replace(&home, "<home>").replace(&proj, "<project>");
        random.replace_all(&s, "<random>").into_owned()
    };
    let calls = engine
        .calls()
        .into_iter()
        .skip(before)
        .map(|c| {
            (
                c.argv.iter().map(|a| norm(a)).collect::<Vec<_>>(),
                norm(&c.stdin_text()),
            )
        })
        .collect();
    SignRun {
        code: out.status.code(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        calls,
        stamp_state_in_project: project.path().join(".avocado-state").exists(),
    }
}

fn assert_same_run(shortcut: &SignRun, canonical: &SignRun, what: &str) {
    assert_eq!(
        canonical.code,
        Some(0),
        "{what}: runtime sign failed: {}",
        canonical.stderr
    );
    assert_eq!(shortcut.code, canonical.code, "{what}: exit code");
    assert!(
        !canonical.calls.is_empty(),
        "{what}: runtime sign made no container call, so the comparison proves nothing"
    );
    assert_eq!(shortcut.calls, canonical.calls, "{what}: container calls");
    assert_eq!(
        shortcut.stamp_state_in_project, canonical.stamp_state_in_project,
        "{what}: stamp state in the project dir"
    );
}

#[test]
fn sign_shortcut_honors_no_stamps_like_runtime_sign() {
    let shortcut = sign(&["--offline", "--no-stamps", "sign", "default"]);
    let canonical = sign(&["--offline", "--no-stamps", "runtime", "sign", "default"]);
    assert_same_run(&shortcut, &canonical, "--no-stamps");
}

#[test]
fn sign_shortcut_honors_sdk_arch_like_runtime_sign() {
    let shortcut = sign(&[
        "--offline",
        "--no-stamps",
        "--sdk-arch",
        "aarch64",
        "sign",
        "default",
    ]);
    let canonical = sign(&[
        "--offline",
        "--no-stamps",
        "--sdk-arch",
        "aarch64",
        "runtime",
        "sign",
        "default",
    ]);
    assert_same_run(&shortcut, &canonical, "--sdk-arch");
}

#[test]
fn sign_shortcut_without_a_name_honors_no_stamps_like_runtime_sign() {
    let shortcut = sign(&["--offline", "--no-stamps", "sign"]);
    let canonical = sign(&["--offline", "--no-stamps", "runtime", "sign", "default"]);
    assert_same_run(&shortcut, &canonical, "all-runtimes --no-stamps");
}

/// `connect upload` aimed at a loopback listener; returns the exit code, stderr
/// and how many connections the listener accepted.
fn upload_with(extra: &[&str]) -> (Option<i32>, String, usize) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    listener.set_nonblocking(true).unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());

    let engine = FakeEngine::new();
    let project = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("avocado.yaml"), config()).unwrap();
    let mut args = vec![
        "--offline",
        "--no-stamps",
        "connect",
        "upload",
        "--org",
        "org-1",
        "--project",
        "proj-1",
        "--version",
        "1.0.0",
        "default",
    ];
    args.extend_from_slice(extra);
    let out = engine
        .command(env!("CARGO_BIN_EXE_avocado"), &args)
        .env("AVOCADO_CONNECT_URL", &url)
        .env("AVOCADO_CONNECT_TOKEN", "test-token")
        .current_dir(project.path())
        .output()
        .expect("run avocado connect upload");

    let mut accepted = 0;
    while listener.accept().is_ok() {
        accepted += 1;
    }
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        accepted,
    )
}

#[test]
fn upload_refuses_a_deploy_option_without_a_cohort_before_any_request() {
    for option in [
        &["--deploy-name", "nightly"][..],
        &["--deploy-tag", "beta"][..],
        &["--deploy-activate"][..],
    ] {
        let (code, stderr, accepted) = upload_with(option);
        assert!(
            matches!(code, Some(c) if c != 0),
            "{option:?}: expected a non-zero exit, got {code:?}; stderr: {stderr}"
        );
        assert!(
            stderr.contains("--deploy-cohort"),
            "{option:?}: stderr must name the missing --deploy-cohort: {stderr}"
        );
        assert_eq!(accepted, 0, "{option:?}: a request reached the server");
    }
}
