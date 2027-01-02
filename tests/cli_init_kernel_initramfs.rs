//! Behavior of `avocado init`, `avocado kernel image` and the `avocado
//! initramfs` commands, driven through the built binary.
//!
//! `init` writes into a tempdir; the container-backed commands run against the
//! recording fake `docker` in tests/support and are judged on the container
//! calls they make (image, env, mounts, script text), on the files they leave
//! on the host, and on how they report failure. The `--reference` download path
//! talks to api.github.com over TLS, so only its offline failure is covered.

#![cfg(unix)]

#[path = "common/fake_engine.rs"]
mod fake_engine;

use avocado_cli::utils::lockfile::{LockFile, SysrootType};
use fake_engine::{Call, FakeEngine};
use std::path::Path;
use std::process::Output;

const TARGET: &str = "x86_64-unknown-linux-gnu";
const IMAGE: &str = "ghcr.io/avocado-framework/avocado-sdk:latest";

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

// ---------------------------------------------------------------- init ----

fn init(dir: &Path, args: &[&str]) -> Output {
    let engine = FakeEngine::new();
    engine
        .command(env!("CARGO_BIN_EXE_avocado"), &[&["init"], args].concat())
        .current_dir(dir)
        .output()
        .expect("run avocado init")
}

#[test]
fn init_writes_the_default_template_with_the_requested_target_substituted() {
    let dir = tempfile::tempdir().unwrap();
    let out = init(dir.path(), &["--target", "qemuarm64"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));

    let yaml = std::fs::read_to_string(dir.path().join("avocado.yaml")).unwrap();
    assert!(
        yaml.contains("default_target: \"qemuarm64\""),
        "default_target is the requested target:\n{yaml}"
    );
    assert!(!yaml.contains("{target}"), "no placeholder is left behind");
    assert!(
        yaml.contains("      - avocado-ext-dev\n"),
        "the default template keeps the remote extensions"
    );
    let canonical = dir.path().join("avocado.yaml").canonicalize().unwrap();
    assert!(
        stdout(&out).contains(&format!("✓ Created config at {}.", canonical.display())),
        "stdout: {}",
        stdout(&out)
    );
}

#[test]
fn init_without_a_target_defaults_to_the_host_architecture() {
    let dir = tempfile::tempdir().unwrap();
    let out = init(dir.path(), &[]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));

    let expected = match std::env::consts::ARCH {
        "aarch64" => "qemuarm64",
        _ => "qemux86-64",
    };
    let yaml = std::fs::read_to_string(dir.path().join("avocado.yaml")).unwrap();
    assert!(
        yaml.contains(&format!("default_target: \"{expected}\"")),
        "default target for {}:\n{yaml}",
        std::env::consts::ARCH
    );
}

#[test]
fn init_minimal_drops_the_default_remote_extensions_from_runtime_and_definitions() {
    let dir = tempfile::tempdir().unwrap();
    let out = init(dir.path(), &["--minimal", "--target", "qemux86-64"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));

    let yaml = std::fs::read_to_string(dir.path().join("avocado.yaml")).unwrap();
    for gone in ["avocado-ext-dev", "avocado-ext-sshd-dev", "avocado-bsp-"] {
        assert!(!yaml.contains(gone), "{gone} must be stripped:\n{yaml}");
    }
    assert!(
        yaml.contains("      - app\n"),
        "the app extension reference stays:\n{yaml}"
    );
}

#[test]
fn init_refuses_to_overwrite_an_existing_config_and_leaves_it_untouched() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("avocado.yaml"), "keep: me\n").unwrap();

    let out = init(dir.path(), &[]);
    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    assert!(
        stderr(&out).contains("already exists."),
        "stderr: {}",
        stderr(&out)
    );
    assert_eq!(
        std::fs::read_to_string(dir.path().join("avocado.yaml")).unwrap(),
        "keep: me\n"
    );
}

#[test]
fn init_with_a_name_creates_the_project_in_a_subdirectory_of_the_given_directory() {
    let dir = tempfile::tempdir().unwrap();
    let out = init(dir.path(), &["--name", "proj", "base"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));

    assert!(dir.path().join("base/proj/avocado.yaml").is_file());
    assert!(dir.path().join("base/proj/.gitignore").is_file());
    assert!(
        !dir.path().join("base/avocado.yaml").exists(),
        "with --name nothing is written next to the subdirectory"
    );
}

#[test]
fn init_with_an_empty_name_writes_straight_into_the_directory() {
    let dir = tempfile::tempdir().unwrap();
    let out = init(dir.path(), &["--name", "", "base"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(dir.path().join("base/avocado.yaml").is_file());
}

#[test]
fn init_creates_a_gitignore_for_the_scratch_state_but_not_the_lockfile() {
    let dir = tempfile::tempdir().unwrap();
    let out = init(dir.path(), &[]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));

    assert_eq!(
        std::fs::read_to_string(dir.path().join(".gitignore")).unwrap(),
        "# Avocado scratch + state (avocado.lock is tracked)\n.avocado-state\n.avocado/\n"
    );
    assert!(
        stdout(&out).contains("✓ Created .gitignore file."),
        "stdout: {}",
        stdout(&out)
    );
}

#[test]
fn init_appends_only_the_missing_entries_to_an_existing_gitignore() {
    let dir = tempfile::tempdir().unwrap();
    // A bare `.avocado` line and a longer `.avocado/lock.json` line do not
    // cover `.avocado/`; `.avocado-state` is already present and must not repeat.
    std::fs::write(
        dir.path().join(".gitignore"),
        "target\n.avocado\n.avocado/lock.json\n.avocado-state",
    )
    .unwrap();

    let out = init(dir.path(), &[]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));

    assert_eq!(
        std::fs::read_to_string(dir.path().join(".gitignore")).unwrap(),
        "target\n.avocado\n.avocado/lock.json\n.avocado-state\n\
         \n# Avocado scratch + state (avocado.lock is tracked)\n.avocado/\n"
    );
    assert!(
        stdout(&out).contains("✓ Updated .gitignore to ignore Avocado scratch files."),
        "stdout: {}",
        stdout(&out)
    );
}

#[test]
fn init_leaves_a_gitignore_that_already_has_both_entries_unchanged_and_silent() {
    let dir = tempfile::tempdir().unwrap();
    let body = "  .avocado-state  \n.avocado/\nother\n";
    std::fs::write(dir.path().join(".gitignore"), body).unwrap();

    let out = init(dir.path(), &[]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));

    assert_eq!(
        std::fs::read_to_string(dir.path().join(".gitignore")).unwrap(),
        body
    );
    assert!(
        !stdout(&out).contains(".gitignore"),
        "nothing to report: {}",
        stdout(&out)
    );
}

#[test]
fn init_json_output_is_one_event_per_line_ending_in_a_complete_event() {
    let dir = tempfile::tempdir().unwrap();
    let out = init(dir.path(), &["--output", "json", "--name", "proj", "base"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));

    let events: Vec<serde_json::Value> = stdout(&out)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("not JSON {l:?}: {e}")))
        .collect();
    let last = events.last().expect("at least the complete event");
    assert_eq!(last["event"], "complete");
    assert_eq!(last["name"], "proj");
    assert_eq!(last["reference"], serde_json::Value::Null);
    let destination = dir.path().join("base/proj").canonicalize().unwrap();
    assert_eq!(last["destination"], destination.display().to_string());
    assert!(
        events
            .iter()
            .any(|e| e["event"] == "info" && e["message"] == "✓ Created .gitignore file."),
        "the gitignore note is an info event: {events:?}"
    );
    assert!(
        !stdout(&out).contains("✓ Created config at"),
        "the prose confirmation is not printed under --output json"
    );
}

#[test]
fn init_json_complete_event_names_the_project_after_its_directory_when_no_name_is_given() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("my-project");
    std::fs::create_dir(&project).unwrap();
    let out = init(&project, &["--output", "json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));

    let last: serde_json::Value =
        serde_json::from_str(stdout(&out).lines().last().unwrap()).unwrap();
    assert_eq!(last["event"], "complete");
    assert_eq!(last["name"], "my-project");
}

#[test]
fn init_rejects_a_reference_branch_together_with_a_reference_commit() {
    let dir = tempfile::tempdir().unwrap();
    let out = init(
        dir.path(),
        &[
            "--reference",
            "x",
            "--reference-branch",
            "b",
            "--reference-commit",
            "c",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("Cannot specify both --reference-branch and --reference-commit"),
        "stderr: {}",
        stderr(&out)
    );
    assert!(
        !dir.path().join("avocado.yaml").exists(),
        "nothing is written when the options conflict"
    );
}

#[test]
fn init_json_reports_a_failure_as_an_error_event_with_the_same_message() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("avocado.yaml"), "keep: me\n").unwrap();
    let out = init(dir.path(), &["--output", "json"]);
    assert_eq!(out.status.code(), Some(1));

    let last: serde_json::Value =
        serde_json::from_str(stdout(&out).lines().last().expect("an error event")).unwrap();
    assert_eq!(last["event"], "error");
    assert!(
        last["message"]
            .as_str()
            .unwrap()
            .ends_with("avocado.yaml' already exists."),
        "message: {}",
        last["message"]
    );
}

#[test]
fn init_from_a_reference_announces_its_source_then_fails_when_github_is_unreachable() {
    let dir = tempfile::tempdir().unwrap();
    let engine = FakeEngine::new();
    // The proxy is a closed loopback port: the existence probe cannot connect.
    let out = engine
        .command(
            env!("CARGO_BIN_EXE_avocado"),
            &[
                "init",
                "--reference",
                "demo",
                "--reference-repo",
                "acme/refs",
                "--reference-commit",
                "abc123",
            ],
        )
        .env("HTTPS_PROXY", "http://127.0.0.1:9")
        .env("https_proxy", "http://127.0.0.1:9")
        .env("ALL_PROXY", "http://127.0.0.1:9")
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .current_dir(dir.path())
        .output()
        .expect("run avocado init");
    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));

    let so = stdout(&out);
    assert!(
        so.contains("Initializing from reference 'demo'..."),
        "stdout: {so}"
    );
    assert!(
        so.contains("Using source: acme/refs/abc123"),
        "an explicit repo and commit are echoed: {so}"
    );
    assert!(
        so.contains("Checking if reference 'demo' exists..."),
        "stdout: {so}"
    );
    assert!(
        !dir.path().join("avocado.yaml").exists(),
        "no project is written when the reference cannot be checked"
    );
}

// ----------------------------------------------------- container-backed ----

fn config(extra: &str) -> String {
    format!(
        "default_target: {TARGET}
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: {IMAGE}
  packages:
    avocado-sdk-toolchain: '*'
{extra}runtimes:
  default:
    target: {TARGET}
extensions: {{}}
"
    )
}

/// Every call succeeds; when `fail_needle` is set, the container exec whose
/// script contains it exits 3 with `boom` on stderr instead.
fn write_rules(engine: &FakeEngine, fail_needle: Option<&str>) {
    let dir = engine.state_dir();
    // A kernel package name for the kernel-version choice, then `NAME VERSION`
    // rows for the installed-package query.
    std::fs::write(
        dir.join("ok.out"),
        "kernel-6.12\navocado-sdk-toolchain 1.0-r0.x86_64\nmy-init-pkg 2.0-r0.x86_64\n",
    )
    .unwrap();
    std::fs::write(dir.join("boom.err"), "boom\n").unwrap();
    let mut rules = String::new();
    if let Some(needle) = fail_needle {
        rules.push_str(&format!("exec\t3\t-\tboom.err\t{needle}\n"));
    }
    rules.push_str("exec\t0\tok.out\n");
    std::fs::write(dir.join("rules"), rules).unwrap();
}

/// Run the binary with `args` in a fresh project holding `yaml`.
fn run(
    yaml: &str,
    args: &[&str],
    fail_needle: Option<&str>,
    envs: &[(&str, &str)],
) -> (Output, Vec<Call>) {
    let engine = FakeEngine::new();
    write_rules(&engine, fail_needle);
    let project = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("avocado.yaml"), yaml).unwrap();
    let mut argv = vec!["--offline"];
    argv.extend_from_slice(args);
    let mut cmd = engine.command(env!("CARGO_BIN_EXE_avocado"), &argv);
    cmd.env("AVOCADO_REPO_URL", "http://127.0.0.1:9")
        .env_remove("KAB_KEYSET_FILE")
        .current_dir(project.path());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("run avocado");
    let calls = calls_after(&engine);
    (out, calls)
}

/// `calls()` can panic while a call directory is half written; retry.
fn calls_after(engine: &FakeEngine) -> Vec<Call> {
    for _ in 0..50 {
        if let Ok(calls) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| engine.calls()))
        {
            return calls;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    engine.calls()
}

/// The container run whose script contains `needle`, as the full argv joined.
fn run_with<'a>(calls: &'a [Call], needle: &str) -> Option<&'a Call> {
    calls.iter().find(|c| {
        c.argv.first().map(String::as_str) == Some("exec")
            && c.argv.iter().any(|a| a.contains(needle))
    })
}

/// The call that starts the SDK session container; it carries the image, the
/// mounts and the container args that the later `exec` calls do not repeat.
fn session_run(calls: &[Call]) -> &Call {
    calls
        .iter()
        .find(|c| c.argv.first().map(String::as_str) == Some("run"))
        .expect("a session container is started")
}

fn arg_after<'a>(call: &'a Call, flag: &str, prefix: &str) -> Option<&'a str> {
    call.argv
        .windows(2)
        .find(|w| w[0] == flag && w[1].starts_with(prefix))
        .map(|w| w[1].as_str())
}

// -------------------------------------------------- initramfs clean ----

#[test]
fn initramfs_clean_removes_the_initramfs_sysroot_and_its_stamps_in_the_sdk_container() {
    let (out, calls) = run(&config(""), &["initramfs", "clean"], None, &[]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));

    run_with(
        &calls,
        "rm -rf \"$AVOCADO_PREFIX/initramfs\" \"$AVOCADO_PREFIX/.stamps/initramfs\"",
    )
    .expect("a container run removes the initramfs sysroot");
    let session = session_run(&calls);
    assert!(
        session.argv.iter().any(|a| a == IMAGE),
        "{:?}",
        session.argv
    );
    let so = stdout(&out);
    assert!(so.contains("Cleaning initramfs sysroot."), "stdout: {so}");
    assert!(so.contains("Cleaned initramfs sysroot."), "stdout: {so}");
}

#[test]
fn initramfs_clean_fails_and_reports_when_the_container_run_fails() {
    let (out, _) = run(
        &config(""),
        &["initramfs", "clean"],
        Some(".stamps/initramfs"),
        &[],
    );
    assert_eq!(out.status.code(), Some(1));
    let (so, se) = (stdout(&out), stderr(&out));
    assert!(
        !so.contains("Cleaned initramfs sysroot."),
        "a failed clean must not report success: {so}"
    );
    assert!(
        se.contains("Failed to clean initramfs sysroot"),
        "stderr: {se}"
    );
}

#[test]
fn initramfs_clean_forwards_container_args_from_the_command_line() {
    let (out, calls) = run(
        &config(""),
        &["initramfs", "clean", "--container-arg=--cpus=2"],
        None,
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    run_with(&calls, "$AVOCADO_PREFIX/.stamps/initramfs").unwrap();
    let session = session_run(&calls);
    assert!(
        session.argv.iter().any(|a| a == "--cpus=2"),
        "{:?}",
        session.argv
    );
}

// --------------------------------------------------- initramfs image ----

#[test]
fn initramfs_image_runs_the_build_script_for_the_configured_filesystem() {
    let yaml = config("initramfs:\n  filesystem: cpio.zst\n");
    let (out, calls) = run(&yaml, &["initramfs", "image"], None, &[]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));

    let build = run_with(&calls, "Building initramfs image from packages...")
        .expect("the initramfs build script runs in a container");
    let script = build
        .argv
        .iter()
        .find(|a| a.contains("Building initramfs image from packages..."))
        .unwrap();
    assert!(
        script.contains("INITRAMFS_FS=\"cpio.zst\""),
        "script uses the configured filesystem"
    );
    assert!(script.contains(&format!("export TARGET_ARCH=\"{TARGET}\"")));
    assert!(
        !script.contains("kab-wrap") && !script.contains("kabtool"),
        "no kab wrapping unless image.type is kab"
    );
    let session = session_run(&calls);
    assert!(
        session.argv.iter().any(|a| a == IMAGE),
        "{:?}",
        session.argv
    );
    let so = stdout(&out);
    assert!(so.contains("Building initramfs image."), "stdout: {so}");
    assert!(so.contains("Built initramfs image."), "stdout: {so}");
}

#[test]
fn initramfs_image_uses_the_user_post_install_script_instead_of_the_default_hooks() {
    let yaml = config("initramfs:\n  post_install: scripts/initramfs-post.sh\n");
    let (out, calls) = run(&yaml, &["initramfs", "image"], None, &[]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));

    let build = run_with(&calls, "Building initramfs image from packages...").unwrap();
    let script = build
        .argv
        .iter()
        .find(|a| a.contains("Building initramfs image from packages..."))
        .unwrap();
    assert!(script.contains("scripts/initramfs-post.sh"), "{script}");
    assert!(
        !script.contains("Created /init -> /sbin/init symlink"),
        "a user post_install replaces the default list"
    );
}

#[test]
fn initramfs_image_default_script_creates_the_init_symlink() {
    let (out, calls) = run(&config(""), &["initramfs", "image"], None, &[]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let build = run_with(&calls, "Building initramfs image from packages...").unwrap();
    assert!(build
        .argv
        .iter()
        .any(|a| a.contains("Created /init -> /sbin/init symlink")));
}

#[test]
fn initramfs_image_renders_the_configured_users_and_groups_into_the_script() {
    let yaml = config(
        "initramfs:\n  permissions:\n    users:\n      svc:\n        uid: 1234\n        gid: 1234\n",
    );
    let (out, calls) = run(&yaml, &["initramfs", "image"], None, &[]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let build = run_with(&calls, "Building initramfs image from packages...").unwrap();
    let script = build
        .argv
        .iter()
        .find(|a| a.contains("Building initramfs image from packages..."))
        .unwrap();
    assert!(script.contains("svc"), "{script}");
    assert!(script.contains("1234"), "{script}");
    assert!(script.contains("$INITRAMFS_WORK/etc"), "{script}");
}

#[test]
fn initramfs_image_fails_when_the_container_run_fails() {
    let (out, _) = run(
        &config(""),
        &["initramfs", "image"],
        Some("export RUNTIME_NAME"),
        &[],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("Failed to build initramfs image."),
        "stderr: {}",
        stderr(&out)
    );
    assert!(
        !stdout(&out).contains("Built initramfs image."),
        "stdout: {}",
        stdout(&out)
    );
}

#[test]
fn initramfs_image_kab_type_without_a_keyset_env_is_refused_before_any_container_runs() {
    let yaml = config("initramfs:\n  image:\n    type: kab\n    args: '--layer x'\n");
    let (out, calls) = run(&yaml, &["initramfs", "image"], None, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("initramfs.image.type is `kab` but KAB_KEYSET_FILE is not set."),
        "stderr: {}",
        stderr(&out)
    );
    assert!(run_with(&calls, "Building initramfs image").is_none());
}

#[test]
fn initramfs_image_kab_type_with_a_missing_keyset_file_is_refused() {
    let yaml = config("initramfs:\n  image:\n    type: kab\n    args: '--layer x'\n");
    let (out, _) = run(
        &yaml,
        &["initramfs", "image"],
        None,
        &[("KAB_KEYSET_FILE", "/nonexistent/keyset")],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains(
            "KAB_KEYSET_FILE points to '/nonexistent/keyset' but the file does not exist."
        ),
        "stderr: {}",
        stderr(&out)
    );
}

#[test]
fn initramfs_image_kab_type_without_image_args_is_refused() {
    let keyset = tempfile::NamedTempFile::new().unwrap();
    let yaml = config("initramfs:\n  image:\n    type: kab\n");
    let (out, _) = run(
        &yaml,
        &["initramfs", "image"],
        None,
        &[("KAB_KEYSET_FILE", keyset.path().to_str().unwrap())],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("initramfs.image.type is `kab` but initramfs.image.args is missing"),
        "stderr: {}",
        stderr(&out)
    );
}

#[test]
fn initramfs_image_kab_type_mounts_the_keyset_read_only_and_wraps_the_image() {
    let keyset = tempfile::NamedTempFile::new().unwrap();
    let path = keyset.path().to_str().unwrap().to_string();
    let yaml = config("initramfs:\n  image:\n    type: kab\n    args: '--layer-flag-xyz'\n");
    let (out, calls) = run(
        &yaml,
        &["initramfs", "image"],
        None,
        &[("KAB_KEYSET_FILE", &path)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));

    let build = run_with(&calls, "Building initramfs image from packages...").unwrap();
    assert_eq!(
        arg_after(session_run(&calls), "-v", &path),
        Some(format!("{path}:/tmp/kab.keyset:ro").as_str())
    );
    assert_eq!(
        arg_after(build, "-e", "KAB_KEYSET_FILE="),
        Some("KAB_KEYSET_FILE=/tmp/kab.keyset")
    );
    assert!(
        build.argv.iter().any(|a| a.contains("--layer-flag-xyz")),
        "the kab wrap script carries image.args"
    );
}

#[test]
fn initramfs_image_exports_source_date_epoch_when_the_config_sets_one() {
    let yaml = config("source_date_epoch: 1700000000\n");
    let (out, calls) = run(&yaml, &["initramfs", "image"], None, &[]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let build = run_with(&calls, "Building initramfs image from packages...").unwrap();
    assert_eq!(
        arg_after(build, "-e", "SOURCE_DATE_EPOCH="),
        Some("SOURCE_DATE_EPOCH=1700000000")
    );
}

// ---------------------------------------------------- kernel image ----

#[test]
fn kernel_image_stages_the_normalized_kernel_and_reports_success() {
    let (out, calls) = run(&config(""), &["kernel", "image"], None, &[]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));

    let build = run_with(&calls, "Staged kernel image:").expect("kernel script runs");
    let script = build
        .argv
        .iter()
        .find(|a| a.contains("Staged kernel image:"))
        .unwrap();
    assert!(script.contains(&format!("TARGET_ARCH=\"{TARGET}\"")));
    assert!(script.contains("KERNEL_SRC=\"${AVOCADO_KERNEL_IMAGE:-}\""));
    assert!(script.contains("echo \"KERNEL_BASENAME=$KERNEL_BASENAME\""));
    assert!(
        !script.contains("kabtool"),
        "no kab wrapping for a raw kernel"
    );
    assert!(
        build
            .argv
            .iter()
            .all(|a| !a.starts_with("KAB_KEYSET_FILE=")),
        "no keyset env for a raw kernel"
    );
    let so = stdout(&out);
    assert!(so.contains("Building kernel image."), "stdout: {so}");
    assert!(so.contains("Built kernel image."), "stdout: {so}");
}

#[test]
fn kernel_image_pins_the_kernel_version_recorded_in_the_lockfile() {
    let engine = FakeEngine::new();
    write_rules(&engine, None);
    let project = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("avocado.yaml"), config("")).unwrap();
    let mut lock = LockFile::load(project.path()).unwrap();
    lock.set_kernel_version(TARGET, &SysrootType::Rootfs, "6.1.99-pinned");
    lock.save_replacing(project.path()).unwrap();
    let out = engine
        .command(
            env!("CARGO_BIN_EXE_avocado"),
            &["--offline", "kernel", "image"],
        )
        .env("AVOCADO_REPO_URL", "http://127.0.0.1:9")
        .current_dir(project.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let calls = calls_after(&engine);
    // Whether the lock schema above is accepted is observable: when it is, the
    // pinned version appears in the staged-kernel selection.
    let build = run_with(&calls, "Staged kernel image:").unwrap();
    let script = build
        .argv
        .iter()
        .find(|a| a.contains("Staged kernel image:"))
        .unwrap();
    assert!(
        script.contains("$AVOCADO_PREFIX/kernel/6.1.99-pinned/Image"),
        "the pinned rootfs kernel selects the image:\n{script}"
    );
    assert!(
        !script.contains("avocado_staged_kernel"),
        "a pinned kernel replaces the staged-kernel scan"
    );
}

#[test]
fn kernel_image_fails_when_the_container_run_fails() {
    let (out, _) = run(
        &config(""),
        &["kernel", "image"],
        Some("Staged kernel image:"),
        &[],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("Failed to build kernel image."),
        "stderr: {}",
        stderr(&out)
    );
    assert!(
        !stdout(&out).contains("Built kernel image."),
        "stdout: {}",
        stdout(&out)
    );
}

const KAB_KERNEL: &str = "kernel:\n  image:\n    type: kab\n    args: '--kernel-flag-xyz'\n";

#[test]
fn kernel_image_kab_type_without_a_keyset_env_is_refused_before_any_container_runs() {
    let (out, calls) = run(&config(KAB_KERNEL), &["kernel", "image"], None, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("kernel.image.type is `kab` but KAB_KEYSET_FILE is not set."),
        "stderr: {}",
        stderr(&out)
    );
    assert!(run_with(&calls, "Staged kernel image:").is_none());
}

#[test]
fn kernel_image_kab_type_with_a_missing_keyset_file_is_refused() {
    let (out, _) = run(
        &config(KAB_KERNEL),
        &["kernel", "image"],
        None,
        &[("KAB_KEYSET_FILE", "/nonexistent/keyset")],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains(
            "KAB_KEYSET_FILE points to '/nonexistent/keyset' but the file does not exist."
        ),
        "stderr: {}",
        stderr(&out)
    );
}

#[test]
fn kernel_image_kab_type_without_image_args_is_refused() {
    let keyset = tempfile::NamedTempFile::new().unwrap();
    let (out, _) = run(
        &config("kernel:\n  image:\n    type: kab\n"),
        &["kernel", "image"],
        None,
        &[("KAB_KEYSET_FILE", keyset.path().to_str().unwrap())],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("kernel.image.type is `kab` but kernel.image.args is missing"),
        "stderr: {}",
        stderr(&out)
    );
}

#[test]
fn kernel_image_kab_type_mounts_the_keyset_read_only_and_wraps_the_kernel() {
    let keyset = tempfile::NamedTempFile::new().unwrap();
    let path = keyset.path().to_str().unwrap().to_string();
    let (out, calls) = run(
        &config(KAB_KERNEL),
        &["kernel", "image"],
        None,
        &[("KAB_KEYSET_FILE", &path)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));

    let build = run_with(&calls, "Staged kernel image:").unwrap();
    assert_eq!(
        arg_after(session_run(&calls), "-v", &path),
        Some(format!("{path}:/tmp/kab.keyset:ro").as_str())
    );
    assert_eq!(
        arg_after(build, "-e", "KAB_KEYSET_FILE="),
        Some("KAB_KEYSET_FILE=/tmp/kab.keyset")
    );
    assert!(build.argv.iter().any(|a| a.contains("--kernel-flag-xyz")));
}

#[test]
fn kernel_image_target_override_in_the_kernel_section_selects_the_image_type() {
    // `target-<name>:` inside `kernel:` flips the type to kab for this target
    // only, so the missing keyset is what stops the run.
    let yaml = config(&format!(
        "kernel:\n  image:\n    type: raw\n  target-{TARGET}:\n    image:\n      type: kab\n      args: x\n"
    ));
    let (out, _) = run(&yaml, &["kernel", "image"], None, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("kernel.image.type is `kab` but KAB_KEYSET_FILE is not set."),
        "stderr: {}",
        stderr(&out)
    );
}

// ------------------------------------------------------------ --out ----

/// A `docker` that behaves like the recording fake, except that `docker cp`
/// materializes its destination: the kernel basename marker holds `$MARKER`,
/// any other file holds `payload:<source>`.
fn cp_writing_docker(dir: &Path) {
    let script = format!(
        "#!/bin/sh\n\
         if [ \"$1\" = cp ]; then\n\
           case \"$2\" in\n\
             *.kernel-basename) printf '%s\\n' \"$MARKER\" > \"$3\" ;;\n\
             *) printf 'payload:%s' \"$2\" > \"$3\" ;;\n\
           esac\n\
         fi\n\
         exec {}/tests/support/docker \"$@\"\n",
        env!("CARGO_MANIFEST_DIR")
    );
    let path = dir.join("docker");
    std::fs::write(&path, script).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

struct OutRun {
    out: Output,
    calls: Vec<Call>,
    project: tempfile::TempDir,
}

fn run_out(yaml: &str, args: &[&str], marker: &str, envs: &[(&str, &str)]) -> OutRun {
    let engine = FakeEngine::new();
    write_rules(&engine, None);
    let bin = tempfile::tempdir().unwrap();
    cp_writing_docker(bin.path());
    let project = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("avocado.yaml"), yaml).unwrap();
    let mut argv = vec!["--offline"];
    argv.extend_from_slice(args);
    let mut cmd = engine.command(env!("CARGO_BIN_EXE_avocado"), &argv);
    let path = format!(
        "{}:{}",
        bin.path().display(),
        std::env::var("PATH").unwrap_or_default()
    );
    cmd.env("PATH", path)
        .env("MARKER", marker)
        .env("AVOCADO_REPO_URL", "http://127.0.0.1:9")
        .env_remove("KAB_KEYSET_FILE")
        .current_dir(project.path());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("run avocado");
    let calls = calls_after(&engine);
    OutRun {
        out,
        calls,
        project,
    }
}

fn cp_sources(calls: &[Call]) -> Vec<String> {
    calls
        .iter()
        .filter(|c| c.argv.first().map(String::as_str) == Some("cp"))
        .map(|c| c.argv[1].split_once(':').unwrap().1.to_string())
        .collect()
}

#[test]
fn kernel_image_out_copies_the_staged_kernel_to_a_relative_host_directory() {
    let r = run_out(
        &config(""),
        &["kernel", "image", "--out", "dist"],
        "KERNEL_BASENAME=bzImage",
        &[],
    );
    assert_eq!(r.out.status.code(), Some(0), "stderr: {}", stderr(&r.out));

    let host = r.project.path().join("dist");
    let copied = std::fs::read_to_string(host.join("bzImage")).unwrap();
    let want = format!("/opt/_avocado/{TARGET}/output/images/bzImage");
    assert!(
        copied.starts_with("payload:") && copied.ends_with(&want),
        "the kernel is copied out of the volume path {want}: {copied}"
    );
    assert_eq!(
        cp_sources(&r.calls),
        [
            format!("/opt/_avocado/{TARGET}/output/images/.kernel-basename"),
            want
        ]
    );
    assert!(
        !host.join(".kernel-basename").exists(),
        "the marker is removed after it is read"
    );
    assert!(
        stdout(&r.out).contains(&format!("Copied bzImage to {}", host.display())),
        "stdout: {}",
        stdout(&r.out)
    );
}

#[test]
fn kernel_image_out_accepts_an_absolute_host_directory() {
    let abs = tempfile::tempdir().unwrap();
    let target = abs.path().join("nested/out");
    let r = run_out(
        &config(""),
        &["kernel", "image", "--out", target.to_str().unwrap()],
        "KERNEL_BASENAME=Image",
        &[],
    );
    assert_eq!(r.out.status.code(), Some(0), "stderr: {}", stderr(&r.out));
    assert!(target.join("Image").is_file());
}

#[test]
fn kernel_image_out_copies_the_kab_when_wrapping_and_not_the_raw_kernel() {
    let keyset = tempfile::NamedTempFile::new().unwrap();
    let r = run_out(
        &config(KAB_KERNEL),
        &["kernel", "image", "--out", "dist"],
        "KERNEL_BASENAME=Image",
        &[("KAB_KEYSET_FILE", keyset.path().to_str().unwrap())],
    );
    assert_eq!(r.out.status.code(), Some(0), "stderr: {}", stderr(&r.out));

    let host = r.project.path().join("dist");
    assert!(host.join("Image.kab").is_file());
    assert!(
        !host.join("Image").exists(),
        "the raw kernel is an intermediate and stays in the volume"
    );
    assert_eq!(
        cp_sources(&r.calls).last().unwrap(),
        &format!("/opt/_avocado/{TARGET}/output/images/Image.kab")
    );
}

#[test]
fn kernel_image_out_rejects_a_basename_marker_without_the_expected_prefix() {
    let r = run_out(
        &config(""),
        &["kernel", "image", "--out", "dist"],
        "garbage",
        &[],
    );
    assert_eq!(r.out.status.code(), Some(1));
    assert!(
        stderr(&r.out).contains("Kernel basename marker has unexpected shape"),
        "stderr: {}",
        stderr(&r.out)
    );
    assert!(
        !stdout(&r.out).contains("Built kernel image."),
        "stdout: {}",
        stdout(&r.out)
    );
}

#[test]
fn initramfs_image_out_copies_the_image_named_for_target_and_filesystem() {
    let yaml = config("initramfs:\n  filesystem: cpio.gz\n");
    let r = run_out(&yaml, &["initramfs", "image", "--out", "dist"], "", &[]);
    assert_eq!(r.out.status.code(), Some(0), "stderr: {}", stderr(&r.out));

    let name = format!("avocado-image-initramfs-{TARGET}.cpio.gz");
    let host = r.project.path().join("dist");
    let copied = std::fs::read_to_string(host.join(&name)).unwrap();
    assert!(
        copied.ends_with(&format!("/opt/_avocado/{TARGET}/output/images/{name}")),
        "{copied}"
    );
    assert!(
        stdout(&r.out).contains(&format!("Copied {name} to {}", host.display())),
        "stdout: {}",
        stdout(&r.out)
    );
}

#[test]
fn initramfs_image_out_copies_the_kab_and_not_the_raw_image_when_wrapping() {
    let keyset = tempfile::NamedTempFile::new().unwrap();
    let yaml = config(
        "initramfs:\n  filesystem: cpio.gz\n  image:\n    type: kab\n    args: '--layer x'\n",
    );
    let abs = tempfile::tempdir().unwrap();
    let out_dir = abs.path().join("o");
    let r = run_out(
        &yaml,
        &["initramfs", "image", "--out", out_dir.to_str().unwrap()],
        "",
        &[("KAB_KEYSET_FILE", keyset.path().to_str().unwrap())],
    );
    assert_eq!(r.out.status.code(), Some(0), "stderr: {}", stderr(&r.out));

    let raw = format!("avocado-image-initramfs-{TARGET}.cpio.gz");
    assert!(out_dir.join(format!("{raw}.kab")).is_file());
    assert!(!out_dir.join(&raw).exists());
}

// -------------------------------------------------- initramfs install ----

const INIT_PKGS: &str = "initramfs:\n  packages:\n    my-init-pkg: '*'\n";

/// Like [`run`], but keeps the project directory so the files the command
/// wrote (the lockfile) can be read back.
fn run_project(yaml: &str, args: &[&str], fail_needle: Option<&str>) -> OutRun {
    let engine = FakeEngine::new();
    write_rules(&engine, fail_needle);
    let project = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("avocado.yaml"), yaml).unwrap();
    let mut argv = vec!["--offline"];
    argv.extend_from_slice(args);
    let out = engine
        .command(env!("CARGO_BIN_EXE_avocado"), &argv)
        .env("AVOCADO_REPO_URL", "http://127.0.0.1:9")
        .current_dir(project.path())
        .output()
        .expect("run avocado");
    let calls = calls_after(&engine);
    OutRun {
        out,
        calls,
        project,
    }
}

#[test]
fn initramfs_install_installs_the_packages_and_records_them_in_the_lockfile() {
    let r = run_project(&config(INIT_PKGS), &["initramfs", "install"], None);
    assert_eq!(r.out.status.code(), Some(0), "stderr: {}", stderr(&r.out));
    assert!(
        stdout(&r.out).contains("Installing initramfs sysroot."),
        "stdout: {}",
        stdout(&r.out)
    );

    let dnf = run_with(&r.calls, "my-init-pkg").expect("a dnf run names the package");
    assert!(
        dnf.argv
            .iter()
            .any(|a| a.contains("$AVOCADO_PREFIX/initramfs")),
        "the install targets the initramfs sysroot: {:?}",
        dnf.argv
    );

    let lock = LockFile::load(r.project.path()).unwrap();
    assert_eq!(
        lock.get_kernel_version(TARGET, &SysrootType::Initramfs)
            .map(String::as_str),
        Some("6.12"),
        "the kernel resolved for the initramfs sysroot is pinned"
    );
    let text = std::fs::read_to_string(r.project.path().join("avocado.lock")).unwrap();
    assert!(
        text.contains("my-init-pkg") && text.contains("2.0-r0.x86_64"),
        "the lock records the installed version:\n{text}"
    );
}

#[test]
fn initramfs_install_failing_in_the_container_exits_nonzero_and_writes_no_lock() {
    let r = run_project(
        &config(INIT_PKGS),
        &["initramfs", "install"],
        Some("my-init-pkg"),
    );
    assert_eq!(r.out.status.code(), Some(1), "stdout: {}", stdout(&r.out));
    assert!(
        stderr(&r.out).contains("Error:"),
        "stderr: {}",
        stderr(&r.out)
    );
    assert!(
        !r.project.path().join("avocado.lock").exists(),
        "a failed install records nothing"
    );
}

#[test]
fn initramfs_install_substitutes_the_target_board_override_into_package_names() {
    let yaml = config("initramfs:\n  packages:\n    'bsp-{{ avocado.target.board }}': '*'\n");
    let r = run_project(
        &yaml,
        &["initramfs", "install", "--target-board", "rpi4"],
        None,
    );
    assert_eq!(r.out.status.code(), Some(0), "stderr: {}", stderr(&r.out));
    assert!(
        run_with(&r.calls, "bsp-rpi4").is_some(),
        "the board name reaches the install script"
    );
}

#[test]
fn initramfs_install_with_no_stamps_never_reads_the_install_stamp() {
    let with = run_project(&config(INIT_PKGS), &["initramfs", "install"], None);
    let without = run_project(
        &config(INIT_PKGS),
        &["--no-stamps", "initramfs", "install"],
        None,
    );
    assert_eq!(
        with.out.status.code(),
        Some(0),
        "stderr: {}",
        stderr(&with.out)
    );
    assert_eq!(
        without.out.status.code(),
        Some(0),
        "stderr: {}",
        stderr(&without.out)
    );
    let execs = |r: &OutRun| {
        r.calls
            .iter()
            .filter(|c| c.argv.first().map(String::as_str) == Some("exec"))
            .count()
    };
    assert!(
        execs(&without) < execs(&with),
        "--no-stamps skips the stamp read: {} vs {} container execs",
        execs(&without),
        execs(&with)
    );
}

// ---------------------------------------------- init --reference ----
//
// `init --reference` talks to https://api.github.com. The binary is pointed at
// a loopback HTTP proxy (HTTPS_PROXY) that answers CONNECT, terminates TLS with
// a throwaway certificate for api.github.com (trusted through SSL_CERT_FILE)
// and serves canned GitHub API replies. File downloads use the plain-http
// `download_url` the replies carry, served by the same listener.

mod github_stub {
    use std::collections::HashMap;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::{Arc, Mutex};

    type Routes = Arc<Mutex<HashMap<String, (u16, String)>>>;

    pub struct Stub {
        pub port: u16,
        routes: Routes,
        pub requests: Arc<Mutex<Vec<String>>>,
        pub cert_pem: String,
    }

    impl Stub {
        pub fn start() -> Stub {
            let key = rcgen::generate_simple_self_signed(vec!["api.github.com".to_string()])
                .expect("generate certificate");
            let cert_pem = key.cert.pem();
            let der = key.cert.der().clone();
            let pkcs8 = rustls::pki_types::PrivateKeyDer::Pkcs8(
                rustls::pki_types::PrivatePkcs8KeyDer::from(key.signing_key.serialize_der()),
            );
            let tls = Arc::new(
                rustls::ServerConfig::builder_with_provider(Arc::new(
                    rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![der], pkcs8)
                .expect("server config"),
            );
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let routes: Routes = Arc::default();
            let requests: Arc<Mutex<Vec<String>>> = Arc::default();
            let (r, q) = (routes.clone(), requests.clone());
            std::thread::spawn(move || {
                for conn in listener.incoming().flatten() {
                    let (r, q, tls) = (r.clone(), q.clone(), tls.clone());
                    std::thread::spawn(move || serve(conn, &r, &q, tls));
                }
            });
            Stub {
                port,
                routes,
                requests,
                cert_pem,
            }
        }

        /// Answer GET `path` (no query) with `status` and `body`.
        pub fn route(&self, path: &str, status: u16, body: &str) {
            self.routes
                .lock()
                .unwrap()
                .insert(path.to_string(), (status, body.to_string()));
        }

        /// Base URL of the plain-http side, for `download_url` values.
        pub fn url(&self) -> String {
            format!("http://127.0.0.1:{}", self.port)
        }
    }

    fn read_head(stream: &mut impl Read) -> Option<String> {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            match stream.read(&mut byte) {
                Ok(1) => head.push(byte[0]),
                _ => return None,
            }
        }
        Some(String::from_utf8_lossy(&head).into_owned())
    }

    fn respond(
        stream: &mut impl Write,
        routes: &Routes,
        requests: &Mutex<Vec<String>>,
        head: &str,
    ) {
        let target = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .unwrap_or("/");
        requests.lock().unwrap().push(target.to_string());
        let path = target.split('?').next().unwrap();
        let (status, body) = routes
            .lock()
            .unwrap()
            .get(path)
            .cloned()
            .unwrap_or((404, "{\"message\":\"Not Found\"}".to_string()));
        let reply = format!(
            "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(reply.as_bytes());
        let _ = stream.flush();
    }

    fn serve(
        mut tcp: TcpStream,
        routes: &Routes,
        requests: &Mutex<Vec<String>>,
        tls: Arc<rustls::ServerConfig>,
    ) {
        let Some(head) = read_head(&mut tcp) else {
            return;
        };
        if head.starts_with("CONNECT ") {
            let _ = tcp.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n");
            let conn = rustls::ServerConnection::new(tls).unwrap();
            let mut stream = rustls::StreamOwned::new(conn, tcp);
            if let Some(inner) = read_head(&mut stream) {
                respond(&mut stream, routes, requests, &inner);
            }
            stream.conn.send_close_notify();
            let _ = stream.flush();
        } else {
            respond(&mut tcp, routes, requests, &head);
        }
    }
}

use github_stub::Stub;

const REF_API: &str = "/repos/avocado-linux/references";

/// Run `avocado init <args>` in a fresh dir against the stub.
fn init_via(stub: &Stub, args: &[&str]) -> (Output, tempfile::TempDir) {
    let engine = FakeEngine::new();
    let certs = tempfile::tempdir().unwrap();
    let ca = certs.path().join("ca.pem");
    std::fs::write(&ca, &stub.cert_pem).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let proxy = format!("http://127.0.0.1:{}", stub.port);
    let out = engine
        .command(env!("CARGO_BIN_EXE_avocado"), &[&["init"], args].concat())
        .env("HTTPS_PROXY", &proxy)
        .env("https_proxy", &proxy)
        .env("NO_PROXY", "127.0.0.1")
        .env("no_proxy", "127.0.0.1")
        .env("SSL_CERT_FILE", &ca)
        .current_dir(dir.path())
        .output()
        .expect("run avocado init");
    (out, dir)
}

fn dir_entry(path: &str, kind: &str, download: Option<&str>) -> String {
    let dl = download.map_or("null".to_string(), |d| format!("\"{d}\""));
    format!("{{\"path\":\"{path}\",\"type\":\"{kind}\",\"download_url\":{dl}}}")
}

/// A reference `demo` with a file, an executable, a directory holding a file,
/// symlinks to a directory and to a file, and a submodule that itself holds a
/// file, a directory, symlinks and a nested submodule.
fn demo_reference(stub: &Stub, supported: &str) {
    let base = stub.url();
    stub.route(
        &format!("{REF_API}/contents/demo"),
        200,
        &format!(
            "[{},{},{},{},{},{},{}]",
            dir_entry(
                "demo/avocado.yaml",
                "file",
                Some(&format!("{base}/raw/avocado.yaml"))
            ),
            dir_entry("demo/run.sh", "file", Some(&format!("{base}/raw/run.sh"))),
            dir_entry("demo/sub", "dir", None),
            // GitHub types a link to a file as `file`; only the tree mode tells.
            dir_entry("demo/link", "symlink", Some(&format!("{base}/raw/link"))),
            dir_entry("demo/abs", "symlink", Some(&format!("{base}/raw/abs"))),
            dir_entry(
                "demo/file-link",
                "file",
                Some(&format!("{base}/raw/file-link"))
            ),
            "{\"path\":\"demo/vendor\",\"type\":\"submodule\",\"download_url\":null,\
             \"sha\":\"cafe01\",\"submodule_git_url\":\"https://github.com/other/vend.git\"}"
        ),
    );
    stub.route(
        &format!("{REF_API}/contents/demo/avocado.yaml"),
        200,
        &format!(
            "{{\"path\":\"demo/avocado.yaml\",\"type\":\"file\",\"download_url\":\"{base}/raw/avocado.yaml\"}}"
        ),
    );
    stub.route(
        "/raw/avocado.yaml",
        200,
        &format!("{supported}default_target: qemux86-64\n"),
    );
    stub.route("/raw/run.sh", 200, "#!/bin/sh\necho hi\n");
    stub.route("/raw/link", 200, "sub");
    stub.route("/raw/abs", 200, "/usr/lib/foo.service");
    stub.route("/raw/file-link", 200, "sub/inner.txt");
    stub.route(
        &format!("{REF_API}/contents/demo/sub"),
        200,
        &format!(
            "[{}]",
            dir_entry(
                "demo/sub/inner.txt",
                "file",
                Some(&format!("{base}/raw/inner.txt"))
            )
        ),
    );
    stub.route("/raw/inner.txt", 200, "inner\n");
    stub.route(
        &format!("{REF_API}/git/trees/main"),
        200,
        "{\"tree\":[\
         {\"path\":\"demo/run.sh\",\"mode\":\"100755\",\"type\":\"blob\"},\
         {\"path\":\"demo/file-link\",\"mode\":\"120000\",\"type\":\"blob\"},\
         {\"path\":\"demo/avocado.yaml\",\"mode\":\"100644\",\"type\":\"blob\"},\
         {\"path\":\"demo/sub/inner.txt\",\"mode\":\"100644\",\"type\":\"blob\"},\
         {\"path\":\"other/elsewhere\",\"mode\":\"100644\",\"type\":\"blob\"},\
         {\"path\":\"demo\",\"mode\":\"040000\",\"type\":\"tree\"}]}",
    );
    // The submodule: a file, an executable, two links, a directory, and a nested
    // submodule that GitHub reports as a size-0 `file` pointing at another repo.
    stub.route(
        "/repos/other/vend/contents",
        200,
        &format!(
            "[{},{},{},{},{},{},{}]",
            dir_entry("vend.txt", "file", Some(&format!("{base}/raw/vend.txt"))),
            dir_entry("tool.sh", "file", Some(&format!("{base}/raw/tool.sh"))),
            dir_entry("up", "file", Some(&format!("{base}/raw/up"))),
            dir_entry("out", "file", Some(&format!("{base}/raw/out"))),
            dir_entry("abs", "symlink", Some(&format!("{base}/raw/abs"))),
            dir_entry("dd", "dir", None),
            "{\"path\":\"deep\",\"type\":\"file\",\"size\":0,\"download_url\":null,\
             \"git_url\":\"https://api.github.com/repos/third/deep/git/trees/beef02\"}"
        ),
    );
    stub.route("/raw/vend.txt", 200, "vendored\n");
    stub.route("/raw/tool.sh", 200, "#!/bin/sh\n");
    stub.route("/raw/up", 200, "../run.sh");
    stub.route("/raw/out", 200, "../../outside");
    stub.route(
        "/repos/other/vend/git/trees/cafe01",
        200,
        "{\"tree\":[\
         {\"path\":\"tool.sh\",\"mode\":\"100755\",\"type\":\"blob\"},\
         {\"path\":\"up\",\"mode\":\"120000\",\"type\":\"blob\"},\
         {\"path\":\"out\",\"mode\":\"120000\",\"type\":\"blob\"}]}",
    );
    stub.route(
        "/repos/other/vend/contents/dd",
        200,
        &format!(
            "[{}]",
            dir_entry("dd/leaf.txt", "file", Some(&format!("{base}/raw/leaf.txt")))
        ),
    );
    stub.route("/raw/leaf.txt", 200, "leaf\n");
    stub.route(
        "/repos/third/deep/contents",
        200,
        &format!(
            "[{}]",
            dir_entry(
                "bottom.txt",
                "file",
                Some(&format!("{base}/raw/bottom.txt"))
            )
        ),
    );
    stub.route("/raw/bottom.txt", 200, "bottom\n");
}

fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn requests(stub: &Stub) -> Vec<String> {
    stub.requests.lock().unwrap().clone()
}

const WILDCARD: &str = "supported_targets: '*'\n";

#[test]
fn init_from_a_reference_downloads_files_directories_and_submodules_with_their_modes() {
    let stub = Stub::start();
    demo_reference(&stub, WILDCARD);
    let (out, dir) = init_via(&stub, &["--reference", "demo"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));

    let p = dir.path();
    assert_eq!(
        std::fs::read_to_string(p.join("avocado.yaml")).unwrap(),
        "supported_targets: '*'\ndefault_target: qemux86-64\n"
    );
    assert_eq!(
        std::fs::read_to_string(p.join("sub/inner.txt")).unwrap(),
        "inner\n"
    );
    assert_eq!(
        std::fs::read_to_string(p.join("vendor/vend.txt")).unwrap(),
        "vendored\n"
    );
    assert_eq!(
        std::fs::read_to_string(p.join("vendor/dd/leaf.txt")).unwrap(),
        "leaf\n"
    );
    assert_eq!(
        std::fs::read_to_string(p.join("vendor/deep/bottom.txt")).unwrap(),
        "bottom\n"
    );
    for (link, target) in [
        ("link", "sub"),
        ("file-link", "sub/inner.txt"),
        ("vendor/up", "../run.sh"),
    ] {
        assert_eq!(std::fs::read_link(p.join(link)).unwrap(), Path::new(target));
    }
    assert!(
        !p.join("vendor/out").is_symlink(),
        "leads out of the project"
    );
    assert_eq!(
        std::fs::read_to_string(p.join("vendor/out")).unwrap(),
        "../../outside"
    );
    assert!(p.join("abs").symlink_metadata().is_err());
    assert!(p.join("vendor/abs").symlink_metadata().is_err());
    let se = stderr(&out);
    assert_eq!(se.matches("Warning:").count(), 3, "{se}");
    assert!(se.contains("vendor/out' as a regular file"), "{se}");
    assert!(
        se.contains("abs' -> '/usr/lib/foo.service': it may lead outside"),
        "{se}"
    );

    assert_eq!(mode(&p.join("run.sh")), 0o755, "100755 in the tree");
    assert_eq!(mode(&p.join("avocado.yaml")), 0o644, "100644 in the tree");
    assert_eq!(
        mode(&p.join("vendor/tool.sh")),
        0o755,
        "the submodule's own tree decides its modes"
    );

    let so = stdout(&out);
    for line in [
        "Initializing from reference 'demo'...",
        "Checking if reference 'demo' exists...",
        "Downloading reference contents...",
        "  Downloading run.sh...",
        "  Downloading sub/inner.txt...",
        "  Downloading submodule vendor from other/vend@cafe01...",
        "    Downloading nested submodule deep from third/deep@beef02...",
        "✓ Created .gitignore file.",
    ] {
        assert!(so.contains(line), "missing {line:?} in:\n{so}");
    }
    assert!(
        so.contains("✓ Successfully initialized project from reference 'demo' in '"),
        "stdout: {so}"
    );
    assert!(
        !so.contains("Using source:"),
        "the default source is not announced: {so}"
    );
    assert!(p.join(".gitignore").is_file());
}

#[test]
fn init_from_a_reference_with_a_wildcard_target_list_sets_the_default_target() {
    let stub = Stub::start();
    demo_reference(&stub, "supported_targets:\n  - '*'\n");
    let (out, dir) = init_via(&stub, &["--reference", "demo", "--target", "qemuarm64"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));

    let yaml: serde_yaml::Value =
        serde_yaml::from_str(&std::fs::read_to_string(dir.path().join("avocado.yaml")).unwrap())
            .unwrap();
    assert_eq!(yaml["default_target"], "qemuarm64");
    let so = stdout(&out);
    for line in [
        "Validating target 'qemuarm64' is supported by reference 'demo'...",
        "✓ Target 'qemuarm64' is supported by reference 'demo'.",
        "Updating default_target to 'qemuarm64'...",
        "✓ Updated default_target to 'qemuarm64'.",
    ] {
        assert!(so.contains(line), "missing {line:?} in:\n{so}");
    }
}

#[test]
fn init_from_a_reference_accepts_a_target_named_in_the_supported_list() {
    let stub = Stub::start();
    demo_reference(&stub, "supported_targets:\n  - qemux86-64\n  - qemuarm64\n");
    let (out, dir) = init_via(&stub, &["--reference", "demo", "--target", "qemuarm64"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(std::fs::read_to_string(dir.path().join("avocado.yaml"))
        .unwrap()
        .contains("default_target: qemuarm64"));
}

#[test]
fn init_from_a_reference_refuses_a_target_missing_from_the_supported_list_and_downloads_nothing() {
    let stub = Stub::start();
    demo_reference(&stub, "supported_targets:\n  - qemux86-64\n");
    let (out, dir) = init_via(&stub, &["--reference", "demo", "--target", "jetson"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains(
            "Target 'jetson' is not supported by reference 'demo'. \
             Please check the reference's avocado.yaml for supported_targets."
        ),
        "stderr: {}",
        stderr(&out)
    );
    assert!(!requests(&stub).iter().any(|r| r.contains("/raw/run.sh")));
    assert!(!dir.path().join("run.sh").exists());
}

#[test]
fn init_from_a_reference_treats_a_non_wildcard_string_as_no_target_supported() {
    let stub = Stub::start();
    demo_reference(&stub, "supported_targets: qemux86-64\n");
    let (out, _dir) = init_via(&stub, &["--reference", "demo", "--target", "qemux86-64"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("Target 'qemux86-64' is not supported by reference 'demo'."),
        "stderr: {}",
        stderr(&out)
    );
}

#[test]
fn init_from_a_reference_without_supported_targets_fails_when_a_target_is_requested() {
    let stub = Stub::start();
    demo_reference(&stub, "");
    let (out, _dir) = init_via(&stub, &["--reference", "demo", "--target", "qemux86-64"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("Reference avocado.yaml missing 'supported_targets' field"),
        "stderr: {}",
        stderr(&out)
    );
}

#[test]
fn init_from_a_reference_with_a_malformed_supported_targets_value_fails() {
    let stub = Stub::start();
    demo_reference(&stub, "supported_targets: 7\n");
    let (out, _dir) = init_via(&stub, &["--reference", "demo", "--target", "qemux86-64"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("supported_targets must be either a string or an array"),
        "stderr: {}",
        stderr(&out)
    );
}

#[test]
fn init_from_a_reference_whose_avocado_yaml_is_not_yaml_fails_target_validation() {
    let stub = Stub::start();
    demo_reference(&stub, "supported_targets: [unclosed\n");
    let (out, _dir) = init_via(&stub, &["--reference", "demo", "--target", "qemux86-64"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("Failed to parse avocado.yaml"),
        "stderr: {}",
        stderr(&out)
    );
}

#[test]
fn init_from_a_reference_that_does_not_exist_names_the_source_it_looked_in() {
    let stub = Stub::start();
    let (out, dir) = init_via(
        &stub,
        &["--reference", "ghost", "--reference-branch", "dev"],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains(
            "Reference 'ghost' not found in avocado-linux/references/dev. \
             Please check the available references at \
             https://github.com/avocado-linux/references/tree/dev"
        ),
        "stderr: {}",
        stderr(&out)
    );
    assert!(
        stdout(&out).contains("Using source: avocado-linux/references/dev"),
        "a non-default branch is announced: {}",
        stdout(&out)
    );
    assert!(
        requests(&stub)
            .iter()
            .any(|r| r == "/repos/avocado-linux/references/contents/ghost?ref=dev"),
        "{:?}",
        requests(&stub)
    );
    assert!(!dir.path().join(".gitignore").exists());
}

#[test]
fn init_from_a_reference_repo_and_commit_queries_that_repository_at_that_commit() {
    let stub = Stub::start();
    stub.route("/repos/acme/refs/contents/demo", 200, "[]");
    stub.route("/repos/acme/refs/git/trees/abc123", 200, "{\"tree\":[]}");
    let (out, dir) = init_via(
        &stub,
        &[
            "--reference",
            "demo",
            "--reference-repo",
            "acme/refs",
            "--reference-commit",
            "abc123",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("Using source: acme/refs/abc123"));
    let reqs = requests(&stub);
    assert!(
        reqs.iter()
            .any(|r| r == "/repos/acme/refs/contents/demo?ref=abc123"),
        "{reqs:?}"
    );
    assert!(
        reqs.iter()
            .any(|r| r == "/repos/acme/refs/git/trees/abc123?recursive=1"),
        "{reqs:?}"
    );
    assert!(dir.path().join(".gitignore").is_file());
}

#[test]
fn init_from_a_reference_json_output_is_only_json_lines_and_names_the_reference() {
    let stub = Stub::start();
    demo_reference(&stub, WILDCARD);
    let (out, dir) = init_via(
        &stub,
        &["--reference", "demo", "--output", "json", "--name", "mine"],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));

    let events: Vec<serde_json::Value> = stdout(&out)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("not JSON {l:?}: {e}")))
        .collect();
    assert!(
        events.iter().any(
            |e| e["event"] == "info" && e["message"] == "Initializing from reference 'demo'..."
        ),
        "{events:?}"
    );
    let last = events.last().unwrap();
    assert_eq!(last["event"], "complete");
    assert_eq!(last["name"], "mine");
    assert_eq!(last["reference"], "demo");
    assert!(dir.path().join("mine/run.sh").is_file());
}

#[test]
fn init_from_a_reference_json_output_names_the_project_after_the_reference_by_default() {
    let stub = Stub::start();
    demo_reference(&stub, WILDCARD);
    let (out, _dir) = init_via(&stub, &["--reference", "demo", "--output", "json"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let last: serde_json::Value =
        serde_json::from_str(stdout(&out).lines().last().unwrap()).unwrap();
    assert_eq!(last["name"], "demo");
}

#[test]
fn init_from_a_reference_fails_on_an_unparseable_directory_listing() {
    let stub = Stub::start();
    stub.route(
        &format!("{REF_API}/contents/demo"),
        200,
        "{\"not\":\"a list\"}",
    );
    stub.route(&format!("{REF_API}/git/trees/main"), 200, "{\"tree\":[]}");
    let (out, _dir) = init_via(&stub, &["--reference", "demo"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("Failed to parse GitHub API response"),
        "stderr: {}",
        stderr(&out)
    );
}

#[test]
fn init_from_a_reference_fails_with_the_http_status_of_a_failed_file_download() {
    let stub = Stub::start();
    demo_reference(&stub, WILDCARD);
    stub.route("/raw/run.sh", 503, "down");
    let (out, _dir) = init_via(&stub, &["--reference", "demo"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("Failed to download file: HTTP 503"),
        "stderr: {}",
        stderr(&out)
    );
}

#[test]
fn init_from_a_reference_leaves_files_non_executable_when_the_mode_tree_is_unavailable() {
    let stub = Stub::start();
    demo_reference(&stub, WILDCARD);
    stub.route(&format!("{REF_API}/git/trees/main"), 500, "{}");
    let (out, dir) = init_via(&stub, &["--reference", "demo"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(mode(&dir.path().join("run.sh")), 0o644);
    assert!(dir.path().join("link").is_symlink(), "typed `symlink`");
    assert!(!dir.path().join("file-link").is_symlink(), "typed `file`");
}

#[test]
fn init_from_a_reference_fails_when_the_mode_tree_is_not_json() {
    let stub = Stub::start();
    demo_reference(&stub, WILDCARD);
    stub.route(&format!("{REF_API}/git/trees/main"), 200, "<html>");
    let (out, _dir) = init_via(&stub, &["--reference", "demo"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("Failed to parse GitHub tree API response"),
        "stderr: {}",
        stderr(&out)
    );
}

#[test]
fn init_from_a_reference_fails_when_the_requested_target_has_no_reference_config() {
    let stub = Stub::start();
    demo_reference(&stub, WILDCARD);
    stub.route(&format!("{REF_API}/contents/demo/avocado.yaml"), 404, "{}");
    let (out, _dir) = init_via(&stub, &["--reference", "demo", "--target", "qemux86-64"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("Reference 'demo' does not contain an avocado.yaml file"),
        "stderr: {}",
        stderr(&out)
    );
}

#[test]
fn init_from_a_reference_fails_when_the_reference_config_has_no_download_url() {
    let stub = Stub::start();
    demo_reference(&stub, WILDCARD);
    stub.route(
        &format!("{REF_API}/contents/demo/avocado.yaml"),
        200,
        "{\"path\":\"demo/avocado.yaml\",\"type\":\"file\",\"download_url\":null}",
    );
    let (out, _dir) = init_via(&stub, &["--reference", "demo", "--target", "qemux86-64"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("Could not get download URL for avocado.yaml"),
        "stderr: {}",
        stderr(&out)
    );
}

#[test]
fn init_from_a_reference_recognizes_a_submodule_reported_as_an_empty_file_and_skips_lookalikes() {
    let stub = Stub::start();
    demo_reference(&stub, WILDCARD);
    // `gitsub` is a size-0 file whose git_url points at another repository: a
    // submodule. `same` points back into this repository: an ordinary empty
    // file with nothing to download. `broken` is a submodule with no sha.
    stub.route(
        &format!("{REF_API}/contents/demo"),
        200,
        "[{\"path\":\"demo/gitsub\",\"type\":\"file\",\"size\":0,\"download_url\":null,\
          \"git_url\":\"https://api.github.com/repos/third/deep/git/trees/beef02\"},\
         {\"path\":\"demo/same\",\"type\":\"file\",\"size\":0,\"download_url\":null,\
          \"git_url\":\"https://api.github.com/repos/avocado-linux/references/git/trees/aa11\"},\
         {\"path\":\"demo/broken\",\"type\":\"submodule\",\"download_url\":null}]",
    );
    let (out, dir) = init_via(&stub, &["--reference", "demo"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));

    assert_eq!(
        std::fs::read_to_string(dir.path().join("gitsub/bottom.txt")).unwrap(),
        "bottom\n"
    );
    assert!(!dir.path().join("same").exists());
    assert!(
        stdout(&out).contains("Warning: Submodule 'broken' missing required info, skipping"),
        "stdout: {}",
        stdout(&out)
    );
}

#[test]
fn init_from_a_reference_fails_with_the_status_of_a_refused_submodule_listing() {
    let stub = Stub::start();
    demo_reference(&stub, WILDCARD);
    // The submodule listing is refused after the existence probe succeeded.
    stub.route("/repos/other/vend/contents", 500, "{}");
    let (out, _dir) = init_via(&stub, &["--reference", "demo"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("Failed to fetch submodule contents: HTTP 500"),
        "stderr: {}",
        stderr(&out)
    );
}

#[test]
fn init_from_a_reference_fails_when_a_submodule_listing_is_not_json() {
    let stub = Stub::start();
    demo_reference(&stub, WILDCARD);
    stub.route("/repos/other/vend/contents", 200, "{}");
    let (out, _dir) = init_via(&stub, &["--reference", "demo"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("Failed to parse GitHub API response for submodule"),
        "stderr: {}",
        stderr(&out)
    );
}

#[test]
fn init_from_a_reference_json_output_reports_a_failed_download_as_an_error_event() {
    let stub = Stub::start();
    demo_reference(&stub, WILDCARD);
    stub.route("/raw/run.sh", 404, "gone");
    let (out, _dir) = init_via(&stub, &["--reference", "demo", "--output", "json"]);
    assert_eq!(out.status.code(), Some(1));
    let last: serde_json::Value =
        serde_json::from_str(stdout(&out).lines().last().unwrap()).unwrap();
    assert_eq!(last["event"], "error");
    assert_eq!(
        last["message"],
        "Failed to download file: HTTP 404 Not Found"
    );
}

// ------------------------------------------- shared failure reporting ----

#[test]
fn container_commands_report_an_unreadable_config_with_its_path() {
    for args in [
        &["initramfs", "install"][..],
        &["initramfs", "image"][..],
        &["initramfs", "clean"][..],
        &["kernel", "image"][..],
    ] {
        let mut argv = args.to_vec();
        argv.extend_from_slice(&["-C", "missing.yaml"]);
        let r = run_project(&config(""), &argv, None);
        assert_eq!(r.out.status.code(), Some(1), "{args:?}");
        assert!(
            stderr(&r.out).contains("Failed to load composed config from missing.yaml"),
            "{args:?} stderr: {}",
            stderr(&r.out)
        );
        assert!(
            r.calls.is_empty(),
            "{args:?}: no container call before the config loads"
        );
    }
}

#[test]
fn initramfs_install_without_an_sdk_image_fails_before_any_container_runs() {
    let yaml = format!(
        "default_target: {TARGET}\ndistro:\n  channel: apollo-edge\n  version: 0.1.0\n\
         runtimes:\n  default:\n    target: {TARGET}\nextensions: {{}}\n"
    );
    let r = run_project(&yaml, &["initramfs", "install"], None);
    assert_eq!(r.out.status.code(), Some(1));
    assert!(
        stderr(&r.out).contains("No container image specified in config under 'sdk.image'"),
        "stderr: {}",
        stderr(&r.out)
    );
    assert!(r.calls.is_empty());
}
