//! `avocado runtime install`, `runtime dnf` and `runtime clean` through the
//! built binary against the recording fake `docker` in tests/support.
//!
//! Every container call of these commands is a `docker exec` into a session
//! container, so a scripted failure is a rule on `exec` narrowed by a NEEDLE
//! (a literal substring of the call's script). The assertions read the exit
//! code, the exact message text, the lock file and the script each call ran.

#[path = "common/fake_engine.rs"]
mod fake_engine;

use fake_engine::{Call, FakeEngine};
use std::fs;
use std::path::Path;
use std::process::Output;

const TARGET: &str = "x86_64-unknown-linux-gnu";

/// What every container run prints: a kernel package name for the kernel
/// version choice, and `NAME VERSION` rows for the installed-package query.
const RUN_STDOUT: &str = "kernel-6.12\npkg-a 1.0-r0.x86_64\npkg-b 1.2.3-r0.x86_64\n";

fn config(runtime_body: &str) -> String {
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
  dev:
    target: {TARGET}
{runtime_body}extensions: {{}}
"
    )
}

/// A runtime with two packages: `pkg-a` follows the feed, `pkg-b` is pinned.
fn two_packages() -> String {
    config("    packages:\n      pkg-a: '*'\n      pkg-b: '1.2.3'\n")
}

/// One scripted container reply: `run` and `exec` calls whose script contains
/// `needle` (empty: any) answer `exit` after printing `stdout`.
struct Rule {
    exit: i32,
    stdout: &'static str,
    needle: &'static str,
}

/// Failing rules for calls whose script contains `needle`, ahead of the
/// default reply every other `run` and `exec` gets.
fn fail_on(needle: &'static str) -> Rule {
    Rule {
        exit: 1,
        stdout: "",
        needle,
    }
}

fn engine_with(rules: Vec<Rule>) -> FakeEngine {
    engine_replying(rules, RUN_STDOUT)
}

/// An engine whose rules fail the calls `rules` name and answer every other
/// `run` and `exec` with `default_stdout`. Each rule applies to both verbs: a
/// non-interactive script runs through `exec` into the session container, an
/// interactive one through `run`.
fn engine_replying(rules: Vec<Rule>, default_stdout: &'static str) -> FakeEngine {
    let engine = FakeEngine::new();
    let dir = engine.state_dir();
    let mut all: Vec<Rule> = rules;
    all.push(Rule {
        exit: 0,
        stdout: default_stdout,
        needle: "",
    });
    let mut body = String::new();
    for (n, rule) in all.iter().enumerate() {
        let out = if rule.stdout.is_empty() {
            "-".to_string()
        } else {
            let name = format!("out{n}");
            fs::write(dir.join(&name), rule.stdout).unwrap();
            name
        };
        let needle = if rule.needle.is_empty() {
            "-"
        } else {
            rule.needle
        };
        for prefix in ["exec", "run"] {
            body.push_str(&format!("{prefix}\t{}\t{out}\t-\t{needle}\n", rule.exit));
        }
    }
    fs::write(dir.join("rules"), body).unwrap();
    engine
}

fn avocado(engine: &FakeEngine, project: &Path, args: &[&str]) -> Output {
    let mut argv = vec!["--offline"];
    argv.extend_from_slice(args);
    engine
        .command(env!("CARGO_BIN_EXE_avocado"), &argv)
        .env("AVOCADO_REPO_URL", "http://127.0.0.1:9")
        .env_remove("AVOCADO_RUNTIME")
        .current_dir(project)
        .output()
        .expect("run avocado")
}

fn project(yaml: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("avocado.yaml"), yaml).unwrap();
    dir
}

/// The recorded calls. A call directory can exist for an instant before its
/// `argv` does while the engine tears a session container down, so a read that
/// races it is retried.
fn calls_of(engine: &FakeEngine) -> Vec<Call> {
    for _ in 0..50 {
        let read = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| engine.calls()));
        if let Ok(calls) = read {
            return calls;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    panic!("the recorded calls stayed unreadable");
}

fn text(call: &Call) -> String {
    format!("{}\n{}", call.argv.join("\n"), call.stdin_text())
}

/// The recorded calls whose arguments or stdin contain `needle`.
fn calls_with(calls: &[Call], needle: &str) -> Vec<String> {
    calls
        .iter()
        .map(text)
        .filter(|t| t.contains(needle))
        .collect()
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Both streams: the failure line of a command lands on one of them.
fn both(out: &Output) -> String {
    format!("{}\n{}", stdout(out), stderr(out))
}

const DNF_INSTALL: &str = "--installroot=$AVOCADO_PREFIX/runtimes/dev";

fn install_script(calls: &[Call]) -> String {
    let found: Vec<String> = calls_with(calls, DNF_INSTALL)
        .into_iter()
        .filter(|t| t.contains("    install \\"))
        .collect();
    assert_eq!(
        found.len(),
        1,
        "one runtime dnf install expected: {found:?}"
    );
    found.into_iter().next().unwrap()
}

// ---------------------------------------------------------------------------
// runtime install
// ---------------------------------------------------------------------------

#[test]
fn install_runs_dnf_for_the_declared_packages_and_records_their_versions_in_the_lock() {
    let engine = engine_with(vec![]);
    let proj = project(&two_packages());

    let out = avocado(
        &engine,
        proj.path(),
        &["--no-stamps", "runtime", "install", "dev"],
    );

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let so = stdout(&out);
    assert!(
        so.contains("Installing dependencies for runtime 'dev'"),
        "{so}"
    );
    assert!(
        so.contains("Installing 2 package(s) for runtime 'dev'"),
        "{so}"
    );
    assert!(
        so.contains("Successfully installed packages for runtime 'dev'"),
        "{so}"
    );
    assert!(
        so.contains("Successfully installed dependencies for 1 runtime(s)"),
        "{so}"
    );

    let script = install_script(&calls_of(&engine));
    assert!(
        script.contains("    -y \\\n"),
        "dnf is non-interactive: {script}"
    );
    assert!(
        script.contains("--disablerepo=${AVOCADO_TARGET}-target-ext"),
        "{script}"
    );
    assert!(script.contains("pkg-a"), "{script}");
    assert!(
        script.contains("pkg-b-1.2.3"),
        "the pinned version is on the line: {script}"
    );

    let lock = fs::read_to_string(proj.path().join("avocado.lock")).unwrap();
    assert!(lock.contains("\"pkg-a\": \"1.0-r0.x86_64\""), "{lock}");
    assert!(lock.contains("\"pkg-b\": \"1.2.3-r0.x86_64\""), "{lock}");
    assert!(
        lock.contains("\"runtimes/dev\": \"6.12\""),
        "the kernel pin is recorded: {lock}"
    );
}

#[test]
fn a_first_install_syncs_installed_packages_with_the_feed_but_holds_the_pinned_one_back() {
    let engine = engine_with(vec![]);
    let proj = project(&two_packages());

    let out = avocado(
        &engine,
        proj.path(),
        &["--no-stamps", "runtime", "install", "dev"],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));

    let script = install_script(&calls_of(&engine));
    assert!(
        script.contains("--refresh") && script.contains("distro-sync"),
        "an unpinned runtime is brought in line with the feed: {script}"
    );
    assert!(
        script.contains("--exclude=pkg-b") && !script.contains("--exclude=pkg-a"),
        "only the config-pinned package is excluded from the sync: {script}"
    );
}

#[test]
fn a_second_install_follows_the_lock_and_does_not_distro_sync() {
    let engine = engine_with(vec![]);
    let proj = project(&two_packages());
    let first = avocado(
        &engine,
        proj.path(),
        &["--no-stamps", "runtime", "install", "dev"],
    );
    assert_eq!(first.status.code(), Some(0), "stderr: {}", stderr(&first));
    let before = calls_of(&engine).len();

    let second = avocado(
        &engine,
        proj.path(),
        &["--no-stamps", "runtime", "install", "dev"],
    );
    assert_eq!(second.status.code(), Some(0), "stderr: {}", stderr(&second));

    let later: Vec<Call> = calls_of(&engine).into_iter().skip(before).collect();
    let script = install_script(&later);
    assert!(
        !script.contains("distro-sync"),
        "a lock with pins decides the versions, not the feed: {script}"
    );
    assert!(
        script.contains("pkg-a-1.0-r0.x86_64"),
        "the locked version is on the install line: {script}"
    );
}

#[test]
fn install_without_a_runtime_name_installs_every_runtime() {
    let engine = engine_with(vec![]);
    let proj = project(&two_packages());

    let out = avocado(&engine, proj.path(), &["--no-stamps", "runtime", "install"]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        stdout(&out).contains("Successfully installed dependencies for 1 runtime(s)"),
        "{}",
        stdout(&out)
    );
}

#[test]
fn install_of_an_unknown_runtime_is_refused_before_any_container_work() {
    let engine = engine_with(vec![]);
    let proj = project(&two_packages());

    let out = avocado(
        &engine,
        proj.path(),
        &["--no-stamps", "runtime", "install", "nope"],
    );

    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    let err = stderr(&out);
    assert!(err.contains("Invalid runtime specified: 'nope'"), "{err}");
    assert!(
        err.contains("Runtime 'nope' not found in configuration. Available runtimes: dev"),
        "{err}"
    );
    assert!(
        calls_with(&calls_of(&engine), DNF_INSTALL).is_empty(),
        "no dnf install may run for an unknown runtime"
    );
    assert!(!proj.path().join("avocado.lock").exists());
}

#[test]
fn install_of_a_named_runtime_without_any_runtimes_section_is_refused() {
    let engine = engine_with(vec![]);
    let proj = project(&format!(
        "default_target: {TARGET}
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
"
    ));

    let named = avocado(
        &engine,
        proj.path(),
        &["--no-stamps", "runtime", "install", "dev"],
    );
    assert_eq!(named.status.code(), Some(1), "stdout: {}", stdout(&named));
    assert!(
        stderr(&named).contains(
            "Runtime 'dev' not found in configuration. No runtimes are defined in the configuration."
        ),
        "{}",
        stderr(&named)
    );

    let all = avocado(&engine, proj.path(), &["--no-stamps", "runtime", "install"]);
    assert_eq!(all.status.code(), Some(0), "stderr: {}", stderr(&all));
    assert!(
        both(&all).contains("No runtimes found in configuration."),
        "{}",
        both(&all)
    );
}

#[test]
fn a_runtime_section_with_no_entries_installs_nothing() {
    let engine = engine_with(vec![]);
    let proj = project(&format!(
        "default_target: {TARGET}
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
runtimes: {{}}
"
    ));

    let out = avocado(&engine, proj.path(), &["--no-stamps", "runtime", "install"]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        both(&out).contains("No runtimes to install dependencies for."),
        "{}",
        both(&out)
    );
}

#[test]
fn a_failing_dnf_install_fails_the_command_naming_the_runtime() {
    let engine = engine_with(vec![fail_on(DNF_INSTALL)]);
    let proj = project(&two_packages());

    let out = avocado(
        &engine,
        proj.path(),
        &["--no-stamps", "runtime", "install", "dev"],
    );

    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    let all = both(&out);
    assert!(
        all.contains("Failed to install packages for runtime 'dev'"),
        "{all}"
    );
    assert!(
        all.contains("Failed to install dependencies for runtime 'dev'"),
        "{all}"
    );
    assert!(
        !all.contains("Successfully installed dependencies"),
        "a failed install must not report success: {all}"
    );
    assert!(
        !proj.path().join("avocado.lock").exists(),
        "no lock is written when dnf failed"
    );
}

#[test]
fn a_missing_rpm_database_is_seeded_from_the_rootfs_before_dnf_runs() {
    let engine = engine_with(vec![Rule {
        exit: 1,
        stdout: "",
        needle: "[ -d $AVOCADO_PREFIX/runtimes/dev/var/lib/rpm ]",
    }]);
    let proj = project(&two_packages());

    let out = avocado(
        &engine,
        proj.path(),
        &["--no-stamps", "runtime", "install", "dev"],
    );

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        stdout(&out).contains("Created installroot for runtime 'dev'."),
        "{}",
        stdout(&out)
    );
    let seeds = calls_with(
        &calls_of(&engine),
        "cp -rf $AVOCADO_PREFIX/rootfs/var/lib/rpm $AVOCADO_PREFIX/runtimes/dev/var/lib",
    );
    assert_eq!(seeds.len(), 1, "the rpm database is copied once: {seeds:?}");
}

#[test]
fn a_seeded_rpm_database_is_not_seeded_again() {
    let engine = engine_with(vec![]);
    let proj = project(&two_packages());

    let out = avocado(
        &engine,
        proj.path(),
        &["--no-stamps", "runtime", "install", "dev"],
    );

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        calls_with(
            &calls_of(&engine),
            "cp -rf $AVOCADO_PREFIX/rootfs/var/lib/rpm"
        )
        .is_empty(),
        "an installroot with its database must not be re-seeded"
    );
    assert!(
        !stdout(&out).contains("Created installroot"),
        "{}",
        stdout(&out)
    );
}

#[test]
fn a_failing_rpm_database_seed_fails_the_install_before_dnf() {
    let engine = engine_with(vec![
        fail_on("cp -rf $AVOCADO_PREFIX/rootfs/var/lib/rpm"),
        fail_on("[ -d $AVOCADO_PREFIX/runtimes/dev/var/lib/rpm ]"),
    ]);
    let proj = project(&two_packages());

    let out = avocado(
        &engine,
        proj.path(),
        &["--no-stamps", "runtime", "install", "dev"],
    );

    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    let all = both(&out);
    assert!(
        all.contains("Failed to create installroot for runtime 'dev'."),
        "{all}"
    );
    assert!(
        all.contains("Failed to install dependencies for runtime 'dev'"),
        "{all}"
    );
    assert!(
        install_calls(&calls_of(&engine)).is_empty(),
        "dnf must not run against an installroot that could not be created"
    );
}

fn install_calls(calls: &[Call]) -> Vec<String> {
    calls_with(calls, DNF_INSTALL)
        .into_iter()
        .filter(|t| t.contains("    install \\"))
        .collect()
}

#[test]
fn removing_a_package_from_the_config_cleans_the_installroot_but_keeps_extension_sysroots() {
    let engine = engine_with(vec![]);
    let proj = project(&two_packages());
    let first = avocado(
        &engine,
        proj.path(),
        &["--no-stamps", "runtime", "install", "dev"],
    );
    assert_eq!(first.status.code(), Some(0), "stderr: {}", stderr(&first));

    // pkg-b leaves the config; the lock still holds it, and the installed
    // package query no longer reports it.
    let engine = engine_replying(vec![], "kernel-6.12\npkg-a 1.0-r0.x86_64\n");
    fs::write(
        proj.path().join("avocado.yaml"),
        config("    packages:\n      pkg-a: '*'\n"),
    )
    .unwrap();
    let second = avocado(
        &engine,
        proj.path(),
        &["--no-stamps", "runtime", "install", "dev"],
    );

    assert_eq!(second.status.code(), Some(0), "stderr: {}", stderr(&second));
    assert!(
        stdout(&second).contains(
            "Packages removed from runtime 'dev': pkg-b. Cleaning installroot for fresh install."
        ),
        "{}",
        stdout(&second)
    );
    let clean = calls_with(
        &calls_of(&engine),
        "find \"$AVOCADO_PREFIX/runtimes/dev\" -mindepth 1 -maxdepth 1 ! -name extensions -exec rm -rf {} +",
    );
    assert_eq!(clean.len(), 1, "the installroot is emptied once: {clean:?}");
    let lock = fs::read_to_string(proj.path().join("avocado.lock")).unwrap();
    assert!(
        !lock.contains("pkg-b"),
        "the removed package leaves the lock: {lock}"
    );
}

#[test]
fn a_failed_installroot_clean_aborts_before_dnf() {
    let engine = engine_with(vec![]);
    let proj = project(&two_packages());
    let first = avocado(
        &engine,
        proj.path(),
        &["--no-stamps", "runtime", "install", "dev"],
    );
    assert_eq!(first.status.code(), Some(0), "stderr: {}", stderr(&first));
    fs::write(
        proj.path().join("avocado.yaml"),
        config("    packages:\n      pkg-a: '*'\n"),
    )
    .unwrap();
    // A second engine: the failing rule has to come ahead of the default replies.
    let engine2 = engine_with(vec![fail_on("! -name extensions -exec rm -rf")]);

    let out = avocado(
        &engine2,
        proj.path(),
        &["--no-stamps", "runtime", "install", "dev"],
    );

    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    let all = both(&out);
    assert!(
        all.contains("Failed to clean installroot for runtime 'dev' before reinstall."),
        "{all}"
    );
    assert!(
        install_calls(&calls_of(&engine2)).is_empty(),
        "dnf must not run on a dirty installroot"
    );
}

#[test]
fn the_runtime_kernel_package_joins_the_install_line() {
    let engine = engine_with(vec![]);
    let proj = project(&config(
        "    kernel:\n      package: kernel-image\n      version: '6.12'\n    packages:\n      pkg-a: '*'\n",
    ));

    let out = avocado(
        &engine,
        proj.path(),
        &["--no-stamps", "runtime", "install", "dev"],
    );

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        stdout(&out)
            .contains("Adding kernel package 'kernel-image' (version: 6.12) for runtime 'dev'"),
        "{}",
        stdout(&out)
    );
    let script = install_script(&calls_of(&engine));
    assert!(script.contains("kernel-image-6.12"), "{script}");
    assert!(
        script.contains("--exclude=kernel-image"),
        "an explicit kernel version is held out of the sync: {script}"
    );
}

#[test]
fn sdk_compile_entries_and_mapping_versions_are_handled_apart_from_plain_packages() {
    let engine = engine_with(vec![]);
    let proj = project(&config(
        "    packages:
      pkg-a:
        version: '1.0-r0.x86_64'
      app-built:
        compile: build-app
        install: install-app.sh
",
    ));

    let out = avocado(
        &engine,
        proj.path(),
        &["--no-stamps", "runtime", "install", "dev"],
    );

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        stdout(&out).contains("Installing 1 package(s) for runtime 'dev'"),
        "an sdk-compile entry is not a dnf package: {}",
        stdout(&out)
    );
    let script = install_script(&calls_of(&engine));
    assert!(script.contains("pkg-a-1.0-r0.x86_64"), "{script}");
    assert!(!script.contains("app-built"), "{script}");
}

#[test]
fn a_runtime_with_only_sdk_compile_entries_installs_no_packages() {
    let engine = engine_with(vec![]);
    let proj = project(&config(
        "    packages:
      app-built:
        compile: build-app
        install: install-app.sh
",
    ));

    let out = avocado(
        &engine,
        proj.path(),
        &["--no-stamps", "runtime", "install", "dev"],
    );

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        stdout(&out).contains("No packages to install for runtime 'dev'"),
        "{}",
        stdout(&out)
    );
    assert!(install_calls(&calls_of(&engine)).is_empty());
}

#[test]
fn a_runtime_without_a_packages_key_reports_no_dependencies() {
    let engine = engine_with(vec![]);
    let proj = project(&config(""));

    let out = avocado(
        &engine,
        proj.path(),
        &["--no-stamps", "runtime", "install", "dev"],
    );

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        stdout(&out).contains("No dependencies configured for runtime 'dev'"),
        "{}",
        stdout(&out)
    );
    assert!(install_calls(&calls_of(&engine)).is_empty());
}

#[test]
fn dnf_args_reach_the_install_line() {
    let engine = engine_with(vec![]);
    let proj = project(&two_packages());

    let out = avocado(
        &engine,
        proj.path(),
        &[
            "--no-stamps",
            "runtime",
            "install",
            "dev",
            "--dnf-arg=--setopt=install_weak_deps=False",
        ],
    );

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let script = install_script(&calls_of(&engine));
    assert!(
        script.contains("--setopt=install_weak_deps=False"),
        "{script}"
    );
}

#[test]
fn a_successful_install_writes_the_runtime_install_stamp_unless_no_stamps_is_given() {
    let engine = engine_with(vec![]);
    let proj = project(&two_packages());

    let out = avocado(&engine, proj.path(), &["runtime", "install", "dev", "-v"]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        stdout(&out).contains("Wrote install stamp for runtime 'dev'."),
        "{}",
        stdout(&out)
    );
    assert!(
        !calls_with(&calls_of(&engine), "runtime/dev/install.stamp").is_empty(),
        "the stamp script ran in the container"
    );

    let engine2 = engine_with(vec![]);
    let proj2 = project(&two_packages());
    let out2 = avocado(
        &engine2,
        proj2.path(),
        &["--no-stamps", "runtime", "install", "dev"],
    );
    assert_eq!(out2.status.code(), Some(0), "stderr: {}", stderr(&out2));
    assert!(
        calls_with(&calls_of(&engine2), "runtime/dev/install.stamp").is_empty(),
        "--no-stamps writes no stamp"
    );
}

#[test]
fn a_missing_sdk_image_fails_the_install_naming_the_setting() {
    let engine = engine_with(vec![]);
    let proj = project(&format!(
        "default_target: {TARGET}
runtimes:
  dev:
    target: {TARGET}
"
    ));

    let out = avocado(
        &engine,
        proj.path(),
        &["--no-stamps", "runtime", "install", "dev"],
    );

    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    assert!(
        stderr(&out).contains("No SDK container image specified in configuration"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn a_verbose_install_with_an_existing_lock_says_it_pins_versions() {
    let engine = engine_with(vec![]);
    let proj = project(&two_packages());
    let first = avocado(
        &engine,
        proj.path(),
        &["--no-stamps", "runtime", "install", "dev"],
    );
    assert_eq!(first.status.code(), Some(0), "stderr: {}", stderr(&first));

    let out = avocado(
        &engine,
        proj.path(),
        &["--no-stamps", "runtime", "install", "dev", "-v"],
    );

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let so = stdout(&out);
    assert!(
        so.contains("Using existing lock file for version pinning."),
        "{so}"
    );
    assert!(
        so.contains("Updated lock file with runtime 'dev' package versions."),
        "{so}"
    );
}

// ---------------------------------------------------------------------------
// runtime dnf
// ---------------------------------------------------------------------------

#[test]
fn runtime_dnf_runs_the_given_dnf_command_against_the_runtime_installroot() {
    let engine = engine_with(vec![]);
    let proj = project(&two_packages());

    let out = avocado(
        &engine,
        proj.path(),
        &["runtime", "dnf", "-r", "dev", "search", "vim editor"],
    );

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        stdout(&out).contains("DNF command completed successfully."),
        "{}",
        stdout(&out)
    );
    let scripts = calls_with(&calls_of(&engine), "    'search' 'vim editor'\n");
    assert_eq!(scripts.len(), 1, "one dnf run expected: {scripts:?}");
    assert!(scripts[0].contains(DNF_INSTALL), "{}", scripts[0]);
    assert!(
        scripts[0].contains("--disablerepo=${AVOCADO_TARGET}-target-ext"),
        "{}",
        scripts[0]
    );
}

#[test]
fn runtime_dnf_passes_dnf_args_and_the_verbose_command_text() {
    let engine = engine_with(vec![]);
    let proj = project(&two_packages());

    let out = avocado(
        &engine,
        proj.path(),
        &[
            "runtime",
            "dnf",
            "-r",
            "dev",
            "-v",
            "--dnf-arg=--setopt=keepcache=1",
            "list",
        ],
    );

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        stdout(&out).contains("Running DNF command: "),
        "{}",
        stdout(&out)
    );
    let scripts = calls_with(&calls_of(&engine), "    'list'\n");
    assert!(
        scripts.iter().any(|s| s.contains("--setopt=keepcache=1")),
        "{scripts:?}"
    );
}

#[test]
fn runtime_dnf_creates_a_missing_runtime_directory_first() {
    let engine = engine_with(vec![Rule {
        exit: 1,
        stdout: "",
        needle: "test -d $AVOCADO_PREFIX/runtimes/dev",
    }]);
    let proj = project(&two_packages());

    let out = avocado(
        &engine,
        proj.path(),
        &["runtime", "dnf", "-r", "dev", "-v", "list"],
    );

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        stdout(&out).contains("Created runtime directory for 'dev'."),
        "{}",
        stdout(&out)
    );
    let seeds = calls_with(
        &calls_of(&engine),
        "mkdir -p $AVOCADO_PREFIX/runtimes/dev/var/lib && cp -rf $AVOCADO_PREFIX/rootfs/var/lib/rpm $AVOCADO_PREFIX/runtimes/dev/var/lib",
    );
    assert_eq!(seeds.len(), 1, "{seeds:?}");
}

#[test]
fn runtime_dnf_stops_when_the_runtime_directory_cannot_be_created() {
    let engine = engine_with(vec![
        fail_on("mkdir -p $AVOCADO_PREFIX/runtimes/dev/var/lib"),
        fail_on("test -d $AVOCADO_PREFIX/runtimes/dev"),
    ]);
    let proj = project(&two_packages());

    let out = avocado(
        &engine,
        proj.path(),
        &["runtime", "dnf", "-r", "dev", "list"],
    );

    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    let all = both(&out);
    assert!(
        all.contains("Failed to set up runtime directory for 'dev'."),
        "{all}"
    );
    assert!(all.contains("Failed to create runtime directory"), "{all}");
    assert!(
        calls_with(&calls_of(&engine), "    'list'\n").is_empty(),
        "the dnf command must not run"
    );
}

#[test]
fn a_failing_runtime_dnf_command_exits_nonzero() {
    let engine = engine_with(vec![fail_on("'remove' 'x'")]);
    let proj = project(&two_packages());

    let out = avocado(
        &engine,
        proj.path(),
        &["runtime", "dnf", "-r", "dev", "remove", "x"],
    );

    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    let all = both(&out);
    assert!(all.contains("DNF command failed."), "{all}");
    assert!(
        !all.contains("DNF command completed successfully."),
        "{all}"
    );
}

#[test]
fn runtime_dnf_on_an_unknown_runtime_is_refused_before_any_container_work() {
    let engine = engine_with(vec![]);
    let proj = project(&two_packages());

    let out = avocado(
        &engine,
        proj.path(),
        &["runtime", "dnf", "-r", "nope", "list"],
    );

    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    let err = stderr(&out);
    assert!(err.contains("Invalid runtime specified: 'nope'"), "{err}");
    assert!(
        err.contains("Runtime 'nope' not found in configuration. Available runtimes: dev"),
        "{err}"
    );
    assert!(calls_with(&calls_of(&engine), "    'list'\n").is_empty());
}

#[test]
fn runtime_dnf_without_any_runtimes_section_is_refused() {
    let engine = engine_with(vec![]);
    let proj = project(&format!(
        "default_target: {TARGET}
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
"
    ));

    let out = avocado(
        &engine,
        proj.path(),
        &["runtime", "dnf", "-r", "dev", "list"],
    );

    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    assert!(
        stderr(&out).contains(
            "Runtime 'dev' not found in configuration. No runtimes are defined in the configuration."
        ),
        "{}",
        stderr(&out)
    );
}

#[test]
fn runtime_dnf_without_an_sdk_image_fails_naming_the_setting() {
    let engine = engine_with(vec![]);
    let proj = project(&format!(
        "default_target: {TARGET}
runtimes:
  dev:
    target: {TARGET}
"
    ));

    let out = avocado(
        &engine,
        proj.path(),
        &["runtime", "dnf", "-r", "dev", "list"],
    );

    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    assert!(
        stderr(&out).contains("No container image specified in config under 'sdk.image'."),
        "{}",
        stderr(&out)
    );
}

// ---------------------------------------------------------------------------
// runtime clean
// ---------------------------------------------------------------------------

#[test]
fn runtime_clean_removes_the_runtime_directory_and_its_stamps() {
    let engine = engine_with(vec![]);
    let proj = project(&two_packages());

    let out = avocado(&engine, proj.path(), &["runtime", "clean", "dev"]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let so = stdout(&out);
    assert!(so.contains("Cleaning runtime 'dev'..."), "{so}");
    assert!(so.contains("Successfully cleaned runtime 'dev'."), "{so}");
    let scripts = calls_with(
        &calls_of(&engine),
        "rm -rf \"$AVOCADO_PREFIX/runtimes/dev\"",
    );
    assert_eq!(scripts.len(), 1, "{scripts:?}");
    for line in [
        "rm -rf \"$AVOCADO_PREFIX/.stamps/runtime/dev\"",
        "rm -rf \"$AVOCADO_PREFIX/.stamps/rootfs/dev\" \"$AVOCADO_PREFIX/.stamps/initramfs/dev\"",
    ] {
        assert!(scripts[0].contains(line), "missing {line}: {}", scripts[0]);
    }
}

#[test]
fn runtime_clean_verbose_prints_the_command_it_runs() {
    let engine = engine_with(vec![]);
    let proj = project(&two_packages());

    let out = avocado(&engine, proj.path(), &["runtime", "clean", "dev", "-v"]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        stdout(&out).contains("Running command: "),
        "{}",
        stdout(&out)
    );
}

#[test]
fn a_failing_runtime_clean_exits_nonzero_and_does_not_claim_success() {
    let engine = engine_with(vec![fail_on("rm -rf \"$AVOCADO_PREFIX/runtimes/dev\"")]);
    let proj = project(&two_packages());

    let out = avocado(&engine, proj.path(), &["runtime", "clean", "dev"]);

    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    let all = both(&out);
    assert!(all.contains("Failed to clean runtime 'dev'."), "{all}");
    assert!(all.contains("Clean command failed"), "{all}");
    assert!(!all.contains("Successfully cleaned runtime"), "{all}");
}

#[test]
fn runtime_clean_on_an_unknown_runtime_is_refused_before_any_clean_script() {
    let engine = engine_with(vec![]);
    let proj = project(&two_packages());

    let out = avocado(&engine, proj.path(), &["runtime", "clean", "nope"]);

    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    assert!(
        stderr(&out).contains(
            "Runtime 'nope' (from CLI argument (--runtime)) is not defined. Available: dev"
        ),
        "{}",
        stderr(&out)
    );
    assert!(calls_with(&calls_of(&engine), "rm -rf").is_empty());
}

#[test]
fn runtime_clean_without_any_runtimes_section_is_refused() {
    let engine = engine_with(vec![]);
    let proj = project(&format!(
        "default_target: {TARGET}
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
"
    ));

    let out = avocado(&engine, proj.path(), &["runtime", "clean", "dev"]);

    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    assert!(
        stderr(&out).contains(
            "Runtime 'dev' (from CLI argument (--runtime)) is not defined; no `runtimes:` block in avocado.yaml"
        ),
        "{}",
        stderr(&out)
    );
}

#[test]
fn runtime_clean_without_an_sdk_image_fails_naming_the_setting() {
    let engine = engine_with(vec![]);
    let proj = project(&format!(
        "default_target: {TARGET}
runtimes:
  dev:
    target: {TARGET}
"
    ));

    let out = avocado(&engine, proj.path(), &["runtime", "clean", "dev"]);

    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    assert!(
        stderr(&out).contains("No container image specified in config under 'sdk.image'."),
        "{}",
        stderr(&out)
    );
}
