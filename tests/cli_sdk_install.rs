//! `avocado sdk install` and `avocado install` driven through the built binary
//! against the recording fake `docker` in tests/support.
//!
//! Each test writes a project, lets the fake engine answer the container calls
//! (a rule needle picks one script among the many `run` calls) and asserts on
//! what the CLI printed, the scripts it asked the container to run, the files
//! it wrote and its exit status.
//!
//! `--offline` plus a loopback `AVOCADO_REPO_URL` keeps the snapshot and feed
//! preflight off the network.

#[path = "common/fake_engine.rs"]
mod fake_engine;

use fake_engine::{Call, FakeEngine};
use serde_json::{json, Value};
use std::path::Path;
use std::process::Output;

const TARGET: &str = "x86_64-unknown-linux-gnu";

/// What a container run prints by default: a kernel package for the kernel
/// choice and `NAME VERSION` rows for the installed-package queries.
const RUN_OUT: &str = "kernel-6.12\navocado-sdk-toolchain 1.0-r0.x86_64\nseam-probe-pkg 2.0-r0.x86_64\navocado-sdk-bootstrap 3.0-r0.x86_64\ngcc 4.0-r0.x86_64\navocado-sdk-target-sysroot 5.0-r0.x86_64\n";

/// Needles that pick one container script.
const INIT: &str = "Initializing Avocado SDK.";
const SDK_TARGET: &str = "avocado-sdk-x86_64-unknown-linux-gnu";
const BOOTSTRAP: &str = "avocado-sdk-bootstrap";
const CHECK_UPDATE: &str = "check-update";
const KERNEL_QUERY: &str = "repoquery --whatprovides";
const TARGET_DEV: &str = "install avocado-sdk-target-sysroot";
const ROOTFS_INSTALL: &str = "installroot $AVOCADO_PREFIX/rootfs install";
const INITRAMFS_INSTALL: &str = "installroot $AVOCADO_PREFIX/initramfs install";

/// A project file. `sdk_extra` is indented under `sdk:`, `runtime_body` under
/// `runtimes.default`, `top` sits at the top level.
fn project(sdk_extra: &str, runtime_body: &str, top: &str) -> String {
    format!(
        "default_target: {TARGET}
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
  packages:
    avocado-sdk-toolchain: '*'
    seam-probe-pkg: '*'
{sdk_extra}runtimes:
  default:
    target: {TARGET}
{runtime_body}{top}"
    )
}

fn plain() -> String {
    project("", "", "extensions: {}\n")
}

/// One `app-compile` section, referenced by the default runtime.
fn with_compile() -> String {
    project(
        "  compile:\n    app-compile:\n      compile: compile.sh\n      packages:\n        gcc: '*'\n",
        "    packages:\n      rt-app:\n        compile: app-compile\n",
        "extensions: {}\n",
    )
}

/// One scripted reply: `run` calls whose arguments or stdin contain `needle`.
struct Reply {
    exit: i32,
    stdout: String,
    stderr: &'static str,
    needle: &'static str,
}

fn reply(needle: &'static str, exit: i32, stdout: &str, stderr: &'static str) -> Reply {
    Reply {
        exit,
        stdout: stdout.to_string(),
        stderr,
        needle,
    }
}

fn fail(needle: &'static str, stderr: &'static str) -> Reply {
    reply(needle, 3, "", stderr)
}

struct Run {
    out: Output,
    calls: Vec<Call>,
    project: tempfile::TempDir,
}

impl Run {
    fn code(&self) -> Option<i32> {
        self.out.status.code()
    }
    fn stdout(&self) -> String {
        String::from_utf8_lossy(&self.out.stdout).into_owned()
    }
    fn stderr(&self) -> String {
        String::from_utf8_lossy(&self.out.stderr).into_owned()
    }
    fn text(&self) -> String {
        format!("{}\n{}", self.stdout(), self.stderr())
    }
    /// Arguments and stdin of every `run` call, in call order.
    fn scripts(&self) -> Vec<String> {
        self.calls
            .iter()
            .filter(|c| c.argv.first().map(String::as_str) == Some("run"))
            .map(|c| format!("{}\n{}", c.argv.join("\n"), c.stdin_text()))
            .collect()
    }
    /// Index among `run` calls of the first one containing `needle`.
    fn position(&self, needle: &str) -> Option<usize> {
        self.scripts().iter().position(|s| s.contains(needle))
    }
    fn at(&self, needle: &str) -> usize {
        self.position(needle)
            .unwrap_or_else(|| panic!("no container run contained `{needle}`\n{}", self.text()))
    }
    fn script(&self, needle: &str) -> String {
        self.scripts()[self.at(needle)].clone()
    }
    /// Index and text of the sdk.packages install: the one dnf run that hides
    /// the target extension repo against the combined repo conf.
    fn sdk_packages_call(&self) -> (usize, String) {
        self.scripts()
            .into_iter()
            .enumerate()
            .find(|(_, s)| {
                s.contains("--disablerepo=${AVOCADO_TARGET}-target-ext")
                    && s.contains("$DNF_SDK_COMBINED_REPO_CONF")
            })
            .unwrap_or_else(|| panic!("no sdk package install ran\n{}", self.text()))
    }
    fn ran(&self, needle: &str) -> bool {
        self.position(needle).is_some()
    }
    fn lock(&self) -> Value {
        let text = std::fs::read_to_string(self.project.path().join("avocado.lock"))
            .unwrap_or_else(|_| panic!("no avocado.lock written\n{}", self.text()));
        serde_json::from_str(&text).expect("avocado.lock is JSON")
    }
    fn has_lock(&self) -> bool {
        self.project.path().join("avocado.lock").exists()
    }
    /// Packages named by every dnf `install \` line pair in any script.
    fn installs(&self) -> Vec<Vec<String>> {
        let mut found = Vec::new();
        for s in self.scripts() {
            let lines: Vec<&str> = s.lines().collect();
            for w in lines.windows(2) {
                if w[0].trim() == "install \\" {
                    let mut pkgs: Vec<String> =
                        w[1].split_whitespace().map(str::to_string).collect();
                    pkgs.sort();
                    found.push(pkgs);
                }
            }
        }
        found
    }
}

/// Run `avocado --offline <args>` in a project holding `yaml`. `setup` may add
/// files (a lock, sources) before the run; `replies` are tried in order, then
/// every other `run` prints [`RUN_OUT`].
fn run_cli(args: &[&str], yaml: &str, setup: impl FnOnce(&Path), replies: &[Reply]) -> Run {
    let engine = FakeEngine::new();
    let dir = engine.state_dir();
    let mut rules = String::new();
    for (i, r) in replies.iter().enumerate() {
        let out = format!("reply{i}.out");
        let err = format!("reply{i}.err");
        std::fs::write(dir.join(&out), &r.stdout).unwrap();
        std::fs::write(dir.join(&err), r.stderr).unwrap();
        rules += &format!("run\t{}\t{out}\t{err}\t{}\n", r.exit, r.needle);
    }
    std::fs::write(dir.join("default.out"), RUN_OUT).unwrap();
    rules += "run\t0\tdefault.out\n";
    std::fs::write(dir.join("rules"), rules).unwrap();

    let project = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("avocado.yaml"), yaml).unwrap();
    setup(project.path());

    let mut argv = vec!["--offline"];
    argv.extend_from_slice(args);
    let out = engine
        .command(env!("CARGO_BIN_EXE_avocado"), &argv)
        .env("AVOCADO_REPO_URL", "http://127.0.0.1:9")
        .current_dir(project.path())
        .output()
        .expect("run avocado");
    let calls = calls_after(&engine);
    Run {
        out,
        calls,
        project,
    }
}

/// `FakeEngine::calls` panics when it reads a call directory that is half
/// written; the binary has exited by now, but retry for a slow filesystem.
fn calls_after(engine: &FakeEngine) -> Vec<Call> {
    for _ in 0..20 {
        if let Ok(calls) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| engine.calls()))
        {
            return calls;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    engine.calls()
}

fn sdk_install(yaml: &str) -> Run {
    run_cli(&["sdk", "install"], yaml, |_| {}, &[])
}

fn host_arch() -> &'static str {
    std::env::consts::ARCH
}

/// Seed `avocado.lock` with the per-target section `section`.
fn seed_lock(project: &Path, section: Value) {
    let lock = json!({
        "version": 8,
        "distro_release": "0.1.0",
        "targets": { TARGET: section },
    });
    std::fs::write(
        project.join("avocado.lock"),
        serde_json::to_string_pretty(&lock).unwrap(),
    )
    .unwrap();
}

fn target_lock(run: &Run) -> Value {
    run.lock()["targets"][TARGET].clone()
}

// ---------------------------------------------------------------------------
// The default flow
// ---------------------------------------------------------------------------

#[test]
fn sdk_install_runs_every_phase_in_order_and_reports_each_success() {
    let run = sdk_install(&plain());
    assert_eq!(run.code(), Some(0), "{}", run.text());

    let out = run.stdout();
    let mut at = 0;
    for msg in [
        "Using target: x86_64-unknown-linux-gnu (from config file (default_target))",
        "Installing SDK dependencies.",
        "Initializing SDK environment.",
        "Initialized SDK environment.",
        "Installing SDK for target 'x86_64-unknown-linux-gnu'.",
        "Installed SDK for target 'x86_64-unknown-linux-gnu'.",
        "Installing SDK bootstrap.",
        "Installed SDK bootstrap.",
        "Installed SDK dependencies.",
    ] {
        let found = out[at..]
            .find(msg)
            .unwrap_or_else(|| panic!("`{msg}` missing or out of order after byte {at}:\n{out}"));
        at += found + msg.len();
    }

    // The bootstrap phase is strictly sequential, and runs before the
    // parallel package installs.
    let order = [
        run.at(INIT),
        run.at(SDK_TARGET),
        run.at(CHECK_UPDATE),
        run.at(BOOTSTRAP),
        run.at(KERNEL_QUERY),
        run.sdk_packages_call().0,
    ];
    assert!(
        order.windows(2).all(|w| w[0] < w[1]),
        "phase order, by container call index: {order:?}"
    );
}

#[test]
fn sdk_install_installs_the_configured_sdk_packages_non_interactively() {
    let run = sdk_install(&plain());
    assert_eq!(run.code(), Some(0), "{}", run.text());

    let mut want = vec![
        "avocado-sdk-toolchain".to_string(),
        "seam-probe-pkg".to_string(),
    ];
    want.sort();
    let sets = run.installs();
    assert_eq!(
        sets.iter().filter(|p| **p == want).count(),
        1,
        "one install of exactly the configured sdk.packages; installs: {sets:?}"
    );
    let script = run.sdk_packages_call().1;
    assert!(
        script.contains("    --disablerepo=${AVOCADO_TARGET}-target-ext \\\n"),
        "the SDK package install hides the target extension repo:\n{script}"
    );
    assert!(
        script.contains("    -y \\\n    install \\\n"),
        "the install never prompts:\n{script}"
    );
    assert!(
        sets.contains(&vec![format!("avocado-sdk-{TARGET}")]),
        "the SDK target package is installed by itself; installs: {sets:?}"
    );
    assert!(
        sets.contains(&vec!["avocado-sdk-bootstrap".to_string()]),
        "the bootstrap package is installed by itself; installs: {sets:?}"
    );
}

#[test]
fn sdk_install_records_installed_versions_in_the_lock() {
    let run = sdk_install(&plain());
    assert_eq!(run.code(), Some(0), "{}", run.text());

    let sdk = &target_lock(&run)["sdk"][host_arch()];
    assert_eq!(sdk["seam-probe-pkg"], "2.0-r0.x86_64", "{sdk}");
    assert_eq!(sdk["avocado-sdk-toolchain"], "1.0-r0.x86_64", "{sdk}");
    assert_eq!(sdk["avocado-sdk-bootstrap"], "3.0-r0.x86_64", "{sdk}");
    assert_eq!(run.lock()["distro_release"], "0.1.0");
    assert_eq!(
        target_lock(&run)["kernel-versions"]["rootfs"],
        "6.12",
        "the resolved kernel is pinned for the rootfs sysroot"
    );
}

#[test]
fn first_sdk_install_syncs_the_sdk_target_with_the_feed() {
    let run = sdk_install(&plain());
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let script = run.script(SDK_TARGET);
    assert!(
        script.contains("--refresh -y \\\n    distro-sync"),
        "an unpinned SDK sysroot follows the feed:\n{script}"
    );
}

#[test]
fn locked_sdk_installs_pin_every_package_and_skip_the_feed_sync() {
    let run = run_cli(
        &["sdk", "install"],
        &plain(),
        |p| {
            seed_lock(
                p,
                json!({ "sdk": { host_arch(): {
                    "avocado-sdk-toolchain": "1.0-r0.x86_64",
                    "seam-probe-pkg": "2.0-r0.x86_64",
                    format!("avocado-sdk-{TARGET}"): "7.1-r0.x86_64",
                    "avocado-sdk-bootstrap": "3.0-r0.x86_64",
                }}}),
            )
        },
        &[],
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());

    let sets = run.installs();
    let mut want = vec![
        "avocado-sdk-toolchain-1.0-r0.x86_64".to_string(),
        "seam-probe-pkg-2.0-r0.x86_64".to_string(),
    ];
    want.sort();
    assert!(sets.contains(&want), "locked versions installed: {sets:?}");
    assert!(
        sets.contains(&vec![format!("avocado-sdk-{TARGET}-7.1-r0.x86_64")]),
        "the SDK target package is pinned: {sets:?}"
    );
    assert!(
        sets.contains(&vec!["avocado-sdk-bootstrap-3.0-r0.x86_64".to_string()]),
        "the bootstrap package is pinned: {sets:?}"
    );
    assert!(
        !run.script(SDK_TARGET).contains("distro-sync"),
        "a lock with pins decides the versions, not the feed"
    );
}

#[test]
fn an_exact_version_in_the_config_overrides_a_stale_lock_pin() {
    let yaml = plain().replace("seam-probe-pkg: '*'", "seam-probe-pkg: '9.9.9'");
    let run = run_cli(
        &["sdk", "install"],
        &yaml,
        |p| {
            seed_lock(
                p,
                json!({ "sdk": { host_arch(): { "seam-probe-pkg": "2.0-r0.x86_64" }}}),
            )
        },
        &[],
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.stdout().contains(
            "seam-probe-pkg: avocado.yaml pins 9.9.9, avocado.lock has 2.0-r0.x86_64. Using the yaml pin and re-locking."
        ),
        "{}",
        run.stdout()
    );
    assert!(
        run.installs()
            .iter()
            .any(|p| p.contains(&"seam-probe-pkg-9.9.9".to_string())),
        "the yaml pin is what dnf is asked for: {:?}",
        run.installs()
    );
}

#[test]
fn a_sdk_without_packages_reports_no_dependencies() {
    let yaml = plain().replace(
        "  packages:\n    avocado-sdk-toolchain: '*'\n    seam-probe-pkg: '*'\n",
        "",
    );
    let run = sdk_install(&yaml);
    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.stdout().contains("No dependencies configured."),
        "{}",
        run.stdout()
    );
    assert!(
        !run.stdout().contains("Installed SDK dependencies."),
        "nothing was installed, so no install is reported"
    );
    assert!(
        !run.ran("--disablerepo=${AVOCADO_TARGET}-target-ext"),
        "no sdk package install runs without packages"
    );
}

#[test]
fn verbose_install_reports_lock_use_arch_and_each_stamp_write() {
    let run = run_cli(
        &["sdk", "install", "-v"],
        &plain(),
        |p| {
            seed_lock(
                p,
                json!({ "sdk": { host_arch(): { "seam-probe-pkg": "2.0-r0.x86_64" }}}),
            )
        },
        &[],
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let out = run.stdout();
    for msg in [
        format!(
            "Using host architecture '{}' for SDK package tracking.",
            host_arch()
        ),
        "Using existing lock file for version pinning.".to_string(),
        "Configuring SDK environment after bootstrap.".to_string(),
        "Updated lock file with 4 SDK package versions.".to_string(),
        "Wrote compile-deps stamp.".to_string(),
        "Wrote SDK install stamp.".to_string(),
    ] {
        assert!(out.contains(&msg), "missing `{msg}` in:\n{out}");
    }
}

// ---------------------------------------------------------------------------
// Stamps
// ---------------------------------------------------------------------------

#[test]
fn install_writes_the_compile_deps_and_sdk_install_stamps() {
    let run = sdk_install(&plain());
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let arch = host_arch();
    let compile = run.script("compile-deps.stamp' << 'STAMP_EOF'");
    assert!(
        compile.contains(&format!("sdk/{arch}/compile-deps.stamp")),
        "{compile}"
    );
    let sdk = run.script(&format!("sdk/{arch}/install.stamp' << 'STAMP_EOF'"));
    assert!(sdk.contains("\"command\": \"install\""), "{sdk}");
    assert!(
        run.at("compile-deps.stamp' << 'STAMP_EOF'")
            < run.at(&format!("sdk/{arch}/install.stamp' << 'STAMP_EOF'")),
        "the compile-deps stamp is written before the SDK install stamp"
    );
}

#[test]
fn no_stamps_skips_every_stamp_read_and_write() {
    let run = run_cli(&["--no-stamps", "sdk", "install"], &plain(), |_| {}, &[]);
    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        !run.ran("<< 'STAMP_EOF'"),
        "no stamp is written with --no-stamps"
    );
    assert!(
        !run.ran("rootfs/install.stamp:::"),
        "the rootfs/initramfs stamps are not even read"
    );
    assert!(run.stdout().contains("Installed SDK dependencies."));
}

#[test]
fn a_failed_sysroot_install_writes_no_sdk_install_stamp() {
    let run = run_cli(
        &["sdk", "install"],
        &plain(),
        |_| {},
        &[fail(ROOTFS_INSTALL, "rootfs boom\n")],
    );
    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(
        !run.ran(&format!(
            "sdk/{}/install.stamp' << 'STAMP_EOF'",
            host_arch()
        )),
        "the SDK install stamp must not be written after a failure"
    );
    assert!(
        !run.ran("compile-deps.stamp' << 'STAMP_EOF'"),
        "the compile-deps stamp must not be written after a failure"
    );
}

// ---------------------------------------------------------------------------
// Container, dnf and architecture options
// ---------------------------------------------------------------------------

#[test]
fn dnf_args_reach_the_sdk_package_install_and_the_target_sysroot_install() {
    let run = run_cli(
        &["sdk", "install", "--dnf-arg", "--nogpgcheck"],
        &with_compile(),
        |_| {},
        &[],
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let pkgs = run.sdk_packages_call().1;
    assert!(
        pkgs.contains("    '--nogpgcheck'  \\\n    -y \\\n"),
        "dnf args precede -y in the SDK package install:\n{pkgs}"
    );
    let dev = run.script(TARGET_DEV);
    assert!(
        dev.contains("'--nogpgcheck' "),
        "dnf args are part of the target-sysroot install:\n{dev}"
    );
}

#[test]
fn container_args_from_the_cli_and_the_config_reach_every_container_run() {
    let yaml = project(
        "  container_args:\n    - --hostname=cfg-host\n",
        "",
        "extensions: {}\n",
    );
    let run = run_cli(
        &["sdk", "install", "--container-arg", "--shm-size=64m"],
        &yaml,
        |_| {},
        &[],
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let runs: Vec<&Call> = run
        .calls
        .iter()
        .filter(|c| c.argv.first().map(String::as_str) == Some("run"))
        .collect();
    assert!(runs.len() >= 8, "a full install makes many runs");
    for c in &runs {
        for arg in ["--shm-size=64m", "--hostname=cfg-host"] {
            assert!(
                c.argv.iter().any(|a| a == arg),
                "{arg} missing from {:?}",
                &c.argv[..c.argv.len().min(30)]
            );
        }
    }
}

#[test]
fn sdk_arch_aarch64_tracks_packages_per_arch_and_runs_the_container_emulated() {
    let run = run_cli(
        &["--sdk-arch", "aarch64", "sdk", "install", "-v"],
        &plain(),
        |_| {},
        &[],
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.stdout()
            .contains("Using host architecture 'aarch64' for SDK package tracking."),
        "{}",
        run.stdout()
    );
    let sdk = &target_lock(&run)["sdk"];
    assert!(
        sdk["aarch64"]["seam-probe-pkg"] == "2.0-r0.x86_64" && sdk.get("x86_64").is_none(),
        "SDK pins are keyed by the emulated arch only: {sdk}"
    );
    let first = run
        .calls
        .iter()
        .find(|c| c.argv.first().map(String::as_str) == Some("run"))
        .unwrap();
    let platform = first
        .argv
        .iter()
        .position(|a| a == "--platform")
        .map(|i| first.argv[i + 1].clone());
    assert_eq!(platform.as_deref(), Some("linux/arm64"));
}

#[test]
fn an_unsupported_sdk_arch_fails_before_installing_anything() {
    let run = run_cli(
        &["--sdk-arch", "sparc", "sdk", "install"],
        &plain(),
        |_| {},
        &[],
    );
    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(
        run.stderr()
            .contains("Unsupported SDK architecture: 'sparc'"),
        "{}",
        run.stderr()
    );
    assert!(!run.ran("install \\"), "no package install ran");
    assert!(!run.has_lock(), "no lock is written");
}

// ---------------------------------------------------------------------------
// Compile sections and the target sysroot
// ---------------------------------------------------------------------------

#[test]
fn compile_sections_install_the_target_sysroot_and_pin_its_packages() {
    let run = sdk_install(&with_compile());
    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.stdout()
            .contains("Installed target-sysroot with compile dependencies."),
        "{}",
        run.stdout()
    );
    let dev = run.script(TARGET_DEV);
    let install_line = dev
        .lines()
        .find(|l| {
            l.trim_start()
                .starts_with("install avocado-sdk-target-sysroot")
        })
        .expect("the target-sysroot install line");
    assert_eq!(
        install_line.split_whitespace().collect::<Vec<_>>(),
        ["install", "avocado-sdk-target-sysroot", "gcc"],
        "the base package and the section's packages"
    );
    assert!(
        dev.contains("--installroot ${AVOCADO_PREFIX}/sdk/target-sysroot"),
        "{dev}"
    );

    let lock = target_lock(&run);
    assert_eq!(lock["target-sysroot"]["gcc"], "4.0-r0.x86_64", "{lock}");
    assert_eq!(
        lock["target-sysroot"]["avocado-sdk-target-sysroot"],
        "5.0-r0.x86_64"
    );
    assert_eq!(lock["kernel-versions"]["target-sysroot"], "6.12");
}

#[test]
fn a_project_without_compile_sections_installs_no_target_sysroot() {
    let run = sdk_install(&plain());
    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(!run.ran(TARGET_DEV), "no target-sysroot install");
    assert!(
        !run.stdout().contains("Installed target-sysroot"),
        "{}",
        run.stdout()
    );
    assert!(
        target_lock(&run).get("target-sysroot").is_none(),
        "no target-sysroot lock section"
    );
}

#[test]
fn first_target_sysroot_install_wipes_the_sysroot_and_its_compile_stamp() {
    let run = sdk_install(&with_compile());
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let dev = run.script(TARGET_DEV);
    assert!(
        dev.contains("rm -rf \"$AVOCADO_PREFIX/sdk/target-sysroot\" || exit 1\nrm -f \"$AVOCADO_PREFIX\"/.stamps/sdk/*/compile-deps.stamp || exit 1"),
        "a first install starts from an empty sysroot:\n{dev}"
    );
    assert!(
        !run.stdout().contains("kernel pin changed"),
        "a first install has no previous pin to report"
    );
}

fn sysroot_lock(extra: Value) -> Value {
    let mut pkgs = json!({
        "avocado-sdk-target-sysroot": "5.0-r0.x86_64",
        "gcc": "4.0-r0.x86_64",
    });
    for (k, v) in extra.as_object().unwrap() {
        pkgs[k] = v.clone();
    }
    json!({
        "target-sysroot": pkgs,
        "kernel-versions": { "target-sysroot": "6.12" },
    })
}

#[test]
fn an_unchanged_locked_target_sysroot_is_installed_in_place_at_pinned_versions() {
    let run = run_cli(
        &["sdk", "install"],
        &with_compile(),
        |p| seed_lock(p, sysroot_lock(json!({}))),
        &[],
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let dev = run.script("install avocado-sdk-target-sysroot-5.0");
    assert!(
        dev.contains("install avocado-sdk-target-sysroot-5.0-r0.x86_64 gcc-4.0-r0.x86_64"),
        "pinned versions:\n{dev}"
    );
    assert!(
        !dev.contains("rm -rf \"$AVOCADO_PREFIX/sdk/target-sysroot\""),
        "an unchanged sysroot is not wiped:\n{dev}"
    );
    assert!(
        !run.stdout().contains("Cleaning sysroot"),
        "{}",
        run.stdout()
    );
}

#[test]
fn a_dependency_dropped_from_the_config_wipes_the_target_sysroot() {
    let run = run_cli(
        &["sdk", "install"],
        &with_compile(),
        |p| seed_lock(p, sysroot_lock(json!({ "old-lib": "1.0-r0.x86_64" }))),
        &[],
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.stdout().contains(
            "Packages removed from target-sysroot: old-lib. Cleaning sysroot for fresh install."
        ),
        "{}",
        run.stdout()
    );
    let dev = run.script("install avocado-sdk-target-sysroot");
    assert!(
        dev.contains("rm -rf \"$AVOCADO_PREFIX/sdk/target-sysroot\" || exit 1"),
        "{dev}"
    );
    assert!(
        !dev.contains("old-lib"),
        "the dropped package is not reinstalled:\n{dev}"
    );
    assert!(
        target_lock(&run)["target-sysroot"].get("old-lib").is_none(),
        "the dropped package leaves the lock"
    );
}

#[test]
fn a_moved_kernel_pin_wipes_the_target_sysroot_and_names_both_kernels() {
    let yaml = project(
        "  compile:\n    app-compile:\n      compile: compile.sh\n      packages:\n        gcc: '*'\n",
        "    packages:\n      rt-app:\n        compile: app-compile\n",
        "kernel:\n  version: '>= 6.12'\nextensions: {}\n",
    );
    let run = run_cli(
        &["sdk", "install"],
        &yaml,
        |p| {
            seed_lock(
                p,
                json!({
                    "target-sysroot": {
                        "avocado-sdk-target-sysroot": "5.0-r0.x86_64",
                        "gcc": "4.0-r0.x86_64",
                    },
                    "kernel-versions": { "target-sysroot": "6.6" },
                }),
            )
        },
        &[],
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.stdout().contains(
            "target-sysroot: kernel pin changed (6.6 -> 6.12); cleaning sysroot for fresh install"
        ),
        "{}",
        run.stdout()
    );
    let dev = run.script("install avocado-sdk-target-sysroot");
    assert!(
        dev.contains("rm -rf \"$AVOCADO_PREFIX/sdk/target-sysroot\" || exit 1"),
        "{dev}"
    );
    assert_eq!(
        target_lock(&run)["kernel-versions"]["target-sysroot"],
        "6.12",
        "the new kernel replaces the old pin"
    );
}

#[test]
fn off_kernel_excludes_hide_other_kernels_from_the_target_sysroot_install() {
    let run = run_cli(
        &["sdk", "install"],
        &with_compile(),
        |_| {},
        &[reply(KERNEL_QUERY, 0, "kernel-6.12\nkernel-6.6\n", "")],
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert_eq!(
        target_lock(&run)["kernel-versions"]["target-sysroot"],
        "6.12",
        "the highest kernel is picked"
    );
    let dev = run.script(TARGET_DEV);
    for glob in ["kernel-*6.6", "nv-kernel-module-*6.6", "*-6.6"] {
        assert!(
            dev.contains(&format!("--exclude='{glob}'")),
            "{glob} excluded:\n{dev}"
        );
    }
    assert!(
        !dev.contains("6.12'"),
        "the chosen kernel is never excluded:\n{dev}"
    );
}

#[test]
fn device_tree_overlays_provision_the_delivery_hook_without_compile_sections() {
    let yaml = project(
        "",
        "    extensions:\n      - app\n",
        "extensions:\n  app:\n    version: 1.0.0\n    types: [sysext]\n    device_tree_overlays:\n      - name: stock-ov\n",
    );
    let run = sdk_install(&yaml);
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let dev = run.script(TARGET_DEV);
    assert!(
        dev.contains("avocado-dtc-overlay-deliver"),
        "the BSP delivery hook is installed in the target sysroot:\n{dev}"
    );
    assert!(
        !run.installs().iter().any(|p| p
            .iter()
            .any(|n| n.starts_with("nativesdk-avocado-dtc-overlay"))),
        "a stock overlay compiles nothing, so the SDK compile wrapper is not installed: {:?}",
        run.installs()
    );
}

#[test]
fn a_compiled_device_tree_overlay_also_installs_the_sdk_overlay_wrapper() {
    let yaml = project(
        "",
        "    extensions:\n      - app\n",
        "extensions:\n  app:\n    version: 1.0.0\n    types: [sysext]\n    device_tree_overlays:\n      - name: my-ov\n        src: dt/my.dtso\n",
    );
    let run = sdk_install(&yaml);
    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.installs()
            .iter()
            .any(|p| p.contains(&"nativesdk-avocado-dtc-overlay".to_string())),
        "the SDK overlay wrapper is installed with the SDK packages: {:?}",
        run.installs()
    );
    assert!(
        run.script(TARGET_DEV)
            .contains("avocado-dtc-overlay-deliver"),
        "and the delivery hook lands in the target sysroot"
    );
}

// ---------------------------------------------------------------------------
// Extension SDK dependencies
// ---------------------------------------------------------------------------

fn with_extensions() -> String {
    project(
        "",
        "    extensions:\n      - app\n",
        "extensions:\n  app:\n    version: 1.0.0\n    types: [sysext]\n    sdk:\n      packages:\n        app-tool: '1.2.3'\n  unused:\n    version: 1.0.0\n    types: [sysext]\n    sdk:\n      packages:\n        unused-tool: '*'\n",
    )
}

#[test]
fn active_extensions_add_their_sdk_packages_to_the_sdk_install() {
    let run = run_cli(&["sdk", "install", "-v"], &with_extensions(), |_| {}, &[]);
    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.stdout()
            .contains("Adding SDK dependencies from extension 'app'"),
        "{}",
        run.stdout()
    );
    let mut want = vec![
        "app-tool-1.2.3".to_string(),
        "avocado-sdk-toolchain".to_string(),
        "seam-probe-pkg".to_string(),
    ];
    want.sort();
    assert!(
        run.installs().contains(&want),
        "installs: {:?}",
        run.installs()
    );
    assert!(
        !run.ran("unused-tool"),
        "an extension no runtime enables adds nothing"
    );
}

// ---------------------------------------------------------------------------
// Failures
// ---------------------------------------------------------------------------

#[test]
fn a_failed_sdk_init_names_the_step_and_installs_nothing() {
    let run = run_cli(
        &["sdk", "install"],
        &plain(),
        |_| {},
        &[fail(INIT, "init boom\n")],
    );
    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(run.stderr().contains("init boom"), "{}", run.stderr());
    assert!(
        run.stderr()
            .contains("Failed to initialize SDK environment."),
        "{}",
        run.stderr()
    );
    assert!(!run.ran(SDK_TARGET), "no later phase runs");
    assert!(!run.has_lock(), "no lock for a failed install");
}

#[test]
fn a_failed_sdk_target_install_stops_before_the_bootstrap() {
    let run = run_cli(
        &["sdk", "install"],
        &plain(),
        |_| {},
        &[fail(SDK_TARGET, "target boom\n")],
    );
    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(
        run.stderr()
            .contains("Failed to install SDK for target 'x86_64-unknown-linux-gnu'."),
        "{}",
        run.stderr()
    );
    assert!(!run.stdout().contains("Installed SDK for target"));
    assert!(!run.ran(CHECK_UPDATE), "check-update never runs");
    assert!(!run.has_lock());
}

#[test]
fn a_failed_bootstrap_install_stops_before_the_package_phase() {
    let run = run_cli(
        &["sdk", "install"],
        &plain(),
        |_| {},
        &[fail(BOOTSTRAP, "bootstrap boom\n")],
    );
    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(
        run.stderr().contains("Failed to install SDK bootstrap."),
        "{}",
        run.stderr()
    );
    assert!(run.stdout().contains("Installed SDK for target"));
    assert!(!run.stdout().contains("Installed SDK bootstrap."));
    assert!(!run.ran(KERNEL_QUERY), "no kernel resolution runs");
    assert!(!run.has_lock());
}

#[test]
fn a_failing_check_update_does_not_fail_the_install() {
    let run = run_cli(
        &["sdk", "install"],
        &plain(),
        |_| {},
        &[fail(CHECK_UPDATE, "")],
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.stdout().contains("Installed SDK dependencies."),
        "{}",
        run.stdout()
    );
    assert!(run.has_lock());
}

#[test]
fn a_failed_sdk_package_install_fails_the_run_but_keeps_the_sysroot_locks() {
    let run = run_cli(
        &["sdk", "install"],
        &plain(),
        |_| {},
        &[fail(
            "--disablerepo=${AVOCADO_TARGET}-target-ext",
            "pkg boom\n",
        )],
    );
    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(run.stderr().contains("pkg boom"), "{}", run.stderr());
    assert!(
        run.stderr().contains("Failed to install SDK package(s)."),
        "{}",
        run.stderr()
    );
    assert!(!run.stdout().contains("Installed SDK dependencies."));
    // rootfs and initramfs finished on their own, so their pins are kept.
    let lock = target_lock(&run);
    assert_eq!(lock["rootfs"]["seam-probe-pkg"], "2.0-r0.x86_64", "{lock}");
    assert!(
        lock.get("sdk").is_none(),
        "the failed SDK package set is not recorded: {lock}"
    );
    assert!(
        !run.ran("compile-deps.stamp' << 'STAMP_EOF'"),
        "no stamp after a failure"
    );
}

#[test]
fn a_failed_target_sysroot_install_is_reported_and_not_recorded() {
    let run = run_cli(
        &["sdk", "install"],
        &with_compile(),
        |_| {},
        &[fail(TARGET_DEV, "dev boom\n")],
    );
    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(run.stderr().contains("dev boom"), "{}", run.stderr());
    assert!(
        run.stderr()
            .contains("Failed to install target-sysroot with compile dependencies."),
        "{}",
        run.stderr()
    );
    assert!(!run.stdout().contains("Installed target-sysroot"));
    let lock = target_lock(&run);
    assert!(
        lock.get("target-sysroot").is_none(),
        "a failed install records no pins: {lock}"
    );
    assert!(
        lock.get("kernel-versions")
            .and_then(|k| k.get("target-sysroot"))
            .is_none(),
        "and does not move the kernel pin: {lock}"
    );
    assert!(
        !run.ran("compile-deps.stamp' << 'STAMP_EOF'"),
        "the compile-deps stamp is not written over a failed sysroot"
    );
}

#[test]
fn a_failed_rootfs_install_is_reported_while_initramfs_still_lands() {
    let run = run_cli(
        &["sdk", "install"],
        &plain(),
        |_| {},
        &[fail(ROOTFS_INSTALL, "rootfs boom\n")],
    );
    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(run.stderr().contains("rootfs boom"), "{}", run.stderr());
    assert!(
        !run.stdout().contains("Installed rootfs sysroot."),
        "{}",
        run.stdout()
    );
    let lock = target_lock(&run);
    assert_eq!(
        lock["initramfs"]["seam-probe-pkg"], "2.0-r0.x86_64",
        "{lock}"
    );
    assert!(lock.get("rootfs").is_none(), "{lock}");
}

#[test]
fn a_failed_initramfs_install_is_reported_while_rootfs_still_lands() {
    let run = run_cli(
        &["sdk", "install"],
        &plain(),
        |_| {},
        &[fail(INITRAMFS_INSTALL, "initramfs boom\n")],
    );
    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(run.stderr().contains("initramfs boom"), "{}", run.stderr());
    let lock = target_lock(&run);
    assert_eq!(lock["rootfs"]["seam-probe-pkg"], "2.0-r0.x86_64", "{lock}");
    assert!(lock.get("initramfs").is_none(), "{lock}");
}

#[test]
fn a_failed_kernel_query_fails_the_install_before_the_parallel_phase() {
    let run = run_cli(
        &["sdk", "install"],
        &plain(),
        |_| {},
        &[fail(KERNEL_QUERY, "no repo\n")],
    );
    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(!run.ran("--disablerepo=${AVOCADO_TARGET}-target-ext"));
    assert!(!run.has_lock());
}

#[test]
fn a_kernel_spec_no_feed_kernel_satisfies_fails_the_install() {
    let yaml = project("", "", "kernel:\n  version: '9.9.*'\nextensions: {}\n");
    let run = sdk_install(&yaml);
    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(
        run.stderr().contains("9.9."),
        "the error names the unsatisfied spec: {}",
        run.stderr()
    );
    assert!(!run.has_lock());
}

#[test]
fn a_missing_sdk_image_is_a_config_error() {
    let yaml = plain().replace(
        "  image: ghcr.io/avocado-framework/avocado-sdk:latest\n",
        "",
    );
    let run = sdk_install(&yaml);
    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(
        run.stderr()
            .contains("No container image specified in config under 'sdk.image'"),
        "{}",
        run.stderr()
    );
    assert!(run.calls.is_empty(), "no container call was made");
}

#[test]
fn a_missing_config_file_names_the_path() {
    let run = run_cli(
        &["sdk", "install", "-C", "nowhere.yaml"],
        &plain(),
        |_| {},
        &[],
    );
    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(
        run.stderr()
            .contains("Failed to load composed config from nowhere.yaml"),
        "{}",
        run.stderr()
    );
    assert!(run.calls.is_empty());
}

#[test]
fn an_unsupported_target_is_rejected_before_any_container_call() {
    let yaml = format!("supported_targets:\n  - {TARGET}\n{}", plain());
    let run = run_cli(
        &["sdk", "install", "-t", "riscv64-nope"],
        &yaml,
        |_| {},
        &[],
    );
    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(
        run.stderr().contains("riscv64-nope"),
        "the rejected target is named: {}",
        run.stderr()
    );
    assert!(run.calls.is_empty());
}

#[test]
fn a_lock_from_a_newer_cli_stops_the_install_after_the_init_step() {
    let run = run_cli(
        &["sdk", "install"],
        &plain(),
        |p| {
            std::fs::write(
                p.join("avocado.lock"),
                "{\"version\": 99, \"targets\": {}}\n",
            )
            .unwrap()
        },
        &[],
    );
    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(
        run.stderr().contains("Failed to load lock file"),
        "{}",
        run.stderr()
    );
    assert!(!run.ran(SDK_TARGET), "no package install runs");
}

// ---------------------------------------------------------------------------
// Remote extensions
// ---------------------------------------------------------------------------

fn path_sourced_extension_project() -> String {
    project(
        "",
        "    extensions:\n      - app\n",
        "extensions:\n  app:\n    source:\n      type: path\n      path: ./app-src\n",
    )
}

fn write_app_source(project: &Path) {
    std::fs::create_dir_all(project.join("app-src")).unwrap();
    std::fs::write(
        project.join("app-src/avocado.yaml"),
        "extensions:\n  app:\n    version: 1.0.0\n    types: [sysext]\n    sdk:\n      packages:\n        app-tool: '*'\n",
    )
    .unwrap();
}

#[test]
fn an_active_path_extension_is_fetched_and_its_sdk_packages_are_installed() {
    let run = run_cli(
        &["sdk", "install"],
        &path_sourced_extension_project(),
        write_app_source,
        &[],
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let out = run.stdout();
    let fetching = out
        .find("Fetching 1 remote extension(s)...")
        .expect("fetch announced");
    let fetched = out
        .find("Successfully fetched extension 'app'")
        .expect("fetch reported");
    let bootstrap = out.find("Installed SDK bootstrap.").unwrap();
    assert!(
        bootstrap < fetching && fetching < fetched,
        "extensions are fetched after the bootstrap installed the SDK repos:\n{out}"
    );
    assert!(
        run.installs()
            .iter()
            .any(|p| p.contains(&"app-tool".to_string())),
        "the fetched extension's sdk.packages join the install: {:?}",
        run.installs()
    );
}

#[test]
fn an_inactive_path_extension_is_not_fetched() {
    let yaml = project(
        "",
        "",
        "extensions:\n  app:\n    source:\n      type: path\n      path: ./app-src\n",
    );
    let run = run_cli(&["sdk", "install"], &yaml, write_app_source, &[]);
    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        !run.stdout().contains("remote extension"),
        "no runtime enables app, so nothing is fetched: {}",
        run.stdout()
    );
    assert!(!run
        .installs()
        .iter()
        .any(|p| p.contains(&"app-tool".to_string())));
}

#[test]
fn a_path_extension_whose_source_is_missing_fails_the_install() {
    let run = run_cli(
        &["sdk", "install"],
        &path_sourced_extension_project(),
        |_| {},
        &[],
    );
    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(run.stderr().contains("app-src"), "{}", run.stderr());
    assert!(!run.stdout().contains("Installed SDK dependencies."));
    assert!(!run.has_lock(), "no lock after a failed bootstrap phase");
}

fn two_runtimes() -> String {
    format!(
        "default_target: {TARGET}
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
  packages:
    avocado-sdk-toolchain: '*'
  compile:
    a-compile:
      compile: a.sh
      packages:
        lib-a: '*'
    b-compile:
      compile: b.sh
      packages:
        lib-b: '*'
runtimes:
  alpha:
    target: {TARGET}
    packages:
      alpha-app:
        compile: a-compile
  beta:
    target: {TARGET}
    packages:
      beta-app:
        compile: b-compile
extensions: {{}}
"
    )
}

fn two_runtime_lock(extra: Value) -> Value {
    let mut pkgs = json!({
        "avocado-sdk-target-sysroot": "5.0-r0.x86_64",
        "lib-a": "1.0-r0.x86_64",
        "lib-b": "1.0-r0.x86_64",
    });
    for (k, v) in extra.as_object().unwrap() {
        pkgs[k] = v.clone();
    }
    json!({
        "target-sysroot": pkgs,
        "kernel-versions": { "target-sysroot": "6.12" },
    })
}

const WIPE: &str = "rm -rf \"$AVOCADO_PREFIX/sdk/target-sysroot\" || exit 1";

/// The `install` line of the target-sysroot run, as words.
fn target_sysroot_words(run: &Run) -> Vec<String> {
    run.script(TARGET_DEV)
        .lines()
        .find(|l| {
            l.trim_start()
                .starts_with("install avocado-sdk-target-sysroot")
        })
        .expect("the target-sysroot install line")
        .split_whitespace()
        .map(str::to_string)
        .collect()
}

#[test]
fn a_runtime_scoped_install_keeps_the_other_runtimes_sysroot_packages() {
    let run = run_cli(
        &["install", "-r", "alpha"],
        &two_runtimes(),
        |p| seed_lock(p, two_runtime_lock(json!({}))),
        &[],
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert_eq!(
        target_sysroot_words(&run),
        [
            "install",
            "avocado-sdk-target-sysroot-5.0-r0.x86_64",
            "lib-a-1.0-r0.x86_64"
        ],
        "only the scoped runtime's compile section is installed"
    );
    assert!(
        !run.stdout()
            .contains("Packages removed from target-sysroot"),
        "the other runtime's package is not counted as removed: {}",
        run.stdout()
    );
    assert!(
        !run.script(TARGET_DEV).contains(WIPE),
        "so the shared sysroot is not wiped"
    );
    assert_eq!(
        target_lock(&run)["target-sysroot"]["lib-b"],
        "1.0-r0.x86_64",
        "and its pin stays in the lock"
    );
}

#[test]
fn an_unscoped_install_installs_every_runtimes_compile_sections() {
    let run = run_cli(
        &["sdk", "install"],
        &two_runtimes(),
        |p| seed_lock(p, two_runtime_lock(json!({}))),
        &[],
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let mut words = target_sysroot_words(&run);
    words[2..].sort();
    assert_eq!(
        words,
        [
            "install",
            "avocado-sdk-target-sysroot-5.0-r0.x86_64",
            "lib-a-1.0-r0.x86_64",
            "lib-b-1.0-r0.x86_64"
        ]
    );
}

#[test]
fn a_scoped_install_that_wipes_the_sysroot_reinstalls_every_runtimes_packages() {
    let run = run_cli(
        &["install", "-r", "alpha"],
        &two_runtimes(),
        |p| seed_lock(p, two_runtime_lock(json!({ "lib-gone": "1.0-r0.x86_64" }))),
        &[],
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.stdout().contains(
            "Packages removed from target-sysroot: lib-gone. Cleaning sysroot for fresh install."
        ),
        "{}",
        run.stdout()
    );
    let mut words = target_sysroot_words(&run);
    words[1..].sort();
    assert_eq!(
        words,
        [
            "install",
            "avocado-sdk-target-sysroot-5.0-r0.x86_64",
            "lib-a-1.0-r0.x86_64",
            "lib-b-1.0-r0.x86_64"
        ],
        "a wipe drops the other runtime's packages unless they are reinstalled"
    );
    assert!(run.script(TARGET_DEV).contains(WIPE));
}

// ---------------------------------------------------------------------------
// --host-packages-only
// ---------------------------------------------------------------------------

/// `sdk install --host-packages-only`, with the setup and replies of `run_cli`.
fn host_packages_only(yaml: &str, setup: impl FnOnce(&Path), replies: &[Reply]) -> Run {
    run_cli(
        &["sdk", "install", "--host-packages-only"],
        yaml,
        setup,
        replies,
    )
}

/// A lock whose only extension is a dependency that `avocado.yaml` never names.
fn seed_implied_extension(project: &Path) {
    seed_lock(
        project,
        json!({ "extensions": { "dep-ext": { "source": {
            "type": "package",
            "package": "dep-ext",
            "version": "1.0.0-r0",
            "implied": true
        } } } }),
    );
}

#[test]
fn host_packages_only_installs_the_sdk_and_no_target_sysroot() {
    let run = host_packages_only(&with_compile(), |_| {}, &[]);
    assert_eq!(run.code(), Some(0), "{}", run.text());

    let order = [
        run.at(INIT),
        run.at(SDK_TARGET),
        run.at(BOOTSTRAP),
        run.sdk_packages_call().0,
    ];
    assert!(
        order.windows(2).all(|w| w[0] < w[1]),
        "phase order, by container call index: {order:?}"
    );
    for needle in [KERNEL_QUERY, ROOTFS_INSTALL, INITRAMFS_INSTALL, TARGET_DEV] {
        assert!(!run.ran(needle), "`{needle}` ran:\n{}", run.text());
    }
    assert_eq!(
        run.installs(),
        [
            vec![format!("avocado-sdk-{TARGET}")],
            vec!["avocado-sdk-bootstrap".to_string()],
            vec![
                "avocado-sdk-toolchain".to_string(),
                "seam-probe-pkg".to_string()
            ],
        ]
    );
}

#[test]
fn host_packages_only_left_out_installs_every_sysroot() {
    let run = sdk_install(&with_compile());
    assert_eq!(run.code(), Some(0), "{}", run.text());
    run.sdk_packages_call();
    for needle in [
        INIT,
        SDK_TARGET,
        BOOTSTRAP,
        KERNEL_QUERY,
        ROOTFS_INSTALL,
        INITRAMFS_INSTALL,
        TARGET_DEV,
    ] {
        assert!(run.ran(needle), "`{needle}` did not run:\n{}", run.text());
    }
}

#[test]
fn host_packages_only_writes_no_stamp_and_no_lock() {
    let run = host_packages_only(&with_compile(), |_| {}, &[]);
    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(!run.ran("<< 'STAMP_EOF'"), "a stamp was written");
    assert!(!run.has_lock(), "avocado.lock was written");
}

#[test]
fn host_packages_only_downloads_no_extension_that_only_the_lock_names() {
    let setup = |p: &Path| {
        write_app_source(p);
        seed_implied_extension(p);
    };
    let yaml = path_sourced_extension_project();

    // Without the option the lock's dependency starts a download, so the
    // fixture really offers one.
    let full = run_cli(&["sdk", "install"], &yaml, setup, &[]);
    assert!(
        full.stdout().contains("Fetching 1 package extension(s)"),
        "{}",
        full.text()
    );

    let run = host_packages_only(&yaml, setup, &[]);
    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        !run.text().contains("package extension(s)"),
        "{}",
        run.text()
    );
    assert!(
        !run.scripts().iter().any(|s| s.contains("dep-ext")),
        "a container call names the lock's dependency"
    );
    assert!(
        run.installs()
            .iter()
            .any(|p| p.contains(&"app-tool".to_string())),
        "the path extension's sdk.packages still join the install: {:?}",
        run.installs()
    );
}

#[test]
fn host_packages_only_fails_when_the_sdk_packages_fail() {
    let run = host_packages_only(
        &with_compile(),
        |_| {},
        &[fail(
            "--disablerepo=${AVOCADO_TARGET}-target-ext",
            "pkg boom\n",
        )],
    );
    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(
        run.stderr().contains("Failed to install SDK package(s)."),
        "{}",
        run.stderr()
    );
    assert!(!run.stdout().contains("Installed SDK dependencies."));
}

#[test]
fn host_packages_only_is_not_in_the_help() {
    let run = run_cli(&["sdk", "install", "--help"], &plain(), |_| {}, &[]);
    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(run.stdout().contains("--dnf-arg"), "{}", run.stdout());
    assert!(
        !run.stdout().contains("host-packages-only"),
        "{}",
        run.stdout()
    );
}
