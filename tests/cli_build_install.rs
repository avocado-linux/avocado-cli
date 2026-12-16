//! Top-level `avocado install` and `avocado build`: the orchestrators that
//! compose the SDK, extension, runtime, rootfs and initramfs steps.
//!
//! Every test runs the built binary against the recording fake `docker` in
//! tests/support and asserts on the exit status, the exact messages, the order
//! of the recorded container calls, the lock file and the stamps written.
//! `--offline` plus a loopback `AVOCADO_REPO_URL` keeps the feed probe off the
//! network.

#[path = "common/fake_engine.rs"]
mod fake_engine;

use fake_engine::{Call, FakeEngine};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::OnceLock;

const TARGET: &str = "x86_64-unknown-linux-gnu";

/// What a container run prints: a kernel package for the kernel choice and
/// `NAME VERSION` rows for the installed-package queries.
const OK_OUT: &str = "kernel-6.12\navocado-sdk-toolchain 1.0-r0.x86_64\napp-pkg 1.0-r0.x86_64\navocado-runtime 1-r0.x86_64\n";

const HEAD: &str = "default_target: x86_64-unknown-linux-gnu
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
  packages:
    avocado-sdk-toolchain: '*'
";

/// One runtime `default` with one extension `app`.
fn single() -> String {
    format!(
        "{HEAD}runtimes:
  default:
    target: {TARGET}
    extensions:
      - app
    packages:
      avocado-runtime: '*'
extensions:
  app:
    version: 1.0.0
    types: [sysext]
    packages:
      app-pkg: '*'
"
    )
}

/// Two runtimes: `alpha` lists `app` (which depends on `lib`), `beta` lists
/// `other` and `lib`, so `lib` is shared and `app` and `other` are not.
fn multi() -> String {
    format!(
        "{HEAD}runtimes:
  alpha:
    target: {TARGET}
    extensions:
      - app
    packages:
      alpha-pkg: '*'
  beta:
    target: {TARGET}
    extensions:
      - other
      - lib
    packages:
      beta-pkg: '*'
extensions:
  app:
    version: 1.0.0
    types: [sysext]
    depends_on:
      - lib
    packages:
      app-pkg: '*'
  lib:
    version: 1.0.0
    types: [sysext]
    packages:
      lib-pkg: '*'
  other:
    version: 1.0.0
    types: [sysext]
    on_merge:
      - other-build-marker
    packages:
      other-pkg: '*'
"
    )
}

struct Fail {
    prefix: &'static str,
    needle: &'static str,
    exit: i32,
    stderr: &'static str,
}

struct Run {
    out: Output,
    calls: Vec<Call>,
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
}

fn call_text(c: &Call) -> String {
    format!("{}\n{}", c.argv.join("\n"), c.stdin_text())
}

/// The recorded calls, retried while a call directory is half written.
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

/// Index of the first call whose text contains `needle`.
fn first_with(calls: &[Call], needle: &str) -> Option<usize> {
    calls.iter().position(|c| call_text(c).contains(needle))
}

/// The stamp files the recorded calls wrote: path under `.stamps/` to its JSON
/// on one line, so a later run can be told they exist.
fn harvest(calls: &[Call], into: &mut BTreeMap<String, String>) {
    for c in calls {
        let mut path: Option<String> = None;
        let mut body: Option<String> = None;
        for line in call_text(c).lines() {
            if let Some(b) = body.as_mut() {
                if line.trim() != "STAMP_EOF" {
                    b.push_str(line.trim());
                    continue;
                }
                let json = body
                    .take()
                    .unwrap()
                    .replace(
                        "__AVOCADO_CONTENT_HASH__",
                        &format!("sha256:{}", "0".repeat(64)),
                    )
                    .replace("$SDK_ARCH", "x86_64");
                if let Some(p) = &path {
                    into.insert(p.replace("$SDK_ARCH", "x86_64"), json);
                }
                continue;
            }
            if line.starts_with("_avocado_stamp=")
                || (line.starts_with("cat > ") && line.contains(".stamp"))
            {
                let start = ["sdk/", "ext/", "runtime/", "rootfs/", "initramfs/"]
                    .iter()
                    .filter_map(|k| line.find(k))
                    .min();
                if let Some(start) = start {
                    let rest = &line[start..];
                    if let Some(end) = rest.find(".stamp") {
                        path = Some(rest[..end + ".stamp".len()].to_string());
                    }
                }
            }
            if line.contains("<< 'STAMP_EOF'") || line.contains("<< STAMP_EOF") {
                body = Some(String::new());
            }
        }
    }
}

fn stamps_written(run: &Run) -> Vec<String> {
    let mut got = BTreeMap::new();
    harvest(&run.calls, &mut got);
    got.into_keys().collect()
}

/// Run `avocado --offline <args>` in `project` against a fresh fake engine.
/// `stamps` is what the stamp-reading calls report as already on the volume.
fn run_cli(
    project: &Path,
    args: &[&str],
    stamps: &BTreeMap<String, String>,
    fails: &[Fail],
) -> Run {
    let engine = FakeEngine::new();
    let dir = engine.state_dir();
    let mut reader: String = stamps.iter().map(|(p, j)| format!("{p}:::{j}\n")).collect();
    for ext in ["app", "lib", "other", "base", "remote", "solo"] {
        reader += &format!("sysroot:{ext}:::yes\n");
    }
    reader += "ext_sysroot_tree:::/opt/_avocado/x\n";
    std::fs::write(dir.join("read.out"), reader).unwrap();
    std::fs::write(dir.join("run.out"), OK_OUT).unwrap();
    let mut rules = String::new();
    for (i, f) in fails.iter().enumerate() {
        std::fs::write(dir.join(format!("boom{i}.err")), f.stderr).unwrap();
        rules += &format!("{}\t{}\t-\tboom{i}.err\t{}\n", f.prefix, f.exit, f.needle);
    }
    if !stamps.is_empty() {
        rules += "exec\t0\tread.out\t-\t.stamp:::\nrun\t0\tread.out\t-\t.stamp:::\n";
    }
    rules += "run\t0\trun.out\nexec\t0\trun.out\n";
    std::fs::write(dir.join("rules"), rules).unwrap();

    let mut argv = vec!["--offline"];
    argv.extend_from_slice(args);
    let out = engine
        .command(env!("CARGO_BIN_EXE_avocado"), &argv)
        .env("AVOCADO_REPO_URL", "http://127.0.0.1:9")
        .env_remove("AVOCADO_RUNTIME")
        .current_dir(project)
        .output()
        .expect("run avocado");
    Run {
        out,
        calls: calls_of(&engine),
    }
}

/// A project whose install and build have been run to completion, with the
/// stamps each step wrote in order. A later command is handed the stamps of
/// everything before the phase under test.
struct Seeded {
    dir: PathBuf,
    layers: Vec<BTreeMap<String, String>>,
}

impl Seeded {
    fn new(yaml: &str) -> Self {
        Self::with_files(yaml, &[])
    }

    /// As [`Seeded::new`], with extra files (path, body) written first.
    fn with_files(yaml: &str, files: &[(&str, &str)]) -> Self {
        // The project path is part of every stamp's input hash, so the seed
        // runs and the runs under test share one directory that lives as long
        // as the test process.
        let dir = tempfile::tempdir().unwrap().keep();
        std::fs::write(dir.join("avocado.yaml"), yaml).unwrap();
        for (path, body) in files {
            let full = dir.join(path);
            std::fs::create_dir_all(full.parent().unwrap()).unwrap();
            std::fs::write(full, body).unwrap();
        }
        let mut layers = Vec::new();
        let mut seen = BTreeMap::new();
        for (args, passes) in [(&["install"][..], 1), (&["build"][..], 8)] {
            for _ in 0..passes {
                let run = run_cli(&dir, args, &seen, &[]);
                let mut got = BTreeMap::new();
                harvest(&run.calls, &mut got);
                got.retain(|p, _| !seen.contains_key(p));
                seen.extend(got.clone());
                let done = run.code() == Some(0);
                layers.push(got);
                if done {
                    break;
                }
            }
        }
        Seeded { dir, layers }
    }

    fn path(&self) -> &Path {
        &self.dir
    }

    fn all(&self) -> BTreeMap<String, String> {
        self.layers.iter().flat_map(|l| l.clone()).collect()
    }
}

fn single_seed() -> &'static Seeded {
    static S: OnceLock<Seeded> = OnceLock::new();
    S.get_or_init(|| Seeded::new(&single()))
}

fn multi_seed() -> &'static Seeded {
    static S: OnceLock<Seeded> = OnceLock::new();
    S.get_or_init(|| Seeded::new(&multi()))
}

fn fresh(yaml: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("avocado.yaml"), yaml).unwrap();
    dir
}

fn no_stamps() -> BTreeMap<String, String> {
    BTreeMap::new()
}

fn lock_json(project: &Path) -> serde_json::Value {
    let body = std::fs::read_to_string(project.join("avocado.lock")).expect("avocado.lock");
    serde_json::from_str(&body).expect("avocado.lock is JSON")
}

fn calls_with<'a>(calls: &'a [Call], needle: &str) -> Vec<&'a Call> {
    calls
        .iter()
        .filter(|c| call_text(c).contains(needle))
        .collect()
}

/// Calls whose script runs a dnf `install` command and names `package`.
fn dnf_installs_of<'a>(calls: &'a [Call], package: &str) -> Vec<&'a Call> {
    calls
        .iter()
        .filter(|c| {
            let text = call_text(c);
            text.contains(package) && text.lines().any(|l| l.trim() == "install \\")
        })
        .collect()
}

/// The NDJSON events on stdout of an `--output json` run.
fn events(run: &Run) -> Vec<serde_json::Value> {
    run.stdout()
        .lines()
        .filter(|l| l.starts_with('{'))
        .map(|l| serde_json::from_str(l).expect("event line is JSON"))
        .collect()
}

/// Index of the first `step` event for `name` with `status`.
fn step_at(events: &[serde_json::Value], name: &str, status: &str) -> Option<usize> {
    events
        .iter()
        .position(|e| e["event"] == "step" && e["name"] == name && e["status"] == status)
}

/// Where `needle` first appears in `haystack`, or a panic naming both.
fn pos(haystack: &str, needle: &str) -> usize {
    haystack
        .find(needle)
        .unwrap_or_else(|| panic!("`{needle}` not in:\n{haystack}"))
}

// ---------------------------------------------------------------------------
// install
// ---------------------------------------------------------------------------

#[test]
fn install_without_runtimes_installs_only_the_sdk_layers() {
    let dir = fresh(&format!("{HEAD}extensions: {{}}\n"));
    let run = run_cli(dir.path(), &["install"], &no_stamps(), &[]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let out = run.stdout();
    assert!(out.contains("Installing SDK packages"), "{out}");
    assert!(
        !out.contains("Installing packages and dependencies for"),
        "{out}"
    );
    assert!(
        out.contains("All components installed successfully!"),
        "{out}"
    );
    assert_eq!(
        stamps_written(&run),
        [
            "initramfs/install.stamp",
            "rootfs/install.stamp",
            "sdk/x86_64/compile-deps.stamp",
            "sdk/x86_64/install.stamp"
        ]
    );
    assert!(
        lock_json(dir.path())["targets"][TARGET]["runtimes"].is_null(),
        "no runtime is pinned in the lock"
    );
}

#[test]
fn install_single_runtime_installs_sdk_then_extension_then_runtime_into_the_runtime_sysroot() {
    let dir = fresh(&single());
    let run = run_cli(dir.path(), &["install"], &no_stamps(), &[]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let out = run.stdout();
    assert!(
        out.contains("Installing packages and dependencies for 'default' runtime"),
        "{out}"
    );
    assert!(
        out.contains("Step 1/3: Installing SDK dependencies"),
        "{out}"
    );
    assert!(
        out.contains("All components installed successfully!"),
        "{out}"
    );
    assert_eq!(
        stamps_written(&run),
        [
            "ext/app/install.stamp",
            "initramfs/install.stamp",
            "rootfs/install.stamp",
            "runtime/default/install.stamp",
            "sdk/x86_64/compile-deps.stamp",
            "sdk/x86_64/install.stamp"
        ]
    );

    let sdk = first_with(&run.calls, "avocado-sdk-bootstrap").expect("sdk bootstrap ran");
    let ext = first_with(&run.calls, "app-pkg").expect("ext packages installed");
    let rt = first_with(&run.calls, "avocado-runtime").expect("runtime packages installed");
    assert!(
        sdk < ext && ext < rt,
        "order sdk {sdk}, ext {ext}, runtime {rt}"
    );

    // One runtime: the extension installs straight into that runtime's tree.
    for call in calls_with(&run.calls, "app-pkg") {
        assert!(
            call.argv.iter().any(|a| a == "AVOCADO_RUNTIME=default"),
            "ext install is scoped to the runtime: {:?}",
            call.argv
        );
    }
    let lock = lock_json(dir.path());
    assert_eq!(
        lock["targets"][TARGET]["kernel-versions"]["runtimes/default/extensions/app"],
        "6.12"
    );
    assert!(lock["targets"][TARGET]["runtimes"]["default"]["extensions"]["app"].is_object());
}

#[test]
fn install_multiple_runtimes_installs_dependencies_first_and_seeds_each_member_runtime() {
    let dir = fresh(&multi());
    let run = run_cli(dir.path(), &["install"], &no_stamps(), &[]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.stdout()
            .contains("Installing packages and dependencies for runtimes [alpha, beta]"),
        "{}",
        run.stdout()
    );

    // `lib` is reached only through app's depends_on and is still installed,
    // ahead of the extension that depends on it.
    let lib = first_with(&run.calls, "lib-pkg").expect("lib installed");
    let app = first_with(&run.calls, "app-pkg").expect("app installed");
    assert!(lib < app, "lib at {lib}, app at {app}");

    // Several runtimes: extensions install into the per-target tree, then each
    // runtime that holds one is seeded from it.
    let mut seeds = Vec::new();
    let mut last_seed = 0;
    for (i, call) in run.calls.iter().enumerate() {
        let text = call_text(call);
        if !text.contains("cp -a \"$src\" \"$dst\"") {
            continue;
        }
        last_seed = i;
        let ext = text
            .split("src=\"$AVOCADO_PREFIX/extensions/")
            .nth(1)
            .and_then(|r| r.split('"').next())
            .unwrap()
            .to_string();
        for line in text.lines() {
            if let Some(rest) = line.trim().strip_prefix("dst=\"$AVOCADO_PREFIX/runtimes/") {
                let rt = rest.split('/').next().unwrap();
                seeds.push(format!("{ext}:{rt}"));
            }
        }
    }
    seeds.sort();
    assert_eq!(seeds, ["app:alpha", "lib:alpha", "lib:beta", "other:beta"]);
    for call in calls_with(&run.calls, "app-pkg") {
        assert!(
            !call.argv.iter().any(|a| a.starts_with("AVOCADO_RUNTIME=")),
            "a multi-runtime ext install is not scoped to one runtime: {:?}",
            call.argv
        );
    }

    // Runtime installs wait for every extension install.
    let rt = ["alpha-pkg", "beta-pkg"]
        .iter()
        .map(|n| first_with(&run.calls, n).expect("runtime packages installed"))
        .min()
        .unwrap();
    let last_ext = ["lib-pkg", "app-pkg", "other-pkg"]
        .iter()
        .map(|n| first_with(&run.calls, n).unwrap())
        .max()
        .unwrap()
        .max(last_seed);
    assert!(
        last_ext < rt,
        "extension work ends at {last_ext}, runtimes start at {rt}"
    );
}

#[test]
fn install_runtime_flag_installs_only_that_runtimes_extensions_in_place() {
    let dir = fresh(&multi());
    let run = run_cli(dir.path(), &["install", "-r", "beta"], &no_stamps(), &[]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.stdout()
            .contains("Installing packages and dependencies for 'beta' runtime"),
        "{}",
        run.stdout()
    );
    for wanted in ["lib-pkg", "other-pkg", "beta-pkg"] {
        assert!(
            first_with(&run.calls, wanted).is_some(),
            "{wanted} installed"
        );
    }
    for unwanted in ["app-pkg", "alpha-pkg"] {
        assert!(
            first_with(&run.calls, unwanted).is_none(),
            "{unwanted} belongs to the other runtime"
        );
    }
    assert!(
        first_with(&run.calls, "cp -a \"$src\" \"$dst\"").is_none(),
        "one runtime installs in place and seeds nothing"
    );
    let written = stamps_written(&run);
    assert!(written.contains(&"runtime/beta/install.stamp".to_string()));
    assert!(!written.contains(&"runtime/alpha/install.stamp".to_string()));
    assert!(!written.contains(&"ext/app/install.stamp".to_string()));
}

#[test]
fn install_stops_with_the_closure_error_when_a_depends_on_cannot_be_resolved() {
    let yaml = format!(
        "{HEAD}runtimes:
  default:
    target: {TARGET}
    extensions:
      - app
extensions:
  app:
    version: 1.0.0
    types: [sysext]
    depends_on:
      - ghost
    packages:
      app-pkg: '*'
"
    );
    let dir = fresh(&yaml);
    let run = run_cli(dir.path(), &["install"], &no_stamps(), &[]);

    assert_eq!(run.code(), Some(1), "{}", run.text());
    let err = run.stderr();
    assert!(
        err.contains("Cannot install with an unresolved dependency closure: Extension 'ghost' is not defined"),
        "{err}"
    );
    assert!(err.contains("Required by: app -> ghost"), "{err}");
    assert!(err.contains("Fix the depends_on declaration"), "{err}");
    assert!(
        first_with(&run.calls, "app-pkg").is_none(),
        "nothing installed for app"
    );
    assert!(
        !run.stdout().contains("All components installed"),
        "{}",
        run.stdout()
    );
    let written = stamps_written(&run);
    assert!(
        !written
            .iter()
            .any(|w| w.starts_with("ext/") || w.starts_with("runtime/")),
        "{written:?}"
    );
}

#[test]
fn install_failed_dependency_skips_its_dependents_and_every_runtime_install() {
    let dir = fresh(&multi());
    let fails = [Fail {
        prefix: "exec",
        needle: "lib-pkg",
        exit: 3,
        stderr: "boom: injected lib failure\n",
    }];
    let run = run_cli(dir.path(), &["install"], &no_stamps(), &fails);

    assert_eq!(run.code(), Some(1), "{}", run.text());
    let text = run.text();
    assert!(text.contains("boom: injected lib failure"), "{text}");
    assert!(text.contains("ext install lib failed"), "{text}");
    assert!(
        !text.contains("All components installed successfully!"),
        "{text}"
    );
    assert!(
        first_with(&run.calls, "app-pkg").is_none(),
        "app waits on lib and must not install after it failed"
    );
    for runtime_pkg in ["alpha-pkg", "beta-pkg"] {
        assert!(
            first_with(&run.calls, runtime_pkg).is_none(),
            "{runtime_pkg}: runtime installs wait on every extension"
        );
    }
    let written = stamps_written(&run);
    for stamp in [
        "ext/lib/install.stamp",
        "ext/app/install.stamp",
        "runtime/alpha/install.stamp",
        "runtime/beta/install.stamp",
    ] {
        assert!(
            !written.contains(&stamp.to_string()),
            "{stamp} in {written:?}"
        );
    }
}

#[test]
fn install_json_reports_the_extension_before_the_runtime_it_feeds() {
    let dir = fresh(&single());
    let run = run_cli(
        dir.path(),
        &["install", "--output", "json"],
        &no_stamps(),
        &[],
    );

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let ev = events(&run);
    assert_eq!(ev[0]["event"], "start");
    assert_eq!(ev[0]["action"], "install");
    let sdk = step_at(&ev, "sdk install", "success").expect("sdk install succeeded");
    let ext = step_at(&ev, "ext install app", "success").expect("ext install succeeded");
    let rt_start = step_at(&ev, "runtime install default", "running").expect("runtime started");
    let rt = step_at(&ev, "runtime install default", "success").expect("runtime succeeded");
    assert!(
        sdk < ext && ext < rt_start && rt_start < rt,
        "{sdk} {ext} {rt_start} {rt}"
    );
    for task in ["sdk bootstrap", "rootfs install", "initramfs install"] {
        assert!(
            ev.iter()
                .any(|e| e["event"] == "task_registered" && e["label"] == task),
            "{task} registered"
        );
    }
}

#[test]
fn install_json_sdk_failure_exits_one_naming_the_phase_and_installs_nothing_else() {
    let dir = fresh(&single());
    let fails = [Fail {
        prefix: "run --platform",
        needle: "ext-rpm-config-scripts/contract",
        exit: 3,
        stderr: "boom: injected sdk failure\n",
    }];
    let run = run_cli(
        dir.path(),
        &["install", "--output", "json"],
        &no_stamps(),
        &fails,
    );

    assert_eq!(run.code(), Some(1), "{}", run.text());
    let err = run.stderr();
    assert!(err.contains("sdk bootstrap"), "{err}");
    assert!(err.contains("boom: injected sdk failure"), "{err}");
    assert!(
        err.contains("sdk packages (skipped: earlier step failed)"),
        "{err}"
    );
    let ev = events(&run);
    assert!(step_at(&ev, "sdk install", "failed").is_some(), "{ev:?}");
    assert!(step_at(&ev, "sdk install", "success").is_none(), "{ev:?}");
    assert!(first_with(&run.calls, "app-pkg").is_none());
    assert!(!dir.path().join("avocado.lock").exists());
}

#[test]
fn install_json_extension_failure_exits_one_and_never_starts_the_runtime() {
    let dir = fresh(&single());
    let fails = [Fail {
        prefix: "exec",
        needle: "app-pkg",
        exit: 3,
        stderr: "boom: injected ext failure\n",
    }];
    let run = run_cli(
        dir.path(),
        &["install", "--output", "json"],
        &no_stamps(),
        &fails,
    );

    assert_eq!(run.code(), Some(1), "{}", run.text());
    let err = run.stderr();
    assert!(err.contains("boom: injected ext failure"), "{err}");
    assert!(
        err.contains("ext install app") && err.contains("Failed to install extension 'app'"),
        "{err}"
    );
    let ev = events(&run);
    assert!(
        ev.iter().any(|e| e["event"] == "step_error"
            && e["name"] == "ext install app"
            && e["message"] == "Failed to install extension 'app'"),
        "{ev:?}"
    );
    assert!(
        step_at(&ev, "ext install app", "failed").is_some(),
        "{ev:?}"
    );
    assert!(
        step_at(&ev, "runtime install default", "skipped").is_some(),
        "{ev:?}"
    );
    assert!(
        step_at(&ev, "runtime install default", "running").is_none(),
        "{ev:?}"
    );
    assert!(first_with(&run.calls, "avocado-runtime").is_none());
}

#[test]
fn install_passes_container_args_and_dnf_args_to_every_step() {
    let dir = fresh(&single());
    let run = run_cli(
        dir.path(),
        &[
            "install",
            "--force",
            "--container-arg=--cap-add=NET_ADMIN",
            "--dnf-arg=--nogpgcheck",
        ],
        &no_stamps(),
        &[],
    );

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let mut runs = 0;
    for call in run.calls.iter().filter(|c| c.argv[0] == "run") {
        runs += 1;
        assert!(
            call.argv.iter().any(|a| a == "--cap-add=NET_ADMIN"),
            "--container-arg reaches every container run: {:?}",
            call.argv
        );
    }
    assert!(runs > 0, "no container run recorded");
    for pkg in ["app-pkg", "avocado-runtime"] {
        let dnf: Vec<&Call> = dnf_installs_of(&run.calls, pkg);
        assert!(!dnf.is_empty(), "{pkg} was never installed");
        for call in dnf {
            assert!(
                call_text(call).contains("--nogpgcheck"),
                "--dnf-arg reaches the {pkg} install"
            );
        }
    }
}

#[test]
#[ignore = "bug: ext install's rpm-database probe and sysroot-creation container runs omit sdk_arch, so `--sdk-arch aarch64` leaves them on linux/amd64 (src/commands/ext/install.rs RunConfig for ext_sysroot_seeded_test and setup_command)"]
fn install_sdk_arch_reaches_every_container_run() {
    let dir = fresh(&single());
    let run = run_cli(
        dir.path(),
        &["--sdk-arch", "aarch64", "install"],
        &no_stamps(),
        &[],
    );

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let mut runs = 0;
    for call in run.calls.iter().filter(|c| c.argv[0] == "run") {
        runs += 1;
        assert!(
            call.argv
                .windows(2)
                .any(|w| w[0] == "--platform" && w[1] == "linux/arm64"),
            "--sdk-arch reaches every container run: {:?}",
            call.argv
        );
    }
    assert!(runs > 0, "no container run recorded");
}

#[test]
fn install_no_stamps_reads_and_writes_no_stamps() {
    let dir = fresh(&single());
    let run = run_cli(dir.path(), &["--no-stamps", "install"], &no_stamps(), &[]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.stdout()
            .contains("All components installed successfully!"),
        "{}",
        run.stdout()
    );
    assert_eq!(stamps_written(&run), Vec::<String>::new());
    assert!(
        first_with(&run.calls, "STAMP_EOF").is_none(),
        "no stamp is written under --no-stamps"
    );
    assert!(
        first_with(&run.calls, ".stamp:::").is_none(),
        "no stamp is read under --no-stamps"
    );
}

#[test]
fn install_target_flag_selects_the_runtimes_of_that_target() {
    let yaml = format!(
        "{HEAD}runtimes:
  x86:
    target: {TARGET}
    packages:
      x86-pkg: '*'
  arm:
    target: aarch64-unknown-linux-gnu
    packages:
      arm-pkg: '*'
"
    );
    let dir = fresh(&yaml);
    let run = run_cli(
        dir.path(),
        &["install", "--target", "aarch64-unknown-linux-gnu"],
        &no_stamps(),
        &[],
    );

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let out = run.stdout();
    assert!(
        out.contains("Installing packages and dependencies for 'arm' runtime"),
        "{out}"
    );
    assert!(first_with(&run.calls, "arm-pkg").is_some());
    assert!(first_with(&run.calls, "x86-pkg").is_none());
    let lock = lock_json(dir.path());
    assert!(
        lock["targets"]["aarch64-unknown-linux-gnu"].is_object(),
        "{lock}"
    );
    assert!(lock["targets"][TARGET].is_null(), "{lock}");
}

#[test]
fn install_fetches_a_path_extension_before_installing_it() {
    let yaml = format!(
        "{HEAD}runtimes:
  default:
    target: {TARGET}
    extensions:
      - remote
extensions:
  remote:
    source:
      type: path
      path: ./extdir
"
    );
    let dir = fresh(&yaml);
    std::fs::create_dir_all(dir.path().join("extdir")).unwrap();
    std::fs::write(
        dir.path().join("extdir/avocado.yaml"),
        "extensions:
  remote:
    version: 1.0.0
    types: [sysext]
    packages:
      rem-pkg: '*'
",
    )
    .unwrap();
    let run = run_cli(dir.path(), &["install"], &no_stamps(), &[]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let out = run.stdout();
    assert!(
        pos(&out, "Successfully fetched extension 'remote'")
            < pos(&out, "Installing 1 extension(s): remote."),
        "{out}"
    );
    let written = stamps_written(&run);
    assert!(
        written.contains(&"ext/remote/install.stamp".to_string()),
        "{written:?}"
    );
    assert!(
        run.stderr().contains("ext install remote"),
        "the fetched extension is scheduled as a task: {}",
        run.stderr()
    );
}

// ---------------------------------------------------------------------------
// install <packages> and uninstall <packages>
// ---------------------------------------------------------------------------

fn avocado_yaml(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("avocado.yaml")).unwrap()
}

#[test]
fn install_package_into_an_extension_saves_it_to_the_config_then_installs_it() {
    let dir = fresh(&single());
    let run = run_cli(
        dir.path(),
        &["install", "-e", "app", "curl"],
        &no_stamps(),
        &[],
    );

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let out = run.stdout();
    assert!(
        out.contains("Added 1 package(s) to extension 'app': curl"),
        "{out}"
    );
    let yaml = avocado_yaml(dir.path());
    assert!(yaml.contains("curl"), "{yaml}");
    assert!(
        !dnf_installs_of(&run.calls, "curl").is_empty(),
        "curl installed"
    );
    assert!(
        !dnf_installs_of(&run.calls, "app-pkg").is_empty(),
        "the extension's own packages install with it"
    );
    assert!(
        first_with(&run.calls, "avocado-runtime").is_none(),
        "a scoped install leaves the runtime alone"
    );
}

#[test]
fn install_package_already_in_the_config_is_reported_and_not_duplicated() {
    let dir = fresh(&single());
    let first = run_cli(
        dir.path(),
        &["install", "-e", "app", "curl"],
        &no_stamps(),
        &[],
    );
    assert_eq!(first.code(), Some(0), "{}", first.text());
    let after_first = avocado_yaml(dir.path());

    let second = run_cli(
        dir.path(),
        &["install", "-e", "app", "curl"],
        &no_stamps(),
        &[],
    );

    assert_eq!(second.code(), Some(0), "{}", second.text());
    assert!(
        second
            .stdout()
            .contains("All specified packages already present in extension 'app'."),
        "{}",
        second.stdout()
    );
    assert_eq!(avocado_yaml(dir.path()), after_first);
}

#[test]
fn install_package_with_no_save_leaves_the_config_untouched() {
    let dir = fresh(&single());
    let run = run_cli(
        dir.path(),
        &["install", "-e", "app", "--no-save", "curl"],
        &no_stamps(),
        &[],
    );

    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(!run.stdout().contains("Added"), "{}", run.stdout());
    assert_eq!(avocado_yaml(dir.path()), single());
}

#[test]
fn install_package_into_a_runtime_installs_that_runtimes_packages() {
    let dir = fresh(&single());
    let run = run_cli(
        dir.path(),
        &["install", "-r", "default", "rt-extra"],
        &no_stamps(),
        &[],
    );

    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.stdout()
            .contains("Added 1 package(s) to runtime 'default': rt-extra"),
        "{}",
        run.stdout()
    );
    assert!(avocado_yaml(dir.path()).contains("rt-extra"));
    assert!(!dnf_installs_of(&run.calls, "rt-extra").is_empty());
    assert!(
        first_with(&run.calls, "app-pkg").is_none(),
        "a runtime-scoped install does not touch the extension"
    );
}

#[test]
fn install_package_into_the_sdk_installs_it_in_the_sdk() {
    let dir = fresh(&single());
    let run = run_cli(
        dir.path(),
        &["install", "--sdk", "sdk-extra"],
        &no_stamps(),
        &[],
    );

    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.stdout()
            .contains("Added 1 package(s) to SDK: sdk-extra"),
        "{}",
        run.stdout()
    );
    assert!(avocado_yaml(dir.path()).contains("sdk-extra"));
    assert!(!dnf_installs_of(&run.calls, "sdk-extra").is_empty());
}

#[test]
fn install_packages_without_exactly_one_scope_is_refused_before_anything_runs() {
    let dir = fresh(&single());
    for (args, message) in [
        (
            &["install", "curl"][..],
            "When installing packages, specify a scope",
        ),
        (
            &["install", "-e", "app", "--sdk", "curl"][..],
            "Specify only one scope",
        ),
    ] {
        let run = run_cli(dir.path(), args, &no_stamps(), &[]);
        assert_eq!(run.code(), Some(1), "{args:?}: {}", run.text());
        assert!(run.stderr().contains(message), "{args:?}: {}", run.stderr());
        assert!(run.calls.is_empty(), "{args:?}: no container call");
        assert_eq!(avocado_yaml(dir.path()), single(), "{args:?}");
    }
}

#[test]
fn uninstall_package_removes_it_from_the_config_and_resyncs_the_extension() {
    let dir = fresh(&single());
    let run = run_cli(
        dir.path(),
        &["uninstall", "-e", "app", "app-pkg"],
        &no_stamps(),
        &[],
    );

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let out = run.stdout();
    assert!(
        pos(&out, "Removed 1 package(s) from extension 'app': app-pkg")
            < pos(&out, "Syncing extension 'app' sysroot..."),
        "{out}"
    );
    assert!(!avocado_yaml(dir.path()).contains("app-pkg"));
    assert!(out.contains("Installing 1 extension(s): app."), "{out}");
    assert!(
        dnf_installs_of(&run.calls, "app-pkg").is_empty(),
        "the removed package is not installed again"
    );
}

#[test]
fn uninstall_unknown_package_reports_it_and_runs_nothing() {
    let dir = fresh(&single());
    let run = run_cli(
        dir.path(),
        &["uninstall", "-e", "app", "no-such-pkg"],
        &no_stamps(),
        &[],
    );

    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.stderr()
            .contains("None of the specified packages found in extension 'app'."),
        "{}",
        run.stderr()
    );
    assert!(run.calls.is_empty(), "nothing to sync, no container call");
    assert_eq!(avocado_yaml(dir.path()), single());
}

#[test]
fn uninstall_package_from_a_runtime_and_the_sdk_resyncs_each_scope() {
    for (args, removed, syncing, pkg) in [
        (
            &["uninstall", "-r", "default", "avocado-runtime"][..],
            "Removed 1 package(s) from runtime 'default': avocado-runtime",
            "Syncing runtime 'default' sysroot...",
            "avocado-runtime",
        ),
        (
            &["uninstall", "--sdk", "avocado-sdk-toolchain"][..],
            "Removed 1 package(s) from SDK: avocado-sdk-toolchain",
            "Syncing SDK sysroot...",
            "avocado-sdk-toolchain",
        ),
    ] {
        let dir = fresh(&single());
        let run = run_cli(dir.path(), args, &no_stamps(), &[]);
        assert_eq!(run.code(), Some(0), "{args:?}: {}", run.text());
        let out = run.stdout();
        assert!(pos(&out, removed) < pos(&out, syncing), "{args:?}: {out}");
        assert!(!avocado_yaml(dir.path()).contains(pkg), "{args:?}");
    }
}

#[test]
fn uninstall_without_exactly_one_scope_is_refused_before_anything_runs() {
    let dir = fresh(&single());
    for (args, message) in [
        (
            &["uninstall", "curl"][..],
            "When uninstalling packages, specify a scope",
        ),
        (
            &["uninstall", "-e", "app", "-r", "default", "curl"][..],
            "Specify only one scope",
        ),
    ] {
        let run = run_cli(dir.path(), args, &no_stamps(), &[]);
        assert_eq!(run.code(), Some(1), "{args:?}: {}", run.text());
        assert!(run.stderr().contains(message), "{args:?}: {}", run.stderr());
        assert!(run.calls.is_empty(), "{args:?}: no container call");
    }
}

// ---------------------------------------------------------------------------
// build
// ---------------------------------------------------------------------------

/// What the extension build, extension image and runtime build scripts carry.
const EXT_BUILD: &str = "AVOCADO_ON_MERGE";
const EXT_IMAGE: &str = "Created extension image";
const RUNTIME_BUILD: &str = "Removed stale image";

#[test]
fn build_before_install_names_every_missing_layer_and_the_one_fix() {
    let dir = fresh(&single());
    let run = run_cli(dir.path(), &["build"], &no_stamps(), &[]);

    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(
        run.stderr()
            .contains("Cannot build - dependencies not satisfied"),
        "{}",
        run.stderr()
    );
    let out = run.stdout();
    for layer in [
        "SDK install (x86_64) (sdk/x86_64/install.stamp: missing)",
        "SDK compile-deps (x86_64) (sdk/x86_64/compile-deps.stamp: missing)",
        "rootfs install (rootfs/install.stamp: missing)",
        "initramfs install (initramfs/install.stamp: missing)",
        "extension 'app' install (ext/app/install.stamp: missing)",
        "runtime 'default' install (runtime/default/install.stamp: missing)",
    ] {
        assert!(out.contains(layer), "{layer} not reported in:\n{out}");
    }
    assert!(out.contains("To fix:\n"), "{out}");
    assert!(out.trim_end().ends_with("avocado install"), "{out}");
    assert!(
        first_with(&run.calls, EXT_BUILD).is_none(),
        "nothing is built when the preflight fails"
    );
}

#[test]
fn build_preflight_fix_command_names_the_runtime_that_was_asked_for() {
    let dir = fresh(&multi());
    let run = run_cli(dir.path(), &["build", "-r", "beta"], &no_stamps(), &[]);

    assert_eq!(run.code(), Some(1), "{}", run.text());
    let out = run.stdout();
    assert!(out.trim_end().ends_with("avocado install -r beta"), "{out}");
    assert!(
        out.contains("runtime 'beta' install (runtime/beta/install.stamp: missing)"),
        "{out}"
    );
    assert!(
        !out.contains("runtime 'alpha'") && !out.contains("extension 'app'"),
        "only the requested runtime's layers are checked:\n{out}"
    );
}

#[test]
fn build_preflight_reports_an_extension_whose_install_inputs_changed_as_stale() {
    let seed = Seeded::new(&single());
    std::fs::write(
        seed.path().join("avocado.yaml"),
        single().replace("app-pkg: '*'", "app-pkg: '2.*'"),
    )
    .unwrap();
    let run = run_cli(seed.path(), &["build"], &seed.all(), &[]);

    assert_eq!(run.code(), Some(1), "{}", run.text());
    let out = run.stdout();
    assert!(
        out.contains("extension 'app' install (ext/app/install.stamp: stale"),
        "{out}"
    );
    assert!(
        !out.contains("SDK install (x86_64)"),
        "layers whose inputs are unchanged are not reported:\n{out}"
    );
    assert!(first_with(&run.calls, EXT_BUILD).is_none());
}

#[test]
fn build_single_runtime_builds_extension_then_its_image_then_the_runtime() {
    let seed = single_seed();
    let run = run_cli(seed.path(), &["build"], &seed.all(), &[]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let out = run.stdout();
    assert!(out.contains("Building 'default' runtime"), "{out}");
    assert!(out.contains("All components built successfully!"), "{out}");
    assert_eq!(
        stamps_written(&run),
        [
            "ext/app/build.stamp",
            "ext/app/image.stamp",
            "runtime/default/build.stamp"
        ]
    );
    let build = first_with(&run.calls, EXT_BUILD).expect("ext build ran");
    let image = first_with(&run.calls, EXT_IMAGE).expect("ext image ran");
    let rt = first_with(&run.calls, RUNTIME_BUILD).expect("runtime build ran");
    assert!(
        build < image && image < rt,
        "build {build}, image {image}, runtime {rt}"
    );
    // One runtime: the extension steps run against that runtime's tree.
    for call in calls_with(&run.calls, EXT_BUILD) {
        assert!(
            call.argv.iter().any(|a| a == "AVOCADO_RUNTIME=default"),
            "{:?}",
            call.argv
        );
    }
}

#[test]
fn build_multiple_runtimes_builds_every_extension_once_then_each_runtime_in_order() {
    let seed = multi_seed();
    let run = run_cli(seed.path(), &["build"], &seed.all(), &[]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let out = run.stdout();
    assert!(out.contains("Building runtimes [alpha, beta]"), "{out}");
    assert!(
        pos(&out, "Successfully built runtime 'alpha'")
            < pos(&out, "Successfully built runtime 'beta'"),
        "{out}"
    );
    assert!(out.contains("All components built successfully!"), "{out}");
    assert_eq!(
        stamps_written(&run),
        [
            "ext/app/build.stamp",
            "ext/app/image.stamp",
            "ext/lib/build.stamp",
            "ext/lib/image.stamp",
            "ext/other/build.stamp",
            "ext/other/image.stamp",
            "runtime/alpha/build.stamp",
            "runtime/beta/build.stamp"
        ]
    );
    // `lib` is reached through app's depends_on and through beta directly; it
    // is built and imaged once, not once per runtime.
    assert_eq!(calls_with(&run.calls, EXT_IMAGE).len(), 3);
    let last_image = run
        .calls
        .iter()
        .rposition(|c| call_text(c).contains(EXT_IMAGE))
        .unwrap();
    let first_rt = first_with(&run.calls, RUNTIME_BUILD).expect("runtime build ran");
    assert!(
        last_image < first_rt,
        "images end {last_image}, runtimes start {first_rt}"
    );
    // Several runtimes: extension steps are not scoped to one runtime.
    for call in calls_with(&run.calls, EXT_BUILD) {
        assert!(
            !call.argv.iter().any(|a| a.starts_with("AVOCADO_RUNTIME=")),
            "{:?}",
            call.argv
        );
    }
}

#[test]
fn build_runtime_flag_builds_only_that_runtime_and_the_extensions_it_reaches() {
    let seed = multi_seed();
    let run = run_cli(seed.path(), &["build", "-r", "alpha"], &seed.all(), &[]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.stdout().contains("Building 'alpha' runtime"),
        "{}",
        run.stdout()
    );
    assert_eq!(
        stamps_written(&run),
        [
            "ext/app/build.stamp",
            "ext/app/image.stamp",
            "ext/lib/build.stamp",
            "ext/lib/image.stamp",
            "runtime/alpha/build.stamp"
        ]
    );
    assert!(
        first_with(&run.calls, "other-build-marker").is_none(),
        "beta's own extension is not built"
    );
}

#[test]
fn build_no_stamps_skips_the_preflight_and_writes_no_stamps() {
    let seed = single_seed();
    let run = run_cli(seed.path(), &["--no-stamps", "build"], &seed.all(), &[]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.stdout().contains("All components built successfully!"),
        "{}",
        run.stdout()
    );
    assert_eq!(stamps_written(&run), Vec::<String>::new());
    assert!(
        first_with(&run.calls, ".stamp:::").is_none(),
        "no stamp is read under --no-stamps"
    );
    assert!(first_with(&run.calls, RUNTIME_BUILD).is_some());
}

#[test]
fn build_extension_failure_skips_its_image_and_the_runtime_but_not_independent_extensions() {
    let seed = multi_seed();
    let fails = [Fail {
        prefix: "exec",
        needle: "other-build-marker",
        exit: 3,
        stderr: "boom: injected other failure\n",
    }];
    let run = run_cli(seed.path(), &["build"], &seed.all(), &fails);

    assert_eq!(run.code(), Some(1), "{}", run.text());
    let text = run.text();
    assert!(text.contains("boom: injected other failure"), "{text}");
    assert!(text.contains("ext build other failed"), "{text}");
    assert!(
        text.contains("One or more tasks failed: ext build other"),
        "{text}"
    );
    assert!(
        !text.contains("All components built successfully!"),
        "{text}"
    );
    let written = stamps_written(&run);
    assert!(
        written.contains(&"ext/app/image.stamp".to_string()),
        "an independent extension still completes: {written:?}"
    );
    for stamp in ["ext/other/build.stamp", "ext/other/image.stamp"] {
        assert!(
            !written.contains(&stamp.to_string()),
            "{stamp} in {written:?}"
        );
    }
    assert!(
        !written.iter().any(|w| w.starts_with("runtime/")),
        "no runtime is built after an extension failed: {written:?}"
    );
    assert!(first_with(&run.calls, RUNTIME_BUILD).is_none());
}

#[test]
fn build_json_runtime_failure_stops_before_the_next_runtime() {
    let seed = multi_seed();
    let fails = [Fail {
        prefix: "exec",
        needle: RUNTIME_BUILD,
        exit: 3,
        stderr: "boom: injected runtime failure\n",
    }];
    let run = run_cli(
        seed.path(),
        &["build", "--output", "json"],
        &seed.all(),
        &fails,
    );

    assert_eq!(run.code(), Some(1), "{}", run.text());
    let ev = events(&run);
    assert!(
        step_at(&ev, "runtime build alpha", "failed").is_some(),
        "{ev:?}"
    );
    assert!(
        step_at(&ev, "runtime build beta", "running").is_none(),
        "{ev:?}"
    );
    assert_eq!(
        calls_with(&run.calls, RUNTIME_BUILD).len(),
        1,
        "the second runtime is never attempted"
    );
    let written = stamps_written(&run);
    assert!(
        !written.contains(&"runtime/alpha/build.stamp".to_string()),
        "{written:?}"
    );
    assert!(
        !written.contains(&"runtime/beta/build.stamp".to_string()),
        "{written:?}"
    );
    assert!(
        run.stderr().contains("boom: injected runtime failure"),
        "{}",
        run.stderr()
    );
}

#[test]
fn build_json_reports_extensions_before_the_runtimes() {
    let seed = single_seed();
    let run = run_cli(
        seed.path(),
        &["build", "--output", "json"],
        &seed.all(),
        &[],
    );

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let ev = events(&run);
    assert_eq!(ev[0]["action"], "build");
    let ext_build = step_at(&ev, "ext build app", "success").expect("ext build succeeded");
    let ext_image = step_at(&ev, "ext image app", "success").expect("ext image succeeded");
    let rt_start = step_at(&ev, "runtime build default", "running").expect("runtime started");
    let rt = step_at(&ev, "runtime build default", "success").expect("runtime succeeded");
    assert!(
        ext_build < ext_image && ext_image < rt_start && rt_start < rt,
        "{ext_build} {ext_image} {rt_start} {rt}"
    );
}

#[test]
fn build_without_a_runtimes_section_fails_naming_it() {
    let dir = fresh(&format!("{HEAD}extensions: {{}}\n"));
    let run = run_cli(dir.path(), &["build"], &no_stamps(), &[]);

    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(
        run.stderr().contains("No runtime configuration found"),
        "{}",
        run.stderr()
    );
    assert!(run.calls.is_empty(), "nothing runs in a container");
}

#[test]
fn build_with_no_runtime_for_the_target_has_nothing_to_build() {
    let yaml = format!(
        "{HEAD}runtimes:
  arm:
    target: aarch64-unknown-linux-gnu
    packages:
      arm-pkg: '*'
"
    );
    let dir = fresh(&yaml);
    let run = run_cli(dir.path(), &["build"], &no_stamps(), &[]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.stdout().contains("No runtimes found to build."),
        "{}",
        run.stdout()
    );
    assert!(run.calls.is_empty(), "nothing runs in a container");
}

#[test]
fn build_runtime_that_is_not_configured_for_the_target_is_an_error() {
    let yaml = format!(
        "{HEAD}runtimes:
  x86:
    target: {TARGET}
  arm:
    target: aarch64-unknown-linux-gnu
"
    );
    let dir = fresh(&yaml);
    let run = run_cli(dir.path(), &["build", "-r", "arm"], &no_stamps(), &[]);

    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(
        run.stderr()
            .contains("Runtime 'arm' is not configured for target 'x86_64-unknown-linux-gnu'"),
        "{}",
        run.stderr()
    );
    assert!(run.calls.is_empty());
}

#[test]
fn build_warns_about_a_compile_section_nothing_references() {
    let yaml = format!(
        "{HEAD}  compile:
    used:
      compile: used.sh
    orphan:
      compile: orphan.sh
runtimes:
  default:
    target: {TARGET}
    extensions:
      - app
extensions:
  app:
    version: 1.0.0
    types: [sysext]
    packages:
      app-pkg:
        compile: used
        install: used-install.sh
"
    );
    let dir = fresh(&yaml);
    let run = run_cli(dir.path(), &["build"], &no_stamps(), &[]);

    let text = run.text();
    assert!(
        text.contains("sdk.compile.orphan is not referenced by any extension, runtime kernel or runtime package in this build"),
        "{text}"
    );
    assert!(
        !text.contains("sdk.compile.used is not referenced"),
        "a referenced section is not reported:\n{text}"
    );
}

#[test]
fn build_extension_flag_builds_and_images_only_that_extension() {
    let seed = single_seed();
    let run = run_cli(seed.path(), &["build", "-e", "app"], &seed.all(), &[]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let out = run.stdout();
    assert!(
        out.contains("Building single extension 'app' for target 'x86_64-unknown-linux-gnu'"),
        "{out}"
    );
    assert!(
        pos(&out, "Step 1/2: Building extension 'app'")
            < pos(&out, "Step 2/2: Creating image for extension 'app'"),
        "{out}"
    );
    assert!(out.contains("Successfully built extension 'app'!"), "{out}");
    assert!(!out.contains("All components built"), "{out}");
    assert_eq!(
        stamps_written(&run),
        ["ext/app/build.stamp", "ext/app/image.stamp"]
    );
    let build = first_with(&run.calls, EXT_BUILD).expect("ext build ran");
    let image = first_with(&run.calls, EXT_IMAGE).expect("ext image ran");
    assert!(build < image);
    assert!(
        first_with(&run.calls, RUNTIME_BUILD).is_none(),
        "no runtime is built"
    );
}

#[test]
fn build_extension_flag_with_an_unknown_name_fails_naming_it() {
    let seed = single_seed();
    let run = run_cli(seed.path(), &["build", "-e", "ghost"], &seed.all(), &[]);

    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(
        run.stderr()
            .contains("Extension 'ghost' not found in local extensions or external dependencies"),
        "{}",
        run.stderr()
    );
    assert!(first_with(&run.calls, EXT_BUILD).is_none());
}

#[test]
fn build_extension_flag_stops_before_the_image_when_the_build_fails() {
    let seed = single_seed();
    let fails = [Fail {
        prefix: "exec",
        needle: EXT_BUILD,
        exit: 3,
        stderr: "boom: injected build failure\n",
    }];
    let run = run_cli(seed.path(), &["build", "-e", "app"], &seed.all(), &fails);

    assert_eq!(run.code(), Some(1), "{}", run.text());
    let text = run.text();
    assert!(text.contains("Failed to build extension 'app'"), "{text}");
    assert!(text.contains("boom: injected build failure"), "{text}");
    assert!(!text.contains("Step 2/2"), "{text}");
    assert!(first_with(&run.calls, EXT_IMAGE).is_none());
    assert!(!stamps_written(&run).contains(&"ext/app/build.stamp".to_string()));
}

#[test]
fn build_extension_flag_reports_a_failed_image_after_the_build_stamp_is_written() {
    let seed = single_seed();
    let fails = [Fail {
        prefix: "exec",
        needle: EXT_IMAGE,
        exit: 3,
        stderr: "boom: injected image failure\n",
    }];
    let run = run_cli(seed.path(), &["build", "-e", "app"], &seed.all(), &fails);

    assert_eq!(run.code(), Some(1), "{}", run.text());
    let text = run.text();
    assert!(
        text.contains("Failed to create image for extension 'app'"),
        "{text}"
    );
    assert!(text.contains("boom: injected image failure"), "{text}");
    assert!(
        !text.contains("Successfully built extension 'app'!"),
        "{text}"
    );
    let written = stamps_written(&run);
    assert!(
        written.contains(&"ext/app/build.stamp".to_string()),
        "{written:?}"
    );
    assert!(
        !written.contains(&"ext/app/image.stamp".to_string()),
        "{written:?}"
    );
}

#[test]
fn build_passes_container_args_to_every_container_run() {
    let seed = single_seed();
    let run = run_cli(
        seed.path(),
        &[
            "--no-stamps",
            "build",
            "--container-arg=--cap-add=NET_ADMIN",
        ],
        &seed.all(),
        &[],
    );

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let mut runs = 0;
    for call in run.calls.iter().filter(|c| c.argv[0] == "run") {
        runs += 1;
        assert!(
            call.argv.iter().any(|a| a == "--cap-add=NET_ADMIN"),
            "--container-arg reaches every container run: {:?}",
            call.argv
        );
    }
    assert!(runs > 0, "no container run recorded");
}

#[test]
fn build_sdk_arch_reaches_every_container_run() {
    let seed = single_seed();
    let run = run_cli(
        seed.path(),
        &["--no-stamps", "--sdk-arch", "aarch64", "build"],
        &seed.all(),
        &[],
    );

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let mut runs = 0;
    for call in run.calls.iter().filter(|c| c.argv[0] == "run") {
        runs += 1;
        assert!(
            call.argv
                .windows(2)
                .any(|w| w[0] == "--platform" && w[1] == "linux/arm64"),
            "--sdk-arch reaches every container run: {:?}",
            call.argv
        );
    }
    assert!(runs > 0, "no container run recorded");
}

#[test]
fn build_target_flag_builds_the_runtimes_of_that_target() {
    let yaml = format!(
        "{HEAD}runtimes:
  x86:
    target: {TARGET}
  arm:
    target: aarch64-unknown-linux-gnu
"
    );
    let dir = fresh(&yaml);
    let run = run_cli(
        dir.path(),
        &[
            "--no-stamps",
            "--target",
            "aarch64-unknown-linux-gnu",
            "build",
        ],
        &no_stamps(),
        &[],
    );

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let out = run.stdout();
    assert!(out.contains("Building 'arm' runtime"), "{out}");
    assert!(out.contains("Successfully built runtime 'arm'"), "{out}");
    assert!(!out.contains("'x86'"), "{out}");
    assert!(
        calls_with(&run.calls, RUNTIME_BUILD).iter().all(|c| c
            .argv
            .iter()
            .any(|a| a == "AVOCADO_TARGET=aarch64-unknown-linux-gnu")),
        "the runtime build runs for the requested target"
    );
}

const REMOTE_EXT_YAML: &str = "extensions:
  remote:
    version: 1.0.0
    types: [sysext]
    packages:
      rem-pkg: '*'
";

fn remote_config() -> String {
    format!(
        "{HEAD}runtimes:
  default:
    target: {TARGET}
    extensions:
      - remote
extensions:
  remote:
    source:
      type: path
      path: ./extdir
"
    )
}

fn remote_seed() -> &'static Seeded {
    static S: OnceLock<Seeded> = OnceLock::new();
    S.get_or_init(|| {
        Seeded::with_files(
            &remote_config(),
            &[("extdir/avocado.yaml", REMOTE_EXT_YAML)],
        )
    })
}

#[test]
fn build_json_builds_a_fetched_path_extension_before_the_runtime() {
    let seed = remote_seed();
    let run = run_cli(
        seed.path(),
        &["build", "--output", "json"],
        &seed.all(),
        &[],
    );

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let ev = events(&run);
    for name in ["ext build remote", "ext image remote"] {
        assert!(
            ev.iter()
                .any(|e| e["event"] == "task_registered" && e["name"] == name),
            "{name} registered"
        );
    }
    let image = step_at(&ev, "ext image remote", "success").expect("image succeeded");
    let rt = step_at(&ev, "runtime build default", "running").expect("runtime started");
    assert!(image < rt, "{image} {rt}");
    assert_eq!(
        stamps_written(&run),
        [
            "ext/remote/build.stamp",
            "ext/remote/image.stamp",
            "runtime/default/build.stamp"
        ]
    );
}

#[test]
fn build_json_extension_failure_shuts_the_renderer_down_and_exits_one() {
    let seed = remote_seed();
    let fails = [Fail {
        prefix: "exec",
        needle: EXT_BUILD,
        exit: 3,
        stderr: "boom: injected remote failure\n",
    }];
    let run = run_cli(
        seed.path(),
        &["build", "--output", "json"],
        &seed.all(),
        &fails,
    );

    assert_eq!(run.code(), Some(1), "{}", run.text());
    let ev = events(&run);
    assert!(
        step_at(&ev, "ext build remote", "failed").is_some(),
        "{ev:?}"
    );
    assert!(
        step_at(&ev, "runtime build default", "running").is_none(),
        "{ev:?}"
    );
    assert!(
        run.stderr().contains("boom: injected remote failure"),
        "{}",
        run.stderr()
    );
}

#[test]
fn build_with_an_unparsable_config_fails_naming_the_file() {
    let dir = fresh("runtimes: [unclosed\n");
    let run = run_cli(dir.path(), &["build"], &no_stamps(), &[]);

    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(run.stderr().contains("avocado.yaml"), "{}", run.stderr());
    assert!(run.calls.is_empty());
}

#[test]
fn build_without_an_sdk_image_fails_the_stamp_preflight_naming_the_key() {
    let yaml = format!(
        "default_target: {TARGET}
distro:
  channel: apollo-edge
  version: 0.1.0
runtimes:
  default:
    target: {TARGET}
"
    );
    let dir = fresh(&yaml);
    let run = run_cli(dir.path(), &["build"], &no_stamps(), &[]);

    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(
        run.stderr()
            .contains("No container image specified in config under 'sdk.image'"),
        "{}",
        run.stderr()
    );
    assert!(run.calls.is_empty());
}

/// A runtime whose legacy `packages` entry names extension `outer`, which in
/// turn names `nested`; neither is in the top-level `extensions:` map except
/// `outer`.
fn legacy_chain(outer_packages: &str) -> String {
    format!(
        "{HEAD}runtimes:
  default:
    target: {TARGET}
    packages:
      dep:
        extensions: outer
extensions:
  outer:
    version: 1.0.0
    types: [sysext]
    packages:
{outer_packages}"
    )
}

#[test]
fn build_extension_flag_finds_an_extension_named_by_a_nested_legacy_dependency() {
    let dir = fresh(&legacy_chain("      inner:\n        extensions: nested\n"));
    let run = run_cli(
        dir.path(),
        &["--no-stamps", "build", "-e", "nested"],
        &no_stamps(),
        &[],
    );

    // Found through runtime -> outer -> nested, so the build is attempted for
    // it (and fails because nothing defines `nested`), instead of reporting
    // that the extension does not exist.
    assert_eq!(run.code(), Some(1), "{}", run.text());
    let text = run.text();
    assert!(
        text.contains("Step 1/2: Building extension 'nested'"),
        "{text}"
    );
    assert!(
        text.contains("Failed to build extension 'nested'"),
        "{text}"
    );
    assert!(
        !text.contains("not found in local extensions or external dependencies"),
        "{text}"
    );
}

#[test]
fn build_extension_flag_reports_a_name_no_dependency_reaches() {
    let dir = fresh(&legacy_chain("      inner:\n        extensions: nested\n"));
    let run = run_cli(
        dir.path(),
        &["--no-stamps", "build", "-e", "stranger"],
        &no_stamps(),
        &[],
    );

    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(
        run.stderr().contains(
            "Extension 'stranger' not found in local extensions or external dependencies"
        ),
        "{}",
        run.stderr()
    );
}

#[test]
fn build_extension_flag_rejects_a_malformed_dependency_packages_block_with_a_hint() {
    for (packages, hint) in [
        (
            "      \"curl=1\"\n",
            "It looks like '=' was used instead of ':'",
        ),
        (
            "      - curl\n",
            "Expected a YAML mapping (key: value pairs).",
        ),
    ] {
        let dir = fresh(&legacy_chain(packages));
        let run = run_cli(
            dir.path(),
            &["--no-stamps", "build", "-e", "stranger"],
            &no_stamps(),
            &[],
        );

        assert_eq!(run.code(), Some(1), "{packages}: {}", run.text());
        let err = run.stderr();
        assert!(
            err.contains(
                "Invalid 'packages' format in extension 'outer': expected a mapping but got:"
            ),
            "{err}"
        );
        assert!(err.contains(hint), "{err}");
    }
}
