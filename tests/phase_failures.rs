//! Each delegated container phase of `install`, `build`, `provision` and
//! `sdk run` fails in turn; the command must exit non-zero, name the phase,
//! and write no success stamp.
//!
//! Escape pattern "failure or skip reported as success": a delegated phase
//! failed, the CLI still exited 0 and wrote its success stamp, and the next
//! run skipped the work. These tests run the built `avocado` binary against the
//! recording fake `docker` in tests/support, make exactly one container call
//! fail (a rule that matches the call's kind and a line of its script), and read
//! what the CLI printed and which calls it recorded afterwards.

#[path = "common/fake_engine.rs"]
mod fake_engine;

use fake_engine::{Call, FakeEngine};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::OnceLock;

const TARGET: &str = "x86_64-unknown-linux-gnu";

const CONFIG: &str = "default_target: x86_64-unknown-linux-gnu
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
  packages:
    avocado-sdk-toolchain: '*'
runtimes:
  default:
    target: x86_64-unknown-linux-gnu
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
";

/// What a container run prints: a kernel package for the kernel choice and
/// `NAME VERSION` rows for the installed-package queries.
const OK_OUT: &str = "kernel-6.12\navocado-sdk-toolchain 1.0-r0.x86_64\napp-pkg 1.0-r0.x86_64\navocado-runtime 1-r0.x86_64\n";

/// Which container call fails: a call whose arguments start with `prefix`
/// and whose arguments or stdin contain `needle`.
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

    fn text(&self) -> String {
        format!(
            "{}\n{}",
            String::from_utf8_lossy(&self.out.stdout),
            String::from_utf8_lossy(&self.out.stderr)
        )
    }
}

fn call_text(c: &Call) -> String {
    format!("{}\n{}", c.argv.join("\n"), c.stdin_text())
}

/// Index of the first recorded call matching a [`Fail`] selector.
fn find_call(calls: &[Call], prefix: &str, needle: &str) -> Option<usize> {
    let words: Vec<&str> = prefix.split(' ').collect();
    calls.iter().position(|c| {
        c.argv.len() >= words.len()
            && c.argv.iter().zip(&words).all(|(a, w)| a == w)
            && call_text(c).contains(needle)
    })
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

/// Run `avocado --offline <args>` in `project` against a fresh fake engine.
/// `stamps` is what the stamp-reading calls report as already on the volume;
/// with none, the fake prints nothing for them.
fn run_cli(
    project: &Path,
    args: &[&str],
    stamps: &BTreeMap<String, String>,
    fail: Option<&Fail>,
) -> Run {
    let engine = FakeEngine::new();
    let dir = engine.state_dir();
    let mut reader: String = stamps.iter().map(|(p, j)| format!("{p}:::{j}\n")).collect();
    reader += "sysroot:app:::yes\next_sysroot_tree:::/opt/_avocado/x\n";
    std::fs::write(dir.join("read.out"), reader).unwrap();
    std::fs::write(dir.join("run.out"), OK_OUT).unwrap();
    std::fs::write(dir.join("boom.err"), fail.map_or("", |f| f.stderr)).unwrap();
    let mut rules = String::new();
    if let Some(f) = fail {
        rules += &format!("{}\t{}\t-\tboom.err\t{}\n", f.prefix, f.exit, f.needle);
    }
    if !stamps.is_empty() {
        rules += "exec\t0\tread.out\t-\t.stamp:::\nrun\t0\tread.out\t-\t.stamp:::\n";
    }
    rules += "run\t0\trun.out\n";
    std::fs::write(dir.join("rules"), rules).unwrap();

    let mut argv = vec!["--offline"];
    argv.extend_from_slice(args);
    let out = engine
        .command(env!("CARGO_BIN_EXE_avocado"), &argv)
        .env("AVOCADO_REPO_URL", "http://127.0.0.1:9")
        .current_dir(project)
        .output()
        .expect("run avocado");
    Run {
        out,
        calls: engine.calls(),
    }
}

fn fresh_project() -> tempfile::TempDir {
    let project = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("avocado.yaml"), CONFIG).unwrap();
    project
}

/// A project whose install and build have been run to completion, with the
/// stamps each step wrote in the order the steps wrote them. A later command
/// is handed the stamps of everything before the phase under test, so it
/// reaches that phase instead of stopping on "dependencies not satisfied".
struct Scenario {
    project: PathBuf,
    /// Stamps by the step that wrote them: install, then each `build` pass.
    layers: Vec<BTreeMap<String, String>>,
}

fn scenario() -> &'static Scenario {
    static S: OnceLock<Scenario> = OnceLock::new();
    S.get_or_init(|| {
        // The project path is part of every stamp's input hash, so the seed
        // runs and the runs under test must share one directory. It lives as
        // long as the test process.
        let project = fresh_project().keep();
        let mut layers: Vec<BTreeMap<String, String>> = Vec::new();
        let mut seen = BTreeMap::new();
        for (args, passes) in [(&["install"][..], 1), (&["build"][..], 6)] {
            for _ in 0..passes {
                let run = run_cli(&project, args, &seen, None);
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
        Scenario { project, layers }
    })
}

impl Scenario {
    /// Stamps from the layers before the one that wrote `stamp`.
    fn before(&self, stamp: &str) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for layer in &self.layers {
            if layer.contains_key(stamp) {
                return out;
            }
            out.extend(layer.clone());
        }
        panic!(
            "no seed run wrote {stamp}: {:?}",
            self.layers
                .iter()
                .map(|l| l.keys().collect::<Vec<_>>())
                .collect::<Vec<_>>()
        );
    }

    fn all(&self) -> BTreeMap<String, String> {
        self.layers.iter().flat_map(|l| l.clone()).collect()
    }
}

/// Where the stamps a case starts from come from.
enum Seed {
    /// A fresh project and a volume with no stamps.
    Fresh,
    /// A project whose earlier steps already ran: every stamp written before
    /// the named one.
    Before(&'static str),
    /// Every stamp the seed runs wrote.
    All,
}

struct Case {
    args: &'static [&'static str],
    seed: Seed,
    fail: Fail,
    /// The exit status the CLI must return.
    code: i32,
    /// Text the CLI must print, naming the failed phase.
    names: &'static [&'static str],
    /// A call (prefix, needle) that must have run before the failing one, so
    /// the case is known to fail the phase it says and not an earlier one.
    earlier: (&'static str, &'static str),
    /// Stamps that may still be written after the failing call (a sibling task
    /// that finished on its own); any other stamp write after it is a bug.
    sibling_stamps: &'static [&'static str],
    lock: Lock,
    /// No container call but teardown follows the failing one.
    quiet_after: bool,
}

/// What the failed command may leave in `avocado.lock`.
enum Lock {
    /// Not checked: the project already held a lock from the seed runs.
    Unchecked,
    /// Nothing: the failure came before the lock is written.
    Absent,
    /// Whatever finished before the failure may be pinned, but none of these
    /// entries, each a key path under the target: the lock records a component
    /// only once it has installed.
    Lacks(&'static [&'static [&'static str]]),
}

fn check(case: &Case) {
    let fresh;
    let (project, stamps): (&Path, BTreeMap<String, String>) = match &case.seed {
        Seed::Fresh => {
            fresh = fresh_project();
            (fresh.path(), BTreeMap::new())
        }
        Seed::Before(stamp) => (&scenario().project, scenario().before(stamp)),
        Seed::All => (&scenario().project, scenario().all()),
    };
    let run = run_cli(project, case.args, &stamps, Some(&case.fail));
    let text = run.text();

    let failed = find_call(&run.calls, case.fail.prefix, case.fail.needle)
        .unwrap_or_else(|| panic!("the injected failure was never reached; output:\n{text}"));
    let (prefix, needle) = case.earlier;
    let earlier = find_call(&run.calls, prefix, needle).unwrap_or_else(|| {
        panic!("no call `{prefix}` containing `{needle}` ran before the failure")
    });
    assert!(
        earlier < failed,
        "`{needle}` ran at call {earlier}, after the failing call at {failed}"
    );

    assert_eq!(run.code(), Some(case.code), "exit status; output:\n{text}");
    for name in case.names {
        assert!(
            text.contains(name),
            "output does not name the phase with `{name}`:\n{text}"
        );
    }

    let mut late = BTreeMap::new();
    harvest(&run.calls[failed..], &mut late);
    let late: Vec<&String> = late
        .keys()
        .filter(|p| !case.sibling_stamps.contains(&p.as_str()))
        .collect();
    assert!(
        late.is_empty(),
        "stamps written at or after the failed call: {late:?}"
    );

    if case.quiet_after {
        let more: Vec<&Vec<String>> = run.calls[failed + 1..]
            .iter()
            .map(|c| &c.argv)
            .filter(|a| !matches!(a[0].as_str(), "rm" | "volume" | "inspect" | "ps"))
            .collect();
        assert!(
            more.is_empty(),
            "calls ran after the failed phase: {more:?}"
        );
    }

    let lock = project.join("avocado.lock");
    match &case.lock {
        Lock::Unchecked => {}
        Lock::Absent => assert!(
            !lock.exists(),
            "a failed run left avocado.lock: {:?}\n{text}",
            std::fs::read_to_string(&lock)
        ),
        Lock::Lacks(paths) => {
            let Ok(body) = std::fs::read_to_string(&lock) else {
                return;
            };
            let json: serde_json::Value = serde_json::from_str(&body).unwrap();
            for path in *paths {
                let mut at = &json["targets"][TARGET];
                for key in *path {
                    at = &at[*key];
                }
                assert!(
                    at.is_null(),
                    "the lock pins {path:?}, which never finished installing: {body}"
                );
            }
        }
    }
}

const BOOM: &str = "boom: injected phase failure\n";

mod install {
    use super::*;

    fn case(
        prefix: &'static str,
        needle: &'static str,
        earlier: (&'static str, &'static str),
        names: &'static [&'static str],
        lock: Lock,
    ) -> Case {
        Case {
            args: &["install"],
            seed: Seed::Fresh,
            fail: Fail {
                prefix,
                needle,
                exit: 3,
                stderr: BOOM,
            },
            code: 1,
            names,
            earlier,
            sibling_stamps: &[],
            lock,
            quiet_after: false,
        }
    }

    #[test]
    fn sdk_init() {
        check(&case(
            "run --platform",
            "ext-rpm-config-scripts/contract",
            ("volume create", ""),
            &[
                "Failed to install SDK dependencies",
                "Failed to initialize SDK environment.",
            ],
            Lock::Absent,
        ));
    }

    #[test]
    fn sdk_sync() {
        check(&case(
            "run --platform",
            "distro-sync",
            ("run --platform", "ext-rpm-config-scripts/contract"),
            &["Failed to install SDK dependencies"],
            Lock::Absent,
        ));
    }

    #[test]
    fn sdk_bootstrap() {
        check(&case(
            "run --platform",
            "avocado-sdk-bootstrap",
            ("run --platform", "distro-sync"),
            &["Failed to install SDK dependencies"],
            Lock::Absent,
        ));
    }

    #[test]
    fn sdk_packages() {
        let mut c = case(
            "run --platform",
            "avocado-sdk-toolchain",
            ("run --platform", "avocado-sdk-bootstrap"),
            &["Failed to install SDK dependencies"],
            Lock::Lacks(&[&["sdk"]]),
        );
        // The rootfs and initramfs sysroots install beside the SDK packages.
        c.sibling_stamps = &["rootfs/install.stamp", "initramfs/install.stamp"];
        check(&c);
    }

    #[test]
    fn rootfs_sysroot() {
        let mut c = case(
            "run --platform",
            "rm -rf \"$AVOCADO_PREFIX/rootfs\"",
            ("run --platform", "avocado-sdk-toolchain"),
            &["rootfs"],
            // The SDK step already pinned the sysroot package sets.
            Lock::Unchecked,
        );
        c.sibling_stamps = &["initramfs/install.stamp"];
        check(&c);
    }

    #[test]
    fn initramfs_sysroot() {
        let mut c = case(
            "run --platform",
            "rm -rf \"$AVOCADO_PREFIX/initramfs\"",
            ("run --platform", "avocado-sdk-toolchain"),
            &["initramfs"],
            Lock::Unchecked,
        );
        c.sibling_stamps = &["rootfs/install.stamp"];
        check(&c);
    }

    #[test]
    fn kernel_selection() {
        check(&case(
            "run --platform",
            "repoquery 'kernel-*'",
            ("run --platform", "avocado-sdk-bootstrap"),
            &["Failed to install SDK dependencies"],
            Lock::Absent,
        ));
    }

    #[test]
    fn rootfs_modules() {
        let mut c = case(
            "run --platform",
            "-b $AVOCADO_PREFIX/rootfs",
            ("run --platform", "avocado-sdk-toolchain"),
            &["rootfs"],
            Lock::Unchecked,
        );
        c.sibling_stamps = &["initramfs/install.stamp"];
        check(&c);
    }

    #[test]
    fn initramfs_modules() {
        let mut c = case(
            "run --platform",
            "-b $AVOCADO_PREFIX/initramfs",
            ("run --platform", "avocado-sdk-toolchain"),
            &["initramfs"],
            Lock::Unchecked,
        );
        c.sibling_stamps = &["rootfs/install.stamp"];
        check(&c);
    }

    #[test]
    fn extension_sysroot() {
        check(&case(
            "exec",
            "cp -rf $AVOCADO_PREFIX/rootfs/var/lib/rpm $AVOCADO_EXT_SYSROOTS/app/var/lib",
            ("run --platform", "avocado-sdk-toolchain"),
            &[
                "Failed to create sysroot for extension 'app'.",
                "ext install app failed",
            ],
            Lock::Lacks(&[&["kernel-versions", "runtimes/default/extensions/app"]]),
        ));
    }

    #[test]
    fn extension_packages() {
        check(&case(
            "exec",
            "app-pkg",
            (
                "exec",
                "cp -rf $AVOCADO_PREFIX/rootfs/var/lib/rpm $AVOCADO_EXT_SYSROOTS/app/var/lib",
            ),
            &[
                "Failed to install dependencies for extension 'app'.",
                "ext install app failed",
            ],
            Lock::Lacks(&[&["kernel-versions", "runtimes/default/extensions/app"]]),
        ));
    }

    #[test]
    fn runtime_packages() {
        check(&case(
            "exec",
            "distro-sync",
            ("exec", "app-pkg"),
            &[
                "Failed to install packages for runtime 'default'",
                "runtime install default failed",
            ],
            Lock::Lacks(&[&["kernel-versions", "runtimes/default"]]),
        ));
    }
}

mod build {
    use super::*;

    fn case(
        stamp: &'static str,
        needle: &'static str,
        earlier: (&'static str, &'static str),
        names: &'static [&'static str],
    ) -> Case {
        Case {
            args: &["build"],
            seed: Seed::Before(stamp),
            fail: Fail {
                prefix: "exec",
                needle,
                exit: 3,
                stderr: BOOM,
            },
            code: 1,
            names,
            earlier,
            sibling_stamps: &[],
            lock: Lock::Unchecked,
            quiet_after: false,
        }
    }

    #[test]
    fn stamp_check() {
        let mut c = case(
            "ext/app/build.stamp",
            "ext/app/install.stamp:::",
            ("run -d", "sleep 86400"),
            &[
                "Container command failed",
                "Cannot build - dependencies not satisfied",
            ],
        );
        c.seed = Seed::All;
        check(&c);
    }

    #[test]
    fn extension_build() {
        check(&case(
            "ext/app/build.stamp",
            "AVOCADO_ON_MERGE",
            ("exec", "ext/app/build.stamp:::"),
            &["ext build app failed"],
        ));
    }

    #[test]
    fn extension_image() {
        check(&case(
            "ext/app/image.stamp",
            "Created extension image",
            ("exec", "ext/app/image.stamp:::"),
            &["ext image app failed"],
        ));
    }

    #[test]
    fn runtime_build() {
        check(&case(
            "runtime/default/build.stamp",
            "Removed stale image",
            ("exec", "rootfs/default/image.stamp:::"),
            &["Failed to build runtime 'default'"],
        ));
    }
}

mod provision {
    use super::*;

    fn case(stderr: &'static str, names: &'static [&'static str]) -> Case {
        Case {
            args: &["provision", "default"],
            seed: Seed::All,
            fail: Fail {
                prefix: "run --platform",
                needle: "avocado-provision-x86_64-unknown-linux-gnu default",
                exit: 1,
                stderr,
            },
            code: 1,
            names,
            earlier: ("exec", "runtime/default/build.stamp:::"),
            sibling_stamps: &[],
            lock: Lock::Unchecked,
            quiet_after: true,
        }
    }

    #[test]
    fn stamp_check() {
        let mut c = case(BOOM, &["Failed to check stamps"]);
        c.fail.needle = "runtime/default/build.stamp:::";
        c.fail.prefix = "exec";
        c.earlier = ("run -d", "sleep 86400");
        check(&c);
    }

    #[test]
    fn provision_hook() {
        check(&case(BOOM, &["Failed to provision runtime"]));
    }

    #[test]
    fn device_write_declined() {
        check(&case(
            "Write to /dev/sdx cancelled. The device was not changed.\n",
            &["Failed to provision runtime", "The device was not changed."],
        ));
    }
}

mod sdk_run {
    use super::*;

    #[test]
    fn command() {
        check(&Case {
            args: &["sdk", "run", "-E", "true"],
            seed: Seed::Fresh,
            fail: Fail {
                prefix: "exec",
                needle: ". avocado-env",
                exit: 7,
                stderr: BOOM,
            },
            code: 1,
            names: &["SDK command failed"],
            earlier: ("run -d", "sleep 86400"),
            sibling_stamps: &[],
            lock: Lock::Unchecked,
            quiet_after: false,
        });
    }
}

/// The same commands without a failure write the stamps the cases above say
/// were not written, so those assertions are not vacuous.
mod controls {
    use super::*;

    fn stamps_written(run: &Run) -> Vec<String> {
        let mut got = BTreeMap::new();
        harvest(&run.calls, &mut got);
        got.into_keys().collect()
    }

    #[test]
    fn install_writes_its_stamps_and_lock() {
        let project = fresh_project();
        let run = run_cli(project.path(), &["install"], &BTreeMap::new(), None);
        assert_eq!(run.code(), Some(0), "{}", run.text());
        let written = stamps_written(&run);
        for stamp in [
            "sdk/x86_64/install.stamp",
            "rootfs/install.stamp",
            "initramfs/install.stamp",
            "ext/app/install.stamp",
            "runtime/default/install.stamp",
        ] {
            assert!(
                written.iter().any(|w| w == stamp),
                "no {stamp} in {written:?}"
            );
        }
        assert!(project.path().join("avocado.lock").exists());
    }

    #[test]
    fn build_writes_its_stamps() {
        let written: Vec<&String> = scenario().layers.iter().flat_map(|l| l.keys()).collect();
        for stamp in [
            "ext/app/build.stamp",
            "ext/app/image.stamp",
            "runtime/default/build.stamp",
        ] {
            assert!(
                written.iter().any(|w| *w == stamp),
                "no {stamp} in {written:?}"
            );
        }
    }

    #[test]
    fn provision_writes_its_stamp() {
        let s = scenario();
        let run = run_cli(&s.project, &["provision", "default"], &s.all(), None);
        assert_eq!(run.code(), Some(0), "{}", run.text());
        assert_eq!(stamps_written(&run), ["runtime/default/provision.stamp"]);
    }
}
