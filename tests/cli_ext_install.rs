//! `avocado ext install`: the per-extension sysroot installer.
//!
//! Every test runs the built binary against the recording fake `docker` in
//! tests/support and asserts on the exit status, the exact messages, the
//! recorded container scripts, the lock file and the stamps written.
//! `--offline` plus a loopback `AVOCADO_REPO_URL` keeps the feed probe off the
//! network.

#[path = "common/fake_engine.rs"]
mod fake_engine;

use fake_engine::{Call, FakeEngine};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Output;

const TARGET: &str = "x86_64-unknown-linux-gnu";

/// What a container run prints: a kernel package for the kernel choice and
/// `NAME VERSION` rows for the installed-package queries.
const OK_OUT: &str = "kernel-6.12\napp-pkg 1.0-r0.x86_64\n";

const HEAD: &str = "default_target: x86_64-unknown-linux-gnu
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
  packages:
    avocado-sdk-toolchain: '*'
";

/// The rpm-database probe `ext install` runs for `app` on its own, and which
/// the batch stamp read repeats inside a longer script.
const APP_PROBE: &str = "[ -d \"$AVOCADO_EXT_SYSROOTS/app/var/lib/rpm\" ]";
/// Only the dnf transaction carries this: it disables the target-ext repo.
const DNF_NEEDLE: &str = "--disablerepo=${AVOCADO_TARGET}-target-ext";

/// One extension `app` with a package, and no runtimes.
fn single() -> String {
    format!(
        "{HEAD}extensions:
  app:
    version: 1.0.0
    types: [sysext]
    packages:
      app-pkg: '*'
"
    )
}

/// `app` depends on `lib`, which is not named on the command line.
fn chain() -> String {
    format!(
        "{HEAD}extensions:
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

fn stamps_written(run: &Run) -> BTreeMap<String, String> {
    let mut got = BTreeMap::new();
    harvest(&run.calls, &mut got);
    got
}

/// How one run is wired: what the stamp-reading call reports as already on the
/// volume, which sysroots the rpm-database probe finds, and which scripts fail.
#[derive(Default)]
struct Setup<'a> {
    stamps: BTreeMap<String, String>,
    /// Extensions whose rpm database is seeded; the standalone probe for any
    /// other extension exits 1.
    seeded: &'a [&'a str],
    fails: &'a [Fail],
    /// Output of every other container run.
    run_out: Option<&'a str>,
    /// Make the batch stamp read itself fail.
    batch_fails: bool,
}

/// Run `avocado --offline <args>` in `project` against a fresh fake engine.
fn run_cli(project: &Path, args: &[&str], setup: &Setup) -> Run {
    let engine = FakeEngine::new();
    let dir = engine.state_dir();
    let mut reader: String = setup
        .stamps
        .iter()
        .map(|(p, j)| format!("{p}:::{j}\n"))
        .collect();
    for ext in ["app", "lib", "other"] {
        if !setup
            .stamps
            .contains_key(&format!("ext/{ext}/install.stamp"))
        {
            reader += &format!("ext/{ext}/install.stamp:::null\n");
        }
    }
    for ext in setup.seeded {
        reader += &format!("sysroot:{ext}:::yes\nseeded:{ext}:::yes\n");
    }
    std::fs::write(dir.join("read.out"), reader).unwrap();
    std::fs::write(dir.join("run.out"), setup.run_out.unwrap_or(OK_OUT)).unwrap();
    let mut rules = String::new();
    if setup.batch_fails {
        rules += "exec\t1\t-\t-\tprintf 'sysroot:\n";
    }
    rules += "exec\t0\tread.out\t-\tprintf 'sysroot:\n";
    for (i, f) in setup.fails.iter().enumerate() {
        std::fs::write(dir.join(format!("boom{i}.err")), f.stderr).unwrap();
        rules += &format!("{}\t{}\t-\tboom{i}.err\t{}\n", f.prefix, f.exit, f.needle);
    }
    for ext in ["app", "lib", "other"] {
        if !setup.seeded.contains(&ext) {
            rules +=
                &format!("exec\t1\t-\t-\t[ -d \"$AVOCADO_EXT_SYSROOTS/{ext}/var/lib/rpm\" ]\n");
        }
    }
    rules += "exec\t0\trun.out\n";
    rules += "run\t0\trun.out\n";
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

fn fresh(yaml: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("avocado.yaml"), yaml).unwrap();
    dir
}

fn lock_json(project: &Path) -> serde_json::Value {
    let body = std::fs::read_to_string(project.join("avocado.lock")).expect("avocado.lock");
    serde_json::from_str(&body).expect("avocado.lock is JSON")
}

/// The calls that run a script containing `needle`, with their indices.
fn scripts<'a>(run: &'a Run, needle: &str) -> Vec<(usize, &'a Call)> {
    run.calls
        .iter()
        .enumerate()
        .filter(|(_, c)| c.argv[0] == "exec" && call_text(c).contains(needle))
        .collect()
}

fn lock_ext_packages(project: &Path, scope: &str, ext: &str) -> serde_json::Value {
    lock_json(project)["targets"][TARGET][scope][ext]["packages"].clone()
}

const STAMP: &str = "STAMP_EOF";
const CLEAN_APP: &str = "rm -rf \"$AVOCADO_EXT_SYSROOTS/app\"";
const DROP_RPMDB_APP: &str = "rm -rf \"$AVOCADO_EXT_SYSROOTS/app/var/lib/rpm\"";
const SETUP_APP: &str =
    "cp -rf $AVOCADO_PREFIX/rootfs/var/lib/rpm $AVOCADO_EXT_SYSROOTS/app/var/lib";

/// A first install into a sysroot nobody has seeded.
fn first_install(project: &Path) -> Run {
    run_cli(project, &["ext", "install", "app"], &Setup::default())
}

#[test]
fn fresh_install_seeds_from_the_rootfs_then_installs_the_packages_then_stamps() {
    let dir = fresh(&single());
    let run = first_install(dir.path());

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let out = run.stdout();
    assert!(out.contains("Installing 1 extension(s): app."), "{out}");
    assert!(
        out.contains("Created sysroot for extension 'app'."),
        "{out}"
    );
    assert!(out.contains("Installed 1 extension(s)."), "{out}");

    let probe = scripts(&run, APP_PROBE);
    let setup = scripts(&run, SETUP_APP);
    let dnf = scripts(&run, DNF_NEEDLE);
    let stamp = scripts(&run, STAMP);
    assert_eq!(setup.len(), 1, "one seed of the new sysroot");
    assert_eq!(dnf.len(), 1, "one dnf transaction");
    assert_eq!(stamp.len(), 1, "one install stamp write");
    // The batch read repeats the probe test, so more than one script has it.
    assert!(
        probe.iter().any(|(i, _)| *i < setup[0].0),
        "probe before seed"
    );
    assert!(setup[0].0 < dnf[0].0, "seed before the dnf transaction");
    assert!(dnf[0].0 < stamp[0].0, "dnf transaction before the stamp");

    let text = call_text(dnf[0].1);
    assert!(
        text.contains("--installroot=$AVOCADO_EXT_SYSROOTS/app"),
        "installs into the extension sysroot"
    );
    assert!(
        text.contains("    install \\\n    -y \\\n    app-pkg\n"),
        "non-interactive install of the declared package, got:\n{text}"
    );
    assert_eq!(
        lock_ext_packages(dir.path(), "extensions", "app")["app-pkg"],
        "1.0-r0.x86_64",
        "the lock records the installed version"
    );
    assert_eq!(
        lock_json(dir.path())["targets"][TARGET]["kernel-versions"]["extensions/app"],
        "6.12",
        "the resolved kernel is pinned"
    );
    assert!(
        stamps_written(&run).contains_key("ext/app/install.stamp"),
        "the install stamp is written"
    );
}

#[test]
fn the_install_stamp_write_also_drops_the_build_and_image_stamps() {
    let dir = fresh(&single());
    let run = first_install(dir.path());

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let stamp = scripts(&run, STAMP);
    let text = call_text(stamp[0].1);
    let build = text.find("rm -f \"$AVOCADO_PREFIX/.stamps/\"'ext/app/build.stamp'");
    let image = text.find("rm -f \"$AVOCADO_PREFIX/.stamps/\"'ext/app/image.stamp'");
    let write = text
        .find("<< 'STAMP_EOF'")
        .or_else(|| text.find("<< STAMP_EOF"));
    let (build, image, write) = (
        build.expect("build stamp dropped"),
        image.expect("image stamp dropped"),
        write.expect("install stamp written"),
    );
    assert!(
        build < write && image < write,
        "stamps dropped before the write"
    );
}

#[test]
fn an_existing_sysroot_with_no_install_stamp_is_cleaned_and_reseeded() {
    let (dir, _) = installed();
    let setup = Setup {
        seeded: &["app"],
        ..Default::default()
    };
    let run = run_cli(dir.path(), &["ext", "install", "app"], &setup);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let clean = scripts(&run, CLEAN_APP);
    let seed = scripts(&run, SETUP_APP);
    let dnf = scripts(&run, DNF_NEEDLE);
    assert_eq!(clean.len(), 1, "the sysroot is cleaned once");
    assert_eq!(seed.len(), 1, "a cleaned sysroot is seeded again");
    assert!(
        clean[0].0 < seed[0].0 && seed[0].0 < dnf[0].0,
        "clean, seed, install"
    );
    let text = call_text(clean[0].1);
    assert!(
        text.contains("'ext/app/build.stamp'") && text.contains("'ext/app/image.stamp'"),
        "a clean drops the stamps that vouch for what it removed: {text}"
    );
}

#[test]
fn no_stamps_installs_over_an_existing_sysroot_without_clean_seed_or_stamp() {
    let (dir, _) = installed();
    let setup = Setup {
        seeded: &["app"],
        ..Default::default()
    };
    let run = run_cli(
        dir.path(),
        &["--no-stamps", "ext", "install", "app"],
        &setup,
    );

    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        scripts(&run, "printf 'sysroot:").is_empty(),
        "no stamp read"
    );
    assert!(scripts(&run, CLEAN_APP).is_empty(), "no clean");
    assert!(
        scripts(&run, SETUP_APP).is_empty(),
        "the sysroot exists: no seed"
    );
    assert_eq!(scripts(&run, DNF_NEEDLE).len(), 1, "packages are installed");
    assert!(scripts(&run, STAMP).is_empty(), "no stamp is written");
    assert!(
        !run.stdout().contains("Created sysroot"),
        "{}",
        run.stdout()
    );
}

#[test]
fn a_batch_stamp_read_that_fails_installs_everything() {
    let (dir, _) = installed();
    let setup = Setup {
        seeded: &["app"],
        batch_fails: true,
        ..Default::default()
    };
    let run = run_cli(dir.path(), &["ext", "install", "app"], &setup);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    // Nothing was read, so the previous contract is unknown: no clean.
    assert!(scripts(&run, CLEAN_APP).is_empty());
    assert_eq!(scripts(&run, DNF_NEEDLE).len(), 1);
    assert_eq!(scripts(&run, STAMP).len(), 1);
}

/// Stamps from a completed first install, with the project it ran in.
fn installed() -> (tempfile::TempDir, BTreeMap<String, String>) {
    installed_from(&single())
}

fn installed_from(yaml: &str) -> (tempfile::TempDir, BTreeMap<String, String>) {
    let dir = fresh(yaml);
    let run = first_install(dir.path());
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let stamps = stamps_written(&run);
    assert!(stamps.contains_key("ext/app/install.stamp"));
    (dir, stamps)
}

#[test]
fn an_unchanged_extension_with_a_current_stamp_is_skipped() {
    let (dir, stamps) = installed();
    let setup = Setup {
        stamps,
        seeded: &["app"],
        ..Default::default()
    };
    let run = run_cli(dir.path(), &["ext", "install", "app"], &setup);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let out = run.stdout();
    assert!(out.contains("Extension 'app' is up to date."), "{out}");
    assert!(out.contains("Installed 1 extension(s)."), "{out}");
    assert!(scripts(&run, DNF_NEEDLE).is_empty(), "no dnf transaction");
    assert!(scripts(&run, CLEAN_APP).is_empty(), "no clean");
    assert!(
        scripts(&run, STAMP).is_empty(),
        "the stamp is left as it was"
    );
    assert!(
        scripts(&run, "Dropped stale per-runtime").is_empty(),
        "a skipped install leaves the per-runtime trees alone"
    );
}

#[test]
fn a_current_stamp_over_a_missing_rpm_database_is_not_skipped() {
    let (dir, stamps) = installed();
    let setup = Setup {
        stamps,
        seeded: &[],
        ..Default::default()
    };
    let run = run_cli(dir.path(), &["ext", "install", "app"], &setup);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(!run.stdout().contains("is up to date"), "{}", run.stdout());
    assert_eq!(scripts(&run, DNF_NEEDLE).len(), 1, "reinstalled");
}

#[test]
fn a_stamp_whose_inputs_changed_is_not_skipped() {
    let (dir, stamps) = installed();
    std::fs::write(
        dir.path().join("avocado.yaml"),
        single().replace("app-pkg: '*'", "app-pkg: '*'\n      added-pkg: '*'"),
    )
    .unwrap();
    let setup = Setup {
        stamps,
        seeded: &["app"],
        ..Default::default()
    };
    let run = run_cli(dir.path(), &["ext", "install", "app"], &setup);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(!run.stdout().contains("is up to date"), "{}", run.stdout());
    assert_eq!(scripts(&run, DNF_NEEDLE).len(), 1, "reinstalled");
}

#[test]
fn force_reinstalls_an_extension_whose_stamp_is_current() {
    let (dir, stamps) = installed();
    let setup = Setup {
        stamps,
        seeded: &["app"],
        ..Default::default()
    };
    let run = run_cli(dir.path(), &["ext", "install", "-f", "app"], &setup);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(!run.stdout().contains("is up to date"), "{}", run.stdout());
    assert_eq!(
        scripts(&run, CLEAN_APP).len(),
        1,
        "--force clears the sysroot"
    );
    assert_eq!(scripts(&run, SETUP_APP).len(), 1, "and seeds it again");
    assert_eq!(scripts(&run, DNF_NEEDLE).len(), 1);
}

#[test]
fn dnf_args_reach_the_transaction_and_mark_the_stamp_nonstandard() {
    let (dir, stamps) = installed();
    let setup = Setup {
        stamps,
        seeded: &["app"],
        ..Default::default()
    };
    let run = run_cli(
        dir.path(),
        &["ext", "install", "--dnf-arg=--nogpgcheck", "app"],
        &setup,
    );

    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(!run.stdout().contains("is up to date"), "{}", run.stdout());
    let dnf = scripts(&run, DNF_NEEDLE);
    assert_eq!(dnf.len(), 1);
    assert!(
        call_text(dnf[0].1).contains(" '--nogpgcheck' "),
        "dnf arg passed"
    );
    let written = stamps_written(&run);
    let stamp: serde_json::Value =
        serde_json::from_str(&written["ext/app/install.stamp"]).expect("stamp JSON");
    assert_eq!(
        stamp["outputs"]["nonstandard_options"], true,
        "the stamp records that the transaction was not the standard one"
    );

    // A plain install must not trust that stamp.
    let mut next = BTreeMap::new();
    next.insert(
        "ext/app/install.stamp".to_string(),
        written["ext/app/install.stamp"].clone(),
    );
    let setup = Setup {
        stamps: next,
        seeded: &["app"],
        ..Default::default()
    };
    let plain = run_cli(dir.path(), &["ext", "install", "app"], &setup);
    assert_eq!(plain.code(), Some(0), "{}", plain.text());
    assert!(
        !plain.stdout().contains("is up to date"),
        "{}",
        plain.stdout()
    );
    assert_eq!(scripts(&plain, DNF_NEEDLE).len(), 1, "reinstalled over it");
}

#[test]
fn a_package_missing_from_the_config_cleans_the_sysroot_before_reinstalling() {
    let dir = fresh(&single().replace(
        "      app-pkg: '*'\n",
        "      app-pkg: '*'\n      extra-pkg: '*'\n",
    ));
    let both = "kernel-6.12\napp-pkg 1.0-r0.x86_64\nextra-pkg 2.0-r0.x86_64\n";
    let first = run_cli(
        dir.path(),
        &["ext", "install", "app"],
        &Setup {
            run_out: Some(both),
            ..Default::default()
        },
    );
    assert_eq!(first.code(), Some(0), "{}", first.text());
    assert_eq!(
        lock_ext_packages(dir.path(), "extensions", "app")["extra-pkg"],
        "2.0-r0.x86_64"
    );

    std::fs::write(dir.path().join("avocado.yaml"), single()).unwrap();
    let run = run_cli(
        dir.path(),
        &["--no-stamps", "ext", "install", "app"],
        &Setup {
            seeded: &["app"],
            ..Default::default()
        },
    );

    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.stdout().contains(
            "Packages removed from extension 'app': extra-pkg. Cleaning sysroot for fresh install."
        ),
        "{}",
        run.stdout()
    );
    assert_eq!(scripts(&run, CLEAN_APP).len(), 1, "the sysroot is cleaned");
    let packages = lock_ext_packages(dir.path(), "extensions", "app");
    assert!(
        packages["extra-pkg"].is_null(),
        "the lock drops it: {packages}"
    );
    assert_eq!(packages["app-pkg"], "1.0-r0.x86_64", "and keeps the rest");
}

fn dnf_fails() -> Fail {
    Fail {
        prefix: "exec",
        needle: DNF_NEEDLE,
        exit: 1,
        stderr: "dnf exploded\n",
    }
}

#[test]
fn a_failed_dnf_transaction_fails_the_install_and_takes_back_the_seeded_database() {
    let dir = fresh(&single());
    let fails = [dnf_fails()];
    let run = run_cli(
        dir.path(),
        &["ext", "install", "app"],
        &Setup {
            fails: &fails,
            ..Default::default()
        },
    );

    assert_eq!(run.code(), Some(1), "{}", run.text());
    let err = run.stderr();
    assert!(
        err.contains("Failed to install dependencies for extension 'app'."),
        "{err}"
    );
    assert!(
        err.contains("Error: Failed to install extension 'app'"),
        "{err}"
    );
    assert!(
        !run.stdout().contains("Installed 1 extension(s)."),
        "{}",
        run.stdout()
    );
    assert_eq!(
        scripts(&run, DROP_RPMDB_APP).len(),
        1,
        "the database this call seeded is removed"
    );
    assert!(
        scripts(&run, STAMP).is_empty(),
        "no stamp for a failed install"
    );
    assert!(
        !dir.path().join("avocado.lock").exists(),
        "a failed install saves no lock"
    );
}

#[test]
fn a_failed_dnf_transaction_over_an_existing_sysroot_leaves_its_database_alone() {
    let (dir, _) = installed();
    let fails = [dnf_fails()];
    let run = run_cli(
        dir.path(),
        &["--no-stamps", "ext", "install", "app"],
        &Setup {
            seeded: &["app"],
            fails: &fails,
            ..Default::default()
        },
    );

    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(scripts(&run, DROP_RPMDB_APP).is_empty(), "{}", run.text());
}

#[test]
fn a_database_that_cannot_be_taken_back_is_reported_with_the_clean_command() {
    let dir = fresh(&single());
    let fails = [
        dnf_fails(),
        Fail {
            prefix: "exec",
            needle: DROP_RPMDB_APP,
            exit: 1,
            stderr: "busy\n",
        },
    ];
    let run = run_cli(
        dir.path(),
        &["ext", "install", "app"],
        &Setup {
            fails: &fails,
            ..Default::default()
        },
    );

    assert_eq!(run.code(), Some(1), "{}", run.text());
    let text = run.text();
    assert!(
        text.contains("Could not remove the seeded rpm database for extension 'app'"),
        "{text}"
    );
    assert!(
        text.contains("Run 'avocado ext clean app' before retrying."),
        "{text}"
    );
}

#[test]
fn a_failed_sysroot_seed_fails_the_install_before_any_package_is_installed() {
    let dir = fresh(&single());
    let fails = [Fail {
        prefix: "exec",
        needle: SETUP_APP,
        exit: 1,
        stderr: "cp failed\n",
    }];
    let run = run_cli(
        dir.path(),
        &["ext", "install", "app"],
        &Setup {
            fails: &fails,
            ..Default::default()
        },
    );

    assert_eq!(run.code(), Some(1), "{}", run.text());
    let err = run.stderr();
    assert!(
        err.contains("Failed to create sysroot for extension 'app'."),
        "{err}"
    );
    assert!(
        err.contains("Error: Failed to install extension 'app'"),
        "{err}"
    );
    assert!(
        scripts(&run, DNF_NEEDLE).is_empty(),
        "no dnf after a failed seed"
    );
}

#[test]
fn a_failed_sysroot_clean_refuses_to_install_over_it() {
    let (dir, _) = installed();
    let fails = [Fail {
        prefix: "exec",
        needle: CLEAN_APP,
        exit: 1,
        stderr: "device busy\n",
    }];
    let run = run_cli(
        dir.path(),
        &["ext", "install", "app"],
        &Setup {
            seeded: &["app"],
            fails: &fails,
            ..Default::default()
        },
    );

    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(
        run.stderr().contains(
            "Error: Failed to clean sysroot for extension 'app'; refusing to install over it"
        ),
        "{}",
        run.stderr()
    );
    assert!(scripts(&run, SETUP_APP).is_empty());
    assert!(scripts(&run, DNF_NEEDLE).is_empty());
}

#[test]
fn naming_an_extension_the_config_lacks_reports_it_and_installs_nothing() {
    let dir = fresh(&single());
    let run = run_cli(dir.path(), &["ext", "install", "ghost"], &Setup::default());

    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.stderr()
            .contains("Extension 'ghost' not found in configuration."),
        "{}",
        run.text()
    );
    assert!(scripts(&run, DNF_NEEDLE).is_empty());
    assert!(!run.stdout().contains("Installed"), "{}", run.stdout());
}

#[test]
fn a_config_with_no_extensions_says_so() {
    for yaml in [HEAD.to_string(), format!("{HEAD}extensions: {{}}\n")] {
        let dir = fresh(&yaml);
        let run = run_cli(dir.path(), &["ext", "install"], &Setup::default());

        assert_eq!(run.code(), Some(0), "{}", run.text());
        assert!(
            run.stdout()
                .contains("No extensions found in configuration."),
            "{}",
            run.text()
        );
        assert!(scripts(&run, DNF_NEEDLE).is_empty());
    }
}

#[test]
fn a_missing_config_file_fails_naming_the_path() {
    let dir = tempfile::tempdir().unwrap();
    let run = run_cli(
        dir.path(),
        &["ext", "install", "-C", "nope.yaml", "app"],
        &Setup::default(),
    );

    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(
        run.stderr().contains("nope.yaml"),
        "the path is named: {}",
        run.stderr()
    );
}

#[test]
fn install_without_a_name_installs_every_extension_dependencies_first() {
    let dir = fresh(&chain());
    let out = "kernel-6.12\napp-pkg 1.0-r0.x86_64\nlib-pkg 3.0-r0.x86_64\n";
    let run = run_cli(
        dir.path(),
        &["ext", "install"],
        &Setup {
            run_out: Some(out),
            ..Default::default()
        },
    );

    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.stdout()
            .contains("Installing 2 extension(s): lib, app."),
        "dependencies install first: {}",
        run.stdout()
    );
    assert!(run.stdout().contains("Installed 2 extension(s)."));
}

const DROP_INSTALL_STAMP: &str = "rm -f \"$AVOCADO_PREFIX/.stamps/\"'ext/app/install.stamp'";
const INVALIDATE: &str = "Dropped stale per-runtime sysroot";

#[test]
fn a_first_kernel_pin_over_an_existing_sysroot_cleans_it() {
    let dir = fresh(&single());
    let run = run_cli(
        dir.path(),
        &["--no-stamps", "ext", "install", "app"],
        &Setup {
            seeded: &["app"],
            ..Default::default()
        },
    );

    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.stdout().contains(
            "Extension 'app': kernel pin changed (none -> 6.12); cleaning sysroot for fresh install"
        ),
        "{}",
        run.stdout()
    );
    assert_eq!(scripts(&run, CLEAN_APP).len(), 1, "the sysroot is cleaned");
    assert_eq!(scripts(&run, SETUP_APP).len(), 1, "and seeded again");
}

#[test]
fn a_moved_kernel_pin_cleans_the_sysroot_and_drops_the_old_package_pins() {
    let (dir, _) = installed_from(&format!("{}kernel:\n  version: '6.12'\n", single()));
    std::fs::write(
        dir.path().join("avocado.yaml"),
        format!("{}kernel:\n  version: '6.6'\n", single()),
    )
    .unwrap();
    let run = run_cli(
        dir.path(),
        &["--no-stamps", "ext", "install", "app"],
        &Setup {
            seeded: &["app"],
            run_out: Some("kernel-6.12\nkernel-6.6\napp-pkg 9.0-r0.x86_64\n"),
            ..Default::default()
        },
    );

    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.stdout().contains(
            "Extension 'app': kernel pin changed (6.12 -> 6.6); cleaning sysroot for fresh install"
        ),
        "{}",
        run.stdout()
    );
    assert_eq!(scripts(&run, CLEAN_APP).len(), 1, "the sysroot is cleaned");
    assert_eq!(
        lock_json(dir.path())["targets"][TARGET]["kernel-versions"]
            ["runtimes/default/extensions/app"],
        "6.6",
        "{}",
        lock_json(dir.path())
    );
    let dnf = scripts(&run, DNF_NEEDLE);
    assert!(
        call_text(dnf[0].1).contains("    -y \\\n    app-pkg\n"),
        "the old build pin is not asked for again in the fresh sysroot: {}",
        call_text(dnf[0].1)
    );
}

#[test]
fn every_package_form_is_resolved_and_extension_dependencies_are_left_to_the_scheduler() {
    let yaml = format!(
        "{HEAD}extensions:
  kitchen:
    version: 1.0.0
    types: [sysext]
    packages:
      plain: '*'
      pinned:
        version: '1.2.3'
      kernel-module-foo-{{{{ avocado.kernel.version }}}}: '*'
      built:
        compile: sec
        install: x.sh
      dep-ver:
        extensions: kv
        vsn: '2.0'
      dep-ext:
        extensions: ke
        config: ./other.yaml
      dep-loc:
        extensions: kl
"
    );
    let dir = fresh(&yaml);
    let run = run_cli(
        dir.path(),
        &["ext", "install", "-v", "kitchen"],
        &Setup::default(),
    );

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let text = run.text();
    for want in [
        "Found local extension 'kitchen' in config 'avocado.yaml'",
        "Install order (dependencies first): kitchen",
        "Installing (1/1) kitchen.",
        "Skipping compile dependency 'built' (SDK-compiled, not from repo)",
        "Found versioned extension dependency: kv version 2.0",
        "Found external extension dependency: ke from config ./other.yaml",
        "Found local extension dependency: kl",
        "Extension 'kitchen' has 3 extension dependencies that need to be installed first",
        "Extension dependency: kv (version 2.0) - should be installed via main install command",
        "Extension dependency: ke - should be installed via main install command",
        "Wrote install stamp for extension 'kitchen'.",
        "Updated lock file with extension 'kitchen' package versions.",
    ] {
        assert!(text.contains(want), "missing `{want}` in:\n{text}");
    }
    let dnf = scripts(&run, DNF_NEEDLE);
    assert_eq!(dnf.len(), 1);
    assert!(
        call_text(dnf[0].1).contains("    -y \\\n    plain pinned-1.2.3 kernel-module-foo-6.12\n"),
        "the package list is the plain, exact-pinned and kernel-substituted names only: {}",
        call_text(dnf[0].1)
    );
}

#[test]
fn an_extension_without_packages_installs_no_packages_and_says_so_when_verbose() {
    let yaml = format!(
        "{HEAD}extensions:
  files:
    version: 1.0.0
    types: [sysext]
  empty:
    version: 1.0.0
    types: [sysext]
    packages: {{}}
"
    );
    let dir = fresh(&yaml);
    let run = run_cli(dir.path(), &["ext", "install", "-v"], &Setup::default());

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let text = run.text();
    assert!(
        text.contains("No dependencies defined for extension 'files'."),
        "{text}"
    );
    assert!(
        text.contains("No valid dependencies found for extension 'empty'."),
        "{text}"
    );
    assert!(scripts(&run, DNF_NEEDLE).is_empty(), "no dnf transaction");
    assert!(text.contains("Installed 2 extension(s)."), "{text}");
}

#[test]
fn a_packages_list_is_rejected_with_the_mapping_hint() {
    let yaml = format!(
        "{HEAD}extensions:\n  app:\n    version: 1.0.0\n    types: [sysext]\n    packages: [a, b]\n"
    );
    let dir = fresh(&yaml);
    let run = run_cli(dir.path(), &["ext", "install", "app"], &Setup::default());

    assert_eq!(run.code(), Some(1), "{}", run.text());
    let err = run.stderr();
    assert!(
        err.contains(
            "Invalid 'packages' format in extension 'app': expected a mapping but got: - a"
        ),
        "{err}"
    );
    assert!(
        err.contains("Expected a YAML mapping (key: value pairs)."),
        "{err}"
    );
    assert!(!err.contains("'=' was used instead of ':'"), "{err}");
}

#[test]
fn a_packages_string_with_an_equals_sign_gets_the_colon_hint() {
    let yaml = format!(
        "{HEAD}extensions:\n  app:\n    version: 1.0.0\n    types: [sysext]\n    packages: \"curl=1\"\n"
    );
    let dir = fresh(&yaml);
    let run = run_cli(dir.path(), &["ext", "install", "app"], &Setup::default());

    assert_eq!(run.code(), Some(1), "{}", run.text());
    let err = run.stderr();
    assert!(err.contains("expected a mapping but got: curl=1"), "{err}");
    assert!(
        err.contains(
            "It looks like '=' was used instead of ':'. YAML uses ':' for key-value pairs."
        ),
        "{err}"
    );
}

#[test]
fn a_dependency_installs_first_and_the_dependent_seeds_its_database_from_it() {
    let dir = fresh(&chain());
    let out = "kernel-6.12\napp-pkg 1.0-r0.x86_64\nlib-pkg 3.0-r0.x86_64\n";
    let run = run_cli(
        dir.path(),
        &["ext", "install", "-v", "app"],
        &Setup {
            run_out: Some(out),
            ..Default::default()
        },
    );

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let text = run.text();
    assert!(
        text.contains("Installing 2 extension(s): lib, app."),
        "naming app installs its dependency too: {text}"
    );
    assert!(
        text.contains("Install order (dependencies first): lib -> app"),
        "{text}"
    );
    assert!(
        text.contains("Seeding 'app' rpmdb from $AVOCADO_EXT_SYSROOTS/lib"),
        "{text}"
    );
    let lib_seed = scripts(
        &run,
        "cp -rf $AVOCADO_PREFIX/rootfs/var/lib/rpm $AVOCADO_EXT_SYSROOTS/lib/var/lib",
    );
    let app_seed = scripts(
        &run,
        "cp -rf $AVOCADO_EXT_SYSROOTS/lib/var/lib/rpm $AVOCADO_EXT_SYSROOTS/app/var/lib",
    );
    assert_eq!(lib_seed.len(), 1, "lib seeds from the rootfs");
    assert_eq!(app_seed.len(), 1, "app seeds from lib's sysroot");
    let lib_dnf = scripts(&run, "--installroot=$AVOCADO_EXT_SYSROOTS/lib");
    assert!(!lib_dnf.is_empty());
    assert!(
        lib_dnf.iter().any(|(i, _)| *i < app_seed[0].0),
        "lib is installed before app is seeded from it"
    );
    for ext in ["lib", "app"] {
        assert!(
            stamps_written(&run).contains_key(&format!("ext/{ext}/install.stamp")),
            "{ext} stamped"
        );
    }
}

#[test]
fn a_dependent_with_two_dependencies_warns_that_only_the_first_is_deduplicated() {
    let yaml = format!(
        "{HEAD}extensions:
  app:
    version: 1.0.0
    types: [sysext]
    depends_on:
      - lib
      - other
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
    packages:
      other-pkg: '*'
"
    );
    let dir = fresh(&yaml);
    let run = run_cli(dir.path(), &["ext", "install", "app"], &Setup::default());

    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.text().contains(
            "Extension 'app' depends on 2 extensions; de-duplicating against 'lib' only. Packages unique to other may be duplicated in this image."
        ),
        "{}",
        run.text()
    );
    assert_eq!(
        scripts(
            &run,
            "cp -rf $AVOCADO_EXT_SYSROOTS/lib/var/lib/rpm $AVOCADO_EXT_SYSROOTS/app/var/lib"
        )
        .len(),
        1
    );
}

#[test]
fn an_undefined_dependency_fails_before_any_container_work() {
    let dir = fresh(&chain().replace("- lib", "- ghost"));
    let run = run_cli(dir.path(), &["ext", "install", "app"], &Setup::default());

    assert_eq!(run.code(), Some(1), "{}", run.text());
    let err = run.stderr();
    assert!(
        err.contains("Cannot install with an unresolved dependency closure:"),
        "{err}"
    );
    assert!(err.contains("Required by: app -> ghost"), "{err}");
    assert!(
        err.contains("Fix the depends_on declaration (or fetch the missing extension) and re-run."),
        "{err}"
    );
    assert!(scripts(&run, DNF_NEEDLE).is_empty());
}

fn two_runtimes() -> String {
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
      - app
      - lib
    packages:
      beta-pkg: '*'
extensions:
  app:
    version: 1.0.0
    types: [sysext]
    packages:
      app-pkg: '*'
  lib:
    version: 1.0.0
    types: [sysext]
    packages:
      lib-pkg: '*'
"
    )
}

fn has_runtime_env(call: &Call, runtime: &str) -> bool {
    call.argv
        .windows(2)
        .any(|w| w[0] == "-e" && w[1] == format!("AVOCADO_RUNTIME={runtime}"))
}

#[test]
fn a_named_runtime_scopes_the_install_lock_and_container_environment() {
    let dir = fresh(&two_runtimes());
    let run = run_cli(
        dir.path(),
        &["ext", "install", "-r", "alpha", "app"],
        &Setup::default(),
    );

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let dnf = scripts(&run, DNF_NEEDLE);
    assert_eq!(dnf.len(), 1);
    assert!(
        has_runtime_env(dnf[0].1, "alpha"),
        "the dnf container runs with AVOCADO_RUNTIME=alpha: {:?}",
        dnf[0].1.argv
    );
    let lock = lock_json(dir.path());
    assert_eq!(
        lock["targets"][TARGET]["runtimes"]["alpha"]["extensions"]["app"]["packages"]["app-pkg"],
        "1.0-r0.x86_64",
        "versions are recorded under the runtime"
    );
    assert!(
        lock["targets"][TARGET]["extensions"]["app"].is_null(),
        "and not under the legacy extension scope: {lock}"
    );
    assert!(
        scripts(&run, INVALIDATE).is_empty(),
        "a runtime-scoped install installs into the runtime's own tree: nothing to drop"
    );
}

#[test]
fn an_unknown_named_runtime_fails_the_command() {
    let dir = fresh(&two_runtimes());
    let run = run_cli(
        dir.path(),
        &["ext", "install", "-r", "gamma", "app"],
        &Setup::default(),
    );

    assert_ne!(run.code(), Some(0), "{}", run.text());
    assert!(run.stderr().contains("gamma"), "{}", run.stderr());
    assert!(scripts(&run, DNF_NEEDLE).is_empty());
}

#[test]
fn a_sole_runtime_is_resolved_without_naming_it() {
    let yaml = format!(
        "{HEAD}runtimes:
  only:
    target: {TARGET}
    extensions:
      - app
    packages:
      only-pkg: '*'
extensions:
  app:
    version: 1.0.0
    types: [sysext]
    packages:
      app-pkg: '*'
"
    );
    let dir = fresh(&yaml);
    let run = first_install(dir.path());

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let dnf = scripts(&run, DNF_NEEDLE);
    assert!(has_runtime_env(dnf[0].1, "only"), "{:?}", dnf[0].1.argv);
    assert!(scripts(&run, INVALIDATE).is_empty());
}

#[test]
fn a_targeted_install_with_several_runtimes_drops_the_stale_per_runtime_copies() {
    let dir = fresh(&two_runtimes());
    let run = first_install(dir.path());

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let dnf = scripts(&run, DNF_NEEDLE);
    assert!(
        dnf[0]
            .1
            .argv
            .iter()
            .all(|a| !a.starts_with("AVOCADO_RUNTIME=")),
        "no runtime is in scope: {:?}",
        dnf[0].1.argv
    );
    let drop = scripts(&run, INVALIDATE);
    assert_eq!(drop.len(), 1, "the per-runtime copies are dropped once");
    let stamp = scripts(&run, STAMP);
    assert!(
        stamp[0].0 < drop[0].0,
        "after the stamp, so a failure here has a stamp to take back"
    );
    let text = call_text(drop[0].1);
    assert!(
        text.contains("for d in \"$AVOCADO_PREFIX\"/runtimes/*/extensions/app; do"),
        "{text}"
    );
    assert!(
        lock_json(dir.path())["targets"][TARGET]["extensions"]["app"]["packages"]["app-pkg"]
            == "1.0-r0.x86_64"
    );
}

#[test]
fn a_failed_runtime_drop_fails_the_install_and_takes_the_install_stamp_back() {
    let dir = fresh(&two_runtimes());
    let fails = [Fail {
        prefix: "exec",
        needle: INVALIDATE,
        exit: 1,
        stderr: "rm failed\n",
    }];
    let run = run_cli(
        dir.path(),
        &["ext", "install", "app"],
        &Setup {
            fails: &fails,
            ..Default::default()
        },
    );

    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(
        run.stderr()
            .contains("Error: Failed to drop stale per-runtime sysroots for extension 'app'."),
        "{}",
        run.stderr()
    );
    let drop = scripts(&run, DROP_INSTALL_STAMP);
    assert_eq!(drop.len(), 1, "the install stamp is removed");
    assert!(
        !run.stdout().contains("Installed 1 extension(s)."),
        "{}",
        run.stdout()
    );
}

#[test]
fn a_stamp_that_cannot_be_taken_back_after_a_failed_runtime_drop_is_reported() {
    let dir = fresh(&two_runtimes());
    let fails = [
        Fail {
            prefix: "exec",
            needle: INVALIDATE,
            exit: 1,
            stderr: "rm failed\n",
        },
        Fail {
            prefix: "exec",
            needle: DROP_INSTALL_STAMP,
            exit: 1,
            stderr: "read-only\n",
        },
    ];
    let run = run_cli(
        dir.path(),
        &["ext", "install", "app"],
        &Setup {
            fails: &fails,
            ..Default::default()
        },
    );

    assert_eq!(run.code(), Some(1), "{}", run.text());
    let text = run.text();
    assert!(
        text.contains(
            "Could not drop the install stamp for extension 'app' after a failed runtime sync"
        ),
        "{text}"
    );
    assert!(
        text.contains("Run 'avocado install -f' before retrying."),
        "{text}"
    );
    assert!(
        run.stderr()
            .contains("Failed to drop stale per-runtime sysroots for extension 'app'."),
        "the original failure is still the error: {}",
        run.stderr()
    );
}

#[test]
fn a_failed_runtime_drop_without_stamps_has_no_stamp_to_take_back() {
    let dir = fresh(&two_runtimes());
    let fails = [Fail {
        prefix: "exec",
        needle: INVALIDATE,
        exit: 1,
        stderr: "rm failed\n",
    }];
    let run = run_cli(
        dir.path(),
        &["--no-stamps", "ext", "install", "app"],
        &Setup {
            fails: &fails,
            ..Default::default()
        },
    );

    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(
        scripts(&run, DROP_INSTALL_STAMP).is_empty(),
        "{}",
        run.text()
    );
}

fn session_run_before(run: &Run, index: usize) -> &Call {
    run.calls[..index]
        .iter()
        .rev()
        .find(|c| c.argv[0] == "run")
        .expect("a container session starts before every script")
}

fn is_arm64(call: &Call) -> bool {
    call.argv
        .windows(2)
        .any(|w| w[0] == "--platform" && w[1] == "linux/arm64")
}

#[test]
fn sdk_arch_reaches_the_clean_install_and_stamp_containers() {
    let dir = fresh(&single());
    let run = run_cli(
        dir.path(),
        &["--sdk-arch", "aarch64", "ext", "install", "app"],
        &Setup {
            seeded: &["app"],
            ..Default::default()
        },
    );

    assert_eq!(run.code(), Some(0), "{}", run.text());
    for (what, needle) in [
        ("clean", CLEAN_APP),
        ("dnf install", DNF_NEEDLE),
        ("stamp write", STAMP),
    ] {
        let script = scripts(&run, needle);
        assert_eq!(script.len(), 1, "one {what}");
        assert!(
            is_arm64(session_run_before(&run, script[0].0)),
            "the {what} container runs linux/arm64: {:?}",
            session_run_before(&run, script[0].0).argv
        );
    }
}

#[test]
#[ignore = "bug: ext install's rpm-database probe and sysroot-creation container runs omit sdk_arch, so `--sdk-arch aarch64` leaves them on linux/amd64 (src/commands/ext/install.rs RunConfig for ext_sysroot_seeded_test and setup_command)"]
fn sdk_arch_reaches_every_container_run_of_ext_install() {
    let dir = fresh(&single());
    let run = run_cli(
        dir.path(),
        &["--sdk-arch", "aarch64", "ext", "install", "app"],
        &Setup::default(),
    );

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let probes: Vec<(usize, &Call)> = run
        .calls
        .iter()
        .enumerate()
        .filter(|(_, c)| {
            c.argv[0] == "exec"
                && call_text(c).contains(APP_PROBE)
                && !call_text(c).contains("printf 'sysroot:")
        })
        .collect();
    assert_eq!(probes.len(), 1, "one rpm-database probe");
    let seeds = scripts(&run, SETUP_APP);
    assert_eq!(seeds.len(), 1, "one sysroot seed");
    for (what, (at, _)) in [("rpm-database probe", probes[0]), ("seed", seeds[0])] {
        assert!(
            is_arm64(session_run_before(&run, at)),
            "the {what} container runs linux/arm64: {:?}",
            session_run_before(&run, at).argv
        );
    }
}

#[test]
fn a_full_install_seeds_each_runtimes_sysroot_from_the_per_target_tree() {
    let dir = fresh(&two_runtimes());
    let run = run_cli(dir.path(), &["install"], &Setup::default());

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let app = scripts(&run, "Seeded extension 'app' sysroot into runtime");
    let lib = scripts(&run, "Seeded extension 'lib' sysroot into runtime");
    assert_eq!(app.len(), 1, "one seed script for app");
    assert_eq!(lib.len(), 1, "one seed script for lib");
    let app_text = call_text(app[0].1);
    for rt in ["alpha", "beta"] {
        assert!(
            app_text.contains(&format!(
                "dst=\"$AVOCADO_PREFIX/runtimes/{rt}/extensions/app\""
            )),
            "app is seeded into {rt}: {app_text}"
        );
    }
    let lib_text = call_text(lib[0].1);
    assert!(
        lib_text.contains("dst=\"$AVOCADO_PREFIX/runtimes/beta/extensions/lib\""),
        "{lib_text}"
    );
    assert!(
        !lib_text.contains("runtimes/alpha/extensions/lib"),
        "lib is not in alpha, so it is not seeded there: {lib_text}"
    );
    assert!(
        app_text.contains("cp -a \"$src\" \"$dst\""),
        "the whole tree is copied: {app_text}"
    );
    assert!(
        scripts(&run, INVALIDATE).is_empty(),
        "a seeding install does not also drop copies"
    );
}

#[test]
fn a_failed_runtime_seed_fails_the_full_install_and_takes_the_install_stamps_back() {
    let dir = fresh(&two_runtimes());
    let fails = [Fail {
        prefix: "exec",
        needle: "cp -a \"$src\" \"$dst\"",
        exit: 1,
        stderr: "seed failed\n",
    }];
    let run = run_cli(
        dir.path(),
        &["install"],
        &Setup {
            fails: &fails,
            ..Default::default()
        },
    );

    assert_ne!(run.code(), Some(0), "{}", run.text());
    let text = run.text();
    assert!(
        text.contains("Failed to seed per-runtime sysroot for extension"),
        "{text}"
    );
    assert!(
        !scripts(
            &run,
            "rm -f \"$AVOCADO_PREFIX/.stamps/\"'ext/app/install.stamp'"
        )
        .is_empty(),
        "app's install stamp is dropped so the next install redoes the seed"
    );
    assert!(
        !text.contains("All components installed successfully!"),
        "{text}"
    );
}
