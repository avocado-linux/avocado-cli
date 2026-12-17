//! Behavior of `avocado rootfs clean`, `avocado rootfs image` and `avocado
//! rootfs install`, driven through the built binary.
//!
//! The container-backed commands run against the recording fake `docker` in
//! tests/support. Every container call goes through `docker exec`, so a fake
//! rule is `exec` plus a needle taken from the script the call carries. Tests
//! are judged on the recorded container calls (image, script text), the files
//! the command leaves on the host (the lockfile), exit codes and messages.

#[path = "common/fake_engine.rs"]
mod fake_engine;

use avocado_cli::utils::lockfile::{LockFile, SysrootType};
use fake_engine::{Call, FakeEngine};
use std::process::Output;

const TARGET: &str = "x86_64-unknown-linux-gnu";
const IMAGE: &str = "ghcr.io/avocado-framework/avocado-sdk:latest";

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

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

/// One scripted container reply: applies to the first `exec` whose argv or
/// stdin contains `needle`.
struct Reply {
    needle: &'static str,
    exit: i32,
    stdout: &'static str,
}

/// What every other container call answers: a kernel package for the kernel
/// choice, then `NAME VERSION` rows for the installed-package queries.
const DEFAULT_OUT: &str = "kernel-6.12\n\
avocado-pkg-rootfs 1.0-r0.x86_64\n\
my-pkg 2.0-r0.x86_64\n\
kernel-image-6.12 6.12-r0.x86_64\n";
/// The SBOM scan a KAB build starts with.
const SCAN: Reply = Reply {
    needle: "query_root",
    exit: 0,
    stdout: "##SCOPE\trootfs\t/opt/_avocado/x86_64-unknown-linux-gnu/rootfs\n",
};
/// A reply to a non-`exec` docker call: prefix, exit, stdout.
type Plain = (&'static str, i32, &'static str);

fn write_rules(engine: &FakeEngine, replies: &[Reply], plain: &[Plain]) {
    let dir = engine.state_dir();
    std::fs::write(dir.join("default.out"), DEFAULT_OUT).unwrap();
    std::fs::write(dir.join("boom.err"), "boom\n").unwrap();
    let mut rules = String::new();
    for (i, (prefix, exit, text)) in plain.iter().enumerate() {
        let out = if text.is_empty() {
            "-".to_string()
        } else {
            let name = format!("plain{i}.out");
            std::fs::write(dir.join(&name), text).unwrap();
            name
        };
        let err = if *exit != 0 { "boom.err" } else { "-" };
        rules.push_str(&format!("{prefix}\t{exit}\t{out}\t{err}\n"));
    }
    for (i, r) in replies.iter().enumerate() {
        let out = if r.stdout.is_empty() {
            "-".to_string()
        } else {
            let name = format!("reply{i}.out");
            std::fs::write(dir.join(&name), r.stdout).unwrap();
            name
        };
        let err = if r.exit != 0 { "boom.err" } else { "-" };
        rules.push_str(&format!("exec\t{}\t{out}\t{err}\t{}\n", r.exit, r.needle));
    }
    rules.push_str("exec\t0\tdefault.out\n");
    std::fs::write(dir.join("rules"), rules).unwrap();
}

struct Run {
    out: Output,
    calls: Vec<Call>,
    project: tempfile::TempDir,
}

impl Run {
    fn so(&self) -> String {
        stdout(&self.out)
    }
    fn se(&self) -> String {
        stderr(&self.out)
    }
    /// The container execs whose argv contains `needle`.
    fn execs(&self, needle: &str) -> Vec<&Call> {
        exec_calls(&self.calls)
            .into_iter()
            .filter(|c| c.argv.iter().any(|a| a.contains(needle)))
            .collect()
    }
    fn lock(&self) -> LockFile {
        LockFile::load(self.project.path()).unwrap()
    }
    fn lock_text(&self) -> String {
        std::fs::read_to_string(self.project.path().join("avocado.lock")).unwrap_or_default()
    }
}

fn exec_calls(calls: &[Call]) -> Vec<&Call> {
    calls
        .iter()
        .filter(|c| c.argv.first().map(String::as_str) == Some("exec"))
        .collect()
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

/// Run the binary with `args` inside `project` (which already holds the
/// config), against `replies`.
fn run_in(
    project: tempfile::TempDir,
    args: &[&str],
    replies: &[Reply],
    envs: &[(&str, &str)],
) -> Run {
    run_full(project, args, replies, &[], envs, None)
}

/// [`run_in`] plus replies to non-`exec` docker calls and a fake ssh state
/// directory (for `--runs-on`).
fn run_full(
    project: tempfile::TempDir,
    args: &[&str],
    replies: &[Reply],
    plain: &[Plain],
    envs: &[(&str, &str)],
    ssh_dir: Option<&std::path::Path>,
) -> Run {
    let engine = FakeEngine::new();
    write_rules(&engine, replies, plain);
    let mut argv = vec!["--offline"];
    argv.extend_from_slice(args);
    let mut cmd = engine.command(env!("CARGO_BIN_EXE_avocado"), &argv);
    cmd.env("AVOCADO_REPO_URL", "http://127.0.0.1:9")
        .env_remove("KAB_KEYSET_FILE")
        .current_dir(project.path());
    if let Some(dir) = ssh_dir {
        cmd.env("FAKE_SSH_DIR", dir);
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("run avocado");
    let calls = calls_after(&engine);
    Run {
        out,
        calls,
        project,
    }
}

fn project_with(yaml: &str) -> tempfile::TempDir {
    let project = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("avocado.yaml"), yaml).unwrap();
    project
}

fn run(yaml: &str, args: &[&str], replies: &[Reply]) -> Run {
    run_in(project_with(yaml), args, replies, &[])
}

/// The script of the single container exec containing `needle`.
fn script_with(r: &Run, needle: &str) -> String {
    let hits = r.execs(needle);
    assert!(
        !hits.is_empty(),
        "no container exec contains {needle:?}: {:#?}",
        r.calls.iter().map(|c| &c.argv).collect::<Vec<_>>()
    );
    hits[0]
        .argv
        .iter()
        .find(|a| a.contains(needle))
        .unwrap()
        .clone()
}

// ------------------------------------------------------------- clean ----

const CLEAN_CMD: &str = "rm -rf \"$AVOCADO_PREFIX/rootfs\" \"$AVOCADO_PREFIX/.stamps/rootfs\"";

#[test]
fn rootfs_clean_removes_the_rootfs_sysroot_and_its_stamp_in_the_sdk_container() {
    let r = run(&config(""), &["rootfs", "clean"], &[]);
    assert_eq!(r.out.status.code(), Some(0), "stderr: {}", r.se());
    assert_eq!(r.execs(CLEAN_CMD).len(), 1, "one container run cleans");
    let session = r.calls.iter().find(|c| c.argv[0] == "run").unwrap();
    assert!(
        session.argv.iter().any(|a| a == IMAGE),
        "the SDK image runs the clean: {:?}",
        session.argv
    );
    assert!(r.so().contains("Cleaning rootfs sysroot."), "{}", r.so());
    assert!(r.so().contains("Cleaned rootfs sysroot."), "{}", r.so());
}

#[test]
fn rootfs_clean_fails_and_reports_when_the_container_run_fails() {
    let r = run(
        &config(""),
        &["rootfs", "clean"],
        &[Reply {
            needle: ".stamps/rootfs",
            exit: 3,
            stdout: "",
        }],
    );
    assert_eq!(r.out.status.code(), Some(1), "stdout: {}", r.so());
    assert!(
        r.se().contains("Failed to clean rootfs sysroot"),
        "{}",
        r.se()
    );
    assert!(!r.so().contains("Cleaned rootfs sysroot."), "{}", r.so());
}

#[test]
fn rootfs_clean_forwards_container_args_and_the_sdk_arch() {
    let r = run(
        &config(""),
        &[
            "--sdk-arch",
            "aarch64",
            "rootfs",
            "clean",
            "--container-arg=--cpus=2",
        ],
        &[],
    );
    assert_eq!(r.out.status.code(), Some(0), "stderr: {}", r.se());
    let session = r.calls.iter().find(|c| c.argv[0] == "run").unwrap();
    assert!(
        session.argv.iter().any(|a| a == "--cpus=2"),
        "{:?}",
        session.argv
    );
    assert!(
        session
            .argv
            .windows(2)
            .any(|w| w[0] == "--platform" && w[1] == "linux/arm64"),
        "the SDK arch selects the container platform: {:?}",
        session.argv
    );
}

#[test]
fn rootfs_clean_reports_an_unreadable_config_with_its_path_and_runs_nothing() {
    let r = run(&config(""), &["rootfs", "clean", "-C", "missing.yaml"], &[]);
    assert_eq!(r.out.status.code(), Some(1));
    assert!(
        r.se()
            .contains("Failed to load composed config from missing.yaml"),
        "{}",
        r.se()
    );
    assert!(r.calls.is_empty());
}

#[test]
fn rootfs_clean_without_an_sdk_image_fails_before_any_container_runs() {
    let yaml = format!(
        "default_target: {TARGET}\ndistro:\n  channel: apollo-edge\n  version: 0.1.0\n\
         runtimes:\n  default:\n    target: {TARGET}\nextensions: {{}}\n"
    );
    let r = run(&yaml, &["rootfs", "clean"], &[]);
    assert_eq!(r.out.status.code(), Some(1));
    assert!(
        r.se()
            .contains("No SDK container image specified in configuration"),
        "{}",
        r.se()
    );
    assert!(r.calls.is_empty());
}

// ------------------------------------------------------------- image ----

const BUILD_MARK: &str = "Building rootfs image from packages...";

#[test]
fn rootfs_image_builds_an_erofs_lz4_image_by_default_inside_the_sdk_container() {
    let r = run(&config(""), &["rootfs", "image"], &[]);
    assert_eq!(r.out.status.code(), Some(0), "stderr: {}", r.se());
    let script = script_with(&r, BUILD_MARK);
    assert!(
        script.contains("export TARGET_ARCH=\"x86_64-unknown-linux-gnu\""),
        "{script}"
    );
    assert!(
        script.contains("export OUTPUT_DIR=\"$AVOCADO_PREFIX/output/images\""),
        "{script}"
    );
    assert!(script.contains("ROOTFS_FS=\"erofs-lz4\""), "{script}");
    assert!(script.contains("-z lz4hc"), "{script}");
    assert!(
        script.contains("rm -rf \"$OUTPUT_DIR/rootfs-verity\""),
        "verity off drops an old tree: {script}"
    );
    assert!(
        !script.contains("veritysetup format"),
        "verity is opt-in: {script}"
    );
    assert!(r.so().contains("Building rootfs image."), "{}", r.so());
    assert!(r.so().contains("Built rootfs image."), "{}", r.so());
}

#[test]
fn rootfs_image_uses_the_configured_filesystem_and_verity_step() {
    let yaml = config("rootfs:\n  filesystem: erofs-zst\n  image:\n    verity: true\n");
    let r = run(&yaml, &["rootfs", "image"], &[]);
    assert_eq!(r.out.status.code(), Some(0), "stderr: {}", r.se());
    let script = script_with(&r, BUILD_MARK);
    assert!(script.contains("ROOTFS_FS=\"erofs-zst\""), "{script}");
    assert!(script.contains("-z zstd"), "{script}");
    assert!(
        script.contains("veritysetup format"),
        "verity true adds the hash tree step: {script}"
    );
    assert!(
        script.contains("export AVOCADO_ROOTFS_ROOTHASH"),
        "{script}"
    );
}

#[test]
fn rootfs_image_runs_the_user_post_install_script_instead_of_the_default_hooks() {
    let yaml = config("rootfs:\n  post_install: scripts/rootfs-post.sh\n");
    let r = run(&yaml, &["rootfs", "image"], &[]);
    assert_eq!(r.out.status.code(), Some(0), "stderr: {}", r.se());
    let script = script_with(&r, BUILD_MARK);
    assert!(script.contains("scripts/rootfs-post.sh"), "{script}");
}

#[test]
fn rootfs_image_renders_the_configured_users_and_groups_into_the_script() {
    let yaml = config(
        "rootfs:\n  permissions:\n    users:\n      svc:\n        uid: 1234\n        gid: 1234\n",
    );
    let r = run(&yaml, &["rootfs", "image"], &[]);
    assert_eq!(r.out.status.code(), Some(0), "stderr: {}", r.se());
    let script = script_with(&r, BUILD_MARK);
    assert!(
        script.contains("svc") && script.contains("1234"),
        "the user lands in the permissions section: {script}"
    );
    assert!(script.contains("$ROOTFS_WORK/etc"), "{script}");
}

#[test]
fn rootfs_image_passes_the_source_date_epoch_to_the_container() {
    let yaml = config("").replace("sdk:\n", "source_date_epoch: 1700000000\nsdk:\n");
    let r = run(&yaml, &["rootfs", "image"], &[]);
    assert_eq!(r.out.status.code(), Some(0), "stderr: {}", r.se());
    let hit = exec_calls(&r.calls)
        .into_iter()
        .find(|c| c.argv.iter().any(|a| a.contains(BUILD_MARK)))
        .unwrap();
    assert!(
        hit.argv
            .iter()
            .any(|a| a.contains("SOURCE_DATE_EPOCH=1700000000")),
        "{:?}",
        hit.argv
    );
}

#[test]
fn rootfs_image_failing_in_the_container_exits_nonzero_with_the_build_failure() {
    let r = run(
        &config(""),
        &["rootfs", "image"],
        &[Reply {
            needle: BUILD_MARK,
            exit: 2,
            stdout: "",
        }],
    );
    assert_eq!(r.out.status.code(), Some(1), "stdout: {}", r.so());
    assert!(
        r.se().contains("Failed to build rootfs image."),
        "{}",
        r.se()
    );
    assert!(!r.so().contains("Built rootfs image."), "{}", r.so());
}

#[test]
fn rootfs_image_kab_without_a_keyset_variable_fails_before_the_container_runs() {
    let yaml = config("rootfs:\n  image:\n    type: kab\n    args: '-v 1'\n");
    let r = run(&yaml, &["rootfs", "image"], &[]);
    assert_eq!(r.out.status.code(), Some(1));
    assert!(
        r.se()
            .contains("rootfs.image.type is `kab` but KAB_KEYSET_FILE is not set."),
        "{}",
        r.se()
    );
    assert!(r.execs(BUILD_MARK).is_empty());
}

#[test]
fn rootfs_image_kab_with_a_missing_keyset_file_names_the_path() {
    let yaml = config("rootfs:\n  image:\n    type: kab\n    args: '-v 1'\n");
    let r = run_in(
        project_with(&yaml),
        &["rootfs", "image"],
        &[],
        &[("KAB_KEYSET_FILE", "/nonexistent/keyset.json")],
    );
    assert_eq!(r.out.status.code(), Some(1));
    assert!(
        r.se().contains(
            "KAB_KEYSET_FILE points to '/nonexistent/keyset.json' but the file does not exist."
        ),
        "{}",
        r.se()
    );
    assert!(r.execs(BUILD_MARK).is_empty());
}

#[test]
fn rootfs_image_kab_without_args_fails_naming_the_missing_args() {
    let yaml = config("rootfs:\n  image:\n    type: kab\n");
    let keyset = tempfile::NamedTempFile::new().unwrap();
    let r = run_in(
        project_with(&yaml),
        &["rootfs", "image"],
        &[],
        &[("KAB_KEYSET_FILE", keyset.path().to_str().unwrap())],
    );
    assert_eq!(r.out.status.code(), Some(1));
    assert!(
        r.se()
            .contains("rootfs.image.type is `kab` but rootfs.image.args is missing"),
        "{}",
        r.se()
    );
    assert!(r.execs(BUILD_MARK).is_empty());
}

#[test]
fn rootfs_image_kab_mounts_the_keyset_read_only_and_appends_the_wrap_step() {
    let yaml = config("rootfs:\n  image:\n    type: kab\n    args: '-v 1'\n");
    let keyset = tempfile::NamedTempFile::new().unwrap();
    let path = keyset.path().to_str().unwrap().to_string();
    let r = run_in(
        project_with(&yaml),
        &["rootfs", "image"],
        &[SCAN],
        &[("KAB_KEYSET_FILE", &path)],
    );
    assert_eq!(r.out.status.code(), Some(0), "stderr: {}", r.se());
    let mount = format!("{path}:/tmp/kab.keyset:ro");
    assert!(
        r.calls
            .iter()
            .any(|c| c.argv[0] == "run" && c.argv.contains(&mount)),
        "the keyset is bind-mounted read-only: {:?}",
        r.calls
    );
    let staged = std::fs::read_dir(r.project.path().join(".avocado/kab-sbom")).unwrap();
    assert_eq!(staged.count(), 1, "its SBOM is staged");
    let exec = exec_calls(&r.calls)
        .into_iter()
        .find(|c| c.argv.iter().any(|a| a.contains(BUILD_MARK)))
        .unwrap();
    assert!(
        exec.argv
            .iter()
            .any(|a| a.contains("KAB_KEYSET_FILE=/tmp/kab.keyset")),
        "the container sees the mounted path: {:?}",
        exec.argv
    );
    let script = script_with(&r, BUILD_MARK);
    assert!(script.contains("kab"), "{script}");
}

#[test]
fn rootfs_image_out_copies_the_image_from_the_volume_to_the_host_directory() {
    let project = project_with(&config(""));
    let r = run_in(project, &["rootfs", "image", "--out", "dist"], &[], &[]);
    assert_eq!(r.out.status.code(), Some(0), "stderr: {}", r.se());
    assert!(
        r.project.path().join("dist").is_dir(),
        "the host dir is made"
    );
    let name = "avocado-image-rootfs-x86_64-unknown-linux-gnu.erofs-lz4";
    assert!(r.so().contains(&format!("Copied {name} to ")), "{}", r.so());
    let copied = r.calls.iter().any(|c| {
        c.argv
            .iter()
            .any(|a| a.contains(&format!("/opt/_avocado/{TARGET}/output/images/{name}")))
    });
    assert!(
        copied,
        "a container run reads the image path from the volume"
    );
}

#[test]
fn rootfs_image_container_failure_still_runs_no_host_copy() {
    let r = run(
        &config(""),
        &["rootfs", "image", "--out", "dist"],
        &[Reply {
            needle: BUILD_MARK,
            exit: 2,
            stdout: "",
        }],
    );
    assert_eq!(r.out.status.code(), Some(1));
    assert!(!r.project.path().join("dist").exists());
}

#[test]
fn rootfs_image_without_an_sdk_image_fails_before_any_container_runs() {
    let yaml = format!(
        "default_target: {TARGET}\ndistro:\n  channel: apollo-edge\n  version: 0.1.0\n\
         runtimes:\n  default:\n    target: {TARGET}\nextensions: {{}}\n"
    );
    let r = run(&yaml, &["rootfs", "image"], &[]);
    assert_eq!(r.out.status.code(), Some(1));
    assert!(
        r.se()
            .contains("No SDK container image specified in configuration"),
        "{}",
        r.se()
    );
    assert!(r.calls.is_empty());
}

#[test]
fn rootfs_image_reports_an_unreadable_config_with_its_path() {
    let r = run(&config(""), &["rootfs", "image", "-C", "missing.yaml"], &[]);
    assert_eq!(r.out.status.code(), Some(1));
    assert!(
        r.se()
            .contains("Failed to load composed config from missing.yaml"),
        "{}",
        r.se()
    );
}

// ----------------------------------------------------------- install ----

const PKGS: &str = "rootfs:\n  packages:\n    my-pkg: '*'\n";
const WRITE_STAMP: &str = "<< 'STAMP_EOF'";
const DNF_INSTALL: &str = "--installroot $AVOCADO_PREFIX/rootfs install ";
const MODULES_PROBE: &str = "packagegroup-avocado-rootfs-modules-6.12*";
/// Appears only in the installed-version query of a sysroot install.
const VERSION_QUERY: &str = "%{NAME} %{VERSION}-%{RELEASE}.%{ARCH}";
/// The installed rows for a default-config install, with nothing else in them.
const LOCK_ROWS: Reply = Reply {
    needle: VERSION_QUERY,
    exit: 0,
    stdout: "avocado-pkg-rootfs 1.0-r0.x86_64\nkernel-image-6.12 6.12-r0.x86_64\n",
};

fn install(yaml: &str, args: &[&str], replies: &[Reply]) -> Run {
    let mut argv = vec!["rootfs", "install"];
    argv.extend_from_slice(args);
    run(yaml, &argv, replies)
}

#[test]
fn rootfs_install_installs_the_packages_and_records_them_in_the_lockfile() {
    let r = install(&config(PKGS), &[], &[]);
    assert_eq!(r.out.status.code(), Some(0), "stderr: {}", r.se());
    assert!(r.so().contains("Installing rootfs sysroot."), "{}", r.so());
    assert!(r.so().contains("Installed rootfs sysroot."), "{}", r.so());

    let dnf = script_with(&r, DNF_INSTALL);
    assert!(
        dnf.contains("install my-pkg") && dnf.contains("--refresh"),
        "install names the package, refreshing metadata: {dnf}"
    );
    assert!(
        dnf.contains("distro-sync"),
        "no pins on a first install: a distro-sync follows: {dnf}"
    );

    let lock = r.lock();
    assert_eq!(
        lock.get_kernel_version(TARGET, &SysrootType::Rootfs)
            .map(String::as_str),
        Some("6.12"),
        "the resolved kernel is pinned"
    );
    let text = r.lock_text();
    assert!(
        text.contains("my-pkg") && text.contains("2.0-r0.x86_64"),
        "the lock records the installed version:\n{text}"
    );
}

#[test]
fn rootfs_install_defaults_to_the_rootfs_meta_package_and_the_modules_packagegroup() {
    let r = install(
        &config(""),
        &[],
        &[Reply {
            needle: MODULES_PROBE,
            exit: 0,
            stdout: "AVOCADO_PROBE_OK\npackagegroup-avocado-rootfs-modules-6.12\n",
        }],
    );
    assert_eq!(r.out.status.code(), Some(0), "stderr: {}", r.se());
    let dnf = script_with(&r, DNF_INSTALL);
    assert!(dnf.contains("avocado-pkg-rootfs"), "{dnf}");
    assert!(
        dnf.contains("packagegroup-avocado-rootfs-modules-6.12"),
        "{dnf}"
    );
    assert!(
        r.so().contains(
            "Auto-including packagegroup-avocado-rootfs-modules-6.12 for pinned kernel 6.12"
        ),
        "{}",
        r.so()
    );
}

#[test]
fn rootfs_install_skips_the_modules_packagegroup_when_the_feed_predates_it() {
    let r = install(
        &config(""),
        &[],
        &[Reply {
            needle: MODULES_PROBE,
            exit: 0,
            stdout: "AVOCADO_PROBE_OK\n",
        }],
    );
    assert_eq!(r.out.status.code(), Some(0), "stderr: {}", r.se());
    assert!(
        r.so().contains(
            "Skipping packagegroup-avocado-rootfs-modules-6.12: not found in feed \
             (feed predates per-kernel module packagegroups)"
        ),
        "{}",
        r.so()
    );
    let dnf = script_with(&r, DNF_INSTALL);
    assert!(
        !dnf.contains("packagegroup-avocado-rootfs-modules"),
        "{dnf}"
    );
}

#[test]
fn rootfs_install_keeps_the_modules_packagegroup_when_the_feed_probe_fails() {
    let r = install(
        &config(""),
        &[],
        &[Reply {
            needle: MODULES_PROBE,
            exit: 0,
            stdout: "AVOCADO_PROBE_FAILED\n",
        }],
    );
    assert_eq!(r.out.status.code(), Some(0), "stderr: {}", r.se());
    assert!(
        r.so().contains(
            "Could not probe the feed for packagegroup-avocado-rootfs-modules-6.12 (repoquery failed)."
        ),
        "{}",
        r.so()
    );
    let dnf = script_with(&r, DNF_INSTALL);
    assert!(
        dnf.contains("packagegroup-avocado-rootfs-modules-6.12"),
        "an unknown probe keeps the name: {dnf}"
    );
}

#[test]
fn rootfs_install_without_the_default_meta_package_skips_the_kernel_auto_appends() {
    let r = install(&config(PKGS), &[], &[]);
    assert_eq!(r.out.status.code(), Some(0), "stderr: {}", r.se());
    assert!(
        r.so().contains(
            "Skipping kernel-modules packagegroup auto-append for rootfs: \
             avocado-pkg-rootfs not in packages list"
        ),
        "{}",
        r.so()
    );
    let dnf = script_with(&r, DNF_INSTALL);
    assert!(
        !dnf.contains("kernel-image-6.12") && !dnf.contains("packagegroup-avocado-rootfs-modules"),
        "a custom package list opts out of the auto-appends: {dnf}"
    );
}

#[test]
fn rootfs_install_with_an_explicit_version_excludes_it_from_the_distro_sync() {
    let yaml = config("rootfs:\n  packages:\n    my-pkg: '2.0'\n    other: '*'\n");
    let r = install(&yaml, &[], &[]);
    assert_eq!(r.out.status.code(), Some(0), "stderr: {}", r.se());
    let dnf = script_with(&r, "distro-sync");
    let sync = &dnf[dnf.find("distro-sync").unwrap() - 200..];
    assert!(
        sync.contains("--exclude=my-pkg") && !sync.contains("--exclude=other"),
        "only the pinned package is held out of the sync: {dnf}"
    );
}

#[test]
fn rootfs_install_forwards_dnf_args_and_the_target_board() {
    let yaml = config("rootfs:\n  packages:\n    'bsp-{{ avocado.target.board }}': '*'\n");
    let r = install(
        &yaml,
        &["--target-board", "rpi4", "--dnf-arg=--nogpgcheck"],
        &[],
    );
    assert_eq!(r.out.status.code(), Some(0), "stderr: {}", r.se());
    let dnf = script_with(&r, DNF_INSTALL);
    assert!(dnf.contains("bsp-rpi4"), "{dnf}");
    assert!(dnf.contains("--nogpgcheck"), "{dnf}");
}

#[test]
fn rootfs_install_a_failing_dnf_run_exits_nonzero_and_writes_no_lock() {
    let r = install(
        &config(PKGS),
        &[],
        &[Reply {
            needle: DNF_INSTALL,
            exit: 3,
            stdout: "",
        }],
    );
    assert_eq!(r.out.status.code(), Some(1), "stdout: {}", r.so());
    assert!(
        r.se().contains("Failed to install rootfs sysroot."),
        "{}",
        r.se()
    );
    assert!(
        !r.project.path().join("avocado.lock").exists(),
        "nothing landed, so nothing is recorded"
    );
    assert!(r.execs(WRITE_STAMP).is_empty(), "no stamp is written");
}

#[test]
fn rootfs_install_writes_the_install_stamp_and_no_stamps_skips_it() {
    let with = install(&config(PKGS), &[], &[]);
    assert_eq!(with.out.status.code(), Some(0), "stderr: {}", with.se());
    let stamp = script_with(&with, WRITE_STAMP);
    assert!(
        stamp.contains("rootfs/install.stamp"),
        "the rootfs install stamp is written: {stamp}"
    );

    let project = project_with(&config(PKGS));
    let without = run_in(project, &["--no-stamps", "rootfs", "install"], &[], &[]);
    assert_eq!(
        without.out.status.code(),
        Some(0),
        "stderr: {}",
        without.se()
    );
    assert!(
        without.execs(WRITE_STAMP).is_empty(),
        "--no-stamps writes none"
    );
    let dnf = script_with(&without, DNF_INSTALL);
    let drop_stamp = "rm -f \"$AVOCADO_PREFIX/.stamps/\"'rootfs/install.stamp'";
    assert!(
        dnf.contains(drop_stamp),
        "the old stamp is dropped before an unrecorded install: {dnf}"
    );
    assert!(
        !script_with(&with, DNF_INSTALL).contains(drop_stamp),
        "a recorded install keeps the stamp until it writes the new one"
    );
}

#[test]
fn rootfs_install_verbose_reports_the_lock_update_and_the_stamp() {
    let r = install(&config(PKGS), &["--verbose"], &[]);
    assert_eq!(r.out.status.code(), Some(0), "stderr: {}", r.se());
    assert!(
        r.so()
            .contains("Updated lock file with rootfs package versions."),
        "{}",
        r.so()
    );
    assert!(
        r.so().contains("Wrote install stamp for rootfs."),
        "{}",
        r.so()
    );
}

/// The stamp JSON an install wrote, ready to be served back to a stamp read.
fn written_stamp(r: &Run) -> String {
    let script = script_with(r, WRITE_STAMP);
    let start = script.find("<< 'STAMP_EOF'").unwrap();
    let body = &script[start..];
    let begin = body.find('\n').unwrap() + 1;
    let end = body.find("\nSTAMP_EOF").unwrap();
    let json = body[begin..end].replace("__AVOCADO_CONTENT_HASH__", "sha256:00");
    let value: serde_json::Value = serde_json::from_str(&json).expect("stamp is JSON");
    value.to_string()
}

#[test]
fn rootfs_install_is_a_no_op_when_the_recorded_stamp_matches_the_inputs() {
    let project = project_with(&config(PKGS));
    let first = run_in(project, &["rootfs", "install"], &[], &[]);
    assert_eq!(first.out.status.code(), Some(0), "stderr: {}", first.se());
    let stamp = written_stamp(&first);
    let reply: &'static str =
        Box::leak(format!("rootfs/install.stamp:::{stamp}\n").into_boxed_str());

    let again = run_in(
        first.project,
        &["rootfs", "install"],
        &[Reply {
            needle: "rootfs/install.stamp:::",
            exit: 0,
            stdout: reply,
        }],
        &[],
    );
    assert_eq!(again.out.status.code(), Some(0), "stderr: {}", again.se());
    assert!(
        again.so().contains("rootfs sysroot is up to date."),
        "{}",
        again.so()
    );
    assert!(
        again.execs(DNF_INSTALL).is_empty(),
        "no dnf transaction runs"
    );
    assert!(
        again.execs(WRITE_STAMP).is_empty(),
        "the stamp is left alone"
    );
}

#[test]
fn rootfs_install_reinstalls_when_the_package_list_changed_since_the_stamp() {
    let project = project_with(&config(PKGS));
    let first = run_in(project, &["rootfs", "install"], &[], &[]);
    assert_eq!(first.out.status.code(), Some(0), "stderr: {}", first.se());
    let stamp = written_stamp(&first);
    let reply: &'static str =
        Box::leak(format!("rootfs/install.stamp:::{stamp}\n").into_boxed_str());
    std::fs::write(
        first.project.path().join("avocado.yaml"),
        config("rootfs:\n  packages:\n    my-pkg: '*'\n    extra-pkg: '*'\n"),
    )
    .unwrap();

    let again = run_in(
        first.project,
        &["rootfs", "install"],
        &[Reply {
            needle: "rootfs/install.stamp:::",
            exit: 0,
            stdout: reply,
        }],
        &[],
    );
    assert_eq!(again.out.status.code(), Some(0), "stderr: {}", again.se());
    assert!(!again.so().contains("is up to date"), "{}", again.so());
    assert!(script_with(&again, DNF_INSTALL).contains("extra-pkg"));
}

#[test]
fn rootfs_install_cleans_and_reports_packages_dropped_from_the_config() {
    let project = project_with(&config(""));
    // A first install produces a lock; then record one more package in it.
    let first = run_in(project, &["rootfs", "install"], &[LOCK_ROWS], &[]);
    assert_eq!(first.out.status.code(), Some(0), "stderr: {}", first.se());
    let mut lock = LockFile::load(first.project.path()).unwrap();
    let mut versions = std::collections::HashMap::new();
    versions.insert("stale-pkg".to_string(), "1.0-r0.x86_64".to_string());
    lock.update_sysroot_versions(TARGET, &SysrootType::Rootfs, versions);
    lock.save(first.project.path()).unwrap();

    let again = run_in(
        first.project,
        &["--no-stamps", "rootfs", "install"],
        &[LOCK_ROWS],
        &[],
    );
    assert_eq!(again.out.status.code(), Some(0), "stderr: {}", again.se());
    assert!(
        again.so().contains(
            "Packages removed from rootfs: stale-pkg. Cleaning sysroot for fresh install."
        ),
        "{}",
        again.so()
    );
    assert_eq!(
        again.execs(CLEAN_CMD).len(),
        1,
        "the sysroot is wiped before the reinstall"
    );
    assert!(
        !again.lock_text().contains("stale-pkg"),
        "the dropped package leaves the lock:\n{}",
        again.lock_text()
    );
}

#[test]
fn rootfs_install_cleans_and_repins_the_kernel_when_the_lock_lost_its_pin() {
    let project = project_with(&config(""));
    let first = run_in(project, &["rootfs", "install"], &[LOCK_ROWS], &[]);
    assert_eq!(first.out.status.code(), Some(0), "stderr: {}", first.se());
    // `avocado update` clears the pins but leaves the sysroot behind.
    let mut lock = LockFile::load(first.project.path()).unwrap();
    lock.remove_kernel_version(TARGET, &SysrootType::Rootfs);
    lock.save(first.project.path()).unwrap();

    let again = run_in(
        first.project,
        &["--no-stamps", "rootfs", "install"],
        &[LOCK_ROWS],
        &[],
    );
    assert_eq!(again.out.status.code(), Some(0), "stderr: {}", again.se());
    assert!(
        !again.so().contains("kernel pin changed"),
        "with no previous pin there is nothing to report: {}",
        again.so()
    );
    assert_eq!(
        again.execs(CLEAN_CMD).len(),
        1,
        "the possibly stale sysroot is wiped"
    );
    assert_eq!(
        again
            .lock()
            .get_kernel_version(TARGET, &SysrootType::Rootfs)
            .map(String::as_str),
        Some("6.12")
    );
}

#[test]
fn rootfs_install_a_failed_wipe_fails_the_install_after_the_packages_landed() {
    let project = project_with(&config(PKGS));
    // No stamp on record with stamps enabled means the sysroot is rebuilt from
    // empty, so the wipe runs even on a first install.
    let r = run_in(
        project,
        &["rootfs", "install"],
        &[Reply {
            needle: CLEAN_CMD,
            exit: 1,
            stdout: "",
        }],
        &[],
    );
    assert_eq!(r.out.status.code(), Some(1), "stdout: {}", r.so());
    assert!(
        r.se()
            .contains("Failed to clean the rootfs sysroot before reinstalling."),
        "{}",
        r.se()
    );
    assert!(
        r.se().contains(
            "the install did not complete: the sysroot could not be cleaned first, so stale contents may remain"
        ),
        "{}",
        r.se()
    );
    assert!(
        r.execs(WRITE_STAMP).is_empty(),
        "no stamp over a dirty sysroot"
    );
}

#[test]
fn rootfs_install_an_unreadable_version_query_fails_without_a_stamp_but_keeps_the_pins() {
    let r = install(
        &config(PKGS),
        &[],
        &[Reply {
            needle: VERSION_QUERY,
            exit: 0,
            stdout: "",
        }],
    );
    // The package-version query returns nothing parseable.
    assert_eq!(r.out.status.code(), Some(1), "stdout: {}", r.so());
    assert!(
        r.se().contains(
            "the install did not complete: the installed package versions could not be read"
        ),
        "{}",
        r.se()
    );
    assert!(r.execs(WRITE_STAMP).is_empty());
    assert_eq!(
        r.lock()
            .get_kernel_version(TARGET, &SysrootType::Rootfs)
            .map(String::as_str),
        Some("6.12"),
        "the kernel pin describes what landed, so the lock is still saved"
    );
}

#[test]
fn rootfs_install_a_failed_kernel_staging_fails_with_the_staging_cause() {
    let r = install(
        &config(""),
        &[],
        &[
            Reply {
                needle: MODULES_PROBE,
                exit: 0,
                stdout: "AVOCADO_PROBE_OK\npackagegroup-avocado-rootfs-modules-6.12\n",
            },
            Reply {
                needle: "KERNEL_DIR=",
                exit: 1,
                stdout: "",
            },
        ],
    );
    assert_eq!(r.out.status.code(), Some(1), "stdout: {}", r.so());
    assert!(
        r.se().contains(
            "the kernel sysroot could not be staged (Failed to stage kernel sysroot for kernel-version '6.12')"
        ),
        "{}",
        r.se()
    );
    assert!(r.execs(WRITE_STAMP).is_empty());
}

#[test]
fn rootfs_install_stages_the_kernel_sysroot_and_records_the_kernel_image_version() {
    let r = install(&config(""), &[], &[]);
    assert_eq!(r.out.status.code(), Some(0), "stderr: {}", r.se());
    let stage = script_with(&r, "KERNEL_DIR=");
    assert!(
        stage.contains("KERNEL_DIR=\"$AVOCADO_PREFIX/kernel/6.12\""),
        "{stage}"
    );
    assert!(
        r.so()
            .contains("Staged kernel sysroot at $AVOCADO_PREFIX/kernel/6.12."),
        "{}",
        r.so()
    );
    assert!(
        r.lock_text().contains("kernel-image-6.12"),
        "the kernel sysroot entry records the image package:\n{}",
        r.lock_text()
    );
}

#[test]
fn rootfs_install_a_failing_stamp_write_warns_but_still_succeeds() {
    let r = install(
        &config(PKGS),
        &[],
        &[Reply {
            needle: WRITE_STAMP,
            exit: 1,
            stdout: "",
        }],
    );
    // run_in_container returns Ok(false) for a failed exec, which the stamp
    // writer does not treat as an error: the install still reports success.
    assert_eq!(r.out.status.code(), Some(0), "stderr: {}", r.se());
    assert!(r.so().contains("Installed rootfs sysroot."), "{}", r.so());
}

#[test]
fn rootfs_install_renders_the_overlay_step_with_the_configured_mode() {
    let yaml = config(
        "rootfs:\n  packages:\n    my-pkg: '*'\n  overlay:\n    dir: overlay\n    mode: opaque\n",
    );
    let project = project_with(&yaml);
    std::fs::create_dir_all(project.path().join("overlay")).unwrap();
    let r = run_in(project, &["rootfs", "install"], &[], &[]);
    assert_eq!(r.out.status.code(), Some(0), "stderr: {}", r.se());
    let dnf = script_with(&r, DNF_INSTALL);
    assert!(
        dnf.contains("Applying overlay 'overlay' to rootfs sysroot (opaque mode)"),
        "{dnf}"
    );
}

#[test]
fn rootfs_install_without_an_overlay_still_prunes_what_an_old_overlay_placed() {
    let r = install(&config(PKGS), &[], &[]);
    assert_eq!(r.out.status.code(), Some(0), "stderr: {}", r.se());
    let dnf = script_with(&r, DNF_INSTALL);
    assert!(dnf.contains("no overlay configured"), "{dnf}");
    assert!(
        dnf.contains("depmod"),
        "depmod runs after the overlay: {dnf}"
    );
}

#[test]
fn rootfs_install_reports_an_unreadable_config_with_its_path() {
    let r = install(&config(PKGS), &["-C", "missing.yaml"], &[]);
    assert_eq!(r.out.status.code(), Some(1));
    assert!(
        r.se()
            .contains("Failed to load composed config from missing.yaml"),
        "{}",
        r.se()
    );
    assert!(r.calls.is_empty());
}

#[test]
fn rootfs_install_without_an_sdk_image_fails_before_any_container_runs() {
    let yaml = format!(
        "default_target: {TARGET}\ndistro:\n  channel: apollo-edge\n  version: 0.1.0\n\
         runtimes:\n  default:\n    target: {TARGET}\nextensions: {{}}\n"
    );
    let r = install(&yaml, &[], &[]);
    assert_eq!(r.out.status.code(), Some(1));
    assert!(
        r.se()
            .contains("No container image specified in config under 'sdk.image'"),
        "{}",
        r.se()
    );
    assert!(r.calls.is_empty());
}

// ------------------------------------------------- image: host copy ----

const RAW_NAME: &str = "avocado-image-rootfs-x86_64-unknown-linux-gnu.erofs-lz4";

#[test]
fn rootfs_image_out_accepts_an_absolute_host_directory() {
    let dest = tempfile::tempdir().unwrap();
    let out_dir = dest.path().join("images");
    let r = run(
        &config(""),
        &["rootfs", "image", "--out", out_dir.to_str().unwrap()],
        &[],
    );
    assert_eq!(r.out.status.code(), Some(0), "stderr: {}", r.se());
    assert!(out_dir.is_dir(), "the absolute directory is created");
    assert!(
        r.so()
            .contains(&format!("Copied {RAW_NAME} to {}", out_dir.display())),
        "{}",
        r.so()
    );
    assert!(
        !r.project.path().join("images").exists(),
        "an absolute path is not re-rooted under the project"
    );
}

#[test]
fn rootfs_image_out_with_a_kab_wrap_copies_only_the_kab_artifact() {
    let yaml = config("rootfs:\n  image:\n    type: kab\n    args: '-v 1'\n");
    let keyset = tempfile::NamedTempFile::new().unwrap();
    let r = run_in(
        project_with(&yaml),
        &["rootfs", "image", "--out", "dist"],
        &[SCAN],
        &[("KAB_KEYSET_FILE", keyset.path().to_str().unwrap())],
    );
    assert_eq!(r.out.status.code(), Some(0), "stderr: {}", r.se());
    let kab = format!("{RAW_NAME}.kab");
    assert!(
        r.so().contains(&format!("Copied {kab} to ")),
        "the wrapped artifact is the one delivered: {}",
        r.so()
    );
    let cp = r
        .calls
        .iter()
        .find(|c| c.argv.first().map(String::as_str) == Some("cp"))
        .expect("a docker cp copies the artifact out");
    assert!(
        cp.argv
            .iter()
            .any(|a| a.ends_with(&format!(":/opt/_avocado/{TARGET}/output/images/{kab}"))),
        "{:?}",
        cp.argv
    );
}

#[test]
fn rootfs_image_out_reports_a_docker_cp_failure_naming_the_file() {
    let r = run_full(
        project_with(&config("")),
        &["rootfs", "image", "--out", "dist"],
        &[],
        &[("cp", 1, "")],
        &[],
        None,
    );
    assert_eq!(r.out.status.code(), Some(1), "stdout: {}", r.so());
    assert!(
        r.se()
            .contains(&format!("Failed to copy {RAW_NAME} to host")),
        "{}",
        r.se()
    );
    assert!(r.se().contains("docker cp failed"), "{}", r.se());
    assert!(
        !r.so().contains("Built rootfs image."),
        "a failed delivery is not reported as built: {}",
        r.so()
    );
}

#[test]
fn rootfs_image_out_under_a_regular_file_fails_naming_the_directory() {
    let project = project_with(&config(""));
    std::fs::write(project.path().join("blocker"), "x").unwrap();
    let r = run_in(
        project,
        &["rootfs", "image", "--out", "blocker/dist"],
        &[],
        &[],
    );
    assert_eq!(r.out.status.code(), Some(1), "stdout: {}", r.so());
    assert!(
        r.se().contains("Failed to mkdir -p ") && r.se().contains("blocker/dist"),
        "{}",
        r.se()
    );
}

// ------------------------------------------------ image: bad verity ----

#[test]
fn rootfs_image_rejects_a_non_boolean_verity_naming_the_rootfs_section() {
    let yaml = config("rootfs:\n  image:\n    verity: maybe\n");
    let r = run(&yaml, &["rootfs", "image"], &[]);
    assert_eq!(r.out.status.code(), Some(1), "stdout: {}", r.so());
    assert!(
        r.se().contains("image.verity must be a boolean"),
        "{}",
        r.se()
    );
    assert!(r.execs(BUILD_MARK).is_empty(), "nothing runs");
}

// ------------------------------------------------------- --runs-on ----

fn fake_ssh_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    // Call 3 is the remote `avocado --version`; every other call exits 0.
    std::fs::write(dir.path().join("version.out"), "avocado 999.0.0\n").unwrap();
    std::fs::write(dir.path().join("script"), "3\t0\tversion.out\n").unwrap();
    dir
}

const RUNS_ON_PLAIN: &[Plain] = &[
    (
        "volume inspect",
        0,
        "/var/lib/docker/volumes/avo-fake/_data\n",
    ),
    ("inspect", 0, "true\n"),
];

fn nfs_container_was_removed(calls: &[Call]) -> bool {
    let name = calls
        .iter()
        .find(|c| c.argv[0] == "run" && c.argv.iter().any(|a| a == "--privileged"))
        .and_then(|c| {
            let at = c.argv.iter().position(|a| a == "--name")?;
            c.argv.get(at + 1).cloned()
        })
        .expect("the NFS server container was started");
    calls.iter().any(|c| {
        c.argv == ["rm", "-f", name.as_str()] || c.argv == ["stop", "-t", "2", name.as_str()]
    })
}

#[test]
fn rootfs_image_runs_on_a_remote_host_and_tears_the_nfs_server_down_afterwards() {
    let ssh = fake_ssh_dir();
    let r = run_full(
        project_with(&config("")),
        &[
            "--runs-on",
            "user@127.0.0.2",
            "--sdk-arch",
            "x86-64",
            "rootfs",
            "image",
        ],
        &[],
        RUNS_ON_PLAIN,
        &[],
        Some(ssh.path()),
    );
    assert_eq!(r.out.status.code(), Some(0), "stderr: {}", r.se());
    assert!(r.so().contains("Built rootfs image."), "{}", r.so());
    assert!(
        nfs_container_was_removed(&r.calls),
        "the NFS server is removed after the run"
    );
    assert!(
        ssh_ran(ssh.path(), BUILD_MARK),
        "the image script ran on the remote host"
    );
}

#[test]
fn rootfs_image_runs_on_still_tears_down_when_the_remote_run_errors() {
    let ssh = fake_ssh_dir();
    // No --sdk-arch: the remote run cannot pick a platform and errors after
    // the NFS server is already up.
    let r = run_full(
        project_with(&config("")),
        &["--runs-on", "user@127.0.0.2", "rootfs", "image"],
        &[],
        RUNS_ON_PLAIN,
        &[],
        Some(ssh.path()),
    );
    assert_eq!(r.out.status.code(), Some(1), "stdout: {}", r.so());
    assert!(
        r.se().contains("Remote container execution failed"),
        "{}",
        r.se()
    );
    assert!(
        nfs_container_was_removed(&r.calls),
        "teardown runs whatever the build did: {}",
        r.se()
    );
}

/// Whether any recorded ssh call carried `needle`.
fn ssh_ran(dir: &std::path::Path, needle: &str) -> bool {
    let Ok(entries) = std::fs::read_dir(dir.join("calls")) else {
        return false;
    };
    entries.flatten().any(|e| {
        std::fs::read(e.path().join("argv"))
            .map(|b| String::from_utf8_lossy(&b).contains(needle))
            .unwrap_or(false)
    })
}

#[test]
fn rootfs_image_runs_on_a_failed_remote_setup_exits_nonzero_before_building() {
    let ssh = fake_ssh_dir();
    // Call 2 is the connectivity check.
    std::fs::write(
        ssh.path().join("script"),
        "2\t255\t-\tboom.err\n3\t0\tversion.out\n",
    )
    .unwrap();
    std::fs::write(ssh.path().join("boom.err"), "no route\n").unwrap();
    let r = run_full(
        project_with(&config("")),
        &["--runs-on", "user@127.0.0.2", "rootfs", "image"],
        &[],
        RUNS_ON_PLAIN,
        &[],
        Some(ssh.path()),
    );
    assert_eq!(r.out.status.code(), Some(1), "stdout: {}", r.so());
    assert!(r.execs(BUILD_MARK).is_empty(), "no build is attempted");
}

// ------------------------------------------ image: reuse-gate helpers ----

use avocado_cli::commands::rootfs::image::{
    gate_image_section, render_hook_block, resolve_install_hooks, rootfs_image_sidecars,
    rootfs_os_release_sidecar, rootfs_verity_sidecars,
};

#[test]
fn a_reuse_gate_sources_the_exports_only_when_reuse_is_true() {
    let reuse = gate_image_section("BUILD", "$OUT/img", "GATE", "rootfs", true, &[]);
    assert!(reuse.contains("GATE=\"1\""), "{reuse}");
    assert!(
        reuse.contains(
            "if [ \"$GATE\" = \"1\" ] && [ -f \"$OUT/img\" ] && [ -s \"$OUT/img.exports\" ]; then"
        ),
        "{reuse}"
    );
    assert!(
        reuse.contains("rootfs image is up to date; reusing $OUT/img"),
        "{reuse}"
    );
    assert!(reuse.contains(". \"$OUT/img.exports\""), "{reuse}");
    assert!(reuse.contains("else\nBUILD\nfi"), "{reuse}");

    let rebuild = gate_image_section("BUILD", "$OUT/img", "GATE", "rootfs", false, &[]);
    assert!(rebuild.contains("GATE=\"0\""), "{rebuild}");
}

#[test]
fn a_reuse_gate_requires_every_sidecar_to_be_non_empty() {
    let gate = gate_image_section(
        "BUILD",
        "$OUT/img",
        "GATE",
        "rootfs",
        true,
        &["$OUT/img.os-release", "$OUT/img.verity"],
    );
    assert!(
        gate.contains(
            "[ -s \"$OUT/img.exports\" ] && [ -s \"$OUT/img.os-release\" ] && [ -s \"$OUT/img.verity\" ]; then"
        ),
        "{gate}"
    );
}

#[test]
fn rootfs_sidecars_always_carry_the_os_release_and_the_verity_pair_only_when_on() {
    assert_eq!(rootfs_os_release_sidecar("$OUT/img"), "$OUT/img.os-release");
    assert_eq!(
        rootfs_image_sidecars("$OUT/img", false),
        vec!["$OUT/img.os-release".to_string()]
    );
    let on = rootfs_image_sidecars("$OUT/img", true);
    assert_eq!(
        on,
        vec![
            "$OUT/img.os-release".to_string(),
            "$OUT/rootfs-verity/avocado-image-rootfs-$TARGET_ARCH.verity".to_string(),
            "$OUT/rootfs-verity/avocado-image-rootfs-$TARGET_ARCH.roothash".to_string(),
        ]
        .into_iter()
        .map(|s| s.replace("$OUT/rootfs-verity", "$OUTPUT_DIR/rootfs-verity"))
        .collect::<Vec<_>>()
    );
    assert!(rootfs_verity_sidecars(false).is_empty());
}

#[test]
fn hook_blocks_render_one_indented_line_per_command_and_nothing_when_empty() {
    assert_eq!(render_hook_block("post_install", &[]), "");
    assert_eq!(
        render_hook_block("post_install", &["a".to_string(), "b".to_string()]),
        "    echo \"Running post_install hooks (2 command(s))...\"\n    a\n    b"
    );
}

#[test]
fn a_user_post_install_script_replaces_the_defaults_with_one_guarded_invocation() {
    let hooks = resolve_install_hooks(Some("scripts/post.sh"), &["default-one", "default-two"]);
    assert_eq!(hooks.len(), 1, "{hooks:?}");
    assert!(hooks[0].contains("/opt/src/scripts/post.sh"), "{hooks:?}");
    assert!(!hooks.iter().any(|h| h.contains("default-")), "{hooks:?}");
    assert_eq!(
        resolve_install_hooks(None, &["default-one", "default-two"]),
        vec!["default-one".to_string(), "default-two".to_string()]
    );
}
