//! `avocado ext image` and `avocado ext package` driven end to end against the
//! recording fake `docker`: what each run asks the container to do (the image
//! or RPM build script), what it prints, and which configurations it refuses.
//!
//! `--no-stamps` keeps most runs off the stamp preflight, which would need a
//! populated SDK volume; the stamp-gated paths run without it and with a
//! scripted stamp read.

#[path = "common/fake_engine.rs"]
mod fake_engine;

use fake_engine::{Call, FakeEngine};
use std::path::{Path, PathBuf};

const TARGET: &str = "x86_64-unknown-linux-gnu";
const IMAGE: &str = "ghcr.io/avocado-framework/avocado-sdk:latest";

/// A project whose `extensions:` section is `ext_yaml` (already indented two
/// spaces) and whose runtimes are `runtimes_yaml`.
fn config(ext_yaml: &str, runtimes_yaml: &str) -> String {
    format!(
        "default_target: {TARGET}
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: {IMAGE}
{runtimes_yaml}extensions:
{ext_yaml}"
    )
}

/// No `runtimes:` block, so no runtime is picked for the run.
const NO_RUNTIMES: &str = "";

/// The usual single extension `myext`, with `extra` lines (indented four
/// spaces) appended to its body.
fn ext(extra: &str) -> String {
    format!("  myext:\n    version: 1.0.0\n    types:\n      - sysext\n{extra}")
}

struct Ran {
    code: Option<i32>,
    stdout: String,
    stderr: String,
    calls: Vec<Call>,
    project: tempfile::TempDir,
    _engine: FakeEngine,
}

impl Ran {
    /// The one container run whose script carries `marker`.
    fn script(&self, marker: &str) -> String {
        let hits: Vec<String> = self
            .calls
            .iter()
            .map(|c| format!("{}\n{}", c.argv.join("\n"), c.stdin_text()))
            .filter(|s| s.contains(marker))
            .collect();
        assert_eq!(
            hits.len(),
            1,
            "expected exactly one container run containing {marker:?}, got {}; stderr: {}",
            hits.len(),
            self.stderr
        );
        hits.into_iter().next().unwrap()
    }

    fn no_script(&self, marker: &str) -> bool {
        !self
            .calls
            .iter()
            .any(|c| format!("{}\n{}", c.argv.join("\n"), c.stdin_text()).contains(marker))
    }
}

/// Calls recorded by `engine`, retried while a call directory is half written.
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

struct Setup<'a> {
    yaml: String,
    files: &'a [(&'a str, &'a str)],
    envs: &'a [(&'a str, &'a str)],
    rules: &'a [(&'a str, i32, &'a str, &'a str)],
}

fn avocado(setup: Setup<'_>, args: &[&str]) -> Ran {
    let mut engine = FakeEngine::new();
    for (prefix, exit, out, err) in setup.rules {
        engine.rule(prefix, *exit, out, err);
    }
    let project = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("avocado.yaml"), &setup.yaml).unwrap();
    for (rel, body) in setup.files {
        let p = project.path().join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    }
    let mut cmd = engine.command(env!("CARGO_BIN_EXE_avocado"), args);
    cmd.env("AVOCADO_REPO_URL", "http://127.0.0.1:9")
        .env_remove("AVOCADO_RUNTIME")
        .env_remove("KAB_KEYSET_FILE")
        .current_dir(project.path());
    for (k, v) in setup.envs {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("run avocado");
    let calls = calls_after(&engine);
    Ran {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        calls,
        project,
        _engine: engine,
    }
}

fn simple(yaml: String, args: &[&str]) -> Ran {
    avocado(
        Setup {
            yaml,
            files: &[],
            envs: &[],
            rules: &[],
        },
        args,
    )
}

/// What the SBOM scan finds: `mypkg` in `myext`, next to an unrelated
/// extension whose RPM database cannot be read.
const SCAN: &[(&str, i32, &str, &str)] = &[(
    "exec",
    0,
    "##SCOPE\trootfs\t/p/rootfs\n\
     ##SCOPE\text:other\t/p/extensions/other\n\
     ##FAILED\text:other\n\
     ##SCOPE\text:myext\t/p/extensions/myext\n\
     mypkg\t1.0\tr0\tx86_64\t(none)\tMIT\t(none)\t(none)\tmypkg-1.0-r0.src.rpm\t(none)\t0\t7\tA package\n",
    "",
)];

fn image(extra_ext: &str, extra_args: &[&str]) -> Ran {
    let mut args = vec!["--offline", "--no-stamps", "ext", "image", "myext"];
    args.extend_from_slice(extra_args);
    simple(config(&ext(extra_ext), NO_RUNTIMES), &args)
}

fn package(extra_ext: &str, extra_args: &[&str]) -> Ran {
    let mut args = vec!["--offline", "--no-stamps", "ext", "package", "myext"];
    args.extend_from_slice(extra_args);
    simple(config(&ext(extra_ext), NO_RUNTIMES), &args)
}

// ---------------------------------------------------------------- ext image

#[test]
fn image_default_filesystem_is_erofs_lz4_with_package_state_excluded() {
    let ran = image("", &[]);
    assert_eq!(ran.code, Some(0), "stderr: {}", ran.stderr);
    let script = ran.script("EXT_NAME=");
    assert!(script.contains("EXT_NAME=\"myext\""), "{script}");
    assert!(script.contains("EXT_VERSION=\"1.0.0\""), "{script}");
    assert!(
        script.contains("# Create erofs image\nmkfs.erofs"),
        "{script}"
    );
    assert!(script.contains("-z lz4hc \\"), "{script}");
    assert!(
        script.contains("--exclude-path=usr/lib/sysimage/rpm \\"),
        "package-manager state is kept out of the image: {script}"
    );
    assert!(!script.contains("mksquashfs"), "{script}");
    assert!(
        script.contains("rm -f \"${OUTPUT_FILE%.raw}.verity\" \"${OUTPUT_FILE%.raw}.roothash\""),
        "verity off clears stale sidecars: {script}"
    );
    assert!(!script.contains("veritysetup"), "{script}");
    assert!(!script.contains("kabtool"), "{script}");
    assert!(
        ran.stdout
            .contains("Successfully created image for extension 'myext-1.0.0' (types: sysext)."),
        "stdout: {}",
        ran.stdout
    );
    assert!(ran.script("EXT_NAME=").contains(IMAGE));
}

#[test]
fn image_squashfs_extension_filesystem_selects_mksquashfs_with_exclusions() {
    let ran = image("    filesystem: squashfs\n", &[]);
    assert_eq!(ran.code, Some(0), "stderr: {}", ran.stderr);
    let script = ran.script("EXT_NAME=");
    assert!(
        script.contains("# Create squashfs image\nmksquashfs"),
        "{script}"
    );
    assert!(
        script.contains("-reproducible \\\n  -e \"var/lib/rpm\" \\\n  -e \"var/lib/dnf\"")
            && script.contains(" \\\n  -e \"usr/lib/sysimage/rpm\""),
        "{script}"
    );
    assert!(!script.contains("mkfs.erofs"), "{script}");
}

#[test]
fn image_erofs_zst_filesystem_passes_the_zstd_flag() {
    let ran = image("    filesystem: erofs-zst\n", &[]);
    assert_eq!(ran.code, Some(0), "stderr: {}", ran.stderr);
    let script = ran.script("EXT_NAME=");
    assert!(script.contains("-z zstd \\"), "{script}");
    assert!(!script.contains("lz4hc"), "{script}");
}

#[test]
fn image_plain_erofs_filesystem_passes_no_compression_flag() {
    let ran = image("    filesystem: erofs\n", &[]);
    assert_eq!(ran.code, Some(0), "stderr: {}", ran.stderr);
    let script = ran.script("EXT_NAME=");
    assert!(script.contains("mkfs.erofs"), "{script}");
    assert!(
        !script.contains("-z lz4hc") && !script.contains("-z zstd"),
        "{script}"
    );
}

#[test]
fn image_rejects_an_unknown_filesystem_before_running_any_script() {
    let ran = image("    filesystem: ext4\n", &[]);
    assert_eq!(ran.code, Some(1));
    assert!(
        ran.stderr.contains(
            "Extension 'myext' has invalid filesystem type 'ext4'. Must be 'squashfs', 'erofs', 'erofs-lz4', or 'erofs-zst'."
        ),
        "stderr: {}",
        ran.stderr
    );
    assert!(ran.no_script("EXT_NAME="));
}

#[test]
fn image_rejects_an_unknown_image_type() {
    let ran = image("    image:\n      type: iso\n", &[]);
    assert_eq!(ran.code, Some(1));
    assert!(
        ran.stderr
            .contains("Extension 'myext' has invalid image type 'iso'. Must be 'raw' or 'kab'."),
        "stderr: {}",
        ran.stderr
    );
    assert!(ran.no_script("EXT_NAME="));
}

#[test]
fn image_rejects_a_non_boolean_verity_setting() {
    let ran = image("    image:\n      verity: yes-please\n", &[]);
    assert_eq!(ran.code, Some(1));
    assert!(
        ran.stderr
            .contains("image.verity must be a boolean (true/false)"),
        "stderr: {}",
        ran.stderr
    );
    assert!(ran.no_script("EXT_NAME="));
}

#[test]
fn image_verity_true_computes_the_hash_tree_before_finishing() {
    let ran = image("    image:\n      verity: true\n", &[]);
    assert_eq!(ran.code, Some(0), "stderr: {}", ran.stderr);
    let script = ran.script("EXT_NAME=");
    assert!(script.contains("veritysetup format"), "{script}");
    assert!(
        script.contains("--root-hash-file=\"$ROOTHASH_FILE\""),
        "{script}"
    );
    assert!(
        !script.contains("rm -f \"${OUTPUT_FILE%.raw}.verity\" \"${OUTPUT_FILE%.raw}.roothash\"\n"),
        "verity on must not take the sidecar-clearing branch: {script}"
    );
}

#[test]
fn image_var_files_patterns_are_excluded_without_their_glob_suffix() {
    let ran = image("    var_files:\n      - data/**\n      - logs/*\n", &[]);
    assert_eq!(ran.code, Some(0), "stderr: {}", ran.stderr);
    let script = ran.script("EXT_NAME=");
    assert!(script.contains("--exclude-path=data \\"), "{script}");
    assert!(script.contains("--exclude-path=logs \\"), "{script}");
    assert!(!script.contains("data/**"), "{script}");
}

#[test]
fn image_source_date_epoch_from_config_is_exported_in_the_script() {
    let yaml = format!(
        "source_date_epoch: 1700000000\n{}",
        config(&ext(""), NO_RUNTIMES)
    );
    let ran = simple(yaml, &["--offline", "--no-stamps", "ext", "image", "myext"]);
    assert_eq!(ran.code, Some(0), "stderr: {}", ran.stderr);
    assert!(
        ran.script("EXT_NAME=")
            .contains("export SOURCE_DATE_EPOCH=1700000000"),
        "stderr: {}",
        ran.stderr
    );
}

#[test]
fn image_no_stamps_run_removes_its_own_stamp_first_and_writes_none() {
    let ran = image("", &[]);
    assert_eq!(ran.code, Some(0), "stderr: {}", ran.stderr);
    let script = ran.script("EXT_NAME=");
    assert!(
        script.contains("\nrm -f \"$AVOCADO_PREFIX/.stamps/\"'ext/myext/image.stamp'\n\nset -e\n"),
        "{script}"
    );
    assert!(
        ran.no_script("image.stamp:::"),
        "--no-stamps must not write a stamp"
    );
}

#[test]
fn image_kab_without_keyset_env_is_refused_naming_the_variable() {
    let ran = image("    image:\n      type: kab\n", &[]);
    assert_eq!(ran.code, Some(1));
    assert!(
        ran.stderr.contains(
            "Extension 'myext' has image type 'kab' but KAB_KEYSET_FILE environment variable is not set."
        ),
        "stderr: {}",
        ran.stderr
    );
    assert!(ran.no_script("EXT_NAME="));
}

#[test]
fn image_kab_with_missing_keyset_file_is_refused_naming_the_path() {
    let yaml = config(&ext("    image:\n      type: kab\n"), NO_RUNTIMES);
    let ran = avocado(
        Setup {
            yaml,
            files: &[],
            envs: &[("KAB_KEYSET_FILE", "/nonexistent/keyset.json")],
            rules: &[],
        },
        &["--offline", "--no-stamps", "ext", "image", "myext"],
    );
    assert_eq!(ran.code, Some(1));
    assert!(
        ran.stderr.contains(
            "KAB_KEYSET_FILE points to '/nonexistent/keyset.json' but the file does not exist."
        ),
        "stderr: {}",
        ran.stderr
    );
}

#[test]
fn image_kab_mounts_the_keyset_and_wraps_the_image_with_default_kabtool_args() {
    let keyset = tempfile::NamedTempFile::new().unwrap();
    let keyset_path = keyset.path().to_str().unwrap().to_string();
    let yaml = config(&ext("    image:\n      type: kab\n"), NO_RUNTIMES);
    let ran = avocado(
        Setup {
            yaml,
            files: &[],
            envs: &[("KAB_KEYSET_FILE", &keyset_path)],
            rules: SCAN,
        },
        &["--offline", "--no-stamps", "ext", "image", "myext"],
    );
    assert_eq!(ran.code, Some(0), "stderr: {}", ran.stderr);
    let mount = format!("{keyset_path}:/tmp/kab.keyset:ro");
    assert!(
        ran.calls
            .iter()
            .any(|c| c.argv.windows(2).any(|w| w[0] == "-v" && w[1] == mount)),
        "keyset bind mount missing from every recorded call"
    );
    let run = ran
        .calls
        .iter()
        .find(|c| c.argv.iter().any(|a| a.contains("EXT_NAME=")))
        .expect("image build run");
    assert!(
        run.argv
            .windows(2)
            .any(|w| w[0] == "-e" && w[1] == "KAB_KEYSET_FILE=/tmp/kab.keyset"),
        "keyset env missing, argv: {:?}",
        run.argv
    );
    let script = ran.script("EXT_NAME=");
    assert!(
        script.contains("kabtool -b -t kos.layer -v \"$EXT_VERSION\" --tag \"$AVOCADO_TARGET\" \\"),
        "{script}"
    );
    assert!(script.contains("-k \"$KAB_KEYSET_FILE\""), "{script}");
    assert!(
        script.contains("zip -Z store tmp.zip layer.img descriptor.json sbom.json"),
        "{script}"
    );
    let staged = std::fs::read_dir(ran.project.path().join(".avocado/kab-sbom"));
    let staged: Vec<_> = staged.unwrap().map(|f| f.unwrap()).collect();
    assert_eq!(staged.len(), 1, "{staged:?}");
    let name = staged[0].file_name().into_string().unwrap();
    assert!(name.starts_with("myext."), "{name}");
    assert!(script.contains(&name.replace("myext", "mv \"/opt/src/.avocado/kab-sbom/$EXT_NAME")));
    let sbom = std::fs::read_to_string(staged[0].path()).unwrap();
    assert!(sbom.contains("pkg:rpm/avocado/mypkg@1.0-r0"), "{sbom}");
    assert!(
        ran.stdout
            .contains("Successfully created image for extension 'myext-1.0.0'"),
        "stdout: {}",
        ran.stdout
    );
}

#[test]
fn image_kab_custom_args_replace_the_default_kabtool_arguments() {
    let keyset = tempfile::NamedTempFile::new().unwrap();
    let keyset_path = keyset.path().to_str().unwrap().to_string();
    let yaml = config(
        &ext("    image:\n      type: kab\n      args: -b -t custom.layer\n"),
        NO_RUNTIMES,
    );
    let ran = avocado(
        Setup {
            yaml,
            files: &[],
            envs: &[("KAB_KEYSET_FILE", &keyset_path)],
            rules: SCAN,
        },
        &["--offline", "--no-stamps", "ext", "image", "myext"],
    );
    assert_eq!(ran.code, Some(0), "stderr: {}", ran.stderr);
    let script = ran.script("EXT_NAME=");
    assert!(script.contains("kabtool -b -t custom.layer \\"), "{script}");
    assert!(!script.contains("kos.layer"), "{script}");
}

#[test]
fn image_kab_keyset_mount_is_appended_after_user_container_args() {
    let keyset = tempfile::NamedTempFile::new().unwrap();
    let keyset_path = keyset.path().to_str().unwrap().to_string();
    let yaml = config(&ext("    image:\n      type: kab\n"), NO_RUNTIMES);
    let ran = avocado(
        Setup {
            yaml,
            files: &[],
            envs: &[("KAB_KEYSET_FILE", &keyset_path)],
            rules: SCAN,
        },
        &[
            "--offline",
            "--no-stamps",
            "ext",
            "image",
            "myext",
            "--container-arg",
            "--cap-add=SYS_ADMIN",
        ],
    );
    assert_eq!(ran.code, Some(0), "stderr: {}", ran.stderr);
    let run = ran
        .calls
        .iter()
        .find(|c| c.argv.iter().any(|a| a.ends_with(":/tmp/kab.keyset:ro")))
        .expect("container start with the keyset");
    let cap = run.argv.iter().position(|a| a == "--cap-add=SYS_ADMIN");
    let mount = run
        .argv
        .iter()
        .position(|a| a.ends_with(":/tmp/kab.keyset:ro"));
    assert!(
        cap.is_some() && mount.is_some() && cap < mount,
        "user arg then keyset mount expected, argv: {:?}",
        run.argv
    );
}

#[test]
fn image_kab_without_an_rpm_database_for_its_sbom_is_refused() {
    let keyset = tempfile::NamedTempFile::new().unwrap();
    let ran = avocado(
        Setup {
            yaml: config(&ext("    image:\n      type: kab\n"), NO_RUNTIMES),
            files: &[],
            envs: &[("KAB_KEYSET_FILE", keyset.path().to_str().unwrap())],
            rules: &[],
        },
        &["--offline", "--no-stamps", "ext", "image", "myext"],
    );
    assert_eq!(ran.code, Some(1));
    assert!(
        ran.stderr
            .contains("No RPM database found for the SBOM of 'myext'"),
        "stderr: {}",
        ran.stderr
    );
    assert!(ran.no_script("EXT_NAME="));
}

#[test]
fn image_raw_gets_no_sbom() {
    let ran = image("", &[]);
    assert_eq!(ran.code, Some(0), "stderr: {}", ran.stderr);
    assert!(ran.no_script("##SCOPE") && ran.no_script("sbom"));
    assert!(!ran.project.path().join(".avocado").exists());
}

#[test]
fn image_missing_version_is_refused() {
    let yaml = config("  myext:\n    types:\n      - sysext\n", NO_RUNTIMES);
    let ran = simple(yaml, &["--offline", "--no-stamps", "ext", "image", "myext"]);
    assert_eq!(ran.code, Some(1));
    assert!(
        ran.stderr
            .contains("Extension 'myext' has a missing or empty 'version' field"),
        "stderr: {}",
        ran.stderr
    );
    assert!(ran.no_script("EXT_NAME="));
}

#[test]
fn image_invalid_semver_version_is_refused_naming_the_value() {
    let yaml = config(
        "  myext:\n    version: not-a-version\n    types:\n      - sysext\n",
        NO_RUNTIMES,
    );
    let ran = simple(yaml, &["--offline", "--no-stamps", "ext", "image", "myext"]);
    assert_eq!(ran.code, Some(1));
    assert!(
        ran.stderr
            .contains("Extension 'myext' has invalid version 'not-a-version'"),
        "stderr: {}",
        ran.stderr
    );
    assert!(ran.no_script("EXT_NAME="));
}

#[test]
fn image_unknown_extension_is_reported_as_not_found() {
    let ran = simple(
        config(&ext(""), NO_RUNTIMES),
        &["--offline", "--no-stamps", "ext", "image", "ghost"],
    );
    assert_eq!(ran.code, Some(1));
    assert!(
        ran.stderr
            .contains("Extension 'ghost' not found in configuration."),
        "stderr: {}",
        ran.stderr
    );
    assert!(ran.no_script("EXT_NAME="));
}

#[test]
fn image_default_types_are_sysext_and_confext_when_none_declared() {
    let yaml = config("  myext:\n    version: 1.0.0\n", NO_RUNTIMES);
    let ran = simple(yaml, &["--offline", "--no-stamps", "ext", "image", "myext"]);
    assert_eq!(ran.code, Some(0), "stderr: {}", ran.stderr);
    assert!(
        ran.stdout
            .contains("Creating image for extension 'myext' (types: sysext, confext)."),
        "stdout: {}",
        ran.stdout
    );
}

#[test]
fn image_container_failure_exits_nonzero_and_reports_no_success() {
    let ran = avocado(
        Setup {
            yaml: config(&ext(""), NO_RUNTIMES),
            files: &[],
            envs: &[],
            rules: &[("run", 3, "", "mkfs exploded\n")],
        },
        &["--offline", "--no-stamps", "ext", "image", "myext"],
    );
    assert_eq!(ran.code, Some(1), "stderr: {}", ran.stderr);
    assert!(
        !ran.stdout.contains("Successfully created image"),
        "stdout: {}",
        ran.stdout
    );
    assert!(
        ran.stderr.contains("mkfs exploded"),
        "stderr: {}",
        ran.stderr
    );
}

#[test]
fn image_out_dir_copies_the_image_out_of_a_temporary_container() {
    let ran = avocado(
        Setup {
            yaml: config(&ext(""), NO_RUNTIMES),
            files: &[],
            envs: &[],
            rules: &[("create", 0, "tmpcid42\n", "")],
        },
        &[
            "--offline",
            "--no-stamps",
            "ext",
            "image",
            "myext",
            "--out",
            "dist",
        ],
    );
    assert_eq!(ran.code, Some(0), "stderr: {}", ran.stderr);
    let dest = ran.project.path().join("dist/myext-1.0.0.raw");
    let cp = ran
        .calls
        .iter()
        .find(|c| c.argv.first().map(String::as_str) == Some("cp"))
        .expect("docker cp call");
    assert_eq!(
        cp.argv[1],
        format!("tmpcid42:/opt/_avocado/{TARGET}/output/extensions/myext-1.0.0.raw")
    );
    assert_eq!(PathBuf::from(&cp.argv[2]), dest);
    assert!(ran.project.path().join("dist").is_dir());
    assert!(
        ran.calls.iter().any(|c| c.argv == ["rm", "-f", "tmpcid42"]),
        "temporary container must be removed"
    );
    assert!(
        ran.stdout.contains(&format!(
            "Successfully created image for extension 'myext-1.0.0': {}",
            "dist/myext-1.0.0.raw"
        )),
        "stdout: {}",
        ran.stdout
    );
}

#[test]
fn image_out_dir_copy_failure_surfaces_the_engine_error() {
    let ran = avocado(
        Setup {
            yaml: config(&ext(""), NO_RUNTIMES),
            files: &[],
            envs: &[],
            rules: &[
                ("create", 0, "tmpcid42\n", ""),
                ("cp", 1, "", "no such file\n"),
            ],
        },
        &[
            "--offline",
            "--no-stamps",
            "ext",
            "image",
            "myext",
            "--out",
            "dist",
        ],
    );
    assert_eq!(ran.code, Some(1));
    assert!(
        ran.stderr
            .contains("Failed to copy image to host: no such file"),
        "stderr: {}",
        ran.stderr
    );
    assert!(!ran
        .stdout
        .contains("Successfully created image for extension 'myext-1.0.0':"));
}

#[test]
fn image_out_dir_temp_container_failure_is_reported() {
    let ran = avocado(
        Setup {
            yaml: config(&ext(""), NO_RUNTIMES),
            files: &[],
            envs: &[],
            rules: &[("create", 1, "", "cannot create\n")],
        },
        &[
            "--offline",
            "--no-stamps",
            "ext",
            "image",
            "myext",
            "--out",
            "/tmp/never-used-avocado-out",
        ],
    );
    assert_eq!(ran.code, Some(1));
    assert!(
        ran.stderr
            .contains("Failed to create temp container: cannot create"),
        "stderr: {}",
        ran.stderr
    );
}

#[test]
fn image_verbose_reports_the_extension_location_and_debug_config() {
    let ran = image("", &["--verbose"]);
    assert_eq!(ran.code, Some(0), "stderr: {}", ran.stderr);
    assert!(
        ran.stdout
            .contains("Found local extension 'myext' in config 'avocado.yaml'"),
        "stdout: {}",
        ran.stdout
    );
    assert!(
        ran.stderr.contains("[DEBUG] Final ext_config for 'myext':"),
        "stderr: {}",
        ran.stderr
    );
    assert!(
        ran.stdout.contains("Executing image build script."),
        "stdout: {}",
        ran.stdout
    );
}

// ------------------------------------------------------- ext image: runtime

/// An `avocado.lock` with a populated rootfs for the test target.
const LOCK_WITH_ROOTFS: &str =
    "{\"version\":8,\"targets\":{\"x86_64-unknown-linux-gnu\":{\"rootfs\":{\"bash\":\"5.2-r0.x86_64\"}}}}";

#[test]
fn image_runtime_run_exports_avocado_runtime_to_the_container() {
    let yaml = config(
        &ext(""),
        "runtimes:\n  rt:\n    target: x86_64-unknown-linux-gnu\n    extensions:\n      - myext\n",
    );
    let ran = avocado(
        Setup {
            yaml,
            files: &[("avocado.lock", LOCK_WITH_ROOTFS)],
            envs: &[],
            rules: &[],
        },
        &[
            "--offline",
            "--no-stamps",
            "ext",
            "image",
            "myext",
            "--runtime",
            "rt",
        ],
    );
    assert_eq!(ran.code, Some(0), "stderr: {}", ran.stderr);
    let run = ran
        .calls
        .iter()
        .find(|c| c.argv.iter().any(|a| a.contains("EXT_NAME=")))
        .expect("image build run");
    assert!(
        run.argv
            .windows(2)
            .any(|w| w[0] == "-e" && w[1] == "AVOCADO_RUNTIME=rt"),
        "argv: {:?}",
        run.argv
    );
    assert!(
        !ran.stderr.contains("is not a member of runtime"),
        "member extension must not warn: {}",
        ran.stderr
    );
}

#[test]
fn image_runtime_run_without_a_lockfile_target_entry_is_refused() {
    let yaml = config(
        &ext(""),
        "runtimes:\n  rt:\n    target: x86_64-unknown-linux-gnu\n    extensions:\n      - myext\n",
    );
    let ran = avocado(
        Setup {
            yaml,
            files: &[],
            envs: &[],
            rules: &[],
        },
        &[
            "--offline",
            "--no-stamps",
            "ext",
            "image",
            "myext",
            "--runtime",
            "rt",
        ],
    );
    assert_eq!(ran.code, Some(1));
    assert!(
        ran.stderr.contains(&format!(
            "No lockfile state for target '{TARGET}'. Run 'avocado install' (or 'avocado runtime install -r rt') first."
        )),
        "stderr: {}",
        ran.stderr
    );
    assert!(ran.no_script("EXT_NAME="));
}

#[test]
fn image_runtime_run_with_empty_rootfs_lock_is_refused() {
    let yaml = config(
        &ext(""),
        "runtimes:\n  rt:\n    target: x86_64-unknown-linux-gnu\n    extensions:\n      - myext\n",
    );
    let ran = avocado(
        Setup {
            yaml,
            files: &[(
                "avocado.lock",
                "{\"version\":8,\"targets\":{\"x86_64-unknown-linux-gnu\":{}}}",
            )],
            envs: &[],
            rules: &[],
        },
        &[
            "--offline",
            "--no-stamps",
            "ext",
            "image",
            "myext",
            "--runtime",
            "rt",
        ],
    );
    assert_eq!(ran.code, Some(1));
    assert!(
        ran.stderr.contains(&format!(
            "Rootfs sysroot for target '{TARGET}' is not populated."
        )),
        "stderr: {}",
        ran.stderr
    );
    assert!(ran.no_script("EXT_NAME="));
}

#[test]
fn image_runtime_non_member_warns_but_still_builds() {
    let ran = avocado(
        Setup {
            yaml: config(
                &ext(""),
                "runtimes:\n  rt:\n    target: x86_64-unknown-linux-gnu\n",
            ),
            files: &[("avocado.lock", LOCK_WITH_ROOTFS)],
            envs: &[],
            rules: &[],
        },
        &[
            "--offline",
            "--no-stamps",
            "ext",
            "image",
            "myext",
            "--runtime",
            "rt",
        ],
    );
    assert_eq!(ran.code, Some(0), "stderr: {}", ran.stderr);
    let all = format!("{}{}", ran.stdout, ran.stderr);
    assert!(
        all.contains("Extension 'myext' is not a member of runtime 'rt'."),
        "output: {all}"
    );
    assert!(
        ran.stdout.contains("Successfully created image"),
        "stdout: {}",
        ran.stdout
    );
}

// ------------------------------------------------------- ext image: stamps

#[test]
fn image_with_stamps_refuses_when_the_install_and_build_stamps_are_missing() {
    let ran = simple(
        config(&ext(""), NO_RUNTIMES),
        &["--offline", "ext", "image", "myext"],
    );
    assert_eq!(ran.code, Some(1), "stderr: {}", ran.stderr);
    assert!(
        ran.stderr
            .contains("Cannot create image for extension 'myext'"),
        "stderr: {}",
        ran.stderr
    );
    assert!(ran.no_script("EXT_NAME="), "no image build may start");
}

// ----------------------------------------------------------- ext package

fn rpm_script(ran: &Ran) -> String {
    ran.script("rpmbuild")
}

#[test]
fn package_defaults_produce_a_noarch_rpm_with_generated_metadata() {
    let ran = package("", &[]);
    assert_eq!(ran.code, Some(0), "stderr: {}", ran.stderr);
    let script = rpm_script(&ran);
    assert!(
        script.contains("Name: myext\nVersion: 1.0.0\nRelease: r0\n"),
        "{script}"
    );
    assert!(
        script.contains("Summary: Myext system extension\n"),
        "{script}"
    );
    assert!(
        script.contains("License: Unspecified\nVendor: Unspecified\nGroup: system-extension"),
        "{script}"
    );
    assert!(
        script.contains("%description\nSystem extension package for myext\n"),
        "{script}"
    );
    assert!(
        script.contains("--target noarch -bb SPECS/package.spec"),
        "{script}"
    );
    assert!(
        script.contains("PACKAGE_FILES=\"avocado.yaml\""),
        "{script}"
    );
    assert!(script.contains("Provides: avocado-target(*)"), "{script}");
    assert!(
        script.contains("Provides: avocado-ext(myext) = 1.0.0"),
        "{script}"
    );
    assert!(
        script.contains("/opt/_avocado")
            || script.contains("EXT_SRC_DIR=\"/opt/src/./\"")
            || script.contains("EXT_SRC_DIR="),
        "{script}"
    );
    assert!(
        ran.stdout.contains(&format!(
            "Successfully created RPM package: /opt/_avocado/{TARGET}/output/extensions/myext-1.0.0-r0.noarch.rpm"
        )),
        "stdout: {}",
        ran.stdout
    );
    assert!(
        ran.stdout.contains("Packaging extension source directory."),
        "{}{}",
        ran.stdout,
        ran.stderr
    );
}

#[test]
fn package_config_metadata_overrides_the_generated_defaults() {
    let ran = package(
        "    release: r7\n    summary: A custom summary\n    description: Does custom things\n    license: MIT\n    vendor: Acme\n    url: https://example.invalid/myext\n    arch: aarch64\n",
        &[],
    );
    assert_eq!(ran.code, Some(0), "stderr: {}", ran.stderr);
    let script = rpm_script(&ran);
    assert!(script.contains("Release: r7\n"), "{script}");
    assert!(script.contains("Summary: A custom summary\n"), "{script}");
    assert!(
        script.contains("%description\nDoes custom things\n"),
        "{script}"
    );
    assert!(script.contains("License: MIT\nVendor: Acme\n"), "{script}");
    assert!(
        script.contains("\nURL: https://example.invalid/myext\n"),
        "{script}"
    );
    assert!(script.contains("--target aarch64 -bb"), "{script}");
    assert!(
        ran.stdout.contains("extensions/myext-1.0.0-r7.aarch64.rpm"),
        "stdout: {}",
        ran.stdout
    );
}

#[test]
fn package_prerelease_version_uses_the_tilde_form_in_the_spec_and_filename() {
    let yaml = config(
        "  myext:\n    version: 1.0.0-rc.1\n    types:\n      - sysext\n",
        NO_RUNTIMES,
    );
    let ran = simple(
        yaml,
        &["--offline", "--no-stamps", "ext", "package", "myext"],
    );
    assert_eq!(ran.code, Some(0), "stderr: {}", ran.stderr);
    let script = rpm_script(&ran);
    assert!(script.contains("Version: 1.0.0~rc.1\n"), "{script}");
    assert!(
        script.contains("Provides: avocado-ext(myext) = 1.0.0~rc.1"),
        "{script}"
    );
    assert!(
        ran.stdout
            .contains("extensions/myext-1.0.0~rc.1-r0.noarch.rpm"),
        "stdout: {}",
        ran.stdout
    );
}

#[test]
fn package_missing_version_is_refused() {
    let yaml = config("  myext:\n    types:\n      - sysext\n", NO_RUNTIMES);
    let ran = simple(
        yaml,
        &["--offline", "--no-stamps", "ext", "package", "myext"],
    );
    assert_eq!(ran.code, Some(1));
    assert!(
        ran.stderr
            .contains("Extension 'myext' has a missing or empty 'version' field for RPM packaging"),
        "stderr: {}",
        ran.stderr
    );
    assert!(ran.no_script("rpmbuild"));
}

#[test]
fn package_invalid_semver_is_refused() {
    let yaml = config(
        "  myext:\n    version: \"1.2\"\n    types:\n      - sysext\n",
        NO_RUNTIMES,
    );
    let ran = simple(
        yaml,
        &["--offline", "--no-stamps", "ext", "package", "myext"],
    );
    assert_eq!(ran.code, Some(1));
    assert!(
        ran.stderr.contains("Extension 'myext' has invalid version"),
        "stderr: {}",
        ran.stderr
    );
    assert!(ran.no_script("rpmbuild"));
}

#[test]
fn package_unknown_extension_is_reported_as_not_found() {
    let ran = simple(
        config(&ext(""), NO_RUNTIMES),
        &["--offline", "--no-stamps", "ext", "package", "ghost"],
    );
    assert_eq!(ran.code, Some(1));
    assert!(
        ran.stderr
            .contains("Extension 'ghost' not found in configuration."),
        "stderr: {}",
        ran.stderr
    );
    assert!(ran.no_script("rpmbuild"));
}

#[test]
fn package_explicit_package_files_replace_the_defaults() {
    let ran = package(
        "    overlay: overlay\n    package_files:\n      - avocado.yaml\n      - bin/**\n      - README.md\n",
        &[],
    );
    assert_eq!(ran.code, Some(0), "stderr: {}", ran.stderr);
    let script = rpm_script(&ran);
    assert!(
        script.contains("PACKAGE_FILES=\"avocado.yaml bin/** README.md\""),
        "{script}"
    );
}

#[test]
fn package_default_files_gather_overlays_device_trees_compile_and_install_scripts() {
    let yaml = "default_target: x86_64-unknown-linux-gnu
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
  compile:
    app:
      compile: scripts/compile-app.sh
    noscript:
      packages:
        gcc: '*'
runtimes:
  rt:
    target: x86_64-unknown-linux-gnu
extensions:
  myext:
    version: 1.0.0
    types:
      - sysext
    overlay: overlay-base
    device_tree_overlays:
      - src: dts/a.dtso
    target-aarch64-unknown-linux-gnu:
      overlay:
        dir: overlay-arm
      device_tree_overlays:
        - src: dts/b.dtso
        - src: dts/a.dtso
    packages:
      tool:
        version: '*'
        install: scripts/install-tool.sh
      plain:
        version: '*'
"
    .to_string();
    let ran = simple(
        yaml,
        &["--offline", "--no-stamps", "ext", "package", "myext"],
    );
    assert_eq!(ran.code, Some(0), "stderr: {}", ran.stderr);
    let script = rpm_script(&ran);
    assert!(
        script.contains(
            "PACKAGE_FILES=\"avocado.yaml overlay-base overlay-arm dts/a.dtso dts/b.dtso scripts/compile-app.sh scripts/install-tool.sh\""
        ),
        "{script}"
    );
}

#[test]
fn package_version_source_file_is_added_once_to_default_and_explicit_lists() {
    let defaults = "default_target: x86_64-unknown-linux-gnu
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
runtimes:
  rt:
    target: x86_64-unknown-linux-gnu
extensions:
  myext:
    version:
      file: VERSION.json
      key: version
    types:
      - sysext
";
    let ran = avocado(
        Setup {
            yaml: defaults.to_string(),
            files: &[("VERSION.json", "{\"version\": \"2.3.4\"}\n")],
            envs: &[],
            rules: &[],
        },
        &["--offline", "--no-stamps", "ext", "package", "myext"],
    );
    assert_eq!(ran.code, Some(0), "stderr: {}", ran.stderr);
    let script = rpm_script(&ran);
    assert!(
        script.contains("PACKAGE_FILES=\"avocado.yaml VERSION.json\""),
        "{script}"
    );
    assert!(script.contains("Version: 2.3.4\n"), "{script}");
    assert!(
        !script.contains("Baked resolved extension version"),
        "a version provider ships as-is and must not be baked: {script}"
    );

    let explicit = defaults.replace(
        "    types:\n      - sysext\n",
        "    types:\n      - sysext\n    package_files:\n      - avocado.yaml\n      - VERSION.json\n",
    );
    let ran = avocado(
        Setup {
            yaml: explicit,
            files: &[("VERSION.json", "{\"version\": \"2.3.4\"}\n")],
            envs: &[],
            rules: &[],
        },
        &["--offline", "--no-stamps", "ext", "package", "myext"],
    );
    assert_eq!(ran.code, Some(0), "stderr: {}", ran.stderr);
    assert!(
        rpm_script(&ran).contains("PACKAGE_FILES=\"avocado.yaml VERSION.json\""),
        "an already-listed version file must not be duplicated"
    );
}

#[test]
fn package_bakes_the_resolved_version_into_the_staged_config() {
    let ran = package("", &[]);
    assert_eq!(ran.code, Some(0), "stderr: {}", ran.stderr);
    let script = rpm_script(&ran);
    assert!(
        script.contains("if [ -f \"$STAGING_DIR/avocado.yaml\" ]; then"),
        "{script}"
    );
    assert!(
        script.contains("Baked resolved extension version into avocado.yaml"),
        "{script}"
    );
}

#[test]
fn package_depends_on_becomes_requires_and_class_becomes_a_provide() {
    let yaml = "default_target: x86_64-unknown-linux-gnu
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
runtimes:
  rt:
    target: x86_64-unknown-linux-gnu
extensions:
  base:
    version: 1.0.0
    types:
      - sysext
  myext:
    version: 1.0.0
    types:
      - sysext
    depends_on:
      - base
"
    .to_string();
    let ran = simple(
        yaml,
        &["--offline", "--no-stamps", "ext", "package", "myext"],
    );
    assert_eq!(ran.code, Some(0), "stderr: {}", ran.stderr);
    let script = rpm_script(&ran);
    assert!(script.contains("Provides: avocado-ext-class("), "{script}");
    assert!(script.contains("Requires: avocado-ext(base)"), "{script}");
}

#[test]
fn package_scalar_depends_on_is_refused_naming_the_shape() {
    let ran = package("    depends_on: base\n", &[]);
    assert_eq!(ran.code, Some(1));
    assert!(
        ran.stderr.contains(
            "Extension 'myext': `depends_on` must be a list (e.g. `depends_on: [weston-base]`), got a string."
        ),
        "stderr: {}",
        ran.stderr
    );
    assert!(ran.no_script("rpmbuild"));
}

#[test]
fn package_mapping_depends_on_is_refused_naming_the_shape() {
    let ran = package("    depends_on:\n      base: 1\n", &[]);
    assert_eq!(ran.code, Some(1));
    assert!(
        ran.stderr.contains("must be a list"),
        "stderr: {}",
        ran.stderr
    );
    assert!(
        ran.stderr.contains("got a mapping."),
        "stderr: {}",
        ran.stderr
    );
}

#[test]
fn package_numeric_depends_on_is_refused_as_a_non_list_value() {
    let ran = package("    depends_on: 5\n", &[]);
    assert_eq!(ran.code, Some(1));
    assert!(
        ran.stderr.contains("got a non-list value."),
        "stderr: {}",
        ran.stderr
    );
}

#[test]
fn package_supported_targets_become_target_provides() {
    let yaml = format!(
        "supported_targets:\n  - qemux86-64\n  - raspberrypi4\n{}",
        config(&ext(""), NO_RUNTIMES)
    );
    let ran = simple(
        yaml,
        &["--offline", "--no-stamps", "ext", "package", "myext"],
    );
    assert_eq!(ran.code, Some(0), "stderr: {}", ran.stderr);
    let script = rpm_script(&ran);
    assert!(
        script.contains(
            "Provides: avocado-target(qemux86-64)\nProvides: avocado-target(raspberrypi4)"
        ),
        "{script}"
    );
    assert!(!script.contains("avocado-target(*)"), "{script}");
}

#[test]
fn package_runtime_run_exports_avocado_runtime() {
    let yaml = config(
        &ext(""),
        "runtimes:\n  rt:\n    target: x86_64-unknown-linux-gnu\n    extensions:\n      - myext\n",
    );
    let ran = simple(
        yaml,
        &[
            "--offline",
            "--no-stamps",
            "ext",
            "package",
            "myext",
            "--runtime",
            "rt",
        ],
    );
    assert_eq!(ran.code, Some(0), "stderr: {}", ran.stderr);
    let run = ran
        .calls
        .iter()
        .find(|c| c.argv.iter().any(|a| a.contains("rpmbuild")))
        .expect("rpm build run");
    assert!(
        run.argv
            .windows(2)
            .any(|w| w[0] == "-e" && w[1] == "AVOCADO_RUNTIME=rt"),
        "argv: {:?}",
        run.argv
    );
}

#[test]
fn package_container_failure_exits_nonzero_without_reporting_success() {
    let ran = avocado(
        Setup {
            yaml: config(&ext(""), NO_RUNTIMES),
            files: &[],
            envs: &[],
            rules: &[("run", 3, "", "rpmbuild exploded\n")],
        },
        &["--offline", "--no-stamps", "ext", "package", "myext"],
    );
    assert_eq!(ran.code, Some(1), "stderr: {}", ran.stderr);
    assert!(
        !ran.stdout.contains("Successfully created RPM package"),
        "stdout: {}",
        ran.stdout
    );
    assert!(
        ran.stderr.contains("rpmbuild exploded"),
        "stderr: {}",
        ran.stderr
    );
}

#[test]
fn package_out_dir_copies_the_rpm_and_reports_the_host_path() {
    let ran = avocado(
        Setup {
            yaml: config(&ext(""), NO_RUNTIMES),
            files: &[],
            envs: &[],
            rules: &[("create", 0, "pkgcid7\n", "")],
        },
        &[
            "--offline",
            "--no-stamps",
            "ext",
            "package",
            "myext",
            "--out-dir",
            "dist",
        ],
    );
    assert_eq!(ran.code, Some(0), "stderr: {}", ran.stderr);
    let cp = ran
        .calls
        .iter()
        .find(|c| c.argv.first().map(String::as_str) == Some("cp"))
        .expect("docker cp call");
    assert_eq!(
        cp.argv[1],
        format!("pkgcid7:/opt/_avocado/{TARGET}/output/extensions/myext-1.0.0-r0.noarch.rpm")
    );
    let dest = ran.project.path().join("dist/myext-1.0.0-r0.noarch.rpm");
    assert_eq!(PathBuf::from(&cp.argv[2]), dest);
    assert!(
        ran.calls.iter().any(|c| c.argv == ["rm", "-f", "pkgcid7"]),
        "temporary container must be removed"
    );
    let create = ran
        .calls
        .iter()
        .find(|c| c.argv.first().map(String::as_str) == Some("create"))
        .expect("docker create call");
    assert!(
        create.argv.iter().any(|a| a.ends_with(":/opt/_avocado:ro")),
        "{:?}",
        create.argv
    );
    assert!(
        ran.stdout.contains(&format!(
            "Successfully created RPM package: {}",
            dest.display()
        )),
        "stdout: {}",
        ran.stdout
    );
}

#[test]
fn package_out_dir_absolute_path_is_used_verbatim() {
    let out = tempfile::tempdir().unwrap();
    let out_path = out.path().to_str().unwrap().to_string();
    let ran = avocado(
        Setup {
            yaml: config(&ext(""), NO_RUNTIMES),
            files: &[],
            envs: &[],
            rules: &[("create", 0, "pkgcid7\n", "")],
        },
        &[
            "--offline",
            "--no-stamps",
            "ext",
            "package",
            "myext",
            "--out-dir",
            &out_path,
            "--verbose",
        ],
    );
    assert_eq!(ran.code, Some(0), "stderr: {}", ran.stderr);
    let cp = ran
        .calls
        .iter()
        .find(|c| c.argv.first().map(String::as_str) == Some("cp"))
        .expect("docker cp call");
    assert_eq!(
        Path::new(&cp.argv[2]),
        out.path().join("myext-1.0.0-r0.noarch.rpm")
    );
    assert!(
        ran.stdout.contains("Docker cp: pkgcid7:"),
        "stdout: {}",
        ran.stdout
    );
    assert!(
        ran.stdout.contains("RPM copied to:"),
        "stdout: {}",
        ran.stdout
    );
    assert!(
        ran.stdout.contains("Creating RPM package in container..."),
        "stdout: {}",
        ran.stdout
    );
}

#[test]
fn package_out_dir_copy_failure_surfaces_the_engine_error() {
    let ran = avocado(
        Setup {
            yaml: config(&ext(""), NO_RUNTIMES),
            files: &[],
            envs: &[],
            rules: &[("create", 0, "pkgcid7\n", ""), ("cp", 1, "", "disk full\n")],
        },
        &[
            "--offline",
            "--no-stamps",
            "ext",
            "package",
            "myext",
            "--out-dir",
            "dist",
        ],
    );
    assert_eq!(ran.code, Some(1));
    assert!(
        ran.stderr.contains("Docker cp failed: disk full"),
        "stderr: {}",
        ran.stderr
    );
    assert!(!ran.stdout.contains("Successfully created RPM package"));
}

#[test]
fn package_out_dir_temp_container_failure_is_reported() {
    let ran = avocado(
        Setup {
            yaml: config(&ext(""), NO_RUNTIMES),
            files: &[],
            envs: &[],
            rules: &[("create", 1, "", "no alpine\n")],
        },
        &[
            "--offline",
            "--no-stamps",
            "ext",
            "package",
            "myext",
            "--out-dir",
            "dist",
        ],
    );
    assert_eq!(ran.code, Some(1));
    assert!(
        ran.stderr
            .contains("Failed to create temporary container: no alpine"),
        "stderr: {}",
        ran.stderr
    );
}

#[test]
fn package_verbose_reports_location_metadata_and_file_list() {
    let ran = package("", &["--verbose"]);
    assert_eq!(ran.code, Some(0), "stderr: {}", ran.stderr);
    assert!(
        ran.stdout
            .contains("Found local extension 'myext' in config 'avocado.yaml'"),
        "stdout: {}",
        ran.stdout
    );
    assert!(
        ran.stdout.contains("Packaging extension 'myext' v1.0.0-r0"),
        "stdout: {}",
        ran.stdout
    );
    assert!(
        ran.stdout.contains("Package files: [\"avocado.yaml\"]"),
        "stdout: {}",
        ran.stdout
    );
}

// ------------------------------------------------- ext image: stamped runs

/// Stamp-gated runs need a volume that already holds the install and build
/// stamps. The stamps are produced by running the real `install` and `build`
/// commands against the fake engine and reading back what they wrote.
mod stamped {
    use super::{calls_after, Call, FakeEngine};
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::process::Output;
    use std::sync::OnceLock;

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

    const OK_OUT: &str = "kernel-6.12\navocado-sdk-toolchain 1.0-r0.x86_64\napp-pkg 1.0-r0.x86_64\navocado-runtime 1-r0.x86_64\n";

    pub struct Run {
        pub out: Output,
        pub calls: Vec<Call>,
    }

    impl Run {
        pub fn stdout(&self) -> String {
            String::from_utf8_lossy(&self.out.stdout).into_owned()
        }
        pub fn stderr(&self) -> String {
            String::from_utf8_lossy(&self.out.stderr).into_owned()
        }
        pub fn calls_containing(&self, needle: &str) -> usize {
            self.calls
                .iter()
                .filter(|c| format!("{}\n{}", c.argv.join("\n"), c.stdin_text()).contains(needle))
                .count()
        }
    }

    /// The stamp files the recorded calls wrote, as path under `.stamps/` to
    /// one-line JSON, so a later run can be told they exist.
    fn harvest(calls: &[Call], into: &mut BTreeMap<String, String>) {
        for c in calls {
            let text = format!("{}\n{}", c.argv.join("\n"), c.stdin_text());
            let mut path: Option<String> = None;
            let mut body: Option<String> = None;
            for line in text.lines() {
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

    /// `avocado --offline <args>` in `project`. `stamps` is what the stamp-reading
    /// calls report as present; `listing` is the basenames reported for the
    /// extension output directory.
    pub fn run_cli(
        project: &Path,
        args: &[&str],
        stamps: &BTreeMap<String, String>,
        listing: &str,
        extra_rules: &str,
    ) -> Run {
        let engine = FakeEngine::new();
        let dir = engine.state_dir();
        let mut reader: String = stamps.iter().map(|(p, j)| format!("{p}:::{j}\n")).collect();
        reader += "sysroot:app:::yes\next_sysroot_tree:::/opt/_avocado/x\n";
        reader += &format!("__outputs__:::{listing}\n");
        std::fs::write(dir.join("read.out"), reader).unwrap();
        std::fs::write(dir.join("run.out"), OK_OUT).unwrap();
        std::fs::write(dir.join("fail.err"), "image step exploded\n").unwrap();
        std::fs::write(dir.join("cid.out"), "tmpcid\n").unwrap();
        let mut rules = String::from(extra_rules);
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
            .env_remove("AVOCADO_RUNTIME")
            .current_dir(project)
            .output()
            .expect("run avocado");
        let calls = calls_after(&engine);
        Run { out, calls }
    }

    /// A project, kept for the life of the process because the project path is
    /// part of every stamp's input hash, with every stamp `install` and `build`
    /// wrote.
    pub fn scenario() -> &'static (PathBuf, BTreeMap<String, String>) {
        static S: OnceLock<(PathBuf, BTreeMap<String, String>)> = OnceLock::new();
        S.get_or_init(|| {
            let project = tempfile::tempdir().unwrap().keep();
            std::fs::write(project.join("avocado.yaml"), CONFIG).unwrap();
            let mut seen = BTreeMap::new();
            for (args, passes) in [(&["install"][..], 1), (&["build"][..], 6)] {
                for _ in 0..passes {
                    let run = run_cli(&project, args, &seen, "", "");
                    harvest(&run.calls, &mut seen);
                    if run.out.status.code() == Some(0) {
                        break;
                    }
                }
            }
            assert!(
                seen.contains_key("ext/app/image.stamp"),
                "seed runs wrote no image stamp: {:?}",
                seen.keys().collect::<Vec<_>>()
            );
            (project, seen)
        })
    }
}

#[test]
fn image_with_current_stamps_builds_and_records_its_own_stamp_with_the_image_digest() {
    let (project, all) = stamped::scenario();
    let mut stamps = all.clone();
    stamps.remove("ext/app/image.stamp");

    let run = stamped::run_cli(project, &["ext", "image", "app"], &stamps, "", "");

    assert_eq!(run.out.status.code(), Some(0), "stderr: {}", run.stderr());
    assert!(
        run.stdout()
            .contains("Successfully created image for extension 'app-1.0.0' (types: sysext)."),
        "stdout: {}",
        run.stdout()
    );
    assert_eq!(
        run.calls_containing("EXT_NAME=\"app\""),
        1,
        "one image build expected"
    );
    let stamp_write = run
        .calls
        .iter()
        .map(|c| format!("{}\n{}", c.argv.join("\n"), c.stdin_text()))
        .find(|t| t.contains("STAMP_EOF") && t.contains("ext/app/image.stamp"))
        .expect("the image stamp must be written");
    assert!(
        stamp_write.contains("output/extensions/app-1.0.0.raw"),
        "the stamp records the digest of the image it just wrote: {stamp_write}"
    );
}

#[test]
fn image_with_a_current_stamp_and_the_image_present_is_skipped_as_up_to_date() {
    let (project, all) = stamped::scenario();

    let run = stamped::run_cli(project, &["ext", "image", "app"], all, "app-1.0.0.raw ", "");

    assert_eq!(run.out.status.code(), Some(0), "stderr: {}", run.stderr());
    assert!(
        run.stdout()
            .contains("Image for extension 'app-1.0.0' is up to date."),
        "stdout: {}",
        run.stdout()
    );
    assert_eq!(
        run.calls_containing("EXT_NAME=\"app\""),
        0,
        "an up-to-date image must not be rebuilt"
    );
    assert_eq!(
        run.calls_containing("STAMP_EOF"),
        0,
        "the skip leaves the existing stamp as it is"
    );
    assert!(
        !run.stdout().contains("Successfully created image"),
        "the skip must not also claim creation: {}",
        run.stdout()
    );
}

#[test]
fn image_with_a_current_stamp_but_a_missing_image_file_is_rebuilt() {
    let (project, all) = stamped::scenario();

    // Only another version's image is on the volume.
    let run = stamped::run_cli(project, &["ext", "image", "app"], all, "app-0.9.0.raw ", "");

    assert_eq!(run.out.status.code(), Some(0), "stderr: {}", run.stderr());
    assert!(!run.stdout().contains("is up to date"), "{}", run.stdout());
    assert_eq!(run.calls_containing("EXT_NAME=\"app\""), 1);
    assert!(run
        .stdout()
        .contains("Successfully created image for extension 'app-1.0.0'"));
}

#[test]
fn image_up_to_date_with_out_dir_still_delivers_the_existing_image() {
    let (project, all) = stamped::scenario();
    let out = tempfile::tempdir().unwrap();
    let out_dir = out.path().to_str().unwrap();

    let run = stamped::run_cli(
        project,
        &["ext", "image", "app", "--out", out_dir],
        all,
        "app-1.0.0.raw ",
        "create\t0\tcid.out\n",
    );

    assert_eq!(run.out.status.code(), Some(0), "stderr: {}", run.stderr());
    assert_eq!(run.calls_containing("EXT_NAME=\"app\""), 0);
    assert!(
        run.stdout().contains(&format!(
            "Delivered up-to-date image for extension 'app-1.0.0': {out_dir}/app-1.0.0.raw"
        )),
        "stdout: {}",
        run.stdout()
    );
    assert!(
        run.calls
            .iter()
            .any(|c| c.argv.first().map(String::as_str) == Some("cp")),
        "the existing image is still copied out"
    );
}

#[test]
fn image_with_stamps_reports_a_failed_build_without_writing_a_stamp() {
    let (project, all) = stamped::scenario();
    let mut stamps = all.clone();
    stamps.remove("ext/app/image.stamp");

    let run = stamped::run_cli(
        project,
        &["ext", "image", "app"],
        &stamps,
        "",
        "exec\t3\t-\tfail.err\tCreated extension image\nrun\t3\t-\tfail.err\tCreated extension image\n",
    );

    assert_eq!(run.out.status.code(), Some(1), "stderr: {}", run.stderr());
    assert!(
        run.stderr().contains("image step exploded"),
        "stderr: {}",
        run.stderr()
    );
    assert_eq!(
        run.calls_containing("STAMP_EOF"),
        0,
        "a failed image must not leave a success stamp"
    );
}
