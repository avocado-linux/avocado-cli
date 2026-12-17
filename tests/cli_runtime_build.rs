//! `avocado runtime build`: the build script handed to the container, the
//! environment it runs with, and the phases around it (kernel compile,
//! runtime package compile, `post_build`, signing material and TUF staging).
//!
//! Every test runs the built binary against the recording fake `docker` in
//! tests/support and asserts on the exit status, the exact messages, the
//! recorded container calls (script text, `-e` environment, `-v` mounts) and
//! the files left on the host. `--no-stamps` skips the stamp pre-flight, which
//! `tests/cli_build_install.rs` covers through `avocado build`.

#[path = "common/fake_engine.rs"]
mod fake_engine;

use fake_engine::{Call, FakeEngine};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::OnceLock;

const TARGET: &str = "x86_64-unknown-linux-gnu";
/// Printed by the hash-collection script; names that one container call.
const HASH_NEEDLE: &str = "Start building JSON output";
/// Written by the TUF copy script; names that one container call.
const COPY_NEEDLE: &str = "mkdir -p \"$DEST/delegations\"";
/// Only the runtime image build script carries this line.
const BUILD_NEEDLE: &str = "Removed stale image";
const HASH_JSON: &str = concat!(
    r#"{"targets":[{"name":"manifest.json","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","size":120}],"#,
    r#""runtime_uuid":"11111111-2222-3333-4444-555555555555"}"#
);
const SERVER_KEY: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

/// Config with a runtime `default` (its body is `runtime`, already indented
/// four spaces) and an extension `app`. `top` is spliced in after `sdk:`.
fn config(top: &str, runtime: &str) -> String {
    format!(
        "default_target: {TARGET}
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
  packages:
    avocado-sdk-toolchain: '*'
{top}runtimes:
  default:
    target: {TARGET}
    extensions:
      - app
{runtime}extensions:
  app:
    version: 1.0.0
    types: [sysext]
"
    )
}

fn plain() -> String {
    config("", "")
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
    /// Calls whose argv or stdin contain `needle`.
    fn with(&self, needle: &str) -> Vec<&Call> {
        self.calls
            .iter()
            .filter(|c| call_text(c).contains(needle))
            .collect()
    }
    /// The one call carrying `needle`.
    fn one(&self, needle: &str) -> &Call {
        let found = self.with(needle);
        assert_eq!(found.len(), 1, "calls carrying {needle:?}: {}", found.len());
        found[0]
    }
    fn position(&self, needle: &str) -> usize {
        self.calls
            .iter()
            .position(|c| call_text(c).contains(needle))
            .unwrap_or_else(|| panic!("no call carries {needle:?}"))
    }
    /// The `run -d` call that created the session container `exec_call` ran in:
    /// the volume mounts and capabilities live there, not on the exec.
    fn session(&self, exec_call: &Call) -> &Call {
        let name = exec_call
            .argv
            .iter()
            .find(|a| a.starts_with("avocado-sess-"))
            .expect("an exec names its session container");
        self.calls
            .iter()
            .find(|c| c.argv.first().map(String::as_str) == Some("run") && c.argv.contains(name))
            .expect("the session container was created")
    }
    /// The runtime image build call.
    fn build(&self) -> &Call {
        self.one(BUILD_NEEDLE)
    }
}

fn call_text(c: &Call) -> String {
    format!("{}\n{}", c.argv.join("\n"), c.stdin_text())
}

/// The values a call passes for the container environment variable `name`.
fn env_of(call: &Call, name: &str) -> Vec<String> {
    let prefix = format!("{name}=");
    call.argv
        .windows(2)
        .filter(|w| w[0] == "-e")
        .filter_map(|w| w[1].strip_prefix(&prefix).map(str::to_string))
        .collect()
}

/// The `-v` arguments of a call.
fn mounts_of(call: &Call) -> Vec<String> {
    call.argv
        .windows(2)
        .filter(|w| w[0] == "-v")
        .map(|w| w[1].clone())
        .collect()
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

struct Proj {
    engine: FakeEngine,
    dir: tempfile::TempDir,
    rules: Vec<String>,
}

impl Proj {
    fn new(yaml: &str) -> Self {
        let engine = FakeEngine::new();
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("avocado.yaml"), yaml).unwrap();
        Self {
            engine,
            dir,
            rules: Vec::new(),
        }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn write(&self, rel: &str, body: &str) {
        let p = self.path().join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    }

    /// Answer container calls (`run` and `exec`) that carry `needle`. Rules
    /// added first win, so add the narrow ones before the broad ones.
    fn rule(&mut self, needle: &str, exit: i32, stdout: &str, stderr: &str) -> &mut Self {
        let n = self.rules.len();
        let dir = self.engine.state_dir();
        std::fs::write(dir.join(format!("r{n}.out")), stdout).unwrap();
        std::fs::write(dir.join(format!("r{n}.err")), stderr).unwrap();
        for prefix in ["exec", "run"] {
            self.rules
                .push(format!("{prefix}\t{exit}\tr{n}.out\tr{n}.err\t{needle}"));
        }
        let mut body = self.rules.join("\n");
        body.push('\n');
        std::fs::write(dir.join("rules"), body).unwrap();
        self
    }

    /// Answer the SDK stamp read of a nested `sdk compile`, which does not
    /// inherit `--no-stamps` from `runtime build`.
    fn seed_sdk_stamp(&mut self) -> &mut Self {
        let stamp = r#"{"version":1,"command":"install","component":"sdk","target":"x86_64","timestamp":"2026-01-01T00:00:00Z","success":true,"inputs":{"config_hash":"sha256:0"},"outputs":{},"cli_version":"0"}"#;
        self.rule(
            "sdk/x86_64/install.stamp:::",
            0,
            &format!("sdk/x86_64/install.stamp:::{stamp}\n"),
            "",
        )
    }

    fn command(&self, args: &[&str]) -> std::process::Command {
        let mut argv = vec!["--offline", "--no-stamps"];
        argv.extend_from_slice(args);
        let mut cmd = self.engine.command(env!("CARGO_BIN_EXE_avocado"), &argv);
        cmd.env("AVOCADO_REPO_URL", "http://127.0.0.1:9")
            .env_remove("AVOCADO_RUNTIME")
            .env_remove("AVOCADO_SIGNING_KEYS_DIR")
            .env_remove("KAB_KEYSET_FILE")
            .env_remove("AVOCADO_FIT_KEY_DIR")
            .env_remove("AVOCADO_FIT_UNSIGNED")
            .env(
                "PKCS11_MODULE_PATH",
                self.engine.home().join("no-such-module.so"),
            )
            .current_dir(self.path());
        cmd
    }

    fn run(&self, args: &[&str]) -> Run {
        self.run_env(args, &[])
    }

    fn run_env(&self, args: &[&str], env: &[(&str, &str)]) -> Run {
        let mut cmd = self.command(args);
        for (k, v) in env {
            cmd.env(k, v);
        }
        let out = cmd.output().expect("run avocado");
        Run {
            out,
            calls: calls_of(&self.engine),
        }
    }

    /// `avocado runtime build default` plus `extra` flags.
    fn build(&self, extra: &[&str]) -> Run {
        let mut args = vec!["runtime", "build", "default"];
        args.extend_from_slice(extra);
        self.run(&args)
    }

    /// Register an ed25519 signing key in this project's HOME.
    fn signing_key(&self, name: &str) {
        let out = self
            .command(&["signing-keys", "create", name])
            .output()
            .expect("create signing key");
        assert_eq!(
            out.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// Entries of the project directory.
    fn entries(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
}

fn kernel_compile_config() -> String {
    config(
        "  compile:
    kc:
      compile: kc.sh
",
        "    kernel:
      compile: kc
      install: scripts/kernel-install.sh
",
    )
}

// ---------------------------------------------------------------------------
// the build call
// ---------------------------------------------------------------------------

#[test]
fn build_runs_the_image_script_with_the_runtime_environment() {
    let proj = Proj::new(&plain());
    let run = proj.build(&[]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let text = run.text();
    assert!(
        text.contains("Building runtime images for 'default'"),
        "{text}"
    );
    assert!(
        text.contains("Successfully built runtime 'default'"),
        "{text}"
    );
    let build = run.build();
    let dir = format!("/opt/_avocado/{TARGET}/runtimes/default");
    assert_eq!(env_of(build, "AVOCADO_RUNTIME"), ["default"]);
    assert_eq!(env_of(build, "AVOCADO_RUNTIME_BUILD_DIR"), [dir.as_str()]);
    assert_eq!(env_of(build, "AVOCADO_EXT_LIST"), ["app-1.0.0"]);
    assert_eq!(env_of(build, "AVOCADO_DISTRO_VERSION"), ["0.1.0"]);
    assert_eq!(
        env_of(build, "AVOCADO_STONE_INCLUDE_PATHS"),
        [format!("{dir}/rekeyed:{dir}/rootfs-verity")]
    );
    assert!(env_of(build, "AVOCADO_VERBOSE").is_empty());
    assert!(env_of(build, "AVOCADO_KERNEL_SOURCE").is_empty());
    assert!(env_of(build, "AVOCADO_FIT_UNSIGNED").is_empty());
    assert!(env_of(build, "AVOCADO_AMF_KOS").is_empty());
    assert!(
        mounts_of(run.session(build))
            .iter()
            .all(|m| !m.contains("kab.keyset")),
        "{:?}",
        mounts_of(run.session(build))
    );
}

#[test]
fn build_without_stamps_deletes_the_runtime_build_stamp_before_building() {
    let proj = Proj::new(&plain());
    let run = proj.build(&[]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let script = run.build().stdin_text() + &run.build().argv.join("\n");
    let rm = script
        .find("runtime/default/build.stamp")
        .expect("the build script names the stamp");
    let stale = script.find(BUILD_NEEDLE).unwrap();
    assert!(rm < stale, "stamp removal comes first:\n{script}");
    assert!(
        run.with("Wrote build stamp").is_empty()
            && run
                .calls
                .iter()
                .all(|c| !call_text(c).contains("STAMP_EOF")),
        "no stamp is written under --no-stamps"
    );
}

#[test]
fn build_verbose_sets_the_verbose_flag_and_announces_the_script() {
    let proj = Proj::new(&plain());
    let run = proj.build(&["--verbose"]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.text()
            .contains("Executing complete image build script."),
        "{}",
        run.text()
    );
    assert_eq!(env_of(run.build(), "AVOCADO_VERBOSE"), ["1"]);
}

#[test]
fn build_failure_in_the_image_script_fails_the_command_and_skips_post_build() {
    let mut proj = Proj::new(&config("", "    post_build: hooks/after.sh\n"));
    proj.rule(BUILD_NEEDLE, 1, "", "image step blew up");
    let run = proj.build(&[]);

    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(
        run.stderr().contains("Failed to build complete image"),
        "{}",
        run.stderr()
    );
    assert!(
        !run.text().contains("Successfully built runtime"),
        "{}",
        run.text()
    );
    assert!(
        run.with("hooks/after.sh").is_empty(),
        "post_build must not run after a failed build"
    );
}

#[test]
fn build_disabled_extension_is_passed_to_the_manifest_step() {
    let yaml = plain().replace("      - app\n", "      - app:\n          enabled: false\n");
    let proj = Proj::new(&yaml);
    let run = proj.build(&[]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let build = run.build();
    assert_eq!(env_of(build, "AVOCADO_EXT_LIST"), ["app-1.0.0"]);
    let script = call_text(build);
    assert!(
        script.contains("export AVOCADO_EXT_DISABLED=\"app\""),
        "{script}"
    );
}

#[test]
fn build_extension_dependencies_are_pulled_in_and_reported_when_verbose() {
    let yaml = config("", "").replace(
        "    types: [sysext]\n",
        "    types: [sysext]
    depends_on:
      - base
  base:
    version: 2.0.0
    types: [sysext]
",
    );
    let proj = Proj::new(&yaml);
    let run = proj.build(&["-v"]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.text()
            .contains("Runtime 'default': pulled in 1 dependency extension(s): base"),
        "{}",
        run.text()
    );
    assert_eq!(
        env_of(run.build(), "AVOCADO_EXT_LIST"),
        ["app-1.0.0 base-2.0.0"]
    );
    let script = call_text(run.build());
    assert!(
        script.contains("base-2.0.0.raw") && script.contains("app-1.0.0.raw"),
        "both images are copied into the runtime:\n{script}"
    );
}

#[test]
fn build_kab_typed_extension_copies_a_kab_image() {
    let yaml = plain().replace(
        "    types: [sysext]\n",
        "    types: [sysext]\n    image:\n      type: kab\n",
    );
    let proj = Proj::new(&yaml);
    let run = proj.build(&[]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        call_text(run.build()).contains("Copied: app-1.0.0.kab"),
        "{}",
        call_text(run.build())
    );
}

#[test]
fn build_extension_with_star_version_takes_the_installed_rpm_version() {
    let yaml = plain().replace("    version: 1.0.0\n", "    version: '*'\n");
    let mut proj = Proj::new(&yaml);
    proj.rule("rpm --root=", 0, "3.4.5", "");
    let run = proj.build(&["-v"]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let query = run.with("rpm --root=")[0];
    assert!(
        call_text(query).contains("-q app --queryformat"),
        "{}",
        call_text(query)
    );
    assert_eq!(env_of(run.build(), "AVOCADO_EXT_LIST"), ["app-3.4.5"]);
    assert!(
        run.text()
            .contains("Resolved extension 'app' to version '3.4.5' from RPM database"),
        "{}",
        run.text()
    );
}

#[test]
fn build_extension_with_star_version_reports_a_failed_rpm_query() {
    let yaml = plain().replace("    version: 1.0.0\n", "    version: '*'\n");
    let mut proj = Proj::new(&yaml);
    proj.rule("rpm --root=", 1, "", "package app is not installed");
    let run = proj.build(&[]);

    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(
        run.stderr()
            .contains("Failed to query version for extension 'app' from RPM database")
            && run.stderr().contains("Run 'avocado install' first."),
        "{}",
        run.stderr()
    );
    assert!(run.with(BUILD_NEEDLE).is_empty());
}

#[test]
fn build_extension_with_an_empty_templated_version_is_refused_naming_the_extension() {
    let yaml = plain().replace(
        "    version: 1.0.0\n",
        "    version: \"{{ env.AVOCADO_TEST_UNSET_EXT_VERSION }}\"\n",
    );
    let proj = Proj::new(&yaml);
    let run = proj.build(&[]);

    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(
        run.stderr()
            .contains("Extension 'app' has an empty 'version' field."),
        "{}",
        run.stderr()
    );
    assert!(run.with(BUILD_NEEDLE).is_empty());
}

#[test]
fn build_extension_depending_on_an_undefined_extension_is_refused_naming_the_runtime() {
    let yaml = plain().replace(
        "    types: [sysext]\n",
        "    types: [sysext]\n    depends_on:\n      - ghost\n",
    );
    let proj = Proj::new(&yaml);
    let run = proj.build(&[]);

    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(
        run.stderr()
            .contains("Failed to resolve extension dependencies for runtime 'default'"),
        "{}",
        run.stderr()
    );
    assert!(run.with(BUILD_NEEDLE).is_empty());
}

#[test]
fn build_legacy_nested_extension_list_pulls_the_nested_image_into_the_runtime() {
    let yaml = plain().replace(
        "    types: [sysext]\n",
        "    types: [sysext]
    extensions:
      - inner
  inner:
    version: 3.0.0
    types: [sysext]
",
    );
    let proj = Proj::new(&yaml);
    let run = proj.build(&[]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let script = call_text(run.build());
    assert!(
        script.contains("Copied: inner-3.0.0.raw") && script.contains("Copied: app-1.0.0.raw"),
        "the nested extension is copied with its parent:\n{script}"
    );
}

// ---------------------------------------------------------------------------
// var_files
// ---------------------------------------------------------------------------

#[test]
fn build_copies_extension_and_runtime_var_files_into_var_staging() {
    let yaml = config(
        "",
        "    var_files:
      - source: seed/conf
        dest: lib/conf
",
    )
    .replace(
        "    types: [sysext]\n",
        "    types: [sysext]\n    var_files:\n      - var/lib/app/**\n      - var/cache/one\n",
    );
    let proj = Proj::new(&yaml);
    let run = proj.build(&[]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let script = call_text(run.build());
    assert!(
        script.contains("Applying var files from extension 'app': var/lib/app/"),
        "{script}"
    );
    assert!(script.contains("mkdir -p \"$VAR_DIR/lib/app\""), "{script}");
    assert!(
        script.contains("Copied runtime var_files: seed/conf -> lib/conf"),
        "{script}"
    );
    assert!(
        script.contains("cp -a \"/opt/src/seed/conf\" \"$_vf_tmp/\""),
        "{script}"
    );
    // The record step lists what was placed so the next build can prune it.
    assert!(script.contains("var-staging.files"), "{script}");
    assert!(
        script.contains("printf '%s\\0' \"lib/conf/conf\""),
        "runtime copy lands under dest/<basename>:\n{script}"
    );
}

#[test]
fn build_extension_var_files_glob_in_the_middle_warns_that_it_is_unsupported() {
    let yaml = plain().replace(
        "    types: [sysext]\n",
        "    types: [sysext]\n    var_files:\n      - var/lib/*/data\n",
    );
    let proj = Proj::new(&yaml);
    let run = proj.build(&[]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        call_text(run.build()).contains(
            "extension 'app' var_files pattern is not a directory or file in the sysroot (globs other than a trailing /** or /* are not supported): var/lib/*/data"
        ),
        "{}",
        call_text(run.build())
    );
}

// ---------------------------------------------------------------------------
// kernel and runtime package compile
// ---------------------------------------------------------------------------

#[test]
fn build_kernel_compile_runs_the_section_then_the_install_script_then_the_image() {
    let mut proj = Proj::new(&kernel_compile_config());
    proj.seed_sdk_stamp();
    let run = proj.build(&[]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let text = run.text();
    assert!(
        text.contains("Compiling kernel via sdk.compile.kc for runtime 'default'"),
        "{text}"
    );
    assert!(
        text.contains("Kernel compiled and installed for runtime 'default'"),
        "{text}"
    );
    let compile = run.position("kc.sh");
    let install = run.position("Running kernel install script: scripts/kernel-install.sh");
    let build = run.position(BUILD_NEEDLE);
    assert!(
        compile < install && install < build,
        "compile {compile}, install {install}, image {build}"
    );
    let install_call = run.one("Running kernel install script: scripts/kernel-install.sh");
    let script = call_text(install_call);
    assert!(
        script.contains("bash 'scripts/kernel-install.sh'"),
        "{script}"
    );
    assert!(
        script.contains(&format!(
            "export AVOCADO_RUNTIME_BUILD_DIR=\"/opt/_avocado/{TARGET}/runtimes/default\""
        )),
        "{script}"
    );
    assert!(script.contains("AVOCADO_SDK_PREFIX/build/kc"), "{script}");
    assert_eq!(env_of(run.build(), "AVOCADO_KERNEL_SOURCE"), ["compile"]);
    assert!(env_of(run.build(), "AVOCADO_KERNEL_PACKAGE").is_empty());
}

#[test]
fn build_kernel_compile_verbose_announces_the_install_script() {
    let mut proj = Proj::new(&kernel_compile_config());
    proj.seed_sdk_stamp();
    let run = proj.build(&["-v"]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.text()
            .contains("Running kernel install script: scripts/kernel-install.sh"),
        "{}",
        run.text()
    );
}

#[test]
fn build_kernel_install_script_failure_names_script_and_runtime_and_stops() {
    let mut proj = Proj::new(&kernel_compile_config());
    proj.seed_sdk_stamp();
    proj.rule("Running kernel install script", 1, "", "no such device");
    let run = proj.build(&[]);

    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(
        run.stderr().contains(
            "Kernel install script 'scripts/kernel-install.sh' failed for runtime 'default'"
        ),
        "{}",
        run.stderr()
    );
    assert!(run.with(BUILD_NEEDLE).is_empty(), "the image is not built");
}

#[test]
fn build_kernel_compile_failure_names_the_section_and_runtime() {
    let mut proj = Proj::new(&kernel_compile_config());
    proj.seed_sdk_stamp();
    proj.rule("kc.sh", 1, "", "cc: error");
    let run = proj.build(&[]);

    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(
        run.stderr()
            .contains("Failed to compile kernel SDK section 'kc' for runtime 'default'"),
        "{}",
        run.stderr()
    );
    assert!(run.with("kernel-install.sh").is_empty());
}

#[test]
fn build_kernel_package_exports_the_package_name_not_a_compile_source() {
    let proj = Proj::new(&config("", "    kernel:\n      package: kernel-image\n"));
    let run = proj.build(&[]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert_eq!(env_of(run.build(), "AVOCADO_KERNEL_SOURCE"), ["package"]);
    assert_eq!(
        env_of(run.build(), "AVOCADO_KERNEL_PACKAGE"),
        ["kernel-image"]
    );
}

fn runtime_package_config() -> String {
    config(
        "  compile:
    boot:
      compile: boot.sh
",
        "    packages:
      uboot:
        compile: boot
        install: scripts/uboot-install.sh
      plain-pkg: '*'
",
    )
}

#[test]
fn build_runtime_package_with_compile_and_install_runs_both_before_the_image() {
    let mut proj = Proj::new(&runtime_package_config());
    proj.seed_sdk_stamp();
    let run = proj.build(&[]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let text = run.text();
    assert!(
        text.contains("Compiling 'uboot' via sdk.compile.boot for runtime 'default'"),
        "{text}"
    );
    assert!(
        text.contains("Compiled and installed 'uboot' for runtime 'default'"),
        "{text}"
    );
    let compile = run.position("boot.sh");
    let install = run.position("Running install script: scripts/uboot-install.sh");
    let build = run.position(BUILD_NEEDLE);
    assert!(
        compile < install && install < build,
        "compile {compile}, install {install}, image {build}"
    );
    let script = call_text(run.one("Running install script: scripts/uboot-install.sh"));
    assert!(
        script.contains("bash 'scripts/uboot-install.sh'"),
        "{script}"
    );
    assert!(script.contains("AVOCADO_SDK_PREFIX/build/boot"), "{script}");
    assert_eq!(
        run.with("Running install script:").len(),
        1,
        "the plain package has no compile entry"
    );
}

#[test]
fn build_runtime_package_install_failure_names_script_and_package() {
    let mut proj = Proj::new(&runtime_package_config());
    proj.seed_sdk_stamp();
    proj.rule("Running install script", 1, "", "denied");
    let run = proj.build(&[]);

    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(
        run.stderr().contains(
            "Install script 'scripts/uboot-install.sh' failed for runtime package 'uboot'"
        ),
        "{}",
        run.stderr()
    );
    assert!(run.with(BUILD_NEEDLE).is_empty());
}

#[test]
fn build_runtime_package_compile_failure_names_section_and_package() {
    let mut proj = Proj::new(&runtime_package_config());
    proj.seed_sdk_stamp();
    proj.rule("boot.sh", 1, "", "ld: error");
    let run = proj.build(&[]);

    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(
        run.stderr()
            .contains("Failed to compile sdk section 'boot' for runtime package 'uboot'"),
        "{}",
        run.stderr()
    );
}

// ---------------------------------------------------------------------------
// post_build
// ---------------------------------------------------------------------------

#[test]
fn build_post_build_runs_after_the_image_with_the_runtime_environment() {
    let proj = Proj::new(&config("", "    post_build: hooks/after.sh\n"));
    let run = proj.build(&[]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let text = run.text();
    assert!(
        text.contains("Running post_build script for runtime 'default': hooks/after.sh"),
        "{text}"
    );
    assert!(
        text.contains("Successfully ran post_build script for runtime 'default'"),
        "{text}"
    );
    let post = run.one("Running post_build script: hooks/after.sh");
    assert!(run.position(BUILD_NEEDLE) < run.position("Running post_build script:"));
    let script = call_text(post);
    for expected in [
        "export AVOCADO_RUNTIME_NAME='default'",
        &format!("export AVOCADO_TARGET='{TARGET}'"),
        "bash 'hooks/after.sh'",
    ] {
        assert!(script.contains(expected), "{expected}:\n{script}");
    }
    assert_eq!(env_of(post, "AVOCADO_RUNTIME"), ["default"]);
}

#[test]
fn build_post_build_failure_names_script_and_runtime() {
    let mut proj = Proj::new(&config("", "    post_build: hooks/after.sh\n"));
    proj.rule("Running post_build script:", 3, "", "hook failed");
    let run = proj.build(&[]);

    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(
        run.stderr()
            .contains("post_build script 'hooks/after.sh' failed for runtime 'default'"),
        "{}",
        run.stderr()
    );
    assert!(
        !run.text().contains("Successfully ran post_build"),
        "{}",
        run.text()
    );
}

// ---------------------------------------------------------------------------
// KAB keyset and kos runtimes
// ---------------------------------------------------------------------------

fn kab_rootfs_config() -> String {
    config(
        "rootfs:
  default:
    image:
      type: kab
",
        "",
    )
}

#[test]
fn build_kab_image_without_a_keyset_variable_is_refused_before_any_build() {
    let proj = Proj::new(&kab_rootfs_config());
    let run = proj.build(&[]);

    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(
        run.stderr().contains(
            "Runtime 'default' has `image: { type: kab }` on rootfs, initramfs, or kernel but the KAB_KEYSET_FILE environment variable is not set."
        ),
        "{}",
        run.stderr()
    );
    assert!(run.with(BUILD_NEEDLE).is_empty());
}

#[test]
fn build_kab_image_with_a_missing_keyset_file_is_refused() {
    let proj = Proj::new(&kab_rootfs_config());
    let missing = proj.path().join("absent.keyset");
    let missing = missing.to_str().unwrap();
    let run = proj.run_env(
        &["runtime", "build", "default"],
        &[("KAB_KEYSET_FILE", missing)],
    );

    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(
        run.stderr().contains(&format!(
            "KAB_KEYSET_FILE points to '{missing}' but the file does not exist."
        )),
        "{}",
        run.stderr()
    );
    assert!(run.with(BUILD_NEEDLE).is_empty());
}

#[test]
fn build_kab_image_mounts_the_keyset_read_only_and_points_the_container_at_it() {
    let mut proj = Proj::new(&kab_rootfs_config());
    let scan = format!("##SCOPE\trootfs\t/opt/_avocado/{TARGET}/rootfs\n");
    proj.rule("query_root", 0, &scan, "");
    proj.write("kab.keyset", "keys");
    let keyset = proj.path().join("kab.keyset");
    let keyset = keyset.to_str().unwrap();
    let run = proj.run_env(
        &["runtime", "build", "default"],
        &[("KAB_KEYSET_FILE", keyset)],
    );

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let build = run.build();
    assert_eq!(env_of(build, "KAB_KEYSET_FILE"), ["/tmp/kab.keyset"]);
    assert!(
        mounts_of(run.session(build)).contains(&format!("{keyset}:/tmp/kab.keyset:ro")),
        "{:?}",
        mounts_of(run.session(build))
    );
    // Not a kos runtime: AMF signing stays off, and the user is told why.
    assert!(env_of(build, "AVOCADO_AMF_KOS").is_empty());
    assert!(
        run.text().contains(
            "KAB_KEYSET_FILE is set but runtime 'default' is not `type: kos`; AMF signing is disabled for this runtime."
        ),
        "{}",
        run.text()
    );
    assert!(
        call_text(build).contains("kabtool") || call_text(build).contains("kab"),
        "the rootfs is wrapped as a kab"
    );
    let staged = std::fs::read_dir(proj.path().join(".avocado/kab-sbom")).unwrap();
    assert_eq!(staged.count(), 1, "only the rootfs gets an SBOM");
}

#[test]
fn build_kos_runtime_requires_the_keyset_and_enables_amf_signing() {
    let proj = Proj::new(&config("", "    type: kos\n"));
    let refused = proj.build(&[]);
    assert_eq!(refused.code(), Some(1), "{}", refused.text());
    assert!(
        refused.stderr().contains(
            "Runtime 'default' is `type: kos` (AMF will be signed) but the KAB_KEYSET_FILE environment variable is not set."
        ),
        "{}",
        refused.stderr()
    );

    proj.write("kab.keyset", "keys");
    let keyset = proj.path().join("kab.keyset");
    let keyset = keyset.to_str().unwrap();
    let run = proj.run_env(
        &["runtime", "build", "default"],
        &[("KAB_KEYSET_FILE", keyset)],
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let build = run.build();
    assert_eq!(env_of(build, "AVOCADO_AMF_KOS"), ["1"]);
    assert_eq!(env_of(build, "KAB_KEYSET_FILE"), ["/tmp/kab.keyset"]);
    assert!(
        !run.text().contains("AMF signing is disabled"),
        "a kos runtime is not told AMF is off:\n{}",
        run.text()
    );
}

// ---------------------------------------------------------------------------
// boot FIT signing
// ---------------------------------------------------------------------------

fn openssl_rsa_pair(dir: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let key = dir.join("fit.key");
    let cert = dir.join("fit.crt");
    let status = std::process::Command::new("openssl")
        .args([
            "req", "-batch", "-new", "-x509", "-sha256", "-nodes", "-days", "30", "-newkey",
            "rsa:2048", "-subj", "/CN=test", "-keyout",
        ])
        .arg(&key)
        .arg("-out")
        .arg(&cert)
        .output()
        .expect("run openssl");
    assert!(status.status.success(), "openssl failed");
    (key, cert)
}

#[test]
fn build_fit_unsigned_exports_the_opt_out_and_stages_no_key_directory() {
    let proj = Proj::new(&config("", "    signing:\n      fit_unsigned: true\n"));
    let run = proj.build(&[]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let build = run.build();
    assert_eq!(env_of(build, "AVOCADO_FIT_UNSIGNED"), ["1"]);
    assert!(env_of(build, "AVOCADO_FIT_KEY_DIR").is_empty());
    assert!(env_of(build, "AVOCADO_FIT_ALGO").is_empty());
    assert!(mounts_of(run.session(build))
        .iter()
        .all(|m| !m.contains("fit-keys")));
}

#[test]
fn build_fit_key_mounts_the_staged_pair_and_exports_the_algorithm() {
    let proj = Proj::new(&config("", "    signing:\n      fit_key: fit\n"));
    let src = tempfile::tempdir().unwrap();
    let (key, cert) = openssl_rsa_pair(src.path());
    let imported = proj
        .command(&[
            "signing-keys",
            "import",
            "fit",
            "--key",
            key.to_str().unwrap(),
            "--cert",
            cert.to_str().unwrap(),
            "--algorithm",
            "rsa2048",
        ])
        .output()
        .unwrap();
    assert_eq!(imported.status.code(), Some(0));
    let run = proj.build(&[]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let build = run.build();
    assert_eq!(env_of(build, "AVOCADO_FIT_ALGO"), ["sha256,rsa2048"]);
    assert_eq!(env_of(build, "AVOCADO_FIT_KEY_DIR"), ["/tmp/fit-keys"]);
    assert_eq!(
        env_of(build, "AVOCADO_FIT_KEY_IN_BOOTLOADER"),
        ["1"],
        "fit_key_in_bootloader defaults on"
    );
    assert!(env_of(build, "AVOCADO_FIT_UNSIGNED").is_empty());
    let mounts = mounts_of(run.session(build));
    let fit = mounts
        .iter()
        .find(|m| m.ends_with(":/tmp/fit-keys:ro"))
        .unwrap_or_else(|| panic!("no fit-keys mount in {mounts:?}"));
    assert!(
        fit.contains("avocado-fit-keys-"),
        "the key pair is staged in a private temp dir: {fit}"
    );
}

#[test]
fn build_fit_key_in_bootloader_false_leaves_the_bootloader_flag_unset() {
    let proj = Proj::new(&config(
        "",
        "    signing:\n      fit_key: fit\n      fit_key_in_bootloader: false\n",
    ));
    let src = tempfile::tempdir().unwrap();
    let (key, cert) = openssl_rsa_pair(src.path());
    let imported = proj
        .command(&[
            "signing-keys",
            "import",
            "fit",
            "--key",
            key.to_str().unwrap(),
            "--cert",
            cert.to_str().unwrap(),
            "--algorithm",
            "rsa2048",
        ])
        .output()
        .unwrap();
    assert_eq!(imported.status.code(), Some(0));
    let run = proj.build(&[]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(env_of(run.build(), "AVOCADO_FIT_KEY_IN_BOOTLOADER").is_empty());
    assert_eq!(
        env_of(run.build(), "AVOCADO_FIT_KEY_DIR"),
        ["/tmp/fit-keys"]
    );
}

#[test]
fn build_fit_key_missing_from_the_registry_fails_before_the_image_runs() {
    let proj = Proj::new(&config("", "    signing:\n      fit_key: nokey\n"));
    let run = proj.build(&[]);

    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(
        run.stderr().contains("nokey"),
        "the error names the key: {}",
        run.stderr()
    );
    assert!(run.with(BUILD_NEEDLE).is_empty());
}

#[test]
fn build_stale_fit_environment_variables_are_reported_as_no_longer_read() {
    let proj = Proj::new(&plain());
    let run = proj.run_env(
        &["runtime", "build", "default"],
        &[
            ("AVOCADO_FIT_KEY_DIR", "/somewhere"),
            ("AVOCADO_FIT_UNSIGNED", "1"),
        ],
    );

    assert_eq!(run.code(), Some(0), "{}", run.text());
    for var in ["AVOCADO_FIT_KEY_DIR", "AVOCADO_FIT_UNSIGNED"] {
        assert!(
            run.text().contains(&format!(
                "{var} is no longer read; set runtimes.default.signing.fit_key (or fit_unsigned: true) in avocado.yaml instead."
            )),
            "{var}: {}",
            run.text()
        );
    }
    assert!(env_of(run.build(), "AVOCADO_FIT_UNSIGNED").is_empty());
}

// ---------------------------------------------------------------------------
// update authority and TUF staging
// ---------------------------------------------------------------------------

fn connect_config(signing: &str) -> String {
    config(
        "connect:
  org: acme-org
  project: widgets
",
        signing,
    )
}

#[test]
fn build_sideload_provisions_a_root_json_and_stages_delegation_files() {
    let mut proj = Proj::new(&plain());
    proj.rule(HASH_NEEDLE, 0, HASH_JSON, "");
    let run = proj.build(&[]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let build = call_text(run.build());
    assert!(
        build.contains("cat > \"$VAR_DIR/lib/avocado/metadata/root.json\" <<'ROOT_EOF'"),
        "the image script bakes a root.json:\n{build}"
    );
    assert!(
        run.text()
            .contains("Generated deployment delegation staging for runtime 'default'."),
        "{}",
        run.text()
    );
    let copy = call_text(run.one(COPY_NEEDLE));
    assert!(
        copy.contains("var-staging/lib/avocado/tuf-staging")
            && copy.contains("runtime-11111111-2222-3333-4444-555555555555.json"),
        "{copy}"
    );
    assert!(
        proj.entries()
            .iter()
            .all(|e| !e.starts_with(".tuf-staging-")),
        "host staging directory is cleaned up: {:?}",
        proj.entries()
    );
    assert!(
        run.position(BUILD_NEEDLE) < run.position(HASH_NEEDLE)
            && run.position(HASH_NEEDLE) < run.position(COPY_NEEDLE),
        "image, then hashes, then copy"
    );
}

#[test]
fn build_tuf_staging_hash_collection_failure_is_a_notice_not_a_build_failure() {
    let mut proj = Proj::new(&plain());
    proj.rule(HASH_NEEDLE, 1, "", "ERROR: No manifest.json found");
    let run = proj.build(&[]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.text().contains(
            "Skipping TUF delegation staging: Hash collection failed in the SDK container"
        ),
        "{}",
        run.text()
    );
    assert!(run.with(COPY_NEEDLE).is_empty());
    assert!(
        run.text().contains("Successfully built runtime 'default'"),
        "{}",
        run.text()
    );
}

#[test]
fn build_tuf_staging_hash_collection_failure_verbose_prints_the_container_stderr() {
    let mut proj = Proj::new(&plain());
    proj.rule(HASH_NEEDLE, 1, "", "ERROR: No manifest.json found");
    let run = proj.build(&["-v"]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.text()
            .contains("Full container stderr:\nERROR: No manifest.json found"),
        "{}",
        run.text()
    );
}

#[test]
fn build_tuf_staging_unparseable_hash_output_is_a_notice() {
    let mut proj = Proj::new(&plain());
    proj.rule(HASH_NEEDLE, 0, "not json", "");
    let run = proj.build(&[]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.text()
            .contains("Skipping TUF delegation staging: Failed to parse hash collection output"),
        "{}",
        run.text()
    );
    assert!(run.with(COPY_NEEDLE).is_empty());
}

#[test]
fn build_tuf_staging_copy_failure_names_the_runtime_and_removes_the_host_files() {
    let mut proj = Proj::new(&plain());
    proj.rule(COPY_NEEDLE, 1, "", "read-only volume");
    proj.rule(HASH_NEEDLE, 0, HASH_JSON, "");
    let run = proj.build(&[]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.text().contains(
            "Skipping TUF delegation staging: failed to copy the delegation staging files into the build volume for runtime 'default'"
        ),
        "{}",
        run.text()
    );
    assert!(
        proj.entries()
            .iter()
            .all(|e| !e.starts_with(".tuf-staging-")),
        "{:?}",
        proj.entries()
    );
}

#[test]
fn build_connect_level_0_bakes_no_anchor_and_skips_tuf_staging() {
    let proj = Proj::new(&connect_config(""));
    let run = proj.build(&[]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let text = run.text();
    assert!(
        text.contains("Connect Level 0: no trust anchor is baked into this image."),
        "{text}"
    );
    assert!(
        text.contains("Connect Level 0: skipping TUF staging (server manages signing)"),
        "{text}"
    );
    let build = call_text(run.build());
    assert!(
        build.contains("rm -rf \"$VAR_DIR/lib/avocado/tuf-staging\""),
        "{build}"
    );
    assert!(
        !build.contains("<<'ROOT_EOF'"),
        "no root.json is baked at level 0"
    );
    assert!(run.with(HASH_NEEDLE).is_empty());
}

#[test]
fn build_connect_level_1_stages_only_the_content_delegation() {
    let mut proj = Proj::new(&connect_config(
        "    signing:\n      content_key: content\n",
    ));
    proj.signing_key("content");
    proj.rule(HASH_NEEDLE, 0, HASH_JSON, "");
    let run = proj.build(&[]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let text = run.text();
    assert!(
        text.contains(
            "Connect Level 1: generating content delegation (server manages root signing)"
        ),
        "{text}"
    );
    assert!(
        text.contains("Generated content delegation staging for runtime 'default' (Level 1)."),
        "{text}"
    );
    assert!(
        !call_text(run.build()).contains("<<'ROOT_EOF'"),
        "level 1 bakes no root.json"
    );
    assert_eq!(run.with(COPY_NEEDLE).len(), 1);
    assert!(
        proj.entries()
            .iter()
            .all(|e| !e.starts_with(".tuf-staging-")),
        "{:?}",
        proj.entries()
    );
}

#[test]
fn build_connect_level_1_hash_collection_failure_is_a_notice() {
    let mut proj = Proj::new(&connect_config(
        "    signing:\n      content_key: content\n",
    ));
    proj.signing_key("content");
    proj.rule(HASH_NEEDLE, 1, "", "ERROR: no manifest");
    let run = proj.build(&["-v"]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let text = run.text();
    assert!(
        text.contains(
            "Skipping TUF delegation staging: Hash collection failed in the SDK container"
        ),
        "{text}"
    );
    assert!(
        text.contains("Full container stderr:\nERROR: no manifest"),
        "{text}"
    );
}

#[test]
fn build_connect_level_1_unparseable_hash_output_is_a_notice() {
    let mut proj = Proj::new(&connect_config(
        "    signing:\n      content_key: content\n",
    ));
    proj.signing_key("content");
    proj.rule(HASH_NEEDLE, 0, "{", "");
    let run = proj.build(&[]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.text()
            .contains("Skipping TUF delegation staging: Failed to parse hash collection output"),
        "{}",
        run.text()
    );
}

#[test]
fn build_connect_level_1_copy_failure_names_the_content_delegation() {
    let mut proj = Proj::new(&connect_config(
        "    signing:\n      content_key: content\n",
    ));
    proj.signing_key("content");
    proj.rule(COPY_NEEDLE, 1, "", "denied");
    proj.rule(HASH_NEEDLE, 0, HASH_JSON, "");
    let run = proj.build(&[]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.text().contains(
            "Skipping TUF delegation staging: failed to copy the content delegation staging files into the build volume for runtime 'default'"
        ),
        "{}",
        run.text()
    );
}

#[test]
fn build_connect_level_2_bakes_a_root_json_trusting_the_server_key() {
    let mut proj = Proj::new(&connect_config(&format!(
        "    signing:\n      key: rootkey\n      server_key: {SERVER_KEY}\n"
    )));
    proj.signing_key("rootkey");
    proj.rule(HASH_NEEDLE, 0, HASH_JSON, "");
    let run = proj.build(&[]);

    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.text()
            .contains("Generating root.json with Connect server key trust (keyid: "),
        "{}",
        run.text()
    );
    let build = call_text(run.build());
    assert!(
        build.contains("cat > \"$VAR_DIR/lib/avocado/metadata/root.json\" <<'ROOT_EOF'")
            && build.contains(SERVER_KEY),
        "the baked root.json carries the server key:\n{build}"
    );
    assert!(
        run.text()
            .contains("Generated deployment delegation staging for runtime 'default'."),
        "{}",
        run.text()
    );
}

#[test]
fn build_connect_signing_key_without_a_server_key_names_the_missing_setting() {
    let proj = Proj::new(&connect_config("    signing:\n      key: rootkey\n"));
    proj.signing_key("rootkey");
    let run = proj.build(&[]);

    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(
        run.stderr()
            .contains("Signing key is configured but connect.server_key is missing.")
            && run
                .stderr()
                .contains("Or remove signing.key to use Level 0 (server-managed)."),
        "{}",
        run.stderr()
    );
    assert!(run.with(BUILD_NEEDLE).is_empty());
}

// ---------------------------------------------------------------------------
// refusals before any container work
// ---------------------------------------------------------------------------

#[test]
fn build_unparseable_config_names_the_file_it_could_not_load() {
    let proj = Proj::new("runtimes: [unclosed\n");
    let run = proj.build(&[]);

    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(run.calls.is_empty(), "no container call");
    assert!(
        run.stderr()
            .contains("Failed to parse YAML config file: avocado.yaml"),
        "{}",
        run.stderr()
    );
}

#[test]
fn build_runtime_named_on_the_command_line_but_missing_from_the_config_is_refused() {
    let proj = Proj::new(&plain());
    let run = proj.run(&["runtime", "build", "nope"]);

    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(
        run.stderr().contains(
            "Runtime 'nope' (from CLI argument (--runtime)) is not defined. Available: default"
        ),
        "{}",
        run.stderr()
    );
    assert!(run.calls.is_empty(), "no container call");
}

#[test]
fn build_var_encrypt_runtime_built_outside_its_scope_is_refused() {
    let yaml = plain().replace(
        &format!("    target: {TARGET}\n    extensions:"),
        "    targets: [aarch64-unknown-linux-gnu]\n    var:\n      encrypt: true\n    extensions:",
    );
    assert!(
        yaml.contains("encrypt: true"),
        "the scoped runtime was written"
    );
    let proj = Proj::new(&yaml);
    let run = proj.build(&["--target", TARGET]);

    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(
        run.stderr().contains(
            "Runtime 'default' sets var.encrypt but is scoped to [\"aarch64-unknown-linux-gnu\"], and is being built for 'x86_64-unknown-linux-gnu'."
        ),
        "{}",
        run.stderr()
    );
    assert!(run.with(BUILD_NEEDLE).is_empty(), "the image is not built");
}

// ---------------------------------------------------------------------------
// with stamps: the pre-flight and the stamps the build writes
// ---------------------------------------------------------------------------

/// What a container run prints: a kernel package for the kernel choice and
/// `NAME VERSION` rows for the installed-package queries.
const OK_OUT: &str = "kernel-6.12\navocado-sdk-toolchain 1.0-r0.x86_64\napp-pkg 1.0-r0.x86_64\navocado-runtime 1-r0.x86_64\n";

fn stamped_config() -> String {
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

/// Stamp path to JSON for every stamp file the recorded calls wrote.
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

/// Run `avocado --offline <args>` (stamps on) in `project`. `stamps` is what
/// the stamp-reading calls report as already on the volume; `fails` makes the
/// container calls carrying a needle exit non-zero: (needle, exit, stderr).
fn run_stamped(
    project: &Path,
    args: &[&str],
    stamps: &BTreeMap<String, String>,
    fails: &[(&str, i32, &str)],
) -> Run {
    let engine = FakeEngine::new();
    let dir = engine.state_dir();
    let mut reader: String = stamps.iter().map(|(p, j)| format!("{p}:::{j}\n")).collect();
    reader += "sysroot:app:::yes\n";
    reader += "ext_sysroot_tree:::/opt/_avocado/x\n";
    std::fs::write(dir.join("read.out"), reader).unwrap();
    std::fs::write(dir.join("run.out"), OK_OUT).unwrap();
    let mut rules = String::new();
    for (i, (needle, exit, stderr)) in fails.iter().enumerate() {
        std::fs::write(dir.join(format!("boom{i}.err")), stderr).unwrap();
        rules += &format!("exec\t{exit}\t-\tboom{i}.err\t{needle}\n");
        rules += &format!("run\t{exit}\t-\tboom{i}.err\t{needle}\n");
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
        .env_remove("KAB_KEYSET_FILE")
        .current_dir(project)
        .output()
        .expect("run avocado");
    Run {
        out,
        calls: calls_of(&engine),
    }
}

/// A project whose `install` and `build` ran to completion, with the stamps
/// they wrote. The project path is part of every stamp's input hash, so the
/// seed runs and the runs under test share one directory that lives as long
/// as the test process.
struct Seeded {
    dir: PathBuf,
    stamps: BTreeMap<String, String>,
}

fn seed(yaml: &str) -> Seeded {
    let dir = tempfile::tempdir().unwrap().keep();
    std::fs::write(dir.join("avocado.yaml"), yaml).unwrap();
    let mut seen = BTreeMap::new();
    for (args, passes) in [(&["install"][..], 1), (&["build"][..], 8)] {
        for _ in 0..passes {
            let run = run_stamped(&dir, args, &seen, &[]);
            harvest(&run.calls, &mut seen);
            if run.code() == Some(0) {
                break;
            }
        }
    }
    assert!(
        seen.contains_key("runtime/default/build.stamp"),
        "the seed build wrote the runtime stamp: {:?}",
        seen.keys().collect::<Vec<_>>()
    );
    Seeded { dir, stamps: seen }
}

/// The shared seed for tests that leave the project untouched.
fn seeded() -> &'static Seeded {
    static S: OnceLock<Seeded> = OnceLock::new();
    S.get_or_init(|| seed(&stamped_config()))
}

#[test]
fn stamped_build_writes_the_runtime_build_stamp_after_the_image() {
    let seed = seeded();
    let run = run_stamped(
        &seed.dir,
        &["runtime", "build", "default"],
        &seed.stamps,
        &[],
    );

    assert_eq!(run.code(), Some(0), "{}", run.text());
    let written = stamps_written(&run);
    assert!(
        written.contains(&"runtime/default/build.stamp".to_string()),
        "{written:?}"
    );
    assert!(
        run.position(BUILD_NEEDLE) < run.position("runtime/default/build.stamp"),
        "the stamp follows the image"
    );
    let stamp = call_text(run.one("runtime/default/build.stamp"));
    assert!(
        stamp.contains("\"command\": \"build\"") || stamp.contains("\"command\":\"build\""),
        "{stamp}"
    );
}

#[test]
fn stamped_build_verbose_reports_the_stamp_it_wrote() {
    let seed = seeded();
    let run = run_stamped(
        &seed.dir,
        &["runtime", "build", "default", "-v"],
        &seed.stamps,
        &[],
    );

    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.text()
            .contains("Wrote build stamp for runtime 'default'."),
        "{}",
        run.text()
    );
}

#[test]
fn stamped_build_failing_stamp_write_fails_the_command() {
    let seed = seeded();
    let run = run_stamped(
        &seed.dir,
        &["runtime", "build", "default"],
        &seed.stamps,
        &[("STAMP_EOF", 1, "disk full")],
    );

    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(
        run.stderr()
            .contains("Failed to write build stamp for runtime 'default'"),
        "{}",
        run.stderr()
    );
    assert!(
        !run.text().contains("Skipping TUF") && run.with(HASH_NEEDLE).is_empty(),
        "no TUF staging after a failed stamp write"
    );
}

#[test]
fn stamped_build_without_install_stamps_names_every_missing_layer() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("avocado.yaml"), stamped_config()).unwrap();
    let run = run_stamped(
        dir.path(),
        &["runtime", "build", "default"],
        &BTreeMap::new(),
        &[],
    );

    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(
        run.text()
            .contains("Cannot build runtime 'default' - dependencies not satisfied"),
        "{}",
        run.text()
    );
    for layer in [
        "SDK install (x86_64) (sdk/x86_64/install.stamp)",
        "extension 'app' image (ext/app/image.stamp)",
        "runtime 'default' install (runtime/default/install.stamp)",
    ] {
        assert!(
            run.text().contains(layer),
            "{layer} not in:\n{}",
            run.text()
        );
    }
    assert!(
        run.text().contains("avocado runtime install default"),
        "the fix is named: {}",
        run.text()
    );
    assert!(run.with(BUILD_NEEDLE).is_empty(), "nothing is built");
}

#[test]
fn stamped_build_with_changed_runtime_packages_reports_the_install_as_stale() {
    // Its own seed: the project file is rewritten, so it cannot be shared.
    let seed = seed(&stamped_config());
    // Same project path as the seed, so only the declared packages differ.
    let yaml = stamped_config().replace("avocado-runtime: '*'", "avocado-runtime: '2.*'");
    std::fs::write(seed.dir.join("avocado.yaml"), &yaml).unwrap();
    let run = run_stamped(
        &seed.dir,
        &["runtime", "build", "default"],
        &seed.stamps,
        &[],
    );

    assert_eq!(run.code(), Some(1), "{}", run.text());
    assert!(
        run.text().contains(
            "runtime 'default' install (runtime/default/install.stamp: config hash mismatch)"
        ),
        "{}",
        run.text()
    );
    assert!(run.with(BUILD_NEEDLE).is_empty());
}
