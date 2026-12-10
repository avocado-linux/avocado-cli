//! `avocado sdk compile|package|clean|run|deps|dnf` driven through the built
//! binary against the recording fake `docker` in tests/support.
//!
//! Every test names the scenario and asserts what the command printed, its exit
//! code and what it asked the container engine to run (the script text the
//! container receives, the `docker` arguments). `sdk run` and `sdk dnf`
//! quoting of hostile arguments lives in tests/argv_boundaries.rs.
//!
//! A container step runs inside a session container, so its script arrives as
//! the last argument of an `exec` call, or of a `run` call for a one-shot
//! `sdk run`. A fault rule therefore narrows with a NEEDLE (a substring of the
//! script) so it fails that step and not the session start.

#[path = "common/fake_engine.rs"]
mod fake_engine;

use fake_engine::{Call, FakeEngine};
use std::path::Path;

const TARGET: &str = "x86_64-unknown-linux-gnu";

/// A container script is the last argument of the call that carries `bash -c`.
fn script_of(call: &Call) -> Option<&str> {
    let n = call.argv.len();
    (n >= 3 && call.argv[n - 2] == "-c" && call.argv[n - 3] == "bash")
        .then(|| call.argv[n - 1].as_str())
}

/// Result of one `avocado` run.
struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Run {
    fn text(&self) -> String {
        format!("stdout:\n{}\nstderr:\n{}", self.stdout, self.stderr)
    }
}

/// One scripted reply of the fake `docker`.
struct Reply {
    prefix: &'static str,
    exit: i32,
    stdout: &'static str,
    stderr: &'static str,
    /// A substring of the call's arguments or stdin the call must contain.
    needle: &'static str,
}

impl Reply {
    fn ok(prefix: &'static str, stdout: &'static str, needle: &'static str) -> Self {
        Self {
            prefix,
            exit: 0,
            stdout,
            stderr: "",
            needle,
        }
    }

    fn fail(prefix: &'static str, exit: i32, stderr: &'static str, needle: &'static str) -> Self {
        Self {
            prefix,
            exit,
            stdout: "",
            stderr,
            needle,
        }
    }
}

/// Install the replies, first match wins. Output files hold the texts.
fn script_engine(engine: &FakeEngine, replies: &[Reply]) {
    let dir = engine.state_dir();
    let mut rules = String::new();
    for (n, r) in replies.iter().enumerate() {
        let out = format!("reply{n}.out");
        let err = format!("reply{n}.err");
        std::fs::write(dir.join(&out), r.stdout).unwrap();
        std::fs::write(dir.join(&err), r.stderr).unwrap();
        let needle = if r.needle.is_empty() { "-" } else { r.needle };
        rules += &format!("{}\t{}\t{out}\t{err}\t{needle}\n", r.prefix, r.exit);
    }
    std::fs::write(dir.join("rules"), rules).unwrap();
}

/// The SDK install stamp the stamp-reading calls report as present.
fn sdk_install_stamp_reply() -> Reply {
    let arch = std::env::consts::ARCH;
    let json = format!(
        "{{\"version\":5,\"command\":\"install\",\"component\":\"sdk\",\"target\":\"{TARGET}\",\
         \"timestamp\":\"2024-01-01T00:00:00Z\",\"success\":true,\
         \"inputs\":{{\"config_hash\":\"sha256:0\"}},\"outputs\":{{}},\"cli_version\":\"1.2.0\"}}"
    );
    // The reply text lives for the whole test process, like the other fields.
    let stdout: &'static str =
        Box::leak(format!("sdk/{arch}/install.stamp:::{json}\n").into_boxed_str());
    Reply::ok("exec", stdout, ".stamp:::")
}

/// A project directory holding `avocado.yaml` with `sdk_body` indented under
/// `sdk:` after the image line.
fn project(sdk_body: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    write_config(dir.path(), sdk_body);
    dir
}

fn write_config(dir: &Path, sdk_body: &str) {
    let yaml = format!(
        "default_target: {TARGET}
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: img:1
{sdk_body}"
    );
    std::fs::write(dir.join("avocado.yaml"), yaml).unwrap();
}

fn avocado(engine: &FakeEngine, dir: &Path, args: &[&str]) -> Run {
    let mut argv = vec!["--offline"];
    argv.extend_from_slice(args);
    let out = engine
        .command(env!("CARGO_BIN_EXE_avocado"), &argv)
        .env("AVOCADO_REPO_URL", "http://127.0.0.1:9")
        .current_dir(dir)
        .output()
        .expect("run avocado");
    Run {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

/// The recorded calls. A call directory can exist for an instant before its
/// `argv` does while the engine tears a session container down, so a read that
/// races it is retried.
fn calls(engine: &FakeEngine) -> Vec<Call> {
    for _ in 0..50 {
        let read = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| engine.calls()));
        if let Ok(calls) = read {
            return calls;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    panic!("the recorded calls stayed unreadable");
}

/// Container scripts that contain `needle`.
fn scripts_with(engine: &FakeEngine, needle: &str) -> Vec<String> {
    calls(engine)
        .iter()
        .filter_map(script_of)
        .filter(|s| s.contains(needle))
        .map(str::to_string)
        .collect()
}

/// Every container script the SDK helper ran, minus the session bootstrap.
fn all_scripts(engine: &FakeEngine) -> Vec<String> {
    calls(engine)
        .iter()
        .filter_map(script_of)
        .map(str::to_string)
        .collect()
}

fn engine() -> FakeEngine {
    FakeEngine::new()
}

// ---------------------------------------------------------------------------
// sdk compile
// ---------------------------------------------------------------------------

const TWO_SECTIONS: &str = "  compile:
    alpha:
      compile: alpha.sh
      clean: alpha-clean.sh
    beta:
      compile: beta.sh
    cleanonly:
      clean: cleanonly-clean.sh
";

#[test]
fn compile_runs_every_section_with_a_script_and_skips_the_clean_only_one() {
    let engine = engine();
    let dir = project(TWO_SECTIONS);

    let run = avocado(&engine, dir.path(), &["--no-stamps", "sdk", "compile"]);

    assert_eq!(run.code, Some(0), "{}", run.text());
    assert!(
        run.stdout
            .contains("Found 2 compile section(s) to process:"),
        "{}",
        run.text()
    );
    for name in ["alpha", "beta"] {
        assert!(
            run.stdout.contains(&format!(
                "Compiling section '{name}' with script '{name}.sh'"
            )),
            "{}",
            run.text()
        );
        assert!(
            run.stdout.contains(&format!("Compiled section '{name}'.")),
            "{}",
            run.text()
        );
    }
    assert!(
        run.stdout
            .contains("All 2 compile section(s) completed successfully!"),
        "{}",
        run.text()
    );
    assert!(
        !run.stdout.contains("cleanonly"),
        "a section with no compile script is not run: {}",
        run.text()
    );

    // The script that ran is the section's own, building into its own dir,
    // after dropping the section's previous stamp.
    let alpha = scripts_with(&engine, "bash 'alpha.sh'");
    assert_eq!(alpha.len(), 1, "alpha script runs once");
    assert!(
        alpha[0].ends_with(&format!(
            "rm -f \"$AVOCADO_PREFIX/.stamps/\"'sdk/{}/compile/alpha.stamp'\n\
             if [ -f 'alpha.sh' ]; then echo 'Running compile script: alpha.sh'; \
             mkdir -p $AVOCADO_SDK_PREFIX/build/alpha && \
             AVOCADO_BUILD_DIR=$AVOCADO_SDK_PREFIX/build/alpha \
             AVOCADO_SDK_PREFIX=$AVOCADO_SDK_PREFIX bash 'alpha.sh'; \
             else echo 'Compile script alpha.sh not found.' && ls -la; exit 1; fi || exit 1\n",
            std::env::consts::ARCH
        )),
        "unexpected alpha script tail: {}",
        &alpha[0][alpha[0].len().saturating_sub(600)..]
    );
    assert_eq!(scripts_with(&engine, "bash 'beta.sh'").len(), 1);
    assert!(scripts_with(&engine, "cleanonly").is_empty());
}

#[test]
fn compile_named_section_runs_only_that_section() {
    let engine = engine();
    let dir = project(TWO_SECTIONS);

    let run = avocado(
        &engine,
        dir.path(),
        &["--no-stamps", "sdk", "compile", "beta"],
    );

    assert_eq!(run.code, Some(0), "{}", run.text());
    assert!(
        run.stdout
            .contains("Found 1 compile section(s) to process: beta"),
        "{}",
        run.text()
    );
    assert_eq!(scripts_with(&engine, "bash 'beta.sh'").len(), 1);
    assert!(
        scripts_with(&engine, "bash 'alpha.sh'").is_empty(),
        "an unrequested section must not run"
    );
}

#[test]
fn compile_unknown_section_fails_naming_it_and_the_available_ones_without_running() {
    let engine = engine();
    let dir = project(TWO_SECTIONS);

    let run = avocado(
        &engine,
        dir.path(),
        &["--no-stamps", "sdk", "compile", "nope"],
    );

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(
        run.stderr
            .contains("The following compile sections were not found: nope"),
        "{}",
        run.text()
    );
    assert!(
        run.stderr.contains("Available sections: "),
        "{}",
        run.text()
    );
    assert!(
        scripts_with(&engine, "bash '").is_empty(),
        "no compile script may run for an unknown section"
    );
}

#[test]
fn compile_requested_section_without_a_script_is_an_error_not_a_missing_one() {
    let engine = engine();
    let dir = project(TWO_SECTIONS);

    let run = avocado(
        &engine,
        dir.path(),
        &["--no-stamps", "sdk", "compile", "cleanonly"],
    );

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(
        run.stderr
            .contains("sdk.compile.cleanonly has no compile script."),
        "{}",
        run.text()
    );
}

#[test]
fn compile_without_sections_configured_succeeds_with_a_notice() {
    let engine = engine();
    let dir = project("");

    let run = avocado(&engine, dir.path(), &["--no-stamps", "sdk", "compile"]);

    assert_eq!(run.code, Some(0), "{}", run.text());
    assert!(
        run.stdout.contains("No compile sections configured."),
        "{}",
        run.text()
    );
    assert!(scripts_with(&engine, "bash '").is_empty());
}

#[test]
fn compile_asked_for_a_section_when_none_are_configured_fails() {
    let engine = engine();
    let dir = project("");

    let run = avocado(
        &engine,
        dir.path(),
        &["--no-stamps", "sdk", "compile", "alpha"],
    );

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(
        run.stderr
            .contains("Requested compile sections [\"alpha\"] not found in config 'avocado.yaml'"),
        "{}",
        run.text()
    );
}

#[test]
fn compile_continues_after_a_failing_section_and_exits_nonzero() {
    let engine = engine();
    script_engine(
        &engine,
        &[Reply::fail(
            "exec",
            7,
            "compiler exploded\n",
            "bash 'alpha.sh'",
        )],
    );
    let dir = project(TWO_SECTIONS);

    let run = avocado(&engine, dir.path(), &["--no-stamps", "sdk", "compile"]);

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(
        run.stderr.contains("Failed to compile section 'alpha'."),
        "{}",
        run.text()
    );
    assert!(
        run.stderr.contains("compiler exploded"),
        "the engine's stderr is shown: {}",
        run.text()
    );
    assert!(
        run.stderr.contains("One or more compile sections failed."),
        "{}",
        run.text()
    );
    assert!(
        run.stdout.contains("Compiled section 'beta'."),
        "the section after the failing one still runs: {}",
        run.text()
    );
    assert!(
        !run.stdout.contains("completed successfully"),
        "no success summary after a failure: {}",
        run.text()
    );
}

#[test]
fn compile_without_the_sdk_install_stamp_stops_before_any_compile_script() {
    let engine = engine();
    let dir = project(TWO_SECTIONS);

    let run = avocado(&engine, dir.path(), &["sdk", "compile"]);

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(
        run.stderr
            .contains("Cannot run SDK compile - dependencies not satisfied"),
        "{}",
        run.text()
    );
    assert!(run.stdout.contains("avocado sdk install"), "{}", run.text());
    assert!(scripts_with(&engine, "bash '").is_empty());
}

#[test]
fn compile_with_the_sdk_install_stamp_present_runs_the_section() {
    let engine = engine();
    script_engine(&engine, &[sdk_install_stamp_reply()]);
    let dir = project(TWO_SECTIONS);

    let run = avocado(&engine, dir.path(), &["sdk", "compile", "alpha"]);

    assert_eq!(run.code, Some(0), "{}", run.text());
    assert!(
        run.stdout.contains("Compiled section 'alpha'."),
        "{}",
        run.text()
    );
    // The stamp read is its own container call, before the compile.
    let all = all_scripts(&engine);
    let read = all
        .iter()
        .position(|s| s.contains("install.stamp:::"))
        .expect("stamp read ran");
    let compile = all
        .iter()
        .position(|s| s.contains("bash 'alpha.sh'"))
        .expect("compile ran");
    assert!(read < compile, "stamps are read before compiling");
}

#[test]
fn compile_verbose_reports_the_sections_it_found_in_the_config() {
    let engine = engine();
    let dir = project(TWO_SECTIONS);

    let run = avocado(
        &engine,
        dir.path(),
        &["--no-stamps", "sdk", "compile", "-v", "beta"],
    );

    assert_eq!(run.code, Some(0), "{}", run.text());
    assert!(
        run.stdout
            .contains("Loading SDK compile config from: avocado.yaml"),
        "{}",
        run.text()
    );
    assert!(
        run.stdout
            .contains("Found 3 SDK compile section(s) in config"),
        "{}",
        run.text()
    );
    assert!(
        run.stdout
            .contains("Section 'beta': compile script = Some(\"beta.sh\")"),
        "{}",
        run.text()
    );
}

#[test]
fn compile_verbose_says_when_the_config_has_no_compile_block() {
    let engine = engine();
    let dir = project("");

    let run = avocado(
        &engine,
        dir.path(),
        &["--no-stamps", "sdk", "compile", "-v"],
    );

    assert_eq!(run.code, Some(0), "{}", run.text());
    assert!(
        run.stdout
            .contains("No sdk.compile section found in config"),
        "{}",
        run.text()
    );
}

#[test]
fn compile_passes_container_and_dnf_args_to_the_container_run() {
    let engine = engine();
    let dir = project(TWO_SECTIONS);

    let run = avocado(
        &engine,
        dir.path(),
        &[
            "--no-stamps",
            "sdk",
            "compile",
            "alpha",
            "--container-arg=--cap-add=SYS_PTRACE",
            "--dnf-arg=--nogpgcheck",
        ],
    );

    assert_eq!(run.code, Some(0), "{}", run.text());
    let all = calls(&engine);
    let with_arg: Vec<&Call> = all
        .iter()
        .filter(|c| c.argv.iter().any(|a| a == "--cap-add=SYS_PTRACE"))
        .collect();
    assert_eq!(with_arg.len(), 1, "container arg reaches the engine once");
    assert_eq!(
        with_arg[0].argv[0], "run",
        "it is passed when the container starts"
    );
    let compile_call = all
        .iter()
        .find(|c| script_of(c).is_some_and(|s| s.contains("bash 'alpha.sh'")))
        .expect("compile call recorded");
    assert!(
        compile_call.argv.iter().any(|a| a.contains("--nogpgcheck")),
        "dnf arg reaches the compile container: {:?}",
        compile_call
            .argv
            .iter()
            .map(|a| a.chars().take(120).collect::<String>())
            .collect::<Vec<_>>()
    );
}

#[test]
fn compile_with_a_missing_config_fails_naming_the_path() {
    let engine = engine();
    let dir = tempfile::tempdir().unwrap();

    let run = avocado(&engine, dir.path(), &["--no-stamps", "sdk", "compile"]);

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(
        run.stderr
            .contains("Failed to load composed config from avocado.yaml"),
        "{}",
        run.text()
    );
    assert!(
        calls(&engine).is_empty(),
        "no container call without a config"
    );
}

#[test]
fn compile_without_an_sdk_image_fails_when_stamps_are_checked() {
    let engine = engine();
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("avocado.yaml"),
        format!(
            "default_target: {TARGET}
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  compile:
    alpha:
      compile: alpha.sh
"
        ),
    )
    .unwrap();

    let run = avocado(&engine, dir.path(), &["sdk", "compile"]);

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(
        run.stderr
            .contains("No SDK container image specified in configuration"),
        "{}",
        run.text()
    );
}

// ---------------------------------------------------------------------------
// sdk clean
// ---------------------------------------------------------------------------

#[test]
fn clean_without_sections_removes_the_sdk_and_the_sysroot_stamps_in_one_container_step() {
    let engine = engine();
    let dir = project(TWO_SECTIONS);

    let run = avocado(&engine, dir.path(), &["sdk", "clean"]);

    assert_eq!(run.code, Some(0), "{}", run.text());
    assert!(
        run.stdout.contains("Successfully removed SDK directory."),
        "{}",
        run.text()
    );
    let removal = scripts_with(&engine, "rm -rf $AVOCADO_SDK_PREFIX");
    assert_eq!(removal.len(), 1, "one removal step");
    assert!(
        removal[0].ends_with(
            "rm -rf $AVOCADO_SDK_PREFIX $AVOCADO_PREFIX/rootfs $AVOCADO_PREFIX/initramfs \
             $AVOCADO_PREFIX/.stamps/rootfs $AVOCADO_PREFIX/.stamps/initramfs"
        ),
        "removal also drops the rootfs and initramfs stamps: {}",
        &removal[0][removal[0].len().saturating_sub(300)..]
    );
    assert!(
        scripts_with(&engine, "install.stamp:::").is_empty(),
        "a whole-SDK clean needs no install stamp"
    );
}

#[test]
fn clean_verbose_announces_the_directory_it_removes() {
    let engine = engine();
    let dir = project("");

    let run = avocado(&engine, dir.path(), &["sdk", "clean", "-v"]);

    assert_eq!(run.code, Some(0), "{}", run.text());
    assert!(
        run.stdout
            .contains("Removing SDK directory: $AVOCADO_SDK_PREFIX"),
        "{}",
        run.text()
    );
}

#[test]
fn clean_fails_and_reports_when_the_container_cannot_remove_the_sdk() {
    let engine = engine();
    script_engine(
        &engine,
        &[Reply::fail(
            "exec",
            5,
            "rm: permission denied\n",
            "rm -rf $AVOCADO_SDK_PREFIX",
        )],
    );
    let dir = project("");

    let run = avocado(&engine, dir.path(), &["sdk", "clean"]);

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(
        run.stderr.contains("Failed to remove SDK directory."),
        "{}",
        run.text()
    );
    assert!(
        run.stderr.contains("Error: Failed to remove SDK directory"),
        "{}",
        run.text()
    );
    assert!(
        !run.stdout.contains("Successfully removed"),
        "{}",
        run.text()
    );
}

#[test]
fn clean_sections_without_the_sdk_install_stamp_stops_before_cleaning() {
    let engine = engine();
    let dir = project(TWO_SECTIONS);

    let run = avocado(&engine, dir.path(), &["sdk", "clean", "alpha"]);

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(
        run.stderr
            .contains("Cannot run SDK clean scripts - dependencies not satisfied"),
        "{}",
        run.text()
    );
    assert!(scripts_with(&engine, "alpha-clean.sh").is_empty());
    assert!(scripts_with(&engine, "compile/alpha.stamp'").is_empty());
}

#[test]
fn clean_section_drops_its_stamp_first_then_runs_its_clean_script() {
    let engine = engine();
    script_engine(&engine, &[sdk_install_stamp_reply()]);
    let dir = project(TWO_SECTIONS);

    let run = avocado(&engine, dir.path(), &["sdk", "clean", "alpha"]);

    assert_eq!(run.code, Some(0), "{}", run.text());
    for line in [
        "Executing clean scripts for 1 section(s): alpha",
        "Running clean script for section 'alpha': alpha-clean.sh",
        "Completed clean script for section 'alpha'.",
        "All 1 clean script(s) completed successfully!",
    ] {
        assert!(
            run.stdout.contains(line),
            "missing {line:?}: {}",
            run.text()
        );
    }

    let all = all_scripts(&engine);
    let stamp_removal = all
        .iter()
        .position(|s| {
            s.ends_with(&format!(
                "'sdk/{}/compile/alpha.stamp'\n",
                std::env::consts::ARCH
            ))
        })
        .expect("the section stamp is removed");
    let clean = all
        .iter()
        .position(|s| s.contains("bash 'alpha-clean.sh'"))
        .expect("the clean script runs");
    assert!(
        stamp_removal < clean,
        "the stamp goes before the script runs"
    );
    assert!(
        all[clean].ends_with(
            "if [ -f 'alpha-clean.sh' ]; then echo 'Running clean script: alpha-clean.sh'; \
             AVOCADO_BUILD_DIR=$AVOCADO_SDK_PREFIX/build/alpha \
             AVOCADO_SDK_PREFIX=$AVOCADO_SDK_PREFIX bash 'alpha-clean.sh'; \
             else echo 'Clean script alpha-clean.sh not found, skipping.'; fi"
        ),
        "clean script text: {}",
        &all[clean][all[clean].len().saturating_sub(400)..]
    );
}

#[test]
fn clean_section_without_a_clean_script_still_drops_its_stamp_and_says_so() {
    let engine = engine();
    script_engine(&engine, &[sdk_install_stamp_reply()]);
    let dir = project(TWO_SECTIONS);

    let run = avocado(&engine, dir.path(), &["sdk", "clean", "-v", "beta"]);

    assert_eq!(run.code, Some(0), "{}", run.text());
    assert!(
        run.stdout
            .contains("The following sections have no clean script defined: beta"),
        "{}",
        run.text()
    );
    assert!(
        run.stdout
            .contains("No clean scripts defined for the specified sections."),
        "{}",
        run.text()
    );
    assert_eq!(
        scripts_with(&engine, "compile/beta.stamp'").len(),
        1,
        "the stamp of a section with no clean script is still dropped"
    );
    assert!(scripts_with(&engine, "Running clean script").is_empty());
}

#[test]
fn clean_unknown_section_fails_naming_it() {
    let engine = engine();
    script_engine(&engine, &[sdk_install_stamp_reply()]);
    let dir = project(TWO_SECTIONS);

    let run = avocado(&engine, dir.path(), &["sdk", "clean", "nope"]);

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(
        run.stderr
            .contains("The following compile sections were not found: nope"),
        "{}",
        run.text()
    );
}

#[test]
fn clean_section_when_the_config_has_no_compile_block_reports_it_missing() {
    let engine = engine();
    script_engine(&engine, &[sdk_install_stamp_reply()]);
    let dir = project("");

    let run = avocado(&engine, dir.path(), &["sdk", "clean", "alpha"]);

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(
        run.stderr
            .contains("The following compile sections were not found: alpha"),
        "{}",
        run.text()
    );
}

#[test]
fn clean_script_failure_marks_the_run_failed() {
    let engine = engine();
    script_engine(
        &engine,
        &[
            sdk_install_stamp_reply(),
            Reply::fail("exec", 3, "clean blew up\n", "bash 'alpha-clean.sh'"),
        ],
    );
    let dir = project(TWO_SECTIONS);

    let run = avocado(&engine, dir.path(), &["sdk", "clean", "alpha"]);

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(
        run.stderr
            .contains("Failed to run clean script for section 'alpha'."),
        "{}",
        run.text()
    );
    assert!(
        run.stderr.contains("One or more clean scripts failed."),
        "{}",
        run.text()
    );
    assert!(
        !run.stdout.contains("completed successfully"),
        "{}",
        run.text()
    );
}

#[test]
fn clean_section_aborts_before_the_script_when_the_stamp_cannot_be_removed() {
    let engine = engine();
    script_engine(
        &engine,
        &[
            sdk_install_stamp_reply(),
            Reply::fail("exec", 2, "read-only volume\n", "compile/alpha.stamp'"),
        ],
    );
    let dir = project(TWO_SECTIONS);

    let run = avocado(&engine, dir.path(), &["sdk", "clean", "alpha"]);

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(
        run.stderr
            .contains("Error: Failed to remove compile section stamps"),
        "{}",
        run.text()
    );
    assert!(
        scripts_with(&engine, "bash 'alpha-clean.sh'").is_empty(),
        "the clean script must not run when the stamp stayed behind"
    );
}

fn write_imageless_config(dir: &Path) {
    std::fs::write(
        dir.join("avocado.yaml"),
        format!(
            "default_target: {TARGET}\ndistro:\n  channel: apollo-edge\n  version: 0.1.0\nsdk: {{}}\n"
        ),
    )
    .unwrap();
}

#[test]
fn clean_without_an_sdk_image_names_the_missing_key() {
    let engine = engine();
    let dir = tempfile::tempdir().unwrap();
    write_imageless_config(dir.path());

    let run = avocado(&engine, dir.path(), &["sdk", "clean"]);

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(
        run.stderr
            .contains("No container image specified in config under 'sdk.image'"),
        "{}",
        run.text()
    );
}

#[test]
fn clean_with_a_missing_config_fails_naming_the_path() {
    let engine = engine();
    let dir = tempfile::tempdir().unwrap();

    let run = avocado(&engine, dir.path(), &["sdk", "clean", "-C", "other.yaml"]);

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(
        run.stderr.contains("Failed to load config from other.yaml"),
        "{}",
        run.text()
    );
}

// ---------------------------------------------------------------------------
// sdk dnf
// ---------------------------------------------------------------------------

#[test]
fn dnf_runs_the_subcommand_through_the_sdk_dnf_with_each_word_quoted() {
    let engine = engine();
    let dir = project("");

    let run = avocado(
        &engine,
        dir.path(),
        &["sdk", "dnf", "install", "-y", "nasm"],
    );

    assert_eq!(run.code, Some(0), "{}", run.text());
    assert!(
        run.stdout.contains("DNF command completed successfully."),
        "{}",
        run.text()
    );
    let dnf = scripts_with(&engine, "$DNF_SDK_HOST $DNF_SDK_HOST_OPTS");
    assert_eq!(dnf.len(), 1);
    assert!(
        dnf[0].ends_with(
            "RPM_CONFIGDIR=$AVOCADO_SDK_PREFIX/usr/lib/rpm $DNF_SDK_HOST $DNF_SDK_HOST_OPTS \
             $DNF_SDK_COMBINED_REPO_CONF  'install' '-y' 'nasm'"
        ),
        "dnf line: {}",
        &dnf[0][dnf[0].len().saturating_sub(300)..]
    );
}

#[test]
fn dnf_arg_is_placed_between_the_repo_config_and_the_subcommand() {
    let engine = engine();
    let dir = project("");

    let run = avocado(
        &engine,
        dir.path(),
        &["sdk", "dnf", "--dnf-arg=--nogpgcheck", "list"],
    );

    assert_eq!(run.code, Some(0), "{}", run.text());
    let dnf = scripts_with(&engine, "$DNF_SDK_HOST $DNF_SDK_HOST_OPTS");
    assert_eq!(dnf.len(), 1);
    assert!(
        dnf[0].ends_with("$DNF_SDK_COMBINED_REPO_CONF  '--nogpgcheck'  'list'"),
        "dnf line: {}",
        &dnf[0][dnf[0].len().saturating_sub(300)..]
    );
}

#[test]
fn dnf_without_a_command_fails_before_touching_the_engine() {
    let engine = engine();
    let dir = project("");

    let run = avocado(&engine, dir.path(), &["sdk", "dnf"]);

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(
        run.stderr.contains("No DNF command specified."),
        "{}",
        run.text()
    );
    assert!(calls(&engine).is_empty());
}

#[test]
fn dnf_failure_exits_nonzero_and_shows_the_engine_error() {
    let engine = engine();
    script_engine(
        &engine,
        &[Reply::fail(
            "run",
            1,
            "Error: no match for argument: nosuchpkg\n",
            "'nosuchpkg'",
        )],
    );
    let dir = project("");

    let run = avocado(&engine, dir.path(), &["sdk", "dnf", "install", "nosuchpkg"]);

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(
        run.stderr.contains("no match for argument: nosuchpkg"),
        "{}",
        run.text()
    );
    assert!(run.stderr.contains("DNF command failed."), "{}", run.text());
    assert!(
        !run.stdout.contains("completed successfully"),
        "{}",
        run.text()
    );
}

#[test]
fn dnf_without_an_sdk_image_names_the_missing_key() {
    let engine = engine();
    let dir = tempfile::tempdir().unwrap();
    write_imageless_config(dir.path());

    let run = avocado(&engine, dir.path(), &["sdk", "dnf", "list"]);

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(
        run.stderr
            .contains("No container image specified in config under 'sdk.image'"),
        "{}",
        run.text()
    );
}

#[test]
fn dnf_with_a_missing_config_fails_naming_the_path() {
    let engine = engine();
    let dir = tempfile::tempdir().unwrap();

    let run = avocado(&engine, dir.path(), &["sdk", "dnf", "list"]);

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(
        run.stderr
            .contains("Failed to load composed config from avocado.yaml"),
        "{}",
        run.text()
    );
}

#[test]
fn dnf_container_arg_and_target_reach_the_engine() {
    let engine = engine();
    let dir = project("");

    let run = avocado(
        &engine,
        dir.path(),
        &[
            "sdk",
            "dnf",
            "-t",
            "aarch64-unknown-linux-gnu",
            "--container-arg=--cap-add=SYS_PTRACE",
            "list",
        ],
    );

    assert_eq!(run.code, Some(0), "{}", run.text());
    let calls = calls(&engine);
    assert!(
        calls
            .iter()
            .any(|c| c.argv.iter().any(|a| a == "--cap-add=SYS_PTRACE")),
        "container arg is passed to the engine"
    );
    assert!(
        calls.iter().any(|c| c
            .argv
            .iter()
            .any(|a| a == "AVOCADO_TARGET=aarch64-unknown-linux-gnu")),
        "the -t target is the container's target"
    );
}

// ---------------------------------------------------------------------------
// sdk deps
// ---------------------------------------------------------------------------

const BOLD: &str = "\x1b[1;37m";
const RESET: &str = "\x1b[0m";

fn deps_config() -> String {
    format!(
        "default_target: {TARGET}
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: img:1
  packages:
    zlib-dev: '1.3'
    bash: {{version: '5.2'}}
    ext-user: {{extensions: tools}}
    from-compile: {{compile: alpha}}
    bare: {{}}
    numeric: 7
  compile:
    alpha:
      compile: alpha.sh
      packages:
        gcc: '13'
        make: {{version: '4.4'}}
        nover: {{other: x}}
        count: 5
    beta:
      compile: beta.sh
      packages:
        cmake: '3.28'
extensions:
  tools:
    types: [sysext]
    version: 1.0.0
    sdk:
      packages:
        nasm: '2.16'
  app:
    types: [sysext]
    version: 1.0.0
    sdk:
      packages:
        yasm: '1.3'
"
    )
}

#[test]
fn deps_lists_each_dependency_kind_in_its_section_sorted_by_name() {
    let engine = engine();
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("avocado.yaml"), deps_config()).unwrap();

    let run = avocado(&engine, dir.path(), &["sdk", "deps"]);

    assert_eq!(run.code, Some(0), "{}", run.text());
    let want = format!(
        "{BOLD}SDK Dependencies{RESET}
(pkg) bare (*)
(pkg) bash (5.2)
(pkg) count (*)
(pkg) gcc (13)
(pkg) make (4.4)
(pkg) numeric (*)
(ext) tools (*)
(pkg) zlib-dev (1.3)

{BOLD}Compile Dependencies{RESET}
(pkg) cmake (3.28)
(pkg) count (*)
(pkg) gcc (13)
(pkg) make (4.4)
(pkg) nover (*)

{BOLD}Extension SDK Dependencies (app){RESET}
(pkg) yasm (1.3)

{BOLD}Extension SDK Dependencies (tools){RESET}
(pkg) nasm (2.16)
"
    );
    // The listing in order, ignoring the info and success lines around it.
    let lines: Vec<&str> = run
        .stdout
        .lines()
        .filter(|l| !l.contains("[INFO]") && !l.contains("[SUCCESS]"))
        .collect();
    assert_eq!(lines.join("\n") + "\n", want, "{}", run.text());
    assert!(
        run.stdout.contains("Listed 15 dependency(s)."),
        "{}",
        run.text()
    );
    assert!(
        calls(&engine).is_empty(),
        "listing dependencies never starts a container"
    );
}

#[test]
fn deps_without_any_dependencies_prints_only_the_zero_count() {
    let engine = engine();
    let dir = project("");

    let run = avocado(&engine, dir.path(), &["sdk", "deps"]);

    assert_eq!(run.code, Some(0), "{}", run.text());
    assert!(
        run.stdout.contains("Listed 0 dependency(s)."),
        "{}",
        run.text()
    );
    assert!(
        !run.stdout.contains("SDK Dependencies"),
        "no empty section heading: {}",
        run.text()
    );
}

#[test]
fn deps_with_a_missing_config_fails_naming_the_path() {
    let engine = engine();
    let dir = tempfile::tempdir().unwrap();

    let run = avocado(&engine, dir.path(), &["sdk", "deps", "-C", "nope.yaml"]);

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(
        run.stderr.contains("Failed to load config from nope.yaml"),
        "{}",
        run.text()
    );
}

// ---------------------------------------------------------------------------
// sdk run
// ---------------------------------------------------------------------------

const RUNTIMES: &str = "runtimes:
  prod:
    target: x86_64-unknown-linux-gnu
  dev:
    target: x86_64-unknown-linux-gnu
";

/// The recorded container call (`exec` in the session, or a one-shot `run`)
/// whose script carries `marker`.
fn run_call_with(engine: &FakeEngine, marker: &str) -> Call {
    let mut found: Vec<Call> = calls(engine)
        .into_iter()
        .filter(|c| script_of(c).is_some_and(|s| s.contains(marker)))
        .collect();
    assert_eq!(found.len(), 1, "exactly one call carries {marker:?}");
    found.remove(0)
}

fn has_flag(call: &Call, flag: &str) -> bool {
    call.argv.iter().any(|a| a == flag)
}

#[test]
fn run_interactive_together_with_detach_is_refused_before_any_engine_call() {
    let engine = engine();
    let dir = project("");

    let run = avocado(&engine, dir.path(), &["sdk", "run", "-i", "-d"]);

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(
        run.stderr
            .contains("Cannot specify both --interactive (-i) and --detach (-d) simultaneously."),
        "{}",
        run.text()
    );
    assert!(calls(&engine).is_empty());
}

#[test]
fn run_extension_together_with_runtime_is_refused_before_any_engine_call() {
    let engine = engine();
    let dir = project("");

    let run = avocado(
        &engine,
        dir.path(),
        &["sdk", "run", "-e", "app", "-r", "prod", "--", "true"],
    );

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(
        run.stderr
            .contains("Cannot specify both --extension (-e) and --runtime (-r) simultaneously."),
        "{}",
        run.text()
    );
    assert!(calls(&engine).is_empty());
}

#[test]
fn run_without_a_command_or_interactive_flag_is_refused() {
    let engine = engine();
    let dir = project("");

    let run = avocado(&engine, dir.path(), &["sdk", "run"]);

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(
        run.stderr
            .contains("You must either provide a command to run or use --interactive (-i)."),
        "{}",
        run.text()
    );
    assert!(calls(&engine).is_empty());
}

#[test]
fn run_with_a_missing_config_fails_naming_the_path() {
    let engine = engine();
    let dir = tempfile::tempdir().unwrap();

    let run = avocado(&engine, dir.path(), &["sdk", "run", "--", "true"]);

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(
        run.stderr
            .contains("Failed to load config from avocado.yaml"),
        "{}",
        run.text()
    );
}

#[test]
fn run_unknown_runtime_lists_the_defined_ones() {
    let engine = engine();
    let dir = project(RUNTIMES);

    let run = avocado(
        &engine,
        dir.path(),
        &["sdk", "run", "-r", "nope", "--", "true"],
    );

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(
        run.stderr
            .contains("Runtime 'nope' not found in configuration. Available runtimes: dev, prod"),
        "{}",
        run.text()
    );
    assert!(
        calls(&engine).is_empty(),
        "a typo'd runtime never reaches the engine"
    );
}

#[test]
fn run_unknown_runtime_when_none_are_defined_names_the_implicit_default() {
    let engine = engine();
    let dir = project("");

    let run = avocado(
        &engine,
        dir.path(),
        &["sdk", "run", "-r", "nope", "--", "true"],
    );

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(
        run.stderr.contains(
            "Runtime 'nope' not found in configuration. No runtimes are defined; \
             only the implicit 'default' runtime is available."
        ),
        "{}",
        run.text()
    );
}

#[test]
fn run_implicit_default_runtime_is_accepted_and_mounts_its_sysroot() {
    let engine = engine();
    let dir = project("");

    let run = avocado(
        &engine,
        dir.path(),
        &["sdk", "run", "-r", "default", "--", "pwd"],
    );

    assert_eq!(run.code, Some(0), "{}", run.text());
    let call = run_call_with(&engine, "'pwd'");
    let script = script_of(&call).unwrap();
    assert!(
        script.contains(&format!("cd /opt/_avocado/{TARGET}/runtimes/default\n")),
        "the command starts in the runtime sysroot"
    );
}

#[test]
fn run_extension_flag_starts_the_command_in_the_extension_sysroot() {
    let engine = engine();
    let dir = project("");

    let run = avocado(
        &engine,
        dir.path(),
        &["sdk", "run", "-e", "app", "--", "pwd"],
    );

    assert_eq!(run.code, Some(0), "{}", run.text());
    let call = run_call_with(&engine, "'pwd'");
    let script = script_of(&call).unwrap();
    assert!(
        script.contains(&format!("cd /opt/_avocado/{TARGET}/extensions/app\n")),
        "the command starts in the extension sysroot"
    );
    assert!(!script.contains("cd /opt/src\n"), "not the source dir");
}

#[test]
fn run_without_sysroot_flags_starts_in_the_source_dir() {
    let engine = engine();
    let dir = project("");

    let run = avocado(&engine, dir.path(), &["sdk", "run", "--", "pwd"]);

    assert_eq!(run.code, Some(0), "{}", run.text());
    let call = run_call_with(&engine, "'pwd'");
    assert!(script_of(&call).unwrap().contains("cd /opt/src\n"));
    assert!(
        run.stdout
            .contains("Using target: x86_64-unknown-linux-gnu"),
        "{}",
        run.text()
    );
    assert!(
        run.stdout.contains("SDK command completed successfully."),
        "{}",
        run.text()
    );
}

#[test]
fn run_name_is_announced_and_given_to_the_container() {
    let engine = engine();
    let dir = project("");

    let run = avocado(
        &engine,
        dir.path(),
        &["sdk", "run", "--name", "devbox", "--", "pwd"],
    );

    assert_eq!(run.code, Some(0), "{}", run.text());
    assert!(
        run.stdout.contains("Container name: devbox"),
        "{}",
        run.text()
    );
    let call = run_call_with(&engine, "'pwd'");
    let at = call
        .argv
        .iter()
        .position(|a| a == "--name")
        .expect("--name");
    assert_eq!(call.argv[at + 1], "devbox");
}

#[test]
fn run_detach_starts_a_background_container_and_prints_its_id() {
    let engine = engine();
    let dir = project("");

    let run = avocado(
        &engine,
        dir.path(),
        &["sdk", "run", "-d", "--", "sleep", "60"],
    );

    assert_eq!(run.code, Some(0), "{}", run.text());
    let call = run_call_with(&engine, "'sleep' '60'");
    assert!(
        has_flag(&call, "-d"),
        "detached run passes -d: {:?}",
        call.argv
    );
    assert!(
        run.stdout.contains(
            "Container started in detached mode with ID: \
             0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        ),
        "{}",
        run.text()
    );
}

#[test]
fn run_removes_the_container_on_exit_unless_rm_is_false() {
    let engine = engine();
    let dir = project("");
    let run = avocado(
        &engine,
        dir.path(),
        &["sdk", "run", "-d", "--", "echo", "kept-1"],
    );
    assert_eq!(run.code, Some(0), "{}", run.text());
    assert!(has_flag(&run_call_with(&engine, "'kept-1'"), "--rm"));

    let engine = FakeEngine::new();
    let run = avocado(
        &engine,
        dir.path(),
        &["sdk", "run", "-d", "--rm", "false", "--", "echo", "kept-2"],
    );
    assert_eq!(run.code, Some(0), "{}", run.text());
    assert!(
        !has_flag(&run_call_with(&engine, "'kept-2'"), "--rm"),
        "--rm false leaves the container in place"
    );
}

#[test]
fn run_env_flag_sources_the_sdk_environment_before_the_command() {
    let engine = engine();
    let dir = project("");

    let run = avocado(
        &engine,
        dir.path(),
        &["sdk", "run", "-E", "--", "gcc", "-v"],
    );

    assert_eq!(run.code, Some(0), "{}", run.text());
    let call = run_call_with(&engine, "'gcc' '-v'");
    assert!(
        script_of(&call)
            .unwrap()
            .ends_with("\n. avocado-env && 'gcc' '-v'"),
        "script tail: {}",
        &script_of(&call).unwrap()[script_of(&call).unwrap().len() - 80..]
    );
}

#[test]
fn run_without_env_flag_runs_the_bare_command() {
    let engine = engine();
    let dir = project("");

    let run = avocado(&engine, dir.path(), &["sdk", "run", "--", "gcc", "-v"]);

    assert_eq!(run.code, Some(0), "{}", run.text());
    let call = run_call_with(&engine, "'gcc' '-v'");
    let script = script_of(&call).unwrap();
    assert!(script.ends_with("\n'gcc' '-v'"), "script tail");
    assert!(!script.contains(". avocado-env"));
}

#[test]
fn run_interactive_opens_a_shell_and_keeps_stdin_open() {
    let engine = engine();
    let dir = project("");

    let run = avocado(&engine, dir.path(), &["sdk", "run", "-i"]);

    assert_eq!(run.code, Some(0), "{}", run.text());
    let call = run_call_with(&engine, "\nbash");
    assert!(has_flag(&call, "-i"), "interactive run passes -i");
    assert!(
        script_of(&call).unwrap().ends_with("\nbash"),
        "the shell is the whole command"
    );
}

#[test]
fn run_interactive_with_env_flag_sources_the_environment_into_the_shell() {
    let engine = engine();
    let dir = project("");

    let run = avocado(&engine, dir.path(), &["sdk", "run", "-i", "-E"]);

    assert_eq!(run.code, Some(0), "{}", run.text());
    let call = run_call_with(&engine, ". avocado-env && bash");
    assert!(script_of(&call)
        .unwrap()
        .ends_with("\n. avocado-env && bash"));
}

#[test]
fn run_failing_command_exits_nonzero_with_the_engine_stderr() {
    let engine = engine();
    script_engine(
        &engine,
        &[Reply::fail("exec", 3, "make: *** boom\n", "'break-it'")],
    );
    let dir = project("");

    let run = avocado(&engine, dir.path(), &["sdk", "run", "--", "break-it"]);

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(run.stderr.contains("make: *** boom"), "{}", run.text());
    assert!(run.stderr.contains("SDK command failed"), "{}", run.text());
    assert!(
        !run.stdout.contains("SDK command completed successfully."),
        "{}",
        run.text()
    );
}

#[test]
fn run_container_args_from_config_come_before_the_cli_ones() {
    let engine = engine();
    let dir = project("  container_args:\n    - --cap-add=NET_ADMIN\n");

    let run = avocado(
        &engine,
        dir.path(),
        &[
            "sdk",
            "run",
            "--container-arg=--cap-add=SYS_PTRACE",
            "--",
            "pwd",
        ],
    );

    assert_eq!(run.code, Some(0), "{}", run.text());
    let call = calls(&engine)
        .into_iter()
        .find(|c| has_flag(c, "--cap-add=SYS_PTRACE"))
        .expect("a call carries the CLI container arg");
    let config_arg = call
        .argv
        .iter()
        .position(|a| a == "--cap-add=NET_ADMIN")
        .expect("config container arg");
    let cli_arg = call
        .argv
        .iter()
        .position(|a| a == "--cap-add=SYS_PTRACE")
        .expect("cli container arg");
    let image = call.argv.iter().position(|a| a == "img:1").expect("image");
    assert!(config_arg < cli_arg, "config args first, then the CLI's");
    assert!(cli_arg < image, "container args precede the image");
}

#[test]
fn run_dnf_arg_reaches_the_container_environment() {
    let engine = engine();
    let dir = project("");

    let run = avocado(
        &engine,
        dir.path(),
        &["sdk", "run", "--dnf-arg=--nogpgcheck", "--", "pwd"],
    );

    assert_eq!(run.code, Some(0), "{}", run.text());
    let call = run_call_with(&engine, "'pwd'");
    assert!(
        call.argv.iter().any(|a| a.contains("--nogpgcheck")),
        "dnf arg is passed in: {:?}",
        call.argv
            .iter()
            .map(|a| a.chars().take(100).collect::<String>())
            .collect::<Vec<_>>()
    );
}

#[test]
fn run_with_an_unsupported_target_fails_before_the_engine() {
    let engine = engine();
    let dir = project("supported_targets:\n  - x86_64-unknown-linux-gnu\n");

    let run = avocado(
        &engine,
        dir.path(),
        &["sdk", "run", "-t", "riscv64-unknown-linux-gnu", "--", "pwd"],
    );

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(
        run.stderr.contains("riscv64-unknown-linux-gnu"),
        "{}",
        run.text()
    );
    assert!(calls(&engine).is_empty());
}

#[test]
fn run_without_an_sdk_image_names_the_missing_keys() {
    let engine = engine();
    let dir = tempfile::tempdir().unwrap();
    write_imageless_config(dir.path());

    let run = avocado(&engine, dir.path(), &["sdk", "run", "--", "pwd"]);

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(
        run.stderr.contains(&format!(
            "No container image specified in config under 'sdk.image' or 'sdk.{TARGET}.image'"
        )),
        "{}",
        run.text()
    );
}

#[test]
fn run_detached_with_named_feeds_warns_they_are_not_available() {
    let engine = engine();
    let dir = project("");
    let yaml = std::fs::read_to_string(dir.path().join("avocado.yaml")).unwrap();
    std::fs::write(
        dir.path().join("avocado.yaml"),
        format!("{yaml}repos:\n  extra:\n    url: http://127.0.0.1:9/extra\n"),
    )
    .unwrap();

    let run = avocado(&engine, dir.path(), &["sdk", "run", "-d", "--", "pwd"]);

    assert_eq!(run.code, Some(0), "{}", run.text());
    assert!(
        run.stdout.contains(
            "Named feeds (repos: / distro.feeds) are not available in a detached or --runs-on 'sdk run'."
        ) || run.stderr.contains(
            "Named feeds (repos: / distro.feeds) are not available in a detached or --runs-on 'sdk run'."
        ),
        "{}",
        run.text()
    );
}

fn signing_runtime(checksum: &str) -> String {
    let checksum_line = if checksum.is_empty() {
        String::new()
    } else {
        format!("      checksum_algorithm: {checksum}\n")
    };
    format!(
        "runtimes:
  default:
    target: {TARGET}
    signing:
      key: k1
{checksum_line}"
    )
}

fn create_signing_key(engine: &FakeEngine, dir: &Path) {
    let run = avocado(engine, dir, &["signing-keys", "create", "k1"]);
    assert_eq!(run.code, Some(0), "key creation: {}", run.text());
}

#[test]
fn run_with_a_signing_runtime_gives_the_container_the_key_name_and_checksum() {
    let engine = engine();
    let dir = project(&signing_runtime(""));
    create_signing_key(&engine, dir.path());

    let run = avocado(
        &engine,
        dir.path(),
        &["sdk", "run", "-v", "-r", "default", "-i"],
    );

    assert_eq!(run.code, Some(0), "{}", run.text());
    assert!(
        run.stdout
            .contains("Starting signing service with key 'k1' using sha256 checksums"),
        "{}",
        run.text()
    );
    let signed: Vec<Call> = calls(&engine)
        .into_iter()
        .filter(|c| has_flag(c, "AVOCADO_SIGNING_KEY_NAME=k1"))
        .collect();
    assert_eq!(signed.len(), 1, "one container call carries the key name");
    assert!(
        has_flag(&signed[0], "AVOCADO_SIGNING_CHECKSUM=sha256"),
        "default checksum is sha256: {:?}",
        signed[0].argv
    );
    assert!(
        signed[0]
            .argv
            .iter()
            .any(|a| a.ends_with(":/run/avocado:rw")),
        "the signing socket directory is mounted: {:?}",
        signed[0].argv
    );
    assert!(
        signed[0]
            .argv
            .iter()
            .any(|a| a.ends_with(":/usr/local/bin/avocado-sign-request:ro")),
        "the signing request helper is mounted read-only: {:?}",
        signed[0].argv
    );
}

#[test]
fn run_with_a_configured_checksum_algorithm_passes_it_to_the_container() {
    let engine = engine();
    let dir = project(&signing_runtime("sha512"));
    create_signing_key(&engine, dir.path());

    let run = avocado(&engine, dir.path(), &["sdk", "run", "-r", "default", "-i"]);

    assert_eq!(run.code, Some(0), "{}", run.text());
    assert!(
        calls(&engine)
            .iter()
            .any(|c| has_flag(c, "AVOCADO_SIGNING_CHECKSUM=sha512")),
        "the configured checksum reaches the container"
    );
}

#[test]
fn run_with_a_signing_key_that_is_not_in_the_registry_aborts_instead_of_running_unsigned() {
    let engine = engine();
    let dir = project(&signing_runtime(""));

    let run = avocado(&engine, dir.path(), &["sdk", "run", "-r", "default", "-i"]);

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(
        run.stderr.contains(
            "Signing key 'k1' is configured for runtime 'default' but could not be resolved; run `avocado signing-keys list` to view available keys"
        ),
        "{}",
        run.text()
    );
    assert!(
        !calls(&engine)
            .iter()
            .any(|c| c.argv.iter().any(|a| a.contains("'bash'") || a == "bash")),
        "no container ran for an unresolvable key"
    );
}

#[test]
fn run_verbose_says_when_the_runtime_has_no_signing_key() {
    let engine = engine();
    let dir = project(RUNTIMES);

    let run = avocado(
        &engine,
        dir.path(),
        &["sdk", "run", "-v", "-r", "prod", "-i"],
    );

    assert_eq!(run.code, Some(0), "{}", run.text());
    assert!(
        run.stdout.contains(
            "No signing key configured for runtime. Signing service will not be started."
        ),
        "{}",
        run.text()
    );
    let call = run_call_with(&engine, "\nbash");
    assert!(
        script_of(&call)
            .unwrap()
            .contains(&format!("cd /opt/_avocado/{TARGET}/runtimes/prod\n")),
        "a defined runtime is accepted and its sysroot used"
    );
}

#[test]
fn run_config_container_args_alone_reach_the_engine() {
    let engine = engine();
    let dir = project("  container_args:\n    - --cap-add=NET_ADMIN\n");

    let run = avocado(&engine, dir.path(), &["sdk", "run", "--", "pwd"]);

    assert_eq!(run.code, Some(0), "{}", run.text());
    let start = calls(&engine)
        .into_iter()
        .find(|c| has_flag(c, "--cap-add=NET_ADMIN"))
        .expect("the configured container arg reaches the engine");
    let at = start
        .argv
        .iter()
        .position(|a| a == "--cap-add=NET_ADMIN")
        .unwrap();
    let image = start.argv.iter().position(|a| a == "img:1").unwrap();
    assert!(at < image, "container args precede the image");
}

#[test]
fn run_target_block_feed_settings_replace_the_base_sdk_feed() {
    let engine = engine();
    let dir = project(&format!(
        "  {TARGET}:\n    repo_release: 9.9.9/edge\n    repo_url: http://feed.example/repo\n"
    ));

    let out = engine
        .command(
            env!("CARGO_BIN_EXE_avocado"),
            &["--offline", "sdk", "run", "--", "pwd"],
        )
        .env_remove("AVOCADO_REPO_URL")
        .current_dir(dir.path())
        .output()
        .expect("run avocado");

    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let session = calls(&engine)
        .into_iter()
        .find(|c| has_flag(c, "AVOCADO_SDK_REPO_RELEASE=9.9.9/edge"))
        .expect("the target block's release is the container's");
    assert!(
        has_flag(&session, "AVOCADO_SDK_REPO_URL=http://feed.example/repo"),
        "the target block's url is the container's: {:?}",
        session.argv
    );
}

// ---------------------------------------------------------------------------
// sdk package
// ---------------------------------------------------------------------------

/// A project with section `a` packaged; `extra` adds package keys (8 spaces).
fn pkg_project(extra: &str) -> tempfile::TempDir {
    project(&format!(
        "  compile:
    a:
      compile: a.sh
      package:
        install: inst.sh
        version: 1.0.0
{extra}"
    ))
}

const ARCH_RPM: &str = "a-1.0.0-1.x86_64.rpm";

/// The rpm build script of the package run, and its spec text.
fn package_script(engine: &FakeEngine) -> String {
    let found = scripts_with(engine, "rpmbuild");
    assert_eq!(found.len(), 1, "one rpm build step");
    found.into_iter().next().unwrap()
}

fn spec_of(script: &str) -> String {
    let start =
        script.find("<< 'SPEC_EOF'\n").expect("spec heredoc opens") + "<< 'SPEC_EOF'\n".len();
    let end = script[start..]
        .find("\nSPEC_EOF\n")
        .expect("spec heredoc closes");
    script[start..start + end].to_string()
}

fn package_ok(engine: &FakeEngine, dir: &Path, extra_args: &[&str]) -> Run {
    let mut args = vec!["--no-stamps", "sdk", "package", "a"];
    args.extend_from_slice(extra_args);
    avocado(engine, dir, &args)
}

#[test]
fn package_copies_the_rpm_out_of_the_volume_into_the_out_dir() {
    let engine = engine();
    script_engine(&engine, &[Reply::ok("create", "tmpbox\n", "")]);
    let dir = pkg_project("");

    let run = package_ok(&engine, dir.path(), &["--out", "rpms"]);

    assert_eq!(run.code, Some(0), "{}", run.text());
    assert!(
        run.stdout
            .contains(&format!("Successfully created RPM: rpms/{ARCH_RPM}")),
        "{}",
        run.text()
    );
    assert!(dir.path().join("rpms").is_dir(), "the out dir is created");

    let all = calls(&engine);
    let create = all
        .iter()
        .find(|c| c.argv.first().map(String::as_str) == Some("create"))
        .expect("temporary container created");
    assert_eq!(create.argv[1], "-v");
    assert!(
        create.argv[2].starts_with("avo-") && create.argv[2].ends_with(":/opt/_avocado:ro"),
        "volume mounted read-only: {:?}",
        create.argv
    );
    assert_eq!(&create.argv[3..], ["alpine:latest", "true"]);

    let cp = all
        .iter()
        .find(|c| c.argv.first().map(String::as_str) == Some("cp"))
        .expect("rpm copied");
    assert_eq!(
        cp.argv[1],
        format!("tmpbox:/opt/_avocado/{TARGET}/output/packages/{ARCH_RPM}")
    );
    assert!(
        cp.argv[2].ends_with(&format!("/rpms/{ARCH_RPM}")) && cp.argv[2].starts_with('/'),
        "destination is the absolute out dir: {}",
        cp.argv[2]
    );
    let cp_at = all.iter().position(|c| std::ptr::eq(c, cp)).unwrap();
    let removed = all[cp_at + 1..]
        .iter()
        .any(|c| c.argv == ["rm", "-f", "tmpbox"]);
    assert!(removed, "the temporary container is removed after the copy");
}

#[test]
fn package_absolute_out_dir_is_used_as_given() {
    let engine = engine();
    script_engine(&engine, &[Reply::ok("create", "tmpbox\n", "")]);
    let dir = pkg_project("");
    let out = tempfile::tempdir().unwrap();
    let out_arg = out.path().join("nested/rpms");

    let run = package_ok(&engine, dir.path(), &["--out", out_arg.to_str().unwrap()]);

    assert_eq!(run.code, Some(0), "{}", run.text());
    assert!(out_arg.is_dir(), "the nested out dir is created");
    let all = calls(&engine);
    let cp = all
        .iter()
        .find(|c| c.argv.first().map(String::as_str) == Some("cp"))
        .expect("rpm copied");
    assert_eq!(cp.argv[2], out_arg.join(ARCH_RPM).to_str().unwrap());
    assert!(
        run.stdout.contains(&format!(
            "Successfully created RPM: {}",
            out_arg.join(ARCH_RPM).display()
        )),
        "{}",
        run.text()
    );
}

#[test]
fn package_without_out_dir_reports_the_rpm_name_and_copies_nothing() {
    let engine = engine();
    let dir = pkg_project("");

    let run = package_ok(&engine, dir.path(), &[]);

    assert_eq!(run.code, Some(0), "{}", run.text());
    assert!(
        run.stdout
            .contains(&format!("Successfully created RPM: {ARCH_RPM}")),
        "{}",
        run.text()
    );
    assert!(
        !calls(&engine)
            .iter()
            .any(|c| matches!(c.argv.first().map(String::as_str), Some("cp" | "create"))),
        "no copy without --out"
    );
}

#[test]
fn package_verbose_narrates_each_step() {
    let engine = engine();
    script_engine(&engine, &[Reply::ok("create", "tmpbox\n", "")]);
    let dir = pkg_project("");

    let run = package_ok(&engine, dir.path(), &["-v", "--out", "rpms"]);

    assert_eq!(run.code, Some(0), "{}", run.text());
    for line in [
        "Packaging section 'a' as a-1.0.0-1.x86_64.rpm",
        "Creating RPM package(s) in container...",
        "Copying RPM to host: rpms/a-1.0.0-1.x86_64.rpm",
    ] {
        assert!(
            run.stdout.contains(line),
            "missing {line:?}: {}",
            run.text()
        );
    }
    assert!(
        run.stdout.contains("docker cp tmpbox:/opt/_avocado/"),
        "{}",
        run.text()
    );
}

#[test]
fn package_defaults_fill_the_spec_and_the_script_stages_then_builds() {
    let engine = engine();
    let dir = pkg_project("");

    let run = package_ok(&engine, dir.path(), &[]);

    assert_eq!(run.code, Some(0), "{}", run.text());
    let script = package_script(&engine);
    let spec = spec_of(&script);
    assert_eq!(
        spec,
        "%define _buildhost reproducible
AutoReqProv: no

Name: a
Version: 1.0.0
Release: 1
Summary: A compiled SDK package
License: Unspecified
Vendor: Unspecified



%description
Compiled SDK package for a



%install
mkdir -p %{buildroot}
cp -a %{staging_dir}/. %{buildroot}/

%files
%defattr(-,root,root,-)
/*

%clean
%changelog",
        "spec text"
    );
    assert!(script.contains("STAGING=\"$AVOCADO_SDK_PREFIX/staging/a\""));
    assert!(script.contains("BUILD_DIR=\"$AVOCADO_SDK_PREFIX/build/a\""));
    assert!(script.contains("if [ ! -f 'inst.sh' ]; then"));
    assert!(script.contains("\nbash 'inst.sh'\n"));
    assert!(script.contains(
        "rpmbuild --define \"_topdir $TMPDIR\" --define \"staging_dir $STAGING\" \
         --define \"_arch x86_64\" --target x86_64 -bb \"$TMPDIR/SPECS/package.spec\""
    ));
}

#[test]
fn package_metadata_from_config_lands_in_the_spec_and_the_rpm_name() {
    let engine = engine();
    let dir = pkg_project(
        "        name: widget
        release: '3'
        license: MIT
        summary: A widget
        description: Widget for tests
        vendor: Acme
        url: https://example.test/widget
        arch: riscv64
        epoch: 2
        requires: ['libfoo >= 1.0', 'libbar']
        provides: ['widget-api = 1.0', 'virt%{x}']
        files: ['/usr/bin/widget', '/usr/share/widget/*']
        post_install: |
          echo installed 100%
          ldconfig
        pre_uninstall: echo bye
",
    );

    let run = package_ok(&engine, dir.path(), &[]);

    assert_eq!(run.code, Some(0), "{}", run.text());
    assert!(
        run.stdout
            .contains("Successfully created RPM: widget-1.0.0-3.riscv64.rpm"),
        "{}",
        run.text()
    );
    let script = package_script(&engine);
    let spec = spec_of(&script);
    for line in [
        "Name: widget\nEpoch: 2\nVersion: 1.0.0\nRelease: 3\nSummary: A widget\nLicense: MIT\nVendor: Acme\nURL: https://example.test/widget\nRequires: libfoo >= 1.0\nRequires: libbar\nProvides: widget-api = 1.0\nProvides: virt%%{x}\n",
        "%description\nWidget for tests\n",
        "%files\n%defattr(-,root,root,-)\n/usr/bin/widget\n/usr/share/widget/*",
        "\n\n%post\necho installed 100%%\nldconfig\n",
        "\n\n%preun\necho bye",
    ] {
        assert!(spec.contains(line), "spec lacks {line:?}:\n{spec}");
    }
    assert!(
        !spec.contains("%pre\n") && !spec.contains("%postun"),
        "scriptlets that are not configured are not emitted:\n{spec}"
    );
    assert!(
        script.contains("--define \"_arch riscv64\" --target riscv64 -bb"),
        "the configured arch is the rpmbuild target"
    );
}

#[test]
fn package_install_script_name_with_a_quote_is_escaped_for_the_shell() {
    let engine = engine();
    let dir = project(
        "  compile:
    a:
      compile: a.sh
      package:
        install: \"it's.sh\"
        version: 1.0.0
",
    );

    let run = package_ok(&engine, dir.path(), &[]);

    assert_eq!(run.code, Some(0), "{}", run.text());
    let script = package_script(&engine);
    assert!(
        script.contains("\nbash 'it'\\''s.sh'\n"),
        "the install path is single-quote escaped"
    );
}

#[test]
fn package_split_adds_a_subpackage_section_and_rpm_per_entry() {
    let engine = engine();
    script_engine(&engine, &[Reply::ok("create", "tmpbox\n", "")]);
    let dir = pkg_project(
        "        split:
          dev:
            files: ['/usr/include/*']
            requires: ['a = 1.0.0']
            summary: Headers
          doc:
            files: ['/usr/share/doc/*']
",
    );

    let run = package_ok(&engine, dir.path(), &["--out", "rpms"]);

    assert_eq!(run.code, Some(0), "{}", run.text());
    for rpm in [
        "a-1.0.0-1.x86_64.rpm",
        "a-dev-1.0.0-1.x86_64.rpm",
        "a-doc-1.0.0-1.x86_64.rpm",
    ] {
        assert!(
            run.stdout
                .contains(&format!("Successfully created RPM: rpms/{rpm}")),
            "missing {rpm}: {}",
            run.text()
        );
    }
    let cps = calls(&engine)
        .iter()
        .filter(|c| c.argv.first().map(String::as_str) == Some("cp"))
        .count();
    assert_eq!(cps, 3, "every rpm is copied out");
    let spec = spec_of(&package_script(&engine));
    assert!(
        spec.contains(
            "%package -n a-dev
Summary: Headers
Requires: a = 1.0.0

%description -n a-dev
Sub-package a-dev

%files -n a-dev
%defattr(-,root,root,-)
/usr/include/*
"
        ),
        "dev sub-package:\n{spec}"
    );
    assert!(
        spec.contains(
            "%package -n a-doc
Summary: a-doc package
"
        ) && spec.contains("%files -n a-doc\n%defattr(-,root,root,-)\n/usr/share/doc/*\n"),
        "doc sub-package gets default summary:\n{spec}"
    );
    assert!(
        spec.find("%package -n a-dev").unwrap() < spec.find("%package -n a-doc").unwrap(),
        "sub-packages are emitted sorted by name"
    );
    assert!(
        spec.contains("%files\n%defattr(-,root,root,-)\n/*"),
        "the main package takes what the splits leave"
    );
}

#[test]
fn package_prerelease_version_is_written_in_rpm_form() {
    let engine = engine();
    let dir = project(
        "  compile:
    a:
      compile: a.sh
      package:
        install: inst.sh
        version: 1.0.0-rc.1
",
    );

    let run = package_ok(&engine, dir.path(), &[]);

    assert_eq!(run.code, Some(0), "{}", run.text());
    assert!(
        run.stdout
            .contains("Successfully created RPM: a-1.0.0~rc.1-1.x86_64.rpm"),
        "{}",
        run.text()
    );
    assert!(spec_of(&package_script(&engine)).contains("Version: 1.0.0~rc.1\n"));
}

#[test]
fn package_version_with_a_hyphen_inside_an_identifier_is_refused() {
    let engine = engine();
    let dir = project(
        "  compile:
    a:
      compile: a.sh
      package:
        install: inst.sh
        version: 1.0.0-rc-1
",
    );

    let run = package_ok(&engine, dir.path(), &[]);

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(
        run.stderr.contains("Section 'a' cannot be packaged"),
        "{}",
        run.text()
    );
    assert!(scripts_with(&engine, "rpmbuild").is_empty());
}

#[test]
fn package_version_that_is_not_semver_names_the_section_and_value() {
    let engine = engine();
    let dir = project(
        "  compile:
    a:
      compile: a.sh
      package:
        install: inst.sh
        version: '1.0'
",
    );

    let run = package_ok(&engine, dir.path(), &[]);

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(
        run.stderr
            .contains("Section 'a' has invalid version '1.0'. Must be semver (e.g. '1.0.0')"),
        "{}",
        run.text()
    );
}

#[test]
fn package_arch_follows_the_target_triple() {
    for (target, arch) in [
        ("aarch64-unknown-linux-gnu", "aarch64"),
        ("armv7-unknown-linux-gnueabihf", "armv7hl"),
        ("riscv64-unknown-linux-gnu", "riscv64"),
        ("i686-unknown-linux-gnu", "i686"),
        ("qemux86-64", "qemux86_64"),
    ] {
        let engine = engine();
        let dir = pkg_project("");

        let run = package_ok(&engine, dir.path(), &["-t", target]);

        assert_eq!(run.code, Some(0), "{target}: {}", run.text());
        assert!(
            run.stdout
                .contains(&format!("Successfully created RPM: a-1.0.0-1.{arch}.rpm")),
            "{target}: {}",
            run.text()
        );
    }
}

#[test]
fn package_unknown_section_lists_the_available_ones() {
    let engine = engine();
    let dir = pkg_project("");

    let run = avocado(
        &engine,
        dir.path(),
        &["--no-stamps", "sdk", "package", "zz"],
    );

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(
        run.stderr
            .contains("Compile section 'zz' not found. Available sections: a"),
        "{}",
        run.text()
    );
}

#[test]
fn package_section_without_a_package_block_says_what_to_add() {
    let engine = engine();
    let dir = project(TWO_SECTIONS);

    let run = avocado(
        &engine,
        dir.path(),
        &["--no-stamps", "sdk", "package", "alpha"],
    );

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(
        run.stderr.contains(
            "Compile section 'alpha' has no 'package' block. Add a 'package' block with at least 'install' and 'version'."
        ),
        "{}",
        run.text()
    );
}

#[test]
fn package_without_any_compile_block_is_an_error() {
    let engine = engine();
    let dir = project("");

    let run = avocado(&engine, dir.path(), &["--no-stamps", "sdk", "package", "a"]);

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(
        run.stderr
            .contains("No 'sdk.compile' section in configuration"),
        "{}",
        run.text()
    );
}

#[test]
fn package_without_the_sdk_install_stamp_stops_before_building() {
    let engine = engine();
    let dir = pkg_project("");

    let run = avocado(&engine, dir.path(), &["sdk", "package", "a"]);

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(
        run.stderr
            .contains("Cannot run SDK package - dependencies not satisfied"),
        "{}",
        run.text()
    );
    assert!(scripts_with(&engine, "rpmbuild").is_empty());
}

#[test]
fn package_with_the_sdk_install_stamp_builds() {
    let engine = engine();
    script_engine(&engine, &[sdk_install_stamp_reply()]);
    let dir = pkg_project("");

    let run = avocado(&engine, dir.path(), &["sdk", "package", "a"]);

    assert_eq!(run.code, Some(0), "{}", run.text());
    assert_eq!(scripts_with(&engine, "rpmbuild").len(), 1);
}

#[test]
fn package_with_a_missing_config_fails_naming_the_path() {
    let engine = engine();
    let dir = tempfile::tempdir().unwrap();

    let run = avocado(&engine, dir.path(), &["--no-stamps", "sdk", "package", "a"]);

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(
        run.stderr
            .contains("Failed to load config from avocado.yaml"),
        "{}",
        run.text()
    );
}

#[test]
fn package_without_an_sdk_image_fails_when_stamps_are_checked() {
    let engine = engine();
    let dir = tempfile::tempdir().unwrap();
    write_imageless_config(dir.path());

    let run = avocado(&engine, dir.path(), &["sdk", "package", "a"]);

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(
        run.stderr
            .contains("No SDK container image specified in configuration"),
        "{}",
        run.text()
    );
}

#[test]
fn package_rejects_control_characters_and_empties_in_dependency_lists() {
    for (extra, message) in [
        (
            "        requires: [\"libfoo\\nRequires: evil\"]\n",
            "Section 'a': requires entry \"libfoo\\nRequires: evil\" contains a newline or control character",
        ),
        (
            "        provides: [\"x\\ny\"]\n",
            "Section 'a': provides entry \"x\\ny\" contains a newline or control character",
        ),
        (
            "        provides: ['  ']\n",
            "Section 'a': provides entry is empty; remove it or name a capability",
        ),
        (
            "        split:\n          dev:\n            files: ['/x']\n            requires: [\"q\\nr\"]\n",
            "Section 'a': sub-package 'dev' requires entry \"q\\nr\" contains a newline or control character",
        ),
    ] {
        let engine = engine();
        let dir = pkg_project(extra);

        let run = package_ok(&engine, dir.path(), &[]);

        assert_eq!(run.code, Some(1), "{extra}: {}", run.text());
        assert!(run.stderr.contains(message), "{extra}: {}", run.text());
        assert!(
            scripts_with(&engine, "rpmbuild").is_empty(),
            "nothing is built for {extra}"
        );
    }
}

#[test]
fn package_rejects_scriptlets_that_could_break_out_of_the_spec() {
    for (extra, message) in [
        (
            "        post_install: |\n          echo hi\n          SPEC_EOF\n",
            "Section 'a': %post scriptlet contains a NUL byte or a line equal to the spec terminator SPEC_EOF",
        ),
        (
            "        pre_install: |\n          echo hi\n          %files\n",
            "Section 'a': %pre scriptlet line \"%files\" starts with '%', which rpm reads as a spec section",
        ),
    ] {
        let engine = engine();
        let dir = pkg_project(extra);

        let run = package_ok(&engine, dir.path(), &[]);

        assert_eq!(run.code, Some(1), "{extra}: {}", run.text());
        assert!(run.stderr.contains(message), "{extra}: {}", run.text());
        assert!(scripts_with(&engine, "rpmbuild").is_empty());
    }
}

#[test]
fn package_build_failure_exits_nonzero_and_copies_nothing() {
    let engine = engine();
    script_engine(
        &engine,
        &[Reply::fail("exec", 4, "rpmbuild: boom\n", "rpmbuild")],
    );
    let dir = pkg_project("");

    let run = package_ok(&engine, dir.path(), &["--out", "rpms"]);

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(run.stderr.contains("rpmbuild: boom"), "{}", run.text());
    assert!(
        run.stderr
            .contains("Failed to create RPM package(s) in container"),
        "{}",
        run.text()
    );
    assert!(
        !run.stdout.contains("Successfully created RPM"),
        "{}",
        run.text()
    );
    assert!(!calls(&engine)
        .iter()
        .any(|c| c.argv.first().map(String::as_str) == Some("cp")));
}

#[test]
fn package_copy_failure_reports_docker_cp_stderr_and_still_removes_the_temp_container() {
    let engine = engine();
    script_engine(
        &engine,
        &[
            Reply::ok("create", "tmpbox\n", ""),
            Reply::fail("cp", 1, "no such file in volume\n", ""),
        ],
    );
    let dir = pkg_project("");

    let run = package_ok(&engine, dir.path(), &["--out", "rpms"]);

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(
        run.stderr
            .contains("docker cp failed: no such file in volume"),
        "{}",
        run.text()
    );
    assert!(
        calls(&engine)
            .iter()
            .any(|c| c.argv == ["rm", "-f", "tmpbox"]),
        "the temporary container is cleaned up after a failed copy"
    );
}

#[test]
fn package_temp_container_failure_is_reported() {
    let engine = engine();
    script_engine(
        &engine,
        &[Reply::fail("create", 1, "pull access denied\n", "")],
    );
    let dir = pkg_project("");

    let run = package_ok(&engine, dir.path(), &["--out", "rpms"]);

    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(
        run.stderr
            .contains("Failed to create temporary container: pull access denied"),
        "{}",
        run.text()
    );
}

// ---------------------------------------------------------------------------
// sdk compile under `ext build`: the section skip
// ---------------------------------------------------------------------------

mod skip {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    /// What a container run prints: a kernel package for the kernel choice and
    /// `NAME VERSION` rows for the installed-package queries.
    const OK_OUT: &str = "kernel-6.12\navocado-sdk-toolchain 1.0-r0.x86_64\napp-pkg 1.0-r0.x86_64\navocado-runtime 1-r0.x86_64\n";

    fn config(package_files: bool) -> String {
        let files = if package_files {
            "    package_files: [src]\n"
        } else {
            ""
        };
        format!(
            "default_target: {TARGET}
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: img:1
  packages:
    avocado-sdk-toolchain: '*'
  compile:
    alpha:
      compile: alpha.sh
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
{files}    packages:
      app-pkg: '*'
      tool:
        compile: alpha
        install: inst.sh
"
        )
    }

    /// The stamp files the recorded calls wrote, as path under `.stamps/` to
    /// its JSON on one line.
    fn harvest(calls: &[Call], into: &mut BTreeMap<String, String>) {
        let arch = std::env::consts::ARCH;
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
                    let json = body.take().unwrap().replace(
                        "__AVOCADO_CONTENT_HASH__",
                        &format!("sha256:{}", "0".repeat(64)),
                    );
                    if let Some(p) = &path {
                        into.insert(
                            p.replace("$SDK_ARCH", arch),
                            json.replace("$SDK_ARCH", arch),
                        );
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

    struct Pass {
        run: Run,
        calls: Vec<Call>,
    }

    impl Pass {
        fn compile_ran(&self) -> bool {
            self.calls
                .iter()
                .filter_map(script_of)
                .any(|s| s.contains("bash 'alpha.sh'"))
        }
    }

    /// One `avocado --offline <args>` against a fresh fake engine, with
    /// `stamps` (and the build directories in `outputs`) reported as present
    /// on the volume.
    fn pass(
        project: &Path,
        args: &[&str],
        stamps: &BTreeMap<String, String>,
        outputs: &str,
    ) -> Pass {
        let engine = FakeEngine::new();
        let dir = engine.state_dir();
        let mut reader: String = stamps.iter().map(|(p, j)| format!("{p}:::{j}\n")).collect();
        reader += &format!(
            "__outputs__:::{outputs}\nsysroot:app:::yes\next_sysroot_tree:::/opt/_avocado/x\n"
        );
        std::fs::write(dir.join("read.out"), reader).unwrap();
        std::fs::write(dir.join("run.out"), OK_OUT).unwrap();
        let mut rules = String::new();
        rules += "exec\t0\tread.out\t-\t.stamp:::\nrun\t0\tread.out\t-\t.stamp:::\n";
        rules += "run\t0\trun.out\n";
        std::fs::write(dir.join("rules"), rules).unwrap();
        let run = avocado(&engine, project, args);
        Pass {
            run,
            calls: calls(&engine),
        }
    }

    /// A project whose install and extension build have run to completion:
    /// the stamps they wrote, and the directory they ran in (the stamps hash
    /// the project path, so later runs must use the same one).
    struct Built {
        dir: tempfile::TempDir,
        stamps: BTreeMap<String, String>,
    }

    fn built(package_files: bool) -> Built {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("avocado.yaml"), config(package_files)).unwrap();
        std::fs::write(dir.path().join("alpha.sh"), "make\n").unwrap();
        std::fs::write(dir.path().join("inst.sh"), "make install\n").unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(dir.path().join("src/main.c"), "int main(void){return 0;}\n").unwrap();

        let mut stamps = BTreeMap::new();
        let install = pass(dir.path(), &["install"], &stamps, "");
        assert_eq!(install.run.code, Some(0), "{}", install.run.text());
        harvest(&install.calls, &mut stamps);
        // Each pass writes the stamps the next one needs.
        for _ in 0..6 {
            let p = pass(dir.path(), &["ext", "build", "app"], &stamps, "");
            harvest(&p.calls, &mut stamps);
            if p.run.code == Some(0) {
                return Built { dir, stamps };
            }
        }
        panic!("ext build never completed: stamps {:?}", stamps.keys());
    }

    impl Built {
        fn path(&self) -> PathBuf {
            self.dir.path().to_path_buf()
        }

        /// The stamps a later `ext build` starts from: everything but the
        /// extension's own build and image, so the build reaches the section.
        fn stamps_for_rebuild(&self) -> BTreeMap<String, String> {
            let mut s = self.stamps.clone();
            s.retain(|p, _| p != "ext/app/build.stamp" && p != "ext/app/image.stamp");
            s
        }
    }

    fn compile_stamp_key() -> String {
        format!("sdk/{}/compile/alpha.stamp", std::env::consts::ARCH)
    }

    #[test]
    fn a_built_section_writes_its_stamp_and_is_skipped_until_its_inputs_change() {
        let b = built(true);
        assert!(
            b.stamps.contains_key(&compile_stamp_key()),
            "the build wrote the section stamp; got {:?}",
            b.stamps.keys().collect::<Vec<_>>()
        );

        // Nothing changed and the build directory is there: skipped.
        let again = pass(
            &b.path(),
            &["ext", "build", "app"],
            &b.stamps_for_rebuild(),
            "alpha",
        );
        assert_eq!(again.run.code, Some(0), "{}", again.run.text());
        assert!(
            again
                .run
                .stdout
                .contains("Compile section 'alpha' is up to date."),
            "{}",
            again.run.text()
        );
        assert!(
            !again.compile_ran(),
            "an up-to-date section does not compile"
        );

        // The build directory is gone from the volume: it must compile again.
        let no_dir = pass(
            &b.path(),
            &["ext", "build", "app"],
            &b.stamps_for_rebuild(),
            "",
        );
        assert_eq!(no_dir.run.code, Some(0), "{}", no_dir.run.text());
        assert!(
            no_dir.compile_ran(),
            "no build dir, so the section compiles"
        );
        assert!(!no_dir.run.stdout.contains("is up to date"));

        // A source file the extension declares changed: compiles again.
        std::fs::write(b.path().join("src/main.c"), "int main(void){return 1;}\n").unwrap();
        let changed = pass(
            &b.path(),
            &["ext", "build", "app"],
            &b.stamps_for_rebuild(),
            "alpha",
        );
        assert_eq!(changed.run.code, Some(0), "{}", changed.run.text());
        assert!(
            changed.compile_ran(),
            "a changed source re-runs the section: {}",
            changed.run.text()
        );
        assert!(!changed.run.stdout.contains("is up to date"));
        let mut rewritten = BTreeMap::new();
        harvest(&changed.calls, &mut rewritten);
        assert_ne!(
            rewritten.get(&compile_stamp_key()),
            b.stamps.get(&compile_stamp_key()),
            "the re-run records a stamp for the new inputs"
        );
    }

    #[test]
    fn a_section_whose_extension_declares_no_package_files_always_runs_and_says_why() {
        let b = built(false);
        assert!(
            !b.stamps.contains_key(&compile_stamp_key()),
            "without declared sources no section stamp is written"
        );

        let again = pass(
            &b.path(),
            &["ext", "build", "app", "-v"],
            &b.stamps_for_rebuild(),
            "alpha",
        );

        assert_eq!(again.run.code, Some(0), "{}", again.run.text());
        assert!(again.compile_ran(), "{}", again.run.text());
        assert!(
            again.run.stdout.contains(
                "Compile section 'alpha' runs on every build. Add package_files to extension 'app' to skip the section when its sources do not change."
            ),
            "{}",
            again.run.text()
        );
    }

    #[test]
    fn a_container_arg_that_passes_host_state_turns_the_skip_off() {
        let b = built(true);

        let again = pass(
            &b.path(),
            &[
                "ext",
                "build",
                "app",
                "--container-arg=-v /srv/cache:/cache",
            ],
            &b.stamps_for_rebuild(),
            "alpha",
        );

        assert_eq!(again.run.code, Some(0), "{}", again.run.text());
        assert!(
            again.compile_ran(),
            "a host mount the hash cannot see forces a compile: {}",
            again.run.text()
        );
        let mut written = BTreeMap::new();
        harvest(&again.calls, &mut written);
        assert!(
            !written.contains_key(&compile_stamp_key()),
            "a run that cannot be skipped later records no stamp"
        );
    }

    #[test]
    fn container_args_the_hash_describes_keep_the_skip_possible() {
        let b = built(true);
        // Recorded with the same args, so the skip can be proven current.
        let args = [
            "ext",
            "build",
            "app",
            "--container-arg=--privileged",
            "--container-arg=-e CFLAGS=-O2",
        ];
        let mut stamps = b.stamps_for_rebuild();
        let first = pass(&b.path(), &args, &stamps, "");
        assert_eq!(first.run.code, Some(0), "{}", first.run.text());
        assert!(first.compile_ran());
        harvest(&first.calls, &mut stamps);
        stamps.retain(|p, _| p != "ext/app/build.stamp" && p != "ext/app/image.stamp");

        let second = pass(&b.path(), &args, &stamps, "alpha");

        assert_eq!(second.run.code, Some(0), "{}", second.run.text());
        assert!(
            second
                .run
                .stdout
                .contains("Compile section 'alpha' is up to date."),
            "{}",
            second.run.text()
        );
        assert!(!second.compile_ran());
    }
}
