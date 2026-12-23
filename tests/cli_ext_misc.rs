//! `avocado ext clean`, `ext dnf`, `ext deps` and `ext list` through the built
//! binary and the recording fake `docker`, plus the helpers in
//! `src/commands/ext/mod.rs` those and `ext build` share.
//!
//! Each test names a scenario and asserts the outcome the user sees: exit code,
//! exact message text, stdout of the listing commands, and the container calls
//! the fake recorded (the clean and dnf scripts are read back from the
//! recorded call, never re-derived from the source).

#[path = "common/fake_engine.rs"]
mod fake_engine;

use avocado_cli::utils::stamps::{Stamp, StampInputs, StampOutputs, StampRequirement};
use fake_engine::{Call, FakeEngine};
use std::fs;
use std::process::Output;

const TARGET: &str = "x86_64-unknown-linux-gnu";

const HEADER: &str = "default_target: x86_64-unknown-linux-gnu
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
";

// ------------------------------------------------------------------ helpers

/// One scripted fake-docker answer; `needle` narrows it to the calls whose
/// arguments (or stdin) contain it.
struct Rule {
    exit: i32,
    stdout: String,
    stderr: &'static str,
    needle: &'static str,
}

fn rule(exit: i32, needle: &'static str, stderr: &'static str) -> Rule {
    Rule {
        exit,
        stdout: String::new(),
        stderr,
        needle,
    }
}

/// A rule answering with `stdout` (a stamp read).
fn say(needle: &'static str, stdout: String) -> Rule {
    Rule {
        exit: 0,
        stdout,
        stderr: "",
        needle,
    }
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

    fn text(&self) -> String {
        format!(
            "{}\n{}",
            self.stdout(),
            String::from_utf8_lossy(&self.out.stderr)
        )
    }

    fn texts(&self) -> Vec<String> {
        self.calls.iter().map(call_text).collect()
    }

    /// Calls whose argv or stdin hold `needle`, in the order they ran.
    fn calls_with(&self, needle: &str) -> Vec<String> {
        self.texts()
            .into_iter()
            .filter(|t| t.contains(needle))
            .collect()
    }

    /// The position of the first call holding `needle`.
    fn position(&self, needle: &str) -> usize {
        self.texts()
            .iter()
            .position(|t| t.contains(needle))
            .unwrap_or_else(|| panic!("no call holds {needle:?}: {:#?}", self.texts()))
    }
}

fn call_text(c: &Call) -> String {
    format!("{}\n{}", c.argv.join("\n"), c.stdin_text())
}

/// `calls()` reads the recorded directories while the fake may still be
/// finishing a call; retry the few times a half-written one panics.
fn calls_after(engine: &FakeEngine) -> Vec<Call> {
    for _ in 0..50 {
        if let Ok(calls) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| engine.calls()))
        {
            return calls;
        }
        std::thread::sleep(std::time::Duration::from_millis(40));
    }
    engine.calls()
}

fn project_with(yaml: &str, files: &[(&str, &str)]) -> tempfile::TempDir {
    let project = tempfile::tempdir().unwrap();
    fs::write(project.path().join("avocado.yaml"), yaml).unwrap();
    for (rel, body) in files {
        let path = project.path().join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, body).unwrap();
    }
    project
}

/// Run `avocado --offline <args>` in `project` against a fake engine answering
/// with `rules` (first match wins; a call no rule matches exits 0).
fn run_in(project: tempfile::TempDir, args: &[&str], rules: &[Rule]) -> Run {
    let engine = FakeEngine::new();
    let dir = engine.state_dir();
    let mut text = String::new();
    for (i, r) in rules.iter().enumerate() {
        fs::write(dir.join(format!("r{i}.out")), &r.stdout).unwrap();
        fs::write(dir.join(format!("r{i}.err")), r.stderr).unwrap();
        let needle = if r.needle.is_empty() { "-" } else { r.needle };
        for prefix in ["exec", "run"] {
            text += &format!("{prefix}\t{}\tr{i}.out\tr{i}.err\t{needle}\n", r.exit);
        }
    }
    fs::write(dir.join("rules"), text).unwrap();

    let mut argv = vec!["--offline"];
    argv.extend_from_slice(args);
    let out = engine
        .command(env!("CARGO_BIN_EXE_avocado"), &argv)
        .env("AVOCADO_REPO_URL", "http://127.0.0.1:9")
        .env_remove("AVOCADO_RUNTIME")
        .current_dir(project.path())
        .output()
        .expect("run avocado");
    Run {
        out,
        calls: calls_after(&engine),
    }
}

fn run(yaml: &str, files: &[(&str, &str)], args: &[&str], rules: &[Rule]) -> Run {
    run_in(project_with(yaml, files), args, rules)
}

/// A config whose only extension is `myext` with `ext_lines` (indented four
/// spaces) under it.
fn config(ext_lines: &str) -> String {
    format!("{HEADER}extensions:\n  myext:\n    version: 1.0.0\n{ext_lines}")
}

/// What the batch stamp read reports when the SDK install stamp exists.
fn sdk_install_stamp_report() -> String {
    let stamp = Stamp::sdk_install(
        TARGET,
        StampInputs::new("config-hash".to_string()),
        StampOutputs::default(),
    );
    let json = stamp.to_json().unwrap().replace('\n', "");
    format!(
        "{}:::{json}\n",
        StampRequirement::sdk_install().relative_path()
    )
}

const SDK_STAMP_NEEDLE: &str = "install.stamp";

/// How `--runtime rt` reaches the container: one `-e` argument.
const RUNTIME_ENV_ARG: &str = "-e\nAVOCADO_RUNTIME=rt\n";

// ------------------------------------------------------------------- ext list

#[test]
fn list_prints_every_extension_name_in_file_order_and_counts_them() {
    let yaml = format!(
        "{HEADER}extensions:\n  zeta:\n    version: 1.0.0\n  alpha:\n    version: 1.0.0\n  mid:\n    version: 1.0.0\n"
    );
    let run = run(&yaml, &[], &["ext", "list"], &[]);
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let stdout = run.stdout();
    let names: Vec<&str> = stdout
        .lines()
        .filter(|l| ["zeta", "alpha", "mid"].contains(l))
        .collect();
    assert_eq!(names, ["zeta", "alpha", "mid"], "{stdout}");
    assert!(stdout.contains("Listed 3 extension(s)."), "{stdout}");
    assert!(run.calls.is_empty(), "list reached the container engine");
}

#[test]
fn list_without_an_extensions_section_reports_zero_extensions() {
    let run = run(HEADER, &[], &["ext", "list"], &[]);
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let stdout = run.stdout();
    assert!(stdout.contains("Listed 0 extension(s)."), "{stdout}");
}

#[test]
fn list_with_a_missing_config_file_fails() {
    let run = run(HEADER, &[], &["ext", "list", "-C", "nope.yaml"], &[]);
    assert_ne!(run.code(), Some(0), "{}", run.text());
    assert!(run.text().contains("nope.yaml"), "{}", run.text());
}

// ------------------------------------------------------------------- ext deps

const DEPS_YAML_TAIL: &str = "  rich:
    version: 2.0.0
    types: [sysext]
    packages:
      zlib: '1.3'
      curl: '8.0'
      wget:
        version: '1.21'
      vsn-ext:
        extensions: remote-lib
        vsn: '4.5'
      cfg-ext:
        extensions: external-lib
        config: other/avocado.yaml
      local-ext:
        extensions: helper
      app:
        compile: app-section
        install: install.sh
      libs:
        compile: libs-section
      empty-table:
        nothing: here
      number-spec: 7
  helper:
    version: 3.1.4
  bare:
    version: 1.0.0
";

fn deps_yaml() -> String {
    format!(
        "{HEADER}  compile:
    app-section:
      compile: app.sh
    libs-section:
      compile: libs.sh
      packages:
        libpng: '1.6'
        libjpeg:
          version: '9.0'
        no-version:
          note: x
        number: 3
extensions:
{DEPS_YAML_TAIL}"
    )
}

#[test]
fn deps_for_one_extension_lists_each_dependency_kind_extensions_first_sorted() {
    let run = run(&deps_yaml(), &[], &["ext", "deps", "rich"], &[]);
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let expected = "Extension: rich
  ext:external-lib = *
  ext:helper = 3.1.4
  ext:remote-lib = 4.5
  pkg:app-section = install.sh
  pkg:curl = 8.0
  pkg:libjpeg = 9.0
  pkg:libpng = 1.6
  pkg:wget = 1.21
  pkg:zlib = 1.3

";
    assert!(
        run.stdout().contains(expected),
        "expected:\n{expected}\ngot:\n{}",
        run.stdout()
    );
    assert!(
        !run.stdout().contains("Extension: bare"),
        "a named extension printed another one: {}",
        run.stdout()
    );
}

#[test]
fn deps_without_a_name_lists_every_extension_with_no_dependencies_marked() {
    let run = run(&deps_yaml(), &[], &["ext", "deps"], &[]);
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let stdout = run.stdout();
    assert!(
        stdout.contains("Extension: bare\n  No dependencies\n\n"),
        "{stdout}"
    );
    assert!(
        stdout.contains("Extension: helper\n  No dependencies\n\n"),
        "{stdout}"
    );
    let rich = stdout.find("Extension: rich").expect("rich listed");
    let helper = stdout.find("Extension: helper").expect("helper listed");
    let bare = stdout.find("Extension: bare").expect("bare listed");
    assert!(rich < helper && helper < bare, "file order lost: {stdout}");
}

#[test]
fn deps_for_a_name_the_config_does_not_define_exits_nonzero_naming_it() {
    let run = run(&deps_yaml(), &[], &["ext", "deps", "ghost"], &[]);
    assert_ne!(run.code(), Some(0), "{}", run.text());
    let text = run.text();
    assert!(
        text.contains("Extension 'ghost' not found in configuration."),
        "{text}"
    );
    assert!(text.contains("Extension not found"), "{text}");
}

#[test]
fn deps_with_the_deprecated_extension_flag_selects_that_extension() {
    let run = run(&deps_yaml(), &[], &["ext", "deps", "-e", "helper"], &[]);
    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.stdout()
            .contains("Extension: helper\n  No dependencies\n"),
        "{}",
        run.stdout()
    );
    assert!(
        !run.stdout().contains("Extension: rich"),
        "{}",
        run.stdout()
    );
}

#[test]
fn deps_without_an_extensions_section_fails_and_says_none_were_found() {
    let run = run(HEADER, &[], &["ext", "deps"], &[]);
    assert_ne!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.stdout()
            .contains("No extensions found in configuration."),
        "{}",
        run.stdout()
    );
    assert!(
        run.text().contains("No ext section found"),
        "{}",
        run.text()
    );
}

#[test]
fn deps_with_an_empty_extensions_mapping_reports_none_and_succeeds() {
    let yaml = format!("{HEADER}extensions: {{}}\n");
    let run = run(&yaml, &[], &["ext", "deps"], &[]);
    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.stdout()
            .contains("No extensions found in configuration."),
        "{}",
        run.stdout()
    );
}

// -------------------------------------------------------------------- ext dnf

#[test]
fn dnf_runs_the_command_inside_the_extension_installroot_and_reports_success() {
    let run = run(
        &config("    types: [sysext]\n"),
        &[],
        &["ext", "dnf", "-e", "myext", "--", "install", "curl wget"],
        &[],
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.text().contains("DNF command completed successfully."),
        "{}",
        run.text()
    );
    let dnf = run.calls_with("--installroot=");
    assert_eq!(dnf.len(), 1, "{:#?}", run.texts());
    let script = &dnf[0];
    assert!(
        script.contains("--installroot=$AVOCADO_EXT_SYSROOTS/myext"),
        "{script}"
    );
    assert!(
        script.contains("AVOCADO_EXT_INSTALLROOT=$AVOCADO_EXT_SYSROOTS/myext"),
        "{script}"
    );
    assert!(script.contains("'install' 'curl wget'"), "{script}");
    // The sysroot check ran first and, answering 0, no directory was created.
    assert!(run.position("test -d $AVOCADO_EXT_SYSROOTS/myext") < run.position("--installroot="));
    assert!(
        run.calls_with("mkdir -p $AVOCADO_EXT_SYSROOTS/myext")
            .is_empty(),
        "{:#?}",
        run.texts()
    );
}

#[test]
fn dnf_passes_the_dnf_args_to_the_transaction() {
    let run = run(
        &config("    types: [sysext]\n"),
        &[],
        &[
            "ext",
            "dnf",
            "-e",
            "myext",
            "--dnf-arg=--nogpgcheck",
            "--",
            "list",
        ],
        &[],
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let dnf = run.calls_with("--installroot=");
    assert_eq!(dnf.len(), 1, "{:#?}", run.texts());
    assert!(dnf[0].contains(" '--nogpgcheck' "), "{}", dnf[0]);
    assert!(dnf[0].contains("'list'"), "{}", dnf[0]);
}

#[test]
fn dnf_creates_the_extension_sysroot_first_when_it_is_missing() {
    let rules = [rule(1, "test -d $AVOCADO_EXT_SYSROOTS/myext", "")];
    let run = run(
        &config("    types: [sysext]\n"),
        &[],
        &["ext", "dnf", "-v", "-e", "myext", "--", "list"],
        &rules,
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let mk = run.calls_with("mkdir -p $AVOCADO_EXT_SYSROOTS/myext/var/lib");
    assert_eq!(mk.len(), 1, "{:#?}", run.texts());
    assert!(
        mk[0].contains(
            "cp -rf $AVOCADO_PREFIX/rootfs/var/lib/rpm $AVOCADO_EXT_SYSROOTS/myext/var/lib"
        ),
        "{}",
        mk[0]
    );
    assert!(run.position("mkdir -p") < run.position("--installroot="));
    let text = run.text();
    assert!(
        text.contains("Created extension directory for 'myext'."),
        "{text}"
    );
    assert!(text.contains("Running DNF command:"), "{text}");
    assert!(
        text.contains("Found local extension 'myext' in config"),
        "{text}"
    );
}

#[test]
fn dnf_stops_before_the_transaction_when_the_sysroot_cannot_be_created() {
    let rules = [
        rule(1, "test -d $AVOCADO_EXT_SYSROOTS/myext", ""),
        rule(1, "mkdir -p $AVOCADO_EXT_SYSROOTS/myext", ""),
    ];
    let run = run(
        &config("    types: [sysext]\n"),
        &[],
        &["ext", "dnf", "-e", "myext", "--", "list"],
        &rules,
    );
    assert_ne!(run.code(), Some(0), "{}", run.text());
    let text = run.text();
    assert!(
        text.contains("Failed to set up extension directory for 'myext'."),
        "{text}"
    );
    assert!(
        text.contains("Failed to create extension directory"),
        "{text}"
    );
    assert!(
        run.calls_with("--installroot=").is_empty(),
        "{:#?}",
        run.texts()
    );
}

#[test]
fn dnf_exits_nonzero_with_the_failure_message_when_the_transaction_fails() {
    let rules = [rule(5, "--installroot=", "")];
    let run = run(
        &config("    types: [sysext]\n"),
        &[],
        &["ext", "dnf", "-e", "myext", "--", "remove", "gone"],
        &rules,
    );
    assert_ne!(run.code(), Some(0), "{}", run.text());
    let text = run.text();
    assert!(text.contains("DNF command failed."), "{text}");
    assert!(!text.contains("completed successfully"), "{text}");
}

#[test]
fn dnf_for_an_unknown_extension_fails_without_touching_the_engine() {
    let run = run(
        &config("    types: [sysext]\n"),
        &[],
        &["ext", "dnf", "-e", "ghost", "--", "list"],
        &[],
    );
    assert_ne!(run.code(), Some(0), "{}", run.text());
    let text = run.text();
    assert!(
        text.contains("Extension 'ghost' not found in configuration."),
        "{text}"
    );
    assert!(run.calls.is_empty(), "{:#?}", run.texts());
}

#[test]
fn dnf_without_sdk_image_in_the_config_fails_naming_the_missing_key() {
    let yaml = "default_target: x86_64-unknown-linux-gnu
distro:
  channel: apollo-edge
  version: 0.1.0
extensions:
  myext:
    version: 1.0.0
";
    let run = run(yaml, &[], &["ext", "dnf", "-e", "myext", "--", "list"], &[]);
    assert_ne!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.text()
            .contains("No container image specified in config under 'sdk.image'."),
        "{}",
        run.text()
    );
    assert!(run.calls.is_empty(), "{:#?}", run.texts());
}

#[test]
fn dnf_with_a_runtime_scopes_the_container_to_it_and_without_one_stays_unscoped() {
    // Two runtimes: with one, the CLI would select it on its own.
    let yaml = format!(
        "{HEADER}runtimes:\n  rt:\n    target: {TARGET}\n  other:\n    target: {TARGET}\nextensions:\n  myext:\n    version: 1.0.0\n"
    );
    let with = run(
        &yaml,
        &[],
        &["ext", "dnf", "-e", "myext", "-r", "rt", "--", "list"],
        &[],
    );
    assert_eq!(with.code(), Some(0), "{}", with.text());
    assert!(
        !with.calls_with(RUNTIME_ENV_ARG).is_empty(),
        "no container call carried the runtime: {:#?}",
        with.texts()
    );

    let without = run(
        &yaml,
        &[],
        &["ext", "dnf", "-e", "myext", "--", "list"],
        &[],
    );
    assert_eq!(without.code(), Some(0), "{}", without.text());
    assert!(
        without.calls_with(RUNTIME_ENV_ARG).is_empty(),
        "{:#?}",
        without.texts()
    );
}

#[test]
fn dnf_for_a_package_sourced_extension_targets_its_own_sysroot() {
    let yaml = format!(
        "{HEADER}extensions:\n  fetched:\n    source:\n      type: package\n      version: '1.0.0'\n"
    );
    let run = run(
        &yaml,
        &[],
        &["ext", "dnf", "-v", "-e", "fetched", "--", "list"],
        &[],
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.text()
            .contains("Found remote extension 'fetched' with source:"),
        "{}",
        run.text()
    );
    let dnf = run.calls_with("--installroot=");
    assert_eq!(dnf.len(), 1, "{:#?}", run.texts());
    assert!(
        dnf[0].contains("--installroot=$AVOCADO_EXT_SYSROOTS/fetched"),
        "{}",
        dnf[0]
    );
}

// ------------------------------------------------------------------- ext clean

fn clean_script(run: &Run) -> String {
    let all = run.calls_with("# Clean extension sysroot");
    assert_eq!(
        all.len(),
        1,
        "expected one clean script: {:#?}",
        run.texts()
    );
    all[0].clone()
}

#[test]
fn clean_removes_the_sysroot_images_and_stamps_and_reports_success() {
    let run = run(
        &config("    types: [sysext]\n"),
        &[],
        &["ext", "clean", "myext"],
        &[],
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let text = run.text();
    assert!(text.contains("Cleaning extension 'myext'..."), "{text}");
    assert!(
        text.contains("Successfully cleaned extension 'myext'."),
        "{text}"
    );
    let script = clean_script(&run);
    assert!(
        script.contains("rm -rf \"$AVOCADO_EXT_SYSROOTS/myext\""),
        "{script}"
    );
    assert!(
        script.contains("\"$AVOCADO_PREFIX/output/extensions/myext\"-*.raw"),
        "{script}"
    );
    assert!(
        script.contains("rm -rf \"$AVOCADO_PREFIX/.stamps/ext/myext\""),
        "{script}"
    );
    assert!(
        !script.contains("/compile/"),
        "no compile section is named: {script}"
    );
}

#[test]
fn clean_reports_failure_and_exits_nonzero_when_the_container_command_fails() {
    let rules = [rule(1, "# Clean extension sysroot", "")];
    let run = run(
        &config("    types: [sysext]\n"),
        &[],
        &["ext", "clean", "myext"],
        &rules,
    );
    assert_ne!(run.code(), Some(0), "{}", run.text());
    let text = run.text();
    assert!(
        text.contains("Failed to clean extension 'myext'."),
        "{text}"
    );
    assert!(text.contains("Clean command failed"), "{text}");
    assert!(!text.contains("Successfully cleaned"), "{text}");
}

#[test]
fn clean_for_an_unknown_extension_fails_without_touching_the_engine() {
    let run = run(
        &config("    types: [sysext]\n"),
        &[],
        &["ext", "clean", "ghost"],
        &[],
    );
    assert_ne!(run.code(), Some(0), "{}", run.text());
    let text = run.text();
    assert!(
        text.contains("Extension 'ghost' not found in configuration."),
        "{text}"
    );
    assert!(run.calls.is_empty(), "{:#?}", run.texts());
}

#[test]
fn clean_without_a_name_asks_for_one() {
    let run = run(
        &config("    types: [sysext]\n"),
        &[],
        &["ext", "clean"],
        &[],
    );
    assert_ne!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.text()
            .contains("extension name is required (provide as positional or -e/--extension)"),
        "{}",
        run.text()
    );
    assert!(run.calls.is_empty(), "{:#?}", run.texts());
}

#[test]
fn clean_accepts_the_deprecated_extension_flag_and_the_runtime_scope() {
    let yaml = format!(
        "{HEADER}runtimes:\n  rt:\n    target: {TARGET}\nextensions:\n  myext:\n    version: 1.0.0\n"
    );
    let run = run(
        &yaml,
        &[],
        &["ext", "clean", "-e", "myext", "-r", "rt"],
        &[],
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        !run.calls_with(RUNTIME_ENV_ARG).is_empty(),
        "no container call carried the runtime: {:#?}",
        run.texts()
    );
}

const COMPILE_CLEAN_YAML_SDK: &str = "  compile:
    app-compile:
      compile: compile.sh
      clean: clean-app.sh
    lib-compile:
      compile: libcompile.sh
";

fn compile_clean_yaml() -> String {
    format!(
        "{HEADER}{COMPILE_CLEAN_YAML_SDK}extensions:
  myext:
    version: 1.0.0
    types: [sysext]
    packages:
      app:
        compile: app-compile
        install: install.sh
      lib:
        compile: lib-compile
"
    )
}

fn sdk_stamp_rule() -> Rule {
    say(SDK_STAMP_NEEDLE, sdk_install_stamp_report())
}

#[test]
fn clean_runs_each_compile_clean_script_then_removes_every_section_stamp() {
    let rules = [sdk_stamp_rule()];
    let run = run(
        &compile_clean_yaml(),
        &[],
        &["ext", "clean", "myext"],
        &rules,
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let text = run.text();
    assert!(
        text.contains("Executing 1 clean script(s) for compile dependencies"),
        "{text}"
    );
    assert!(
        text.contains("Running clean script for compile section 'app-compile': clean-app.sh"),
        "{text}"
    );
    assert!(
        text.contains("Completed clean script for section 'app-compile'."),
        "{text}"
    );
    assert!(
        text.contains("Successfully cleaned extension 'myext'."),
        "{text}"
    );

    // The section clean script drops its own stamp first, then runs the script.
    let section = run.calls_with("clean-app.sh");
    assert_eq!(section.len(), 1, "{:#?}", run.texts());
    let rm = section[0]
        .find("compile/app-compile.stamp")
        .expect("stamp removal");
    let bash = section[0].find("bash 'clean-app.sh'").expect("script run");
    assert!(rm < bash, "stamp removed after the script: {}", section[0]);

    // Clean scripts run before the extension itself is cleaned.
    assert!(run.position("clean-app.sh") < run.position("# Clean extension sysroot"));

    // Both named sections lose their stamp, the one without a clean script too.
    let script = clean_script(&run);
    assert!(script.contains("compile/app-compile.stamp"), "{script}");
    assert!(script.contains("compile/lib-compile.stamp"), "{script}");
}

#[test]
fn clean_with_skip_compile_keeps_the_compile_sections_and_never_reads_stamps() {
    let rules = [sdk_stamp_rule()];
    let run = run(
        &compile_clean_yaml(),
        &[],
        &["ext", "clean", "myext", "--skip-compile"],
        &rules,
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.calls_with("clean-app.sh").is_empty(),
        "{:#?}",
        run.texts()
    );
    assert!(
        run.calls_with(&StampRequirement::sdk_install().relative_path())
            .is_empty(),
        "a stamp read ran under --skip-compile: {:#?}",
        run.texts()
    );
    let script = clean_script(&run);
    assert!(!script.contains("/compile/"), "{script}");
    assert!(
        script.contains("rm -rf \"$AVOCADO_EXT_SYSROOTS/myext\""),
        "{script}"
    );
    assert!(!run.text().contains("clean script(s)"), "{}", run.text());
}

#[test]
fn clean_stops_and_names_the_section_when_a_compile_clean_script_fails() {
    let rules = [sdk_stamp_rule(), rule(1, "bash 'clean-app.sh'", "")];
    let run = run(
        &compile_clean_yaml(),
        &[],
        &["ext", "clean", "myext"],
        &rules,
    );
    assert_ne!(run.code(), Some(0), "{}", run.text());
    let text = run.text();
    assert!(
        text.contains("Failed to run clean script for section 'app-compile'."),
        "{text}"
    );
    assert!(
        text.contains("Clean script failed for section 'app-compile'"),
        "{text}"
    );
    assert!(
        run.calls_with("# Clean extension sysroot").is_empty(),
        "the extension was cleaned after a failed section clean: {:#?}",
        run.texts()
    );
}

#[test]
fn clean_without_the_sdk_install_stamp_refuses_before_running_any_clean_script() {
    let run = run(&compile_clean_yaml(), &[], &["ext", "clean", "myext"], &[]);
    assert_ne!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.text()
            .contains("Cannot run clean scripts for compile dependencies"),
        "{}",
        run.text()
    );
    assert!(
        run.calls_with("clean-app.sh").is_empty(),
        "{:#?}",
        run.texts()
    );
    assert!(
        run.calls_with("# Clean extension sysroot").is_empty(),
        "{:#?}",
        run.texts()
    );
}

#[test]
fn clean_with_compile_sections_that_have_no_clean_script_says_so_in_verbose_mode() {
    let yaml = format!(
        "{HEADER}  compile:
    lib-compile:
      compile: libcompile.sh
extensions:
  myext:
    version: 1.0.0
    types: [sysext]
    packages:
      lib:
        compile: lib-compile
"
    );
    let run = run(&yaml, &[], &["ext", "clean", "-v", "myext"], &[]);
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let text = run.text();
    assert!(
        text.contains("No clean scripts defined for compile dependencies"),
        "{text}"
    );
    assert!(
        text.contains("Found local extension 'myext' in config"),
        "{text}"
    );
    assert!(text.contains("Running command:"), "{text}");
    // No stamp read and no section script ran, but the stamp is still removed.
    assert!(!text.contains("clean script(s)"), "{text}");
    assert!(clean_script(&run).contains("compile/lib-compile.stamp"));
}

#[test]
fn clean_of_a_package_sourced_extension_runs_section_clean_scripts_from_its_includes_dir() {
    let yaml = format!(
        "{HEADER}  compile:
    app-compile:
      compile: compile.sh
      clean: clean-app.sh
extensions:
  myext:
    source:
      type: package
      version: '1.0.0'
    packages:
      app:
        compile: app-compile
        install: install.sh
"
    );
    let rules = [sdk_stamp_rule()];
    let run = run(&yaml, &[], &["ext", "clean", "-v", "myext"], &rules);
    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.text()
            .contains("Found remote extension 'myext' with source:"),
        "{}",
        run.text()
    );
    let section = run.calls_with("clean-app.sh");
    assert_eq!(section.len(), 1, "{:#?}", run.texts());
    assert!(
        section[0].contains("cd \"$AVOCADO_PREFIX/includes/myext\" && if [ -f 'clean-app.sh' ]"),
        "{}",
        section[0]
    );
}

#[test]
fn clean_of_a_package_sourced_extension_without_config_in_the_composed_value_still_cleans() {
    // Clean is best-effort: an extension the composed config does not carry
    // resolves to an empty mapping, so no compile section is named.
    let yaml = format!(
        "{HEADER}extensions:\n  fetched:\n    source:\n      type: package\n      version: '1.0.0'\n"
    );
    let run = run(&yaml, &[], &["ext", "clean", "fetched"], &[]);
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let script = clean_script(&run);
    assert!(
        script.contains("rm -rf \"$AVOCADO_EXT_SYSROOTS/fetched\""),
        "{script}"
    );
}

#[test]
fn clean_for_a_path_sourced_extension_applies_its_target_override_to_the_sections_it_cleans() {
    let yaml = format!(
        "{HEADER}  compile:
    app-compile:
      compile: compile.sh
      clean: clean-app.sh
    other-compile:
      compile: other.sh
      clean: clean-other.sh
extensions:
  pathext:
    source:
      type: path
      path: ./pathext
    target-{TARGET}:
      packages:
        app:
          compile: app-compile
          install: install.sh
"
    );
    let rules = [sdk_stamp_rule()];
    let run = run(&yaml, &[], &["ext", "clean", "pathext"], &rules);
    assert_eq!(run.code(), Some(0), "{}", run.text());
    // The package list sits under `target-<name>:`; the override must be applied
    // for the section to be found and cleaned.
    assert_eq!(
        run.calls_with("clean-app.sh").len(),
        1,
        "{:#?}",
        run.texts()
    );
    assert!(
        run.calls_with("clean-other.sh").is_empty(),
        "{:#?}",
        run.texts()
    );
}

// ------------------------------------------- ext build: helpers in ext/mod.rs

/// The build script of `ext build myext --no-stamps` for `yaml`.
fn build_release_script(yaml: &str) -> Run {
    run(yaml, &[], &["--no-stamps", "ext", "build", "myext"], &[])
}

#[test]
fn build_reads_a_numeric_version_whole_and_rejects_it_as_not_semver() {
    let run = build_release_script(&format!(
        "{HEADER}extensions:\n  myext:\n    version: 3\n    types: [sysext]\n"
    ));
    assert_ne!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.text()
            .contains("Extension 'myext' has invalid version '3' (from avocado.yaml)."),
        "{}",
        run.text()
    );
    assert!(
        run.calls_with("release_file=").is_empty(),
        "{:#?}",
        run.texts()
    );
}

#[test]
fn build_refuses_an_empty_version_naming_the_extension() {
    let run = build_release_script(&format!(
        "{HEADER}extensions:\n  myext:\n    version: ''\n    types: [sysext]\n"
    ));
    assert_ne!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.text()
            .contains("Extension 'myext' has a missing or empty 'version' field."),
        "{}",
        run.text()
    );
    assert!(
        run.calls_with("release_file=").is_empty(),
        "{:#?}",
        run.texts()
    );
}

#[test]
fn build_refuses_a_missing_version_naming_the_extension() {
    let run = build_release_script(&format!(
        "{HEADER}extensions:\n  myext:\n    types: [sysext]\n"
    ));
    assert_ne!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.text()
            .contains("Extension 'myext' has a missing or empty 'version' field."),
        "{}",
        run.text()
    );
}

#[test]
fn build_of_a_templated_extension_key_finds_the_extension_under_its_rendered_name() {
    let yaml = format!(
        "{HEADER}extensions:\n  bsp-{{{{ avocado.target }}}}:\n    version: 1.0.0\n    types: [sysext]\n"
    );
    let name = format!("bsp-{TARGET}");
    let run = run(&yaml, &[], &["--no-stamps", "ext", "build", &name], &[]);
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let scripts = run.calls_with("release_file=");
    assert_eq!(scripts.len(), 1, "{:#?}", run.texts());
    assert!(
        scripts[0].contains(&format!("extension-release.{name}-1.0.0")),
        "{}",
        scripts[0]
    );
}

fn runtime_yaml(ext_lines: &str) -> String {
    format!(
        "{HEADER}runtimes:
  default:
    target: {TARGET}
    extensions:
      - myext
extensions:
  myext:
    types: [sysext]
{ext_lines}"
    )
}

#[test]
fn runtime_build_copies_the_extension_image_named_with_its_target_override_version() {
    let run = run(
        &runtime_yaml(&format!(
            "    version: 1.0.0\n    target-{TARGET}:\n      version: 2.0.0\n"
        )),
        &[],
        &["--no-stamps", "runtime", "build", "default"],
        &[],
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let copies = run.calls_with("cp -f --reflink=auto");
    assert_eq!(copies.len(), 1, "{:#?}", run.texts());
    assert!(
        copies[0].contains(
            "cp -f --reflink=auto \"$AVOCADO_PREFIX/output/extensions/myext-2.0.0.raw\" \"$RUNTIME_EXT_DIR/myext-2.0.0.raw\""
        ),
        "{}",
        copies[0]
    );
    assert!(!copies[0].contains("myext-1.0.0"), "{}", copies[0]);
}

#[test]
fn runtime_build_refuses_an_extension_whose_version_is_emptied_by_its_target_override() {
    let run = run(
        &runtime_yaml(&format!(
            "    version: 1.0.0\n    target-{TARGET}:\n      version: ''\n"
        )),
        &[],
        &["--no-stamps", "runtime", "build", "default"],
        &[],
    );
    assert_ne!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.text().contains(
            "Extension 'myext' has an empty 'version' field. A templated one like '{{ env.X }}' is empty when X is unset."
        ),
        "{}",
        run.text()
    );
    assert!(
        run.calls_with("cp -f --reflink=auto").is_empty(),
        "{:#?}",
        run.texts()
    );
}

// ---------------------- ext build: every extension that names a compile section

/// `ext build app` with stamps on reads the compile section's inputs from every
/// extension that names the section, the local and the path-sourced ones too.
/// The only user-visible trace is the verbose line naming the first of them
/// that declares no `package_files`, so this drives install and build far
/// enough that the section's skip decision is made.
mod naming {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::Path;

    const OK_OUT: &str = "kernel-6.12\navocado-sdk-toolchain 1.0-r0.x86_64\napp-pkg 1.0-r0.x86_64\navocado-runtime 1-r0.x86_64\n";

    fn yaml(local_declares: bool, remote_declares: bool) -> String {
        let files = |on: bool| if on { "    package_files: [src]\n" } else { "" };
        format!(
            "{HEADER}  compile:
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
    package_files: [src]
    packages:
      app-pkg: '*'
      tool:
        compile: alpha
        install: inst.sh
  locext:
    version: 1.0.0
    types: [sysext]
{local}    packages:
      tool:
        compile: alpha
        install: inst.sh
  remext:
    source:
      type: path
      path: ./remext
{remote}    packages:
      tool:
        compile: alpha
        install: inst.sh
",
            local = files(local_declares),
            remote = files(remote_declares),
        )
    }

    /// The stamp files the recorded calls wrote, path under `.stamps/` to JSON.
    fn harvest(calls: &[Call], into: &mut BTreeMap<String, String>) {
        let arch = std::env::consts::ARCH;
        for c in calls {
            let text = call_text(c);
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
        out: Output,
        calls: Vec<Call>,
    }

    impl Pass {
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

    /// One `avocado --offline <args>` against a fresh fake engine reporting
    /// `stamps` (and the build directories in `outputs`) as on the volume.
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
        fs::write(dir.join("read.out"), reader).unwrap();
        fs::write(dir.join("run.out"), OK_OUT).unwrap();
        let rules =
            "exec\t0\tread.out\t-\t.stamp:::\nrun\t0\tread.out\t-\t.stamp:::\nrun\t0\trun.out\n";
        fs::write(dir.join("rules"), rules).unwrap();
        let mut argv = vec!["--offline"];
        argv.extend_from_slice(args);
        let out = engine
            .command(env!("CARGO_BIN_EXE_avocado"), &argv)
            .env("AVOCADO_REPO_URL", "http://127.0.0.1:9")
            .env_remove("AVOCADO_RUNTIME")
            .current_dir(project)
            .output()
            .expect("run avocado");
        Pass {
            out,
            calls: calls_after(&engine),
        }
    }

    /// A project whose install and `ext build app` have run to completion, and
    /// the stamps they wrote (each pass writes the stamps the next one needs).
    fn built(
        local_declares: bool,
        remote_declares: bool,
    ) -> (tempfile::TempDir, BTreeMap<String, String>) {
        let project = project_with(
            &yaml(local_declares, remote_declares),
            &[
                ("alpha.sh", "make\n"),
                ("inst.sh", "make install\n"),
                ("src/main.c", "int main(void){return 0;}\n"),
                ("remext/avocado.yaml", "extensions: {}\n"),
            ],
        );
        let mut stamps = BTreeMap::new();
        let install = pass(project.path(), &["install"], &stamps, "");
        assert_eq!(install.code(), Some(0), "{}", install.text());
        harvest(&install.calls, &mut stamps);
        for _ in 0..6 {
            let p = pass(project.path(), &["ext", "build", "app"], &stamps, "");
            harvest(&p.calls, &mut stamps);
            if p.code() == Some(0) {
                stamps.retain(|k, _| k != "ext/app/build.stamp" && k != "ext/app/image.stamp");
                return (project, stamps);
            }
        }
        panic!("ext build never completed: stamps {:?}", stamps.keys());
    }

    #[test]
    fn a_path_sourced_extension_without_package_files_is_named_as_the_reason_the_section_always_runs(
    ) {
        let (project, stamps) = built(true, false);
        let again = pass(
            project.path(),
            &["ext", "build", "app", "-v"],
            &stamps,
            "alpha",
        );
        assert_eq!(again.code(), Some(0), "{}", again.text());
        assert!(
            again.text().contains(
                "Compile section 'alpha' runs on every build. Add package_files to extension 'remext' to skip the section when its sources do not change."
            ),
            "{}",
            again.text()
        );
    }

    #[test]
    fn a_local_extension_without_package_files_is_named_as_the_reason_the_section_always_runs() {
        let (project, stamps) = built(false, true);
        let again = pass(
            project.path(),
            &["ext", "build", "app", "-v"],
            &stamps,
            "alpha",
        );
        assert_eq!(again.code(), Some(0), "{}", again.text());
        assert!(
            again.text().contains(
                "Compile section 'alpha' runs on every build. Add package_files to extension 'locext' to skip the section when its sources do not change."
            ),
            "{}",
            again.text()
        );
    }
}
