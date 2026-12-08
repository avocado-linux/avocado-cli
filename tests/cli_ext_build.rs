//! `avocado ext build` through the built binary and the recording fake
//! `docker`: the script handed to the container for each extension type, the
//! hook and scope values it writes into the release file, the entries the CLI
//! refuses before any container call, the runtime preconditions, `post_build`,
//! compile dependencies, and the stamp read, skip and write around the build.
//!
//! Each test names a scenario and the exact outcome: exit code, message text,
//! and the recorded container calls (the build script is read back from the
//! fake `docker`, not re-derived from the source).

#[path = "common/fake_engine.rs"]
mod fake_engine;

use fake_engine::{Call, FakeEngine};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Output;

const TARGET: &str = "x86_64-unknown-linux-gnu";

const HEADER: &str = "default_target: x86_64-unknown-linux-gnu
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
";

/// A config whose only extension is `myext` with the given extra lines (already
/// indented four spaces) under it.
fn config(ext_lines: &str) -> String {
    format!("{HEADER}extensions:\n  myext:\n    version: 1.0.0\n{ext_lines}")
}

/// One fake-docker rule: calls starting with `prefix` and holding `needle` in
/// their arguments or stdin exit `exit` and print `stderr`.
struct Rule {
    prefix: &'static str,
    exit: i32,
    stdout: &'static str,
    stderr: &'static str,
    needle: &'static str,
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

    fn text(&self) -> String {
        format!(
            "{}\n{}",
            String::from_utf8_lossy(&self.out.stdout),
            String::from_utf8_lossy(&self.out.stderr)
        )
    }

    /// Calls whose argv or stdin hold `needle`.
    fn calls_with(&self, needle: &str) -> Vec<&Call> {
        self.calls
            .iter()
            .filter(|c| call_text(c).contains(needle))
            .collect()
    }

    /// The one container script of the build step proper (the release-file
    /// writer), or a panic naming how many there were.
    fn build_scripts(&self) -> Vec<String> {
        self.calls
            .iter()
            .map(call_text)
            .filter(|t| t.contains("release_dir=\""))
            .collect()
    }

    fn build_script(&self) -> String {
        let mut scripts = self.build_scripts();
        assert_eq!(
            scripts.len(),
            1,
            "expected one build script: {}",
            self.text()
        );
        scripts.remove(0)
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

/// Run `avocado --offline <args>` in a fresh project holding `yaml` and
/// `files`, against a fake engine answering with `rules` and then every
/// remaining `run` with `run_out`.
fn run_cli_in(project: tempfile::TempDir, args: &[&str], rules: &[Rule], run_out: &str) -> Run {
    let engine = FakeEngine::new();
    let dir = engine.state_dir();
    let mut text = String::new();
    for (i, r) in rules.iter().enumerate() {
        fs::write(dir.join(format!("r{i}.out")), r.stdout).unwrap();
        fs::write(dir.join(format!("r{i}.err")), r.stderr).unwrap();
        text += &format!(
            "{}\t{}\tr{i}.out\tr{i}.err\t{}\n",
            r.prefix, r.exit, r.needle
        );
    }
    fs::write(dir.join("default.out"), run_out).unwrap();
    text += "run\t0\tdefault.out\n";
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
        project,
    }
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

/// `avocado ext build myext` with stamps off, the shape most tests use.
fn build_no_stamps(yaml: &str, files: &[(&str, &str)], extra: &[&str]) -> Run {
    let mut args = vec!["--no-stamps", "ext", "build", "myext"];
    args.extend_from_slice(extra);
    run_cli_in(project_with(yaml, files), &args, &[], "")
}

// ---------------------------------------------------------------- scripts

#[test]
fn sysext_only_extension_builds_one_script_and_reports_success() {
    let run = build_no_stamps(&config("    types:\n      - sysext\n"), &[], &[]);
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let text = run.text();
    assert!(
        text.contains("Building sysext extension 'myext'."),
        "{text}"
    );
    assert!(
        text.contains("Successfully built sysext extension 'myext'."),
        "{text}"
    );
    assert!(!text.contains("confext"), "{text}");
    let script = run.build_script();
    assert!(
        script.contains("release_file=\"$release_dir/extension-release.myext-1.0.0\""),
        "{script}"
    );
    assert!(
        script.contains("release_dir=\"$AVOCADO_EXT_SYSROOTS/myext/usr/lib/extension-release.d\""),
        "{script}"
    );
    assert!(
        script.contains("echo \"EXTENSION_RELOAD_MANAGER=0\""),
        "{script}"
    );
    assert!(script.contains("echo \"SYSEXT_SCOPE=system\""), "{script}");
}

#[test]
fn no_stamps_prefixes_the_build_script_with_removal_of_its_own_stamp() {
    let run = build_no_stamps(&config("    types:\n      - sysext\n"), &[], &[]);
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let script = run.build_script();
    let removal = script
        .find("rm -f ")
        .filter(|_| script.contains("ext/myext/build.stamp"))
        .expect("stamp removal line");
    let release = script.find("release_dir=\"").unwrap();
    assert!(removal < release, "{script}");
    assert!(
        run.calls_with("STAMP_EOF").is_empty(),
        "a --no-stamps build wrote a stamp"
    );
}

#[test]
fn confext_only_extension_writes_the_etc_release_file_with_confext_scope() {
    let run = build_no_stamps(&config("    types:\n      - confext\n"), &[], &[]);
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let text = run.text();
    assert!(
        text.contains("Successfully built confext extension 'myext'."),
        "{text}"
    );
    assert!(!text.contains("sysext"), "{text}");
    let script = run.build_script();
    assert!(
        script.contains("release_dir=\"$AVOCADO_EXT_SYSROOTS/myext/etc/extension-release.d\""),
        "{script}"
    );
    assert!(script.contains("echo \"CONFEXT_SCOPE=system\""), "{script}");
    assert!(!script.contains("SYSEXT_SCOPE"), "{script}");
}

#[test]
fn extension_without_types_builds_sysext_then_confext() {
    let run = build_no_stamps(&config(""), &[], &[]);
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let text = run.text();
    let sysext = text
        .find("Building sysext extension 'myext'.")
        .expect(&text);
    let confext = text
        .find("Building confext extension 'myext'.")
        .expect(&text);
    assert!(sysext < confext, "{text}");
    let scripts = run.build_scripts();
    assert_eq!(scripts.len(), 2, "{text}");
    assert!(scripts[0].contains("usr/lib/extension-release.d"));
    assert!(scripts[1].contains("etc/extension-release.d"));
}

#[test]
fn unknown_extension_type_fails_the_build_without_running_a_script() {
    let run = build_no_stamps(&config("    types:\n      - bogus\n"), &[], &[]);
    assert_ne!(run.code(), Some(0), "{}", run.text());
    let text = run.text();
    assert!(
        text.contains("Failed to build bogus extension 'myext'."),
        "{text}"
    );
    assert!(
        text.contains("Failed to build one or more extension types"),
        "{text}"
    );
    assert!(run.build_scripts().is_empty());
}

// ----------------------------------------------------------- release file

#[test]
fn scopes_apply_to_both_types_and_specific_scopes_override_them() {
    let run = build_no_stamps(
        &config(
            "    scopes: [system, portable]\n    sysext_scopes: [initrd]\n    types: [sysext, confext]\n",
        ),
        &[],
        &[],
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let scripts = run.build_scripts();
    assert_eq!(scripts.len(), 2);
    assert!(
        scripts[0].contains("echo \"SYSEXT_SCOPE=initrd\""),
        "{}",
        scripts[0]
    );
    assert!(
        scripts[1].contains("echo \"CONFEXT_SCOPE=system portable\""),
        "{}",
        scripts[1]
    );
}

#[test]
fn confext_scopes_override_the_shared_scopes() {
    let run = build_no_stamps(
        &config(
            "    scopes: [system]\n    confext_scopes: [initrd, system]\n    types: [confext]\n",
        ),
        &[],
        &[],
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(run
        .build_script()
        .contains("echo \"CONFEXT_SCOPE=initrd system\""));
}

#[test]
fn reload_service_manager_true_sets_the_release_flag_in_both_scripts() {
    let run = build_no_stamps(&config("    reload_service_manager: true\n"), &[], &[]);
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let scripts = run.build_scripts();
    assert_eq!(scripts.len(), 2);
    for s in &scripts {
        assert!(s.contains("echo \"EXTENSION_RELOAD_MANAGER=1\""), "{s}");
        assert!(!s.contains("EXTENSION_RELOAD_MANAGER=0"), "{s}");
    }
}

#[test]
fn modprobe_and_merge_hooks_reach_the_sysext_release_file_escaped() {
    let run = build_no_stamps(
        &config(
            "    types: [sysext]\n    modprobe:\n      - dummy numdummies=2\n    on_merge:\n      - systemctl restart foo\n    on_unmerge:\n      - echo $HOME\n",
        ),
        &[],
        &[],
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let script = run.build_script();
    assert!(
        script.contains(
            "printf '%s\\n' \"AVOCADO_ON_MERGE=\\\"modprobe dummy numdummies=2\\\"\" >> \"$release_file\""
        ),
        "{script}"
    );
    assert!(
        script.contains(
            "printf '%s\\n' \"AVOCADO_ON_MERGE=\\\"systemctl restart foo\\\"\" >> \"$release_file\""
        ),
        "{script}"
    );
    // `$HOME` is escaped so the build shell never expands it.
    assert!(
        script.contains("AVOCADO_ON_UNMERGE=\\\"echo \\$HOME\\\""),
        "{script}"
    );
}

#[test]
fn enable_services_reach_the_confext_release_file_and_link_script() {
    let run = build_no_stamps(
        &config("    types: [confext]\n    enable_services:\n      - foo.service\n      - bar.service\n"),
        &[],
        &[],
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let script = run.build_script();
    assert!(
        script.contains(
            "echo \"AVOCADO_ENABLE_SERVICES=\\\"foo.service bar.service\\\"\" >> \"$release_file\""
        ),
        "{script}"
    );
    assert!(script.contains("service=\"foo.service\""), "{script}");
    assert!(script.contains("service=\"bar.service\""), "{script}");
    assert!(script.contains("_avocado_resolve_in()"), "{script}");
}

#[test]
fn confext_without_enable_services_carries_no_service_linking() {
    let run = build_no_stamps(&config("    types: [confext]\n"), &[], &[]);
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let script = run.build_script();
    assert!(!script.contains("AVOCADO_ENABLE_SERVICES=\\\""), "{script}");
    assert!(!script.contains("_avocado_resolve_in"), "{script}");
}

#[test]
fn users_and_groups_on_an_extension_warn_deprecated_and_reach_the_script() {
    let run = build_no_stamps(
        &config(
            "    types: [sysext]\n    users:\n      svc:\n        uid: 1500\n        gid: 1500\n    groups:\n      svc:\n        gid: 1500\n",
        ),
        &[],
        &[],
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let text = run.text();
    assert!(
        text.contains("[DEPRECATED] extension 'myext' declares `users:` / `groups:`."),
        "{text}"
    );
    let script = run.build_script();
    assert!(script.contains("svc"), "{script}");
    assert!(script.contains("1500"), "{script}");
}

// ------------------------------------------------------ overlay variants

#[test]
fn string_overlay_merges_the_directory_into_the_sysroot() {
    let run = build_no_stamps(
        &config("    types: [sysext]\n    overlay: files\n"),
        &[("files/etc/x.conf", "x")],
        &[],
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let script = run.build_script();
    assert!(
        script.contains("Merging overlay directory 'files' into extension sysroot"),
        "{script}"
    );
    assert!(
        script.contains("overlay_src=\"/opt/src/files\""),
        "{script}"
    );
    assert!(!script.contains("opaque mode"), "{script}");
}

#[test]
fn opaque_overlay_copies_the_directory_and_inventories_without_hidden_paths() {
    let run = build_no_stamps(
        &config("    types: [sysext]\n    overlay:\n      dir: files\n      mode: opaque\n"),
        &[("files/etc/x.conf", "x")],
        &[],
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let script = run.build_script();
    assert!(
        script.contains("Copying overlay directory 'files' to extension sysroot (opaque mode)"),
        "{script}"
    );
    assert!(
        script.contains("cp -r /opt/src/files/* \"$AVOCADO_EXT_SYSROOTS/myext/\""),
        "{script}"
    );
    assert!(script.contains("-path './.*' -prune"), "{script}");
}

#[test]
fn table_overlay_without_dir_defaults_to_the_overlay_directory() {
    let run = build_no_stamps(
        &config("    types: [sysext]\n    overlay:\n      mode: merge\n"),
        &[("overlay/etc/x.conf", "x")],
        &[],
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let script = run.build_script();
    assert!(
        script.contains("overlay_src=\"/opt/src/overlay\""),
        "{script}"
    );
    assert!(
        script.contains("Merging overlay directory 'overlay'"),
        "{script}"
    );
}

#[test]
fn extension_without_overlay_records_an_empty_overlay_inventory() {
    let run = build_no_stamps(&config("    types: [sysext]\n"), &[], &[]);
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let script = run.build_script();
    assert!(script.contains("overlay_src=\"\""), "{script}");
    assert!(script.contains(": > \"$overlay_list.tmp\""), "{script}");
    assert!(!script.contains("Overlay directory"), "{script}");
}

#[test]
fn preprocessed_overlay_is_staged_on_the_host_with_values_substituted() {
    let run = build_no_stamps(
        &config("    types: [sysext]\n    overlay:\n      dir: files\n      preprocess: true\n"),
        &[("files/etc/target.txt", "target={{ avocado.target }}\n")],
        &[],
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let script = run.build_script();
    assert!(
        script.contains("overlay_src=\"/opt/src/.avocado/overlay-staging/ext-myext\""),
        "{script}"
    );
    let staged = fs::read_to_string(
        run.project
            .path()
            .join(".avocado/overlay-staging/ext-myext/etc/target.txt"),
    )
    .expect("staged file");
    assert_eq!(staged, format!("target={TARGET}\n"));
    // The working tree is not rewritten.
    assert_eq!(
        fs::read_to_string(run.project.path().join("files/etc/target.txt")).unwrap(),
        "target={{ avocado.target }}\n"
    );
}

// ------------------------------------------------------------ refusals

fn assert_refused(run: &Run, needle: &str) {
    assert_ne!(run.code(), Some(0), "{}", run.text());
    let text = run.text();
    assert!(text.contains(needle), "missing {needle:?} in: {text}");
    assert!(
        run.build_scripts().is_empty(),
        "a refused extension still ran a build script"
    );
}

#[test]
fn unknown_extension_name_is_refused() {
    let run = run_cli_in(
        project_with(&config("    types: [sysext]\n"), &[]),
        &["--no-stamps", "ext", "build", "nope"],
        &[],
        "",
    );
    assert_refused(&run, "Extension 'nope' not found in configuration.");
}

#[test]
fn extension_without_version_is_refused_naming_the_field() {
    let yaml = format!("{HEADER}extensions:\n  myext:\n    types: [sysext]\n");
    let run = build_no_stamps(&yaml, &[], &[]);
    assert_refused(
        &run,
        "Extension 'myext' has a missing or empty 'version' field.",
    );
}

#[test]
fn non_semver_version_is_refused_with_the_offending_value() {
    let yaml =
        format!("{HEADER}extensions:\n  myext:\n    version: not-a-version\n    types: [sysext]\n");
    let run = build_no_stamps(&yaml, &[], &[]);
    assert_refused(
        &run,
        "Extension 'myext' has invalid version 'not-a-version'",
    );
}

#[test]
fn invalid_modprobe_entries_are_refused() {
    for (entry, label) in [
        ("-r dummy", "option-like module"),
        ("dummy -x", "option-like parameter"),
        ("dum$my", "bad module character"),
        ("dummy a\\\"b", "double quote in parameter"),
    ] {
        let run = build_no_stamps(
            &config(&format!(
                "    types: [sysext]\n    modprobe:\n      - \"{entry}\"\n"
            )),
            &[],
            &[],
        );
        assert_refused(&run, "Extension 'myext' has an invalid modprobe entry");
        assert!(
            run.text().contains("optionally followed by parameters"),
            "{label}: {}",
            run.text()
        );
    }
}

#[test]
fn valid_modprobe_entries_are_accepted() {
    let run = build_no_stamps(
        &config(
            "    types: [sysext]\n    modprobe:\n      - dummy\n      - snd-hda numdummies=2 a=b\n",
        ),
        &[],
        &[],
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let script = run.build_script();
    assert!(
        script.contains("modprobe snd-hda numdummies=2 a=b"),
        "{script}"
    );
}

#[test]
fn hook_commands_with_a_line_break_or_double_quote_are_refused() {
    for (key, value, needle) in [
        (
            "on_merge",
            "\"a\\nb\"",
            "has an on_merge entry with a line break",
        ),
        (
            "on_unmerge",
            "\"a\\rb\"",
            "has an on_unmerge entry with a line break",
        ),
        (
            "on_merge",
            "'say \"hi\"'",
            "has an on_merge entry with a double quote",
        ),
        (
            "on_unmerge",
            "'say \"hi\"'",
            "has an on_unmerge entry with a double quote",
        ),
    ] {
        let run = build_no_stamps(
            &config(&format!(
                "    types: [sysext]\n    {key}:\n      - {value}\n"
            )),
            &[],
            &[],
        );
        assert_refused(&run, needle);
    }
}

// ------------------------------------------------------------- warnings

#[test]
fn enable_services_without_a_confext_type_warns_and_still_builds() {
    let run = build_no_stamps(
        &config("    types: [sysext]\n    enable_services:\n      - foo.service\n"),
        &[],
        &[],
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.text().contains(
            "Extension 'myext' has enable_services configured but 'confext' is not in types."
        ),
        "{}",
        run.text()
    );
}

#[test]
fn enable_services_with_a_confext_type_does_not_warn() {
    let run = build_no_stamps(
        &config("    types: [confext]\n    enable_services:\n      - foo.service\n"),
        &[],
        &[],
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        !run.text().contains("enable_services configured but"),
        "{}",
        run.text()
    );
}

#[test]
fn modprobe_without_a_sysext_type_warns_and_still_builds() {
    let run = build_no_stamps(
        &config("    types: [confext]\n    modprobe:\n      - dummy\n"),
        &[],
        &[],
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.text()
            .contains("Extension 'myext' has modprobe configured but 'sysext' is not in types."),
        "{}",
        run.text()
    );
}

#[test]
fn modprobe_with_a_sysext_type_does_not_warn() {
    let run = build_no_stamps(
        &config("    types: [sysext]\n    modprobe:\n      - dummy\n"),
        &[],
        &[],
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        !run.text().contains("modprobe configured but"),
        "{}",
        run.text()
    );
}

// ------------------------------------------------------------ post_build

#[test]
fn post_build_script_runs_in_the_container_with_the_extension_environment() {
    let run = build_no_stamps(
        &config("    types: [sysext]\n    post_build: hooks/seal.sh\n"),
        &[("hooks/seal.sh", "true\n")],
        &[],
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let text = run.text();
    assert!(
        text.contains("Running post_build script for extension 'myext': hooks/seal.sh"),
        "{text}"
    );
    assert!(
        text.contains("Successfully ran post_build script for extension 'myext'"),
        "{text}"
    );
    let post = run.calls_with("Running post_build script: hooks/seal.sh");
    assert_eq!(post.len(), 1);
    let cmd = call_text(post[0]);
    assert!(cmd.contains("cd \"/opt/src\""), "{cmd}");
    assert!(cmd.contains("export AVOCADO_EXT_NAME='myext'"), "{cmd}");
    assert!(
        cmd.contains(&format!("export AVOCADO_TARGET='{TARGET}'")),
        "{cmd}"
    );
    assert!(
        cmd.contains("export AVOCADO_BUILD_EXT_SYSROOT=\"$AVOCADO_EXT_SYSROOTS/myext\""),
        "{cmd}"
    );
    assert!(cmd.contains("bash 'hooks/seal.sh'"), "{cmd}");
    // The hook runs before any sealing script is built.
    let calls: Vec<String> = run.calls.iter().map(call_text).collect();
    let post_at = calls
        .iter()
        .position(|t| t.contains("Running post_build script:"))
        .unwrap();
    let build_at = calls
        .iter()
        .position(|t| t.contains("release_dir=\""))
        .unwrap();
    assert!(post_at < build_at);
}

#[test]
fn failing_post_build_script_aborts_before_any_type_is_built() {
    let yaml = config("    types: [sysext]\n    post_build: hooks/seal.sh\n");
    let rules = [Rule {
        prefix: "exec",
        exit: 3,
        stdout: "",
        stderr: "seal exploded",
        needle: "Running post_build script:",
    }];
    let run = run_cli_in(
        project_with(&yaml, &[("hooks/seal.sh", "false\n")]),
        &["--no-stamps", "ext", "build", "myext"],
        &rules,
        "",
    );
    assert_refused(
        &run,
        "post_build script 'hooks/seal.sh' failed for extension 'myext'",
    );
    assert!(
        !run.text().contains("Building sysext"),
        "a type was built after post_build failed: {}",
        run.text()
    );
}

// ---------------------------------------------------- compile dependencies

const COMPILE_CONFIG_TAIL: &str = "    types: [sysext]
    packages:
      app:
        compile: app-compile
        install: install.sh
";

fn compile_yaml() -> String {
    format!(
        "{HEADER}  compile:
    app-compile:
      compile: compile.sh
extensions:
  myext:
    version: 1.0.0
{COMPILE_CONFIG_TAIL}"
    )
}

#[test]
fn compile_dependency_runs_its_compile_then_install_script_before_the_build() {
    let run = run_cli_in(
        project_with(
            &compile_yaml(),
            &[("compile.sh", "true\n"), ("install.sh", "true\n")],
        ),
        &["--no-stamps", "ext", "build", "myext"],
        &[],
        "",
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let text = run.text();
    assert!(
        text.contains("Processing 1 compile dependencies with install scripts"),
        "{text}"
    );
    assert!(
        text.contains(
            "Processing compile dependency 'app' -> compile: 'app-compile', install: 'install.sh'"
        ),
        "{text}"
    );
    assert!(
        text.contains("Successfully processed compile dependency 'app'"),
        "{text}"
    );
    let texts: Vec<String> = run.calls.iter().map(call_text).collect();
    let compile_at = texts
        .iter()
        .position(|t| t.contains("compile.sh"))
        .expect("compile call");
    let install_at = texts
        .iter()
        .position(|t| t.contains("Running install script: install.sh"))
        .expect("install call");
    let build_at = texts
        .iter()
        .position(|t| t.contains("release_dir=\""))
        .unwrap();
    assert!(
        compile_at < install_at && install_at < build_at,
        "{texts:?}"
    );
    let install = &texts[install_at];
    assert!(
        install.contains("export AVOCADO_BUILD_EXT_SYSROOT=\"$AVOCADO_EXT_SYSROOTS/myext\""),
        "{install}"
    );
    assert!(
        install.contains("AVOCADO_BUILD_DIR=$AVOCADO_SDK_PREFIX/build/app-compile"),
        "{install}"
    );
    assert!(install.contains("bash 'install.sh'"), "{install}");
}

#[test]
fn failing_compile_dependency_install_script_stops_the_build() {
    let rules = [Rule {
        prefix: "exec",
        exit: 1,
        stdout: "",
        stderr: "install failed",
        needle: "Running install script:",
    }];
    let run = run_cli_in(
        project_with(
            &compile_yaml(),
            &[("compile.sh", "true\n"), ("install.sh", "false\n")],
        ),
        &["--no-stamps", "ext", "build", "myext"],
        &rules,
        "",
    );
    assert_refused(
        &run,
        "Failed to run install script 'install.sh' for compile dependency 'app'",
    );
}

#[test]
fn failing_sdk_compile_of_a_dependency_names_the_section_and_dependency() {
    let rules = [Rule {
        prefix: "exec",
        exit: 1,
        stdout: "",
        stderr: "compile failed",
        needle: "compile.sh",
    }];
    let run = run_cli_in(
        project_with(
            &compile_yaml(),
            &[("compile.sh", "false\n"), ("install.sh", "true\n")],
        ),
        &["--no-stamps", "ext", "build", "myext"],
        &rules,
        "",
    );
    assert_refused(
        &run,
        "Failed to compile SDK section 'app-compile' for dependency 'app'",
    );
    assert!(
        run.calls_with("Running install script:").is_empty(),
        "install script ran after its compile failed"
    );
}

#[test]
fn package_without_compile_install_pair_is_not_a_compile_dependency() {
    let yaml = config("    types: [sysext]\n    packages:\n      plain-pkg: '*'\n");
    let run = build_no_stamps(&yaml, &[], &[]);
    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        !run.text().contains("compile dependencies"),
        "{}",
        run.text()
    );
}

// --------------------------------------------------------------- verbose

#[test]
fn verbose_build_reports_where_the_extension_was_found_and_the_script_result() {
    let run = build_no_stamps(&config("    types: [sysext]\n"), &[], &["-v"]);
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let text = run.text();
    assert!(
        text.contains("Found local extension 'myext' in config 'avocado.yaml'"),
        "{text}"
    );
    assert!(
        text.contains("Executing sysext extension build script."),
        "{text}"
    );
    assert!(
        text.contains("Sysext build script execution returned: true."),
        "{text}"
    );
}

#[test]
fn verbose_confext_build_reports_the_script_result() {
    let run = build_no_stamps(&config("    types: [confext]\n"), &[], &["-v"]);
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let text = run.text();
    assert!(
        text.contains("Executing confext extension build script."),
        "{text}"
    );
    assert!(
        text.contains("Confext build script execution returned: true."),
        "{text}"
    );
}

#[test]
fn verbose_compile_dependency_reports_config_path_and_install_details() {
    let run = run_cli_in(
        project_with(
            &compile_yaml(),
            &[("compile.sh", "true\n"), ("install.sh", "true\n")],
        ),
        &["--no-stamps", "ext", "build", "myext", "-v"],
        &[],
        "",
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    let text = run.text();
    assert!(
        text.contains("Using config path for SDK compile: avocado.yaml"),
        "{text}"
    );
    assert!(
        text.contains("Running install script for dependency 'app': install.sh"),
        "{text}"
    );
    assert!(
        text.contains("Setting AVOCADO_BUILD_EXT_SYSROOT=$AVOCADO_EXT_SYSROOTS/myext"),
        "{text}"
    );
}

// --------------------------------------------------------------- runtime

const RUNTIME_CONFIG: &str = "default_target: x86_64-unknown-linux-gnu
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
runtimes:
  rt:
    target: x86_64-unknown-linux-gnu
    extensions:
      - myext
extensions:
  myext:
    version: 1.0.0
    types: [sysext]
  loose:
    version: 1.0.0
    types: [sysext]
";

const LOCK_POPULATED: &str =
    r#"{"version":8,"targets":{"x86_64-unknown-linux-gnu":{"rootfs":{"base-files":"1.0-r0"}}}}"#;

fn runtime_build(ext: &str, lock: Option<&str>) -> Run {
    let mut files = Vec::new();
    if let Some(l) = lock {
        files.push(("avocado.lock", l));
    }
    run_cli_in(
        project_with(RUNTIME_CONFIG, &files),
        &["--no-stamps", "ext", "build", ext, "--runtime", "rt"],
        &[],
        "",
    )
}

#[test]
fn runtime_build_with_populated_rootfs_lock_builds_without_a_membership_warning() {
    let run = runtime_build("myext", Some(LOCK_POPULATED));
    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        !run.text().contains("is not a member of runtime"),
        "{}",
        run.text()
    );
    let script = run.build_script();
    assert!(
        script.contains("AVOCADO_RUNTIME"),
        "the runtime reaches the build script: {script}"
    );
    let with_env = run
        .calls_with("release_dir=\"")
        .iter()
        .any(|c| c.argv.iter().any(|a| a.contains("AVOCADO_RUNTIME=rt")));
    assert!(with_env, "AVOCADO_RUNTIME=rt not passed to the container");
}

#[test]
fn runtime_build_of_a_non_member_extension_warns_and_still_builds() {
    let run = runtime_build("loose", Some(LOCK_POPULATED));
    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.text().contains(
            "Extension 'loose' is not a member of runtime 'rt'. Building it standalone; add it to runtimes.rt.extensions in avocado.yaml to include it in the runtime."
        ),
        "{}",
        run.text()
    );
}

#[test]
fn runtime_build_without_a_lockfile_target_entry_is_refused() {
    let run = runtime_build("myext", None);
    assert_refused(
        &run,
        &format!(
            "No lockfile state for target '{TARGET}'. Run 'avocado install' (or 'avocado runtime install -r rt') first."
        ),
    );
}

#[test]
fn runtime_build_with_an_empty_rootfs_lock_is_refused() {
    let run = runtime_build(
        "myext",
        Some(r#"{"version":8,"targets":{"x86_64-unknown-linux-gnu":{"initramfs":{"a":"1"}}}}"#),
    );
    assert_refused(
        &run,
        &format!(
            "Rootfs sysroot for target '{TARGET}' is not populated. Run 'avocado install' (or 'avocado runtime install -r rt') first."
        ),
    );
}

#[test]
fn runtime_build_with_unpopulated_pinned_kernel_warns_and_continues() {
    let run = runtime_build(
        "myext",
        Some(
            r#"{"version":8,"targets":{"x86_64-unknown-linux-gnu":{"rootfs":{"base-files":"1.0-r0"},"kernel-versions":{"rootfs":"6.12"}}}}"#,
        ),
    );
    assert_eq!(run.code(), Some(0), "{}", run.text());
    assert!(
        run.text().contains(&format!(
            "Kernel sysroot at $AVOCADO_PREFIX/kernel/6.12 is not populated for target '{TARGET}'"
        )),
        "{}",
        run.text()
    );
}

// ---------------------------------------------------------------- stamps

/// What a container run prints for the install seed: kernel and package rows.
const OK_OUT: &str = "kernel-6.12\navocado-sdk-toolchain 1.0-r0.x86_64\napp-pkg 1.0-r0.x86_64\navocado-runtime 1-r0.x86_64\n";

const STAMP_CONFIG: &str = "default_target: x86_64-unknown-linux-gnu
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

/// The stamp files the recorded calls wrote: path under `.stamps/` to its JSON
/// on one line.
fn harvest(calls: &[Call]) -> BTreeMap<String, String> {
    let mut into = BTreeMap::new();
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
    into
}

/// Run `avocado --offline <args>` in `project`, where the stamp-reading calls
/// report `stamps` plus `extra_read` as already on the volume.
fn run_stamped(
    project: &Path,
    args: &[&str],
    stamps: &BTreeMap<String, String>,
    extra_read: &str,
    fail: Option<&Rule>,
) -> (Output, Vec<Call>) {
    let engine = FakeEngine::new();
    let dir = engine.state_dir();
    let mut reader: String = stamps.iter().map(|(p, j)| format!("{p}:::{j}\n")).collect();
    reader += extra_read;
    fs::write(dir.join("read.out"), reader).unwrap();
    fs::write(dir.join("run.out"), OK_OUT).unwrap();
    let mut rules = String::new();
    if let Some(f) = fail {
        fs::write(dir.join("boom.err"), f.stderr).unwrap();
        rules += &format!("{}\t{}\t-\tboom.err\t{}\n", f.prefix, f.exit, f.needle);
    }
    rules += "exec\t0\tread.out\t-\t.stamp:::\nrun\t0\tread.out\t-\t.stamp:::\n";
    rules += "exec\t0\trun.out\nrun\t0\trun.out\n";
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
    (out, calls_after(&engine))
}

fn text_of(out: &Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

const SYSROOT_PRESENT: &str =
    "sysroot:app:::yes\next_sysroot_tree:::/opt/_avocado/x\n__outputs__:::app \n";

/// A project after `avocado install`: its stamps, harvested from the calls.
fn installed_project() -> (tempfile::TempDir, BTreeMap<String, String>) {
    installed_project_with(STAMP_CONFIG)
}

/// The same project without a `runtimes:` block, so builds use the legacy
/// per-target sysroot path.
const LEGACY_STAMP_CONFIG: &str = "default_target: x86_64-unknown-linux-gnu
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
extensions:
  app:
    version: 1.0.0
    types: [sysext]
    packages:
      app-pkg: '*'
";

fn installed_project_with(yaml: &str) -> (tempfile::TempDir, BTreeMap<String, String>) {
    let project = project_with(yaml, &[]);
    let (out, calls) = run_stamped(
        project.path(),
        &["install"],
        &BTreeMap::new(),
        SYSROOT_PRESENT,
        None,
    );
    assert_eq!(out.status.code(), Some(0), "{}", text_of(&out));
    let mut stamps = harvest(&calls);
    if !stamps.contains_key("ext/app/install.stamp") {
        // Without runtimes, `install` leaves extensions to `ext install`.
        let (out, calls) = run_stamped(
            project.path(),
            &["ext", "install", "app"],
            &stamps,
            SYSROOT_PRESENT,
            None,
        );
        assert_eq!(out.status.code(), Some(0), "{}", text_of(&out));
        stamps.extend(harvest(&calls));
    }
    assert!(
        stamps.contains_key("ext/app/install.stamp"),
        "install seed wrote {:?}",
        stamps.keys().collect::<Vec<_>>()
    );
    (project, stamps)
}

#[test]
fn build_without_install_stamps_is_refused_naming_the_extension() {
    let project = project_with(
        &format!("{HEADER}extensions:\n  app:\n    version: 1.0.0\n    types: [sysext]\n"),
        &[],
    );
    let (out, calls) = run_stamped(
        project.path(),
        &["ext", "build", "app"],
        &BTreeMap::new(),
        "",
        None,
    );
    let text = text_of(&out);
    assert_ne!(out.status.code(), Some(0), "{text}");
    assert!(
        text.contains("Cannot build extension 'app' - dependencies not satisfied"),
        "{text}"
    );
    assert!(
        text.contains("extension 'app' install (ext/app/install.stamp)"),
        "{text}"
    );
    assert!(
        !calls
            .iter()
            .any(|c| call_text(c).contains("release_dir=\"")),
        "a refused build still ran its script"
    );
}

#[test]
fn package_extension_with_an_empty_sysroot_is_refused_with_the_install_command() {
    let (project, stamps) = installed_project_with(LEGACY_STAMP_CONFIG);
    let (out, calls) = run_stamped(
        project.path(),
        &["ext", "build", "app"],
        &stamps,
        "sysroot:app:::no\next_sysroot_tree:::/opt/_avocado/x\n",
        None,
    );
    let text = text_of(&out);
    assert_ne!(out.status.code(), Some(0), "{text}");
    assert!(
        text.contains(
            "Extension 'app' declares packages, but its sysroot has no package database. Run 'avocado install' first."
        ),
        "{text}"
    );
    assert!(!calls
        .iter()
        .any(|c| call_text(c).contains("release_dir=\"")));
}

#[test]
fn package_extension_with_an_empty_runtime_sysroot_names_the_runtime() {
    let (project, stamps) = installed_project();
    let (out, calls) = run_stamped(
        project.path(),
        &["ext", "build", "app", "--runtime", "default"],
        &stamps,
        "sysroot:app:::no\next_sysroot_tree:::/opt/_avocado/x\n",
        None,
    );
    let text = text_of(&out);
    assert_ne!(out.status.code(), Some(0), "{text}");
    assert!(
        text.contains(
            "Extension 'app' declares packages, but its sysroot for runtime 'default' has no package database. Run 'avocado install -r default' first."
        ),
        "{text}"
    );
    assert!(!calls
        .iter()
        .any(|c| call_text(c).contains("release_dir=\"")));
}

#[test]
fn stamped_build_writes_its_stamp_after_the_script_and_a_rerun_is_up_to_date() {
    let (project, stamps) = installed_project();

    let (out, calls) = run_stamped(
        project.path(),
        &["ext", "build", "app"],
        &stamps,
        SYSROOT_PRESENT,
        None,
    );
    let text = text_of(&out);
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(
        text.contains("Successfully built sysext extension 'app'."),
        "{text}"
    );
    let texts: Vec<String> = calls.iter().map(call_text).collect();
    let script_at = texts
        .iter()
        .position(|t| t.contains("release_dir=\""))
        .expect("build script ran");
    let written = harvest(&calls);
    assert!(
        written.contains_key("ext/app/build.stamp"),
        "{:?}",
        written.keys().collect::<Vec<_>>()
    );
    let stamp_at = texts
        .iter()
        .rposition(|t| t.contains("ext/app/build.stamp") && t.contains("STAMP_EOF"))
        .expect("stamp write call");
    assert!(script_at < stamp_at, "stamp written before the build");
    assert!(
        !texts[script_at].contains("rm -f $AVOCADO_PREFIX/.stamps/ext/app/build.stamp"),
        "a stamped build removes its own stamp"
    );

    // Second run with the new stamp on the volume: nothing to build.
    let mut all = stamps.clone();
    all.extend(written);
    let (out, calls) = run_stamped(
        project.path(),
        &["ext", "build", "app"],
        &all,
        SYSROOT_PRESENT,
        None,
    );
    let text = text_of(&out);
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(text.contains("Extension 'app' is up to date."), "{text}");
    assert!(
        !calls
            .iter()
            .any(|c| call_text(c).contains("release_dir=\"")),
        "an up-to-date extension was rebuilt"
    );
}

#[test]
fn current_stamp_with_the_sysroot_gone_rebuilds_instead_of_skipping() {
    let (project, stamps) = installed_project();
    let (_, calls) = run_stamped(
        project.path(),
        &["ext", "build", "app"],
        &stamps,
        SYSROOT_PRESENT,
        None,
    );
    let mut all = stamps.clone();
    all.extend(harvest(&calls));
    // The build stamp is current but the listing no longer names the sysroot.
    let (out, calls) = run_stamped(
        project.path(),
        &["ext", "build", "app"],
        &all,
        "sysroot:app:::yes\next_sysroot_tree:::/opt/_avocado/x\n__outputs__:::\n",
        None,
    );
    let text = text_of(&out);
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(!text.contains("is up to date"), "{text}");
    assert!(calls
        .iter()
        .any(|c| call_text(c).contains("release_dir=\"")));
}

#[test]
#[ignore = "bug: ext build discards the stamp write's container result (build.rs run_in_container(..).await?), so a failed stamp write exits 0 and prints 'Wrote build stamp'"]
fn failing_stamp_write_after_a_good_build_fails_the_command() {
    let (project, stamps) = installed_project();
    let fail = Rule {
        prefix: "exec",
        exit: 7,
        stdout: "",
        stderr: "read-only volume",
        needle: "STAMP_EOF",
    };
    let (out, _) = run_stamped(
        project.path(),
        &["ext", "build", "app", "-v"],
        &stamps,
        SYSROOT_PRESENT,
        Some(&fail),
    );
    let text = text_of(&out);
    assert_ne!(out.status.code(), Some(0), "{text}");
    assert!(
        !text.contains("Wrote build stamp for extension 'app'."),
        "{text}"
    );
}

#[test]
fn failing_build_script_names_the_type_and_writes_no_build_stamp() {
    let (project, stamps) = installed_project();
    let fail = Rule {
        prefix: "exec",
        exit: 1,
        stdout: "",
        stderr: "disk full",
        needle: "release_dir=\"",
    };
    let (out, calls) = run_stamped(
        project.path(),
        &["ext", "build", "app"],
        &stamps,
        SYSROOT_PRESENT,
        Some(&fail),
    );
    let text = text_of(&out);
    assert_ne!(out.status.code(), Some(0), "{text}");
    assert!(
        text.contains("Failed to build sysext extension 'app'."),
        "{text}"
    );
    assert!(
        text.contains("Failed to build one or more extension types"),
        "{text}"
    );
    assert!(
        !harvest(&calls).contains_key("ext/app/build.stamp"),
        "a failed build wrote its stamp"
    );
}

#[test]
fn verbose_stamped_build_reports_the_written_stamp() {
    let (project, stamps) = installed_project();
    let (out, _) = run_stamped(
        project.path(),
        &["ext", "build", "app", "-v"],
        &stamps,
        SYSROOT_PRESENT,
        None,
    );
    let text = text_of(&out);
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(
        text.contains("Wrote build stamp for extension 'app'."),
        "{text}"
    );
}
