//! `avocado runtime provision` and `avocado runtime deploy` end to end.
//!
//! Every test runs the built binary against the recording fake `docker` in
//! tests/support (and, for `--runs-on`, the fake `ssh`), so no container
//! daemon, device or network is involved. Provisioning is only ever the fake
//! engine or `--dry-run`; deploy never reaches a device because the container
//! that would ssh to it is the fake.
//!
//! What is asserted is what the commands observably do: the exit code, the
//! exact message, the environment and scripts the recorded container calls
//! were handed, and the files left in the project.

#[path = "common/fake_engine.rs"]
mod fake_engine;

use avocado_cli::utils::stamps::{Stamp, StampInputs, StampOutputs, StampRequirement};
use fake_engine::{Call, FakeEngine};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;

const TARGET: &str = "x86_64-unknown-linux-gnu";
const UUID: &str = "11111111-2222-3333-4444-555555555555";

/// What every container run prints unless a rule says otherwise.
const RUN_STDOUT: &str = "kernel-6.12\navocado-sdk-toolchain 1.0-r0.x86_64\n";

/// A project with the runtime `default`; `extra_runtime` is indented under it,
/// `top` goes before `runtimes:` at the top level.
fn config(top: &str, extra_runtime: &str) -> String {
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
{extra_runtime}extensions: {{}}
"
    )
}

fn plain_config() -> String {
    config("", "")
}

/// One fake-docker rule: a call whose arguments start with `prefix` and carry
/// `needle` gets `exit`, `stdout` and `stderr`.
struct Rule {
    prefix: &'static str,
    needle: &'static str,
    exit: i32,
    stdout: String,
    stderr: String,
}

fn rule(needle: &'static str, exit: i32, stdout: &str, stderr: &str) -> Vec<Rule> {
    // Container steps reach the fake as `run` (a one-shot container) or
    // `exec` (the project's session container); a rule answers both.
    ["exec", "run"]
        .into_iter()
        .map(|prefix| Rule {
            prefix,
            needle,
            exit,
            stdout: stdout.to_string(),
            stderr: stderr.to_string(),
        })
        .collect()
}

struct Project {
    engine: FakeEngine,
    dir: tempfile::TempDir,
}

/// A fresh project holding `yaml` and a fake engine answering `rules` first,
/// then every other `run`/`exec` with [`RUN_STDOUT`].
fn project(yaml: &str, rules: Vec<Rule>) -> Project {
    let engine = FakeEngine::new();
    let state = engine.state_dir();
    let mut lines = String::new();
    let mut all: Vec<Rule> = rules;
    for prefix in ["exec", "run"] {
        all.push(Rule {
            prefix,
            needle: "",
            exit: 0,
            stdout: RUN_STDOUT.to_string(),
            stderr: String::new(),
        });
    }
    for (n, r) in all.iter().enumerate() {
        let file = |kind: &str, text: &str| {
            if text.is_empty() {
                return "-".to_string();
            }
            let name = format!("r{n}.{kind}");
            fs::write(state.join(&name), text).unwrap();
            name
        };
        let needle = if r.needle.is_empty() { "-" } else { r.needle };
        lines.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\n",
            r.prefix,
            r.exit,
            file("out", &r.stdout),
            file("err", &r.stderr),
            needle
        ));
    }
    fs::write(state.join("rules"), lines).unwrap();
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("avocado.yaml"), yaml).unwrap();
    Project { engine, dir }
}

impl Project {
    fn path(&self) -> &Path {
        self.dir.path()
    }

    /// `avocado --offline <args>` in the project.
    fn avocado(&self, args: &[&str]) -> Output {
        self.avocado_env(args, &[])
    }

    fn avocado_env(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
        let mut argv = vec!["--offline"];
        argv.extend_from_slice(args);
        let mut cmd = self.engine.command(env!("CARGO_BIN_EXE_avocado"), &argv);
        cmd.env("AVOCADO_REPO_URL", "http://127.0.0.1:9")
            .env_remove("AVOCADO_RUNTIME")
            .env_remove("AVOCADO_DEPLOY_REPO_HOST")
            .env_remove("AVOCADO_DEPLOY_REPO_PORT")
            .env_remove("AVOCADO_USB_VIEW")
            .current_dir(self.path());
        for (k, v) in env {
            cmd.env(k, v);
        }
        cmd.output().expect("run avocado")
    }

    /// The recorded calls. A call directory can exist for an instant before its
    /// `argv` does while the engine tears a session container down, so a read
    /// that races it is retried.
    fn calls(&self) -> Vec<Call> {
        for _ in 0..50 {
            let read =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.engine.calls()));
            if let Ok(calls) = read {
                return calls;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        panic!("the recorded calls stayed unreadable");
    }
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn succeeded(out: &Output) -> String {
    assert_eq!(out.status.code(), Some(0), "output: {}", text(out));
    text(out)
}

/// Everything a call was given as text: its arguments and what was piped in.
fn call_text(call: &Call) -> String {
    format!("{}\n{}", call.argv.join("\n"), call.stdin_text())
}

/// The calls whose text holds `needle`.
fn calls_with<'a>(calls: &'a [Call], needle: &str) -> Vec<&'a Call> {
    calls
        .iter()
        .filter(|c| call_text(c).contains(needle))
        .collect()
}

/// The `-e NAME=value` pairs of a call.
fn env_of(call: &Call) -> Vec<(String, String)> {
    call.argv
        .windows(2)
        .filter(|p| p[0] == "-e")
        .filter_map(|p| p[1].split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

/// Every value of the variable `name` across a call's `-e` flags.
fn values(call: &Call, name: &str) -> Vec<String> {
    env_of(call)
        .into_iter()
        .filter(|(k, _)| k == name)
        .map(|(_, v)| v)
        .collect()
}

/// The value `docker` ends up with: the last of a repeated `-e`.
fn effective(call: &Call, name: &str) -> Option<String> {
    values(call, name).pop()
}

/// The one container call that runs the provision script.
fn provision_call(calls: &[Call]) -> &Call {
    let found = calls_with(calls, "PROVISION_VAR_SRC=");
    assert_eq!(found.len(), 1, "provision script calls: {found:?}");
    found[0]
}

// ===========================================================================
// provision
// ===========================================================================

const PROVISION: [&str; 3] = ["runtime", "provision", "default"];

#[test]
fn provision_hands_the_script_its_derived_environment_and_reports_success() {
    let p = project(&plain_config(), vec![]);
    let out = p.avocado(&[&["--no-stamps"][..], &PROVISION].concat());
    let said = succeeded(&out);
    assert!(
        said.contains("Provisioning runtime 'default'"),
        "output: {said}"
    );
    assert!(
        said.contains("Successfully provisioned runtime 'default'"),
        "output: {said}"
    );

    let calls = p.calls();
    let run = provision_call(&calls);
    let expected = [
        ("AVOCADO_TARGET", TARGET.to_string()),
        ("AVOCADO_RUNTIME_NAME", "default".to_string()),
        ("AVOCADO_RUNTIME", "default".to_string()),
        ("AVOCADO_RUNTIME_VERSION", "0.1.0".to_string()),
        ("AVOCADO_DISTRO_VERSION", "0.1.0".to_string()),
        (
            "AVOCADO_RUNTIME_BUILD_DIR",
            format!("/opt/_avocado/{TARGET}/runtimes/default"),
        ),
        ("AVOCADO_PROVISION_FORCE", "0".to_string()),
        ("AVOCADO_USB_PASSTHROUGH", "1".to_string()),
    ];
    for (name, want) in expected {
        assert_eq!(
            effective(run, name),
            Some(want),
            "{name} in {:?}",
            env_of(run)
        );
    }
    assert!(
        call_text(run).contains(&format!(
            "Running SDK lifecycle hook 'avocado-provision' for 'default'.\"\navocado-provision-{TARGET} default"
        )),
        "the script runs the platform hook"
    );
    assert!(
        values(run, "AVOCADO_PROVISION_DRY_RUN").is_empty(),
        "a real run must not export the dry-run flag: {:?}",
        env_of(run)
    );
    assert!(
        values(run, "AVOCADO_PROVISION_OUT").is_empty(),
        "no --out, no output path: {:?}",
        env_of(run)
    );
}

#[test]
fn provision_force_exports_the_confirmation_even_against_an_env_claim() {
    let p = project(&plain_config(), vec![]);
    let out = p.avocado(&["--no-stamps", "runtime", "provision", "default", "--force"]);
    succeeded(&out);
    let calls = p.calls();
    assert_eq!(
        values(provision_call(&calls), "AVOCADO_PROVISION_FORCE"),
        ["1"]
    );

    // Without --force a caller's `--env` must not claim a confirmation that
    // did not happen.
    let p = project(&plain_config(), vec![]);
    let out = p.avocado(&[
        "--no-stamps",
        "runtime",
        "provision",
        "default",
        "--env",
        "AVOCADO_PROVISION_FORCE=1",
    ]);
    succeeded(&out);
    let calls = p.calls();
    assert_eq!(
        values(provision_call(&calls), "AVOCADO_PROVISION_FORCE"),
        ["0"]
    );
}

#[test]
fn provision_passes_out_path_and_caller_env_to_the_script() {
    let p = project(&plain_config(), vec![]);
    let out = p.avocado(&[
        "--no-stamps",
        "runtime",
        "provision",
        "default",
        "--out",
        "images/out",
        "--env",
        "MY_BOARD_ID=b-7",
        "--verbose",
    ]);
    let said = succeeded(&out);
    assert!(said.contains("Executing provision script."), "{said}");
    let calls = p.calls();
    let run = provision_call(&calls);
    assert_eq!(
        values(run, "AVOCADO_PROVISION_OUT"),
        ["/opt/src/images/out"]
    );
    assert_eq!(values(run, "MY_BOARD_ID"), ["b-7"]);
    assert_eq!(values(run, "AVOCADO_VERBOSE"), ["1"]);
}

#[test]
fn provision_fails_with_the_cause_when_the_script_exits_nonzero_and_writes_no_stamp() {
    let p = project(
        &plain_config(),
        rule("PROVISION_VAR_SRC=", 1, "", "stone: flash failed"),
    );
    let out = p.avocado(&[&["--no-stamps"][..], &PROVISION].concat());
    assert_ne!(out.status.code(), Some(0), "output: {}", text(&out));
    let said = text(&out);
    assert!(said.contains("Failed to provision runtime"), "{said}");
    assert!(!said.contains("Successfully provisioned"), "{said}");
    let calls = p.calls();
    assert!(
        calls_with(&calls, "provision.stamp").is_empty(),
        "a failed provision must not be stamped"
    );
}

#[test]
fn provision_reports_an_unknown_runtime_by_name() {
    let p = project(&plain_config(), vec![]);
    let out = p.avocado(&["--no-stamps", "runtime", "provision", "nope"]);
    assert_ne!(out.status.code(), Some(0));
    let said = text(&out);
    assert!(said.contains("nope"), "output: {said}");
    assert!(
        calls_with(&p.calls(), "PROVISION_VAR_SRC=").is_empty(),
        "no provision container may start for an unknown runtime"
    );
}

// ---------------------------------------------------------------------------
// stamps
// ---------------------------------------------------------------------------

/// The batch stamp read answers with these stamps (path under `.stamps/` to
/// JSON), the way the volume would.
fn stamp_reader(stamps: &[(String, String)]) -> String {
    stamps.iter().map(|(p, j)| format!("{p}:::{j}\n")).collect()
}

/// One line, as the reading script prints it (`tr -d '\n'`).
fn one_line(json: String) -> String {
    json.replace('\n', "")
}

fn runtime_build_stamp() -> (String, String) {
    let req = StampRequirement::runtime_build("default");
    let stamp = Stamp::runtime_build(
        "default",
        TARGET,
        StampInputs::new("cfg".to_string()),
        StampOutputs::default(),
    );
    (req.relative_path(), one_line(stamp.to_json().unwrap()))
}

#[test]
fn provision_without_a_build_stamp_stops_before_the_script_and_names_the_runtime() {
    let p = project(&plain_config(), vec![]);
    let out = p.avocado(&PROVISION);
    assert_ne!(out.status.code(), Some(0), "output: {}", text(&out));
    let said = text(&out);
    assert!(
        said.contains("Cannot provision runtime 'default'"),
        "output: {said}"
    );
    assert!(
        calls_with(&p.calls(), "PROVISION_VAR_SRC=").is_empty(),
        "provision must not start without its prerequisites"
    );
}

#[test]
fn provision_stamp_check_failing_in_the_container_says_how_to_skip_it() {
    let p = project(&plain_config(), rule(":::", 1, "", "mount denied"));
    let out = p.avocado(&PROVISION);
    assert_ne!(out.status.code(), Some(0), "output: {}", text(&out));
    let said = text(&out);
    assert!(
        said.contains("Failed to check stamps: container command failed"),
        "output: {said}"
    );
    assert!(said.contains("--no-stamps"), "output: {said}");
}

#[test]
fn provision_with_current_stamps_writes_its_own_stamp_after_the_script() {
    let (path, json) = runtime_build_stamp();
    let sdk = {
        let req = StampRequirement::sdk_install();
        let stamp = Stamp::sdk_install(
            TARGET,
            StampInputs::new("cfg".to_string()),
            StampOutputs::default(),
        );
        (req.relative_path(), one_line(stamp.to_json().unwrap()))
    };
    let p = project(
        &plain_config(),
        rule(":::", 0, &stamp_reader(&[sdk, (path, json)]), ""),
    );
    let out = p.avocado(&[&PROVISION[..], &["--verbose"]].concat());
    let said = succeeded(&out);
    assert!(
        said.contains("Successfully provisioned runtime 'default'"),
        "output: {said}"
    );
    assert!(
        said.contains("Wrote provision stamp for runtime 'default'."),
        "output: {said}"
    );
    let calls = p.calls();
    let provision_at = calls
        .iter()
        .position(|c| call_text(c).contains("PROVISION_VAR_SRC="))
        .expect("provision script ran");
    let stamp_at = calls
        .iter()
        .position(|c| call_text(c).contains("provision.stamp"))
        .expect("a provision stamp was written");
    assert!(
        stamp_at > provision_at,
        "the stamp is written after the script succeeded"
    );
}

// ---------------------------------------------------------------------------
// --dry-run
// ---------------------------------------------------------------------------

const STONE_NEEDLE: &str = "__AVOCADO_NO_STONE__";

/// A project whose SDK volume is already recorded, as after `avocado install`:
/// the dry-run gate reads the staged manifest out of that volume.
fn installed_project(yaml: &str, rules: Vec<Rule>) -> Project {
    let p = project(yaml, rules);
    let state = serde_json::json!({
        "volume_name": "avo-test-volume",
        "source_path": p.path().display().to_string(),
        "container_tool": "docker",
    });
    fs::write(p.path().join(".avocado-state"), state.to_string()).unwrap();
    p
}

fn manifest(dry_run: &str) -> String {
    format!(
        r#"{{"runtime":{{"provision_default":"ufs"}},"provision":{{"profiles":{{"ufs":{{"config":{{"dry_run":{dry_run}}}}}}}}}}}"#
    )
}

#[test]
fn dry_run_with_a_supporting_profile_runs_the_script_flagged_and_stamps_nothing() {
    let p = installed_project(
        &plain_config(),
        rule(STONE_NEEDLE, 0, &manifest("true"), ""),
    );
    let out = p.avocado(&[
        "--no-stamps",
        "runtime",
        "provision",
        "default",
        "--dry-run",
    ]);
    let said = succeeded(&out);
    assert!(
        said.contains(
            "Dry run complete: nothing was written and the runtime was not marked provisioned"
        ),
        "output: {said}"
    );
    assert!(!said.contains("Successfully provisioned"), "{said}");
    let calls = p.calls();
    let run = provision_call(&calls);
    assert_eq!(values(run, "AVOCADO_PROVISION_DRY_RUN"), ["1"]);
    assert!(calls_with(&calls, "provision.stamp").is_empty());
}

#[test]
fn dry_run_cannot_be_switched_off_by_a_caller_env_value() {
    let p = installed_project(
        &plain_config(),
        rule(STONE_NEEDLE, 0, &manifest("true"), ""),
    );
    let out = p.avocado(&[
        "--no-stamps",
        "runtime",
        "provision",
        "default",
        "--dry-run",
        "--env",
        "AVOCADO_PROVISION_DRY_RUN=0",
    ]);
    succeeded(&out);
    let calls = p.calls();
    assert_eq!(
        values(provision_call(&calls), "AVOCADO_PROVISION_DRY_RUN"),
        ["1"]
    );
}

#[test]
fn dry_run_is_refused_for_a_profile_that_does_not_declare_support_before_any_script_runs() {
    let p = installed_project(
        &plain_config(),
        rule(STONE_NEEDLE, 0, &manifest("false"), ""),
    );
    let out = p.avocado(&[
        "--no-stamps",
        "runtime",
        "provision",
        "default",
        "--dry-run",
    ]);
    assert_ne!(out.status.code(), Some(0), "output: {}", text(&out));
    let said = text(&out);
    assert!(
        said.contains("--dry-run is not supported by provision profile 'ufs'"),
        "output: {said}"
    );
    assert!(calls_with(&p.calls(), "PROVISION_VAR_SRC=").is_empty());
}

#[test]
fn dry_run_without_a_staged_manifest_tells_the_user_to_build_first() {
    let p = installed_project(
        &plain_config(),
        rule(STONE_NEEDLE, 0, "__AVOCADO_NO_STONE__\n", ""),
    );
    let out = p.avocado(&[
        "--no-stamps",
        "runtime",
        "provision",
        "default",
        "--dry-run",
    ]);
    assert_ne!(out.status.code(), Some(0), "output: {}", text(&out));
    let said = text(&out);
    assert!(
        said.contains(&format!(
            "no staged manifest at /opt/_avocado/{TARGET}/runtimes/default/stone/manifest.json"
        )) || said.contains("no staged manifest at"),
        "output: {said}"
    );
    assert!(
        said.contains("Run `avocado build` for runtime 'default' first."),
        "{said}"
    );
    assert!(calls_with(&p.calls(), "PROVISION_VAR_SRC=").is_empty());
}

#[test]
fn dry_run_reading_the_manifest_failing_in_the_container_is_reported_with_its_stderr() {
    let p = installed_project(&plain_config(), rule(STONE_NEEDLE, 3, "", "volume gone"));
    let out = p.avocado(&[
        "--no-stamps",
        "runtime",
        "provision",
        "default",
        "--dry-run",
    ]);
    assert_ne!(out.status.code(), Some(0), "output: {}", text(&out));
    let said = text(&out);
    assert!(
        said.contains("--dry-run cannot be verified, stone manifest could not be read"),
        "output: {said}"
    );
    assert!(said.contains("volume gone"), "output: {said}");
}

#[test]
fn dry_run_is_refused_when_container_args_would_inject_stone_include_paths() {
    let p = installed_project(
        &plain_config(),
        rule(STONE_NEEDLE, 0, &manifest("true"), ""),
    );
    let out = p.avocado(&[
        "--no-stamps",
        "runtime",
        "provision",
        "default",
        "--dry-run",
        "--container-arg",
        "-e AVOCADO_STONE_INCLUDE_PATHS=/evil",
    ]);
    assert_ne!(out.status.code(), Some(0), "output: {}", text(&out));
    assert!(
        text(&out).contains("--dry-run cannot be verified with stone include paths set"),
        "output: {}",
        text(&out)
    );
    assert!(calls_with(&p.calls(), "PROVISION_VAR_SRC=").is_empty());
}

// ---------------------------------------------------------------------------
// profiles and the state file
// ---------------------------------------------------------------------------

fn profile_config(live_devices: bool) -> String {
    let container = if live_devices {
        "    container:\n      live_devices: true\n"
    } else {
        ""
    };
    config(
        &format!("provision_profiles:\n  usb:\n    state_file: .avocado/usb.state\n{container}"),
        "",
    )
}

#[test]
fn provision_with_a_profile_copies_an_existing_state_file_in_and_back_out() {
    let p = project(&profile_config(false), vec![]);
    fs::create_dir_all(p.path().join(".avocado")).unwrap();
    fs::write(p.path().join(".avocado/usb.state"), "state-v1").unwrap();
    let out = p.avocado(&[
        "--no-stamps",
        "runtime",
        "provision",
        "default",
        "--profile",
        "usb",
    ]);
    succeeded(&out);
    let calls = p.calls();
    let run = provision_call(&calls);
    let container_state =
        &format!("/opt/_avocado/{TARGET}/output/runtimes/default/provision-state.state");
    assert_eq!(
        values(run, "AVOCADO_PROVISION_STATE"),
        std::slice::from_ref(container_state)
    );
    let copy_in = calls_with(
        &calls,
        &format!("cp '/opt/src/.avocado/usb.state' '{container_state}'"),
    );
    assert_eq!(copy_in.len(), 1, "state copied into the volume once");
    let copy_out = calls_with(
        &calls,
        &format!("cp '{container_state}' '/opt/src/.avocado/usb.state'"),
    );
    assert_eq!(copy_out.len(), 1, "state copied back to the project once");
    let provision_at = calls
        .iter()
        .position(|c| call_text(c).contains("PROVISION_VAR_SRC="))
        .unwrap();
    let in_at = calls
        .iter()
        .position(|c| call_text(c).contains("cp '/opt/src/.avocado/usb.state'"))
        .unwrap();
    let out_at = calls
        .iter()
        .position(|c| call_text(c).contains(&format!("cp '{container_state}' '/opt/src")))
        .unwrap();
    assert!(in_at < provision_at && provision_at < out_at);
}

#[test]
fn provision_with_a_profile_and_no_state_file_starts_fresh_and_copies_nothing_in() {
    let p = project(&profile_config(false), vec![]);
    let out = p.avocado(&[
        "--no-stamps",
        "runtime",
        "provision",
        "default",
        "--profile",
        "usb",
        "--verbose",
    ]);
    let said = succeeded(&out);
    assert!(said.contains("No existing state file at"), "output: {said}");
    assert!(
        calls_with(&p.calls(), "cp '/opt/src/.avocado/usb.state'").is_empty(),
        "nothing to copy in"
    );
}

#[test]
fn dry_run_leaves_the_host_state_file_alone() {
    let p = installed_project(
        &profile_config(false),
        rule(STONE_NEEDLE, 0, &manifest("true").replace("ufs", "usb"), ""),
    );
    fs::create_dir_all(p.path().join(".avocado")).unwrap();
    fs::write(p.path().join(".avocado/usb.state"), "state-v1").unwrap();
    let out = p.avocado(&[
        "--no-stamps",
        "runtime",
        "provision",
        "default",
        "--profile",
        "usb",
        "--dry-run",
    ]);
    succeeded(&out);
    assert!(
        calls_with(&p.calls(), "' '/opt/src/.avocado/usb.state'").is_empty(),
        "a dry run must not copy the container's state over the host's"
    );
}

#[test]
fn provision_refuses_a_live_devices_profile_under_hub_usb_scoping() {
    let p = project(&profile_config(true), vec![]);
    let out = p.avocado_env(
        &[
            "--no-stamps",
            "runtime",
            "provision",
            "default",
            "--profile",
            "usb",
        ],
        &[("AVOCADO_USB_VIEW", "job-42")],
    );
    assert_ne!(out.status.code(), Some(0), "output: {}", text(&out));
    let said = text(&out);
    assert!(
        said.contains("provision profile 'usb' sets container.live_devices"),
        "output: {said}"
    );
    assert!(said.contains("AVOCADO_USB_VIEW=job-42"), "output: {said}");
    assert!(calls_with(&p.calls(), "PROVISION_VAR_SRC=").is_empty());
}

#[test]
fn provision_runs_a_live_devices_profile_when_there_is_no_hub_scoping() {
    let p = project(&profile_config(true), vec![]);
    let out = p.avocado(&[
        "--no-stamps",
        "runtime",
        "provision",
        "default",
        "--profile",
        "usb",
    ]);
    succeeded(&out);
    let calls = p.calls();
    let run = provision_call(&calls);
    assert!(
        run.argv
            .windows(2)
            .any(|w| w[0] == "-v" && w[1] == "/dev:/dev"),
        "live_devices binds /dev: {:?}",
        run.argv
    );
}

// ---------------------------------------------------------------------------
// extensions: AVOCADO_EXT_LIST
// ---------------------------------------------------------------------------

fn ext_config(dep: &str, ext_body: &str) -> String {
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
    packages:
      app:
{dep}extensions:
  app:{ext_body}
"
    )
}

#[test]
fn provision_lists_extensions_by_their_pinned_versions_in_declaration_order() {
    let yaml = ext_config(
        "        extensions: app\n        vsn: 2.5.0\n",
        "\n    version: 1.0.0",
    );
    let p = project(&yaml, vec![]);
    let out = p.avocado(&[&["--no-stamps"][..], &PROVISION].concat());
    succeeded(&out);
    let calls = p.calls();
    assert_eq!(
        values(provision_call(&calls), "AVOCADO_EXT_LIST"),
        ["app-2.5.0"]
    );
}

#[test]
fn provision_takes_a_wildcard_extension_version_from_the_installed_rpm() {
    let yaml = ext_config("        extensions: app\n        vsn: '*'\n", " {}");
    let p = project(&yaml, rule("--queryformat", 0, "3.1.4\n", ""));
    let out = p.avocado(&[&["--no-stamps"][..], &PROVISION, &["--verbose"]].concat());
    let said = succeeded(&out);
    assert!(
        said.contains("Resolved extension 'app' to version '3.1.4' from RPM database"),
        "output: {said}"
    );
    let calls = p.calls();
    assert_eq!(
        values(provision_call(&calls), "AVOCADO_EXT_LIST"),
        ["app-3.1.4"]
    );
}

#[test]
fn provision_without_a_pin_falls_back_to_the_extension_version_in_the_config() {
    let yaml = ext_config("        extensions: app\n", "\n    version: 1.0.0");
    let p = project(&yaml, vec![]);
    let out = p.avocado(&[&["--no-stamps"][..], &PROVISION].concat());
    succeeded(&out);
    let calls = p.calls();
    assert_eq!(
        values(provision_call(&calls), "AVOCADO_EXT_LIST"),
        ["app-1.0.0"]
    );
}

#[test]
fn provision_fails_naming_the_extension_when_its_rpm_version_cannot_be_read() {
    let yaml = ext_config("        extensions: app\n        vsn: '*'\n", " {}");
    let p = project(&yaml, rule("--queryformat", 1, "", "rpm: not installed"));
    let out = p.avocado(&[&["--no-stamps"][..], &PROVISION].concat());
    assert_ne!(out.status.code(), Some(0), "output: {}", text(&out));
    let said = text(&out);
    assert!(
        said.contains("Failed to query version for extension 'app' from RPM database"),
        "output: {said}"
    );
    assert!(
        said.contains("Run 'avocado install' first."),
        "output: {said}"
    );
    assert!(calls_with(&p.calls(), "PROVISION_VAR_SRC=").is_empty());
}

// ---------------------------------------------------------------------------
// the lockfile's pinned kernel
// ---------------------------------------------------------------------------

fn write_lock(dir: &Path, kernel_populated: bool, initramfs: Option<&str>) {
    use avocado_cli::utils::lockfile::{LockFile, SysrootType};
    let mut lock = LockFile::new();
    lock.set_kernel_version(TARGET, &SysrootType::Rootfs, "6.12.7");
    if let Some(kver) = initramfs {
        lock.set_kernel_version(TARGET, &SysrootType::Initramfs, kver);
    }
    if kernel_populated {
        lock.set_locked_version(
            TARGET,
            &SysrootType::Kernel("6.12.7".to_string()),
            "kernel-image",
            "6.12.7-r0",
        );
    }
    lock.save(dir).unwrap();
}

#[test]
fn provision_exports_the_kernel_sysroot_image_when_the_pinned_kernel_is_staged() {
    let p = project(&plain_config(), vec![]);
    write_lock(p.path(), true, None);
    let out = p.avocado(&[&["--no-stamps"][..], &PROVISION].concat());
    let said = succeeded(&out);
    assert!(
        !said.contains("Kernel consistency warning"),
        "output: {said}"
    );
    let calls = p.calls();
    let run = provision_call(&calls);
    assert_eq!(values(run, "AVOCADO_PROVISION_KERNEL_VERSION"), ["6.12.7"]);
    assert_eq!(
        values(run, "AVOCADO_PROVISION_KERNEL_IMAGE"),
        [format!("/opt/_avocado/{TARGET}/kernel/6.12.7/Image")]
    );
}

#[test]
fn provision_falls_back_to_the_rootfs_boot_image_and_warns_when_the_kernel_sysroot_is_empty() {
    let p = project(&plain_config(), vec![]);
    write_lock(p.path(), false, None);
    let out = p.avocado(&[&["--no-stamps"][..], &PROVISION].concat());
    let said = succeeded(&out);
    assert!(
        said.contains("Kernel consistency warning before provision"),
        "output: {said}"
    );
    assert!(said.contains("provision will continue"), "output: {said}");
    let calls = p.calls();
    assert_eq!(
        values(provision_call(&calls), "AVOCADO_PROVISION_KERNEL_IMAGE"),
        [format!("/opt/_avocado/{TARGET}/rootfs/boot/Image-6.12.7")]
    );
}

#[test]
fn provision_warns_about_kernel_drift_between_rootfs_and_initramfs_but_continues() {
    let p = project(&plain_config(), vec![]);
    write_lock(p.path(), true, Some("6.6.1"));
    let out = p.avocado(&[&["--no-stamps"][..], &PROVISION].concat());
    let said = succeeded(&out);
    assert!(
        said.contains("Kernel version drift on target"),
        "output: {said}"
    );
    assert!(
        said.contains("Successfully provisioned runtime"),
        "output: {said}"
    );
}

// ---------------------------------------------------------------------------
// signing
// ---------------------------------------------------------------------------

#[test]
fn provision_with_a_signing_key_hands_the_container_the_signing_socket_and_cleans_up() {
    let yaml = config("", "    signing:\n      key: k1\n");
    let p = project(&yaml, vec![]);
    let made = p.avocado(&["signing-keys", "create", "k1"]);
    succeeded(&made);
    let before = p.calls().len();
    let out = p.avocado(&[&["--no-stamps"][..], &PROVISION, &["--verbose"]].concat());
    let said = succeeded(&out);
    assert!(
        said.contains("Starting signing service with key 'k1' using sha256 checksums"),
        "output: {said}"
    );
    let calls = p.calls();
    let run = provision_call(&calls[before..]);
    assert!(
        run.argv
            .iter()
            .any(|a| a.contains("sign.sock") || a.contains("avocado-sign-request")),
        "the signing socket and helper are mounted: {:?}",
        run.argv
    );
}

// ---------------------------------------------------------------------------
// deploy
// ---------------------------------------------------------------------------

const HASH_NEEDLE: &str = "Find the active manifest";
const DEPLOY_NEEDLE: &str = "avocadoctl runtime add";

fn hash_json(root_json: Option<&str>) -> String {
    match root_json {
        Some(root) => format!(
            r#"{{"targets":[{{"name":"manifest.json","sha256":"{}","size":10}}],"root_json":{},"runtime_uuid":"{UUID}"}}"#,
            "ab".repeat(32),
            serde_json::to_string(root).unwrap()
        ),
        None => format!(r#"{{"targets":[],"runtime_uuid":"{UUID}"}}"#),
    }
}

fn deploy_project(hash_out: &str, extra: Vec<Rule>) -> Project {
    let mut rules = rule(HASH_NEEDLE, 0, hash_out, "");
    rules.extend(extra);
    project(&plain_config(), rules)
}

const DEPLOY: [&str; 5] = ["--no-stamps", "runtime", "deploy", "default", "--device"];

fn deploy_args<'a>(device: &'a str, more: &'a [&'a str]) -> Vec<&'a str> {
    let mut v: Vec<&str> = DEPLOY.to_vec();
    v.push(device);
    v.extend_from_slice(more);
    v
}

fn staging(p: &Project) -> PathBuf {
    p.path().join(".avocado/deploy-staging")
}

#[test]
fn deploy_runs_the_three_phases_and_hands_the_device_to_the_script() {
    let p = deploy_project(&hash_json(Some("{\"signed\":{}}")), vec![]);
    let out = p.avocado(&deploy_args("admin@10.0.0.9:2222", &[]));
    let said = succeeded(&out);
    let order = [
        "Deploying runtime 'default' to device 'admin@10.0.0.9:2222'",
        "Phase 1: Collecting artifact hashes...",
        "Phase 2: Generating signed TUF metadata...",
        "Phase 3: Serving update repository and triggering device update...",
        "Successfully deployed runtime 'default' to device 'admin@10.0.0.9:2222'",
    ];
    let mut at = 0;
    for line in order {
        let found = said[at..]
            .find(line)
            .unwrap_or_else(|| panic!("{line:?} missing or out of order in: {said}"));
        at += found + line.len();
    }
    let calls = p.calls();
    let run = calls_with(&calls, DEPLOY_NEEDLE);
    assert_eq!(run.len(), 1, "one deploy script call");
    let script = call_text(run[0]);
    assert!(script.contains("SSH_DEST=\"admin@10.0.0.9\""), "{script}");
    assert!(script.contains("SSH_PORT_ARGS=\"-p 2222\""), "{script}");
    assert!(
        script.contains(&format!("RUNTIME_UUID=\"{UUID}\"")),
        "{script}"
    );
    assert_eq!(
        values(run[0], "AVOCADO_DEPLOY_MACHINE"),
        ["admin@10.0.0.9:2222"]
    );
    assert_eq!(values(run[0], "AVOCADO_RUNTIME"), ["default"]);
    assert_eq!(effective(run[0], "AVOCADO_TARGET").as_deref(), Some(TARGET));
    assert!(
        !staging(&p).exists(),
        "the staging directory is removed after a deploy"
    );
}

#[test]
fn deploy_passes_the_repo_host_and_port_overrides_to_the_container() {
    let p = deploy_project(&hash_json(None), vec![]);
    let out = p.avocado_env(
        &deploy_args("10.0.0.9", &[]),
        &[
            ("AVOCADO_DEPLOY_REPO_HOST", "10.0.2.2"),
            ("AVOCADO_DEPLOY_REPO_PORT", "9191"),
        ],
    );
    succeeded(&out);
    let calls = p.calls();
    let run = calls_with(&calls, DEPLOY_NEEDLE);
    assert_eq!(run.len(), 1);
    assert_eq!(values(run[0], "AVOCADO_DEPLOY_REPO_HOST"), ["10.0.2.2"]);
    assert_eq!(values(run[0], "AVOCADO_DEPLOY_REPO_PORT"), ["9191"]);
}

#[test]
fn deploy_writes_signed_metadata_and_root_json_to_staging_before_the_device_is_checked() {
    // An unusable device is refused after the metadata phase, so the staging
    // directory is still there and shows what Phase 2 produced.
    let p = deploy_project(&hash_json(Some("{\"root\":true}")), vec![]);
    let out = p.avocado(&deploy_args("bad host", &[]));
    assert_ne!(out.status.code(), Some(0), "output: {}", text(&out));
    assert!(
        text(&out).contains("Invalid host in device string 'bad host'"),
        "{}",
        text(&out)
    );
    let dir = staging(&p);
    for file in ["targets.json", "snapshot.json", "timestamp.json"] {
        let body = fs::read_to_string(dir.join(file)).unwrap_or_else(|e| panic!("{file}: {e}"));
        let json: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(
            json.get("signed").is_some(),
            "{file} is TUF metadata: {body}"
        );
    }
    assert!(
        dir.join(format!("delegations/runtime-{UUID}.json"))
            .is_file(),
        "the runtime's delegated targets are staged"
    );
    assert_eq!(
        fs::read_to_string(dir.join("root.json")).unwrap(),
        "{\"root\":true}"
    );
    assert!(
        calls_with(&p.calls(), DEPLOY_NEEDLE).is_empty(),
        "no deploy container starts for a refused device"
    );
}

#[test]
fn deploy_without_root_json_in_the_collection_stages_no_root_json() {
    let p = deploy_project(&hash_json(None), vec![]);
    let out = p.avocado(&deploy_args("bad host", &[]));
    assert_ne!(out.status.code(), Some(0));
    assert!(staging(&p).join("targets.json").is_file());
    assert!(!staging(&p).join("root.json").exists());
}

#[test]
fn deploy_warns_that_a_local_signature_may_not_satisfy_a_connect_server_key() {
    let yaml = config(
        "connect:\n  org: acme\n  project: demo\n  server_key: 0000000000000000000000000000000000000000000000000000000000000000\n",
        "",
    );
    let p = project(&yaml, rule(HASH_NEEDLE, 0, &hash_json(None), ""));
    let out = p.avocado(&deploy_args("10.0.0.9", &[]));
    let said = succeeded(&out);
    assert!(
        said.contains("A locally-signed deploy may be rejected by a device that is claimed by Connect or has received a Connect OTA update"),
        "output: {said}"
    );
    assert!(
        said.contains("Use `--connect-sign` to sign via Connect."),
        "{said}"
    );
}

#[test]
fn deploy_without_a_server_key_does_not_warn_about_connect() {
    let p = deploy_project(&hash_json(None), vec![]);
    let out = p.avocado(&deploy_args("10.0.0.9", &[]));
    let said = succeeded(&out);
    assert!(!said.contains("--connect-sign"), "output: {said}");
}

#[test]
fn deploy_connect_sign_without_a_saved_login_says_how_to_log_in() {
    let p = deploy_project(&hash_json(None), vec![]);
    let out = p.avocado(&deploy_args("10.0.0.9", &["--connect-sign"]));
    assert_ne!(out.status.code(), Some(0), "output: {}", text(&out));
    let said = text(&out);
    assert!(
        said.contains("Phase 2: Signing TUF metadata via Connect..."),
        "{said}"
    );
    assert!(
        said.contains(
            "--connect-sign requires an active Connect session. Run `avocado login` first."
        ),
        "output: {said}"
    );
    assert!(
        said.contains("AVOCADO_CONNECT_TOKEN alone is not read for signing."),
        "output: {said}"
    );
    assert!(calls_with(&p.calls(), DEPLOY_NEEDLE).is_empty());
}

#[test]
fn deploy_hash_collection_failure_carries_the_scripts_own_diagnostics() {
    let p = project(
        &plain_config(),
        rule(
            HASH_NEEDLE,
            1,
            "",
            "ERROR: No root.json found at /x/root.json",
        ),
    );
    let out = p.avocado(&deploy_args("10.0.0.9", &["--verbose"]));
    assert_ne!(out.status.code(), Some(0), "output: {}", text(&out));
    let said = text(&out);
    assert!(
        said.contains("Hash collection failed in the SDK container"),
        "output: {said}"
    );
    assert!(
        said.contains("No root.json found at /x/root.json"),
        "output: {said}"
    );
    assert!(calls_with(&p.calls(), DEPLOY_NEEDLE).is_empty());
}

#[test]
fn deploy_refuses_hash_output_that_is_not_json() {
    let p = project(
        &plain_config(),
        rule(HASH_NEEDLE, 0, "this is not json", ""),
    );
    let out = p.avocado(&deploy_args("10.0.0.9", &[]));
    assert_ne!(out.status.code(), Some(0), "output: {}", text(&out));
    assert!(
        text(&out).contains("Failed to parse hash collection output"),
        "output: {}",
        text(&out)
    );
    assert!(calls_with(&p.calls(), DEPLOY_NEEDLE).is_empty());
}

#[test]
fn deploy_script_failure_is_reported_and_the_staging_directory_is_still_removed() {
    let mut rules = rule(DEPLOY_NEEDLE, 3, "", "ERROR: Device update failed");
    rules.extend(rule(HASH_NEEDLE, 0, &hash_json(None), ""));
    let p = project(&plain_config(), rules);
    let out = p.avocado(&deploy_args("10.0.0.9", &[]));
    assert_ne!(out.status.code(), Some(0), "output: {}", text(&out));
    let said = text(&out);
    assert!(said.contains("Failed to deploy runtime"), "output: {said}");
    assert!(!said.contains("Successfully deployed"), "output: {said}");
    assert!(!staging(&p).exists(), "staging is cleaned up on failure");
}

#[test]
fn deploy_without_a_build_stamp_stops_with_the_runtime_named() {
    let p = project(&plain_config(), vec![]);
    let out = p.avocado(&["runtime", "deploy", "default", "--device", "10.0.0.9"]);
    assert_ne!(out.status.code(), Some(0), "output: {}", text(&out));
    assert!(
        text(&out).contains("Cannot deploy runtime 'default'"),
        "output: {}",
        text(&out)
    );
    assert!(calls_with(&p.calls(), HASH_NEEDLE).is_empty());
}

#[test]
fn deploy_stamp_read_failing_in_the_container_is_reported_as_such() {
    let p = project(&plain_config(), rule(":::", 1, "", "ERROR: cannot mount"));
    let out = p.avocado(&[
        "runtime",
        "deploy",
        "default",
        "--device",
        "10.0.0.9",
        "--verbose",
    ]);
    assert_ne!(out.status.code(), Some(0), "output: {}", text(&out));
    let said = text(&out);
    assert!(
        said.contains("Reading build stamps failed in the SDK container"),
        "output: {said}"
    );
    assert!(said.contains("Full container stderr:"), "output: {said}");
    assert!(calls_with(&p.calls(), HASH_NEEDLE).is_empty());
}

#[test]
fn deploy_with_a_current_build_stamp_goes_on_to_collect_hashes() {
    let (path, json) = runtime_build_stamp();
    let mut rules = rule(":::", 0, &stamp_reader(&[(path, json)]), "");
    rules.extend(rule(HASH_NEEDLE, 0, &hash_json(None), ""));
    let p = project(&plain_config(), rules);
    let out = p.avocado(&["runtime", "deploy", "default", "--device", "10.0.0.9"]);
    let said = succeeded(&out);
    assert!(
        said.contains("Successfully deployed runtime 'default'"),
        "{said}"
    );
}

#[test]
fn deploy_json_output_emits_one_event_per_phase_in_order() {
    let p = deploy_project(&hash_json(None), vec![]);
    let out = p.avocado(&deploy_args("10.0.0.9", &["--output", "json"]));
    succeeded(&out);
    let events: Vec<serde_json::Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    let steps: Vec<(String, String)> = events
        .iter()
        .filter(|e| e["event"] == "step")
        .map(|e| {
            (
                e["name"].as_str().unwrap().to_string(),
                e["status"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    let want: Vec<(String, String)> = [
        ("hash-collection", "running"),
        ("hash-collection", "success"),
        ("metadata-sign", "running"),
        ("metadata-sign", "success"),
        ("deploy", "running"),
        ("deploy", "success"),
    ]
    .iter()
    .map(|(a, b)| (a.to_string(), b.to_string()))
    .collect();
    assert_eq!(steps, want, "events: {events:?}");
    let registered: Vec<&str> = events
        .iter()
        .filter(|e| e["event"] == "task_registered")
        .map(|e| e["name"].as_str().unwrap())
        .collect();
    assert_eq!(registered, ["hash-collection", "metadata-sign", "deploy"]);
}

#[test]
fn deploy_json_output_attaches_the_error_to_the_failed_phase() {
    let p = project(&plain_config(), rule(HASH_NEEDLE, 0, "not json at all", ""));
    let out = p.avocado(&deploy_args("10.0.0.9", &["--output", "json"]));
    assert_ne!(out.status.code(), Some(0));
    let events: Vec<serde_json::Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    let error = events
        .iter()
        .find(|e| e["event"] == "step_error")
        .unwrap_or_else(|| panic!("no step_error in {events:?}"));
    assert_eq!(error["name"], "hash-collection");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .starts_with("Failed to parse hash collection output"),
        "{error}"
    );
    assert!(
        events.iter().any(|e| e["event"] == "step"
            && e["name"] == "hash-collection"
            && e["status"] == "failed"),
        "events: {events:?}"
    );
}

#[test]
fn deploy_kernel_drift_in_the_lockfile_warns_and_continues() {
    let p = deploy_project(&hash_json(None), vec![]);
    write_lock(p.path(), true, Some("6.6.1"));
    let out = p.avocado(&deploy_args("10.0.0.9", &[]));
    let said = succeeded(&out);
    assert!(
        said.contains("Kernel consistency warning before deploy"),
        "{said}"
    );
    assert!(said.contains("deploy will continue"), "{said}");
}

#[test]
fn deploy_refuses_empty_user_and_empty_host_before_any_container_work() {
    for (device, message) in [
        ("@10.0.0.9", "Empty user in device string '@10.0.0.9'"),
        ("root@", "Empty host in device string 'root@'"),
        (":2222", "Empty host in device string ':2222'"),
    ] {
        let p = deploy_project(&hash_json(None), vec![]);
        let arg = format!("--device={device}");
        let out = p.avocado(&["--no-stamps", "runtime", "deploy", "default", &arg]);
        assert_ne!(out.status.code(), Some(0), "{device}: {}", text(&out));
        assert!(text(&out).contains(message), "{device}: {}", text(&out));
        assert!(calls_with(&p.calls(), DEPLOY_NEEDLE).is_empty(), "{device}");
    }
}

#[test]
fn deploy_to_an_unknown_runtime_names_it() {
    let p = deploy_project(&hash_json(None), vec![]);
    let out = p.avocado(&[
        "--no-stamps",
        "runtime",
        "deploy",
        "nope",
        "--device",
        "10.0.0.9",
    ]);
    assert_ne!(out.status.code(), Some(0));
    assert!(text(&out).contains("nope"), "output: {}", text(&out));
    assert!(calls_with(&p.calls(), HASH_NEEDLE).is_empty());
}

#[test]
fn deploy_container_args_reach_the_deploy_container() {
    let p = deploy_project(&hash_json(None), vec![]);
    let out = p.avocado(&deploy_args(
        "10.0.0.9",
        &["--container-arg", "--cap-add=NET_ADMIN"],
    ));
    succeeded(&out);
    // The args shape the session container the deploy script then runs in.
    let calls = p.calls();
    let started: Vec<&Call> = calls
        .iter()
        .filter(|c| c.argv.first().map(String::as_str) == Some("run"))
        .filter(|c| c.argv.iter().any(|a| a == "--cap-add=NET_ADMIN"))
        .collect();
    assert!(
        !started.is_empty(),
        "no container was started with the caller's --container-arg: {calls:?}"
    );
}

// ===========================================================================
// provision: state copy failures, --pack, --runs-on, docker priming
// ===========================================================================

fn state_project(extra: Vec<Rule>) -> Project {
    let p = project(&profile_config(false), extra);
    fs::create_dir_all(p.path().join(".avocado")).unwrap();
    fs::write(p.path().join(".avocado/usb.state"), "state-v1").unwrap();
    p
}

const STATE_ARGS: [&str; 7] = [
    "--no-stamps",
    "runtime",
    "provision",
    "default",
    "--profile",
    "usb",
    "--verbose",
];

#[test]
fn a_failed_state_copy_into_the_container_warns_and_provisioning_goes_on() {
    let p = state_project(rule("cp '/opt/src/.avocado/usb.state'", 1, "", ""));
    let out = p.avocado(&STATE_ARGS);
    let said = succeeded(&out);
    assert!(
        said.contains("Warning: Failed to copy state file to container"),
        "output: {said}"
    );
    assert!(
        said.contains("Successfully provisioned runtime 'default'"),
        "output: {said}"
    );
}

#[test]
fn a_state_file_the_script_never_wrote_is_not_copied_back() {
    let p = state_project(rule("test -f '/opt/_avocado", 1, "", ""));
    let out = p.avocado(&STATE_ARGS);
    let said = succeeded(&out);
    assert!(
        said.contains("No state file found in container, nothing to copy back"),
        "output: {said}"
    );
    assert!(
        calls_with(&p.calls(), "' '/opt/src/.avocado/usb.state'").is_empty(),
        "nothing to copy back"
    );
}

#[test]
fn a_failed_state_copy_back_warns_but_the_provision_still_succeeds() {
    let p = state_project(rule("' '/opt/src/.avocado/usb.state'", 1, "", ""));
    let out = p.avocado(&STATE_ARGS);
    let said = succeeded(&out);
    assert!(
        said.contains("Warning: Failed to copy state file from container"),
        "output: {said}"
    );
    assert!(
        said.contains("Successfully provisioned runtime 'default'"),
        "output: {said}"
    );
}

#[test]
fn a_successful_state_round_trip_says_so_in_verbose_mode() {
    let p = state_project(vec![]);
    let out = p.avocado(&STATE_ARGS);
    let said = succeeded(&out);
    assert!(
        said.contains("Successfully copied state file to container"),
        "output: {said}"
    );
    assert!(
        said.contains("Successfully copied state file to ") && said.contains(".avocado/usb.state"),
        "output: {said}"
    );
}

#[test]
fn pack_replaces_the_hook_with_the_pack_tail_and_names_the_missing_lockfile() {
    let p = project(&plain_config(), vec![]);
    let bundle = p.path().join("out.bundle");
    let bundle_arg = bundle.display().to_string();
    let out = p.avocado(&["--no-stamps", "provision", "default", "--pack", &bundle_arg]);
    assert_ne!(out.status.code(), Some(0), "output: {}", text(&out));
    let said = text(&out);
    assert!(
        said.contains("avocado.lock not found: run `avocado install` before packing"),
        "output: {said}"
    );
    assert!(!bundle.exists(), "no bundle is written without a lockfile");
    let calls = p.calls();
    let run = provision_call(&calls);
    assert!(
        !call_text(run).contains(&format!("avocado-provision-{TARGET} default")),
        "a packing run must not invoke the provision hook"
    );
}

#[test]
fn pack_refuses_a_runtime_that_signs_because_a_replay_has_no_signing_service() {
    let yaml = config("", "    signing:\n      key: k1\n");
    let p = project(&yaml, vec![]);
    succeeded(&p.avocado(&["signing-keys", "create", "k1"]));
    let before = p.calls().len();
    let bundle = p.path().join("out.bundle");
    let bundle_arg = bundle.display().to_string();
    let out = p.avocado(&["--no-stamps", "provision", "default", "--pack", &bundle_arg]);
    assert_ne!(out.status.code(), Some(0), "output: {}", text(&out));
    assert!(
        text(&out).contains(
            "runtime 'default' signs with key 'k1', and a bundle replay has no signing service"
        ),
        "output: {}",
        text(&out)
    );
    assert_eq!(
        p.calls().len(),
        before,
        "no container work before the refusal"
    );
}

#[test]
fn runs_on_reports_the_remote_architecture_before_going_further() {
    let p = project(&plain_config(), vec![]);
    let ssh = tempfile::tempdir().unwrap();
    fs::write(ssh.path().join("arch.out"), "aarch64\n").unwrap();
    fs::write(ssh.path().join("refused.err"), "ssh: Connection refused\n").unwrap();
    fs::write(
        ssh.path().join("script"),
        "1\t0\tarch.out\t-\n2\t255\t-\trefused.err\n3\t255\t-\trefused.err\n4\t255\t-\trefused.err\n",
    )
    .unwrap();
    let out = p.avocado_env(
        &[
            "--no-stamps",
            "--runs-on",
            "user@127.0.0.2",
            "runtime",
            "provision",
            "default",
            "--verbose",
        ],
        &[("FAKE_SSH_DIR", ssh.path().to_str().unwrap())],
    );
    assert_ne!(out.status.code(), Some(0), "output: {}", text(&out));
    let said = text(&out);
    assert!(
        said.contains("Remote host architecture: aarch64"),
        "output: {said}"
    );
    assert!(
        calls_with(&p.calls(), "PROVISION_VAR_SRC=").is_empty(),
        "a refused remote must not run the script locally"
    );
}

#[test]
fn runs_on_naming_an_unreachable_architecture_probe_says_which_host_failed() {
    let p = project(&plain_config(), vec![]);
    let ssh = tempfile::tempdir().unwrap();
    fs::write(ssh.path().join("refused.err"), "ssh: Connection refused\n").unwrap();
    fs::write(ssh.path().join("script"), "1\t255\t-\trefused.err\n").unwrap();
    let out = p.avocado_env(
        &[
            "--no-stamps",
            "--runs-on",
            "user@127.0.0.2",
            "runtime",
            "provision",
            "default",
        ],
        &[("FAKE_SSH_DIR", ssh.path().to_str().unwrap())],
    );
    assert_ne!(out.status.code(), Some(0), "output: {}", text(&out));
    assert!(
        text(&out).contains("Failed to detect architecture of remote host 'user@127.0.0.2'"),
        "output: {}",
        text(&out)
    );
}

fn docker_priming_config(container: &str) -> String {
    let top = if container.is_empty() {
        String::new()
    } else {
        format!("provision_profiles:\n  usb:\n    container:\n{container}")
    };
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
extensions:
  app:
    version: 1.0.0
    docker_images:
      - image: alpine
        tag: '3.20'
"
    )
}

#[test]
fn priming_docker_images_makes_the_provision_container_privileged() {
    let p = project(&docker_priming_config(""), vec![]);
    succeeded(&p.avocado(&[&["--no-stamps"][..], &PROVISION].concat()));
    let calls = p.calls();
    let run = provision_call(&calls);
    assert_eq!(
        run.argv.iter().filter(|a| *a == "--privileged").count(),
        1,
        "dockerd in the container needs exactly one --privileged: {:?}",
        run.argv
    );
}

#[test]
fn a_profile_that_turns_privilege_off_is_left_unprivileged_even_when_priming() {
    let p = project(&docker_priming_config("      privileged: false\n"), vec![]);
    succeeded(&p.avocado(&[
        "--no-stamps",
        "runtime",
        "provision",
        "default",
        "--profile",
        "usb",
    ]));
    let calls = p.calls();
    let run = provision_call(&calls);
    assert!(
        run.argv.iter().any(|a| a == "--privileged=false"),
        "{:?}",
        run.argv
    );
    assert!(
        !run.argv.iter().any(|a| a == "--privileged"),
        "an explicit --privileged=false must not be overridden: {:?}",
        run.argv
    );
}

#[test]
fn a_volume_that_cannot_be_created_fails_the_rpm_version_lookup_with_the_cause() {
    let yaml = ext_config("        extensions: app\n        vsn: '*'\n", " {}");
    let p = project(
        &yaml,
        vec![Rule {
            prefix: "volume create",
            needle: "",
            exit: 1,
            stdout: String::new(),
            stderr: "volume create exploded".to_string(),
        }],
    );
    let out = p.avocado(&[&["--no-stamps"][..], &PROVISION].concat());
    assert_ne!(out.status.code(), Some(0), "output: {}", text(&out));
    let said = text(&out);
    assert!(
        said.contains("Failed to query version for extension 'app' from RPM database:"),
        "output: {said}"
    );
    assert!(
        said.contains("Run 'avocado install' first."),
        "output: {said}"
    );
}

// ---------------------------------------------------------------------------
// handle_provision_result: the host-side step after a Docker Desktop run
// ---------------------------------------------------------------------------

fn provision_command(
    verbose: bool,
) -> avocado_cli::commands::runtime::provision::RuntimeProvisionCommand {
    use avocado_cli::commands::runtime::provision::{
        RuntimeProvisionCommand, RuntimeProvisionConfig,
    };
    RuntimeProvisionCommand::new(RuntimeProvisionConfig {
        runtime_name: "default".to_string(),
        config_path: "avocado.yaml".to_string(),
        verbose,
        force: false,
        dry_run: false,
        target: None,
        target_board: None,
        provision_profile: None,
        env_vars: None,
        out: None,
        container_args: None,
        dnf_args: None,
        state_file: None,
        no_stamps: true,
        runs_on: None,
        nfs_port: None,
        sdk_arch: None,
    })
}

fn result_dir(json: Option<&str>) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    if let Some(json) = json {
        fs::write(dir.path().join(".provision-result.json"), json).unwrap();
    }
    dir
}

#[test]
fn no_provision_result_file_means_no_host_action() {
    let dir = result_dir(None);
    provision_command(false)
        .handle_provision_result(dir.path())
        .unwrap();
}

#[test]
fn an_unknown_host_action_is_skipped_without_error() {
    let dir = result_dir(Some(r#"{"host_action":"reboot","image":"disk.img"}"#));
    provision_command(true)
        .handle_provision_result(dir.path())
        .unwrap();
}

#[test]
fn a_burn_request_naming_a_missing_image_fails_with_the_image_and_path() {
    let dir = result_dir(Some(
        r#"{"host_action":"burn_removable","image":"disk.img"}"#,
    ));
    let err = provision_command(false)
        .handle_provision_result(dir.path())
        .unwrap_err()
        .to_string();
    assert_eq!(
        err,
        format!(
            "Provision result references image 'disk.img' but file not found at {}",
            dir.path().join("disk.img").display()
        )
    );
}

#[test]
fn a_burn_request_with_its_image_present_leaves_the_image_in_place_off_macos() {
    let dir = result_dir(Some(
        r#"{"host_action":"burn_removable","image":"disk.img"}"#,
    ));
    fs::write(dir.path().join("disk.img"), "image-bytes").unwrap();
    provision_command(false)
        .handle_provision_result(dir.path())
        .unwrap();
    assert_eq!(
        fs::read_to_string(dir.path().join("disk.img")).unwrap(),
        "image-bytes"
    );
}

#[test]
fn a_malformed_provision_result_is_an_error_not_a_skip() {
    let dir = result_dir(Some("not json"));
    let err = provision_command(false)
        .handle_provision_result(dir.path())
        .unwrap_err()
        .to_string();
    assert!(err.starts_with("expected"), "{err}");
}

// ===========================================================================
// deploy: verbose notes, IPv6 devices, Connect signing, server keys
// ===========================================================================

#[test]
fn deploy_verbose_reports_the_target_count_and_where_the_metadata_went() {
    let p = deploy_project(&hash_json(None), vec![]);
    let out = p.avocado(&deploy_args("10.0.0.9", &["--verbose"]));
    let said = succeeded(&out);
    assert!(
        said.contains("Collected hashes for 0 target file(s)."),
        "output: {said}"
    );
    assert!(
        said.contains("Wrote signed metadata to .avocado/deploy-staging"),
        "output: {said}"
    );
}

#[test]
fn deploy_verbose_names_the_hash_count_for_the_targets_it_collected() {
    let p = deploy_project(&hash_json(Some("{}")), vec![]);
    let out = p.avocado(&deploy_args("10.0.0.9", &["--verbose"]));
    let said = succeeded(&out);
    assert!(
        said.contains("Collected hashes for 1 target file(s)."),
        "output: {said}"
    );
}

#[test]
fn deploy_accepts_a_bracketed_ipv6_device_with_a_port() {
    let p = deploy_project(&hash_json(None), vec![]);
    let out = p.avocado(&[
        "--no-stamps",
        "runtime",
        "deploy",
        "default",
        "--device=root@[::1]:22",
    ]);
    succeeded(&out);
    let calls = p.calls();
    let run = calls_with(&calls, DEPLOY_NEEDLE);
    assert_eq!(run.len(), 1);
    let script = call_text(run[0]);
    assert!(script.contains("SSH_DEST=\"root@[::1]\""), "{script}");
    assert!(script.contains("SSH_PORT_ARGS=\"-p 22\""), "{script}");
    assert!(script.contains("DEVICE_HOST=\"[::1]\""), "{script}");
}

#[test]
#[ignore = "bug: a bare IPv6 address ending in digits (fe80::2) is split at its last colon into host `fe80:` and port 2"]
fn deploy_keeps_a_bare_ipv6_address_whole_as_the_host() {
    let p = deploy_project(&hash_json(None), vec![]);
    let out = p.avocado(&[
        "--no-stamps",
        "runtime",
        "deploy",
        "default",
        "--device=fe80::2",
    ]);
    succeeded(&out);
    let calls = p.calls();
    let run = calls_with(&calls, DEPLOY_NEEDLE);
    assert_eq!(run.len(), 1);
    let script = call_text(run[0]);
    assert!(script.contains("DEVICE_HOST=\"fe80::2\""), "{script}");
    assert!(script.contains("SSH_PORT_ARGS=\"\""), "{script}");
}

#[test]
fn deploy_refuses_a_bracketed_ipv6_with_a_stray_zone_marker() {
    let p = deploy_project(&hash_json(None), vec![]);
    let out = p.avocado(&[
        "--no-stamps",
        "runtime",
        "deploy",
        "default",
        "--device=u@[fe80::1%]",
    ]);
    assert_ne!(out.status.code(), Some(0), "output: {}", text(&out));
    assert!(
        text(&out).contains("Invalid host in device string 'u@[fe80::1%]'"),
        "output: {}",
        text(&out)
    );
}

#[test]
fn deploy_with_a_volume_that_cannot_be_created_reports_the_hash_phase_failure() {
    let p = project(
        &plain_config(),
        vec![Rule {
            prefix: "volume create",
            needle: "",
            exit: 1,
            stdout: String::new(),
            stderr: "volume create exploded".to_string(),
        }],
    );
    let out = p.avocado(&[
        "--no-stamps",
        "runtime",
        "deploy",
        "default",
        "--device",
        "10.0.0.9",
        "--output",
        "json",
    ]);
    assert_ne!(out.status.code(), Some(0), "output: {}", text(&out));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(r#""event":"step_error""#)
            && stdout.contains(r#""name":"hash-collection""#),
        "stdout: {stdout}"
    );
    assert!(calls_with(&p.calls(), DEPLOY_NEEDLE).is_empty());
}

#[test]
fn deploy_with_a_volume_that_cannot_be_created_reports_the_stamp_phase_failure() {
    let p = project(
        &plain_config(),
        vec![Rule {
            prefix: "volume create",
            needle: "",
            exit: 1,
            stdout: String::new(),
            stderr: "volume create exploded".to_string(),
        }],
    );
    let out = p.avocado(&[
        "runtime", "deploy", "default", "--device", "10.0.0.9", "--output", "json",
    ]);
    assert_ne!(out.status.code(), Some(0), "output: {}", text(&out));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(r#""event":"step_error""#) && stdout.contains(r#""name":"stamps""#),
        "stdout: {stdout}"
    );
}

// ---------------------------------------------------------------------------
// strip_host_network_args
// ---------------------------------------------------------------------------

fn stripped(args: &[&str]) -> Vec<String> {
    let mut v: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    avocado_cli::commands::runtime::deploy::strip_host_network_args(&mut v);
    v
}

#[test]
fn host_networking_is_removed_in_every_spelling_and_other_args_are_kept() {
    assert_eq!(
        stripped(&["--network=host", "-v", "/a:/b"]),
        ["-v", "/a:/b"]
    );
    assert_eq!(
        stripped(&["--net=host", "--cap-add=NET_ADMIN"]),
        ["--cap-add=NET_ADMIN"]
    );
    assert_eq!(stripped(&["--network", "host", "-p", "1:1"]), ["-p", "1:1"]);
    assert_eq!(stripped(&["--net", "host"]), Vec::<String>::new());
    assert_eq!(stripped(&["--network=\"host\""]), Vec::<String>::new());
    // A joined element is split the way the run splits it.
    assert_eq!(stripped(&["--network host -v /a:/b"]), ["-v", "/a:/b"]);
}

#[test]
fn other_networks_survive_and_a_value_with_a_space_is_requoted() {
    assert_eq!(stripped(&["--network", "bridge"]), ["--network", "bridge"]);
    assert_eq!(stripped(&["--network=none"]), ["--network=none"]);
    assert_eq!(
        stripped(&["-e", "\"A=b c\""]),
        ["-e", "\"A=b c\""],
        "a quoted token holding a space stays one quoted argument"
    );
    // A trailing `--network` with no value is not host networking.
    assert_eq!(stripped(&["--network"]), ["--network"]);
}

// ---------------------------------------------------------------------------
// --connect-sign against a loopback Connect server
// ---------------------------------------------------------------------------

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

/// A request the loopback Connect server received.
#[derive(Debug, Clone)]
struct Seen {
    head: String,
    body: String,
}

/// Answers every request with `status` and `body`; records what it was sent.
fn connect_server(status: u16, body: &str) -> (String, Arc<Mutex<Vec<Seen>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let body = body.to_string();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut raw = Vec::new();
            let mut chunk = [0u8; 4096];
            let head_end = loop {
                let n = stream.read(&mut chunk).unwrap_or(0);
                if n == 0 {
                    break None;
                }
                raw.extend_from_slice(&chunk[..n]);
                if let Some(at) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break Some(at + 4);
                }
            };
            let Some(head_end) = head_end else { continue };
            let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
            let want: usize = head
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .map(|v| v.trim().parse().unwrap_or(0))
                })
                .unwrap_or(0);
            while raw.len() < head_end + want {
                let n = stream.read(&mut chunk).unwrap_or(0);
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&chunk[..n]);
            }
            log.lock().unwrap().push(Seen {
                head,
                body: String::from_utf8_lossy(&raw[head_end..]).into_owned(),
            });
            let reply = format!(
                "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(reply.as_bytes());
        }
    });
    (base, seen)
}

/// Save a Connect login for `api_url` in the project's confined HOME.
fn save_connect_login(p: &Project, api_url: &str, organization_id: Option<&str>) {
    let dir = p.engine.home().join(".config/avocado-connect");
    fs::create_dir_all(&dir).unwrap();
    let mut profile = serde_json::json!({
        "api_url": api_url,
        "token": "tok-123",
        "user": {"email": "dev@example.com", "name": "Dev"},
        "created_at": "2026-01-01T00:00:00Z",
    });
    if let Some(org) = organization_id {
        profile["organization_id"] = serde_json::json!(org);
    }
    let creds = serde_json::json!({"default_profile": "main", "profiles": {"main": profile}});
    fs::write(dir.join("credentials.json"), creds.to_string()).unwrap();
}

const SIGNED: &str = r#"{"data":{"targets_json":"{\"t\":1}","snapshot_json":"SNAP","timestamp_json":"TS","delegated_targets_json":"DELEG"}}"#;

fn connect_yaml(org: bool) -> String {
    let top = if org {
        "connect:\n  org: acme-org\n  project: demo\n"
    } else {
        ""
    };
    config(top, "")
}

#[test]
fn connect_sign_posts_the_hashes_to_the_orgs_endpoint_and_stages_the_signed_files() {
    let (base, seen) = connect_server(200, SIGNED);
    let p = project(
        &connect_yaml(true),
        rule(HASH_NEEDLE, 0, &hash_json(Some("{\"root\":1}")), ""),
    );
    save_connect_login(&p, &base, Some("org-from-profile"));
    // A refused device stops the run after Phase 2, so staging is left to read.
    let out = p.avocado(&deploy_args("bad host", &["--connect-sign"]));
    assert_ne!(out.status.code(), Some(0), "output: {}", text(&out));
    let said = text(&out);
    assert!(
        said.contains("Phase 2: Signing TUF metadata via Connect..."),
        "{said}"
    );
    assert!(
        said.contains("Connect-signed metadata expires after 7 days."),
        "output: {said}"
    );

    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1, "one signing request: {seen:?}");
    assert!(
        seen[0]
            .head
            .starts_with("POST /api/orgs/acme-org/signing/sign-for-deploy HTTP/1.1"),
        "the config's connect.org wins over the profile's: {}",
        seen[0].head
    );
    assert!(
        seen[0]
            .head
            .to_ascii_lowercase()
            .contains("authorization: bearer tok-123"),
        "{}",
        seen[0].head
    );
    let body: serde_json::Value = serde_json::from_str(&seen[0].body).unwrap();
    assert_eq!(body["runtime_uuid"], UUID);
    assert_eq!(body["targets"][0]["name"], "manifest.json");
    assert_eq!(body["targets"][0]["size"], 10);

    let dir = staging(&p);
    assert_eq!(
        fs::read_to_string(dir.join("targets.json")).unwrap(),
        "{\"t\":1}"
    );
    assert_eq!(
        fs::read_to_string(dir.join("snapshot.json")).unwrap(),
        "SNAP"
    );
    assert_eq!(
        fs::read_to_string(dir.join("timestamp.json")).unwrap(),
        "TS"
    );
    assert_eq!(
        fs::read_to_string(dir.join(format!("delegations/runtime-{UUID}.json"))).unwrap(),
        "DELEG"
    );
    assert_eq!(
        fs::read_to_string(dir.join("root.json")).unwrap(),
        "{\"root\":1}"
    );
}

#[test]
fn connect_sign_falls_back_to_the_profiles_organization() {
    let (base, seen) = connect_server(200, SIGNED);
    let p = project(
        &connect_yaml(false),
        rule(HASH_NEEDLE, 0, &hash_json(None), ""),
    );
    save_connect_login(&p, &base, Some("org-from-profile"));
    let out = p.avocado(&deploy_args("bad host", &["--connect-sign"]));
    assert_ne!(out.status.code(), Some(0));
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert!(
        seen[0]
            .head
            .starts_with("POST /api/orgs/org-from-profile/signing/sign-for-deploy HTTP/1.1"),
        "{}",
        seen[0].head
    );
}

#[test]
fn connect_sign_without_any_organization_says_where_to_set_one() {
    let (base, seen) = connect_server(200, SIGNED);
    let p = project(
        &connect_yaml(false),
        rule(HASH_NEEDLE, 0, &hash_json(None), ""),
    );
    save_connect_login(&p, &base, None);
    let out = p.avocado(&deploy_args("10.0.0.9", &["--connect-sign"]));
    assert_ne!(out.status.code(), Some(0), "output: {}", text(&out));
    assert!(
        text(&out).contains(
            "--connect-sign requires a Connect org. Set `connect.org` in avocado.yaml, or authenticate with an org-associated account."
        ),
        "output: {}",
        text(&out)
    );
    assert!(seen.lock().unwrap().is_empty(), "no request without an org");
}

#[test]
fn connect_sign_server_refusal_is_reported_with_status_and_body_and_stages_nothing() {
    let (base, _seen) = connect_server(500, "boom: signer down");
    let p = project(
        &connect_yaml(true),
        rule(HASH_NEEDLE, 0, &hash_json(None), ""),
    );
    save_connect_login(&p, &base, None);
    let out = p.avocado(&deploy_args(
        "10.0.0.9",
        &["--connect-sign", "--output", "json"],
    ));
    assert_ne!(out.status.code(), Some(0), "output: {}", text(&out));
    let said = text(&out);
    assert!(
        said.contains(
            "Failed to sign deploy metadata (HTTP 500 Internal Server Error): boom: signer down"
        ),
        "output: {said}"
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains(r#""name":"metadata-sign""#),
        "the failed phase is the metadata one"
    );
    assert!(!staging(&p).join("targets.json").exists());
    assert!(calls_with(&p.calls(), DEPLOY_NEEDLE).is_empty());
}

// ---------------------------------------------------------------------------
// local signing against a Connect server key
// ---------------------------------------------------------------------------

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The registry key `name`'s public key as hex, read from its key files.
fn registry_public_hex(p: &Project, name: &str) -> String {
    use base64::prelude::*;
    let registry: serde_json::Value = serde_json::from_slice(
        &fs::read(
            p.engine
                .home()
                .join(".config/avocado/signing-keys/keys.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let uri = registry["keys"][name]["uri"].as_str().unwrap().to_string();
    let base = PathBuf::from(uri.strip_prefix("file://").unwrap());
    let b64 = fs::read_to_string(base.with_extension("pub")).unwrap();
    hex(&BASE64_STANDARD.decode(b64.trim()).unwrap())
}

fn server_key_project(server_key: impl Fn(&Project) -> String) -> Project {
    let p = project(
        &config("", "    signing:\n      key: k1\n"),
        rule(HASH_NEEDLE, 0, &hash_json(None), ""),
    );
    succeeded(&p.avocado(&["signing-keys", "create", "k1"]));
    let key = server_key(&p);
    let yaml = config(
        &format!("connect:\n  org: acme\n  project: demo\n  server_key: {key}\n"),
        "    signing:\n      key: k1\n",
    );
    fs::write(p.path().join("avocado.yaml"), yaml).unwrap();
    p
}

#[test]
fn a_local_signature_with_a_different_server_key_warns_about_connect() {
    let p = server_key_project(|_| "00".repeat(32));
    let out = p.avocado(&deploy_args("10.0.0.9", &[]));
    let said = succeeded(&out);
    assert!(
        said.contains("A locally-signed deploy may be rejected by a device that is claimed by Connect or has received a Connect OTA update"),
        "output: {said}"
    );
}

#[test]
fn a_local_signature_made_with_the_server_key_itself_does_not_warn() {
    let p = server_key_project(|p| registry_public_hex(p, "k1"));
    let out = p.avocado(&deploy_args("10.0.0.9", &[]));
    let said = succeeded(&out);
    assert!(
        !said.contains("--connect-sign"),
        "the local key is the server key, so there is nothing to warn about: {said}"
    );
    assert!(
        said.contains("Successfully deployed runtime 'default'"),
        "{said}"
    );
}

#[test]
fn deploy_fails_naming_the_staging_directory_when_a_file_is_in_its_way() {
    let p = deploy_project(&hash_json(None), vec![]);
    fs::create_dir_all(p.path().join(".avocado")).unwrap();
    fs::write(p.path().join(".avocado/deploy-staging"), "in the way").unwrap();
    let out = p.avocado(&deploy_args("10.0.0.9", &["--output", "json"]));
    assert_ne!(out.status.code(), Some(0), "output: {}", text(&out));
    assert!(
        text(&out).contains(
            "Failed to create deploy staging directory: .avocado/deploy-staging/delegations"
        ),
        "output: {}",
        text(&out)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains(r#""name":"metadata-sign""#),
        "the failure belongs to the metadata phase"
    );
    assert!(calls_with(&p.calls(), DEPLOY_NEEDLE).is_empty());
}

#[test]
fn deploy_carries_on_when_the_lockfile_cannot_be_read() {
    let p = deploy_project(&hash_json(None), vec![]);
    fs::write(p.path().join("avocado.lock"), "{{{ not a lockfile").unwrap();
    let out = p.avocado(&deploy_args("10.0.0.9", &[]));
    let said = succeeded(&out);
    assert!(
        !said.contains("Kernel consistency warning"),
        "output: {said}"
    );
    assert!(
        said.contains("Successfully deployed runtime 'default'"),
        "{said}"
    );
}
