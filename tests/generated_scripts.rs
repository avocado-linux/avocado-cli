//! Guard: values taken from the project config reach the generated container
//! scripts as data, and every generated script is valid bash.
//!
//! The CLI builds bash scripts that run inside the SDK container and splices
//! config values into them: `on_merge` / `on_unmerge` hook lines and kernel
//! `modprobe` entries into the extension release file, the `--dnf-arg` list into
//! `AVOCADO_DNF_ARGS`, and the deploy device into the deploy script. A value
//! with a metacharacter that is spliced raw runs inside the container.
//!
//! Each case runs the built `avocado` binary against the recording fake
//! `docker` with a project whose config carries hostile values (command
//! substitution, backticks, quotes, spaces, `;`, `&&`, globs, `$HOME`; the
//! payload of each is `touch <path>` so execution is detectable). Then it
//!
//! 1. runs `bash -n` over EVERY script text the run recorded,
//! 2. executes the segment of the recorded script that carries the value, in a
//!    harness that replaces the real tool by a function and reads back what it
//!    got, and
//! 3. asserts the payload file does not exist.
//!
//! Contract notes for what "unchanged" means per site:
//!
//! - `on_merge`, `on_unmerge` and `modprobe` entries are NOT executed by the
//!   generated script. They are written as `AVOCADO_ON_MERGE="<entry>"` lines
//!   into the extension release file, which avocadoctl later reads and runs
//!   WITHOUT a shell. The script must therefore write each entry byte-for-byte
//!   as exactly one line and run nothing; entries that cannot be one literal
//!   line (a double quote or a line break) are refused at build time.
//! - `--dnf-arg` values are joined by spaces into `AVOCADO_DNF_ARGS`, which the
//!   scripts expand unquoted so that dnf receives them as separate words. That
//!   word splitting is by design; expansion results are never re-evaluated, so
//!   the contract is that nothing runs.
//! - the deploy device is validated into `user@host[:port]` characters before
//!   any script is generated; a value outside that alphabet is refused.
//!
//! When `AVOCADO_GENERATED_SCRIPTS_DIR` is set, every validated script is also
//! written there as `<case>-<n>.sh` so CI can shellcheck the lot.

#[path = "common/fake_engine.rs"]
mod fake_engine;

use fake_engine::FakeEngine;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const TARGET: &str = "x86_64-unknown-linux-gnu";
/// HOME inside the harness shells: an expansion of `$HOME` yields this
/// instead of the literal text.
const REPLAY_HOME: &str = "/replay-home-expanded";

/// One run of the CLI: its exit, and the scripts it handed the container.
struct Run {
    out: Output,
    scripts: Vec<String>,
    /// Environment values (`-e NAME=value`) of the recorded calls.
    env: Vec<(String, String)>,
}

fn base_config(extension: &str) -> String {
    format!(
        "default_target: {TARGET}
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
  packages:
    avocado-sdk-toolchain: '*'
extensions:
  app:
    version: 1.0.0
{extension}"
    )
}

/// Every script text among the recorded calls: the argument after each `-c`
/// and any stdin that holds text.
fn recorded_scripts(engine: &FakeEngine) -> Vec<String> {
    let mut scripts = Vec::new();
    for call in engine.calls() {
        for pair in call.argv.windows(2) {
            if pair[0] == "-c" {
                scripts.push(pair[1].clone());
            }
        }
        let stdin = call.stdin_text();
        if !stdin.trim().is_empty() {
            scripts.push(stdin);
        }
    }
    scripts
}

/// `runtime deploy` asks the container for a JSON hash collection; the fake
/// answers that one `exec` (found by a line only its script holds) with this.
const HASH_NEEDLE: &str = "Find the active manifest";
const HASH_JSON: &str = r#"{"targets":[],"runtime_uuid":"11111111-2222-3333-4444-555555555555"}"#;

fn run_cli(config: &str, args: &[&str]) -> Run {
    run_cli_with(config, args, false, None)
}

/// `path_first` is searched for host programs before everything else.
fn run_cli_with(
    config: &str,
    args: &[&str],
    answer_hash_collection: bool,
    path_first: Option<&Path>,
) -> Run {
    let mut engine = FakeEngine::new();
    engine.rule(
        "run",
        0,
        "kernel-6.12\navocado-sdk-toolchain 1.0-r0.x86_64\n",
        "",
    );
    if answer_hash_collection {
        let state = engine.state_dir();
        fs::write(state.join("hash.out"), HASH_JSON).unwrap();
        let rules = fs::read_to_string(state.join("rules")).unwrap();
        fs::write(
            state.join("rules"),
            format!("exec\t0\thash.out\t-\t{HASH_NEEDLE}\n{rules}"),
        )
        .unwrap();
    }
    let project = tempfile::tempdir().unwrap();
    fs::write(project.path().join("avocado.yaml"), config).unwrap();
    let mut argv = vec!["--offline", "--no-stamps"];
    argv.extend_from_slice(args);
    let mut command = engine.command(env!("CARGO_BIN_EXE_avocado"), &argv);
    if let Some(first) = path_first {
        let path = command
            .get_envs()
            .find_map(|(key, value)| value.filter(|_| key == "PATH"))
            .expect("the fake engine sets PATH");
        let dirs = std::iter::once(first.to_path_buf()).chain(std::env::split_paths(path));
        let path = std::env::join_paths(dirs).unwrap();
        command.env("PATH", path);
    }
    let out = command
        .env("AVOCADO_REPO_URL", "http://127.0.0.1:9")
        .current_dir(project.path())
        .output()
        .expect("run avocado");
    let env = engine
        .calls()
        .iter()
        .flat_map(|c| {
            c.argv
                .windows(2)
                .filter(|p| p[0] == "-e")
                .filter_map(|p| p[1].split_once('='))
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<Vec<_>>()
        })
        .collect();
    Run {
        out,
        scripts: recorded_scripts(&engine),
        env,
    }
}

impl Run {
    fn stderr(&self) -> String {
        String::from_utf8_lossy(&self.out.stderr).into_owned()
    }

    fn assert_succeeded(&self, case: &str) {
        assert_eq!(
            self.out.status.code(),
            Some(0),
            "{case}: stderr: {}",
            self.stderr()
        );
    }

    /// Syntax-check every recorded script and, when the environment asks for
    /// it, keep a copy for the shellcheck job.
    fn lint_scripts(&self, case: &str) {
        assert!(!self.scripts.is_empty(), "{case}: no script was recorded");
        let scratch = tempfile::tempdir().unwrap();
        for (n, script) in self.scripts.iter().enumerate() {
            let file = scratch.path().join(format!("{n}.sh"));
            fs::write(&file, script).unwrap();
            let out = Command::new("bash").arg("-n").arg(&file).output().unwrap();
            assert!(
                out.status.success(),
                "{case}: recorded script {n} fails `bash -n`: {}\n{script}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        if let Some(dir) = std::env::var_os("AVOCADO_GENERATED_SCRIPTS_DIR") {
            let dir = PathBuf::from(dir);
            fs::create_dir_all(&dir).unwrap();
            for (n, script) in self.scripts.iter().enumerate() {
                fs::write(dir.join(format!("{case}-{n}.sh")), script).unwrap();
            }
        }
    }

    /// No recorded script or environment value carries `needle`.
    fn assert_never_recorded(&self, case: &str, needle: &str) {
        assert!(
            !self.scripts.iter().any(|s| s.contains(needle))
                && !self.env.iter().any(|(_, v)| v.contains(needle)),
            "{case}: {needle:?} reached a recorded script"
        );
    }
}

/// The part of the first recorded script that holds `from`, from there to the
/// end of the script.
fn segment<'a>(run: &'a Run, from: &str) -> &'a str {
    let script = run
        .scripts
        .iter()
        .find(|s| s.contains(from))
        .unwrap_or_else(|| panic!("no recorded script contains {from:?}"));
    &script[script.find(from).unwrap()..]
}

fn bash(script: &str, work: &Path, env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new("bash");
    cmd.arg("-c")
        .arg(script)
        .current_dir(work)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", REPLAY_HOME);
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.output().expect("run bash")
}

/// A YAML double-quoted scalar holding `s` byte for byte.
fn yaml_str(s: &str) -> String {
    format!(
        "\"{}\"",
        s.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
    )
}

fn yaml_list(indent: &str, key: &str, values: &[String]) -> String {
    let items: String = values
        .iter()
        .map(|v| format!("{indent}  - {}\n", yaml_str(v)))
        .collect();
    format!("{indent}{key}:\n{items}")
}

/// A case's scratch directory and the path its payloads would create.
struct Case {
    work: tempfile::TempDir,
}

impl Case {
    fn new() -> Self {
        Self {
            work: tempfile::tempdir().unwrap(),
        }
    }

    fn pwned(&self) -> PathBuf {
        self.work.path().join("pwned_9_7")
    }

    fn fill(&self, template: &str) -> String {
        template.replace("{PWN}", &self.pwned().display().to_string())
    }

    fn assert_no_payload(&self, case: &str, what: &str) {
        assert!(
            !self.pwned().exists(),
            "{case}: {what} ran a command inside the generated script"
        );
    }
}

/// Values a hook line can legally hold (no double quote, no line break).
const HOOK_VALUES: &[&str] = &[
    "$(touch {PWN})",
    "`touch {PWN}`",
    "it's a 'quoted' word",
    "a b  c",
    "x; touch {PWN}",
    "x && touch {PWN}",
    "x || touch {PWN}",
    "x | touch {PWN}",
    "x > {PWN}",
    "*",
    "$HOME ${HOME} $0 $1 $#",
    "back\\slash \\$HOME \\",
    "%s %d \\n",
    "#not-a-comment",
    "!history",
    "~/tilde",
    "{a,b}",
    "$(( 1 + 1 ))",
];

/// Entries of `modprobe`: a module name, then parameters without whitespace.
const MODPROBE_VALUES: &[&str] = &[
    "uvcvideo p=$(touch {PWN})",
    "uvcvideo p=`touch {PWN}`",
    "uvcvideo p=it's",
    "uvcvideo p=*",
    "uvcvideo p=$HOME q=${HOME}",
    "uvcvideo p=1;touch {PWN}",
    "uvcvideo p=1&&touch {PWN}",
    "uvcvideo p=a\\b",
    "uvcvideo p=$(( 1 + 1 ))",
    "uvcvideo   spaced=1",
];

const SYSEXT_HEADER: &str = "ID=_any\nEXTENSION_RELOAD_MANAGER=0\nSYSEXT_SCOPE=system\n";
const CONFEXT_HEADER: &str = "ID=_any\nEXTENSION_RELOAD_MANAGER=0\nCONFEXT_SCOPE=system\n";

/// Build `app` as a sysext carrying these hook values, run the recorded build
/// script's release-file section, and return the release file.
fn sysext_release_file(case_name: &str, case: &Case, extra: &str) -> String {
    release_file(case_name, case, extra, "usr/lib")
}

/// Same for a confext, whose release file lives under `etc`.
fn confext_release_file(case_name: &str, case: &Case, extra: &str) -> String {
    release_file(case_name, case, extra, "etc")
}

fn release_file(case_name: &str, case: &Case, extra: &str, base: &str) -> String {
    let run = run_cli(&base_config(extra), &["ext", "build", "app"]);
    run.assert_succeeded(case_name);
    run.lint_scripts(case_name);

    let section = segment(
        &run,
        &format!("release_dir=\"$AVOCADO_EXT_SYSROOTS/app/{base}/extension-release.d\""),
    );
    let sysroots = case.work.path().join("sysroots");
    let out = bash(
        &format!("set -e\n{section}"),
        case.work.path(),
        &[("AVOCADO_EXT_SYSROOTS", &sysroots.display().to_string())],
    );
    assert!(
        out.status.success(),
        "{case_name}: release-file section failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    fs::read_to_string(sysroots.join(format!(
        "app/{base}/extension-release.d/extension-release.app-1.0.0"
    )))
    .expect("the section wrote the release file")
}

#[test]
fn on_merge_and_on_unmerge_entries_are_written_as_data_lines() {
    // An `on_merge` / `on_unmerge` entry is a command by design, but it is run
    // later by avocadoctl, from the release file, without a shell. The build
    // script's only duty is to write it unchanged as one line and run nothing.
    let case = Case::new();
    let merge: Vec<String> = HOOK_VALUES.iter().map(|v| case.fill(v)).collect();
    let unmerge: Vec<String> = HOOK_VALUES.iter().rev().map(|v| case.fill(v)).collect();
    let extra = format!(
        "    types: [sysext]\n{}{}",
        yaml_list("    ", "on_merge", &merge),
        yaml_list("    ", "on_unmerge", &unmerge),
    );

    let file = sysext_release_file("on_merge", &case, &extra);

    let mut want = String::from(SYSEXT_HEADER);
    for v in &merge {
        want.push_str(&format!("AVOCADO_ON_MERGE=\"{v}\"\n"));
    }
    for v in &unmerge {
        want.push_str(&format!("AVOCADO_ON_UNMERGE=\"{v}\"\n"));
    }
    assert_eq!(file, want, "hook entries must land verbatim, one per line");
    case.assert_no_payload("on_merge", "a hook entry");
}

#[test]
fn confext_on_merge_and_on_unmerge_entries_are_written_as_data_lines() {
    let case = Case::new();
    let merge: Vec<String> = HOOK_VALUES.iter().map(|v| case.fill(v)).collect();
    let unmerge: Vec<String> = HOOK_VALUES.iter().rev().map(|v| case.fill(v)).collect();
    let extra = format!(
        "    types: [confext]\n{}{}",
        yaml_list("    ", "on_merge", &merge),
        yaml_list("    ", "on_unmerge", &unmerge),
    );

    let file = confext_release_file("confext_on_merge", &case, &extra);

    let mut want = String::from(CONFEXT_HEADER);
    for v in &merge {
        want.push_str(&format!("AVOCADO_ON_MERGE=\"{v}\"\n"));
    }
    for v in &unmerge {
        want.push_str(&format!("AVOCADO_ON_UNMERGE=\"{v}\"\n"));
    }
    assert_eq!(file, want, "hook entries must land verbatim, one per line");
    case.assert_no_payload("confext_on_merge", "a hook entry");
}

#[test]
fn modprobe_entries_are_written_as_data_lines() {
    let case = Case::new();
    let entries: Vec<String> = MODPROBE_VALUES.iter().map(|v| case.fill(v)).collect();
    let extra = format!(
        "    types: [sysext]\n{}",
        yaml_list("    ", "modprobe", &entries)
    );

    let file = sysext_release_file("modprobe", &case, &extra);

    let mut want = String::from(SYSEXT_HEADER);
    for e in &entries {
        want.push_str(&format!("AVOCADO_ON_MERGE=\"modprobe {e}\"\n"));
    }
    assert_eq!(file, want, "modprobe entries must land verbatim");
    case.assert_no_payload("modprobe", "a modprobe entry");
}

/// Entries the build must refuse because they cannot be one literal line:
/// each one fails the run and none reaches a script.
fn refused(case_name: &str, key: &str, value: &str) {
    let case = Case::new();
    let entry = case.fill(value);
    let extra = format!(
        "    types: [sysext]\n{}",
        yaml_list("    ", key, std::slice::from_ref(&entry))
    );
    let run = run_cli(&base_config(&extra), &["ext", "build", "app"]);
    assert_ne!(
        run.out.status.code(),
        Some(0),
        "{case_name}: {entry:?} was accepted"
    );
    assert!(
        run.stderr().contains(key),
        "{case_name}: the refusal does not name `{key}`: {}",
        run.stderr()
    );
    run.assert_never_recorded(case_name, &case.pwned().display().to_string());
    // Whatever was recorded before the refusal is still valid bash.
    for (n, script) in run.scripts.iter().enumerate() {
        let file = case.work.path().join(format!("pre-{n}.sh"));
        fs::write(&file, script).unwrap();
        let out = Command::new("bash").arg("-n").arg(&file).output().unwrap();
        assert!(
            out.status.success(),
            "{case_name}: script {n} fails bash -n"
        );
    }
    case.assert_no_payload(case_name, &entry);
}

macro_rules! refused_cases {
    ($($name:ident => ($key:expr, $value:expr)),+ $(,)?) => {
        $(
            #[test]
            fn $name() {
                refused(stringify!($name), $key, $value);
            }
        )+
    };
}

refused_cases! {
    refused_on_merge_double_quote => ("on_merge", "say \"hi\" $(touch {PWN})"),
    refused_on_merge_line_break => ("on_merge", "ok\ntouch {PWN}"),
    refused_on_unmerge_double_quote => ("on_unmerge", "\"; touch {PWN}; \""),
    refused_on_unmerge_line_break => ("on_unmerge", "ok\r\ntouch {PWN}"),
    refused_modprobe_command_substitution => ("modprobe", "$(touch {PWN})"),
    refused_modprobe_semicolon_in_name => ("modprobe", "a;touch {PWN}"),
    refused_modprobe_backticks_in_name => ("modprobe", "`touch {PWN}`"),
    refused_modprobe_option => ("modprobe", "-r uvcvideo"),
    refused_modprobe_option_parameter => ("modprobe", "uvcvideo -r"),
    refused_modprobe_quoted_parameter => ("modprobe", "uvcvideo \"p=$(touch {PWN})\""),
    refused_modprobe_line_break => ("modprobe", "uvcvideo\ntouch {PWN}"),
}

fn deploy_config() -> String {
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
extensions: {{}}
"
    )
}

fn deploy(device: &str) -> Run {
    // `--device=` keeps a value that starts with `-` out of the option parser.
    let device_arg = format!("--device={device}");
    run_cli_with(
        &deploy_config(),
        &["runtime", "deploy", "default", &device_arg],
        true,
        None,
    )
}

/// Device strings the deploy command must refuse before it writes a script:
/// outside the `[user@]host[:port]` alphabet, so each would reach the script
/// and the ssh command line as shell text or as an ssh option.
fn refused_device(case_name: &str, template: &str) {
    let case = Case::new();
    let device = case.fill(template);
    let run = deploy(&device);
    assert_ne!(
        run.out.status.code(),
        Some(0),
        "{case_name}: device {device:?} was accepted; stderr: {}",
        run.stderr()
    );
    assert!(
        run.stderr().contains("Invalid") || run.stderr().contains("Empty"),
        "{case_name}: not refused as an invalid device string: {}",
        run.stderr()
    );
    // The phase that writes the deploy script never ran: no recorded script
    // names the ssh destination.
    run.assert_never_recorded(case_name, &case.pwned().display().to_string());
    assert!(
        !run.scripts.iter().any(|s| s.contains("SSH_DEST=")),
        "{case_name}: a deploy script was generated for {device:?}"
    );
    run.lint_scripts(case_name);
    case.assert_no_payload(case_name, &device);
}

macro_rules! refused_device_cases {
    ($($name:ident => $value:expr),+ $(,)?) => {
        $(
            #[test]
            fn $name() {
                refused_device(stringify!($name), $value);
            }
        )+
    };
}

refused_device_cases! {
    refused_device_semicolon_host => "root@host;touch {PWN}",
    refused_device_command_substitution => "$(touch {PWN})",
    refused_device_substitution_in_user => "$(touch {PWN})@host",
    refused_device_backticks => "`touch {PWN}`",
    refused_device_closing_quote => "root@host\"; touch {PWN}; \"",
    refused_device_single_quote => "root@ho'st",
    refused_device_space_in_host => "root@ho st",
    refused_device_newline => "root@host\ntouch {PWN}",
    refused_device_glob => "root@*",
    refused_device_variable => "root@$HOME",
    refused_device_and_and => "root@host&&touch {PWN}",
    refused_device_ssh_option_host => "-oProxyCommand=touch {PWN}",
    refused_device_ssh_option_after_user => "root@-oProxyCommand=touch{PWN}",
    refused_device_bracket_garbage => "root@[::1;touch {PWN}]",
}

/// Devices the command accepts. The generated script carries user, host and
/// port; running its assignment section must give back exactly those values.
#[test]
fn accepted_devices_reach_the_deploy_script_as_plain_values() {
    let cases: &[(&str, &str, &str, &str)] = &[
        ("192.168.1.100", "root@192.168.1.100", "", "192.168.1.100"),
        (
            "admin@10.0.0.1:2222",
            "admin@10.0.0.1",
            "-p 2222",
            "10.0.0.1",
        ),
        (
            "dev_1@edge-1.example.com",
            "dev_1@edge-1.example.com",
            "",
            "edge-1.example.com",
        ),
        ("root@[::1]:22", "root@[::1]", "-p 22", "[::1]"),
        ("u@[fe80::1%eth0]", "u@[fe80::1%eth0]", "", "[fe80::1%eth0]"),
    ];
    for (n, (device, ssh_dest, port_args, host)) in cases.iter().enumerate() {
        let name = format!("deploy_accepted_{n}");
        let case = Case::new();
        let run = deploy(device);
        run.assert_succeeded(&name);
        run.lint_scripts(&name);
        let section = segment(&run, "RUNTIME_UUID=\"11111111-");
        let head = &section[..section.find("PORT=").expect("assignments end at PORT=")];
        let out = bash(
            &format!("{head}\nprintf '%s\\0' \"$SSH_DEST\" \"$SSH_PORT_ARGS\" \"$DEVICE_HOST\""),
            case.work.path(),
            &[],
        );
        assert!(
            out.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let words: Vec<&[u8]> = out.stdout.split(|b| *b == 0).collect();
        assert_eq!(
            words[..3],
            [ssh_dest.as_bytes(), port_args.as_bytes(), host.as_bytes()],
            "{name}: device {device:?}"
        );
    }
}

/// The fake container runs nothing, so the pack stops where it reads the list
/// the script would have written; by then the script is recorded.
#[cfg(unix)]
#[test]
fn the_script_that_collects_sdk_packages_is_valid_bash() {
    use std::os::unix::fs::PermissionsExt;
    // `--carry-sdk` refuses to start without the tool; it is never run here.
    let bin = tempfile::tempdir().unwrap();
    let tool = bin.path().join("createrepo_c");
    fs::write(&tool, "#!/bin/sh\n").unwrap();
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();

    let run = run_cli_with(
        &deploy_config(),
        &["provision", "default", "--pack", "bundle", "--carry-sdk"],
        false,
        Some(bin.path()),
    );

    assert_eq!(run.out.status.code(), Some(1), "stderr: {}", run.stderr());
    assert!(
        run.stderr().contains("installed.tsv"),
        "the pack stopped somewhere else: {}",
        run.stderr()
    );
    assert_eq!(
        run.scripts
            .iter()
            .filter(|s| s.contains("--downloadonly"))
            .count(),
        1,
        "stderr: {}",
        run.stderr()
    );
    run.lint_scripts("collect_sdk_packages");
}

/// `--dnf-arg` values travel in `AVOCADO_DNF_ARGS`, which the scripts expand
/// unquoted so dnf gets separate words. Splitting on whitespace is the
/// contract; running anything is not. The harness runs the script's own
/// `DNF_SDK_HOST` assignment with the recorded variable and expands it the way
/// the scripts do, with `dnf` replaced by a function printing its arguments.
#[test]
fn dnf_args_are_split_into_words_and_never_executed() {
    let hostile: &[&str] = &[
        "$(touch {PWN})",
        "`touch {PWN}`",
        "--setopt=x=it's",
        "--setopt=y=\"dq\"",
        "a;touch {PWN}",
        "a&&touch {PWN}",
        "$HOME ${HOME}",
        "*.rpm",
        "--exclude=a b",
    ];
    for (n, template) in hostile.iter().enumerate() {
        let name = format!("dnf_args_{n}");
        let case = Case::new();
        let value = case.fill(template);
        let run = run_cli(
            &base_config("    types: [sysext]\n"),
            &["ext", "build", "app", "--dnf-arg", &value],
        );
        run.assert_succeeded(&name);
        run.lint_scripts(&name);

        let recorded: Vec<&str> = run
            .env
            .iter()
            .filter(|(k, _)| k == "AVOCADO_DNF_ARGS")
            .map(|(_, v)| v.as_str())
            .collect();
        assert!(
            recorded.contains(&value.as_str()),
            "{name}: AVOCADO_DNF_ARGS is {recorded:?}, wanted {value:?}"
        );

        let start = segment(&run, "export DNF_SDK_HOST=\"\\\n");
        let assignment = &start[..start.find("\n\"\n").unwrap() + 3];
        let harness = format!(
            "REPO_RELEASE=rel\n{assignment}\ndnf() {{ printf '%s\\0' \"$@\"; }}\n$DNF_SDK_HOST"
        );
        // An empty directory: a glob stays literal, so any file a glob created
        // would be a payload, not a match.
        let out = bash(&harness, case.work.path(), &[("AVOCADO_DNF_ARGS", &value)]);
        assert!(
            out.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let words: Vec<String> = out
            .stdout
            .split(|b| *b == 0)
            .map(|w| String::from_utf8_lossy(w).into_owned())
            .collect();
        let tail: Vec<&str> = words
            .iter()
            .map(String::as_str)
            .skip_while(|w| !w.starts_with("--setopt=check_config_file_age"))
            .skip(1)
            .filter(|w| !w.is_empty())
            .collect();
        assert_eq!(
            tail,
            value.split_whitespace().collect::<Vec<_>>(),
            "{name}: dnf did not receive the value as whitespace-split words"
        );
        case.assert_no_payload(&name, &value);
    }
}
