//! Guard: every site that hands user arguments to a container command delivers
//! each one as a single, unexpanded word.
//!
//! `sdk run` and the SDK, extension and runtime `dnf` subcommands splice the
//! user's argv into a shell script that runs inside the container. A fix that
//! quotes one site and misses its siblings is the failure these tests pin:
//! PR #201 quoted `sdk run` while the three `dnf` siblings kept joining their
//! arguments raw.
//!
//! Each case runs the built `avocado` binary against the recording fake
//! `docker`, passing `[BEGIN, <hostile>, END]` as the command. The recorded
//! container script ends with that command, so the test cuts the script from
//! the BEGIN word on and executes it under `sh` with the tool replaced by a
//! shell function that prints its arguments NUL-separated. The words it prints
//! must equal the original arguments exactly (no splitting, no expansion), and
//! a metacharacter payload must not have run. The cut-out text is the
//! production script's own quoting, so any quoting scheme that delivers the
//! words passes and any that does not fails.

#[path = "common/fake_engine.rs"]
mod fake_engine;

use fake_engine::FakeEngine;
use std::path::Path;
use std::process::Command;

const BEGIN: &str = "argv-begin-marker";
const END: &str = "argv-end-marker";
/// HOME inside the `sh` that replays the script: an expansion of `$HOME`
/// yields this instead of the literal text.
const REPLAY_HOME: &str = "/replay-home-expanded";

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
  app:
    types: [sysext]
    version: 1.0.0
";

#[derive(Clone, Copy, Debug)]
enum Site {
    SdkRun,
    SdkDnf,
    ExtDnf,
    RuntimeDnf,
}

impl Site {
    /// CLI words up to and including the position where the command starts.
    fn cli(self) -> &'static [&'static str] {
        match self {
            Site::SdkRun => &["sdk", "run", "--"],
            Site::SdkDnf => &["sdk", "dnf"],
            Site::ExtDnf => &["ext", "dnf", "-e", "app"],
            Site::RuntimeDnf => &["runtime", "dnf", "-r", "default"],
        }
    }
}

/// Run `site` with `[BEGIN, hostile, END]` and return the recorded script
/// text from the BEGIN word to the end of the script.
fn recorded_command_text(site: Site, hostile: &str) -> String {
    let mut engine = FakeEngine::new();
    engine.rule("run", 0, "kernel-6.12\n", "");
    let project = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("avocado.yaml"), CONFIG).unwrap();

    let mut args = vec!["--offline", "--no-stamps"];
    args.extend(site.cli());
    args.extend([BEGIN, hostile, END]);
    let out = engine
        .command(env!("CARGO_BIN_EXE_avocado"), &args)
        .env("AVOCADO_REPO_URL", "http://127.0.0.1:9")
        .current_dir(project.path())
        .output()
        .expect("run avocado");
    assert_eq!(
        out.status.code(),
        Some(0),
        "{site:?} stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let scripts: Vec<String> = engine
        .calls()
        .into_iter()
        .flat_map(|c| {
            let mut texts = c.argv.clone();
            texts.push(c.stdin_text());
            texts
        })
        .filter(|t| t.contains(BEGIN))
        .collect();
    assert_eq!(
        scripts.len(),
        1,
        "{site:?}: expected exactly one recorded call carrying the command, got {scripts:?}"
    );
    let script = &scripts[0];
    let mut start = script.rfind(BEGIN).unwrap();
    // The production quoting opens the word with a single quote right before
    // the marker; keep it so the replayed text is the word as recorded.
    if script[..start].ends_with('\'') {
        start -= 1;
    }
    script[start..].to_string()
}

/// Execute the recorded command text under `sh` with the tool replaced by
/// `argvdump`, which prints each word NUL-terminated, and return the words.
fn replay(text: &str, work: &Path) -> Vec<String> {
    let script = format!("argvdump() {{ printf '%s\\0' \"$@\"; }}\nargvdump {text}");
    let out = Command::new("sh")
        .arg("-c")
        .arg(script)
        .current_dir(work)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", REPLAY_HOME)
        .output()
        .expect("run sh");
    let mut words: Vec<String> = out
        .stdout
        .split(|b| *b == 0)
        .map(|w| String::from_utf8_lossy(w).into_owned())
        .collect();
    assert_eq!(words.pop().as_deref(), Some(""), "output ends in a NUL");
    words
}

fn check(site: Site, hostile_template: &str) {
    let work = tempfile::tempdir().unwrap();
    // A file the glob case would expand to, and a path the payload would touch.
    std::fs::write(work.path().join("expanded.rpm"), "").unwrap();
    let pwned = work.path().join("pwned_9_4");
    let hostile = hostile_template.replace("{PWN}", &pwned.display().to_string());

    let text = recorded_command_text(site, &hostile);
    let words = replay(&text, work.path());

    assert_eq!(
        words,
        vec![BEGIN.to_string(), hostile.clone(), END.to_string()],
        "{site:?} did not deliver {hostile:?} as one unexpanded word; recorded text: {text:?}"
    );
    assert!(
        !pwned.exists(),
        "{site:?}: {hostile:?} ran a command inside the container script"
    );
}

macro_rules! matrix {
    ($($arg_name:ident => $value:expr),+ $(,)?) => {
        matrix!(@site sdk_run, Site::SdkRun, $($arg_name => $value),+);
        matrix!(@site sdk_dnf, Site::SdkDnf, $($arg_name => $value),+);
        matrix!(@site ext_dnf, Site::ExtDnf, $($arg_name => $value),+);
        matrix!(@site runtime_dnf, Site::RuntimeDnf, $($arg_name => $value),+);
    };
    (@site $module:ident, $site:expr, $($arg_name:ident => $value:expr),+) => {
        mod $module {
            use super::*;
            $(
                #[test]
                fn $arg_name() {
                    check($site, $value);
                }
            )+
        }
    };
}

matrix! {
    space => "a b",
    single_quote => "it's",
    double_quotes => "\"dq\"",
    variable => "$HOME",
    braced_variable => "${HOME}",
    glob => "*.rpm",
    and_and_payload => "x && touch {PWN}",
    semicolon => "a;b",
    backtick_substitution => "`id`",
    dollar_paren_substitution => "$(touch {PWN})",
    empty => "",
    newline => "line1\nline2",
    space_and_variable => "a $HOME b",
}

/// Run `site` with `[BEGIN, hostile, END]` passed as three `--dnf-arg` values
/// and return the recorded script text from BEGIN through END.
fn recorded_dnf_arg_text(site: Site, hostile: &str) -> String {
    let mut engine = FakeEngine::new();
    engine.rule("run", 0, "kernel-6.12\n", "");
    let project = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("avocado.yaml"), CONFIG).unwrap();

    let dnf_args = [
        format!("--dnf-arg={BEGIN}"),
        format!("--dnf-arg={hostile}"),
        format!("--dnf-arg={END}"),
    ];
    let mut args: Vec<&str> = vec!["--offline", "--no-stamps"];
    args.extend(site.cli());
    args.extend(dnf_args.iter().map(String::as_str));
    args.extend(["info", "somepkg"]);
    let out = engine
        .command(env!("CARGO_BIN_EXE_avocado"), &args)
        .env("AVOCADO_REPO_URL", "http://127.0.0.1:9")
        .current_dir(project.path())
        .output()
        .expect("run avocado");
    assert_eq!(
        out.status.code(),
        Some(0),
        "{site:?} stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let scripts: Vec<String> = engine
        .calls()
        .into_iter()
        .flat_map(|c| {
            let mut texts = c.argv.clone();
            texts.push(c.stdin_text());
            texts
        })
        // The same words also travel in `-e AVOCADO_DNF_ARGS=...`, an
        // environment value the script only assigns; the script text is the
        // call under test.
        .filter(|t| t.contains(BEGIN) && !t.starts_with("AVOCADO_DNF_ARGS="))
        .collect();
    assert_eq!(
        scripts.len(),
        1,
        "{site:?}: expected exactly one recorded script carrying the dnf args, got {scripts:?}"
    );
    let script = &scripts[0];
    let mut start = script.rfind(BEGIN).unwrap();
    if script[..start].ends_with('\'') {
        start -= 1;
    }
    let mut end = script.rfind(END).unwrap() + END.len();
    if script[end..].starts_with('\'') {
        end += 1;
    }
    script[start..end].to_string()
}

fn check_dnf_arg(site: Site, hostile_template: &str) {
    let work = tempfile::tempdir().unwrap();
    std::fs::write(work.path().join("expanded.rpm"), "").unwrap();
    let pwned = work.path().join("pwned_verify_dnf_arg");
    let hostile = hostile_template.replace("{PWN}", &pwned.display().to_string());

    let text = recorded_dnf_arg_text(site, &hostile);
    let words = replay(&text, work.path());

    assert_eq!(
        words,
        vec![BEGIN.to_string(), hostile.clone(), END.to_string()],
        "{site:?} did not deliver the --dnf-arg value {hostile:?} as one unexpanded word; recorded text: {text:?}"
    );
    assert!(
        !pwned.exists(),
        "{site:?}: the --dnf-arg value {hostile:?} ran a command inside the container script"
    );
}

macro_rules! dnf_arg_matrix {
    ($($arg_name:ident => $value:expr),+ $(,)?) => {
        dnf_arg_matrix!(@site sdk_dnf_arg, Site::SdkDnf, $($arg_name => $value),+);
        dnf_arg_matrix!(@site ext_dnf_arg, Site::ExtDnf, $($arg_name => $value),+);
        dnf_arg_matrix!(@site runtime_dnf_arg, Site::RuntimeDnf, $($arg_name => $value),+);
    };
    (@site $module:ident, $site:expr, $($arg_name:ident => $value:expr),+) => {
        mod $module {
            use super::*;
            $(
                #[test]
                fn $arg_name() {
                    check_dnf_arg($site, $value);
                }
            )+
        }
    };
}

dnf_arg_matrix! {
    space => "a b",
    single_quote => "it's",
    variable => "$HOME",
    glob => "*.rpm",
    dollar_paren_substitution => "$(touch {PWN})",
    semicolon_payload => "x; touch {PWN}",
}
