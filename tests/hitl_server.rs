//! `avocado hitl`: the managed NFS server lifecycle, driven through the built
//! binary against the recording fake `docker` and `ssh` in tests/support.
//!
//! The server is a detached, labelled container, so every assertion here is on
//! what the CLI printed, what it exited with, or which container calls it made.
//! Nothing starts a container: the fake answers `inspect`, `logs`, `ps` and `rm`
//! from rules each test scripts.

#[path = "common/fake_engine.rs"]
mod fake_engine;

use fake_engine::{Call, FakeEngine};
use std::time::Duration;

const TARGET: &str = "aarch64-unknown-linux-gnu";
const NAME_PREFIX: &str = "avocado-hitl-aarch64-unknown-linux-gnu-";
const STATE: &str = "container inspect -f {{.State.Status}}";
const LABELS: &str = "container inspect -f {{index";
const NO_SUCH: &str = "Error: No such container: x";

const CONFIG: &str = "default_target: x86_64-unknown-linux-gnu
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
  repo_url: http://repo.example
  repo_release: apollo
runtimes:
  prod:
    target: x86_64-unknown-linux-gnu
    packages:
      avocado-runtime: '*'
extensions:
  myext:
    version: 1.0.0
    types: [sysext]
";

const CONFIG_NO_SDK: &str = "default_target: x86_64-unknown-linux-gnu
distro:
  channel: apollo-edge
  version: 0.1.0
runtimes:
  prod:
    target: x86_64-unknown-linux-gnu
";

struct Out {
    code: Option<i32>,
    stdout: String,
    stderr: String,
    calls: Vec<Call>,
    project: tempfile::TempDir,
    ssh: tempfile::TempDir,
    _engine: FakeEngine,
}

impl Out {
    fn dump(&self) -> String {
        let calls: Vec<String> = self
            .calls
            .iter()
            .map(|c| c.argv.join(" ").chars().take(400).collect())
            .collect();
        format!(
            "exit: {:?}\nstdout:\n{}\nstderr:\n{}\ncalls:\n{}",
            self.code,
            self.stdout,
            self.stderr,
            calls.join("\n")
        )
    }

    /// The recorded calls whose argv starts with `prefix` (space separated).
    fn calls_with(&self, prefix: &str) -> Vec<&Call> {
        self.calls
            .iter()
            .filter(|c| {
                let joined = c.argv.join(" ");
                joined == prefix || joined.starts_with(&format!("{prefix} "))
            })
            .collect()
    }

    fn ssh_calls(&self) -> Vec<Vec<String>> {
        let dir = self.ssh.path().join("calls");
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return Vec::new();
        };
        let mut names: Vec<_> = entries.map(|e| e.unwrap().file_name()).collect();
        names.sort();
        names
            .into_iter()
            .map(|n| {
                let raw = std::fs::read(dir.join(n).join("argv")).unwrap_or_default();
                let mut argv: Vec<String> = raw
                    .split(|b| *b == 0)
                    .map(|a| String::from_utf8_lossy(a).into_owned())
                    .collect();
                argv.pop();
                argv
            })
            .collect()
    }
}

/// `FakeEngine::calls` panics on a call directory that is half written; retry.
fn calls_after(engine: &FakeEngine) -> Vec<Call> {
    for _ in 0..20 {
        if let Ok(calls) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| engine.calls()))
        {
            return calls;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    engine.calls()
}

/// Run `avocado <args>` in a fresh project holding `config`, after `setup` has
/// scripted the fake engine.
fn run_with(config: &str, args: &[&str], setup: impl FnOnce(&mut FakeEngine)) -> Out {
    let mut engine = FakeEngine::new();
    setup(&mut engine);
    let project = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("avocado.yaml"), config).unwrap();
    let ssh = tempfile::tempdir().unwrap();
    let mut full = vec!["--offline"];
    full.extend_from_slice(args);
    let out = engine
        .command(env!("CARGO_BIN_EXE_avocado"), &full)
        .env("AVOCADO_REPO_URL", "http://127.0.0.1:9")
        .env("FAKE_SSH_DIR", ssh.path())
        .current_dir(project.path())
        .output()
        .expect("run avocado");
    let calls = calls_after(&engine);
    Out {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        calls,
        project,
        ssh,
        _engine: engine,
    }
}

fn run(args: &[&str], setup: impl FnOnce(&mut FakeEngine)) -> Out {
    run_with(CONFIG, args, setup)
}

fn expect_out(o: &Out, text: &str) {
    assert!(
        o.stdout.contains(text),
        "stdout lacks {text:?}\n{}",
        o.dump()
    );
}

fn expect_err(o: &Out, text: &str) {
    assert!(
        o.stderr.contains(text),
        "stderr lacks {text:?}\n{}",
        o.dump()
    );
}

fn expect_code(o: &Out, code: i32) {
    assert_eq!(o.code, Some(code), "exit code\n{}", o.dump());
}

/// The `docker run` call that created the server, or the panic text.
fn server_run(o: &Out) -> &Call {
    o.calls
        .iter()
        .find(|c| {
            c.argv.first().map(String::as_str) == Some("run")
                && c.argv.iter().any(|a| a == "--name")
        })
        .unwrap_or_else(|| panic!("no `docker run --name` call\n{}", o.dump()))
}

/// The container name the CLI gave the server.
fn server_name(o: &Out) -> String {
    let argv = &server_run(o).argv;
    let at = argv.iter().position(|a| a == "--name").unwrap();
    argv[at + 1].clone()
}

/// Whether the server's `docker run` carries `flag` as an argument of its own
/// (the setup script is one long argument that can contain the same text).
fn has_arg(o: &Out, flag: &str) -> bool {
    server_run(o).argv.iter().any(|a| a == flag)
}

fn ready_logs(e: &mut FakeEngine) {
    e.rule("logs", 0, "starting\nNFS SERVER INITIALIZED\n", "");
}

fn start(args: &[&str], setup: impl FnOnce(&mut FakeEngine)) -> Out {
    let mut full = vec!["hitl", "start", "--target", TARGET];
    full.extend_from_slice(args);
    run(&full, setup)
}

// ---------------------------------------------------------------------------
// start
// ---------------------------------------------------------------------------

#[test]
fn start_launches_a_labelled_detached_server_and_prints_the_mount_hint() {
    let o = start(&["-e", "myext", "--no-stamps"], |e| {
        e.rule(STATE, 1, "", NO_SUCH);
        ready_logs(e);
    });
    expect_code(&o, 0);
    let name = server_name(&o);
    assert!(name.starts_with(NAME_PREFIX), "{name}");
    expect_out(
        &o,
        &format!("HITL server '{name}' is serving myext on port 12049."),
    );
    expect_out(&o, "avocadoctl hitl mount -s ");
    expect_out(&o, " -p 12049 -e myext");
    expect_out(&o, "`avocado hitl status` lists servers");
    let argv = server_run(&o).argv.join(" ");
    assert!(has_arg(&o, "-d"), "detached: {argv}");
    assert!(
        !argv.contains("--rm"),
        "a crashed server's log must survive: {argv}"
    );
    for label in [
        "--label avocado.role=hitl",
        &format!("--label avocado.target={TARGET}"),
        "--label avocado.port=12049",
        "--label avocado.extensions=myext",
    ] {
        assert!(argv.contains(label), "run lacks {label:?}: {argv}");
    }
    for needle in ["--net=host", "--cap-add DAC_READ_SEARCH", "--init"] {
        assert!(argv.contains(needle), "run lacks {needle:?}: {argv}");
    }
    assert_eq!(
        o.calls_with("logs").len(),
        1,
        "ready on the first look: one log read\n{}",
        o.dump()
    );
}

#[test]
fn start_writes_one_export_per_extension_on_the_requested_port() {
    let o = start(
        &["-e", "myext", "-e", "other", "-p", "3049", "--no-stamps"],
        |e| {
            e.rule(STATE, 1, "", NO_SUCH);
            ready_logs(e);
        },
    );
    expect_code(&o, 0);
    expect_out(&o, "is serving myext, other on port 3049.");
    let argv = server_run(&o).argv.join(" ");
    assert!(argv.contains("--label avocado.port=3049"), "{argv}");
    assert!(
        argv.contains("--label avocado.extensions=myext,other"),
        "{argv}"
    );
    assert!(
        argv.contains("NFS_Port = 3049;"),
        "port written into the config: {argv}"
    );
    assert!(argv.contains("exports.d/myext.conf"), "{argv}");
    assert!(argv.contains("exports.d/other.conf"), "{argv}");
    assert!(argv.contains("Export_Id = 1;"), "{argv}");
    assert!(argv.contains("Export_Id = 2;"), "{argv}");
    assert!(argv.contains("Pseudo = /other;"), "{argv}");
    assert!(
        argv.contains("readlink -f ${AVOCADO_EXT_SYSROOTS}/other"),
        "a symlinked export root is resolved before ganesha sees it: {argv}"
    );
    assert!(argv.contains("exec avocado-hitl-server -c "), "{argv}");
    expect_out(&o, " -p 3049 -e myext -e other");
}

#[test]
fn start_passes_extra_container_arguments_through() {
    let o = start(
        &[
            "-e",
            "myext",
            "--no-stamps",
            "--container-arg",
            "--memory=1g",
        ],
        |e| {
            e.rule(STATE, 1, "", NO_SUCH);
            ready_logs(e);
        },
    );
    expect_code(&o, 0);
    let argv = server_run(&o).argv.join(" ");
    assert!(argv.contains("--memory=1g"), "{argv}");
}

#[test]
fn start_verbose_prints_the_container_name_and_setup_command() {
    let o = start(&["-e", "myext", "--no-stamps", "-v"], |e| {
        e.rule(STATE, 1, "", NO_SUCH);
        ready_logs(e);
    });
    expect_code(&o, 0);
    expect_err(&o, "Container: avocado-hitl-");
    expect_err(&o, "Container args: [");
    expect_err(&o, "Setup command: ");
}

#[test]
fn start_reports_a_running_server_instead_of_starting_a_second() {
    let o = start(&["-e", "myext", "--no-stamps"], |e| {
        e.rule(STATE, 0, "running\n", "");
        e.rule(LABELS, 0, "12049\tmyext\n", "");
    });
    expect_code(&o, 0);
    expect_out(&o, "is already running.");
    expect_out(&o, " -p 12049 -e myext");
    assert!(
        !o.stdout.contains("`avocado hitl stop` first"),
        "same port and extensions: nothing to change\n{}",
        o.dump()
    );
    assert!(
        o.calls_with("run").is_empty(),
        "no second server\n{}",
        o.dump()
    );
    assert!(
        o.calls_with("rm").is_empty(),
        "the running one is left alone\n{}",
        o.dump()
    );
}

#[test]
fn start_describes_the_running_server_not_the_requested_options() {
    let o = start(&["-e", "myext", "-p", "3049", "--no-stamps"], |e| {
        e.rule(STATE, 0, "running\n", "");
        e.rule(LABELS, 0, "12049\tother\n", "");
    });
    expect_code(&o, 0);
    expect_out(
        &o,
        "It serves other on port 12049; `avocado hitl stop` first to change that.",
    );
    expect_out(&o, " -p 12049 -e other");
}

#[test]
fn start_says_so_when_a_running_servers_labels_cannot_be_read() {
    let o = start(&["-e", "myext", "--no-stamps"], |e| {
        e.rule(STATE, 0, "running\n", "");
        e.rule(LABELS, 1, "", "boom");
    });
    expect_code(&o, 0);
    expect_out(
        &o,
        "Could not read its labels; `avocado hitl status` describes it.",
    );
    assert!(o.calls_with("run").is_empty(), "{}", o.dump());
}

#[test]
fn start_treats_unparseable_labels_as_unreadable() {
    let o = start(&["-e", "myext", "--no-stamps"], |e| {
        e.rule(STATE, 0, "running\n", "");
        e.rule(LABELS, 0, "no-tab-here\n", "");
    });
    expect_code(&o, 0);
    expect_out(&o, "Could not read its labels");
}

#[test]
fn start_clears_a_dead_server_before_launching_a_new_one() {
    let o = start(&["-e", "myext", "--no-stamps", "-v"], |e| {
        e.rule(STATE, 0, "exited\n", "");
        ready_logs(e);
    });
    expect_code(&o, 0);
    let name = server_name(&o);
    expect_err(
        &o,
        &format!("Removing previous HITL server '{name}' (exited)"),
    );
    let rm = o.calls_with("rm");
    assert_eq!(rm.len(), 1, "{}", o.dump());
    assert_eq!(rm[0].argv, vec!["rm", "-f", &name]);
    let rm_at = o.calls.iter().position(|c| c.argv[0] == "rm").unwrap();
    let run_at = o
        .calls
        .iter()
        .position(|c| c.argv.contains(&"--name".to_string()))
        .unwrap();
    assert!(
        rm_at < run_at,
        "the name is freed before it is reused\n{}",
        o.dump()
    );
}

#[test]
fn start_fails_loudly_when_the_container_tool_itself_fails() {
    let o = start(&["-e", "myext", "--no-stamps"], |e| {
        e.rule(STATE, 1, "", "Cannot connect to the Docker daemon");
    });
    expect_code(&o, 1);
    expect_err(&o, "inspect avocado-hitl-");
    expect_err(&o, "failed: Cannot connect to the Docker daemon");
    assert!(o.calls_with("run").is_empty(), "{}", o.dump());
}

#[test]
fn start_quotes_the_crit_lines_ganesha_logged_before_it_was_ready() {
    let o = start(&["-e", "myext", "--no-stamps"], |e| {
        e.rule(STATE, 1, "", NO_SUCH);
        e.rule(
            "logs",
            0,
            "12/08 :ganesha :EXPORT :CRIT :Lookup failed on path, ExportId=1 Path=/nope\nNFS SERVER INITIALIZED\n",
            "",
        );
    });
    expect_code(&o, 1);
    expect_err(
        &o,
        "the NFS server started but could not serve what was asked:",
    );
    expect_err(&o, "Lookup failed on path, ExportId=1 Path=/nope");
    expect_err(
        &o,
        "failed to start; container kept for `docker logs avocado-hitl-",
    );
    let stop = o.calls_with("stop");
    assert_eq!(
        stop.len(),
        1,
        "a server that cannot serve is stopped\n{}",
        o.dump()
    );
    assert_eq!(stop[0].argv[1], server_name(&o));
}

#[test]
fn start_ignores_a_crit_line_logged_after_ganesha_was_ready() {
    let o = start(&["-e", "myext", "--no-stamps"], |e| {
        e.rule(STATE, 1, "", NO_SUCH);
        e.rule(
            "logs",
            0,
            "NFS SERVER INITIALIZED\n12/08 :ganesha :CACHE :CRIT :late runtime event\n",
            "",
        );
    });
    expect_code(&o, 0);
    expect_out(&o, "is serving myext");
    assert!(o.calls_with("stop").is_empty(), "{}", o.dump());
}

#[test]
fn start_refuses_a_fatal_line_before_ready() {
    let o = start(&["-e", "myext", "--no-stamps"], |e| {
        e.rule(STATE, 1, "", NO_SUCH);
        e.rule(
            "logs",
            0,
            "12/08 :ganesha :MAIN :FATAL :cannot bind the port\nNFS SERVER INITIALIZED\n",
            "",
        );
    });
    expect_code(&o, 1);
    expect_err(&o, "cannot bind the port");
}

#[test]
fn start_reports_a_server_that_exited_during_startup_with_its_last_log_lines() {
    let o = start(&["-e", "myext", "--no-stamps"], |e| {
        // `exited` on the first look clears the name; the same answer after the
        // launch is the server dying before it reported ready.
        e.rule(STATE, 0, "exited\n", "");
        e.rule("logs", 0, "booting\nsegfault in ganesha\n", "");
    });
    expect_code(&o, 1);
    expect_err(&o, "exited during startup (exited). Last log lines:");
    expect_err(&o, "booting");
    expect_err(&o, "segfault in ganesha");
}

#[test]
fn start_reports_a_launch_the_engine_refused() {
    let o = start(&["-e", "myext", "--no-stamps"], |e| {
        e.rule(STATE, 1, "", NO_SUCH);
        e.rule(
            "run",
            125,
            "",
            "docker: Error response from daemon: port is already allocated",
        );
    });
    expect_code(&o, 1);
    assert!(
        o.stderr.contains("Could not launch HITL server")
            || o.stderr.contains("port is already allocated"),
        "{}",
        o.dump()
    );
    assert!(
        o.calls_with("logs").is_empty(),
        "no readiness wait after a refused launch\n{}",
        o.dump()
    );
}

#[test]
fn start_foreground_stays_attached_and_does_not_wait_for_readiness() {
    let o = start(&["-e", "myext", "--no-stamps", "--foreground"], |e| {
        e.rule(STATE, 1, "", NO_SUCH);
    });
    expect_code(&o, 0);
    let argv = server_run(&o).argv.join(" ");
    assert!(
        argv.contains("--rm"),
        "a foreground server removes itself: {argv}"
    );
    assert!(!has_arg(&o, "-d"), "{}", &argv[..300]);
    assert!(o.calls_with("logs").is_empty(), "{}", o.dump());
    assert!(!o.stdout.contains("is serving"), "{}", o.dump());
}

#[test]
fn server_subcommand_is_the_foreground_start() {
    let o = run(
        &[
            "hitl",
            "server",
            "-e",
            "myext",
            "--target",
            TARGET,
            "--no-stamps",
        ],
        |e| {
            e.rule(STATE, 1, "", NO_SUCH);
        },
    );
    expect_code(&o, 0);
    let argv = server_run(&o).argv.join(" ");
    assert!(argv.contains("--rm"), "{argv}");
    assert!(!has_arg(&o, "-d"), "{argv}");
}

#[test]
fn start_foreground_reports_a_server_that_exited_with_an_error() {
    let o = start(&["-e", "myext", "--no-stamps", "--foreground"], |e| {
        e.rule(STATE, 1, "", NO_SUCH);
        e.rule("run", 1, "", "ganesha crashed");
    });
    expect_code(&o, 1);
    expect_err(&o, "exited with an error.");
}

#[test]
fn start_refuses_an_extension_name_that_is_not_shell_safe() {
    let o = start(&["-e", "bad;name", "--no-stamps"], |e| {
        e.rule(STATE, 1, "", NO_SUCH);
    });
    expect_code(&o, 1);
    expect_err(&o, "bad;name");
    assert!(
        o.calls_with("run").is_empty(),
        "nothing launched\n{}",
        o.dump()
    );
}

#[test]
fn start_refuses_an_extension_name_with_a_comma() {
    let o = start(&["-e", "a,b", "--no-stamps"], |e| {
        e.rule(STATE, 1, "", NO_SUCH);
    });
    expect_code(&o, 1);
    assert!(
        o.stderr.contains("Extension name 'a,b' contains ','.") || o.stderr.contains("a,b"),
        "{}",
        o.dump()
    );
    assert!(o.calls_with("run").is_empty(), "{}", o.dump());
}

#[test]
fn start_without_an_sdk_section_is_refused() {
    let o = run_with(
        CONFIG_NO_SDK,
        &[
            "hitl",
            "start",
            "-e",
            "myext",
            "--target",
            TARGET,
            "--no-stamps",
        ],
        |_| {},
    );
    expect_code(&o, 1);
    expect_err(&o, "No SDK configuration found in config file");
}

/// A stamp the validator reads as present, for the stamp at `path`.
fn stamp_line(path: &str, stamp: &avocado_cli::utils::stamps::Stamp) -> String {
    format!("{path}:::{}\n", serde_json::to_string(stamp).unwrap())
}

#[test]
fn start_checks_the_sdk_and_extension_stamps_before_launching() {
    use avocado_cli::utils::stamps::{Stamp, StampInputs, StampOutputs, StampRequirement};
    let inputs = || StampInputs::new("h".to_string());
    let outputs = StampOutputs::default;
    let mut stamps = String::new();
    stamps += &stamp_line(
        &StampRequirement::sdk_install().relative_path(),
        &Stamp::sdk_install("x86_64", inputs(), outputs()),
    );
    stamps += &stamp_line(
        &StampRequirement::ext_install("myext").relative_path(),
        &Stamp::ext_install("myext", TARGET, inputs(), outputs()),
    );
    stamps += &stamp_line(
        &StampRequirement::ext_build("myext").relative_path(),
        &Stamp::ext_build("myext", TARGET, inputs(), outputs()),
    );

    let engine = FakeEngine::new();
    let dir = engine.state_dir();
    std::fs::write(dir.join("stamps.out"), &stamps).unwrap();
    std::fs::write(dir.join("logs.out"), "NFS SERVER INITIALIZED\n").unwrap();
    std::fs::write(dir.join("empty.out"), "").unwrap();
    std::fs::write(dir.join("noent.err"), NO_SUCH).unwrap();
    // The stamp read is the one `run` that carries the stamp directory.
    let rules =
        format!("{STATE}\t1\t-\tnoent.err\nrun\t0\tstamps.out\t-\t.stamp:::\nexec\t0\tstamps.out\t-\t.stamp:::\nlogs\t0\tlogs.out\n");
    std::fs::write(dir.join("rules"), rules).unwrap();
    let project = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("avocado.yaml"), CONFIG).unwrap();
    let out = engine
        .command(
            env!("CARGO_BIN_EXE_avocado"),
            &[
                "--offline",
                "hitl",
                "start",
                "-e",
                "myext",
                "--target",
                TARGET,
            ],
        )
        .env("AVOCADO_REPO_URL", "http://127.0.0.1:9")
        .current_dir(project.path())
        .output()
        .unwrap();
    let calls = calls_after(&engine);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{stdout}\n{stderr}\n{:?}",
        calls
            .iter()
            .map(|c| (
                c.argv.join(" ").chars().take(150).collect::<String>(),
                c.stdin_text().chars().take(200).collect::<String>()
            ))
            .collect::<Vec<_>>()
    );
    assert!(
        stdout.contains("Validating extension stamps..."),
        "{stdout}"
    );
    assert!(
        stdout.contains("is serving myext on port 12049."),
        "{stdout}"
    );
    let reads: Vec<String> = calls
        .iter()
        .map(|c| format!("{} {}", c.argv.join(" "), c.stdin_text()))
        .filter(|t| t.contains(".stamps/ext/myext/build.stamp"))
        .collect();
    assert_eq!(
        reads.len(),
        1,
        "one batched stamp read for the sdk and the extension"
    );
    assert!(
        reads[0].contains(".stamps/ext/myext/install.stamp"),
        "the install stamp is read in the same batch"
    );
    assert!(
        calls
            .iter()
            .any(|c| c.argv.contains(&"--name".to_string()) && c.argv.iter().any(|a| a == "-d")),
        "the server is launched once the stamps are satisfied"
    );
}

// ---------------------------------------------------------------------------
// status / stop / logs
// ---------------------------------------------------------------------------

#[test]
fn status_lists_every_server_with_its_labels() {
    let row = "avocado-hitl-aarch64-unknown-linux-gnu-1a2b3c4d\taarch64-unknown-linux-gnu\t12049\tmyext,other\tUp 3 minutes\t/home/dev/proj\n";
    let o = run(&["hitl", "status"], |e| {
        e.rule("ps", 0, row, "");
    });
    expect_code(&o, 0);
    expect_out(
        &o,
        &format!(
            "{:<38} {:<12} {:<6} {:<28} {:<22} PROJECT",
            "NAME", "TARGET", "PORT", "EXTENSIONS", "STATUS"
        ),
    );
    expect_out(
        &o,
        &format!(
            "{:<38} {:<12} {:<6} {:<28} {:<22} {}",
            "avocado-hitl-aarch64-unknown-linux-gnu-1a2b3c4d",
            "aarch64-unknown-linux-gnu",
            "12049",
            "myext,other",
            "Up 3 minutes",
            "/home/dev/proj"
        ),
    );
    let ps = o.calls_with("ps");
    assert_eq!(ps.len(), 1);
    assert!(
        ps[0]
            .argv
            .join(" ")
            .contains("--filter label=avocado.role=hitl"),
        "{}",
        o.dump()
    );
}

#[test]
fn status_skips_a_row_without_all_six_fields() {
    let o = run(&["hitl", "status"], |e| {
        e.rule("ps", 0, "only\ttwo\n", "");
    });
    expect_code(&o, 0);
    expect_out(&o, "NAME");
    assert!(!o.stdout.contains("only"), "{}", o.dump());
}

#[test]
fn status_reports_the_failure_when_the_engine_cannot_list() {
    let o = run(&["hitl", "status"], |e| {
        e.rule("ps", 1, "", "permission denied");
    });
    expect_code(&o, 1);
    expect_err(&o, "docker ps failed: permission denied");
}

#[test]
fn stop_all_removes_every_server_and_names_each() {
    let o = run(&["hitl", "stop", "--all"], |e| {
        e.rule("ps", 0, "hitl-a\nhitl-b\n", "");
    });
    expect_code(&o, 0);
    expect_out(&o, "Stopped and removed hitl-a");
    expect_out(&o, "Stopped and removed hitl-b");
    let rm: Vec<Vec<String>> = o.calls_with("rm").iter().map(|c| c.argv.clone()).collect();
    assert_eq!(
        rm,
        vec![vec!["rm", "-f", "hitl-a"], vec!["rm", "-f", "hitl-b"]],
        "{}",
        o.dump()
    );
}

#[test]
fn stop_all_fails_naming_the_servers_that_could_not_be_removed() {
    let o = run(&["hitl", "stop", "--all"], |e| {
        e.rule("rm -f hitl-b", 1, "", "device or resource busy");
        e.rule("ps", 0, "hitl-a\nhitl-b\n", "");
    });
    expect_code(&o, 1);
    expect_out(&o, "Stopped and removed hitl-a");
    expect_err(&o, "Could not remove hitl-b: device or resource busy");
    expect_err(&o, "1 HITL server(s) still present: hitl-b");
}

#[test]
fn stop_all_counts_a_server_that_vanished_between_list_and_remove_as_stopped() {
    let o = run(&["hitl", "stop", "--all"], |e| {
        e.rule("rm -f hitl-a", 1, "", "Error: No such container: hitl-a");
        e.rule("ps", 0, "hitl-a\n", "");
    });
    expect_code(&o, 0);
    expect_out(&o, "Stopped and removed hitl-a");
}

#[test]
fn stop_removes_this_projects_server_when_it_exists() {
    let o = run(&["hitl", "stop", "--target", TARGET], |e| {
        e.rule(STATE, 0, "running\n", "");
    });
    expect_code(&o, 0);
    expect_out(&o, &format!("Stopped and removed {NAME_PREFIX}"));
    let rm = o.calls_with("rm");
    assert_eq!(rm.len(), 1, "{}", o.dump());
    assert!(rm[0].argv[2].starts_with(NAME_PREFIX), "{:?}", rm[0].argv);
}

#[test]
fn stop_says_so_when_this_project_has_no_server() {
    let o = run(&["hitl", "stop", "--target", TARGET], |e| {
        e.rule(STATE, 1, "", NO_SUCH);
    });
    expect_code(&o, 0);
    expect_out(
        &o,
        &format!("No HITL server for this project and target ({NAME_PREFIX}"),
    );
    assert!(o.calls_with("rm").is_empty(), "{}", o.dump());
}

#[test]
fn logs_fail_when_this_project_has_no_server() {
    let o = run(&["hitl", "logs", "--target", TARGET], |e| {
        e.rule(STATE, 1, "", NO_SUCH);
    });
    expect_code(&o, 1);
    expect_err(
        &o,
        &format!("No HITL server for this project and target ({NAME_PREFIX}"),
    );
    assert!(o.calls_with("logs").is_empty(), "{}", o.dump());
}

#[test]
fn logs_print_the_servers_log() {
    let o = run(&["hitl", "logs", "--target", TARGET], |e| {
        e.rule(STATE, 0, "running\n", "");
        e.rule("logs", 0, "ganesha says hello\n", "");
    });
    expect_code(&o, 0);
    expect_out(&o, "ganesha says hello");
    let logs = o.calls_with("logs");
    assert_eq!(logs.len(), 1, "{}", o.dump());
    assert_eq!(logs[0].argv.len(), 2, "no follow flag: {:?}", logs[0].argv);
    assert!(logs[0].argv[1].starts_with(NAME_PREFIX));
}

#[test]
fn logs_follow_passes_the_follow_flag() {
    let o = run(&["hitl", "logs", "--target", TARGET, "--follow"], |e| {
        e.rule(STATE, 0, "running\n", "");
    });
    expect_code(&o, 0);
    let logs = o.calls_with("logs");
    assert_eq!(logs.len(), 1, "{}", o.dump());
    assert_eq!(&logs[0].argv[..2], ["logs", "-f"], "{:?}", logs[0].argv);
}

#[test]
fn logs_fail_when_the_engine_cannot_read_them() {
    let o = run(&["hitl", "logs", "--target", TARGET], |e| {
        e.rule(STATE, 0, "running\n", "");
        e.rule("logs", 3, "", "");
    });
    expect_code(&o, 1);
    expect_err(&o, "docker logs exited with exit status: 3");
}

// ---------------------------------------------------------------------------
// sync
// ---------------------------------------------------------------------------

fn run_sync(device: &str, script: &str) -> Out {
    let mut engine = FakeEngine::new();
    let ssh = tempfile::tempdir().unwrap();
    std::fs::write(ssh.path().join("script"), script).unwrap();
    let project = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("avocado.yaml"), CONFIG).unwrap();
    engine.rule("ps", 0, "", "");
    let out = engine
        .command(
            env!("CARGO_BIN_EXE_avocado"),
            &["--offline", "hitl", "sync", "--device", device],
        )
        .env("FAKE_SSH_DIR", ssh.path())
        .current_dir(project.path())
        .output()
        .unwrap();
    let calls = calls_after(&engine);
    Out {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        calls,
        project,
        ssh,
        _engine: engine,
    }
}

#[test]
fn sync_runs_the_extension_refresh_on_the_device_over_ssh() {
    let o = run_sync("root@dev1", "");
    expect_code(&o, 0);
    expect_out(
        &o,
        "Refreshing extensions on root@dev1 (avocadoctl ext refresh)...",
    );
    expect_out(&o, "Extensions refreshed on root@dev1.");
    assert_eq!(
        o.ssh_calls(),
        vec![vec![
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            "LogLevel=ERROR",
            "-o",
            "ConnectTimeout=10",
            "--",
            "root@dev1",
            "avocadoctl ext refresh"
        ]]
    );
    let _ = &o.project;
}

#[test]
fn sync_fails_when_the_refresh_fails_on_the_device() {
    let o = run_sync("root@dev1", "1\t7\n");
    expect_code(&o, 1);
    expect_err(&o, "refresh on root@dev1 failed (exit status: 7)");
    assert!(!o.stdout.contains("Extensions refreshed"), "{}", o.dump());
}
