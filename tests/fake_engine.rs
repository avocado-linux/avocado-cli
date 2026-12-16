//! Self-tests for the recording fake `docker` (tests/support/fake-docker).

#[path = "common/fake_engine.rs"]
mod fake_engine;

use fake_engine::FakeEngine;
use std::io::Write;
use std::process::Stdio;

fn docker(engine: &FakeEngine, args: &[&str]) -> std::process::Output {
    // `docker` resolves through the child PATH, which has tests/support first.
    engine
        .command("docker", args)
        .output()
        .expect("run fake docker")
}

#[test]
fn records_argv_in_order_and_defaults_to_exit_zero() {
    let engine = FakeEngine::new();
    let out = docker(&engine, &["volume", "create", "v1"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty());
    docker(&engine, &["rm", "-f", "c1"]);
    let calls = engine.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].argv, ["volume", "create", "v1"]);
    assert_eq!(calls[1].argv, ["rm", "-f", "c1"]);
}

#[test]
fn argument_with_newline_stays_one_argument() {
    let engine = FakeEngine::new();
    docker(
        &engine,
        &["run", "sh", "-c", "echo a\necho b", "", "tail  space "],
    );
    let calls = engine.calls();
    assert_eq!(
        calls[0].argv,
        ["run", "sh", "-c", "echo a\necho b", "", "tail  space "]
    );
}

#[test]
fn records_piped_stdin() {
    let engine = FakeEngine::new();
    let mut child = engine
        .command("docker", &["exec", "-i", "c"])
        .stdin(Stdio::piped())
        .spawn()
        .expect("spawn");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"line1\nline2\n")
        .unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(0));
    assert_eq!(engine.calls()[0].stdin_text(), "line1\nline2\n");
}

#[test]
fn run_detached_prints_a_container_id_by_default() {
    let engine = FakeEngine::new();
    let out = docker(&engine, &["run", "-d", "img"]);
    let id = String::from_utf8(out.stdout).unwrap();
    assert_eq!(id.trim().len(), 64);
    assert!(id.trim().bytes().all(|b| b.is_ascii_hexdigit()));
}

#[test]
fn failure_rule_returns_its_status_and_message() {
    let mut engine = FakeEngine::new();
    engine.rule("volume create", 7, "", "boom: no space\n");
    let out = docker(&engine, &["volume", "create", "v"]);
    assert_eq!(out.status.code(), Some(7));
    assert_eq!(String::from_utf8_lossy(&out.stderr), "boom: no space\n");
    // The failing call is still recorded.
    assert_eq!(engine.calls().len(), 1);
}

#[test]
fn rule_matches_a_prefix_not_a_substring_and_first_wins() {
    let mut engine = FakeEngine::new();
    engine
        .rule("run", 3, "out-a", "")
        .rule("run", 9, "out-b", "");
    let hit = docker(&engine, &["run", "-d", "img"]);
    assert_eq!(hit.status.code(), Some(3));
    assert_eq!(String::from_utf8_lossy(&hit.stdout), "out-a");
    // "runner" and "volume run" do not start with the word "run".
    assert_eq!(docker(&engine, &["runner"]).status.code(), Some(0));
    assert_eq!(docker(&engine, &["volume", "run"]).status.code(), Some(0));
}

#[test]
fn child_environment_is_confined_to_the_tempdir() {
    let engine = FakeEngine::new();
    let out = engine
        .command(
            "sh",
            &[
                "-c",
                "printf '%s\\n' \"$HOME\" \"$TMPDIR\" \"$AVOCADO_DOCKER_CLI\" \"$DOCKER_HOST\"",
            ],
        )
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines[0], engine.home().to_str().unwrap());
    assert_eq!(lines[1], engine.tmp().to_str().unwrap());
    assert_eq!(lines[2], "1");
    assert!(lines[3].starts_with("unix://") && lines[3].ends_with("/no-docker.sock"));
}

/// A fake that outlives its test finds its state directory gone. It must
/// stop with a failure and leave nothing behind: re-creating the directory
/// leaks it outside any TempDir, and a call-number loop that never ends spins
/// a CPU until someone kills it (a 12-hour orphan was found this way).
fn assert_fake_stops_when_its_state_dir_is_gone(script: &str, dir_var: &str) {
    let parent = tempfile::tempdir().unwrap();
    let gone = parent.path().join("state-that-was-removed");

    let mut cmd = std::process::Command::new(format!(
        "{}/tests/support/{script}",
        env!("CARGO_MANIFEST_DIR")
    ));
    cmd.arg("ps")
        .env(dir_var, &gone)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn the fake");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{script} was still running 10 s after its state directory vanished");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    let mut stderr = String::new();
    std::io::Read::read_to_string(&mut child.stderr.take().unwrap(), &mut stderr).unwrap();

    assert_eq!(status.code(), Some(125), "{script} stderr: {stderr}");
    assert!(
        stderr.contains("does not exist"),
        "{script} should say why it stopped: {stderr}"
    );
    assert!(
        !gone.exists(),
        "{script} re-created the state directory it was handed"
    );
}

#[test]
fn fake_docker_stops_when_its_state_directory_is_gone() {
    assert_fake_stops_when_its_state_dir_is_gone("fake-docker", "FAKE_DOCKER_DIR");
}

#[test]
fn fake_ssh_stops_when_its_state_directory_is_gone() {
    assert_fake_stops_when_its_state_dir_is_gone("fake-ssh", "FAKE_SSH_DIR");
}
