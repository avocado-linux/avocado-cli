#![allow(dead_code)] // Test utilities - some functions may not be used in all tests

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub mod fake_engine;
use fake_engine::FakeEngine;

#[derive(Debug)]
pub struct TestResult {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
}

/// Execute the CLI binary with the given arguments.
///
/// The child runs with a real working directory (`working_dir`, or a fresh
/// tempdir seeded with the repo's avocado.yaml), so state it writes there,
/// such as `.avocado-state`, never lands in the crate root. Its container
/// engine is the recording fake from tests/support, and HOME, XDG_* and TMPDIR
/// sit inside a throwaway directory.
fn execute_cli(args: &[&str], working_dir: Option<&Path>) -> TestResult {
    let engine = FakeEngine::new();
    let own_dir;
    let cwd: &Path = match working_dir {
        Some(dir) => dir,
        None => {
            own_dir = tempfile::tempdir().expect("create test working directory");
            std::fs::copy(
                Path::new(env!("CARGO_MANIFEST_DIR")).join("avocado.yaml"),
                own_dir.path().join("avocado.yaml"),
            )
            .expect("seed avocado.yaml into the test working directory");
            own_dir.path()
        }
    };

    let mut cmd = engine.command(env!("CARGO_BIN_EXE_avocado"), args);
    cmd.current_dir(cwd);

    // Keep what FakeEngine set, drop the rest of the parent environment, and
    // pass through only what the binary needs to run.
    let mut keep: Vec<(std::ffi::OsString, std::ffi::OsString)> = cmd
        .get_envs()
        .filter_map(|(k, v)| v.map(|v| (k.to_os_string(), v.to_os_string())))
        .collect();
    for key in ["USER", "SHELL", "TERM", "RUST_BACKTRACE", "AVOCADO_TARGET"] {
        if let Some(value) = std::env::var_os(key) {
            keep.push((key.into(), value));
        }
    }
    cmd.env_clear();
    cmd.envs(keep);

    let output = cmd.output().expect("Failed to execute the avocado binary");
    let result = TestResult {
        success: output.status.success(),
        stdout: String::from_utf8_lossy(&output.stdout).to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).to_string(),
        exit_code: output.status.code().unwrap_or(-1),
    };
    assert_ne!(
        result.exit_code, -1,
        "avocado {args:?} died without an exit code (signal)\nStdout: {}\nStderr: {}",
        result.stdout, result.stderr
    );
    result
}

/// Insert config flag after the subcommand(s)
fn insert_config_flag(args: &[&str], config_path: &str) -> Vec<String> {
    if args.is_empty() {
        return args.iter().map(|s| s.to_string()).collect();
    }

    let mut new_args = Vec::new();

    // Add subcommand
    new_args.push(args[0].to_string());

    // Add sub-subcommand if present
    if args.len() > 1 {
        new_args.push(args[1].to_string());
    }

    // Insert config flag
    new_args.push("-C".to_string());
    new_args.push(config_path.to_string());

    // Add remaining args
    if args.len() > 2 {
        new_args.extend(args[2..].iter().map(|s| s.to_string()));
    }

    new_args
}

/// Get the path to the minimal.yaml config file
fn get_minimal_config_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("configs")
        .join("minimal.yaml")
}

/// Generate a unique temporary directory name
pub fn generate_temp_dir_name() -> String {
    let pid = std::process::id();
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();

    let thread_name = std::thread::current()
        .name()
        .unwrap_or("test")
        .replace("::", "_");

    format!("{thread_name}_{pid}_{timestamp}")
}

/// Core function that handles all CLI execution variations
fn run_cli_core(
    args: &[&str],
    working_dir: Option<&Path>,
    config_path: Option<&Path>,
    use_temp_dir: bool,
) -> TestResult {
    let temp_dir_path = if use_temp_dir {
        Some(create_temp_dir())
    } else {
        None
    };

    let actual_working_dir = match (&temp_dir_path, working_dir) {
        (Some(temp), _) => Some(temp.as_path()),
        (None, Some(dir)) => Some(dir),
        (None, None) => None,
    };

    let result = if let Some(config) = config_path {
        let config_str = config.to_string_lossy();
        let args_with_config = insert_config_flag(args, &config_str);
        let args_refs: Vec<&str> = args_with_config.iter().map(|s| s.as_str()).collect();
        execute_cli(&args_refs, actual_working_dir)
    } else {
        execute_cli(args, actual_working_dir)
    };

    // Clean up temp directory if we created one
    if let Some(ref temp_dir) = temp_dir_path {
        std::fs::remove_dir_all(temp_dir).ok();
    }

    result
}

// Public API functions - maintained for compatibility

pub fn run_cli(args: &[&str]) -> TestResult {
    run_cli_core(args, None, None, false)
}

#[allow(dead_code)]
pub fn run_cli_in_dir(args: &[&str], dir: &Path) -> TestResult {
    run_cli_core(args, Some(dir), None, false)
}

pub fn run_cli_in_temp(args: &[&str]) -> TestResult {
    run_cli_core(args, None, None, true)
}

pub fn run_cli_in_temp_with_config(args: &[&str]) -> TestResult {
    let config_path = get_minimal_config_path();
    run_cli_core(args, None, Some(&config_path), true)
}

#[allow(dead_code)]
pub fn run_cli_in_temp_with_custom_config(args: &[&str], config_path: &Path) -> TestResult {
    run_cli_core(args, None, Some(config_path), true)
}

#[allow(dead_code)]
pub fn run_cli_in_temp_dir_with_config(args: &[&str], temp_dir: Option<&Path>) -> TestResult {
    let config_path = get_minimal_config_path();
    if let Some(dir) = temp_dir {
        run_cli_core(args, Some(dir), Some(&config_path), false)
    } else {
        run_cli_core(args, None, Some(&config_path), true)
    }
}

#[allow(dead_code)]
pub fn run_cli_in_temp_dir_with_custom_config(
    args: &[&str],
    temp_dir: Option<&Path>,
    config_path: &Path,
) -> TestResult {
    if let Some(dir) = temp_dir {
        run_cli_core(args, Some(dir), Some(config_path), false)
    } else {
        run_cli_core(args, None, Some(config_path), true)
    }
}

pub fn cli_with_config(
    args: &[&str],
    temp_dir: Option<&Path>,
    config: Option<&Path>,
) -> TestResult {
    if let Some(config_path) = config {
        let config_str = config_path.to_str().unwrap();
        let args_with_config = insert_config_flag(args, config_str);
        let args_ref: Vec<&str> = args_with_config.iter().map(|s| s.as_str()).collect();
        execute_cli(&args_ref, temp_dir)
    } else {
        execute_cli(args, temp_dir)
    }
}

// Assertion helpers

fn assert_command_succeeds(result: &TestResult) {
    assert!(
        result.success,
        "Command failed with exit code {}\nStdout: {}\nStderr: {}",
        result.exit_code, result.stdout, result.stderr
    );
}

fn assert_command_fails(result: &TestResult) {
    assert!(
        !result.success,
        "Command unexpectedly succeeded\nStdout: {}\nStderr: {}",
        result.stdout, result.stderr
    );
    assert_ne!(
        result.exit_code, -1,
        "Command died without an exit code\nStdout: {}\nStderr: {}",
        result.stdout, result.stderr
    );
}

fn assert_non_empty_output(result: &TestResult) {
    assert!(
        !result.stdout.is_empty() || !result.stderr.is_empty(),
        "Expected non-empty response text, but both stdout and stderr were empty (exit code {})",
        result.exit_code
    );
}

pub fn assert_command_completes(result: &TestResult) {
    assert!(
        result.exit_code >= 0,
        "Command did not complete (exit code {})\nStdout: {}\nStderr: {}",
        result.exit_code,
        result.stdout,
        result.stderr
    );
}

pub fn assert_cmd(args: &[&str], temp_dir: Option<&Path>, config: Option<&Path>) {
    let result = cli_with_config(args, temp_dir, config);
    assert_command_succeeds(&result);
    assert_non_empty_output(&result);
}

pub fn refute_cmd(args: &[&str], temp_dir: Option<&Path>, config: Option<&Path>) {
    let result = cli_with_config(args, temp_dir, config);
    assert_command_fails(&result);
    assert_non_empty_output(&result);
}

pub fn assert_cmds(commands: &[&[&str]], temp_dir: Option<&Path>, config: Option<&Path>) {
    for args in commands {
        assert_cmd(args, temp_dir, config);
    }
}

#[allow(dead_code)]
pub fn refute_cmds(commands: &[&[&str]], temp_dir: Option<&Path>, config: Option<&Path>) {
    for args in commands {
        refute_cmd(args, temp_dir, config);
    }
}

// Utility functions

pub fn create_temp_dir() -> PathBuf {
    let temp_dir_name = generate_temp_dir_name();
    let temp_dir = std::env::temp_dir().join(&temp_dir_name);
    std::fs::create_dir_all(&temp_dir).expect("Failed to create temp directory");
    temp_dir
}

#[allow(dead_code)]
pub fn cleanup_temp_dir(temp_dir: &Path) {
    std::fs::remove_dir_all(temp_dir).ok();
}
