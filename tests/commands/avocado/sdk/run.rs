//! Tests for sdk run command.

use crate::common;

#[test]
fn test_long_help() {
    common::assert_cmd(&["sdk", "run", "--help"], None, None);
}

#[test]
fn test_short_help() {
    common::assert_cmd(&["sdk", "run", "-h"], None, None);
}

#[test]
fn test_sdk_run_echo() {
    let config_path = std::env::current_dir()
        .expect("Failed to get current directory")
        .join("tests")
        .join("fixtures")
        .join("configs")
        .join("minimal.yaml");
    let result = common::cli_with_config(
        &["sdk", "run", "--", "echo", "test"],
        None,
        Some(&config_path),
    );
    assert_eq!(
        result.exit_code, 0,
        "stdout: {}\nstderr: {}",
        result.stdout, result.stderr
    );
    assert!(
        result
            .stdout
            .contains("SDK command completed successfully."),
        "stdout: {}",
        result.stdout
    );
}

#[test]
fn test_sdk_run_without_config_fails() {
    let result = common::run_cli_in_temp(&["sdk", "run", "-c", "true"]);
    assert_eq!(
        result.exit_code, 1,
        "stdout: {}\nstderr: {}",
        result.stdout, result.stderr
    );
    assert!(
        result
            .stderr
            .contains("Failed to load config from avocado.yaml"),
        "stderr: {}",
        result.stderr
    );
}

/// A typo'd `-r` must be rejected through the CLI entry path, before any
/// container work, so a mistyped runtime cannot fall through (ENG-2352).
#[test]
fn test_sdk_run_rejects_unknown_runtime() {
    let config_path = std::env::current_dir()
        .expect("Failed to get current directory")
        .join("tests")
        .join("fixtures")
        .join("configs")
        .join("minimal.yaml");
    let result = common::cli_with_config(
        &["sdk", "run", "-r", "bogus", "--", "true"],
        None,
        Some(&config_path),
    );
    assert!(!result.success, "unknown runtime must fail");
    assert!(
        result.stderr.contains("not found in configuration"),
        "stderr: {}",
        result.stderr
    );
}

/// A runtime defined through the singular `runtime:` alias must be accepted.
/// The old on-disk check read only the literal `runtimes:` key and rejected it
/// before `sdk run` could validate against the composed config (ENG-2352).
#[test]
fn test_sdk_run_accepts_aliased_runtime() {
    let config_path = std::env::current_dir()
        .expect("Failed to get current directory")
        .join("tests")
        .join("fixtures")
        .join("configs")
        .join("runtime_alias.yaml");
    let result = common::cli_with_config(
        &["sdk", "run", "-r", "aliased", "--", "true"],
        None,
        Some(&config_path),
    );
    assert_eq!(
        result.exit_code, 0,
        "stdout: {}\nstderr: {}",
        result.stdout, result.stderr
    );
    assert!(
        result
            .stdout
            .contains("SDK command completed successfully."),
        "stdout: {}",
        result.stdout
    );
    assert!(
        !result.stderr.contains("not found in configuration"),
        "aliased runtime was wrongly rejected. stderr: {}",
        result.stderr
    );
}
