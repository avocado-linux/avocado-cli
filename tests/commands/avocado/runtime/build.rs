//! Tests for runtime build command.

use crate::common;

#[test]
fn test_long_help() {
    common::assert_cmd(&["runtime", "build", "--help"], None, None);
}

#[test]
fn test_short_help() {
    common::assert_cmd(&["runtime", "build", "-h"], None, None);
}

#[test]
fn test_runtime_build_without_install_fails_with_unsatisfied_dependencies() {
    let result = common::run_cli_in_temp_with_config(&[
        "runtime",
        "build",
        "--target",
        "x86_64-unknown-linux-gnu",
    ]);
    assert_eq!(
        result.exit_code, 1,
        "stdout: {}\nstderr: {}",
        result.stdout, result.stderr
    );
    assert!(
        result
            .stderr
            .contains("Cannot build runtime 'default' - dependencies not satisfied"),
        "stderr: {}",
        result.stderr
    );
    assert!(
        result
            .stdout
            .contains("  - SDK install (x86_64) (sdk/x86_64/install.stamp)"),
        "stdout: {}",
        result.stdout
    );
}

#[test]
fn test_runtime_build_unknown_runtime_fails() {
    let result = common::run_cli_in_temp_with_config(&["runtime", "build", "nonexistent-target"]);
    assert_eq!(
        result.exit_code, 1,
        "stdout: {}\nstderr: {}",
        result.stdout, result.stderr
    );
    assert!(
        result
            .stderr
            .contains("Runtime 'nonexistent-target' (from CLI argument (--runtime)) is not defined. Available: default"),
        "stderr: {}",
        result.stderr
    );
}
