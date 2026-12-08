//! Tests for runtime deps command.

use crate::common;

#[test]
fn test_long_help() {
    common::assert_cmd(&["runtime", "deps", "--help"], None, None);
}

#[test]
fn test_short_help() {
    common::assert_cmd(&["runtime", "deps", "-h"], None, None);
}

#[test]
fn test_runtime_deps_unknown_runtime_fails() {
    let result =
        common::run_cli_in_temp_with_config(&["runtime", "deps", "x86_64-unknown-linux-gnu"]);
    assert_eq!(
        result.exit_code, 1,
        "stdout: {}\nstderr: {}",
        result.stdout, result.stderr
    );
    assert!(
        result.stderr.contains(
            "Runtime 'x86_64-unknown-linux-gnu' (from CLI argument (--runtime)) is not defined. Available: default"
        ),
        "stderr: {}",
        result.stderr
    );
}
