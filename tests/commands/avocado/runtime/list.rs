//! Tests for runtime list command.

use crate::common;

#[test]
fn test_long_help() {
    common::assert_cmd(&["runtime", "list", "--help"], None, None);
}

#[test]
fn test_short_help() {
    common::assert_cmd(&["runtime", "list", "-h"], None, None);
}

#[test]
fn test_runtime_list_reports_configured_runtime() {
    let result = common::run_cli_in_temp_with_config(&["runtime", "list"]);
    assert_eq!(
        result.exit_code, 0,
        "stdout: {}\nstderr: {}",
        result.stdout, result.stderr
    );
    assert!(
        result.stdout.contains("default\n"),
        "stdout: {}",
        result.stdout
    );
    assert!(
        result.stdout.contains("Listed 1 runtime(s)."),
        "stdout: {}",
        result.stdout
    );
}
