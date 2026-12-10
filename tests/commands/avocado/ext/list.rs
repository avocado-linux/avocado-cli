//! Tests for ext list command.

use crate::common;

#[test]
fn test_long_help() {
    common::assert_cmd(&["ext", "list", "--help"], None, None);
}

#[test]
fn test_short_help() {
    common::assert_cmd(&["ext", "list", "-h"], None, None);
}

#[test]
fn test_ext_list_with_no_extensions_reports_zero() {
    let result = common::run_cli_in_temp_with_config(&["ext", "list"]);
    assert_eq!(
        result.exit_code, 0,
        "stdout: {}\nstderr: {}",
        result.stdout, result.stderr
    );
    assert!(
        result.stdout.contains("Listed 0 extension(s)."),
        "stdout: {}",
        result.stdout
    );
}
