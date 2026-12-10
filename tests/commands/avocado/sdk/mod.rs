//! Tests for sdk command.

pub mod compile;
pub mod deps;
pub mod dnf;
pub mod install;
pub mod run;

use crate::common;

#[test]
fn test_no_args_shows_help() {
    let result = common::run_cli(&["sdk"]);
    assert_eq!(
        result.exit_code, 2,
        "stdout: {}\nstderr: {}",
        result.stdout, result.stderr
    );
    assert!(
        result
            .stderr
            .contains("Usage: avocado sdk [OPTIONS] <COMMAND>"),
        "stderr: {}",
        result.stderr
    );
}

#[test]
fn test_long_help() {
    common::assert_cmd(&["sdk", "--help"], None, None);
}

#[test]
fn test_short_help() {
    common::assert_cmd(&["sdk", "-h"], None, None);
}

#[test]
fn test_invalid_subcommand() {
    common::refute_cmd(&["sdk", "invalid"], None, None);
}
