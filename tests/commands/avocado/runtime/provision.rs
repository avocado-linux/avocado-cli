//! Tests for runtime provision command.

use crate::common;

#[test]
fn test_long_help() {
    common::assert_cmd(&["runtime", "provision", "--help"], None, None);
}

#[test]
fn test_short_help() {
    common::assert_cmd(&["runtime", "provision", "-h"], None, None);
}

#[test]
fn test_runtime_provision_unknown_runtime_fails() {
    let result =
        common::run_cli_in_temp_with_config(&["runtime", "provision", "nonexistent-runtime"]);
    assert_eq!(
        result.exit_code, 1,
        "stdout: {}\nstderr: {}",
        result.stdout, result.stderr
    );
    assert!(
        result.stderr.contains(
            "Runtime 'nonexistent-runtime' (from CLI argument (--runtime)) is not defined. Available: default"
        ),
        "stderr: {}",
        result.stderr
    );
}

#[test]
fn test_runtime_provision_without_install_fails_with_unsatisfied_dependencies() {
    let result = common::run_cli_in_temp_with_config(&[
        "runtime",
        "provision",
        "default",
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
            .contains("Cannot provision runtime 'default' - dependencies not satisfied"),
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
    assert!(
        result
            .stdout
            .contains("  - runtime 'default' build (runtime/default/build.stamp)"),
        "stdout: {}",
        result.stdout
    );
}

#[test]
fn test_runtime_provision_force_dry_run_without_install_fails() {
    let result = common::run_cli_in_temp_with_config(&[
        "runtime",
        "provision",
        "default",
        "--force",
        "--dry-run",
        "--target",
        "x86_64-unknown-linux-gnu",
    ]);
    assert_eq!(
        result.exit_code, 1,
        "stdout: {}\nstderr: {}",
        result.stdout, result.stderr
    );
    assert!(
        result.stderr.contains(
            "--dry-run cannot be verified, stone manifest could not be read: SDK not yet installed. Run `avocado install` first."
        ),
        "stderr: {}",
        result.stderr
    );
}

#[test]
fn test_runtime_provision_verbose_dry_run_without_install_fails() {
    let result = common::run_cli_in_temp_with_config(&[
        "runtime",
        "provision",
        "default",
        "--verbose",
        "--dry-run",
        "--target",
        "x86_64-unknown-linux-gnu",
    ]);
    assert_eq!(
        result.exit_code, 1,
        "stdout: {}\nstderr: {}",
        result.stdout, result.stderr
    );
    assert!(
        result.stderr.contains(
            "--dry-run cannot be verified, stone manifest could not be read: SDK not yet installed. Run `avocado install` first."
        ),
        "stderr: {}",
        result.stderr
    );
}
