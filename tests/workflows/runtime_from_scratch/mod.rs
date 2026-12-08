//! Tests for running qemu from an empty project.

use crate::common::*;

#[test]
fn qemux86_64() {
    // The config lives in the workflow directory, but the CLI runs from a temp
    // dir so the leftover `.avocado-state` there is never read or written.
    let config_path = std::env::current_dir()
        .unwrap()
        .join("tests")
        .join("workflows")
        .join("runtime_from_scratch")
        .join("avocado.yaml");

    let result = run_cli_in_temp_with_custom_config(&["sdk", "run", "-v", "-c", ":"], &config_path);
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
