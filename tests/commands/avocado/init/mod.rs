//! Tests for init command.

use crate::common;
use std::env;

fn with_rust_cli<F>(test_fn: F)
where
    F: FnOnce(),
{
    // Set environment variable to use Rust CLI
    env::set_var("USE_RUST_CLI", "1");

    // Run the test
    test_fn();

    // Clean up
    env::remove_var("USE_RUST_CLI");
}

#[test]
fn test_long_help() {
    with_rust_cli(|| {
        common::assert_cmd(&["init", "--help"], None, None);
    });
}

#[test]
fn test_short_help() {
    with_rust_cli(|| {
        common::assert_cmd(&["init", "-h"], None, None);
    });
}

fn read_yaml(path: &std::path::Path) -> serde_yaml::Value {
    let text = std::fs::read_to_string(path).expect("avocado.yaml was not written");
    serde_yaml::from_str(&text).expect("avocado.yaml is not valid YAML")
}

#[test]
fn test_init_with_target_writes_config_with_that_default_target() {
    with_rust_cli(|| {
        let dir = tempfile::tempdir().unwrap();
        let result = common::run_cli_in_dir(
            &["init", "--target", "x86_64-unknown-linux-gnu"],
            dir.path(),
        );
        assert_eq!(
            result.exit_code, 0,
            "stdout: {}\nstderr: {}",
            result.stdout, result.stderr
        );
        assert!(
            result.stdout.contains("Created config at"),
            "stdout: {}",
            result.stdout
        );
        let config = read_yaml(&dir.path().join("avocado.yaml"));
        assert_eq!(
            config["default_target"].as_str(),
            Some("x86_64-unknown-linux-gnu")
        );
    });
}

#[test]
fn test_init_current_directory_writes_config_and_gitignore() {
    with_rust_cli(|| {
        let dir = tempfile::tempdir().unwrap();
        let result = common::run_cli_in_dir(&["init"], dir.path());
        assert_eq!(
            result.exit_code, 0,
            "stdout: {}\nstderr: {}",
            result.stdout, result.stderr
        );
        assert!(
            result.stdout.contains("Created .gitignore file."),
            "stdout: {}",
            result.stdout
        );
        let config = read_yaml(&dir.path().join("avocado.yaml"));
        assert!(
            config["default_target"]
                .as_str()
                .is_some_and(|t| !t.is_empty()),
            "default_target missing: {config:?}"
        );
        let gitignore = std::fs::read_to_string(dir.path().join(".gitignore")).unwrap();
        assert_eq!(
            gitignore.lines().filter(|l| *l == ".avocado-state").count(),
            1,
            "{gitignore}"
        );
        assert!(gitignore.lines().any(|l| l == ".avocado/"), "{gitignore}");
    });
}

#[test]
fn test_init_with_directory_creates_project_in_that_directory() {
    with_rust_cli(|| {
        let dir = tempfile::tempdir().unwrap();
        let result = common::run_cli_in_dir(&["init", "test-project"], dir.path());
        assert_eq!(
            result.exit_code, 0,
            "stdout: {}\nstderr: {}",
            result.stdout, result.stderr
        );
        let project = dir.path().join("test-project");
        assert!(project.join("avocado.yaml").is_file());
        assert!(project.join(".gitignore").is_file());
        assert!(
            !dir.path().join("avocado.yaml").exists(),
            "config must not be written to the working directory"
        );
    });
}
