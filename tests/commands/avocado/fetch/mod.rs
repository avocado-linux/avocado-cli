//! Tests for fetch command.

use crate::common;

#[test]
fn test_long_help() {
    common::assert_cmd(&["fetch", "--help"], None, None);
}

#[test]
fn test_short_help() {
    common::assert_cmd(&["fetch", "-h"], None, None);
}

/// Writes a main config whose extension depends on an external extension,
/// which in turn depends on a nested external extension, and returns the
/// directory holding them.
fn external_extension_project() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("create temp dir");
    std::fs::write(
        dir.path().join("avocado.yaml"),
        "default_target: qemux86-64\n\
         sdk:\n  image: registry.fedoraproject.org/fedora-toolbox:40\n\
         extensions:\n  main-extension:\n    types:\n    - sysext\n    packages:\n      external-dep:\n        extensions: external-extension\n        config: external-config.yaml\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("external-config.yaml"),
        "src_dir: .\n\
         extensions:\n  external-extension:\n    types:\n    - sysext\n    packages:\n      nested-dep:\n        extensions: nested-extension\n        config: nested-config.yaml\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("nested-config.yaml"),
        "src_dir: .\nextensions:\n  nested-extension:\n    types:\n    - sysext\n    packages:\n      wget: '*'\n",
    )
    .unwrap();
    dir
}

#[test]
fn test_fetch_with_external_extensions_fetches_metadata_for_each() {
    let dir = external_extension_project();
    let config = dir.path().join("avocado.yaml");
    let result = common::cli_with_config(
        &["fetch", "--verbose", "--target", "x86_64"],
        Some(dir.path()),
        Some(&config),
    );

    assert_eq!(
        result.exit_code, 0,
        "stdout: {}\nstderr: {}",
        result.stdout, result.stderr
    );
    for ext in ["main-extension", "external-extension"] {
        assert!(
            result.stdout.contains(&format!(
                "Successfully fetched metadata for extension '{ext}'"
            )),
            "stdout: {}",
            result.stdout
        );
    }
    assert!(
        result
            .stdout
            .contains("Repository metadata fetch completed."),
        "stdout: {}",
        result.stdout
    );
}

/// A `config:` reference is followed one level: the nested reference inside
/// the external config is not merged, so `nested-extension` is not fetched.
#[test]
fn test_fetch_does_not_follow_nested_config_references() {
    let dir = external_extension_project();
    let config = dir.path().join("avocado.yaml");
    let result = common::cli_with_config(
        &["fetch", "--verbose", "--target", "x86_64"],
        Some(dir.path()),
        Some(&config),
    );

    assert_eq!(
        result.exit_code, 0,
        "stdout: {}\nstderr: {}",
        result.stdout, result.stderr
    );
    assert!(
        !result.stdout.contains("nested-extension"),
        "stdout: {}",
        result.stdout
    );
}
