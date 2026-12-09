//! Behavior of the line-scoped `avocado.yaml` editors in `utils::config_edit`.
//!
//! The editors rewrite the file text instead of round-tripping it through a
//! YAML serializer, so comments, blank lines and quoting survive. Each test
//! runs a public entry point on a file in a tempdir and checks what ended up
//! on disk (or that the file was left byte-identical) and the exact error text
//! for the cases the editor refuses.

#![cfg(unix)]

use avocado_cli::utils::config_edit::{
    add_packages, bake_extension_version, ensure_connect_extensions, ensure_extension_overlay,
    remove_connect_config_extension, remove_connect_fields, remove_packages, set_connect_fields,
    PackageScope,
};
use std::fs;
use std::path::PathBuf;

fn write_config(dir: &tempfile::TempDir, text: &str) -> PathBuf {
    let path = dir.path().join("avocado.yaml");
    fs::write(&path, text).unwrap();
    path
}

fn names(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

fn yaml(path: &PathBuf) -> serde_yaml::Value {
    serde_yaml::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

fn v(text: &str) -> serde_yaml::Value {
    serde_yaml::Value::from(text)
}

fn seq_names(value: &serde_yaml::Value) -> Vec<String> {
    value
        .as_sequence()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect()
}

const PACKAGES: &str = "\
extensions:
  alpha:
    packages:
      curl: \"*\"
      # keep this note
      vim: \"*\"

runtimes:
  prod:
    extensions:
      - alpha
    packages:
      busybox: \"*\"

sdk:
  packages:
    gcc: \"*\"
";

// ---- add_packages / remove_packages ----------------------------------

#[test]
fn add_packages_on_a_missing_file_names_the_path_in_the_read_failure() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("absent.yaml");
    let err = add_packages(&path, &PackageScope::Sdk, &names(&["make"])).unwrap_err();
    let text = format!("{err:#}");
    assert!(
        text.starts_with(&format!("Failed to read {}", path.display())),
        "{text}"
    );
}

#[test]
fn add_packages_appends_new_names_to_the_sdk_block_and_skips_existing_ones() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_config(&dir, PACKAGES);
    let added = add_packages(&path, &PackageScope::Sdk, &names(&["make", "gcc"])).unwrap();
    assert_eq!(added, vec!["make".to_string()]);
    let expected = PACKAGES.replace("    gcc: \"*\"\n", "    gcc: \"*\"\n    make: \"*\"\n");
    assert_eq!(fs::read_to_string(&path).unwrap(), expected);
}

#[test]
fn add_packages_that_already_exist_leave_the_file_byte_identical() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_config(&dir, PACKAGES);
    let added = add_packages(&path, &PackageScope::Sdk, &names(&["gcc"])).unwrap();
    assert!(added.is_empty());
    assert_eq!(fs::read_to_string(&path).unwrap(), PACKAGES);
}

#[test]
fn add_packages_to_an_extension_lands_after_its_trailing_comment_and_blank_lines() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_config(&dir, PACKAGES);
    let added = add_packages(
        &path,
        &PackageScope::Extension("alpha".into()),
        &names(&["git"]),
    )
    .unwrap();
    assert_eq!(added, vec!["git".to_string()]);
    let expected = PACKAGES.replace(
        "      vim: \"*\"\n\n",
        "      vim: \"*\"\n\n      git: \"*\"\n",
    );
    assert_eq!(fs::read_to_string(&path).unwrap(), expected);
}

#[test]
fn add_packages_finds_quoted_extension_and_runtime_keys() {
    let dir = tempfile::tempdir().unwrap();
    let text = "\
extensions:
  \"alpha\":
    packages:
      curl: \"*\"
  'beta':
    packages:
      vim: \"*\"
runtimes:
  \"prod\":
    packages:
      busybox: \"*\"
  'dev':
    packages:
      nano: \"*\"
";
    let path = write_config(&dir, text);
    add_packages(
        &path,
        &PackageScope::Extension("alpha".into()),
        &names(&["a1"]),
    )
    .unwrap();
    add_packages(
        &path,
        &PackageScope::Extension("beta".into()),
        &names(&["b1"]),
    )
    .unwrap();
    add_packages(
        &path,
        &PackageScope::Runtime("prod".into()),
        &names(&["p1"]),
    )
    .unwrap();
    add_packages(&path, &PackageScope::Runtime("dev".into()), &names(&["d1"])).unwrap();
    let doc = yaml(&path);
    assert_eq!(doc["extensions"]["alpha"]["packages"]["a1"], v("*"));
    assert_eq!(doc["extensions"]["beta"]["packages"]["b1"], v("*"));
    assert_eq!(doc["runtimes"]["prod"]["packages"]["p1"], v("*"));
    assert_eq!(doc["runtimes"]["dev"]["packages"]["d1"], v("*"));
}

#[test]
fn add_packages_to_an_empty_packages_block_indents_two_past_the_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_config(&dir, "sdk:\n  packages:\nother: 1\n");
    add_packages(&path, &PackageScope::Sdk, &names(&["zlib"])).unwrap();
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        "sdk:\n  packages:\n    zlib: \"*\"\nother: 1\n"
    );
}

#[test]
fn add_packages_without_trailing_newline_keeps_the_file_without_one() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_config(&dir, "sdk:\n  packages:\n    gcc: \"*\"");
    add_packages(&path, &PackageScope::Sdk, &names(&["make"])).unwrap();
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        "sdk:\n  packages:\n    gcc: \"*\"\n    make: \"*\""
    );
}

#[test]
fn add_packages_refusals_name_the_missing_section_and_leave_the_file_alone() {
    let dir = tempfile::tempdir().unwrap();
    let text = "\
extensions:
  alpha:
    version: \"1\"
runtimes:
  prod:
    extensions:
      - alpha
";
    let path = write_config(&dir, text);
    let cases = [
        (
            PackageScope::Extension("ghost".into()),
            "Extension 'ghost' not found in avocado.yaml",
        ),
        (
            PackageScope::Runtime("ghost".into()),
            "Runtime 'ghost' not found in avocado.yaml",
        ),
        (
            PackageScope::Extension("alpha".into()),
            "No 'packages:' block found in the extension 'alpha' section",
        ),
        (
            PackageScope::Runtime("prod".into()),
            "No 'packages:' block found in the runtime 'prod' section",
        ),
        (
            PackageScope::Sdk,
            "Top-level key 'sdk' not found in avocado.yaml",
        ),
    ];
    for (scope, message) in cases {
        let err = add_packages(&path, &scope, &names(&["x"])).unwrap_err();
        assert_eq!(err.to_string(), message, "scope {scope:?}");
        let err = remove_packages(&path, &scope, &names(&["x"])).unwrap_err();
        assert_eq!(err.to_string(), message, "remove, scope {scope:?}");
    }
    assert_eq!(fs::read_to_string(&path).unwrap(), text);
}

#[test]
fn add_packages_without_an_extensions_section_reports_the_missing_top_level_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_config(&dir, "sdk:\n  packages:\n    gcc: \"*\"\n");
    let err = add_packages(
        &path,
        &PackageScope::Extension("alpha".into()),
        &names(&["x"]),
    )
    .unwrap_err();
    assert_eq!(
        err.to_string(),
        "Top-level key 'extensions' not found in avocado.yaml"
    );
    let err =
        add_packages(&path, &PackageScope::Runtime("prod".into()), &names(&["x"])).unwrap_err();
    assert_eq!(
        err.to_string(),
        "Top-level key 'runtimes' not found in avocado.yaml"
    );
}

#[test]
fn remove_packages_drops_quoted_and_plain_entries_and_keeps_comments() {
    let dir = tempfile::tempdir().unwrap();
    let text = "\
sdk:
  packages:
    gcc: \"*\"
    # toolchain note
    \"make\": \"*\"
    'cmake': \"*\"
    zlib: \"*\"
";
    let path = write_config(&dir, text);
    let removed = remove_packages(
        &path,
        &PackageScope::Sdk,
        &names(&["make", "cmake", "nope"]),
    )
    .unwrap();
    assert_eq!(removed, vec!["make".to_string(), "cmake".to_string()]);
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        "sdk:\n  packages:\n    gcc: \"*\"\n    # toolchain note\n    zlib: \"*\"\n"
    );
}

#[test]
fn remove_packages_that_match_nothing_leave_the_file_byte_identical() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_config(&dir, PACKAGES);
    let removed = remove_packages(&path, &PackageScope::Sdk, &names(&["absent"])).unwrap();
    assert!(removed.is_empty());
    assert_eq!(fs::read_to_string(&path).unwrap(), PACKAGES);
}

#[test]
fn remove_packages_on_a_missing_file_names_the_path_in_the_read_failure() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("absent.yaml");
    let err = remove_packages(&path, &PackageScope::Sdk, &names(&["make"])).unwrap_err();
    assert!(
        format!("{err:#}").starts_with(&format!("Failed to read {}", path.display())),
        "{err:#}"
    );
}

#[test]
fn a_read_only_config_makes_every_writer_fail_with_the_path_in_the_message() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let text = "\
extensions:
  alpha:
    version: \"1\"
    packages:
      curl: \"*\"
runtimes:
  prod:
    extensions:
      - alpha
      - avocado-ext-connect-config
connect:
  org: o
sdk:
  packages:
    gcc: \"*\"
";
    let path = write_config(&dir, text);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).unwrap();
    // root ignores the mode bits; the writers cannot fail there.
    if fs::OpenOptions::new().append(true).open(&path).is_ok() {
        return;
    }
    let prefix = format!("Failed to write {}", path.display());
    let failures = [
        (
            "add_packages",
            add_packages(&path, &PackageScope::Sdk, &names(&["make"])).unwrap_err(),
        ),
        (
            "remove_packages",
            remove_packages(&path, &PackageScope::Sdk, &names(&["gcc"])).unwrap_err(),
        ),
        (
            "ensure_connect_extensions",
            ensure_connect_extensions(&path, "prod").unwrap_err(),
        ),
        (
            "ensure_extension_overlay",
            ensure_extension_overlay(&path, "alpha", "ov").unwrap_err(),
        ),
        (
            "remove_connect_fields",
            remove_connect_fields(&path).unwrap_err(),
        ),
        (
            "remove_connect_config_extension",
            remove_connect_config_extension(&path, "prod").unwrap_err(),
        ),
        (
            "set_connect_fields",
            set_connect_fields(&path, "o", "p", "k").unwrap_err(),
        ),
    ];
    for (name, err) in failures {
        assert!(format!("{err:#}").starts_with(&prefix), "{name}: {err:#}");
    }
    assert_eq!(fs::read_to_string(&path).unwrap(), text);
}

// ---- ensure_connect_extensions ---------------------------------------

const CONNECT_BASE: &str = "\
extensions:
  alpha:
    version: \"1\"

runtimes:
  prod:
    extensions:
      - alpha
";

#[test]
fn ensure_connect_extensions_adds_three_definitions_and_orders_the_runtime_entries() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_config(&dir, CONNECT_BASE);
    assert!(ensure_connect_extensions(&path, "prod").unwrap());
    let doc = yaml(&path);
    let ext = &doc["extensions"];
    assert_eq!(ext["alpha"]["version"], v("1"));
    assert_eq!(
        ext["avocado-ext-connect-config"]["types"],
        serde_yaml::from_str::<serde_yaml::Value>("[confext]").unwrap()
    );
    assert_eq!(ext["avocado-ext-connect-config"]["version"], v("0.1.0"));
    assert_eq!(ext["avocado-ext-connect-config"]["overlay"], v("overlay"));
    for name in ["avocado-ext-connect", "avocado-ext-tunnels"] {
        assert_eq!(ext[name]["source"]["type"], v("package"), "{name}");
        assert_eq!(ext[name]["source"]["version"], v("*"), "{name}");
    }
    assert_eq!(
        seq_names(&doc["runtimes"]["prod"]["extensions"]),
        [
            "alpha",
            "avocado-ext-connect-config",
            "avocado-ext-connect",
            "avocado-ext-tunnels"
        ]
    );
    // The runtimes section still follows the extensions section.
    assert!(fs::read_to_string(&path)
        .unwrap()
        .contains("\n\nruntimes:\n  prod:"));
}

#[test]
fn ensure_connect_extensions_a_second_run_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_config(&dir, CONNECT_BASE);
    assert!(ensure_connect_extensions(&path, "prod").unwrap());
    let first = fs::read_to_string(&path).unwrap();
    assert!(!ensure_connect_extensions(&path, "prod").unwrap());
    assert_eq!(fs::read_to_string(&path).unwrap(), first);
}

#[test]
fn ensure_connect_extensions_puts_connect_config_ahead_of_an_existing_connect_entry() {
    let dir = tempfile::tempdir().unwrap();
    let text = "\
extensions:
  \"avocado-ext-connect\":
    source:
      type: package
      version: \"*\"
  avocado-ext-tunnels:
    source:
      type: package
      version: \"*\"
runtimes:
  prod:
    extensions:
    - alpha
    - avocado-ext-connect
    # keep
    - avocado-ext-tunnels
    packages:
      busybox: \"*\"
";
    let path = write_config(&dir, text);
    assert!(ensure_connect_extensions(&path, "prod").unwrap());
    let doc = yaml(&path);
    assert_eq!(
        seq_names(&doc["runtimes"]["prod"]["extensions"]),
        [
            "alpha",
            "avocado-ext-connect-config",
            "avocado-ext-connect",
            "avocado-ext-tunnels"
        ]
    );
    let out = fs::read_to_string(&path).unwrap();
    assert!(
        out.contains("    - avocado-ext-connect-config\n    - avocado-ext-connect\n    # keep\n"),
        "{out}"
    );
    // Only the missing definition was added; the quoted one was recognised.
    assert_eq!(out.matches("avocado-ext-connect\":").count(), 1, "{out}");
    assert_eq!(doc["runtimes"]["prod"]["packages"]["busybox"], v("*"));
}

#[test]
fn ensure_connect_extensions_refusals_leave_the_file_alone() {
    let dir = tempfile::tempdir().unwrap();
    let cases = [
        (
            CONNECT_BASE,
            "ghost",
            "Runtime 'ghost' not found in avocado.yaml",
        ),
        (
            "extensions:\n  alpha:\n    version: \"1\"\nruntimes:\n  prod:\n    packages:\n      a: \"*\"\n",
            "prod",
            "No 'extensions:' list found in runtime 'prod'",
        ),
        (
            "runtimes:\n  prod:\n    extensions:\n      - alpha\n",
            "prod",
            "Top-level key 'extensions' not found in avocado.yaml",
        ),
    ];
    for (text, runtime, message) in cases {
        let path = write_config(&dir, text);
        let err = ensure_connect_extensions(&path, runtime).unwrap_err();
        assert_eq!(err.to_string(), message);
        assert_eq!(fs::read_to_string(&path).unwrap(), text);
    }
}

#[test]
fn ensure_connect_extensions_on_a_missing_file_names_the_path_in_the_read_failure() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("absent.yaml");
    let err = ensure_connect_extensions(&path, "prod").unwrap_err();
    assert!(
        format!("{err:#}").starts_with(&format!("Failed to read {}", path.display())),
        "{err:#}"
    );
}

// ---- ensure_extension_overlay ----------------------------------------

#[test]
fn ensure_extension_overlay_returns_the_existing_value_without_quotes_and_does_not_write() {
    let dir = tempfile::tempdir().unwrap();
    let text = "extensions:\n  alpha:\n    overlay: \"ov-dir\"\n  beta:\n    overlay: 'other'\n";
    let path = write_config(&dir, text);
    assert_eq!(
        ensure_extension_overlay(&path, "alpha", "default").unwrap(),
        "ov-dir"
    );
    assert_eq!(
        ensure_extension_overlay(&path, "beta", "default").unwrap(),
        "other"
    );
    assert_eq!(fs::read_to_string(&path).unwrap(), text);
}

#[test]
fn ensure_extension_overlay_inserts_after_the_last_content_line_when_only_nested_overlay_exists() {
    let dir = tempfile::tempdir().unwrap();
    let text = "\
extensions:
  alpha:
    version: \"1\"
    packages:
      overlay: nested

  beta:
    version: \"2\"
";
    let path = write_config(&dir, text);
    assert_eq!(
        ensure_extension_overlay(&path, "alpha", "ov").unwrap(),
        "ov"
    );
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        "\
extensions:
  alpha:
    version: \"1\"
    packages:
      overlay: nested
    overlay: ov

  beta:
    version: \"2\"
"
    );
}

#[test]
fn ensure_extension_overlay_refusals_name_the_missing_piece() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_config(&dir, "extensions:\n  alpha:\n    version: \"1\"\n");
    let err = ensure_extension_overlay(&path, "ghost", "ov").unwrap_err();
    assert_eq!(
        err.to_string(),
        "Extension 'ghost' not found in avocado.yaml"
    );
    let path = write_config(&dir, "runtimes:\n  prod: {}\n");
    let err = ensure_extension_overlay(&path, "alpha", "ov").unwrap_err();
    assert_eq!(
        err.to_string(),
        "Top-level key 'extensions' not found in avocado.yaml"
    );
    let err = ensure_extension_overlay(&dir.path().join("absent.yaml"), "alpha", "ov").unwrap_err();
    assert!(format!("{err:#}").starts_with("Failed to read "), "{err:#}");
}

// ---- remove_connect_fields -------------------------------------------

#[test]
fn remove_connect_fields_drops_the_block_its_blank_line_and_indented_trailing_comment() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_config(
        &dir,
        "name: x\n\nconnect:\n  org: a\n  project: b\n  # trailing indented comment\n\nruntimes:\n  prod: {}\n",
    );
    assert!(remove_connect_fields(&path).unwrap());
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        "name: x\n\nruntimes:\n  prod: {}\n"
    );
}

#[test]
fn remove_connect_fields_as_the_first_key_leaves_no_leading_blank_line() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_config(&dir, "connect:\n  org: a\n\nname: x\n");
    assert!(remove_connect_fields(&path).unwrap());
    assert_eq!(fs::read_to_string(&path).unwrap(), "name: x\n");
}

#[test]
fn remove_connect_fields_without_a_connect_block_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let text = "name: x\n  connect:\n    org: nested-not-top-level\n";
    let path = write_config(&dir, text);
    assert!(!remove_connect_fields(&path).unwrap());
    assert_eq!(fs::read_to_string(&path).unwrap(), text);
}

#[test]
fn remove_connect_fields_on_a_missing_file_names_the_path_in_the_read_failure() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("absent.yaml");
    let err = remove_connect_fields(&path).unwrap_err();
    assert!(
        format!("{err:#}").starts_with(&format!("Failed to read {}", path.display())),
        "{err:#}"
    );
}

// ---- remove_connect_config_extension ---------------------------------

#[test]
fn remove_connect_config_extension_drops_the_runtime_entry_and_the_definition_with_its_comment() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_config(
        &dir,
        "\
extensions:

  avocado-ext-connect-config:
    types:
      - confext
    version: \"0.1.0\"
    # trailing note

  other:
    version: \"1\"

runtimes:
  prod:
    extensions:
      - avocado-ext-connect-config
      - other
",
    );
    assert!(remove_connect_config_extension(&path, "prod").unwrap());
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        "\
extensions:
  other:
    version: \"1\"

runtimes:
  prod:
    extensions:
      - other
"
    );
}

#[test]
fn remove_connect_config_extension_keeps_the_blank_line_before_a_later_extension() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_config(
        &dir,
        "\
extensions:
  other:
    version: \"1\"

  \"avocado-ext-connect-config\":
    version: \"0.1.0\"

runtimes:
  prod:
    extensions:
      - other
",
    );
    // The runtime has no entry; only the (quoted) definition goes.
    assert!(remove_connect_config_extension(&path, "prod").unwrap());
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        "\
extensions:
  other:
    version: \"1\"

runtimes:
  prod:
    extensions:
      - other
"
    );
}

#[test]
fn remove_connect_config_extension_when_absent_reports_no_change() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_config(&dir, CONNECT_BASE);
    assert!(!remove_connect_config_extension(&path, "prod").unwrap());
    assert_eq!(fs::read_to_string(&path).unwrap(), CONNECT_BASE);
}

#[test]
fn remove_connect_config_extension_on_a_missing_file_names_the_path_in_the_read_failure() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("absent.yaml");
    let err = remove_connect_config_extension(&path, "prod").unwrap_err();
    assert!(
        format!("{err:#}").starts_with(&format!("Failed to read {}", path.display())),
        "{err:#}"
    );
}

// ---- set_connect_fields ----------------------------------------------

#[test]
fn set_connect_fields_appends_a_block_to_a_file_without_trailing_newline() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_config(&dir, "name: x");
    set_connect_fields(&path, "org1", "proj1", "key1").unwrap();
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        "name: x\n\nconnect:\n  org: org1\n  project: proj1\n  server_key: key1\n"
    );
}

#[test]
fn set_connect_fields_replaces_values_keeping_quotes_anchors_comments_and_dropping_scalar_bodies() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_config(
        &dir,
        "\
connect:
  # leading comment
  org: \"old\"  # keep me
  project: &p oldp
  server_key: |
    line1
    line2
other: 1
",
    );
    set_connect_fields(&path, "NEWORG", "newp", "newkey").unwrap();
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        "\
connect:
  # leading comment
  org: \"NEWORG\"  # keep me
  project: &p newp
  server_key: newkey
other: 1
"
    );
}

#[test]
fn set_connect_fields_drops_the_continuation_of_a_multi_line_quoted_value() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_config(
        &dir,
        "connect:\n  project: \"multi\n    line\"\n  org: x\nname: y\n",
    );
    set_connect_fields(&path, "o", "p", "k").unwrap();
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        "connect:\n  project: \"p\"\n  org: o\n  server_key: k\nname: y\n"
    );
}

#[test]
fn set_connect_fields_adds_missing_fields_after_the_last_real_child_before_trailing_comments() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_config(&dir, "connect:\n  org: a\n  # trailing\nname: x\n");
    set_connect_fields(&path, "o", "p", "k").unwrap();
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        "connect:\n  org: o\n  project: p\n  server_key: k\n  # trailing\nname: x\n"
    );
}

#[test]
fn set_connect_fields_fills_an_empty_connect_block_at_two_space_indent() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_config(&dir, "connect:\nname: x\n");
    set_connect_fields(&path, "o", "p", "k").unwrap();
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        "connect:\n  org: o\n  project: p\n  server_key: k\nname: x\n"
    );
}

#[test]
fn set_connect_fields_follows_the_indent_of_the_first_child() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_config(&dir, "connect:\n    org: a\n    deep:\n        x: 1\n");
    set_connect_fields(&path, "o", "p", "k").unwrap();
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        "connect:\n    org: o\n    deep:\n        x: 1\n    project: p\n    server_key: k\n"
    );
}

#[test]
fn set_connect_fields_on_a_missing_file_names_the_path_in_the_read_failure() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("absent.yaml");
    let err = set_connect_fields(&path, "o", "p", "k").unwrap_err();
    assert!(
        format!("{err:#}").starts_with(&format!("Failed to read {}", path.display())),
        "{err:#}"
    );
}

// ---- bake_extension_version ------------------------------------------

#[test]
fn bake_extension_version_without_an_extensions_block_says_so() {
    let err =
        bake_extension_version("runtimes:\n  prod: {}\n", "alpha", "x86_64", "1.2.3").unwrap_err();
    assert_eq!(
        err.to_string(),
        "could not locate `extensions:` block while baking version for 'alpha'"
    );
}

#[test]
fn bake_extension_version_for_an_unknown_extension_names_it() {
    let err = bake_extension_version(
        "extensions:\n  beta:\n    version: x\n",
        "alpha",
        "x86_64",
        "1.2.3",
    )
    .unwrap_err();
    assert_eq!(
        err.to_string(),
        "could not locate extension 'alpha' in the packaged avocado.yaml"
    );
}

#[test]
fn bake_extension_version_replaces_direct_and_override_versions_but_not_nested_ones() {
    let text = "\
extensions:
  # a comment
  alpha:
    version: '{{ env.AVOCADO_EXT_VERSION }}'
    target-x86_64:
      version: '{{ env.AVOCADO_EXT_VERSION }}'
      packages:
        version: untouched
    packages:
      curl:
        version: '{{ env.PKG }}'
  beta:
    version: other
";
    let out = bake_extension_version(text, "alpha", "x86_64", "1.2.3").unwrap();
    assert_eq!(
        out,
        "\
extensions:
  # a comment
  alpha:
    version: '1.2.3'
    target-x86_64:
      version: '1.2.3'
      packages:
        version: untouched
    packages:
      curl:
        version: '{{ env.PKG }}'
  beta:
    version: other
"
    );
}

#[test]
fn bake_extension_version_inserts_a_direct_version_and_matches_template_keys() {
    let text = "extensions:\n  avocado-bsp-{{ avocado.target }}:\n    kernel-6:\n      version: old\n    other: 1";
    let out = bake_extension_version(text, "avocado-bsp-qemux86-64", "qemux86-64", "9.9").unwrap();
    assert_eq!(
        out,
        "extensions:\n  avocado-bsp-{{ avocado.target }}:\n    version: '9.9'\n    kernel-6:\n      version: '9.9'\n    other: 1"
    );
}
