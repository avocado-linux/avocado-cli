//! `signing-keys create` must reject a duplicate name before generating anything.

use avocado_cli::commands::signing_keys::SigningKeysCreateCommand;
use serial_test::serial;
use std::collections::BTreeSet;
use std::env;

/// `read_dir` has no ordering guarantee, so compare the directory as a set.
fn entries(dir: &std::path::Path) -> BTreeSet<std::ffi::OsString> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect()
}

fn create(name: &str, algorithm: &str) -> anyhow::Result<()> {
    SigningKeysCreateCommand::new(
        Some(name.to_string()),
        None,
        None,
        None,
        None,
        false,
        "prompt".to_string(),
        algorithm.to_string(),
    )
    .execute()
}

#[test]
#[serial] // AVOCADO_SIGNING_KEYS_DIR is process-global
fn duplicate_name_does_not_generate_a_key() {
    let dir = tempfile::tempdir().unwrap();
    env::set_var("AVOCADO_SIGNING_KEYS_DIR", dir.path());

    create("dup", "ed25519").unwrap();
    let after_first = entries(dir.path());

    // rsa2048 shells out to openssl and writes a PEM pair; the duplicate name
    // has to be caught before any of that happens.
    let err = create("dup", "rsa2048").unwrap_err();
    assert!(err.to_string().contains("already exists"), "{err}");

    assert_eq!(
        after_first,
        entries(dir.path()),
        "second create left files behind"
    );
}

const EXPERIMENTAL_ENV: &str = "AVOCADO_TUF_EXPERIMENTAL_KEYTYPES";

#[test]
#[serial] // both environment variables are process-global
fn mldsa65_creation_is_refused_without_the_experimental_switch() {
    let dir = tempfile::tempdir().unwrap();
    env::set_var("AVOCADO_SIGNING_KEYS_DIR", dir.path());
    env::remove_var(EXPERIMENTAL_ENV);

    let err = create("pq", "ml-dsa-65").unwrap_err();

    assert!(err.to_string().contains("is experimental"), "{err}");
    assert!(
        entries(dir.path()).is_empty(),
        "a refused create left files behind"
    );
}

#[test]
#[serial]
fn mldsa65_cannot_be_combined_with_pkcs11_options() {
    let dir = tempfile::tempdir().unwrap();
    env::set_var("AVOCADO_SIGNING_KEYS_DIR", dir.path());
    env::set_var(EXPERIMENTAL_ENV, "1");

    let err = SigningKeysCreateCommand::new(
        Some("pq".to_string()),
        None,
        Some("/dev/null".to_string()),
        None,
        None,
        false,
        "prompt".to_string(),
        "ml-dsa-65".to_string(),
    )
    .execute()
    .unwrap_err();
    env::remove_var(EXPERIMENTAL_ENV);

    assert!(
        err.to_string().contains(
            "--algorithm ml-dsa-65 is file-based; it cannot be combined with PKCS#11 options"
        ),
        "{err}"
    );
    assert!(entries(dir.path()).is_empty());
}

#[test]
#[serial]
fn mldsa65_with_the_switch_writes_a_file_based_key() {
    let dir = tempfile::tempdir().unwrap();
    env::set_var("AVOCADO_SIGNING_KEYS_DIR", dir.path());
    env::set_var(EXPERIMENTAL_ENV, "1");

    let result = create("pq", "ml-dsa-65");
    env::remove_var(EXPERIMENTAL_ENV);

    result.unwrap();
    let names: Vec<String> = entries(dir.path())
        .into_iter()
        .map(|n| n.to_string_lossy().into_owned())
        .collect();
    assert!(
        names.iter().any(|n| n.ends_with(".key")) && names.iter().any(|n| n.ends_with(".pub")),
        "expected a seed and a public key file, got {names:?}"
    );
}
