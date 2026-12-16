//! Behavior of `avocado signing-keys {create,import,list,remove}` and
//! `avocado var-key {derive,enroll}`: exit codes, exact output, the registry
//! and key files left on disk, and the bytes handed to the device.
//!
//! Hermetic: the binary runs with HOME and XDG_* inside a tempdir (so the key
//! registry and the secrets store live there, never in the host config), no
//! PKCS#11 module is reachable, and `ssh` is the recording fake in
//! tests/support. Key material is generated with the host `openssl`, offline.

#[path = "common/fake_engine.rs"]
mod fake_engine;

use avocado_cli::utils::signing_keys::{
    ensure_dev_signing_key, get_key_entries, hmac_sha256, keyid_for_secret, validate_signing_keys,
    KeysRegistry,
};
use fake_engine::FakeEngine;
use serial_test::serial;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// A tempdir HOME plus helpers to run the binary against it.
struct Sandbox {
    engine: FakeEngine,
}

impl Sandbox {
    fn new() -> Self {
        Self {
            engine: FakeEngine::new(),
        }
    }

    fn keys_dir(&self) -> PathBuf {
        self.engine.home().join(".config/avocado/signing-keys")
    }

    fn secrets_dir(&self) -> PathBuf {
        self.engine.home().join(".config/avocado/secrets")
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = self.engine.command(env!("CARGO_BIN_EXE_avocado"), args);
        cmd.env_remove("AVOCADO_SIGNING_KEYS_DIR")
            // Never reach a real PKCS#11 module on the host.
            .env(
                "PKCS11_MODULE_PATH",
                self.engine.home().join("no-such-module.so"),
            )
            .current_dir(self.engine.home());
        cmd
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("run avocado")
    }

    fn run_with_stdin(&self, args: &[&str], stdin: &str) -> Output {
        let mut child = self
            .command(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn avocado");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        child.wait_with_output().expect("wait avocado")
    }

    fn registry(&self) -> serde_json::Value {
        let raw = fs::read_to_string(self.keys_dir().join("keys.json")).expect("read keys.json");
        serde_json::from_str(&raw).expect("parse keys.json")
    }

    fn write_registry(&self, entries: &[(&str, &str, &str, &str)]) {
        let mut keys = serde_json::Map::new();
        for (name, keyid, algorithm, uri) in entries {
            keys.insert(
                name.to_string(),
                serde_json::json!({
                    "keyid": keyid,
                    "algorithm": algorithm,
                    "created_at": "2024-03-05T10:20:30Z",
                    "uri": uri,
                }),
            );
        }
        fs::create_dir_all(self.keys_dir()).unwrap();
        fs::write(
            self.keys_dir().join("keys.json"),
            serde_json::json!({ "keys": keys }).to_string(),
        )
        .unwrap();
    }
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn code(out: &Output) -> i32 {
    out.status.code().expect("exit code")
}

fn sorted_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .map(|rd| {
            rd.map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn openssl(args: &[&str]) -> Vec<u8> {
    let out = Command::new("openssl")
        .args(args)
        .output()
        .expect("run openssl");
    assert!(
        out.status.success(),
        "openssl {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

/// A self-signed certificate and its private key; `newkey` is an openssl
/// `-newkey` spec such as `rsa:2048`.
fn gen_pair(dir: &Path, stem: &str, newkey: &str) -> (PathBuf, PathBuf) {
    let key = dir.join(format!("{stem}.key"));
    let cert = dir.join(format!("{stem}.crt"));
    let mut args = vec![
        "req", "-batch", "-new", "-x509", "-sha256", "-nodes", "-days", "30", "-newkey", newkey,
        "-subj", "/CN=test",
    ];
    if newkey == "ec" {
        args.extend(["-pkeyopt", "ec_paramgen_curve:prime256v1"]);
    }
    args.extend([
        "-keyout",
        key.to_str().unwrap(),
        "-out",
        cert.to_str().unwrap(),
    ]);
    openssl(&args);
    (key, cert)
}

/// Independent key id of a certificate: sha256 of its DER.
fn cert_keyid(cert: &Path) -> String {
    let der = openssl(&["x509", "-in", cert.to_str().unwrap(), "-outform", "DER"]);
    sha256_hex(&der)
}

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// Windows has no file mode; these tests only compile there (the Windows job
/// is `cargo check`), so the helper reports the mode the assertions expect.
#[cfg(not(unix))]
fn mode(_path: &Path) -> u32 {
    0o600
}

// ---------------------------------------------------------------------------
// signing-keys list
// ---------------------------------------------------------------------------

#[test]
fn list_with_no_registry_says_none_registered_and_how_to_create() {
    let sb = Sandbox::new();
    let out = sb.run(&["signing-keys", "list"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        "No signing keys registered.\n\nCreate a new key with: avocado signing-keys create [NAME]\n"
    );
}

#[test]
fn list_sorts_by_name_and_classifies_each_uri_type() {
    let sb = Sandbox::new();
    sb.write_registry(&[
        ("zeta", "kz", "ed25519", "file:///keys/kz"),
        (
            "tpmkey",
            "kt",
            "ecdsa-p256",
            "pkcs11:token=avocado;object=a",
        ),
        ("tpm2", "k2", "ecdsa-p256", "pkcs11:token=My%20TPM;object=b"),
        (
            "yubi",
            "ky",
            "ecdsa-p256",
            "pkcs11:token=YubiKey%20PIV;object=c",
        ),
        ("other", "ko", "ecdsa-p256", "pkcs11:token=SoftHSM;object=d"),
        ("broken", "kb", "unknown", "pkcs11:object=only"),
        ("weird", "kw", "unknown", "https://example.invalid/key"),
    ]);
    let out = sb.run(&["signing-keys", "list"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let entry = |name: &str, keyid: &str, algo: &str, ty: &str| {
        format!(
            "  {name}\n    Key ID:    {keyid}\n    Algorithm: {algo}\n    Type:      {ty}\n    Created:   2024-03-05 10:20:30 UTC\n\n"
        )
    };
    let expected = format!(
        "Registered signing keys:\n\n{}{}{}{}{}{}{}",
        entry("broken", "kb", "unknown", "pkcs11"),
        entry("other", "ko", "ecdsa-p256", "pkcs11"),
        entry("tpm2", "k2", "ecdsa-p256", "tpm"),
        entry("tpmkey", "kt", "ecdsa-p256", "tpm"),
        entry("weird", "kw", "unknown", "unknown"),
        entry("yubi", "ky", "ecdsa-p256", "yubikey"),
        entry("zeta", "kz", "ed25519", "file"),
    );
    assert_eq!(stdout(&out), expected);
}

#[test]
fn list_fails_with_the_registry_path_when_keys_json_is_not_json() {
    let sb = Sandbox::new();
    fs::create_dir_all(sb.keys_dir()).unwrap();
    fs::write(sb.keys_dir().join("keys.json"), "{not json").unwrap();
    let out = sb.run(&["signing-keys", "list"]);
    assert_ne!(code(&out), 0);
    assert!(
        stderr(&out).contains("Failed to parse registry file")
            && stderr(&out).contains("keys.json"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn list_fails_when_keys_json_cannot_be_read() {
    let sb = Sandbox::new();
    fs::create_dir_all(sb.keys_dir().join("keys.json")).unwrap();
    let out = sb.run(&["signing-keys", "list"]);
    assert_ne!(code(&out), 0);
    assert!(
        stderr(&out).contains("Failed to read registry file"),
        "{}",
        stderr(&out)
    );
}

// ---------------------------------------------------------------------------
// signing-keys create
// ---------------------------------------------------------------------------

#[test]
fn create_ed25519_registers_the_name_and_writes_a_private_key_only_the_owner_reads() {
    let sb = Sandbox::new();
    let out = sb.run(&["signing-keys", "create", "release"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));

    let reg = sb.registry();
    let entry = &reg["keys"]["release"];
    let keyid = entry["keyid"].as_str().unwrap().to_string();
    assert_eq!(keyid.len(), 64);
    assert_eq!(entry["algorithm"], "ed25519");
    assert_eq!(
        entry["uri"],
        format!("file://{}", sb.keys_dir().join(&keyid).display())
    );
    assert_eq!(
        stdout(&out),
        format!(
            "Created signing key:\n  Name:      release\n  Key ID:    {keyid}\n  Algorithm: ed25519\n  Type:      file\n  Location:  {}\n",
            sb.keys_dir().display()
        )
    );
    assert_eq!(
        sorted_names(&sb.keys_dir()),
        vec![
            format!("{keyid}.key"),
            format!("{keyid}.pub"),
            "keys.json".to_string()
        ]
    );
    assert_eq!(mode(&sb.keys_dir().join(format!("{keyid}.key"))), 0o600);
}

#[test]
fn create_without_a_name_uses_the_key_id_as_the_name() {
    let sb = Sandbox::new();
    let out = sb.run(&["signing-keys", "create"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let reg = sb.registry();
    let keys = reg["keys"].as_object().unwrap();
    assert_eq!(keys.len(), 1);
    let (name, entry) = keys.iter().next().unwrap();
    assert_eq!(name, entry["keyid"].as_str().unwrap());
    assert!(stdout(&out).contains(&format!("  Name:      {name}\n")));
}

#[test]
fn create_with_a_pkcs11_uri_registers_it_under_the_hash_of_the_uri() {
    let sb = Sandbox::new();
    let uri = "pkcs11:token=YubiKey;object=signing-key";
    let out = sb.run(&["signing-keys", "create", "hw", "--uri", uri]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let keyid = sha256_hex(uri.as_bytes());
    assert_eq!(
        stdout(&out),
        format!(
            "Created signing key:\n  Name:      hw\n  Key ID:    {keyid}\n  Algorithm: unknown\n  Type:      PKCS#11\n  URI:       {uri}\n"
        )
    );
    let reg = sb.registry();
    assert_eq!(reg["keys"]["hw"]["uri"], uri);
    // Nothing is generated for a hardware reference.
    assert_eq!(sorted_names(&sb.keys_dir()), vec!["keys.json".to_string()]);
}

#[test]
fn create_with_a_non_pkcs11_uri_is_rejected_and_registers_nothing() {
    let sb = Sandbox::new();
    let out = sb.run(&[
        "signing-keys",
        "create",
        "bad",
        "--uri",
        "https://x.invalid/k",
    ]);
    assert_ne!(code(&out), 0);
    assert!(
        stderr(&out).contains("Invalid URI: 'https://x.invalid/k'. Expected a pkcs11: URI"),
        "{}",
        stderr(&out)
    );
    assert!(!sb.keys_dir().join("keys.json").exists());
}

#[test]
fn create_with_an_unknown_algorithm_names_the_accepted_ones() {
    let sb = Sandbox::new();
    let out = sb.run(&["signing-keys", "create", "k", "--algorithm", "dsa"]);
    assert_ne!(code(&out), 0);
    assert!(
        stderr(&out).contains("--algorithm dsa: expected ed25519, rsa2048, rsa4096 or hmac-sha256"),
        "{}",
        stderr(&out)
    );
    assert!(!sb.keys_dir().exists());
}

#[test]
fn create_hmac_secret_cannot_be_combined_with_a_pkcs11_uri() {
    let sb = Sandbox::new();
    let out = sb.run(&[
        "signing-keys",
        "create",
        "k",
        "--algorithm",
        "hmac-sha256",
        "--uri",
        "pkcs11:token=a;object=b",
    ]);
    assert_ne!(code(&out), 0);
    assert!(
        stderr(&out).contains(
            "--algorithm hmac-sha256 is a file-backed secret for now; it cannot be combined with PKCS#11 options"
        ),
        "{}",
        stderr(&out)
    );
    assert!(!sb.secrets_dir().exists());
}

#[test]
fn create_rsa_cannot_be_combined_with_a_pkcs11_device() {
    let sb = Sandbox::new();
    let out = sb.run(&[
        "signing-keys",
        "create",
        "k",
        "--algorithm",
        "rsa2048",
        "--pkcs11-device",
        "tpm",
    ]);
    assert_ne!(code(&out), 0);
    assert!(
        stderr(&out).contains(
            "--algorithm rsa2048 is file-based; it cannot be combined with PKCS#11 options"
        ),
        "{}",
        stderr(&out)
    );
}

#[test]
fn create_hmac_secret_lands_in_the_host_only_secrets_dir_not_the_mounted_keys_dir() {
    let sb = Sandbox::new();
    let out = sb.run(&[
        "signing-keys",
        "create",
        "master",
        "--algorithm",
        "hmac-sha256",
    ]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));

    let reg = sb.registry();
    let entry = &reg["keys"]["master"];
    let keyid = entry["keyid"].as_str().unwrap();
    assert_eq!(entry["algorithm"], "hmac-sha256");
    let secret = sb.secrets_dir().join(format!("{keyid}.secret"));
    assert_eq!(entry["uri"], format!("file://{}", secret.display()));
    let bytes = fs::read(&secret).unwrap();
    assert_eq!(bytes.len(), 32);
    assert_eq!(keyid_for_secret(&bytes), keyid);
    assert_eq!(mode(&secret), 0o600);
    // The signing-keys directory is bind-mounted into build containers: only
    // the registry may be there.
    assert_eq!(sorted_names(&sb.keys_dir()), vec!["keys.json".to_string()]);
    assert!(stdout(&out).contains("  Type:      file\n"));
}

#[test]
fn create_with_a_duplicate_name_fails_and_keeps_the_first_key() {
    let sb = Sandbox::new();
    assert_eq!(code(&sb.run(&["signing-keys", "create", "dup"])), 0);
    let first = sb.registry();
    let out = sb.run(&["signing-keys", "create", "dup"]);
    assert_ne!(code(&out), 0);
    assert!(
        stderr(&out).contains("A key with name 'dup' already exists"),
        "{}",
        stderr(&out)
    );
    assert_eq!(sb.registry(), first);
}

#[test]
fn create_with_a_pkcs11_device_and_no_reachable_module_fails_naming_the_module() {
    let sb = Sandbox::new();
    let out = sb.run(&[
        "signing-keys",
        "create",
        "hw",
        "--pkcs11-device",
        "tpm",
        "--auth",
        "none",
        "--generate",
    ]);
    assert_ne!(code(&out), 0);
    assert!(
        stderr(&out).contains("PKCS11_MODULE_PATH set but file does not exist"),
        "{}",
        stderr(&out)
    );
    assert!(!sb.keys_dir().join("keys.json").exists());
}

#[test]
fn create_with_an_unknown_pkcs11_device_type_is_rejected() {
    let sb = Sandbox::new();
    let out = sb.run(&["signing-keys", "create", "hw", "--pkcs11-device", "nosuch"]);
    assert_ne!(code(&out), 0);
    assert!(!stderr(&out).is_empty());
    assert!(!sb.keys_dir().join("keys.json").exists());
}

#[test]
fn create_rsa2048_stores_a_matching_pem_pair_and_registers_the_certificate_hash() {
    let sb = Sandbox::new();
    let out = sb.run(&["signing-keys", "create", "fit", "--algorithm", "rsa2048"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));

    let reg = sb.registry();
    let entry = &reg["keys"]["fit"];
    let keyid = entry["keyid"].as_str().unwrap();
    assert_eq!(entry["algorithm"], "rsa2048");
    let cert = sb.keys_dir().join(format!("{keyid}.crt"));
    let key = sb.keys_dir().join(format!("{keyid}.key"));
    assert_eq!(cert_keyid(&cert), keyid);
    assert_eq!(mode(&key), 0o600);
    let subject = String::from_utf8(openssl(&[
        "x509",
        "-in",
        cert.to_str().unwrap(),
        "-noout",
        "-subject",
    ]))
    .unwrap();
    assert!(
        subject.contains("CN") && subject.contains("fit"),
        "{subject}"
    );
    assert!(stdout(&out).contains("  Algorithm: rsa2048\n  Type:      file\n"));
}

#[test]
fn create_rsa_without_openssl_on_path_says_how_to_import_instead() {
    let sb = Sandbox::new();
    let empty = tempfile::tempdir().unwrap();
    let out = sb
        .command(&["signing-keys", "create", "fit", "--algorithm", "rsa4096"])
        .env("PATH", empty.path())
        .output()
        .unwrap();
    assert_ne!(code(&out), 0);
    assert!(
        stderr(&out).contains("could not run openssl")
            && stderr(&out).contains("avocado signing-keys import"),
        "{}",
        stderr(&out)
    );
    assert!(!sb.keys_dir().join("keys.json").exists());
}

// ---------------------------------------------------------------------------
// signing-keys import
// ---------------------------------------------------------------------------

fn import(sb: &Sandbox, name: &str, key: &Path, cert: &Path, extra: &[&str]) -> Output {
    let mut args = vec![
        "signing-keys",
        "import",
        name,
        "--key",
        key.to_str().unwrap(),
        "--cert",
        cert.to_str().unwrap(),
    ];
    args.extend(extra);
    sb.run(&args)
}

#[test]
fn import_copies_the_pair_under_the_certificate_hash_and_reports_it() {
    let sb = Sandbox::new();
    let src = tempfile::tempdir().unwrap();
    let (key, cert) = gen_pair(src.path(), "fit", "rsa:2048");
    let keyid = cert_keyid(&cert);

    let out = import(&sb, "fit", &key, &cert, &["--algorithm", "rsa2048"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));

    let base = sb.keys_dir().join(&keyid);
    assert_eq!(
        stdout(&out),
        format!(
            "Imported signing key:\n  Name:      fit\n  Key ID:    {keyid}\n  Algorithm: rsa2048\n  Files:     {b}.key / {b}.crt\nUse it with: runtimes.<name>.signing.fit_key: fit\n",
            b = base.display()
        )
    );
    assert_eq!(
        fs::read(base.with_extension("key")).unwrap(),
        fs::read(&key).unwrap()
    );
    assert_eq!(
        fs::read(base.with_extension("crt")).unwrap(),
        fs::read(&cert).unwrap()
    );
    assert_eq!(mode(&base.with_extension("key")), 0o600);
    let reg = sb.registry();
    assert_eq!(reg["keys"]["fit"]["keyid"], keyid);
    assert_eq!(reg["keys"]["fit"]["algorithm"], "rsa2048");
    assert_eq!(
        reg["keys"]["fit"]["uri"],
        format!("file://{}", base.display())
    );
}

#[test]
fn import_rejects_an_algorithm_that_contradicts_the_key_size() {
    let sb = Sandbox::new();
    let src = tempfile::tempdir().unwrap();
    let (key, cert) = gen_pair(src.path(), "fit", "rsa:2048");
    let out = import(&sb, "fit", &key, &cert, &["--algorithm", "rsa4096"]);
    assert_ne!(code(&out), 0);
    assert!(
        stderr(&out).contains("--algorithm rsa4096 does not match the key, which is rsa2048"),
        "{}",
        stderr(&out)
    );
    assert!(!sb.keys_dir().exists());
}

#[test]
fn import_rejects_an_rsa_size_fit_signing_does_not_support() {
    let sb = Sandbox::new();
    let src = tempfile::tempdir().unwrap();
    let (key, cert) = gen_pair(src.path(), "small", "rsa:3072");
    let out = import(&sb, "fit", &key, &cert, &[]);
    assert_ne!(code(&out), 0);
    assert!(
        stderr(&out).contains("is an RSA-3072 key; FIT signing supports rsa2048 and rsa4096"),
        "{}",
        stderr(&out)
    );
    assert!(!sb.keys_dir().exists());
}

#[test]
fn import_rejects_a_key_that_is_not_the_certificates_private_key() {
    let sb = Sandbox::new();
    let src = tempfile::tempdir().unwrap();
    let (key_a, _cert_a) = gen_pair(src.path(), "a", "rsa:2048");
    let (_key_b, cert_b) = gen_pair(src.path(), "b", "rsa:2048");
    let out = import(&sb, "fit", &key_a, &cert_b, &[]);
    assert_ne!(code(&out), 0);
    assert!(
        stderr(&out).contains(&format!(
            "{} is not the private key of {}",
            key_a.display(),
            cert_b.display()
        )),
        "{}",
        stderr(&out)
    );
    assert!(!sb.keys_dir().exists());
}

#[test]
fn import_rejects_a_non_rsa_certificate() {
    let sb = Sandbox::new();
    let src = tempfile::tempdir().unwrap();
    let (key, cert) = gen_pair(src.path(), "ec", "ec");
    let out = import(&sb, "fit", &key, &cert, &[]);
    assert_ne!(code(&out), 0);
    assert!(
        stderr(&out).contains(&format!("{} is not an RSA certificate", cert.display())),
        "{}",
        stderr(&out)
    );
}

#[test]
fn import_of_a_missing_key_file_surfaces_the_openssl_error() {
    let sb = Sandbox::new();
    let src = tempfile::tempdir().unwrap();
    let (_key, cert) = gen_pair(src.path(), "fit", "rsa:2048");
    let out = import(&sb, "fit", &src.path().join("absent.key"), &cert, &[]);
    assert_ne!(code(&out), 0);
    assert!(stderr(&out).contains("openssl pkey:"), "{}", stderr(&out));
}

#[test]
fn import_of_a_taken_name_fails_and_leaves_the_first_pair_untouched() {
    let sb = Sandbox::new();
    let src = tempfile::tempdir().unwrap();
    let (key_a, cert_a) = gen_pair(src.path(), "a", "rsa:2048");
    let (key_b, cert_b) = gen_pair(src.path(), "b", "rsa:2048");
    assert_eq!(code(&import(&sb, "fit", &key_a, &cert_a, &[])), 0);
    let before = sorted_names(&sb.keys_dir());

    let out = import(&sb, "fit", &key_b, &cert_b, &[]);
    assert_ne!(code(&out), 0);
    assert!(
        stderr(&out).contains("A key with name 'fit' already exists"),
        "{}",
        stderr(&out)
    );
    assert_eq!(sorted_names(&sb.keys_dir()), before);
}

#[test]
fn import_of_an_already_registered_certificate_under_a_new_name_points_at_the_old_name() {
    let sb = Sandbox::new();
    let src = tempfile::tempdir().unwrap();
    let (key, cert) = gen_pair(src.path(), "a", "rsa:2048");
    let keyid = cert_keyid(&cert);
    assert_eq!(code(&import(&sb, "first", &key, &cert, &[])), 0);

    let out = import(&sb, "second", &key, &cert, &[]);
    assert_ne!(code(&out), 0);
    assert!(
        stderr(&out).contains(&format!(
            "This certificate is already registered as 'first' (key id {keyid})"
        )),
        "{}",
        stderr(&out)
    );
    assert!(sb.registry()["keys"].get("second").is_none());
}

// ---------------------------------------------------------------------------
// signing-keys remove
// ---------------------------------------------------------------------------

fn create_named(sb: &Sandbox, name: &str) -> String {
    let out = sb.run(&["signing-keys", "create", name]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    sb.registry()["keys"][name]["keyid"]
        .as_str()
        .unwrap()
        .to_string()
}

#[test]
fn remove_by_name_drops_the_registry_entry_and_deletes_the_key_files() {
    let sb = Sandbox::new();
    let keyid = create_named(&sb, "gone");
    create_named(&sb, "kept");
    let kept_id = sb.registry()["keys"]["kept"]["keyid"]
        .as_str()
        .unwrap()
        .to_string();

    let out = sb.run(&["signing-keys", "remove", "gone"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        format!("Removed signing key 'gone'\n  Key ID:  {keyid}\n  Deleted key files from disk\n")
    );
    let reg = sb.registry();
    assert!(reg["keys"].get("gone").is_none());
    assert!(reg["keys"].get("kept").is_some());
    let mut expected = vec![
        "keys.json".to_string(),
        format!("{kept_id}.key"),
        format!("{kept_id}.pub"),
    ];
    expected.sort();
    assert_eq!(sorted_names(&sb.keys_dir()), expected);
}

#[test]
fn remove_by_key_id_resolves_the_name() {
    let sb = Sandbox::new();
    let keyid = create_named(&sb, "named");
    let out = sb.run(&["signing-keys", "remove", &keyid]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(
        stdout(&out).starts_with("Removed signing key 'named'\n"),
        "{}",
        stdout(&out)
    );
    assert!(sb.registry()["keys"].as_object().unwrap().is_empty());
    assert_eq!(sorted_names(&sb.keys_dir()), vec!["keys.json".to_string()]);
}

#[test]
fn remove_of_an_unknown_key_fails_and_changes_nothing() {
    let sb = Sandbox::new();
    create_named(&sb, "present");
    let before = sb.registry();
    let files = sorted_names(&sb.keys_dir());
    let out = sb.run(&["signing-keys", "remove", "absent"]);
    assert_ne!(code(&out), 0);
    assert!(
        stderr(&out).contains("No signing key found with name or key ID 'absent'"),
        "{}",
        stderr(&out)
    );
    assert_eq!(sb.registry(), before);
    assert_eq!(sorted_names(&sb.keys_dir()), files);
}

#[test]
fn remove_delete_declined_keeps_the_key_and_its_files() {
    let sb = Sandbox::new();
    let keyid = create_named(&sb, "keepme");
    let before = sb.registry();
    let out = sb.run_with_stdin(&["signing-keys", "remove", "keepme", "--delete"], "n\n");
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(
        stdout(&out).contains(
            "WARNING: This will PERMANENTLY delete the file key 'keepme' from the hardware device."
        ) && stdout(&out).contains("This action cannot be undone. Continue? [y/N]: ")
            && stdout(&out).contains("Deletion cancelled.\n"),
        "{}",
        stdout(&out)
    );
    assert!(!stdout(&out).contains("Removed signing key"));
    assert_eq!(sb.registry(), before);
    assert!(sb.keys_dir().join(format!("{keyid}.key")).exists());
}

#[test]
fn remove_delete_confirmed_with_yes_removes_key_and_files() {
    let sb = Sandbox::new();
    let keyid = create_named(&sb, "bye");
    let out = sb.run_with_stdin(&["signing-keys", "remove", "bye", "--delete"], "YES\n");
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(
        stdout(&out).contains("Deleted key files from disk"),
        "{}",
        stdout(&out)
    );
    assert!(sb.registry()["keys"].as_object().unwrap().is_empty());
    assert!(!sb.keys_dir().join(format!("{keyid}.key")).exists());
    assert!(!sb.keys_dir().join(format!("{keyid}.pub")).exists());
}

#[test]
fn remove_of_a_secret_deletes_the_master_from_the_secrets_dir() {
    let sb = Sandbox::new();
    assert_eq!(
        code(&sb.run(&["signing-keys", "create", "m", "--algorithm", "hmac-sha256"])),
        0
    );
    let keyid = sb.registry()["keys"]["m"]["keyid"]
        .as_str()
        .unwrap()
        .to_string();
    let secret = sb.secrets_dir().join(format!("{keyid}.secret"));
    assert!(secret.exists());

    let out = sb.run(&["signing-keys", "remove", "m"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(!secret.exists(), "recovery master left on disk");
    assert!(stdout(&out).contains("Deleted key files from disk"));
}

#[test]
fn remove_reports_a_warning_but_still_drops_the_entry_when_a_key_file_cannot_be_deleted() {
    let sb = Sandbox::new();
    let keyid = create_named(&sb, "stuck");
    // A non-empty directory where the .key file should be: remove_file fails.
    let key = sb.keys_dir().join(format!("{keyid}.key"));
    fs::remove_file(&key).unwrap();
    fs::create_dir(&key).unwrap();
    fs::write(key.join("inner"), "x").unwrap();

    let out = sb.run(&["signing-keys", "remove", "stuck"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.starts_with("Removed signing key 'stuck' from registry\n  Warning: Failed to delete key files: Failed to delete key file:"),
        "{text}"
    );
    assert!(sb.registry()["keys"].get("stuck").is_none());
}

#[test]
fn remove_of_a_pkcs11_reference_leaves_the_hardware_alone() {
    let sb = Sandbox::new();
    let uri = "pkcs11:token=YubiKey;object=signing-key";
    assert_eq!(
        code(&sb.run(&["signing-keys", "create", "hw", "--uri", uri])),
        0
    );
    let keyid = sha256_hex(uri.as_bytes());
    let out = sb.run(&["signing-keys", "remove", "hw"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        format!(
            "Removed signing key 'hw'\n  Key ID: {keyid}\n  Note: PKCS#11 key reference removed (hardware key unchanged)\n  Tip: Use --delete to permanently delete the hardware key\n"
        )
    );
    assert!(sb.registry()["keys"].as_object().unwrap().is_empty());
}

#[test]
fn remove_delete_of_a_pkcs11_key_declined_restores_the_registry_entry() {
    let sb = Sandbox::new();
    let uri = "pkcs11:token=YubiKey;object=signing-key";
    assert_eq!(
        code(&sb.run(&["signing-keys", "create", "hw", "--uri", uri])),
        0
    );
    let before = sb.registry();
    let out = sb.run_with_stdin(&["signing-keys", "remove", "hw", "--delete"], "no\n");
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(
        stdout(&out).contains("PERMANENTLY delete the hardware key 'hw' from the hardware device")
            && stdout(&out).contains("Deletion cancelled.\n"),
        "{}",
        stdout(&out)
    );
    assert_eq!(sb.registry(), before);
}

#[test]
fn remove_delete_of_a_pkcs11_key_with_no_module_warns_and_still_drops_the_entry() {
    let sb = Sandbox::new();
    let uri = "pkcs11:token=YubiKey;object=signing-key";
    assert_eq!(
        code(&sb.run(&["signing-keys", "create", "hw", "--uri", uri])),
        0
    );
    let keyid = sha256_hex(uri.as_bytes());
    let out = sb.run_with_stdin(&["signing-keys", "remove", "hw", "--delete"], "y\n");
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.contains(&format!(
            "Removed signing key 'hw' from registry\n  Key ID: {keyid}\n  ⚠️  Warning: Failed to delete from hardware: PKCS11_MODULE_PATH set but file does not exist"
        )) && text.contains("You may need to delete it manually using device-specific tools."),
        "{text}"
    );
    assert!(sb.registry()["keys"].as_object().unwrap().is_empty());
}

// ---------------------------------------------------------------------------
// library: registry helpers behind the commands
// ---------------------------------------------------------------------------

#[test]
#[serial] // AVOCADO_SIGNING_KEYS_DIR is process-global
fn dev_signing_key_is_created_once_and_reused() {
    let dir = tempfile::tempdir().unwrap();
    std::env::set_var("AVOCADO_SIGNING_KEYS_DIR", dir.path());

    assert_eq!(ensure_dev_signing_key().unwrap(), "dev-signing-key");
    let registry = KeysRegistry::load().unwrap();
    assert_eq!(registry.keys.len(), 1);
    let entry = registry.get_key("dev-signing-key").unwrap().clone();
    assert_eq!(entry.algorithm, "ed25519");
    assert!(dir.path().join(format!("{}.key", entry.keyid)).exists());
    let files = sorted_names(dir.path());

    assert_eq!(ensure_dev_signing_key().unwrap(), "dev-signing-key");
    let again = KeysRegistry::load().unwrap();
    assert_eq!(again.keys.len(), 1);
    assert_eq!(again.get_key("dev-signing-key").unwrap().keyid, entry.keyid);
    assert_eq!(sorted_names(dir.path()), files);
    std::env::remove_var("AVOCADO_SIGNING_KEYS_DIR");
}

#[test]
#[serial]
fn key_lookups_resolve_names_and_key_ids_and_list_every_missing_key() {
    let dir = tempfile::tempdir().unwrap();
    std::env::set_var("AVOCADO_SIGNING_KEYS_DIR", dir.path());
    let mut registry = KeysRegistry::default();
    registry
        .add_key(
            "alpha".into(),
            avocado_cli::utils::signing_keys::KeyEntry {
                keyid: "id-alpha".into(),
                algorithm: "ed25519".into(),
                created_at: chrono::Utc::now(),
                uri: "file:///k/alpha".into(),
            },
        )
        .unwrap();
    registry.save().unwrap();

    validate_signing_keys(&[]).unwrap();
    validate_signing_keys(&["alpha".to_string()]).unwrap();
    let err = validate_signing_keys(&["alpha".to_string(), "nope".to_string(), "gone".to_string()])
        .unwrap_err()
        .to_string();
    assert!(
        err.ends_with("not found in the global registry: 'nope', 'gone'"),
        "{err}"
    );

    assert!(get_key_entries(&[]).unwrap().is_empty());
    let by_id = get_key_entries(&["id-alpha".to_string()]).unwrap();
    assert_eq!(by_id.len(), 1);
    assert_eq!(by_id[0].0, "alpha");
    let err = get_key_entries(&["alpha".to_string(), "x".to_string(), "y".to_string()])
        .unwrap_err()
        .to_string();
    assert!(
        err.ends_with("are not found in the global registry: 'x', 'y'"),
        "{err}"
    );
    std::env::remove_var("AVOCADO_SIGNING_KEYS_DIR");
}

#[test]
fn registry_refuses_a_duplicate_name_and_an_unknown_removal() {
    let mut registry = KeysRegistry::default();
    let entry = avocado_cli::utils::signing_keys::KeyEntry {
        keyid: "k".into(),
        algorithm: "ed25519".into(),
        created_at: chrono::Utc::now(),
        uri: "file:///k".into(),
    };
    registry.add_key("a".into(), entry.clone()).unwrap();
    assert_eq!(
        registry.add_key("a".into(), entry).unwrap_err().to_string(),
        "A key with name 'a' already exists"
    );
    assert_eq!(
        registry.remove_key("zzz").unwrap_err().to_string(),
        "No key found with name 'zzz'"
    );
    assert_eq!(registry.remove_key("a").unwrap().keyid, "k");
    assert!(registry.keys.is_empty());
}

// ---------------------------------------------------------------------------
// var-key
// ---------------------------------------------------------------------------

const MASTER: [u8; 32] = [7u8; 32];
const UID: &str = "0123abcd";

fn expected_passphrase(master: &[u8], uid: &str) -> [u8; 32] {
    let mut msg = b"avocado-var-recovery\0".to_vec();
    msg.extend_from_slice(uid.as_bytes());
    hmac_sha256(master, &msg)
}

fn var_config(sb: &Sandbox, recovery: Option<&str>) -> PathBuf {
    let recovery = recovery
        .map(|k| format!("      recovery: {k}\n"))
        .unwrap_or_default();
    let path = sb.engine.home().join("avocado.yaml");
    fs::write(
        &path,
        format!(
            "default_target: x86_64-unknown-linux-gnu\nruntimes:\n  dev:\n    target: x86_64-unknown-linux-gnu\n    var:\n      encrypt: true\n{recovery}extensions: {{}}\n"
        ),
    )
    .unwrap();
    path
}

/// Registers `name` as a file-backed hmac-sha256 secret holding `bytes`.
fn install_secret(sb: &Sandbox, name: &str, bytes: &[u8]) -> PathBuf {
    let keyid = keyid_for_secret(bytes);
    fs::create_dir_all(sb.secrets_dir()).unwrap();
    let path = sb.secrets_dir().join(format!("{keyid}.secret"));
    fs::write(&path, bytes).unwrap();
    sb.write_registry(&[(
        name,
        &keyid,
        "hmac-sha256",
        &format!("file://{}", path.display()),
    )]);
    path
}

#[test]
fn hmac_sha256_matches_the_rfc_4231_vector() {
    assert_eq!(
        hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
}

#[test]
fn derive_prints_the_hex_hmac_of_domain_separator_and_uid() {
    let sb = Sandbox::new();
    install_secret(&sb, "master", &MASTER);
    let cfg = var_config(&sb, Some("master"));
    let out = sb.run(&[
        "var-key",
        "derive",
        "dev",
        "--uid",
        "  0123abcd\n",
        "-C",
        cfg.to_str().unwrap(),
    ]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        format!("{}\n", hex(&expected_passphrase(&MASTER, UID)))
    );
}

#[test]
fn derive_raw_writes_the_32_passphrase_bytes_with_no_newline() {
    let sb = Sandbox::new();
    install_secret(&sb, "master", &MASTER);
    let cfg = var_config(&sb, Some("master"));
    let out = sb.run(&[
        "var-key",
        "derive",
        "dev",
        "--uid",
        UID,
        "--raw",
        "-C",
        cfg.to_str().unwrap(),
    ]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(out.stdout, expected_passphrase(&MASTER, UID).to_vec());
}

#[test]
fn derive_gives_each_uid_its_own_passphrase() {
    let sb = Sandbox::new();
    install_secret(&sb, "master", &MASTER);
    let cfg = var_config(&sb, Some("master"));
    let run = |uid: &str| {
        stdout(&sb.run(&[
            "var-key",
            "derive",
            "dev",
            "--uid",
            uid,
            "-C",
            cfg.to_str().unwrap(),
        ]))
    };
    assert_ne!(run("aaaa"), run("bbbb"));
}

#[test]
fn derive_with_an_empty_uid_fails_before_reading_the_config() {
    let sb = Sandbox::new();
    let out = sb.run(&[
        "var-key",
        "derive",
        "dev",
        "--uid",
        "  ",
        "-C",
        "/nonexistent.yaml",
    ]);
    assert_ne!(code(&out), 0);
    assert!(stderr(&out).contains("--uid is empty"), "{}", stderr(&out));
}

#[test]
fn derive_without_var_recovery_in_the_config_names_the_missing_key() {
    let sb = Sandbox::new();
    let cfg = var_config(&sb, None);
    let out = sb.run(&[
        "var-key",
        "derive",
        "dev",
        "--uid",
        UID,
        "-C",
        cfg.to_str().unwrap(),
    ]);
    assert_ne!(code(&out), 0);
    assert!(
        stderr(&out).contains("runtimes.dev.var.recovery is not set in"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn derive_with_a_recovery_name_missing_from_the_registry_fails_naming_the_key() {
    let sb = Sandbox::new();
    let cfg = var_config(&sb, Some("ghost"));
    let out = sb.run(&[
        "var-key",
        "derive",
        "dev",
        "--uid",
        UID,
        "-C",
        cfg.to_str().unwrap(),
    ]);
    assert_ne!(code(&out), 0);
    assert!(
        stderr(&out).contains("var.recovery key 'ghost'")
            && stderr(&out).contains("not found in the global registry"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn derive_refuses_a_recovery_key_that_is_not_a_secret() {
    let sb = Sandbox::new();
    assert_eq!(code(&sb.run(&["signing-keys", "create", "edkey"])), 0);
    let cfg = var_config(&sb, Some("edkey"));
    let out = sb.run(&[
        "var-key",
        "derive",
        "dev",
        "--uid",
        UID,
        "-C",
        cfg.to_str().unwrap(),
    ]);
    assert_ne!(code(&out), 0);
    assert!(
        stderr(&out)
            .contains("key 'edkey' is ed25519 - a var recovery master must be a secret key"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn derive_refuses_a_pkcs11_secret() {
    let sb = Sandbox::new();
    sb.write_registry(&[("hsm", "k", "hmac-sha256", "pkcs11:token=a;object=b")]);
    let cfg = var_config(&sb, Some("hsm"));
    let out = sb.run(&[
        "var-key",
        "derive",
        "dev",
        "--uid",
        UID,
        "-C",
        cfg.to_str().unwrap(),
    ]);
    assert_ne!(code(&out), 0);
    assert!(
        stderr(&out)
            .contains("deriving a recovery passphrase from a PKCS#11 secret is not supported yet"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn derive_refuses_a_master_shorter_than_16_bytes() {
    let sb = Sandbox::new();
    install_secret(&sb, "short", b"0123456789abcde");
    let cfg = var_config(&sb, Some("short"));
    let out = sb.run(&[
        "var-key",
        "derive",
        "dev",
        "--uid",
        UID,
        "-C",
        cfg.to_str().unwrap(),
    ]);
    assert_ne!(code(&out), 0);
    assert!(
        stderr(&out).contains("is too short to be a master key"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn derive_accepts_a_master_of_exactly_16_bytes() {
    let sb = Sandbox::new();
    let master = [9u8; 16];
    install_secret(&sb, "edge", &master);
    let cfg = var_config(&sb, Some("edge"));
    let out = sb.run(&[
        "var-key",
        "derive",
        "dev",
        "--uid",
        UID,
        "-C",
        cfg.to_str().unwrap(),
    ]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        format!("{}\n", hex(&expected_passphrase(&master, UID)))
    );
}

#[test]
fn derive_refuses_a_master_still_inside_the_bind_mounted_signing_keys_dir() {
    let sb = Sandbox::new();
    let keyid = keyid_for_secret(&MASTER);
    fs::create_dir_all(sb.keys_dir()).unwrap();
    let path = sb.keys_dir().join(format!("{keyid}.secret"));
    fs::write(&path, MASTER).unwrap();
    sb.write_registry(&[(
        "leaky",
        &keyid,
        "hmac-sha256",
        &format!("file://{}", path.display()),
    )]);
    let cfg = var_config(&sb, Some("leaky"));
    let out = sb.run(&[
        "var-key",
        "derive",
        "dev",
        "--uid",
        UID,
        "-C",
        cfg.to_str().unwrap(),
    ]);
    assert_ne!(code(&out), 0);
    assert!(
        stderr(&out).contains("is in the signing-keys directory, which is bind-mounted into every SDK build container")
            && stderr(&out).contains(&format!("mv {}", path.display())),
        "{}",
        stderr(&out)
    );
}

/// Scripted `ssh` replies, per call number, via tests/support/ssh.
struct FakeSsh {
    dir: tempfile::TempDir,
    script: Vec<String>,
}

impl FakeSsh {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
            script: Vec::new(),
        }
    }

    fn on_call(&mut self, n: usize, exit: i32, stdout: &str, stderr: &str) -> &mut Self {
        let field = |kind: &str, text: &str| {
            if text.is_empty() {
                return "-".to_string();
            }
            let name = format!("call{n}.{kind}");
            fs::write(self.dir.path().join(&name), text).unwrap();
            name
        };
        let line = format!(
            "{n}\t{exit}\t{}\t{}",
            field("out", stdout),
            field("err", stderr)
        );
        self.script.push(line);
        fs::write(
            self.dir.path().join("script"),
            format!("{}\n", self.script.join("\n")),
        )
        .unwrap();
        self
    }

    fn call_dirs(&self) -> Vec<PathBuf> {
        let mut dirs: Vec<PathBuf> = fs::read_dir(self.dir.path().join("calls"))
            .map(|rd| rd.map(|e| e.unwrap().path()).collect())
            .unwrap_or_default();
        dirs.sort();
        dirs
    }

    fn argv(&self, call: usize) -> Vec<String> {
        let raw = fs::read(self.call_dirs()[call].join("argv")).unwrap();
        let mut argv: Vec<String> = raw
            .split(|b| *b == 0)
            .map(|a| String::from_utf8_lossy(a).into_owned())
            .collect();
        argv.pop();
        argv
    }

    fn stdin(&self, call: usize) -> Vec<u8> {
        fs::read(self.call_dirs()[call].join("stdin")).unwrap()
    }
}

fn enroll(sb: &Sandbox, ssh: &FakeSsh, cfg: &Path, extra: &[&str]) -> Output {
    let mut args = vec![
        "var-key",
        "enroll",
        "dev",
        "--device",
        "root@192.0.2.7",
        "-C",
        cfg.to_str().unwrap(),
    ];
    args.extend(extra);
    sb.command(&args)
        .env("FAKE_SSH_DIR", ssh.dir.path())
        .env("FAKE_SSH_RECORD_STDIN", "1")
        .output()
        .expect("run enroll")
}

#[test]
fn enroll_sends_the_derived_passphrase_on_stdin_and_confirms_the_keyslot() {
    let sb = Sandbox::new();
    install_secret(&sb, "master", &MASTER);
    let cfg = var_config(&sb, Some("master"));
    let mut ssh = FakeSsh::new();
    ssh.on_call(2, 0, "0123abcd\n", "")
        .on_call(4, 0, "slot 1: avocado-recovery\n", "");

    let out = enroll(&sb, &ssh, &cfg, &[]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    assert_eq!(ssh.call_dirs().len(), 4);
    assert_eq!(
        ssh.argv(1).last().unwrap(),
        &avocado_cli::commands::var_key::read_soc_uid_command(
            avocado_cli::commands::var_key::SOC_UID_SOURCES
        )
    );
    assert!(ssh.argv(1).contains(&"root@192.0.2.7".to_string()));
    assert_eq!(
        ssh.argv(2).last().unwrap(),
        "avocadoctl var-key enroll --kind hmac-sha256-uid"
    );
    assert_eq!(ssh.stdin(2), expected_passphrase(&MASTER, UID).to_vec());
    assert_eq!(ssh.argv(3).last().unwrap(), "avocadoctl var-key list");
    let text = stdout(&out);
    assert!(
        text.contains("Device UID 0123abcd: deriving its recovery passphrase")
            && text.contains(
                "Recovery keyslot enrolled on root@192.0.2.7 for runtime 'dev'. Recover later with: avocado var-key derive dev --uid 0123abcd"
            ),
        "{text}"
    );
}

#[test]
fn enroll_with_a_device_that_looks_like_an_ssh_option_is_refused_before_any_ssh_call() {
    let sb = Sandbox::new();
    install_secret(&sb, "master", &MASTER);
    let cfg = var_config(&sb, Some("master"));
    let ssh = FakeSsh::new();
    let out = sb
        .command(&[
            "var-key",
            "enroll",
            "dev",
            "--device=-oProxyCommand=touch /tmp/pwned",
            "-C",
            cfg.to_str().unwrap(),
        ])
        .env("FAKE_SSH_DIR", ssh.dir.path())
        .env("FAKE_SSH_RECORD_STDIN", "1")
        .output()
        .expect("run enroll");
    assert_ne!(code(&out), 0, "{}", stderr(&out));
    assert!(
        stderr(&out).contains(
            "Invalid remote host '-oProxyCommand=touch /tmp/pwned': must not start with '-'"
        ),
        "{}",
        stderr(&out)
    );
    assert!(
        !ssh.dir.path().join("calls").exists(),
        "no ssh call may be made"
    );
}

#[test]
fn enroll_verbose_shows_the_device_output() {
    let sb = Sandbox::new();
    install_secret(&sb, "master", &MASTER);
    let cfg = var_config(&sb, Some("master"));
    let mut ssh = FakeSsh::new();
    ssh.on_call(2, 0, "0123abcd\n", "")
        .on_call(3, 0, "keyslot added on /dev/vdb\n", "")
        .on_call(4, 0, "avocado-recovery\n", "");
    let out = enroll(&sb, &ssh, &cfg, &["--verbose"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    assert!(
        stdout(&out).contains("keyslot added on /dev/vdb"),
        "{}",
        stdout(&out)
    );
}

#[test]
fn enroll_fails_when_the_device_does_not_report_the_recovery_token() {
    let sb = Sandbox::new();
    install_secret(&sb, "master", &MASTER);
    let cfg = var_config(&sb, Some("master"));
    let mut ssh = FakeSsh::new();
    ssh.on_call(2, 0, "0123abcd\n", "")
        .on_call(4, 0, "usage: avocadoctl [OPTIONS]\n", "");
    let out = enroll(&sb, &ssh, &cfg, &[]);
    assert_ne!(code(&out), 0);
    assert!(
        stderr(&out).contains("the device reports no avocado-recovery keyslot after enrolling")
            && stderr(&out).contains("It said:\nusage: avocadoctl [OPTIONS]"),
        "{}",
        stderr(&out)
    );
    assert!(!stdout(&out).contains("Recovery keyslot enrolled"));
}

#[test]
fn enroll_refuses_a_device_that_reports_an_empty_uid() {
    let sb = Sandbox::new();
    install_secret(&sb, "master", &MASTER);
    let cfg = var_config(&sb, Some("master"));
    let mut ssh = FakeSsh::new();
    ssh.on_call(2, 0, "  \n", "");
    let out = enroll(&sb, &ssh, &cfg, &[]);
    assert_ne!(code(&out), 0);
    assert!(
        stderr(&out).contains("the device reports no SoC UID"),
        "{}",
        stderr(&out)
    );
    // Connectivity and the UID read only: nothing was handed to the device.
    assert_eq!(ssh.call_dirs().len(), 2);
}

#[test]
fn enroll_fails_when_the_device_is_unreachable() {
    let sb = Sandbox::new();
    install_secret(&sb, "master", &MASTER);
    let cfg = var_config(&sb, Some("master"));
    let mut ssh = FakeSsh::new();
    ssh.on_call(1, 255, "", "connection refused");
    let out = enroll(&sb, &ssh, &cfg, &[]);
    assert_ne!(code(&out), 0);
    assert!(
        stderr(&out).contains("Cannot connect to 'root@192.0.2.7' via SSH"),
        "{}",
        stderr(&out)
    );
    assert_eq!(ssh.call_dirs().len(), 1);
}

#[test]
fn enroll_surfaces_a_failing_enroll_command_and_never_lists() {
    let sb = Sandbox::new();
    install_secret(&sb, "master", &MASTER);
    let cfg = var_config(&sb, Some("master"));
    let mut ssh = FakeSsh::new();
    ssh.on_call(2, 0, "0123abcd\n", "")
        .on_call(3, 1, "", "cryptsetup: no device");
    let out = enroll(&sb, &ssh, &cfg, &[]);
    assert_ne!(code(&out), 0);
    assert!(
        stderr(&out).contains("avocadoctl var-key enroll on the device")
            && stderr(&out).contains("cryptsetup: no device"),
        "{}",
        stderr(&out)
    );
    assert_eq!(ssh.call_dirs().len(), 3);
}

#[test]
fn enroll_without_var_recovery_in_the_config_never_touches_the_device() {
    let sb = Sandbox::new();
    let cfg = var_config(&sb, None);
    let ssh = FakeSsh::new();
    let out = enroll(&sb, &ssh, &cfg, &[]);
    assert_ne!(code(&out), 0);
    assert!(
        stderr(&out).contains("runtimes.dev.var.recovery is not set in"),
        "{}",
        stderr(&out)
    );
    assert!(ssh.call_dirs().is_empty());
}
