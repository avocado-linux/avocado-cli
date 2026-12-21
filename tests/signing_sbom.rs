//! Behavior tests for image signing, the container signing service, TUF
//! signing helpers, the sysroot scan and `avocado sbom`.
//!
//! The signing half runs the library in-process against a throwaway keys
//! directory (`AVOCADO_SIGNING_KEYS_DIR`), so every test that touches it is
//! `#[serial]`. Each signature is checked with the public key, which is what
//! makes an inverted verification or a signature over the wrong bytes fail.
//!
//! The SBOM half runs the built `avocado` binary against the recording fake
//! `docker`, which answers the discovery script with a scripted `rpm -qa` dump.

#![cfg(unix)]

#[path = "common/fake_engine.rs"]
mod fake_engine;

use avocado_cli::utils::image_signing::{
    compute_file_hash, sign_file, sign_hash_manifest, sign_runtime_images,
    validate_signing_key_for_use, ChecksumAlgorithm, HashManifest, HashManifestEntry,
};
use avocado_cli::utils::signing_keys::{
    generate_keyid, generate_keypair, path_to_file_uri, save_keypair, KeyEntry, KeysRegistry,
};
use avocado_cli::utils::signing_service::{
    generate_helper_script, SignRequest, SignResponse, SigningService, SigningServiceConfig,
};
use avocado_cli::utils::update_signing::{
    baked_anchor_deploy_warning, compute_key_id_from_hex, generate_multi_key_root_json,
    generate_root_json, local_deploy_signing_warning, resolve_content_key, resolve_signing_key,
};
use base64::prelude::*;
use ed25519_compact::{PublicKey, Signature};
use fake_engine::FakeEngine;
use serial_test::serial;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// Shared signing fixtures
// ---------------------------------------------------------------------------

/// Points `AVOCADO_SIGNING_KEYS_DIR` at a fresh directory for one test and puts
/// the previous value back afterwards.
struct KeysDir {
    dir: tempfile::TempDir,
    previous: Option<std::ffi::OsString>,
}

impl KeysDir {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let previous = std::env::var_os("AVOCADO_SIGNING_KEYS_DIR");
        std::env::set_var("AVOCADO_SIGNING_KEYS_DIR", dir.path());
        Self { dir, previous }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }
}

impl Drop for KeysDir {
    fn drop(&mut self) {
        match &self.previous {
            Some(v) => std::env::set_var("AVOCADO_SIGNING_KEYS_DIR", v),
            None => std::env::remove_var("AVOCADO_SIGNING_KEYS_DIR"),
        }
    }
}

struct Registered {
    keyid: String,
    public: PublicKey,
}

/// Generate an ed25519 key, store it, and register it under `name`.
fn register_key(name: &str) -> Registered {
    let (sk, pk) = generate_keypair();
    let keyid = generate_keyid(&pk);
    let base = save_keypair(&keyid, &sk, &pk).unwrap();
    register_entry(name, &keyid, "ed25519", &path_to_file_uri(&base));
    Registered { keyid, public: pk }
}

fn register_entry(name: &str, keyid: &str, algorithm: &str, uri: &str) {
    let mut registry = KeysRegistry::load().unwrap();
    registry
        .add_key(
            name.to_string(),
            KeyEntry {
                keyid: keyid.to_string(),
                algorithm: algorithm.to_string(),
                created_at: chrono::Utc::now(),
                uri: uri.to_string(),
            },
        )
        .unwrap();
    registry.save().unwrap();
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

/// Whether `sig_hex` is a valid ed25519 signature by `pk` over `message`.
fn verifies(pk: &PublicKey, message: &[u8], sig_hex: &str) -> bool {
    Signature::from_slice(&unhex(sig_hex))
        .map(|sig| pk.verify(message, &sig).is_ok())
        .unwrap_or(false)
}

// ---------------------------------------------------------------------------
// image_signing: algorithms and hashing
// ---------------------------------------------------------------------------

#[test]
fn checksum_algorithm_accepts_known_spellings_and_rejects_the_rest() {
    assert_eq!(
        "sha256".parse::<ChecksumAlgorithm>().unwrap(),
        ChecksumAlgorithm::Sha256
    );
    assert_eq!(
        "SHA-256".parse::<ChecksumAlgorithm>().unwrap(),
        ChecksumAlgorithm::Sha256
    );
    assert_eq!(
        "Blake3".parse::<ChecksumAlgorithm>().unwrap(),
        ChecksumAlgorithm::Blake3
    );
    assert_eq!(ChecksumAlgorithm::Sha256.name(), "sha256");
    assert_eq!(ChecksumAlgorithm::Blake3.name(), "blake3");
    let err = "md5".parse::<ChecksumAlgorithm>().unwrap_err();
    assert_eq!(
        err.to_string(),
        "Unsupported checksum algorithm 'md5'. Supported: sha256, blake3"
    );
}

#[test]
fn file_hash_matches_the_published_vectors_for_both_algorithms() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("abc.raw");
    std::fs::write(&file, b"abc").unwrap();

    let sha = compute_file_hash(&file, &ChecksumAlgorithm::Sha256).unwrap();
    assert_eq!(
        hex(&sha),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let b3 = compute_file_hash(&file, &ChecksumAlgorithm::Blake3).unwrap();
    assert_eq!(
        hex(&b3),
        "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
    );
}

#[test]
fn file_hash_streams_a_file_larger_than_one_chunk() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("big.raw");
    // 2.5 chunks of a non-repeating-at-chunk-size pattern.
    let data: Vec<u8> = (0..(2 * 1024 * 1024 + 512 * 1024))
        .map(|i: usize| (i % 251) as u8)
        .collect();
    std::fs::write(&file, &data).unwrap();

    let sha = compute_file_hash(&file, &ChecksumAlgorithm::Sha256).unwrap();
    assert_eq!(hex(&sha), sha256_hex(&data));
    let b3 = compute_file_hash(&file, &ChecksumAlgorithm::Blake3).unwrap();
    assert_eq!(hex(&b3), blake3::hash(&data).to_hex().to_string());
}

#[test]
fn hashing_a_missing_file_names_the_path() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("nope.raw");
    let err = compute_file_hash(&missing, &ChecksumAlgorithm::Sha256).unwrap_err();
    assert_eq!(
        err.to_string(),
        format!("Failed to open file for hashing: {}", missing.display())
    );
}

// ---------------------------------------------------------------------------
// image_signing: sign_file / sign_runtime_images
// ---------------------------------------------------------------------------

fn read_sig(path: &Path) -> serde_json::Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
#[serial]
fn sign_file_writes_a_sidecar_whose_signature_verifies_over_the_file_hash() {
    let keys = KeysDir::new();
    let key = register_key("build-key");
    let work = tempfile::tempdir().unwrap();
    let image = work.path().join("var.raw");
    std::fs::write(&image, b"var image bytes").unwrap();

    sign_file(&image, "build-key", &key.keyid, &ChecksumAlgorithm::Sha256).unwrap();

    let sig = read_sig(&work.path().join("var.raw.sig"));
    let hash = sha256_hex(b"var image bytes");
    assert_eq!(sig["version"], "1");
    assert_eq!(sig["checksum_algorithm"], "sha256");
    assert_eq!(sig["checksum"], hash.as_str());
    assert_eq!(sig["key_name"], "build-key");
    assert_eq!(sig["keyid"], key.keyid.as_str());
    assert!(
        verifies(
            &key.public,
            &unhex(&hash),
            sig["signature"].as_str().unwrap()
        ),
        "signature does not verify over the file hash"
    );
    // The signature is over this file's hash and no other.
    assert!(!verifies(
        &key.public,
        &unhex(&sha256_hex(b"other bytes")),
        sig["signature"].as_str().unwrap()
    ));
    drop(keys);
}

#[test]
#[serial]
fn sign_file_with_blake3_records_the_algorithm_and_signs_the_blake3_digest() {
    let _keys = KeysDir::new();
    let key = register_key("k");
    let work = tempfile::tempdir().unwrap();
    let image = work.path().join("ext.raw");
    std::fs::write(&image, b"ext").unwrap();

    sign_file(&image, "k", &key.keyid, &ChecksumAlgorithm::Blake3).unwrap();

    let sig = read_sig(&work.path().join("ext.raw.sig"));
    let digest = blake3::hash(b"ext");
    assert_eq!(sig["checksum_algorithm"], "blake3");
    assert_eq!(sig["checksum"], digest.to_hex().as_str());
    assert!(verifies(
        &key.public,
        digest.as_bytes(),
        sig["signature"].as_str().unwrap()
    ));
}

#[test]
#[serial]
fn sign_file_without_an_extension_gets_a_raw_sig_sidecar() {
    let _keys = KeysDir::new();
    let key = register_key("k");
    let work = tempfile::tempdir().unwrap();
    let image = work.path().join("blob");
    std::fs::write(&image, b"x").unwrap();

    sign_file(&image, "k", &key.keyid, &ChecksumAlgorithm::Sha256).unwrap();

    assert!(work.path().join("blob.raw.sig").is_file());
}

#[test]
#[serial]
fn sign_file_with_an_unknown_key_fails_and_writes_no_sidecar() {
    let _keys = KeysDir::new();
    let work = tempfile::tempdir().unwrap();
    let image = work.path().join("var.raw");
    std::fs::write(&image, b"x").unwrap();

    let err = sign_file(&image, "ghost", "deadbeef", &ChecksumAlgorithm::Sha256).unwrap_err();

    assert_eq!(
        err.to_string(),
        "Failed to load signing key 'ghost' (keyid: deadbeef)"
    );
    assert!(!work.path().join("var.raw.sig").exists());
}

#[test]
#[serial]
fn a_corrupted_private_key_is_refused_with_its_reason() {
    let keys = KeysDir::new();
    let work = tempfile::tempdir().unwrap();
    let image = work.path().join("var.raw");
    std::fs::write(&image, b"x").unwrap();

    // Not base64.
    std::fs::write(keys.path().join("bad64.key"), "!!!not base64!!!").unwrap();
    let err = sign_file(&image, "k", "bad64", &ChecksumAlgorithm::Sha256).unwrap_err();
    assert!(
        format!("{err:#}").contains("Failed to decode private key from base64"),
        "{err:#}"
    );

    // Valid base64, wrong length.
    std::fs::write(
        keys.path().join("short.key"),
        BASE64_STANDARD.encode(b"abc"),
    )
    .unwrap();
    let err = sign_file(&image, "k", "short", &ChecksumAlgorithm::Sha256).unwrap_err();
    assert!(
        format!("{err:#}").contains(
            "Invalid private key length: expected 32 bytes, got 3. The key may be corrupted."
        ),
        "{err:#}"
    );

    // Absent file.
    let err = sign_file(&image, "k", "absent", &ChecksumAlgorithm::Sha256).unwrap_err();
    assert!(
        format!("{err:#}").contains("Failed to read private key file"),
        "{err:#}"
    );
    assert!(!work.path().join("var.raw.sig").exists());
}

#[test]
#[serial]
fn sign_runtime_images_signs_raw_files_in_the_runtime_and_its_extensions_only() {
    let _keys = KeysDir::new();
    let key = register_key("k");
    let prefix = tempfile::tempdir().unwrap();
    let runtime = prefix.path().join("runtimes/dev");
    let exts = runtime.join("extensions");
    std::fs::create_dir_all(&exts).unwrap();
    std::fs::write(exts.join("a.raw"), b"a").unwrap();
    std::fs::write(exts.join("notes.txt"), b"t").unwrap();
    std::fs::write(runtime.join("var.raw"), b"v").unwrap();
    std::fs::write(runtime.join("manifest.json"), b"{}").unwrap();

    let mut signed = sign_runtime_images(
        "dev",
        "k",
        &key.keyid,
        &ChecksumAlgorithm::Sha256,
        prefix.path(),
    )
    .unwrap();
    signed.sort();

    let mut want = vec![
        exts.join("a.raw").display().to_string(),
        runtime.join("var.raw").display().to_string(),
    ];
    want.sort();
    assert_eq!(signed, want);
    assert!(exts.join("a.raw.sig").is_file());
    assert!(runtime.join("var.raw.sig").is_file());
    assert!(!exts.join("notes.txt.sig").exists());
    assert!(!runtime.join("manifest.json.sig").exists());
}

#[test]
fn sign_runtime_images_of_an_absent_runtime_signs_nothing() {
    let prefix = tempfile::tempdir().unwrap();
    let signed = sign_runtime_images(
        "ghost",
        "k",
        "id",
        &ChecksumAlgorithm::Sha256,
        prefix.path(),
    )
    .unwrap();
    assert!(signed.is_empty());
}

// ---------------------------------------------------------------------------
// image_signing: validate_signing_key_for_use / sign_hash_manifest
// ---------------------------------------------------------------------------

#[test]
#[serial]
fn validate_accepts_a_usable_file_key() {
    let _keys = KeysDir::new();
    let key = register_key("k");
    validate_signing_key_for_use("k", &key.keyid).unwrap();
}

#[test]
#[serial]
fn validate_rejects_an_unregistered_key() {
    let _keys = KeysDir::new();
    let err = validate_signing_key_for_use("k", "nope").unwrap_err();
    assert_eq!(
        err.to_string(),
        "The following signing keys are not found in the global registry: 'nope'"
    );
}

#[test]
#[serial]
fn validate_rejects_a_registered_file_key_whose_files_are_gone() {
    let keys = KeysDir::new();
    let key = register_key("k");
    std::fs::remove_file(keys.path().join(format!("{}.key", key.keyid))).unwrap();

    let err = validate_signing_key_for_use("k", &key.keyid).unwrap_err();
    assert!(
        err.to_string().contains(&format!(
            "Failed to load signing key 'k' (keyid: {}). The key may be missing or corrupted.",
            key.keyid
        )),
        "{err:#}"
    );
}

#[test]
#[serial]
fn validate_defers_pkcs11_keys_and_refuses_unknown_uri_schemes() {
    let _keys = KeysDir::new();
    register_entry("hw", "hwid", "ecdsa-p256", "pkcs11:token=t;object=o");
    validate_signing_key_for_use("hw", "hwid").unwrap();

    register_entry("web", "webid", "ed25519", "https://example.invalid/key");
    let err = validate_signing_key_for_use("web", "webid").unwrap_err();
    assert_eq!(
        err.to_string(),
        "Signing key 'web' (keyid: webid) uses unsupported URI type: https://example.invalid/key"
    );
}

fn manifest(algorithm: &str, files: &[(&str, &str)]) -> HashManifest {
    HashManifest {
        runtime: "dev".to_string(),
        checksum_algorithm: algorithm.to_string(),
        files: files
            .iter()
            .map(|(path, hash)| HashManifestEntry {
                container_path: path.to_string(),
                hash: hash.to_string(),
                size: 1,
            })
            .collect(),
    }
}

#[test]
#[serial]
fn sign_hash_manifest_signs_each_hash_and_names_the_sidecar_after_the_container_path() {
    let _keys = KeysDir::new();
    let key = register_key("k");
    let h1 = sha256_hex(b"one");
    let h2 = sha256_hex(b"two");
    let m = manifest(
        "sha256",
        &[("/opt/a/one.raw", &h1), ("/opt/a/two.raw", &h2)],
    );

    let sigs = sign_hash_manifest(&m, "k", &key.keyid).unwrap();

    assert_eq!(sigs.len(), 2);
    assert_eq!(sigs[0].container_path, "/opt/a/one.raw.sig");
    assert_eq!(sigs[1].container_path, "/opt/a/two.raw.sig");
    for (sig, hash) in sigs.iter().zip([&h1, &h2]) {
        let body: serde_json::Value = serde_json::from_str(&sig.content).unwrap();
        assert_eq!(body["checksum"], hash.as_str());
        assert_eq!(body["checksum_algorithm"], "sha256");
        assert_eq!(body["key_name"], "k");
        assert!(verifies(
            &key.public,
            &unhex(hash),
            body["signature"].as_str().unwrap()
        ));
    }
    // The first signature does not verify the second hash.
    let first: serde_json::Value = serde_json::from_str(&sigs[0].content).unwrap();
    assert!(!verifies(
        &key.public,
        &unhex(&h2),
        first["signature"].as_str().unwrap()
    ));
}

#[test]
#[serial]
fn sign_hash_manifest_with_no_files_returns_no_signatures() {
    let _keys = KeysDir::new();
    let key = register_key("k");
    let sigs = sign_hash_manifest(&manifest("sha256", &[]), "k", &key.keyid).unwrap();
    assert!(sigs.is_empty());
}

#[test]
#[serial]
fn sign_hash_manifest_rejects_an_unknown_checksum_algorithm() {
    let _keys = KeysDir::new();
    let key = register_key("k");
    let err = sign_hash_manifest(
        &manifest("md5", &[("/x.raw", &sha256_hex(b"x"))]),
        "k",
        &key.keyid,
    )
    .unwrap_err();
    assert_eq!(
        err.to_string(),
        "Unsupported checksum algorithm 'md5'. Supported: sha256, blake3"
    );
}

#[test]
#[serial]
fn sign_hash_manifest_names_the_file_whose_hash_is_not_hex() {
    let _keys = KeysDir::new();
    let key = register_key("k");
    let err =
        sign_hash_manifest(&manifest("sha256", &[("/x.raw", "zz")]), "k", &key.keyid).unwrap_err();
    assert_eq!(err.to_string(), "Failed to decode hash for /x.raw");
}

#[test]
#[serial]
#[ignore = "bug: an odd-length hash string panics in hex_decode (slice out of range) instead of returning a decode error"]
fn sign_hash_manifest_rejects_an_odd_length_hash_without_panicking() {
    let _keys = KeysDir::new();
    let key = register_key("k");
    let err =
        sign_hash_manifest(&manifest("sha256", &[("/x.raw", "abc")]), "k", &key.keyid).unwrap_err();
    assert_eq!(err.to_string(), "Failed to decode hash for /x.raw");
}

#[test]
#[serial]
fn sign_hash_manifest_refuses_a_key_with_an_unsupported_uri() {
    let _keys = KeysDir::new();
    register_entry("web", "webid", "ed25519", "https://example.invalid/key");
    let err = sign_hash_manifest(&manifest("sha256", &[]), "web", "webid").unwrap_err();
    assert_eq!(
        err.to_string(),
        "Signing key 'web' uses unsupported URI type: https://example.invalid/key"
    );
}

#[test]
#[serial]
fn sign_hash_manifest_with_a_missing_key_file_fails_before_signing() {
    let keys = KeysDir::new();
    let key = register_key("k");
    std::fs::remove_file(keys.path().join(format!("{}.key", key.keyid))).unwrap();
    let err = sign_hash_manifest(
        &manifest("sha256", &[("/x.raw", &sha256_hex(b"x"))]),
        "k",
        &key.keyid,
    )
    .unwrap_err();
    assert_eq!(
        err.to_string(),
        format!("Failed to load signing key 'k' (keyid: {})", key.keyid)
    );
}

/// Restores an environment variable on drop.
struct EnvGuard(&'static str, Option<std::ffi::OsString>);

impl EnvGuard {
    fn set(name: &'static str, value: impl AsRef<std::ffi::OsStr>) -> Self {
        let prev = std::env::var_os(name);
        std::env::set_var(name, value);
        Self(name, prev)
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        match &self.1 {
            Some(v) => std::env::set_var(self.0, v),
            None => std::env::remove_var(self.0),
        }
    }
}

#[test]
#[serial]
fn pkcs11_signing_reports_each_stage_it_fails_at_without_touching_hardware() {
    let _keys = KeysDir::new();
    // Malformed URI: the label parse is the first stage.
    register_entry("bad", "badid", "ecdsa-p256", "pkcs11:token=only");
    let err = sign_hash_manifest(
        &manifest("sha256", &[("/x.raw", &sha256_hex(b"x"))]),
        "bad",
        "badid",
    )
    .unwrap_err();
    assert_eq!(err.to_string(), "Failed to sign hash for /x.raw");
    assert!(
        format!("{err:#}").contains("PKCS#11 URI missing 'object' parameter"),
        "{err:#}"
    );

    // Well-formed URIs of each device family get past device selection and the
    // PIN, then stop at the module lookup, which the override points nowhere.
    let _pin = EnvGuard::set("AVOCADO_PKCS11_PIN", "0000");
    let missing = tempfile::tempdir().unwrap().path().join("no-module.so");
    let _module = EnvGuard::set("PKCS11_MODULE_PATH", &missing);
    for (i, label) in ["my-tpm", "my-yubikey", "plain"].into_iter().enumerate() {
        let name = format!("hw{i}");
        let id = format!("hwid{i}");
        register_entry(
            &name,
            &id,
            "ecdsa-p256",
            &format!("pkcs11:token={label};object=signing-key"),
        );
        let err = sign_hash_manifest(
            &manifest("sha256", &[("/x.raw", &sha256_hex(b"x"))]),
            &name,
            &id,
        )
        .unwrap_err();
        let chain = format!("{err:#}");
        assert!(
            chain.contains("Failed to initialize PKCS#11 session for signing"),
            "{label}: {chain}"
        );
        assert!(
            chain.contains(&format!(
                "PKCS11_MODULE_PATH set but file does not exist: {}",
                missing.display()
            )),
            "{label}: {chain}"
        );
    }
}

// ---------------------------------------------------------------------------
// signing_service
// ---------------------------------------------------------------------------

async fn exchange(socket: &Path, request: &str) -> String {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let stream = tokio::net::UnixStream::connect(socket).await.unwrap();
    let (r, mut w) = stream.into_split();
    w.write_all(request.as_bytes()).await.unwrap();
    w.write_all(b"\n").await.unwrap();
    let mut line = String::new();
    BufReader::new(r).read_line(&mut line).await.unwrap();
    line
}

fn service_config(socket: &Path, key_name: &str, keyid: &str) -> SigningServiceConfig {
    SigningServiceConfig {
        socket_path: socket.to_path_buf(),
        runtime_name: "dev".to_string(),
        key_name: key_name.to_string(),
        keyid: keyid.to_string(),
        verbose: true,
    }
}

fn sign_request(path: &str, hash: &str, algorithm: &str) -> String {
    serde_json::to_string(&SignRequest {
        request_type: "sign_request".to_string(),
        binary_path: path.to_string(),
        hash: hash.to_string(),
        size: 7,
        checksum_algorithm: algorithm.to_string(),
    })
    .unwrap()
}

#[tokio::test]
#[serial]
async fn the_service_signs_a_container_hash_and_the_signature_verifies() {
    let _keys = KeysDir::new();
    let key = register_key("svc-key");
    let sock_dir = tempfile::tempdir().unwrap();
    let socket = sock_dir.path().join("nested/run/sign.sock");
    let svc = SigningService::start(
        service_config(&socket, "svc-key", &key.keyid),
        tempfile::tempdir().unwrap(),
    )
    .await
    .unwrap();

    let hash = sha256_hex(b"firmware");
    let reply = exchange(&socket, &sign_request("/opt/fw.bin", &hash, "sha256")).await;
    let resp: SignResponse = serde_json::from_str(&reply).unwrap();

    assert_eq!(resp.response_type, "sign_response");
    assert!(resp.success, "{resp:?}");
    assert_eq!(resp.error, None);
    let body: serde_json::Value = serde_json::from_str(&resp.signature.unwrap()).unwrap();
    assert_eq!(body["checksum"], hash.as_str());
    assert_eq!(body["keyid"], key.keyid.as_str());
    assert!(verifies(
        &key.public,
        &unhex(&hash),
        body["signature"].as_str().unwrap()
    ));

    svc.shutdown().await.unwrap();
    assert!(!socket.exists(), "the socket is removed on shutdown");
}

#[tokio::test]
#[serial]
async fn the_service_socket_is_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let _keys = KeysDir::new();
    let key = register_key("k");
    let sock_dir = tempfile::tempdir().unwrap();
    let socket = sock_dir.path().join("sign.sock");
    let svc = SigningService::start(
        service_config(&socket, "k", &key.keyid),
        tempfile::tempdir().unwrap(),
    )
    .await
    .unwrap();

    let mode = std::fs::metadata(&socket).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    svc.shutdown().await.unwrap();
}

#[tokio::test]
#[serial]
async fn the_service_reports_a_failed_signature_without_a_signature_body() {
    let _keys = KeysDir::new();
    let key = register_key("k");
    let sock_dir = tempfile::tempdir().unwrap();
    let socket = sock_dir.path().join("sign.sock");
    let svc = SigningService::start(
        service_config(&socket, "k", &key.keyid),
        tempfile::tempdir().unwrap(),
    )
    .await
    .unwrap();

    let reply = exchange(&socket, &sign_request("/opt/fw.bin", "zz", "sha256")).await;
    let resp: SignResponse = serde_json::from_str(&reply).unwrap();

    assert!(!resp.success);
    assert_eq!(resp.signature, None);
    let error = resp.error.unwrap();
    assert!(
        error.contains("Failed to sign hash")
            && error.contains("Failed to decode hash for /opt/fw.bin"),
        "{error}"
    );
    svc.shutdown().await.unwrap();
}

#[tokio::test]
#[serial]
async fn the_service_reports_an_unregistered_key() {
    let _keys = KeysDir::new();
    let sock_dir = tempfile::tempdir().unwrap();
    let socket = sock_dir.path().join("sign.sock");
    let svc = SigningService::start(
        service_config(&socket, "ghost", "ghostid"),
        tempfile::tempdir().unwrap(),
    )
    .await
    .unwrap();

    let reply = exchange(
        &socket,
        &sign_request("/opt/fw.bin", &sha256_hex(b"x"), "sha256"),
    )
    .await;
    let resp: SignResponse = serde_json::from_str(&reply).unwrap();

    assert!(!resp.success);
    assert!(
        resp.error
            .as_deref()
            .unwrap()
            .contains("The following signing keys are not found in the global registry: 'ghostid'"),
        "{resp:?}"
    );
    svc.shutdown().await.unwrap();
}

#[tokio::test]
#[serial]
async fn the_service_drops_a_connection_that_sends_invalid_json_and_keeps_serving() {
    let _keys = KeysDir::new();
    let key = register_key("k");
    let sock_dir = tempfile::tempdir().unwrap();
    let socket = sock_dir.path().join("sign.sock");
    let svc = SigningService::start(
        service_config(&socket, "k", &key.keyid),
        tempfile::tempdir().unwrap(),
    )
    .await
    .unwrap();

    let reply = exchange(&socket, "this is not json").await;
    assert_eq!(reply, "", "an unparseable request gets no response");

    let hash = sha256_hex(b"after");
    let reply = exchange(&socket, &sign_request("/opt/a.bin", &hash, "sha256")).await;
    let resp: SignResponse = serde_json::from_str(&reply).unwrap();
    assert!(resp.success, "the service survives a bad request: {resp:?}");
    svc.shutdown().await.unwrap();
}

#[tokio::test]
#[serial]
async fn starting_replaces_a_stale_socket_file_left_by_a_previous_run() {
    let _keys = KeysDir::new();
    let key = register_key("k");
    let sock_dir = tempfile::tempdir().unwrap();
    let socket = sock_dir.path().join("sign.sock");
    std::fs::write(&socket, b"stale").unwrap();

    let svc = SigningService::start(
        service_config(&socket, "k", &key.keyid),
        tempfile::tempdir().unwrap(),
    )
    .await
    .unwrap();

    let reply = exchange(
        &socket,
        &sign_request("/opt/a.bin", &sha256_hex(b"a"), "sha256"),
    )
    .await;
    assert!(
        serde_json::from_str::<SignResponse>(&reply)
            .unwrap()
            .success
    );
    svc.shutdown().await.unwrap();
}

#[tokio::test]
async fn starting_on_an_unbindable_path_names_the_socket() {
    let dir = tempfile::tempdir().unwrap();
    // A directory sits where the socket must go, so it can be neither removed
    // as a file nor bound.
    let socket = dir.path().join("sock");
    std::fs::create_dir(&socket).unwrap();
    let err = SigningService::start(
        service_config(&socket, "k", "id"),
        tempfile::tempdir().unwrap(),
    )
    .await
    .err()
    .expect("start must fail");
    assert!(
        err.to_string()
            .contains("Failed to remove existing socket at"),
        "{err:#}"
    );
}

fn run_helper(socket: &Path, args: &[&str]) -> std::process::Output {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("avocado-sign-request");
    std::fs::write(&script, generate_helper_script()).unwrap();
    std::process::Command::new("bash")
        .arg(&script)
        .args(args)
        .env("AVOCADO_SIGNING_SOCKET", socket)
        .output()
        .expect("run helper script")
}

#[test]
fn the_helper_script_exits_2_when_the_signing_socket_is_absent() {
    let dir = tempfile::tempdir().unwrap();
    let out = run_helper(&dir.path().join("none.sock"), &["/etc/hostname"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("Signing socket not available at"));
}

#[test]
fn the_helper_script_exits_1_on_bad_usage_and_3_for_a_missing_binary() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("s.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();

    let out = run_helper(&socket, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("Usage: avocado-sign-request"));

    let out = run_helper(&socket, &["/no/such/binary"]);
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("Binary not found: /no/such/binary"));
}

// ---------------------------------------------------------------------------
// update_signing
// ---------------------------------------------------------------------------

#[test]
fn key_ids_are_the_sha256_of_the_canonical_key_descriptor() {
    let pk = "ab".repeat(32);
    let canonical =
        format!(r#"{{"keytype":"ed25519","keyval":{{"public":"{pk}"}},"scheme":"ed25519"}}"#);
    assert_eq!(
        compute_key_id_from_hex(&pk),
        sha256_hex(canonical.as_bytes())
    );
}

#[test]
#[serial]
fn resolving_no_key_name_means_the_server_signs() {
    assert!(resolve_signing_key(None).unwrap().is_none());
    assert!(resolve_content_key(None, None).unwrap().is_none());
}

#[test]
#[serial]
fn a_registered_ed25519_file_key_resolves_to_a_signer_that_signs_with_it() {
    let _keys = KeysDir::new();
    let key = register_key("tuf");

    let signer = resolve_signing_key(Some("tuf")).unwrap().unwrap();

    assert_eq!(signer.public_key_hex, hex(key.public.as_ref()));
    assert_eq!(
        signer.key_id,
        compute_key_id_from_hex(&signer.public_key_hex)
    );
    let sig = (signer.sign_fn)(b"metadata").unwrap();
    assert!(verifies(&key.public, b"metadata", &hex(&sig)));
    assert!(!verifies(&key.public, b"other", &hex(&sig)));
}

#[test]
#[serial]
fn an_unregistered_signing_key_name_is_an_error() {
    let _keys = KeysDir::new();
    let err = resolve_signing_key(Some("ghost")).err().unwrap();
    assert_eq!(err.to_string(), "Signing key 'ghost' not found in registry");
}

#[test]
#[serial]
fn tuf_signing_refuses_non_ed25519_pkcs11_and_unknown_uri_keys() {
    let _keys = KeysDir::new();
    register_entry("ec", "ecid", "ecdsa-p256", "file:///tmp/x");
    let err = resolve_signing_key(Some("ec")).err().unwrap();
    assert_eq!(
        err.to_string(),
        "Signing key 'ec' uses algorithm 'ecdsa-p256', which TUF signing does not support (supported: ed25519)"
    );

    register_entry("hw", "hwid", "ed25519", "pkcs11:token=t;object=o");
    let err = resolve_signing_key(Some("hw")).err().unwrap();
    assert!(
        err.to_string()
            .contains("PKCS#11 signing for TUF metadata is not yet supported."),
        "{err}"
    );

    register_entry("web", "webid", "ed25519", "https://example.invalid/k");
    let err = resolve_signing_key(Some("web")).err().unwrap();
    assert_eq!(
        err.to_string(),
        "Unsupported key URI 'https://example.invalid/k' for key 'web'. Only file:// URIs are supported."
    );
}

#[test]
#[serial]
fn a_public_key_that_does_not_match_the_private_seed_is_refused() {
    let keys = KeysDir::new();
    let key = register_key("tuf");
    // Overwrite the public half with another key's.
    let (_, other_pk) = generate_keypair();
    std::fs::write(
        keys.path().join(format!("{}.pub", key.keyid)),
        BASE64_STANDARD.encode(other_pk.as_ref()),
    )
    .unwrap();

    let err = resolve_signing_key(Some("tuf")).err().unwrap();

    assert_eq!(
        err.to_string(),
        "Public key does not match private key seed"
    );
}

#[test]
#[serial]
fn a_matching_public_key_is_accepted_and_a_wrong_length_one_is_refused() {
    let keys = KeysDir::new();
    let key = register_key("tuf");
    assert!(resolve_signing_key(Some("tuf")).unwrap().is_some());

    std::fs::write(
        keys.path().join(format!("{}.pub", key.keyid)),
        BASE64_STANDARD.encode(b"short"),
    )
    .unwrap();
    let err = resolve_signing_key(Some("tuf")).err().unwrap();
    assert_eq!(err.to_string(), "Invalid ed25519 public key length");
}

#[test]
#[serial]
fn tuf_key_files_that_are_missing_or_not_base64_name_the_file() {
    let keys = KeysDir::new();
    let key = register_key("tuf");
    let private = keys.path().join(format!("{}.key", key.keyid));

    std::fs::write(&private, "!!!").unwrap();
    let err = resolve_signing_key(Some("tuf")).err().unwrap();
    assert_eq!(err.to_string(), "Failed to decode private key");

    std::fs::write(&private, BASE64_STANDARD.encode(b"seed")).unwrap();
    let err = resolve_signing_key(Some("tuf")).err().unwrap();
    assert_eq!(err.to_string(), "Invalid ed25519 seed length");

    std::fs::remove_file(&private).unwrap();
    let err = resolve_signing_key(Some("tuf")).err().unwrap();
    assert_eq!(
        err.to_string(),
        format!("Failed to read private key: {}", private.display())
    );
}

#[test]
#[serial]
fn the_content_key_wins_over_the_signing_key_and_falls_back_to_it() {
    let _keys = KeysDir::new();
    let content = register_key("content");
    let signing = register_key("signing");

    let both = resolve_content_key(Some("content"), Some("signing"))
        .unwrap()
        .unwrap();
    assert_eq!(both.public_key_hex, hex(content.public.as_ref()));

    let fallback = resolve_content_key(None, Some("signing")).unwrap().unwrap();
    assert_eq!(fallback.public_key_hex, hex(signing.public.as_ref()));

    let err = resolve_content_key(Some("ghost"), Some("signing"))
        .err()
        .unwrap();
    assert_eq!(err.to_string(), "Signing key 'ghost' not found in registry");
}

/// The `signed` block of a root.json plus the signature over its RFC 8785 form.
fn root_parts(json: &str) -> (serde_json::Value, String, String) {
    let doc: serde_json::Value = serde_json::from_str(json).unwrap();
    let signed = doc["signed"].clone();
    let canonical = serde_jcs::to_string(&signed).unwrap();
    let keyid = doc["signatures"][0]["keyid"].as_str().unwrap().to_string();
    let sig = doc["signatures"][0]["sig"].as_str().unwrap().to_string();
    assert_eq!(doc["signatures"].as_array().unwrap().len(), 1);
    (signed, keyid, format!("{sig}|{canonical}"))
}

#[test]
#[serial]
fn root_json_is_signed_by_the_root_key_over_its_canonical_form() {
    let _keys = KeysDir::new();
    let key = register_key("tuf");
    let signer = resolve_signing_key(Some("tuf")).unwrap().unwrap();

    let json = generate_root_json(&signer).unwrap();
    let (signed, keyid, sig_and_canonical) = root_parts(&json);
    let (sig, canonical) = sig_and_canonical.split_once('|').unwrap();

    assert_eq!(keyid, signer.key_id);
    assert!(
        verifies(&key.public, canonical.as_bytes(), sig),
        "root.json signature does not verify over the canonical signed block"
    );
    // Tampering with the signed block breaks it.
    assert!(!verifies(&key.public, b"{}", sig));

    assert_eq!(signed["_type"], "root");
    assert_eq!(signed["version"], 1);
    assert_eq!(signed["spec_version"], "1.0.0");
    assert_eq!(signed["consistent_snapshot"], false);
    for role in ["root", "snapshot", "targets", "timestamp"] {
        assert_eq!(
            signed["roles"][role]["keyids"],
            serde_json::json!([signer.key_id]),
            "{role}"
        );
        assert_eq!(signed["roles"][role]["threshold"], 1);
    }
    // One key authorized for every role is listed once.
    let keys_obj = signed["keys"].as_object().unwrap();
    assert_eq!(keys_obj.len(), 1);
    assert_eq!(
        keys_obj[&signer.key_id]["keyval"]["public"],
        signer.public_key_hex.as_str()
    );
    // A year out, in UTC seconds.
    let expires = chrono::DateTime::parse_from_rfc3339(signed["expires"].as_str().unwrap())
        .unwrap()
        .with_timezone(&chrono::Utc);
    let days = (expires - chrono::Utc::now()).num_days();
    assert!((364..=365).contains(&days), "expires in {days} days");
}

#[test]
#[serial]
fn a_split_root_json_authorizes_the_server_key_for_the_update_roles_only() {
    let _keys = KeysDir::new();
    let root = register_key("root");
    let server = register_key("server");
    let signer = resolve_signing_key(Some("root")).unwrap().unwrap();
    let server_hex = hex(server.public.as_ref());
    let server_id = compute_key_id_from_hex(&server_hex);

    let json = generate_multi_key_root_json(&signer, &server_hex, 7, 30).unwrap();
    let (signed, keyid, sig_and_canonical) = root_parts(&json);
    let (sig, canonical) = sig_and_canonical.split_once('|').unwrap();

    assert_eq!(keyid, signer.key_id);
    assert!(verifies(&root.public, canonical.as_bytes(), sig));
    assert!(
        !verifies(&server.public, canonical.as_bytes(), sig),
        "the server key must not have signed the root"
    );
    assert_eq!(signed["version"], 7);
    assert_eq!(
        signed["roles"]["root"]["keyids"],
        serde_json::json!([signer.key_id])
    );
    for role in ["snapshot", "targets", "timestamp"] {
        assert_eq!(
            signed["roles"][role]["keyids"],
            serde_json::json!([server_id]),
            "{role}"
        );
    }
    let keys_obj = signed["keys"].as_object().unwrap();
    assert_eq!(keys_obj.len(), 2);
    assert_eq!(
        keys_obj[&server_id]["keyval"]["public"],
        server_hex.as_str()
    );
    let expires = chrono::DateTime::parse_from_rfc3339(signed["expires"].as_str().unwrap())
        .unwrap()
        .with_timezone(&chrono::Utc);
    let days = (expires - chrono::Utc::now()).num_days();
    assert!((29..=30).contains(&days), "expires in {days} days");
}

#[test]
fn the_baked_anchor_warns_only_for_a_connect_project_whose_server_key_differs() {
    let warn = baked_anchor_deploy_warning(true, true, false).unwrap();
    assert!(
        warn.starts_with("The baked trust anchor trusts the Connect server key")
            && warn.contains("`avocado deploy --connect-sign`"),
        "{warn}"
    );
    assert_eq!(baked_anchor_deploy_warning(true, true, true), None);
    assert_eq!(baked_anchor_deploy_warning(true, false, false), None);
    assert_eq!(baked_anchor_deploy_warning(false, true, false), None);
    assert_eq!(baked_anchor_deploy_warning(false, false, false), None);
}

#[test]
fn a_local_deploy_warns_only_when_a_differing_server_key_is_configured() {
    let warn = local_deploy_signing_warning(true, false).unwrap();
    assert!(
        warn.starts_with("This project has a Connect server key configured.")
            && warn.contains("Use `--connect-sign`"),
        "{warn}"
    );
    assert_eq!(local_deploy_signing_warning(true, true), None);
    assert_eq!(local_deploy_signing_warning(false, false), None);
    assert_eq!(local_deploy_signing_warning(false, true), None);
}

// ---------------------------------------------------------------------------
// avocado sbom (and the sysroot scan behind it)
// ---------------------------------------------------------------------------

const TARGET: &str = "x86_64-unknown-linux-gnu";

fn sbom_config() -> String {
    format!(
        "default_target: {TARGET}
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
  packages:
    avocado-sdk-toolchain: '*'
runtimes:
  default:
    target: {TARGET}
    extensions:
      - myext
extensions:
  myext:
    version: 1.0.0
    types:
      - sysext
    packages:
      extpkg: '*'
"
    )
}

fn depends_config() -> String {
    format!(
        "default_target: {TARGET}
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
  packages:
    avocado-sdk-toolchain: '*'
runtimes:
  default:
    target: {TARGET}
    extensions:
      - appext
extensions:
  appext:
    version: 1.0.0
    types:
      - sysext
    depends_on:
      - libext
    packages:
      app-pkg: '*'
  libext:
    version: 1.0.0
    types:
      - sysext
    packages:
      lib-pkg: '*'
"
    )
}

/// One `rpm -qa --qf` row in the 13-field order `RPM_SBOM_FORMAT` produces.
struct Rpm<'a> {
    name: &'a str,
    version: &'a str,
    release: &'a str,
    arch: &'a str,
    epoch: &'a str,
    license: &'a str,
    packager: &'a str,
    sourcerpm: Option<&'a str>,
    tid: &'a str,
}

fn rpm<'a>(name: &'a str, tid: &'a str) -> Rpm<'a> {
    Rpm {
        name,
        version: "1.0",
        release: "r0",
        arch: "x86_64",
        epoch: "(none)",
        license: "MIT",
        packager: "avocado",
        sourcerpm: None,
        tid,
    }
}

impl Rpm<'_> {
    fn row(&self) -> String {
        let source = match self.sourcerpm {
            Some(s) => s.to_string(),
            None => format!("{}-{}-{}.src.rpm", self.name, self.version, self.release),
        };
        [
            self.name,
            self.version,
            self.release,
            self.arch,
            self.epoch,
            self.license,
            "https://example.invalid/home",
            self.packager,
            &source,
            &sha256_hex(format!("{}-{}-{}", self.name, self.version, self.tid).as_bytes()),
            "1700000000",
            self.tid,
            "A summary",
        ]
        .join("\t")
    }
}

fn scope(name: &str, root: &str, rows: &[Rpm]) -> String {
    let mut out = format!("##SCOPE\t{name}\t{root}\n");
    for r in rows {
        out.push_str(&r.row());
        out.push('\n');
    }
    out
}

fn base_rows() -> Vec<Rpm<'static>> {
    vec![
        Rpm {
            license: "GPL-2.0-only",
            ..rpm("busybox", "100")
        },
        Rpm {
            version: "2.39+git0+ce65d944e3",
            release: "r0.2",
            arch: "cortexa57",
            license: "LGPL-2.1-or-later & GPL-2.0-only",
            ..rpm("glibc", "100")
        },
        Rpm {
            arch: "all",
            epoch: "1",
            license: "Firmware-qcom | MIT",
            ..rpm("libfw", "100")
        },
        Rpm {
            arch: "(none)",
            license: "(none)",
            packager: "(none)",
            sourcerpm: Some("(none)"),
            ..rpm("gpg-pubkey", "100")
        },
    ]
}

struct SbomRun {
    out: std::process::Output,
    engine: FakeEngine,
    project: tempfile::TempDir,
}

impl SbomRun {
    fn stdout(&self) -> String {
        String::from_utf8_lossy(&self.out.stdout).into_owned()
    }
    fn stderr(&self) -> String {
        String::from_utf8_lossy(&self.out.stderr).into_owned()
    }
    fn code(&self) -> Option<i32> {
        self.out.status.code()
    }
    fn doc(&self) -> serde_json::Value {
        serde_json::from_str(&self.stdout())
            .unwrap_or_else(|e| panic!("stdout is not the SBOM document ({e}): {}", self.stdout()))
    }
    fn project(&self) -> &Path {
        self.project.path()
    }
}

#[derive(Default)]
struct Scenario<'a> {
    config: Option<String>,
    dump: &'a str,
    /// `(exit, stderr)` of the discovery script; exit 0 when absent.
    discovery_exit: i32,
    discovery_stderr: &'a str,
    /// What the manifest script prints, `None` for an empty answer.
    manifest_out: &'a str,
    manifest_exit: i32,
    manifest_stderr: &'a str,
    args: &'a [&'a str],
}

fn run_sbom(s: Scenario) -> SbomRun {
    let engine = FakeEngine::new();
    let state = engine.state_dir();
    std::fs::write(state.join("disc.out"), s.dump).unwrap();
    std::fs::write(state.join("disc.err"), s.discovery_stderr).unwrap();
    std::fs::write(state.join("man.out"), s.manifest_out).unwrap();
    std::fs::write(state.join("man.err"), s.manifest_stderr).unwrap();
    // The two scripts are told apart by a marker only one of them prints.
    std::fs::write(
        state.join("rules"),
        format!(
            "exec\t{}\tdisc.out\tdisc.err\t##SCOPE\nexec\t{}\tman.out\tman.err\t##MANIFEST\n",
            s.discovery_exit, s.manifest_exit
        ),
    )
    .unwrap();
    let project = tempfile::tempdir().unwrap();
    std::fs::write(
        project.path().join("avocado.yaml"),
        s.config.unwrap_or_else(sbom_config),
    )
    .unwrap();
    let mut args = vec!["--offline"];
    args.push("sbom");
    args.extend_from_slice(s.args);
    let out = engine
        .command(env!("CARGO_BIN_EXE_avocado"), &args)
        .env("AVOCADO_REPO_URL", "http://repo.invalid")
        .current_dir(project.path())
        .output()
        .expect("run avocado sbom");
    SbomRun {
        out,
        engine,
        project,
    }
}

/// Element of `@graph` by `spdxId`.
fn element<'a>(doc: &'a serde_json::Value, id: &str) -> &'a serde_json::Value {
    doc["@graph"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["spdxId"] == id)
        .unwrap_or_else(|| panic!("no element {id}"))
}

fn of_type<'a>(doc: &'a serde_json::Value, ty: &str) -> Vec<&'a serde_json::Value> {
    doc["@graph"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["type"] == ty)
        .collect()
}

/// The sysroot element (`software_Package` with a `comment` naming the root)
/// of scope `name`.
fn scope_element<'a>(doc: &'a serde_json::Value, name: &str) -> Option<&'a serde_json::Value> {
    of_type(doc, "software_Package")
        .into_iter()
        .find(|e| e["name"] == name && e["software_primaryPurpose"] == "archive")
}

/// Names of the packages a scope contains, sorted.
fn scope_packages(doc: &serde_json::Value, name: &str) -> Vec<String> {
    let Some(scope) = scope_element(doc, name) else {
        return Vec::new();
    };
    let scope_id = scope["spdxId"].as_str().unwrap();
    let rel = of_type(doc, "Relationship")
        .into_iter()
        .find(|r| r["from"] == scope_id && r["relationshipType"] == "contains")
        .unwrap_or_else(|| panic!("no contains relationship from {name}"));
    let mut names: Vec<String> = rel["to"]
        .as_array()
        .unwrap()
        .iter()
        .map(|id| {
            element(doc, id.as_str().unwrap())["name"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    names.sort();
    names
}

fn package<'a>(doc: &'a serde_json::Value, name: &str) -> &'a serde_json::Value {
    let all: Vec<_> = of_type(doc, "software_Package")
        .into_iter()
        .filter(|e| e["name"] == name && e["software_primaryPurpose"] == "install")
        .collect();
    assert_eq!(all.len(), 1, "expected exactly one package element {name}");
    all[0]
}

fn full_dump() -> String {
    let mut dump = String::new();
    dump.push_str(&scope("rootfs", "/opt/_avocado/rootfs", &base_rows()));
    dump.push_str(&scope(
        "initramfs",
        "/opt/_avocado/initramfs",
        &[Rpm {
            license: "GPL-2.0-only",
            ..rpm("busybox", "100")
        }],
    ));
    // Seeded scopes hold a copy of the rootfs database (transaction 100) plus
    // their own install.
    let mut runtime_rows = base_rows();
    runtime_rows.push(Rpm {
        license: "Proprietary",
        ..rpm("myapp", "200")
    });
    dump.push_str(&scope(
        "runtime:default",
        "/opt/_avocado/runtimes/default",
        &runtime_rows,
    ));
    let mut ext_rows = base_rows();
    ext_rows.push(rpm("extpkg", "300"));
    dump.push_str(&scope(
        "ext:default/myext",
        "/opt/_avocado/runtimes/default/extensions/myext",
        &ext_rows,
    ));
    dump.push_str(&scope(
        "includes:remote",
        "/opt/_avocado/includes/remote",
        &[rpm("remotepkg", "400")],
    ));
    dump.push_str(&scope("includes:etc", "/opt/_avocado/includes/etc", &[]));
    dump.push_str(&scope(
        "sdk",
        "/opt/_avocado/sdk",
        &[rpm("nativesdk-gcc", "500")],
    ));
    dump.push_str(&scope(
        "target-sysroot",
        "/opt/_avocado/sdk/target-sysroot",
        &[rpm("sysroot-headers", "600")],
    ));
    dump
}

#[test]
fn sbom_describes_each_sysroot_with_only_the_packages_it_owns() {
    let dump = full_dump();
    let run = run_sbom(Scenario {
        dump: &dump,
        ..Default::default()
    });
    assert_eq!(run.code(), Some(0), "stderr: {}", run.stderr());
    let doc = run.doc();

    assert_eq!(
        scope_packages(&doc, "rootfs"),
        ["busybox", "glibc", "gpg-pubkey", "libfw"]
    );
    assert_eq!(scope_packages(&doc, "initramfs"), ["busybox"]);
    // The seeded copy of the rootfs is subtracted: what is left is the install.
    assert_eq!(scope_packages(&doc, "runtime:default"), ["myapp"]);
    assert_eq!(scope_packages(&doc, "ext:default/myext"), ["extpkg"]);
    assert_eq!(scope_packages(&doc, "includes:remote"), ["remotepkg"]);
    // A scope with no package gets no element at all.
    assert!(scope_element(&doc, "includes:etc").is_none());
    // Build-host scopes are left out by default.
    assert!(scope_element(&doc, "sdk").is_none());
    assert!(scope_element(&doc, "target-sysroot").is_none());
    assert!(of_type(&doc, "software_Package")
        .iter()
        .all(|p| p["name"] != "nativesdk-gcc"));
}

#[test]
fn sbom_emits_one_element_for_a_package_two_sysroots_share() {
    let dump = full_dump();
    let run = run_sbom(Scenario {
        dump: &dump,
        ..Default::default()
    });
    let doc = run.doc();

    // busybox is in rootfs and initramfs: one element, contained twice.
    let busybox = package(&doc, "busybox");
    let id = busybox["spdxId"].as_str().unwrap();
    let containing: Vec<_> = of_type(&doc, "Relationship")
        .into_iter()
        .filter(|r| {
            r["relationshipType"] == "contains"
                && r["to"].as_array().unwrap().iter().any(|t| t == id)
        })
        .collect();
    assert_eq!(containing.len(), 2);
}

#[test]
fn sbom_maps_rpm_fields_onto_purls_licenses_and_provenance() {
    let dump = full_dump();
    let run = run_sbom(Scenario {
        dump: &dump,
        ..Default::default()
    });
    let doc = run.doc();

    let glibc = package(&doc, "glibc");
    assert_eq!(
        glibc["software_packageUrl"],
        "pkg:rpm/avocado/glibc@2.39+git0+ce65d944e3-r0.2?arch=cortexa57"
    );
    assert_eq!(
        glibc["software_packageVersion"],
        "2.39+git0+ce65d944e3-r0.2"
    );
    assert_eq!(
        glibc["software_attributionText"],
        serde_json::json!(["recipe: glibc"])
    );
    assert_eq!(glibc["builtTime"], "2023-11-14T22:13:20Z");
    assert_eq!(glibc["summary"], "A summary");
    assert_eq!(glibc["software_homePage"], "https://example.invalid/home");
    assert_eq!(glibc["verifiedUsing"][0]["algorithm"], "sha256");

    // An epoch travels as a qualifier and prefixes the displayed version.
    let libfw = package(&doc, "libfw");
    assert_eq!(
        libfw["software_packageUrl"],
        "pkg:rpm/avocado/libfw@1.0-r0?arch=all&epoch=1"
    );
    assert_eq!(libfw["software_packageVersion"], "1:1.0-r0");

    // rpm's `(none)` placeholders are left out rather than echoed.
    let gpg = package(&doc, "gpg-pubkey");
    assert_eq!(
        gpg["software_packageUrl"],
        "pkg:rpm/avocado/gpg-pubkey@1.0-r0"
    );
    assert!(gpg.get("software_attributionText").is_none());
    assert!(gpg.get("suppliedBy").is_none());

    let expressions: std::collections::BTreeSet<String> =
        of_type(&doc, "simplelicensing_LicenseExpression")
            .iter()
            .map(|l| {
                l["simplelicensing_licenseExpression"]
                    .as_str()
                    .unwrap()
                    .to_string()
            })
            .collect();
    for want in [
        "CC0-1.0",
        "GPL-2.0-only",
        "LGPL-2.1-or-later AND GPL-2.0-only",
        "LicenseRef-Firmware-qcom OR MIT",
        "LicenseRef-Proprietary",
        "NOASSERTION",
        "MIT",
    ] {
        assert!(
            expressions.contains(want),
            "{want} missing from {expressions:?}"
        );
    }
    assert_eq!(
        of_type(&doc, "simplelicensing_LicenseExpression").len(),
        expressions.len(),
        "each expression is one shared element"
    );

    // Provenance: tool, agent and a deployed Sbom named for the target.
    let device = of_type(&doc, "software_Sbom")[0];
    assert_eq!(device["name"], format!("avocado {TARGET} device SBOM"));
    assert_eq!(device["software_sbomType"], serde_json::json!(["deployed"]));
    let spdx = of_type(&doc, "SpdxDocument")[0];
    assert_eq!(spdx["name"], "avocado-x86-64-unknown-linux-gnu-sbom");
    assert_eq!(
        doc["@context"],
        "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"
    );
}

#[test]
fn sbom_groups_by_runtime_and_extension_and_adds_the_build_host_only_on_request() {
    let dump = full_dump();
    let without = run_sbom(Scenario {
        dump: &dump,
        ..Default::default()
    })
    .doc();
    let names = |doc: &serde_json::Value| -> Vec<String> {
        of_type(doc, "software_Sbom")
            .iter()
            .map(|s| s["name"].as_str().unwrap().to_string())
            .collect()
    };
    let without_names = names(&without);
    for want in [
        format!("avocado {TARGET} device SBOM"),
        format!("avocado {TARGET} runtime default SBOM"),
        format!("avocado {TARGET} extension ext:default/myext SBOM"),
        format!("avocado {TARGET} extension includes:remote SBOM"),
    ] {
        assert!(without_names.contains(&want), "{want} in {without_names:?}");
    }
    assert!(
        !without_names.iter().any(|n| n.contains("build host")),
        "{without_names:?}"
    );

    let with = run_sbom(Scenario {
        dump: &dump,
        args: &["--include-sdk"],
        ..Default::default()
    })
    .doc();
    let build = of_type(&with, "software_Sbom")
        .into_iter()
        .find(|s| s["name"] == format!("avocado {TARGET} build host SBOM"))
        .expect("build host sbom with --include-sdk");
    assert_eq!(build["software_sbomType"], serde_json::json!(["build"]));
    assert_eq!(scope_packages(&with, "sdk"), ["nativesdk-gcc"]);
    assert_eq!(scope_packages(&with, "target-sysroot"), ["sysroot-headers"]);

    // The runtime group lists rootfs, initramfs and its own scope as roots; its
    // extension is a member, not a root.
    let runtime = of_type(&with, "software_Sbom")
        .into_iter()
        .find(|s| {
            s["name"] == format!("avocado {TARGET} runtime default SBOM")
                && s["comment"]
                    .as_str()
                    .unwrap()
                    .starts_with("Describes what this runtime")
        })
        .unwrap();
    let ext_id = scope_element(&with, "ext:default/myext").unwrap()["spdxId"].clone();
    assert!(runtime["element"].as_array().unwrap().contains(&ext_id));
    assert!(!runtime["rootElement"].as_array().unwrap().contains(&ext_id));
}

#[test]
fn sbom_is_byte_identical_across_runs_with_a_fixed_source_date_epoch() {
    let dump = full_dump();
    let run = |epoch: &str| {
        let engine_dump = dump.clone();
        let engine = FakeEngine::new();
        let state = engine.state_dir();
        std::fs::write(state.join("disc.out"), engine_dump).unwrap();
        std::fs::write(state.join("rules"), "exec\t0\tdisc.out\t-\t##SCOPE\n").unwrap();
        let project = tempfile::tempdir().unwrap();
        std::fs::write(project.path().join("avocado.yaml"), sbom_config()).unwrap();
        engine
            .command(env!("CARGO_BIN_EXE_avocado"), &["--offline", "sbom"])
            .env("AVOCADO_REPO_URL", "http://repo.invalid")
            .env("SOURCE_DATE_EPOCH", epoch)
            .current_dir(project.path())
            .output()
            .unwrap()
    };
    let a = run("1700000000");
    let b = run("1700000000");
    assert_eq!(a.status.code(), Some(0));
    assert_eq!(a.stdout, b.stdout);
    let doc: serde_json::Value = serde_json::from_slice(&a.stdout).unwrap();
    assert_eq!(
        of_type(&doc, "CreationInfo")[0]["created"],
        "2023-11-14T22:13:20Z"
    );
}

#[test]
fn sbom_writes_the_document_to_a_file_and_prints_a_summary() {
    let dump = full_dump();
    let run = run_sbom(Scenario {
        dump: &dump,
        args: &["-o", "out.spdx.json"],
        ..Default::default()
    });
    assert_eq!(run.code(), Some(0), "stderr: {}", run.stderr());
    let written = std::fs::read_to_string(run.project().join("out.spdx.json")).unwrap();
    let doc: serde_json::Value = serde_json::from_str(&written).unwrap();
    assert_eq!(scope_packages(&doc, "runtime:default"), ["myapp"]);

    let stdout = run.stdout();
    assert!(
        stdout.contains("rootfs") && stdout.contains("runtime:default"),
        "{stdout}"
    );
    assert!(
        stdout.contains(
            "The SDK and target sysroot are excluded: they run on the build host and ship nothing."
        ),
        "{stdout}"
    );
    // busybox is counted in two sysroots but is one package.
    assert!(
        stdout.contains("package occurrence(s) across scopes resolve to"),
        "{stdout}"
    );
    assert!(
        stdout.contains("package(s) written to out.spdx.json."),
        "{stdout}"
    );
    assert!(stdout.contains("pyshacl -s spdx-model.ttl"), "{stdout}");
}

#[test]
fn sbom_with_include_sdk_and_a_file_leaves_out_the_exclusion_note() {
    let dump = full_dump();
    let run = run_sbom(Scenario {
        dump: &dump,
        args: &["--include-sdk", "-o", "o.json"],
        ..Default::default()
    });
    assert_eq!(run.code(), Some(0), "stderr: {}", run.stderr());
    assert!(!run.stdout().contains("are excluded"), "{}", run.stdout());
    assert!(run.stdout().contains("sdk"), "{}", run.stdout());
}

#[test]
fn sbom_json_output_sends_the_summary_as_json_once_the_document_is_on_disk() {
    let dump = full_dump();
    let run = run_sbom(Scenario {
        dump: &dump,
        args: &["--output", "json", "-o", "o.json"],
        ..Default::default()
    });
    assert_eq!(run.code(), Some(0), "stderr: {}", run.stderr());
    let summary: serde_json::Value = serde_json::from_str(run.stdout().trim())
        .unwrap_or_else(|e| panic!("stdout is not one JSON value ({e}): {}", run.stdout()));
    assert_eq!(summary["output_path"], "o.json");
    assert_eq!(summary["include_sdk"], false);
    let scopes = summary["scopes"].as_array().unwrap();
    let count = |name: &str| {
        scopes
            .iter()
            .find(|s| s["name"] == name)
            .unwrap_or_else(|| panic!("no scope {name} in {scopes:?}"))["packages"]
            .clone()
    };
    assert_eq!(count("rootfs"), 4);
    assert_eq!(count("runtime:default"), 1);
    // rootfs 4 + initramfs 1 + runtime 1 + ext 1 + includes 1 = 8 occurrences
    // of 7 distinct packages (busybox is shared).
    assert_eq!(summary["occurrences"], 8);
    assert_eq!(summary["packages"], 7);
}

#[test]
fn sbom_json_output_without_a_file_emits_the_document() {
    let dump = full_dump();
    let run = run_sbom(Scenario {
        dump: &dump,
        args: &["--output", "json"],
        ..Default::default()
    });
    assert_eq!(run.code(), Some(0), "stderr: {}", run.stderr());
    assert_eq!(scope_packages(&run.doc(), "initramfs"), ["busybox"]);
}

#[test]
fn verbose_is_announced_on_stderr_and_kept_out_of_a_document_on_stdout() {
    let dump = full_dump();
    let run = run_sbom(Scenario {
        dump: &dump,
        args: &["--verbose"],
        ..Default::default()
    });
    assert_eq!(run.code(), Some(0), "stderr: {}", run.stderr());
    assert!(
        run.stderr().contains(
            "[INFO] --verbose is suppressed while the document goes to stdout; it would be \
             written into the JSON. Pass -o <path> to see it."
        ),
        "{}",
        run.stderr()
    );
    let _ = run.doc();
}

#[test]
fn verbose_with_a_file_reports_the_scan() {
    let dump = full_dump();
    let run = run_sbom(Scenario {
        dump: &dump,
        args: &["--verbose", "-o", "o.json"],
        ..Default::default()
    });
    assert_eq!(run.code(), Some(0), "stderr: {}", run.stderr());
    assert!(
        run.stdout()
            .contains("Querying installed packages in every sysroot."),
        "{}",
        run.stdout()
    );
}

#[test]
fn sbom_asks_the_sdk_container_for_the_rpm_dump_with_the_sbom_query_format() {
    let dump = full_dump();
    let run = run_sbom(Scenario {
        dump: &dump,
        ..Default::default()
    });
    let calls = run.engine.calls();
    let scan = calls
        .iter()
        .find(|c| {
            c.argv.first().map(String::as_str) == Some("exec")
                && c.argv.iter().any(|a| a.contains("##SCOPE"))
        })
        .expect("a container exec carried the discovery script");
    // The session the script runs in was started from the configured SDK image.
    assert!(
        calls.iter().any(|c| {
            c.argv.first().map(String::as_str) == Some("run")
                && c.argv
                    .iter()
                    .any(|a| a == "ghcr.io/avocado-framework/avocado-sdk:latest")
        }),
        "no container was started from the SDK image"
    );
    let script = scan
        .argv
        .iter()
        .find(|a| a.contains("##SCOPE"))
        .cloned()
        .unwrap();
    // Placeholders are filled in: both the per-root and the SDK query carry the
    // format, and none is left over.
    assert!(!script.contains("__SDK_QUERY__") && !script.contains("__QUERY_FORMAT__"));
    assert!(script.contains("%{NAME}\\t%{VERSION}"), "{script}");
    assert!(script.contains("rpm -qa --root=\"$root\""), "{script}");
}

#[test]
fn sbom_refuses_runs_on_rather_than_describe_this_machine_as_another_host() {
    let engine = FakeEngine::new();
    let project = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("avocado.yaml"), sbom_config()).unwrap();
    let out = engine
        .command(
            env!("CARGO_BIN_EXE_avocado"),
            &["--offline", "--runs-on", "user@buildhost", "sbom"],
        )
        .env("AVOCADO_REPO_URL", "http://repo.invalid")
        .current_dir(project.path())
        .output()
        .unwrap();
    assert_ne!(out.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--runs-on user@buildhost is not supported by `sbom`"),
        "{stderr}"
    );
}

#[test]
fn an_unreadable_sysroot_database_fails_the_scan_and_quotes_rpm() {
    let mut dump = scope("rootfs", "/opt/_avocado/rootfs", &base_rows());
    dump.push_str("##SCOPE\tinitramfs\t/opt/_avocado/initramfs\n##FAILED\tinitramfs\n");
    let run = run_sbom(Scenario {
        dump: &dump,
        discovery_stderr: "error: cannot open Packages database in /opt/_avocado/initramfs\n",
        ..Default::default()
    });
    assert_eq!(run.code(), Some(1), "stdout: {}", run.stdout());
    assert!(
        run.stderr().contains(
            "Could not read the RPM database of 1 scope(s): initramfs. Their packages would be \
             missing from the SBOM. rpm reported:\n  error: cannot open Packages database in /opt/_avocado/initramfs"
        ),
        "{}",
        run.stderr()
    );
    assert_eq!(
        run.stdout(),
        "",
        "no document is produced for a failed scan"
    );
}

#[test]
fn a_failing_sdk_container_is_not_reported_as_an_empty_project() {
    let run = run_sbom(Scenario {
        dump: "",
        discovery_exit: 1,
        discovery_stderr: "docker: no space left on device\n",
        ..Default::default()
    });
    assert_eq!(run.code(), Some(1));
    let stderr = run.stderr();
    assert!(
        stderr.contains(&format!(
            "Could not query the sysroots of target '{TARGET}': the SDK container exited \
             non-zero. This is a container or SDK failure, not an empty project."
        )),
        "{stderr}"
    );
    assert!(
        stderr.contains("rpm reported:\n  docker: no space left on device"),
        "{stderr}"
    );
}

#[test]
fn a_scan_that_finds_no_package_anywhere_says_to_run_install() {
    let run = run_sbom(Scenario {
        dump:
            "##SCOPE\trootfs\t/opt/_avocado/rootfs\n##SCOPE\tinitramfs\t/opt/_avocado/initramfs\n",
        ..Default::default()
    });
    assert_eq!(run.code(), Some(1));
    assert!(
        run.stderr().contains(&format!(
            "No installed package was found in any sysroot for target '{TARGET}'. Run \
             `avocado install` first"
        )),
        "{}",
        run.stderr()
    );
}

#[test]
fn stderr_noise_before_the_first_scope_marker_is_not_a_package() {
    let mut dump = String::from("entrypoint banner\nsome\ttabbed\tnoise\n");
    dump.push_str(&scope("rootfs", "/opt/_avocado/rootfs", &base_rows()));
    let run = run_sbom(Scenario {
        dump: &dump,
        ..Default::default()
    });
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert_eq!(
        scope_packages(&run.doc(), "rootfs"),
        ["busybox", "glibc", "gpg-pubkey", "libfw"]
    );
}

#[test]
fn a_row_with_the_wrong_field_count_is_dropped_and_reported_by_scope() {
    let mut dump = scope("rootfs", "/opt/_avocado/rootfs", &base_rows());
    dump.push_str("tabbed\tsummary\trow\n");
    let run = run_sbom(Scenario {
        dump: &dump,
        ..Default::default()
    });
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert!(
        run.stderr().contains(
            "[WARN] 1 package row(s) could not be read and are missing from the SBOM: rootfs (1)."
        ),
        "{}",
        run.stderr()
    );
    assert_eq!(scope_packages(&run.doc(), "rootfs").len(), 4);
}

#[test]
fn seeded_scopes_with_an_empty_rootfs_are_flagged_as_unsubtracted() {
    let dump = scope(
        "runtime:default",
        "/opt/_avocado/runtimes/default",
        &[rpm("alpha", "1"), rpm("beta", "2")],
    );
    let run = run_sbom(Scenario {
        dump: &dump,
        ..Default::default()
    });
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert!(
        run.stderr().contains(
            "[WARN] The rootfs contributed no packages, so nothing was subtracted from the 1 \
             seeded scope(s): runtime:default."
        ),
        "{}",
        run.stderr()
    );
}

#[test]
fn a_seeded_scope_as_large_as_the_rootfs_is_flagged() {
    let mut dump = scope(
        "rootfs",
        "/opt/_avocado/rootfs",
        &[rpm("base-a", "1"), rpm("base-b", "1")],
    );
    // Both rows are the extension's own transactions, so the subtraction left
    // as many packages as the rootfs has.
    dump.push_str(&scope(
        "ext:default/myext",
        "/opt/_avocado/runtimes/default/extensions/myext",
        &[rpm("own-a", "2"), rpm("own-b", "3")],
    ));
    let run = run_sbom(Scenario {
        dump: &dump,
        ..Default::default()
    });
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert!(
        run.stderr().contains(
            "1 scope(s) report at least as many packages as the rootfs (2): ext:default/myext."
        ),
        "{}",
        run.stderr()
    );
}

#[test]
fn a_healthy_scan_prints_no_seeding_warning() {
    let dump = full_dump();
    let manifest = serde_json::json!({"os_bundle": {"os_build_id": "build-1"}});
    let run = run_sbom(Scenario {
        dump: &dump,
        manifest_out: &manifest_line("default", &manifest),
        ..Default::default()
    });
    assert_eq!(run.code(), Some(0));
    assert!(!run.stderr().contains("[WARN]"), "{}", run.stderr());
}

#[test]
#[ignore = "bug: with a loopback AVOCADO_REPO_URL the feed-rewrite [INFO] line is printed on stdout ahead of the SBOM document, so stdout is not JSON"]
fn a_loopback_feed_does_not_put_an_info_line_ahead_of_the_document_on_stdout() {
    let engine = FakeEngine::new();
    let state = engine.state_dir();
    std::fs::write(state.join("disc.out"), full_dump()).unwrap();
    std::fs::write(state.join("rules"), "exec\t0\tdisc.out\t-\t##SCOPE\n").unwrap();
    let project = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("avocado.yaml"), sbom_config()).unwrap();
    let out = engine
        .command(env!("CARGO_BIN_EXE_avocado"), &["--offline", "sbom"])
        .env("AVOCADO_REPO_URL", "http://127.0.0.1:9")
        .current_dir(project.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    serde_json::from_slice::<serde_json::Value>(&out.stdout)
        .expect("stdout is exactly the JSON document");
}

#[test]
fn an_extension_seeded_from_a_dependency_reports_only_its_own_packages() {
    let mut dump = scope("rootfs", "/opt/_avocado/rootfs", &base_rows());
    let mut lib_rows = base_rows();
    lib_rows.push(rpm("libpkg", "200"));
    dump.push_str(&scope(
        "ext:default/libext",
        "/opt/_avocado/runtimes/default/extensions/libext",
        &lib_rows,
    ));
    // appext was seeded from libext: base rows and libext's rows keep their
    // transaction ids; apppkg is its own.
    let mut app_rows = base_rows();
    app_rows.push(rpm("libpkg", "200"));
    app_rows.push(rpm("apppkg", "300"));
    dump.push_str(&scope(
        "ext:default/appext",
        "/opt/_avocado/runtimes/default/extensions/appext",
        &app_rows,
    ));
    let run = run_sbom(Scenario {
        config: Some(depends_config()),
        dump: &dump,
        ..Default::default()
    });
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    let doc = run.doc();
    assert_eq!(scope_packages(&doc, "ext:default/libext"), ["libpkg"]);
    assert_eq!(scope_packages(&doc, "ext:default/appext"), ["apppkg"]);
    assert!(!run.stderr().contains("[WARN]"), "{}", run.stderr());
}

#[test]
fn a_dependency_with_no_scope_in_the_scan_is_named_in_a_warning() {
    let mut dump = scope("rootfs", "/opt/_avocado/rootfs", &base_rows());
    let mut app_rows = base_rows();
    app_rows.push(rpm("apppkg", "300"));
    dump.push_str(&scope(
        "ext:default/appext",
        "/opt/_avocado/runtimes/default/extensions/appext",
        &app_rows,
    ));
    let run = run_sbom(Scenario {
        config: Some(depends_config()),
        dump: &dump,
        ..Default::default()
    });
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert!(
        run.stderr().contains(
            "[WARN] ext:default/appext declares dependency libext, but libext has no scope in \
             the scan, so only the rootfs transactions were subtracted from it."
        ),
        "{}",
        run.stderr()
    );
}

#[test]
fn an_extension_that_reinstalls_most_of_its_seed_is_flagged() {
    let mut dump = scope("rootfs", "/opt/_avocado/rootfs", &base_rows());
    let mut lib_rows = base_rows();
    lib_rows.push(rpm("libpkg", "200"));
    dump.push_str(&scope(
        "ext:default/libext",
        "/opt/_avocado/runtimes/default/extensions/libext",
        &lib_rows,
    ));
    // libpkg at another version and transaction: not the seed's copy, so it
    // counts as the extension's own while naming the same package.
    let mut app_rows = base_rows();
    app_rows.push(Rpm {
        version: "2.0",
        ..rpm("libpkg", "400")
    });
    dump.push_str(&scope(
        "ext:default/appext",
        "/opt/_avocado/runtimes/default/extensions/appext",
        &app_rows,
    ));
    let run = run_sbom(Scenario {
        config: Some(depends_config()),
        dump: &dump,
        ..Default::default()
    });
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert!(
        run.stderr().contains(
            "[WARN] ext:default/appext still reports 1 of the 1 packages in \
             ext:default/libext, the scope its installroot was seeded from."
        ),
        "{}",
        run.stderr()
    );
}

#[test]
fn a_self_dependency_degrades_to_the_rootfs_rule_with_a_warning() {
    let config = depends_config().replace(
        "  libext:\n    version: 1.0.0",
        "  libext:\n    depends_on:\n      - libext\n    version: 1.0.0",
    );
    let dump = scope("rootfs", "/opt/_avocado/rootfs", &base_rows());
    let run = run_sbom(Scenario {
        config: Some(config),
        dump: &dump,
        ..Default::default()
    });
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert!(
        run.stderr()
            .contains("[WARN] Could not read extension dependencies ("),
        "{}",
        run.stderr()
    );
}

fn manifest_line(runtime: &str, manifest: &serde_json::Value) -> String {
    format!(
        "##MANIFEST\t{runtime}\t{}\n",
        BASE64_STANDARD.encode(serde_json::to_vec(manifest).unwrap())
    )
}

#[test]
fn sbom_stamps_scopes_with_the_image_ids_from_the_build_manifest() {
    let dump = full_dump();
    let manifest = serde_json::json!({
        "extensions": [
            {"name": "myext", "image_id": "img-ext-1", "sha256": "ab".repeat(32)},
            {"name": "noid"},
        ],
        "os_bundle": {"os_build_id": "build-1", "initramfs_build_id": "build-2"},
    });
    let run = run_sbom(Scenario {
        dump: &dump,
        manifest_out: &manifest_line("default", &manifest),
        ..Default::default()
    });
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    let doc = run.doc();

    let ext = scope_element(&doc, "ext:default/myext").unwrap();
    assert_eq!(ext["externalIdentifier"][0]["identifier"], "img-ext-1");
    assert_eq!(
        ext["externalIdentifier"][0]["issuingAuthority"],
        "https://avocadolinux.org/image-id"
    );
    assert_eq!(
        ext["verifiedUsing"][0]["hashValue"],
        "ab".repeat(32).as_str()
    );
    let rootfs = scope_element(&doc, "rootfs").unwrap();
    assert_eq!(rootfs["externalIdentifier"][0]["identifier"], "build-1");
    assert_eq!(
        rootfs["externalIdentifier"][0]["issuingAuthority"],
        "https://avocadolinux.org/os-build-id"
    );
    assert!(rootfs.get("verifiedUsing").is_none());
    let initramfs = scope_element(&doc, "initramfs").unwrap();
    assert_eq!(initramfs["externalIdentifier"][0]["identifier"], "build-2");
    assert!(scope_element(&doc, "includes:remote")
        .unwrap()
        .get("externalIdentifier")
        .is_none());
    assert!(!run.stderr().contains("[WARN]"), "{}", run.stderr());
}

#[test]
fn a_failing_manifest_read_costs_the_image_ids_but_not_the_document() {
    let dump = full_dump();
    let run = run_sbom(Scenario {
        dump: &dump,
        manifest_exit: 1,
        manifest_stderr: "base64: invalid input\n",
        ..Default::default()
    });
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert!(
        run.stderr().contains(
            "[WARN] no build manifest: extension scopes carry no image id (the manifest \
             discovery script exited non-zero inside the SDK container. rpm reported:\n  base64: invalid input)"
        ),
        "{}",
        run.stderr()
    );
    let doc = run.doc();
    assert!(scope_element(&doc, "ext:default/myext")
        .unwrap()
        .get("externalIdentifier")
        .is_none());
}

#[test]
fn a_runtime_without_a_manifest_is_named_in_a_warning() {
    let dump = full_dump();
    let run = run_sbom(Scenario {
        dump: &dump,
        manifest_out: "",
        ..Default::default()
    });
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert!(
        run.stderr().contains(
            "[WARN] no build manifest for runtime(s) default: extension scopes carry no image id"
        ),
        "{}",
        run.stderr()
    );
}

#[test]
fn malformed_manifest_lines_are_dropped_not_fatal() {
    let dump = full_dump();
    let good = serde_json::json!({"os_bundle": {"os_build_id": "build-9"}});
    let mut out = String::new();
    out.push_str("noise without the marker\n");
    out.push_str("##MANIFEST\tnotab\n");
    out.push_str("##MANIFEST\tbadb64\t!!!not-base64!!!\n");
    out.push_str(&format!(
        "##MANIFEST\tbadjson\t{}\n",
        BASE64_STANDARD.encode(b"{not json")
    ));
    out.push_str(&manifest_line("default", &good));
    let run = run_sbom(Scenario {
        dump: &dump,
        manifest_out: &out,
        ..Default::default()
    });
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    let doc = run.doc();
    assert_eq!(
        scope_element(&doc, "rootfs").unwrap()["externalIdentifier"][0]["identifier"],
        "build-9"
    );
    assert!(!run.stderr().contains("[WARN]"), "{}", run.stderr());
}

#[test]
fn manifests_that_disagree_on_a_shared_scope_drop_its_id() {
    let mut dump = full_dump();
    dump.push_str(&scope(
        "runtime:other",
        "/opt/_avocado/runtimes/other",
        &[rpm("otherapp", "700")],
    ));
    let m1 = serde_json::json!({"os_bundle": {"os_build_id": "build-A", "initramfs_build_id": "init-same"}});
    let m2 = serde_json::json!({"os_bundle": {"os_build_id": "build-B", "initramfs_build_id": "init-same"}});
    let out = format!(
        "{}{}",
        manifest_line("default", &m1),
        manifest_line("other", &m2)
    );
    let run = run_sbom(Scenario {
        dump: &dump,
        manifest_out: &out,
        ..Default::default()
    });
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert!(
        run.stderr().contains(
            "[WARN] runtimes' build manifests disagree on rootfs: it carries no build id \
             (rebuild the stale runtime)"
        ),
        "{}",
        run.stderr()
    );
    let doc = run.doc();
    assert!(scope_element(&doc, "rootfs")
        .unwrap()
        .get("externalIdentifier")
        .is_none());
    // The initramfs ids agree, so that one is kept.
    assert_eq!(
        scope_element(&doc, "initramfs").unwrap()["externalIdentifier"][0]["identifier"],
        "init-same"
    );
}

#[test]
fn a_project_without_an_sdk_image_cannot_be_scanned() {
    let config = sbom_config().replace(
        "  image: ghcr.io/avocado-framework/avocado-sdk:latest\n",
        "",
    );
    let run = run_sbom(Scenario {
        config: Some(config),
        dump: &full_dump(),
        ..Default::default()
    });
    assert_ne!(run.code(), Some(0));
    assert_eq!(run.stdout(), "");
}

#[allow(dead_code)]
/// A config whose extensions each build content with an install script, so the
/// empty-scope check applies to them.
fn fragments_config() -> String {
    let ext = |name: &str| {
        format!(
            "  {name}:
    version: 1.0.0
    types:
      - sysext
    packages:
      built:
        install: build-{name}.sh
"
        )
    };
    let names = ["fragext", "installext", "badext", "emptyext", "rpmext"];
    let mut cfg = format!(
        "default_target: {TARGET}
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
  packages:
    avocado-sdk-toolchain: '*'
runtimes:
  default:
    target: {TARGET}
    extensions:
"
    );
    for n in names {
        cfg.push_str(&format!("      - {n}\n"));
    }
    cfg.push_str("extensions:\n");
    for n in names {
        cfg.push_str(&ext(n));
    }
    cfg
}

fn fragment_record(scope: &str, file: &str, body: &str) -> String {
    format!(
        "##FRAGMENT\t{scope}\t{file}\t{}\n",
        BASE64_STANDARD.encode(body)
    )
}

fn fragments_dump() -> String {
    let ext_root = |n: &str| format!("/opt/_avocado/runtimes/default/extensions/{n}");
    let mut dump = scope("rootfs", "/opt/_avocado/rootfs", &base_rows());
    // The scan script prints a scope's fragment records right after its rows.
    let fragments = [
        (
            "fragext",
            Some((
                "vendor.json",
                r#"{"format":1,"components":[{"name":"zlib-vendored","version":"1.3.1","purl":"pkg:generic/zlib-vendored@1.3.1"}]}"#,
            )),
        ),
        ("installext", None),
        ("badext", Some(("broken.json", "{ this is not json"))),
        (
            "emptyext",
            Some(("none.json", r#"{"format":1,"components":[]}"#)),
        ),
    ];
    for (n, file) in fragments {
        let name = format!("ext:default/{n}");
        dump.push_str(&scope(&name, &ext_root(n), &[]));
        if let Some((file, body)) = file {
            dump.push_str(&fragment_record(&name, file, body));
        }
    }
    dump.push_str(&scope(
        "ext:default/rpmext",
        &ext_root("rpmext"),
        &[rpm("rpmpkg", "300")],
    ));
    dump
}

fn fragments_run(extra: &[&str]) -> SbomRun {
    let dump = fragments_dump();
    run_sbom(Scenario {
        config: Some(fragments_config()),
        dump: &dump,
        args: extra,
        ..Default::default()
    })
}

#[test]
fn sbom_fragments_list_the_component_and_warn_about_each_problem_extension() {
    let run = fragments_run(&[]);
    let stderr = run.stderr();
    assert_eq!(run.code(), Some(0), "stderr: {stderr}");

    // stdout is still exactly the JSON document, and it lists the component.
    let doc = run.doc();
    assert!(
        of_type(&doc, "software_Package")
            .iter()
            .any(|e| e["name"] == "zlib-vendored"),
        "{}",
        run.stdout()
    );

    // The malformed fragment names its extension and file, once.
    assert_eq!(
        stderr.matches("ext:default/badext: broken.json").count(),
        1,
        "{stderr}"
    );
    // The extension with install content and nothing reported is named.
    assert!(
        stderr.contains("Extension 'installext' has install script 'build-installext.sh'"),
        "{stderr}"
    );
    // The scope name is the warning's own prefix, not added a second time.
    assert!(!stderr.contains("badext: ext:default/badext"), "{stderr}");
    // A refused fragment reports nothing, so its extension is named too.
    assert!(stderr.contains("Extension 'badext' has"), "{stderr}");
    // The valid-fragment, empty-fragment and RPM-only extensions are not.
    for n in ["fragext", "emptyext", "rpmext"] {
        assert!(
            !stderr.contains(&format!("Extension '{n}' has")),
            "{n}: {stderr}"
        );
    }
    assert_eq!(
        stderr
            .matches("builds content but reports no components")
            .count(),
        2,
        "{stderr}"
    );
    // A fragment problem is not an unreadable rpm row.
    assert!(
        !stderr.contains("could not be read and are missing"),
        "{stderr}"
    );
    // Warnings reach stderr only.
    assert!(!run.stdout().contains("[WARN]"), "{}", run.stdout());
}

#[test]
fn sbom_fragments_warnings_leave_the_json_summary_stream_parseable() {
    let run = fragments_run(&["--output", "json"]);
    assert_eq!(run.code(), Some(0), "stderr: {}", run.stderr());
    assert!(run.stderr().contains("ext:default/badext: broken.json"));
    // The document is valid JSON on stdout.
    let _ = run.doc();
}

#[test]
fn sbom_fragments_a_scan_with_components_and_no_rpm_row_is_not_empty() {
    let mut dump = scope("rootfs", "/opt/_avocado/rootfs", &[]);
    dump.push_str(&scope(
        "ext:default/fragext",
        "/opt/_avocado/runtimes/default/extensions/fragext",
        &[],
    ));
    dump.push_str(&fragment_record(
        "ext:default/fragext",
        "vendor.json",
        r#"{"format":1,"components":[{"name":"zlib-vendored","version":"1.3.1","purl":"pkg:generic/zlib-vendored@1.3.1"}]}"#,
    ));
    let run = run_sbom(Scenario {
        config: Some(fragments_config()),
        dump: &dump,
        ..Default::default()
    });
    assert_eq!(run.code(), Some(0), "stderr: {}", run.stderr());
    assert!(!run.stderr().contains("No installed package"));
    assert!(of_type(&run.doc(), "software_Package")
        .iter()
        .any(|e| e["name"] == "zlib-vendored"));
}

#[test]
fn sbom_fragments_the_json_summary_counts_components_only_where_there_are_some() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("sbom.json");
    let out_arg = out.to_str().unwrap();
    let dump = fragments_dump();
    let run = run_sbom(Scenario {
        config: Some(fragments_config()),
        dump: &dump,
        args: &["--output", "json", "-o", out_arg],
        ..Default::default()
    });
    assert_eq!(run.code(), Some(0), "stderr: {}", run.stderr());
    let summary: serde_json::Value = serde_json::from_str(&run.stdout()).unwrap();
    let scopes = summary["scopes"].as_array().unwrap();
    let by = |n: &str| scopes.iter().find(|s| s["name"] == n).unwrap().clone();
    assert_eq!(by("ext:default/fragext")["components"], 1);
    assert!(by("rootfs").get("components").is_none());
}

fn _unused(_: PathBuf) {}
