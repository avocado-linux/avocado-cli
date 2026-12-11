use anyhow::{Context, Result};
use ed25519_compact::{KeyPair, PublicKey, SecretKey};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::utils::jcs::{self, hex_encode};
use crate::utils::signing_keys::{is_file_uri, is_pkcs11_uri, KeyEntry, KeysRegistry};

type SignFn = Box<dyn Fn(&[u8]) -> Result<Vec<u8>>>;

/// Environment variable that lets the CLI sign TUF metadata with keytypes that
/// device verifiers in the field may not understand yet (`1` or `true`).
///
/// A device that meets a root it cannot verify stops taking updates, so a new
/// keytype is only safe once every device runs a verifier that knows it. Until
/// then, the default is Ed25519 only.
pub const EXPERIMENTAL_KEYTYPES_ENV: &str = "AVOCADO_TUF_EXPERIMENTAL_KEYTYPES";

/// A TUF key type the CLI can sign with.
///
/// The strings it writes into metadata (`keytype`, `scheme`) and the signing
/// key registry's `algorithm` name come from here, so adding a keytype is one
/// new variant rather than another hard-coded check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TufKeyType {
    /// Ed25519 (TUF spec keytype and scheme `ed25519`). The default.
    Ed25519,
    /// ML-DSA-65 (FIPS 204), pure mode with an empty context. Experimental:
    /// TUF has no registered name for it yet, so `ml-dsa-65` is ours and must
    /// match the device verifier.
    MlDsa65,
}

impl TufKeyType {
    pub const ALL: [TufKeyType; 2] = [TufKeyType::Ed25519, TufKeyType::MlDsa65];

    /// The `keytype` field of a TUF key descriptor.
    pub fn keytype(self) -> &'static str {
        match self {
            TufKeyType::Ed25519 => "ed25519",
            TufKeyType::MlDsa65 => "ml-dsa-65",
        }
    }

    /// The `scheme` field of a TUF key descriptor.
    pub fn scheme(self) -> &'static str {
        match self {
            TufKeyType::Ed25519 => "ed25519",
            TufKeyType::MlDsa65 => "ml-dsa-65",
        }
    }

    /// The `algorithm` name a signing key registry entry carries for this keytype.
    pub fn algorithm(self) -> &'static str {
        self.keytype()
    }

    /// Length in bytes of a raw public key of this keytype.
    pub fn public_key_len(self) -> usize {
        match self {
            TufKeyType::Ed25519 => 32,
            TufKeyType::MlDsa65 => 1952,
        }
    }

    /// The keytype for a registry `algorithm` name, if TUF can sign with it.
    pub fn from_algorithm(algorithm: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.algorithm() == algorithm)
    }

    /// True for keytypes that stay behind [`EXPERIMENTAL_KEYTYPES_ENV`] until
    /// the device verifier that understands them has shipped to the fleet.
    pub fn is_experimental(self) -> bool {
        self != TufKeyType::Ed25519
    }
}

/// Whether [`EXPERIMENTAL_KEYTYPES_ENV`] is set to `1` or `true`.
pub fn experimental_keytypes_enabled() -> bool {
    std::env::var(EXPERIMENTAL_KEYTYPES_ENV)
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true"))
        .unwrap_or(false)
}

/// Refuse an experimental keytype unless `experimental` is on.
pub fn ensure_keytype_allowed(keytype: TufKeyType, experimental: bool) -> Result<()> {
    if keytype.is_experimental() && !experimental {
        anyhow::bail!(
            "TUF keytype '{}' is experimental: no released avocadoctl verifies it, so an \
             image whose update metadata uses it cannot take updates. It is for test rigs \
             only. Set {EXPERIMENTAL_KEYTYPES_ENV}=1 to use it anyway.",
            keytype.keytype()
        );
    }
    Ok(())
}

/// A public key as it appears in TUF metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TufPublicKey {
    pub keytype: TufKeyType,
    /// Raw public key bytes as lowercase hex.
    pub public_hex: String,
}

impl TufPublicKey {
    pub fn new(keytype: TufKeyType, public_hex: impl Into<String>) -> Self {
        Self {
            keytype,
            public_hex: public_hex.into(),
        }
    }

    pub fn ed25519(public_hex: impl Into<String>) -> Self {
        Self::new(TufKeyType::Ed25519, public_hex)
    }

    /// The TUF key descriptor: `{"keytype", "keyval": {"public"}, "scheme"}`.
    pub fn descriptor(&self) -> serde_json::Value {
        serde_json::json!({
            "keytype": self.keytype.keytype(),
            "keyval": { "public": &self.public_hex },
            "scheme": self.keytype.scheme()
        })
    }

    /// TUF key ID: SHA-256 of the canonical JSON of the descriptor.
    pub fn key_id(&self) -> String {
        let canonical = jcs::jcs_encode(&self.descriptor());
        hex_encode(&Sha256::digest(canonical.as_bytes()))
    }
}

/// Unified signing abstraction for TUF metadata.
///
/// Mirrors the `SignFn` pattern from `image_signing.rs` to enable future PKCS#11/HSM support.
/// Holds the public key information needed to construct TUF key descriptors.
pub struct TufSigner {
    /// Signs arbitrary bytes; returns the raw signature for `keytype`.
    pub sign_fn: SignFn,
    /// Which keytype `sign_fn` produces signatures for.
    pub keytype: TufKeyType,
    /// Raw public key as lowercase hex.
    pub public_key_hex: String,
    /// SHA-256 of the canonical JSON key descriptor (TUF key ID).
    pub key_id: String,
}

impl TufSigner {
    /// The public half as it appears in TUF metadata.
    pub fn public_key(&self) -> TufPublicKey {
        TufPublicKey::new(self.keytype, self.public_key_hex.clone())
    }

    /// The `{"keyid", "sig"}` object for `data`, as TUF envelopes carry it.
    pub fn signature_object(&self, data: &[u8]) -> Result<serde_json::Value> {
        let sig = (self.sign_fn)(data)
            .with_context(|| format!("Failed to sign with key {}", self.key_id))?;
        Ok(serde_json::json!({ "keyid": &self.key_id, "sig": hex_encode(&sig) }))
    }
}

/// Signatures over `canonical` from every signer, in order. Fails on an empty
/// list or the same key twice: TUF counts a key once toward a threshold.
pub fn sign_all(signers: &[&TufSigner], canonical: &[u8]) -> Result<Vec<serde_json::Value>> {
    if signers.is_empty() {
        anyhow::bail!("TUF metadata needs at least one signer");
    }
    let mut seen = BTreeSet::new();
    signers
        .iter()
        .map(|s| {
            if !seen.insert(s.key_id.as_str()) {
                anyhow::bail!("Signing key {} is listed twice", s.key_id);
            }
            s.signature_object(canonical)
        })
        .collect()
}

pub(crate) fn tuf_signer_from_parts(sk: SecretKey, pk: PublicKey) -> TufSigner {
    let public_key_hex = hex_encode(pk.as_ref());
    let key_id = compute_key_id_from_hex(&public_key_hex);
    TufSigner {
        sign_fn: Box::new(move |data: &[u8]| Ok(sk.sign(data, None).as_ref().to_vec())),
        keytype: TufKeyType::Ed25519,
        public_key_hex,
        key_id,
    }
}

/// An ML-DSA-65 signer from its 32-byte FIPS 204 seed.
pub(crate) fn mldsa65_signer_from_seed(seed: &[u8]) -> Result<TufSigner> {
    use aws_lc_rs::signature::{KeyPair as _, PqdsaKeyPair, ML_DSA_65_SIGNING};

    let key_pair = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed)
        .map_err(|_| anyhow::anyhow!("Invalid ML-DSA-65 seed (expected 32 bytes)"))?;
    let public_key_hex = hex_encode(key_pair.public_key().as_ref());
    let key_id = TufPublicKey::new(TufKeyType::MlDsa65, public_key_hex.clone()).key_id();
    let sig_len = ML_DSA_65_SIGNING.signature_len();
    Ok(TufSigner {
        sign_fn: Box::new(move |data: &[u8]| {
            let mut sig = vec![0u8; sig_len];
            let n = key_pair
                .sign(data, &mut sig)
                .map_err(|_| anyhow::anyhow!("ML-DSA-65 signing failed"))?;
            sig.truncate(n);
            Ok(sig)
        }),
        keytype: TufKeyType::MlDsa65,
        public_key_hex,
        key_id,
    })
}

fn load_tuf_signer_from_registry(key_name: &str) -> Result<TufSigner> {
    let registry = KeysRegistry::load().context("Failed to load signing keys registry")?;
    let entry = registry
        .get_key(key_name)
        .with_context(|| format!("Signing key '{key_name}' not found in registry"))?;
    tuf_signer_from_entry(key_name, entry, experimental_keytypes_enabled())
}

/// The TUF signer for a registry entry. The one place a keytype gets
/// admitted: an experimental one needs `experimental`.
fn tuf_signer_from_entry(
    key_name: &str,
    entry: &KeyEntry,
    experimental: bool,
) -> Result<TufSigner> {
    let keytype = TufKeyType::from_algorithm(&entry.algorithm).ok_or_else(|| {
        anyhow::anyhow!(
            "Signing key '{key_name}' uses algorithm '{}', which TUF signing does not support \
             (supported: ed25519)",
            entry.algorithm
        )
    })?;
    ensure_keytype_allowed(keytype, experimental)
        .with_context(|| format!("Signing key '{key_name}' cannot sign TUF metadata"))?;

    if is_file_uri(&entry.uri) {
        let key_path = uri_to_path(&entry.uri)?;
        load_signer_from_files(keytype, &key_path)
    } else if is_pkcs11_uri(&entry.uri) {
        anyhow::bail!(
            "PKCS#11 signing for TUF metadata is not yet supported. \
             Use a file-based key for '{key_name}'."
        )
    } else {
        anyhow::bail!(
            "Unsupported key URI '{}' for key '{key_name}'. Only file:// URIs are supported.",
            entry.uri
        )
    }
}

/// Load a signer from `<base>.key` (base64 seed) and `<base>.pub` (base64 raw
/// public key), checking that the two belong together.
fn load_signer_from_files(keytype: TufKeyType, base_path: &Path) -> Result<TufSigner> {
    match keytype {
        TufKeyType::Ed25519 => {
            let (sk, pk) = load_keypair_from_files(base_path)?;
            Ok(tuf_signer_from_parts(sk, pk))
        }
        TufKeyType::MlDsa65 => {
            let (seed, public) =
                read_key_files(base_path, crate::utils::signing_keys::MLDSA65_KEY_PREFIX)?;
            let signer = mldsa65_signer_from_seed(&seed)?;
            if signer.public_key_hex != hex_encode(&public) {
                anyhow::bail!("Public key does not match private key seed");
            }
            Ok(signer)
        }
    }
}

/// Resolve the TUF signer for operational roles (root, targets, snapshot, timestamp).
///
/// Requires an explicit signing key configured in avocado.yaml.
/// Returns `None` if no key is configured (Level 0 — server manages signing).
/// Returns `Some(signer)` if a named key is found (Level 2 / Sideload).
pub fn resolve_signing_key(key_name: Option<&str>) -> Result<Option<TufSigner>> {
    match key_name {
        Some(name) => Ok(Some(load_tuf_signer_from_registry(name)?)),
        None => Ok(None),
    }
}

/// Resolve the TUF signer for delegated-targets content signing.
///
/// Priority: `content_key_name` → `signing_key_name` → None (Level 0).
/// Returns `None` if no key is configured (server manages content signing).
pub fn resolve_content_key(
    content_key_name: Option<&str>,
    signing_key_name: Option<&str>,
) -> Result<Option<TufSigner>> {
    match (content_key_name, signing_key_name) {
        (Some(name), _) => Ok(Some(load_tuf_signer_from_registry(name)?)),
        (None, Some(name)) => Ok(Some(load_tuf_signer_from_registry(name)?)),
        (None, None) => Ok(None),
    }
}

/// Refuse a key Connect cannot take yet. Its upload and delegate-key paths
/// carry no keytype and assume Ed25519, so a build with any other key would
/// only fail at upload, after the whole build.
pub fn ensure_connect_keytype(signer: &TufSigner) -> Result<()> {
    if signer.keytype != TufKeyType::Ed25519 {
        anyhow::bail!(
            "Signing key {} is {}; Connect projects accept only ed25519 TUF keys today",
            signer.key_id,
            signer.keytype.keytype()
        );
    }
    Ok(())
}

/// [`ensure_connect_keytype`] for every configured key of a Connect project;
/// nothing to check otherwise.
pub fn ensure_connect_signers(is_connect: bool, signers: &[Option<&TufSigner>]) -> Result<()> {
    if is_connect {
        for s in signers.iter().flatten() {
            ensure_connect_keytype(s)?;
        }
    }
    Ok(())
}

/// Sign a root.json that Connect proposed (`pending_root_json`, a full
/// `{"signed", "signatures"}` document) with `signer`, returning the
/// `{"keyid", "sig"}` object to send back. The signature covers the JCS
/// encoding of `signed`, matching the server's encoder.
pub fn sign_pending_root(pending_root_json: &str, signer: &TufSigner) -> Result<serde_json::Value> {
    let pending: serde_json::Value =
        serde_json::from_str(pending_root_json).context("Failed to parse pending root JSON")?;
    let signed_map = pending
        .get("signed")
        .context("Pending root JSON missing 'signed' field")?;
    signer.signature_object(jcs::jcs_encode(signed_map).as_bytes())
}

fn uri_to_path(uri: &str) -> Result<PathBuf> {
    if let Some(path) = uri.strip_prefix("file://") {
        Ok(PathBuf::from(path))
    } else {
        anyhow::bail!(
            "Unsupported key URI: '{uri}'. Only file:// URIs are supported for TUF signing."
        );
    }
}

/// Read `<base>.key` and `<base>.pub`. The private file must start with
/// `private_prefix` (empty for Ed25519), which is stripped before decoding.
fn read_key_files(base_path: &Path, private_prefix: &str) -> Result<(Vec<u8>, Vec<u8>)> {
    let private_key_path = base_path.with_extension("key");
    let public_key_path = base_path.with_extension("pub");

    let private_b64 = fs::read_to_string(&private_key_path)
        .with_context(|| format!("Failed to read private key: {}", private_key_path.display()))?;
    let public_b64 = fs::read_to_string(&public_key_path)
        .with_context(|| format!("Failed to read public key: {}", public_key_path.display()))?;

    let private_b64 = private_b64.trim();
    let private_b64 = private_b64.strip_prefix(private_prefix).with_context(|| {
        format!(
            "Private key {} is not a {} key",
            private_key_path.display(),
            private_prefix.trim_end_matches(':')
        )
    })?;

    use base64::prelude::*;
    let seed_bytes = BASE64_STANDARD
        .decode(private_b64)
        .context("Failed to decode private key")?;
    let public_bytes = BASE64_STANDARD
        .decode(public_b64.trim())
        .context("Failed to decode public key")?;
    Ok((seed_bytes, public_bytes))
}

fn load_keypair_from_files(base_path: &Path) -> Result<(SecretKey, PublicKey)> {
    let (seed_bytes, public_bytes) = read_key_files(base_path, "")?;

    let seed =
        ed25519_compact::Seed::from_slice(&seed_bytes).context("Invalid ed25519 seed length")?;
    let keypair = KeyPair::from_seed(seed);
    let expected_pk =
        PublicKey::from_slice(&public_bytes).context("Invalid ed25519 public key length")?;

    if keypair.pk != expected_pk {
        anyhow::bail!("Public key does not match private key seed");
    }

    Ok((keypair.sk, keypair.pk))
}

/// Compute the TUF key ID of an Ed25519 public key given as hex.
/// Key ID = SHA-256 of the canonical JSON key descriptor.
pub fn compute_key_id_from_hex(public_key_hex: &str) -> String {
    TufPublicKey::ed25519(public_key_hex).key_id()
}

/// Produce the canonical JSON for an ed25519 public key (sorted keys, no whitespace).
#[cfg(test)]
fn canonical_key_json(public_key: &PublicKey) -> String {
    let public_hex = hex_encode(public_key.as_ref());
    format!(r#"{{"keytype":"ed25519","keyval":{{"public":"{public_hex}"}},"scheme":"ed25519"}}"#)
}

/// The keys authorized for one TUF role and how many of them must sign.
#[derive(Debug, Clone)]
pub struct TufRoleKeys {
    pub keys: Vec<TufPublicKey>,
    pub threshold: u32,
}

impl TufRoleKeys {
    /// One key, threshold 1: what every Avocado root used before key lists.
    pub fn single(key: TufPublicKey) -> Self {
        Self {
            keys: vec![key],
            threshold: 1,
        }
    }

    /// A threshold a device can meet, over distinct keys.
    pub fn validate(&self, role: &str) -> Result<()> {
        if self.keys.is_empty() {
            anyhow::bail!("TUF role '{role}' has no keys");
        }
        if self.threshold == 0 || self.threshold as usize > self.keys.len() {
            anyhow::bail!(
                "TUF role '{role}' has threshold {} but {} key(s); it must be between 1 and the key count",
                self.threshold,
                self.keys.len()
            );
        }
        // Distinct by key material, not by key ID: the ID hashes the hex
        // spelling, so one key written in two letter cases would otherwise
        // count twice toward the threshold.
        let mut seen = BTreeSet::new();
        for key in &self.keys {
            if !key.public_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                anyhow::bail!(
                    "TUF role '{role}' has key {} whose public key is not hex",
                    key.key_id()
                );
            }
            // A truncated or mistyped key (e.g. `connect.server_key`) would
            // otherwise count toward a threshold nothing can ever meet.
            let want = key.keytype.public_key_len();
            if key.public_hex.len() != want * 2 {
                anyhow::bail!(
                    "TUF role '{role}' has a {} key of {} hex characters; it must be {} \
                     ({want} bytes)",
                    key.keytype.keytype(),
                    key.public_hex.len(),
                    want * 2
                );
            }
            if !seen.insert((key.keytype, key.public_hex.to_ascii_lowercase())) {
                anyhow::bail!("TUF role '{role}' lists key {} twice", key.key_id());
            }
        }
        // Hybrid, never a swap: a role made only of experimental keys has no
        // key any released verifier can check, so every device trusting it
        // would be stuck on its current image for good.
        if self.keys.iter().all(|k| k.keytype.is_experimental()) {
            anyhow::bail!(
                "TUF role '{role}' has only experimental keys; add an ed25519 key so the \
                 role is a hybrid, not a replacement"
            );
        }
        Ok(())
    }

    pub fn key_ids(&self) -> Vec<String> {
        self.keys.iter().map(TufPublicKey::key_id).collect()
    }

    /// A signer set signs for this role when every signer is one of its keys
    /// and together they reach the threshold.
    pub fn check_signers(&self, role: &str, signers: &[&TufSigner]) -> Result<()> {
        let ids: BTreeSet<String> = self.key_ids().into_iter().collect();
        let mut seen = BTreeSet::new();
        for s in signers {
            if !seen.insert(s.key_id.as_str()) {
                anyhow::bail!("Signing key {} is listed twice", s.key_id);
            }
            if !ids.contains(&s.key_id) {
                anyhow::bail!(
                    "Signing key {} is not one of the '{role}' role's keys",
                    s.key_id
                );
            }
        }
        if signers.len() < self.threshold as usize {
            anyhow::bail!(
                "TUF role '{role}' needs {} signature(s) but {} signer(s) were given",
                self.threshold,
                signers.len()
            );
        }
        Ok(())
    }
}

/// The signers of one piece of metadata. For a delegation, `threshold` is
/// also written into the delegating targets.json next to their keys.
pub struct TufSignerSet<'a> {
    pub signers: Vec<&'a TufSigner>,
    pub threshold: u32,
}

impl<'a> TufSignerSet<'a> {
    /// One signer, threshold 1: the default.
    pub fn single(signer: &'a TufSigner) -> Self {
        Self {
            signers: vec![signer],
            threshold: 1,
        }
    }

    /// The keys and threshold as a role definition.
    pub fn role_keys(&self) -> TufRoleKeys {
        TufRoleKeys {
            keys: self.signers.iter().map(|s| s.public_key()).collect(),
            threshold: self.threshold,
        }
    }
}

/// Everything a root.json says: the keys and threshold of each top-level role.
#[derive(Debug, Clone)]
pub struct TufRootSpec {
    pub root: TufRoleKeys,
    pub targets: TufRoleKeys,
    pub snapshot: TufRoleKeys,
    pub timestamp: TufRoleKeys,
    pub version: u64,
    pub expires: chrono::DateTime<chrono::Utc>,
}

/// Generate a signed TUF root.json from `spec`, signed by every one of
/// `signers` (which must reach the root role's threshold). Keys are written
/// with their own keytype and scheme; nothing here assumes Ed25519.
pub fn generate_root_json_from_spec(spec: &TufRootSpec, signers: &[&TufSigner]) -> Result<String> {
    let roles = [
        ("root", &spec.root),
        ("snapshot", &spec.snapshot),
        ("targets", &spec.targets),
        ("timestamp", &spec.timestamp),
    ];
    let mut keys_obj = serde_json::Map::new();
    let mut roles_obj = serde_json::Map::new();
    for (name, role) in roles {
        role.validate(name)?;
        for key in &role.keys {
            keys_obj.insert(key.key_id(), key.descriptor());
        }
        roles_obj.insert(
            name.to_string(),
            serde_json::json!({ "keyids": role.key_ids(), "threshold": role.threshold }),
        );
    }
    spec.root.check_signers("root", signers)?;

    let expires_str = spec
        .expires
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let signed: serde_json::Value = serde_json::json!({
        "_type": "root",
        "consistent_snapshot": false,
        "expires": expires_str,
        "keys": keys_obj,
        "roles": roles_obj,
        "spec_version": "1.0.0",
        "version": spec.version
    });

    // Canonical JSON per RFC 8785
    let canonical = serde_jcs::to_string(&signed).context("Failed to serialize canonical JSON")?;
    let signatures = sign_all(signers, canonical.as_bytes()).context("Failed to sign root.json")?;

    let root_json: serde_json::Value = serde_json::json!({
        "signatures": signatures,
        "signed": signed
    });

    serde_json::to_string_pretty(&root_json).context("Failed to serialize root.json")
}

/// Generate a TUF root.json with two distinct key roles:
/// - `root_signer` is authorized for the root role and signs the document.
/// - `server_public_key_hex` is the Ed25519 key authorized for
///   targets/snapshot/timestamp (for local deploy, pass `root_signer.public_key_hex`).
///
/// One key per role, threshold 1. Use [`generate_root_json_from_spec`] for
/// key lists and higher thresholds.
pub fn generate_multi_key_root_json(
    root_signer: &TufSigner,
    server_public_key_hex: &str,
    version: u64,
    expires_days: i64,
) -> Result<String> {
    let server = TufRoleKeys::single(TufPublicKey::ed25519(server_public_key_hex));
    let spec = TufRootSpec {
        root: TufRoleKeys::single(root_signer.public_key()),
        targets: server.clone(),
        snapshot: server.clone(),
        timestamp: server,
        version,
        expires: chrono::Utc::now() + chrono::Duration::days(expires_days),
    };
    generate_root_json_from_spec(&spec, &[root_signer])
}

/// Generate a TUF root.json signed by `signer`, with that same key authorized for
/// all four roles (root, targets, snapshot, timestamp). Used by `avocado runtime build`.
pub fn generate_root_json(signer: &TufSigner) -> Result<String> {
    // The signer's own key, keytype included, for every role.
    let role = TufRoleKeys::single(signer.public_key());
    let spec = TufRootSpec {
        root: role.clone(),
        targets: role.clone(),
        snapshot: role.clone(),
        timestamp: role,
        version: 1,
        expires: chrono::Utc::now() + chrono::Duration::days(365),
    };
    generate_root_json_from_spec(&spec, &[signer])
}

/// The build-time warning for a baked trust anchor that a plain, locally-signed
/// `avocado deploy` cannot satisfy, or `None` when a local deploy is accepted.
///
/// The inputs are the ones `avocado build` already resolves: whether a local
/// signing key is present, whether this is a Connect project (`connect.org`
/// set), and whether the Connect `server_key` equals the local signing key (by
/// TUF key id). Only the Level-2 split produces a warning here:
///
/// - Connect + signing key, server key differs from the local key: the anchor
///   trusts the server key for the update metadata roles (Level 2), so a
///   key-local deploy is rejected.
/// - Connect + signing key, server key equals the local key: the anchor
///   authorizes that one key for every role (the sideload self-override), so a
///   key-local deploy is accepted.
/// - Every other case (Level 0, sideload, or an auto-generated dev key) returns
///   `None`. The Level-0 server-managed setup is the normal Connect path, so
///   `build` describes it with an info line rather than a warning.
pub fn baked_anchor_deploy_warning(
    has_signing_key: bool,
    is_connect: bool,
    server_key_matches_local: bool,
) -> Option<&'static str> {
    match (has_signing_key, is_connect) {
        (true, true) if !server_key_matches_local => Some(
            "The baked trust anchor trusts the Connect server key for update \
             metadata, so a plain `avocado deploy` signed with your local key is \
             rejected by the device. Sign through Connect with \
             `avocado deploy --connect-sign`, or set `server_key` to this signing \
             key's own public hex to build a sideload-capable image.",
        ),
        _ => None,
    }
}

/// The deploy-time warning when `avocado deploy` is about to sign an update with
/// a local key, or `None` when a local signature is expected to be accepted.
///
/// This covers only the local-signing path (not `--connect-sign`). A server key
/// that differs from the local signing key means the device may hold a
/// server-key anchor from a Connect OTA that the local signature does not
/// satisfy. A server key that equals the local key collapses every role onto
/// that one key, so a local deploy is accepted and this returns `None`. A
/// Level-0 deploy never gets here: its build bakes no root.json, so Phase 1
/// stops first.
pub fn local_deploy_signing_warning(
    has_server_key: bool,
    server_key_matches_local: bool,
) -> Option<&'static str> {
    if has_server_key && !server_key_matches_local {
        Some(
            "This project has a Connect server key configured. A locally-signed \
             deploy may be rejected by a device that is claimed by Connect or has \
             received a Connect OTA update. Use `--connect-sign` to sign via Connect.",
        )
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_tuf_signer() -> TufSigner {
        let keypair = KeyPair::from_seed(ed25519_compact::Seed::default());
        tuf_signer_from_parts(keypair.sk, keypair.pk)
    }

    #[test]
    fn test_tuf_signer_from_parts() {
        let keypair = KeyPair::from_seed(ed25519_compact::Seed::default());
        let signer = tuf_signer_from_parts(keypair.sk.clone(), keypair.pk);

        assert_eq!(signer.public_key_hex, hex_encode(keypair.pk.as_ref()));
        assert_eq!(signer.key_id.len(), 64); // SHA-256 = 32 bytes = 64 hex chars

        // Sign and verify
        let data = b"test message";
        let sig_bytes = (signer.sign_fn)(data).unwrap();
        assert_eq!(sig_bytes.len(), 64);
        let sig = ed25519_compact::Signature::from_slice(&sig_bytes).unwrap();
        assert!(keypair.pk.verify(data, &sig).is_ok());
    }

    #[test]
    fn test_generate_root_json_valid() {
        let signer = test_tuf_signer();
        let root_json = generate_root_json(&signer).unwrap();

        let parsed: serde_json::Value = serde_json::from_str(&root_json).unwrap();

        assert!(parsed.get("signatures").is_some());
        assert!(parsed.get("signed").is_some());

        let signed = &parsed["signed"];
        assert_eq!(signed["_type"], "root");
        assert_eq!(signed["spec_version"], "1.0.0");
        assert_eq!(signed["version"], 1);

        let roles = signed["roles"].as_object().unwrap();
        assert!(roles.contains_key("root"));
        assert!(roles.contains_key("targets"));
        assert!(roles.contains_key("snapshot"));
        assert!(roles.contains_key("timestamp"));

        let keys = signed["keys"].as_object().unwrap();
        assert_eq!(keys.len(), 1);
    }

    #[test]
    fn test_generate_root_json_signature_present() {
        let signer = test_tuf_signer();
        let root_json = generate_root_json(&signer).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&root_json).unwrap();

        let sigs = parsed["signatures"].as_array().unwrap();
        assert_eq!(sigs.len(), 1);

        let sig = &sigs[0];
        assert!(sig.get("keyid").is_some());
        assert!(sig.get("sig").is_some());

        let sig_hex = sig["sig"].as_str().unwrap();
        assert_eq!(sig_hex.len(), 128);
    }

    #[test]
    fn test_key_id_deterministic() {
        let signer = test_tuf_signer();
        let id1 = signer.key_id.clone();
        let id2 = compute_key_id_from_hex(&signer.public_key_hex);
        assert_eq!(id1, id2);
        assert_eq!(id1.len(), 64);
    }

    #[test]
    fn test_canonical_key_json_format() {
        let keypair = KeyPair::from_seed(ed25519_compact::Seed::default());
        let canonical = canonical_key_json(&keypair.pk);

        let parsed: serde_json::Value = serde_json::from_str(&canonical).unwrap();
        assert_eq!(parsed["keytype"], "ed25519");
        assert_eq!(parsed["scheme"], "ed25519");
        assert!(parsed["keyval"]["public"].as_str().unwrap().len() == 64);
    }

    #[test]
    fn test_resolve_signing_key_none_returns_none() {
        assert!(resolve_signing_key(None).unwrap().is_none());
    }

    #[test]
    fn test_resolve_content_key_none_returns_none() {
        assert!(resolve_content_key(None, None).unwrap().is_none());
    }

    #[test]
    fn test_generate_multi_key_root_json_same_key() {
        let signer = test_tuf_signer();
        let root_json =
            generate_multi_key_root_json(&signer, &signer.public_key_hex, 1, 365).unwrap();

        let parsed: serde_json::Value = serde_json::from_str(&root_json).unwrap();
        let keys = parsed["signed"]["keys"].as_object().unwrap();
        assert_eq!(keys.len(), 1);
        let roles = &parsed["signed"]["roles"];
        let root_keyid = roles["root"]["keyids"][0].as_str().unwrap();
        let targets_keyid = roles["targets"]["keyids"][0].as_str().unwrap();
        assert_eq!(root_keyid, targets_keyid);
    }

    #[test]
    fn test_generate_multi_key_root_json_different_keys() {
        let signer = test_tuf_signer();
        let server_kp = KeyPair::from_seed(ed25519_compact::Seed::from([99u8; 32]));
        let server_hex = hex_encode(server_kp.pk.as_ref());

        let root_json = generate_multi_key_root_json(&signer, &server_hex, 1, 365).unwrap();

        let parsed: serde_json::Value = serde_json::from_str(&root_json).unwrap();
        let keys = parsed["signed"]["keys"].as_object().unwrap();
        assert_eq!(keys.len(), 2);
        let roles = &parsed["signed"]["roles"];
        let root_keyid = roles["root"]["keyids"][0].as_str().unwrap();
        let targets_keyid = roles["targets"]["keyids"][0].as_str().unwrap();
        assert_ne!(root_keyid, targets_keyid);
    }

    #[test]
    fn test_generated_root_json_parseable_by_tough() {
        let signer = test_tuf_signer();
        let root_json = generate_root_json(&signer).unwrap();

        let signed_root: tough::schema::Signed<tough::schema::Root> =
            serde_json::from_str(&root_json)
                .expect("root.json should be parseable by tough::schema");

        let root = &signed_root.signed;
        assert_eq!(root.version.get(), 1);
        assert_eq!(root.spec_version, "1.0.0");
        assert!(!root.consistent_snapshot);
        assert_eq!(root.keys.len(), 1);
        assert_eq!(root.roles.len(), 4);

        for key in root.keys.values() {
            assert!(matches!(key, tough::schema::key::Key::Ed25519 { .. }));
        }

        for role_type in &[
            tough::schema::RoleType::Root,
            tough::schema::RoleType::Targets,
            tough::schema::RoleType::Snapshot,
            tough::schema::RoleType::Timestamp,
        ] {
            let role_keys = root
                .roles
                .get(role_type)
                .unwrap_or_else(|| panic!("Missing role: {role_type:?}"));
            assert_eq!(role_keys.threshold.get(), 1);
            assert_eq!(role_keys.keyids.len(), 1);
        }
    }

    // --- keytype agility, key lists and thresholds ---

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn fixed_ed25519(byte: u8) -> TufSigner {
        let kp = KeyPair::from_seed(ed25519_compact::Seed::from([byte; 32]));
        tuf_signer_from_parts(kp.sk, kp.pk)
    }

    fn fixed_mldsa65(byte: u8) -> TufSigner {
        mldsa65_signer_from_seed(&[byte; 32]).unwrap()
    }

    fn fixed_expires() -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::from_timestamp(1_900_000_000, 0).unwrap()
    }

    /// Verify one `{"keyid","sig"}` entry over the canonical `signed` bytes
    /// with the key its keytype names, the way a device verifier would.
    fn verify_sig(key: &TufPublicKey, canonical: &[u8], sig_hex: &str) -> bool {
        use aws_lc_rs::signature::{UnparsedPublicKey, ED25519, ML_DSA_65};
        let public = unhex(&key.public_hex);
        let sig = unhex(sig_hex);
        match key.keytype {
            TufKeyType::Ed25519 => UnparsedPublicKey::new(&ED25519, &public)
                .verify(canonical, &sig)
                .is_ok(),
            TufKeyType::MlDsa65 => UnparsedPublicKey::new(&ML_DSA_65, &public)
                .verify(canonical, &sig)
                .is_ok(),
        }
    }

    /// Every signature in a signed document verifies against the key the
    /// document's `keys` map holds for its keyid.
    fn assert_all_sigs_verify(doc: &serde_json::Value) {
        let canonical = serde_jcs::to_string(&doc["signed"]).unwrap();
        let keys = doc["signed"]["keys"].as_object().unwrap();
        for sig in doc["signatures"].as_array().unwrap() {
            let keyid = sig["keyid"].as_str().unwrap();
            let desc = &keys[keyid];
            let keytype = TufKeyType::ALL
                .into_iter()
                .find(|k| k.keytype() == desc["keytype"].as_str().unwrap())
                .unwrap();
            let key = TufPublicKey::new(keytype, desc["keyval"]["public"].as_str().unwrap());
            assert_eq!(key.key_id(), keyid, "keyid is the descriptor hash");
            assert!(
                verify_sig(&key, canonical.as_bytes(), sig["sig"].as_str().unwrap()),
                "signature by {keyid} verifies"
            );
        }
    }

    /// The root.json body the CLI wrote before keytype agility, frozen here so
    /// the default output can be checked byte for byte against it.
    fn legacy_root_json(
        root_signer: &TufSigner,
        server_public_key_hex: &str,
        version: u64,
        expires_str: &str,
    ) -> String {
        let root_key_id = &root_signer.key_id;
        let server_key_id = compute_key_id_from_hex(server_public_key_hex);
        let mut keys_obj = serde_json::Map::new();
        keys_obj.insert(
            root_key_id.clone(),
            serde_json::json!({
                "keytype": "ed25519",
                "keyval": { "public": &root_signer.public_key_hex },
                "scheme": "ed25519"
            }),
        );
        if server_key_id != *root_key_id {
            keys_obj.insert(
                server_key_id.clone(),
                serde_json::json!({
                    "keytype": "ed25519",
                    "keyval": { "public": server_public_key_hex },
                    "scheme": "ed25519"
                }),
            );
        }
        let signed = serde_json::json!({
            "_type": "root",
            "consistent_snapshot": false,
            "expires": expires_str,
            "keys": keys_obj,
            "roles": {
                "root": { "keyids": [root_key_id], "threshold": 1 },
                "snapshot": { "keyids": [&server_key_id], "threshold": 1 },
                "targets": { "keyids": [&server_key_id], "threshold": 1 },
                "timestamp": { "keyids": [&server_key_id], "threshold": 1 }
            },
            "spec_version": "1.0.0",
            "version": version
        });
        let canonical = serde_jcs::to_string(&signed).unwrap();
        let sig_hex = hex_encode(&(root_signer.sign_fn)(canonical.as_bytes()).unwrap());
        serde_json::to_string_pretty(&serde_json::json!({
            "signatures": [{ "keyid": root_key_id, "sig": sig_hex }],
            "signed": signed
        }))
        .unwrap()
    }

    fn single_key_spec(root: &TufSigner, server_hex: &str, version: u64) -> TufRootSpec {
        let server = TufRoleKeys::single(TufPublicKey::ed25519(server_hex));
        TufRootSpec {
            root: TufRoleKeys::single(root.public_key()),
            targets: server.clone(),
            snapshot: server.clone(),
            timestamp: server,
            version,
            expires: fixed_expires(),
        }
    }

    #[test]
    fn default_root_json_is_byte_identical_to_the_ed25519_only_writer() {
        let root = fixed_ed25519(7);
        let server = fixed_ed25519(99);
        let expires = fixed_expires().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        for server_hex in [&root.public_key_hex, &server.public_key_hex] {
            let new =
                generate_root_json_from_spec(&single_key_spec(&root, server_hex, 3), &[&root])
                    .unwrap();
            assert_eq!(new, legacy_root_json(&root, server_hex, 3, &expires));
        }
    }

    #[test]
    fn ed25519_key_id_matches_the_hard_coded_descriptor_hash() {
        let hex = fixed_ed25519(7).public_key_hex;
        let legacy =
            format!(r#"{{"keytype":"ed25519","keyval":{{"public":"{hex}"}},"scheme":"ed25519"}}"#);
        assert_eq!(
            compute_key_id_from_hex(&hex),
            hex_encode(&Sha256::digest(legacy.as_bytes()))
        );
    }

    #[test]
    fn root_json_carries_key_lists_and_thresholds() {
        let (a, b, c) = (fixed_ed25519(1), fixed_ed25519(2), fixed_ed25519(3));
        let online = fixed_ed25519(4);
        let online_role = TufRoleKeys::single(online.public_key());
        let spec = TufRootSpec {
            root: TufRoleKeys {
                keys: vec![a.public_key(), b.public_key(), c.public_key()],
                threshold: 2,
            },
            targets: online_role.clone(),
            snapshot: online_role.clone(),
            timestamp: online_role,
            version: 2,
            expires: fixed_expires(),
        };
        let json = generate_root_json_from_spec(&spec, &[&a, &c]).unwrap();

        let doc: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(doc["signed"]["roles"]["root"]["threshold"], 2);
        assert_eq!(
            doc["signed"]["roles"]["root"]["keyids"],
            serde_json::json!([a.key_id, b.key_id, c.key_id])
        );
        assert_eq!(doc["signed"]["keys"].as_object().unwrap().len(), 4);
        assert_eq!(doc["signatures"].as_array().unwrap().len(), 2);
        assert_all_sigs_verify(&doc);

        // tough (the schema avocadoctl parses with) reads it and sees the threshold.
        let parsed: tough::schema::Signed<tough::schema::Root> =
            serde_json::from_str(&json).unwrap();
        let root_role = &parsed.signed.roles[&tough::schema::RoleType::Root];
        assert_eq!(root_role.threshold.get(), 2);
        assert_eq!(root_role.keyids.len(), 3);
    }

    #[test]
    fn hybrid_root_requires_both_ed25519_and_mldsa65() {
        // Principle 1: classical and PQ together. Two keys, threshold 2, so a
        // device needs both signatures.
        let classical = fixed_ed25519(5);
        let pq = fixed_mldsa65(6);
        let hybrid = TufRoleKeys {
            keys: vec![classical.public_key(), pq.public_key()],
            threshold: 2,
        };
        let spec = TufRootSpec {
            root: hybrid.clone(),
            targets: hybrid.clone(),
            snapshot: hybrid.clone(),
            timestamp: hybrid,
            version: 1,
            expires: fixed_expires(),
        };
        let json = generate_root_json_from_spec(&spec, &[&classical, &pq]).unwrap();
        let doc: serde_json::Value = serde_json::from_str(&json).unwrap();

        let pq_desc = &doc["signed"]["keys"][&pq.key_id];
        assert_eq!(pq_desc["keytype"], "ml-dsa-65");
        assert_eq!(pq_desc["scheme"], "ml-dsa-65");
        // FIPS 204 sizes: 1952-byte public key, 3309-byte signature.
        assert_eq!(
            pq_desc["keyval"]["public"].as_str().unwrap().len(),
            1952 * 2
        );
        let pq_sig = doc["signatures"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["keyid"] == pq.key_id.as_str())
            .unwrap();
        assert_eq!(pq_sig["sig"].as_str().unwrap().len(), 3309 * 2);
        assert_all_sigs_verify(&doc);

        // One signature alone does not meet the threshold.
        let err = generate_root_json_from_spec(&spec, &[&classical]).unwrap_err();
        assert!(err.to_string().contains("needs 2 signature"), "{err}");
    }

    #[test]
    fn root_spec_rejects_thresholds_a_device_cannot_meet() {
        let a = fixed_ed25519(1);
        let b = fixed_ed25519(2);
        let check = |root: TufRoleKeys, signers: &[&TufSigner]| {
            let mut spec = single_key_spec(&a, &a.public_key_hex, 1);
            spec.root = root;
            generate_root_json_from_spec(&spec, signers)
                .unwrap_err()
                .to_string()
        };
        let one = || vec![a.public_key()];

        assert!(check(
            TufRoleKeys {
                keys: one(),
                threshold: 0
            },
            &[&a]
        )
        .contains("threshold 0"));
        assert!(check(
            TufRoleKeys {
                keys: one(),
                threshold: 2
            },
            &[&a]
        )
        .contains("threshold 2"));
        assert!(check(
            TufRoleKeys {
                keys: vec![],
                threshold: 1
            },
            &[&a]
        )
        .contains("no keys"));
        assert!(check(
            TufRoleKeys {
                keys: vec![a.public_key(), a.public_key()],
                threshold: 1
            },
            &[&a]
        )
        .contains("twice"));
        assert!(check(TufRoleKeys::single(a.public_key()), &[&b]).contains("not one of"));
        assert!(check(TufRoleKeys::single(a.public_key()), &[]).contains("needs 1 signature"));
        assert!(check(TufRoleKeys::single(a.public_key()), &[&a, &a]).contains("twice"));
    }

    fn write_key_files(
        dir: &Path,
        name: &str,
        prefix: &str,
        seed: &[u8],
        public: &[u8],
    ) -> KeyEntry {
        use base64::prelude::*;
        let base = dir.join(name);
        fs::write(
            base.with_extension("key"),
            format!("{prefix}{}", BASE64_STANDARD.encode(seed)),
        )
        .unwrap();
        fs::write(base.with_extension("pub"), BASE64_STANDARD.encode(public)).unwrap();
        KeyEntry {
            keyid: name.to_string(),
            algorithm: String::new(),
            created_at: chrono::Utc::now(),
            uri: crate::utils::signing_keys::path_to_file_uri(&base),
        }
    }

    #[test]
    fn experimental_keytype_needs_the_flag_and_ed25519_does_not() {
        let tmp = tempfile::tempdir().unwrap();

        let pq = fixed_mldsa65(9);
        let mut pq_entry = write_key_files(
            tmp.path(),
            "pq",
            crate::utils::signing_keys::MLDSA65_KEY_PREFIX,
            &[9u8; 32],
            &unhex(&pq.public_key_hex),
        );
        pq_entry.algorithm = "ml-dsa-65".into();

        let err = tuf_signer_from_entry("pq", &pq_entry, false)
            .err()
            .expect("ml-dsa-65 is refused without the flag");
        assert!(
            format!("{err:#}").contains(EXPERIMENTAL_KEYTYPES_ENV),
            "names the flag: {err:#}"
        );
        let signer = tuf_signer_from_entry("pq", &pq_entry, true).unwrap();
        assert_eq!(signer.keytype, TufKeyType::MlDsa65);
        assert_eq!(signer.key_id, pq.key_id);

        let kp = KeyPair::from_seed(ed25519_compact::Seed::from([3u8; 32]));
        let mut ed_entry = write_key_files(tmp.path(), "ed", "", &[3u8; 32], kp.pk.as_ref());
        ed_entry.algorithm = "ed25519".into();
        let signer = tuf_signer_from_entry("ed", &ed_entry, false).unwrap();
        assert_eq!(signer.keytype, TufKeyType::Ed25519);

        let mut rsa_entry = ed_entry.clone();
        rsa_entry.algorithm = "rsa2048".into();
        let err = tuf_signer_from_entry("rsa", &rsa_entry, true)
            .err()
            .unwrap();
        assert!(err.to_string().contains("does not support"), "{err}");
    }

    #[test]
    fn mldsa65_key_files_must_match() {
        let tmp = tempfile::tempdir().unwrap();
        let other = fixed_mldsa65(2);
        let mut entry = write_key_files(
            tmp.path(),
            "pq",
            crate::utils::signing_keys::MLDSA65_KEY_PREFIX,
            &[1u8; 32],
            &unhex(&other.public_key_hex),
        );
        entry.algorithm = "ml-dsa-65".into();
        let err = tuf_signer_from_entry("pq", &entry, true).err().unwrap();
        assert!(err.to_string().contains("does not match"), "{err}");
    }

    #[test]
    fn mldsa65_and_ed25519_key_files_cannot_be_confused() {
        // An ML-DSA seed is 32 bytes like an Ed25519 one; the file prefix keeps
        // either loader from taking the other's key.
        let tmp = tempfile::tempdir().unwrap();
        let pq = fixed_mldsa65(9);
        let mut unprefixed =
            write_key_files(tmp.path(), "pq", "", &[9u8; 32], &unhex(&pq.public_key_hex));
        unprefixed.algorithm = "ml-dsa-65".into();
        let err = tuf_signer_from_entry("pq", &unprefixed, true)
            .err()
            .unwrap();
        assert!(err.to_string().contains("not a ml-dsa-65 key"), "{err}");

        let mut as_ed = write_key_files(
            tmp.path(),
            "pq2",
            crate::utils::signing_keys::MLDSA65_KEY_PREFIX,
            &[9u8; 32],
            &unhex(&pq.public_key_hex),
        );
        as_ed.algorithm = "ed25519".into();
        assert!(tuf_signer_from_entry("pq2", &as_ed, false).is_err());
    }

    #[test]
    fn mldsa65_only_roots_and_delegations_are_refused() {
        // An ML-DSA-only role has no key a released verifier can check: a
        // device built with it could never update. Only hybrids are allowed.
        let pq = fixed_mldsa65(8);
        let err = generate_root_json(&pq).unwrap_err();
        assert!(err.to_string().contains("only experimental keys"), "{err}");

        let err = TufRoleKeys::single(pq.public_key())
            .validate("delegation")
            .unwrap_err();
        assert!(err.to_string().contains("only experimental keys"), "{err}");

        let ed = fixed_ed25519(8);
        let hybrid = TufRoleKeys {
            keys: vec![ed.public_key(), pq.public_key()],
            threshold: 2,
        };
        assert!(hybrid.validate("root").is_ok());
    }

    #[test]
    fn hex_case_aliases_of_one_key_count_once() {
        let ed = fixed_ed25519(3);
        let upper = TufPublicKey::ed25519(ed.public_key_hex.to_ascii_uppercase());
        assert_ne!(
            upper.key_id(),
            ed.key_id,
            "the IDs differ, the key does not"
        );
        let role = TufRoleKeys {
            keys: vec![ed.public_key(), upper],
            threshold: 2,
        };
        let err = role.validate("root").unwrap_err();
        assert!(err.to_string().contains("twice"), "{err}");

        let bad = TufRoleKeys::single(TufPublicKey::ed25519("zz"));
        assert!(bad
            .validate("root")
            .unwrap_err()
            .to_string()
            .contains("not hex"));
    }

    #[test]
    fn connect_projects_take_only_ed25519_keys() {
        let ed = fixed_ed25519(1);
        let pq = fixed_mldsa65(1);
        assert!(ensure_connect_keytype(&ed).is_ok());
        let err = ensure_connect_keytype(&pq).unwrap_err();
        assert!(err.to_string().contains("only ed25519"), "{err}");

        // Either the signing or the content key can be the bad one.
        assert!(ensure_connect_signers(true, &[Some(&ed), None]).is_ok());
        assert!(ensure_connect_signers(true, &[Some(&ed), Some(&pq)]).is_err());
        assert!(ensure_connect_signers(true, &[None, Some(&pq)]).is_err());
        // Sideload projects are not Connect's concern.
        assert!(ensure_connect_signers(false, &[Some(&pq), Some(&pq)]).is_ok());
    }

    #[test]
    fn public_keys_must_have_their_keytype_length() {
        // A truncated key next to a valid one must not count toward threshold 2.
        let ed = fixed_ed25519(3);
        for short in ["00", "", &ed.public_key_hex[..63]] {
            let role = TufRoleKeys {
                keys: vec![ed.public_key(), TufPublicKey::ed25519(short)],
                threshold: 2,
            };
            assert!(role.validate("targets").is_err(), "{short:?}");
        }
        let pq = fixed_mldsa65(3);
        assert_eq!(pq.public_key_hex.len(), 1952 * 2);
        let pq_as_ed = TufPublicKey::ed25519(pq.public_key_hex.clone());
        assert!(TufRoleKeys::single(pq_as_ed).validate("root").is_err());
    }

    #[test]
    fn only_ed25519_is_stable() {
        for k in TufKeyType::ALL {
            assert_eq!(TufKeyType::from_algorithm(k.algorithm()), Some(k));
            assert_eq!(k.is_experimental(), k != TufKeyType::Ed25519);
        }
        assert!(ensure_keytype_allowed(TufKeyType::Ed25519, false).is_ok());
        assert!(ensure_keytype_allowed(TufKeyType::MlDsa65, false).is_err());
        assert!(ensure_keytype_allowed(TufKeyType::MlDsa65, true).is_ok());
    }

    #[test]
    fn sign_pending_root_signs_the_jcs_of_signed() {
        for signer in [fixed_ed25519(4), fixed_mldsa65(4)] {
            let pending = serde_json::json!({
                "signatures": [],
                "signed": {
                    "_type": "root",
                    "keys": { signer.key_id.clone(): signer.public_key().descriptor() },
                    "version": 2
                }
            });
            let sig = sign_pending_root(&pending.to_string(), &signer).unwrap();
            assert_eq!(sig["keyid"], signer.key_id.as_str());
            let mut doc = pending.clone();
            doc["signatures"] = serde_json::json!([sig]);
            assert_all_sigs_verify(&doc);
        }
    }

    // --- build-time anchor/deploy mismatch warnings (ENG-2802) ---

    #[test]
    fn test_baked_anchor_level_2_differing_key_warns() {
        // Connect + signing key, server key differs from the local key: the
        // anchor trusts the server key, so a key-local deploy is rejected.
        let warning = baked_anchor_deploy_warning(true, true, false).expect("Level 2 warns");
        assert!(warning.contains("--connect-sign"));
        assert!(warning.contains("server_key"));
        assert!(!warning.contains('—'));
    }

    #[test]
    fn test_baked_anchor_level_2_matching_key_is_silent() {
        // Connect + signing key, server key equals the local key: the anchor
        // authorizes that one key for every role, so a plain deploy is accepted.
        assert!(baked_anchor_deploy_warning(true, true, true).is_none());
    }

    #[test]
    fn test_baked_anchor_level_0_is_silent() {
        // Connect with no local signing key is the normal server-managed path.
        // `build` describes it with an info line, not a warning, so the helper
        // returns None regardless of the server-key match flag.
        for server_key_matches_local in [false, true] {
            assert!(baked_anchor_deploy_warning(false, true, server_key_matches_local).is_none());
        }
    }

    #[test]
    fn test_baked_anchor_sideload_is_silent() {
        // A single local key signs every role; a plain deploy with it is accepted.
        assert!(baked_anchor_deploy_warning(true, false, false).is_none());
        // No key and not Connect: build auto-generates a dev key, then behaves
        // as sideload.
        assert!(baked_anchor_deploy_warning(false, false, false).is_none());
    }

    // --- deploy-time local-signing warnings (ENG-2802) ---

    #[test]
    fn test_local_deploy_warns_when_server_key_differs() {
        // A configured server key that differs from the local key: the device
        // may hold a server-key anchor the local signature does not satisfy.
        let warning =
            local_deploy_signing_warning(true, false).expect("differing server key warns");
        assert!(warning.contains("--connect-sign"));
        assert!(!warning.contains('—'));
    }

    #[test]
    fn test_local_deploy_warning_names_a_claimed_device() {
        // A device claimed by Connect holds the server-key anchor without any OTA.
        let warning =
            local_deploy_signing_warning(true, false).expect("differing server key warns");
        assert!(warning.contains("claimed"), "{warning}");
    }

    #[test]
    fn test_local_deploy_silent_when_server_key_matches() {
        // Server key equals the local key: every role collapses onto one key,
        // so a local deploy is accepted. Matches the build side.
        assert!(local_deploy_signing_warning(true, true).is_none());
    }

    #[test]
    fn test_local_deploy_silent_without_server_key() {
        // No server key (sideload, or a Level-0 project, which Phase 1 stops
        // before signing): nothing to warn about here.
        assert!(local_deploy_signing_warning(false, false).is_none());
    }
}
