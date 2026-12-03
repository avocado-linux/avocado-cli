use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::utils::update_signing::{sign_all, TufSigner, TufSignerSet};

/// Fixed namespace UUID for generating content-addressable image IDs.
/// image_id = UUIDv5(AVOCADO_IMAGE_NAMESPACE, sha256_hex_of_image_content)
pub const AVOCADO_IMAGE_NAMESPACE: Uuid = uuid::uuid!("7488fa35-6390-425b-bbbf-b156cfe1eed2");

/// Derive a deterministic UUIDv5 image identifier from an image's SHA-256 hex digest.
#[cfg(test)]
pub fn compute_image_id(sha256_hex: &str) -> String {
    Uuid::new_v5(&AVOCADO_IMAGE_NAMESPACE, sha256_hex.as_bytes()).to_string()
}

/// Information about a single target file in the TUF repository.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TargetFileInfo {
    pub name: String,
    pub sha256: String,
    pub size: u64,
}

/// The generated TUF metadata files (all signed JSON strings).
pub struct RepoMetadata {
    pub targets_json: String,
    pub snapshot_json: String,
    pub timestamp_json: String,
    /// Delegated-targets metadata for `delegations/runtime-<uuid>.json`
    pub delegated_targets_json: String,
}

/// Level 1 (content-only) metadata: delegated-targets signed by content key,
/// plus an unsigned targets.json carrier with delegation info for upload to read.
pub struct ContentOnlyMetadata {
    /// Unsigned targets.json with delegation keys/roles (read by upload to extract content key info)
    pub targets_json: String,
    /// Delegated-targets metadata signed by the content key
    pub delegated_targets_json: String,
}

/// Generate Level 1 metadata: only the content delegation, no root/snapshot/timestamp.
///
/// The server manages targets/snapshot/timestamp signing. The CLI only produces:
/// - `delegated_targets_json`: lists target files, signed by `content_signer`
/// - `targets_json`: unsigned carrier with delegation structure (so upload can extract content key info)
pub fn generate_content_only_metadata(
    targets: &[TargetFileInfo],
    runtime_uuid: &str,
    content_signer: &TufSigner,
) -> Result<ContentOnlyMetadata> {
    generate_content_only_metadata_with(
        targets,
        runtime_uuid,
        &TufSignerSet::single(content_signer),
    )
}

/// [`generate_content_only_metadata`] with a set of content keys: all of them
/// sign the delegation, and the carrier lists them with `content.threshold`.
pub fn generate_content_only_metadata_with(
    targets: &[TargetFileInfo],
    runtime_uuid: &str,
    content: &TufSignerSet,
) -> Result<ContentOnlyMetadata> {
    generate_content_only_metadata_at(targets, runtime_uuid, content, chrono::Utc::now())
}

fn generate_content_only_metadata_at(
    targets: &[TargetFileInfo],
    runtime_uuid: &str,
    content: &TufSignerSet,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<ContentOnlyMetadata> {
    let delegated_targets_json =
        generate_delegated_targets_json(runtime_uuid, targets, content, now)?;

    let targets_json = generate_unsigned_targets_json(runtime_uuid, content, now)?;

    Ok(ContentOnlyMetadata {
        targets_json,
        delegated_targets_json,
    })
}

/// Generate all TUF metadata files using the delegated targets format.
///
/// - `targets.json`: empty inline targets, contains a delegation entry for `runtime-<uuid>`
/// - `delegations/runtime-<uuid>.json`: lists all target files, signed by `content_signer`
/// - `snapshot.json`: covers both metadata files
/// - `timestamp.json`: covers snapshot
///
/// `signer` signs targets/snapshot/timestamp; `content_signer` signs the delegation file.
/// At Level 0 (no keys configured) both are the same auto-generated key.
pub fn generate_repo_metadata(
    targets: &[TargetFileInfo],
    runtime_uuid: &str,
    signer: &TufSigner,
    content_signer: &TufSigner,
) -> Result<RepoMetadata> {
    generate_repo_metadata_with(
        targets,
        runtime_uuid,
        &[signer],
        &TufSignerSet::single(content_signer),
    )
}

/// [`generate_repo_metadata`] with several keys. Every one of `signers` signs
/// targets/snapshot/timestamp (the root says how many a device needs); every
/// one of `content.signers` signs the delegation, which targets.json lists
/// with `content.threshold`.
pub fn generate_repo_metadata_with(
    targets: &[TargetFileInfo],
    runtime_uuid: &str,
    signers: &[&TufSigner],
    content: &TufSignerSet,
) -> Result<RepoMetadata> {
    generate_repo_metadata_at(targets, runtime_uuid, signers, content, chrono::Utc::now())
}

/// Same as [`generate_repo_metadata`] with the generation time supplied.
/// Every metadata `version` is `now.timestamp()`, so a later generation always
/// carries a strictly greater version.
///
/// The clock is the build host's, read when `avocado build` signs. A device
/// that sets `versions = "enforce"` therefore refuses an older build (a
/// deliberate downgrade) and a build from a host whose clock is behind;
/// installing an older build means re-signing it so it carries a newer
/// version.
fn generate_repo_metadata_at(
    targets: &[TargetFileInfo],
    runtime_uuid: &str,
    signer: &[&TufSigner],
    content: &TufSignerSet,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<RepoMetadata> {
    let delegated_targets_json =
        generate_delegated_targets_json(runtime_uuid, targets, content, now)?;

    let targets_json = generate_targets_json(runtime_uuid, content, signer, now)?;

    let delegation_path = format!("delegations/runtime-{runtime_uuid}.json");
    let snapshot_json = generate_snapshot_json(
        &targets_json,
        &delegated_targets_json,
        &delegation_path,
        signer,
        now,
    )?;

    let timestamp_json = generate_timestamp_json(&snapshot_json, signer, now)?;

    Ok(RepoMetadata {
        targets_json,
        snapshot_json,
        timestamp_json,
        delegated_targets_json,
    })
}

/// Generate `delegations/runtime-<uuid>.json` — lists the actual target files,
/// signed by the content key.
pub fn generate_delegated_targets_json(
    runtime_uuid: &str,
    targets: &[TargetFileInfo],
    content: &TufSignerSet,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<String> {
    // 5-year TTL for delegated content
    let expires = now + chrono::Duration::days(365 * 5);
    let expires_str = expires.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

    let mut targets_map = serde_json::Map::new();
    for t in targets {
        let mut hashes = serde_json::Map::new();
        hashes.insert(
            "sha256".to_string(),
            serde_json::Value::String(t.sha256.clone()),
        );
        targets_map.insert(
            t.name.clone(),
            serde_json::json!({
                "hashes": hashes,
                "length": t.size,
            }),
        );
    }

    let signed: serde_json::Value = serde_json::json!({
        "_type": "targets",
        "expires": expires_str,
        "spec_version": "1.0.0",
        "targets": targets_map,
        "version": now.timestamp(),
        "_delegation_name": format!("runtime-{runtime_uuid}")
    });

    content.role_keys().validate("delegation")?;
    sign_metadata(&signed, &content.signers)
}

/// Generate `targets.json` in delegated format — empty inline targets with a
/// delegation entry pointing to `runtime-<uuid>`.
fn generate_targets_json(
    runtime_uuid: &str,
    content: &TufSignerSet,
    signer: &[&TufSigner],
    now: chrono::DateTime<chrono::Utc>,
) -> Result<String> {
    // 5-year TTL for top-level targets
    let expires = now + chrono::Duration::days(365 * 5);
    let expires_str = expires.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

    let signed: serde_json::Value = serde_json::json!({
        "_type": "targets",
        "expires": expires_str,
        "spec_version": "1.0.0",
        "targets": {},
        "delegations": delegations_json(runtime_uuid, content)?,
        "version": now.timestamp()
    });

    sign_metadata(&signed, signer)
}

/// Generate an unsigned `targets.json` with delegation structure.
/// Used at Level 1 where the server signs targets.json, but the CLI needs to
/// record the content key info so upload can read it.
fn generate_unsigned_targets_json(
    runtime_uuid: &str,
    content: &TufSignerSet,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<String> {
    let expires = now + chrono::Duration::days(365 * 5);
    let expires_str = expires.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

    let signed: serde_json::Value = serde_json::json!({
        "_type": "targets",
        "expires": expires_str,
        "spec_version": "1.0.0",
        "targets": {},
        "delegations": delegations_json(runtime_uuid, content)?,
        "version": now.timestamp()
    });

    // Wrap in TUF envelope format (unsigned — signatures array is empty)
    let envelope = serde_json::json!({
        "signed": signed,
        "signatures": []
    });

    serde_json::to_string_pretty(&envelope).context("Failed to serialize unsigned targets.json")
}

/// Generate `snapshot.json` covering both `targets.json` and the delegation file.
fn generate_snapshot_json(
    targets_json: &str,
    delegated_targets_json: &str,
    delegation_path: &str,
    signer: &[&TufSigner],
    now: chrono::DateTime<chrono::Utc>,
) -> Result<String> {
    // 90-day TTL for snapshot
    let expires = now + chrono::Duration::days(90);
    let expires_str = expires.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

    let targets_hash = sha256_hex(targets_json.as_bytes());
    let targets_len = targets_json.len() as u64;

    let delegation_hash = sha256_hex(delegated_targets_json.as_bytes());
    let delegation_len = delegated_targets_json.len() as u64;

    let signed: serde_json::Value = serde_json::json!({
        "_type": "snapshot",
        "expires": expires_str,
        "meta": {
            "targets.json": {
                "hashes": { "sha256": targets_hash },
                "length": targets_len,
                "version": now.timestamp()
            },
            delegation_path: {
                "hashes": { "sha256": delegation_hash },
                "length": delegation_len,
                "version": now.timestamp()
            }
        },
        "spec_version": "1.0.0",
        "version": now.timestamp()
    });

    sign_metadata(&signed, signer)
}

/// Generate `timestamp.json` covering `snapshot.json`. 7-day TTL.
fn generate_timestamp_json(
    snapshot_json: &str,
    signer: &[&TufSigner],
    now: chrono::DateTime<chrono::Utc>,
) -> Result<String> {
    let expires = now + chrono::Duration::days(7);
    let expires_str = expires.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

    let snapshot_hash = sha256_hex(snapshot_json.as_bytes());
    let snapshot_len = snapshot_json.len() as u64;

    let signed: serde_json::Value = serde_json::json!({
        "_type": "timestamp",
        "expires": expires_str,
        "meta": {
            "snapshot.json": {
                "hashes": { "sha256": snapshot_hash },
                "length": snapshot_len,
                "version": now.timestamp()
            }
        },
        "spec_version": "1.0.0",
        "version": now.timestamp()
    });

    sign_metadata(&signed, signer)
}

/// The `delegations` object of a targets.json: the content keys, each with its
/// own keytype, and the `runtime-<uuid>` role with their threshold.
fn delegations_json(runtime_uuid: &str, content: &TufSignerSet) -> Result<serde_json::Value> {
    let role = content.role_keys();
    role.validate("delegation")?;
    let keys: serde_json::Map<String, serde_json::Value> = role
        .keys
        .iter()
        .map(|k| (k.key_id(), k.descriptor()))
        .collect();
    Ok(serde_json::json!({
        "keys": keys,
        "roles": [
            {
                "name": format!("runtime-{runtime_uuid}"),
                "keyids": role.key_ids(),
                "threshold": role.threshold,
                "paths": ["manifest.json", "*.raw"],
                "terminating": true
            }
        ]
    }))
}

fn sign_metadata(signed: &serde_json::Value, signers: &[&TufSigner]) -> Result<String> {
    let canonical = serde_jcs::to_string(signed).context("Failed to serialize canonical JSON")?;
    let signatures = sign_all(signers, canonical.as_bytes()).context("Failed to sign metadata")?;

    let envelope: serde_json::Value = serde_json::json!({
        "signatures": signatures,
        "signed": signed
    });

    serde_json::to_string_pretty(&envelope).context("Failed to serialize metadata")
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex_encode(&hasher.finalize())
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut acc, b| {
            let _ = write!(acc, "{b:02x}");
            acc
        })
}

/// Structured output from the Phase 1 hash-collection script.
#[derive(Debug, Deserialize)]
pub struct HashCollectionOutput {
    pub targets: Vec<TargetFileInfo>,
    /// root.json content. Present at Level 2 / Sideload, absent at Level 1.
    #[serde(default)]
    pub root_json: Option<String>,
    /// UUID of the active runtime (from the `runtimes/<uuid>` symlink target)
    pub runtime_uuid: String,
}

/// Shell that appends the image entries of a hash-collection JSON array —
/// `,{"name":…,"sha256":…,"size":…}` per image — by reading them out of the
/// runtime manifest instead of re-hashing every image on disk.
///
/// The manifest already carries a `sha256` for every image it names, computed
/// over the same file (the build hardlinks images into `images/` by
/// content-addressed name, so entry and file are one inode). Re-running
/// `sha256sum` over the directory was a second full pass over every image byte
/// for a value already in hand. `size` still comes from `stat`, since the
/// manifest records it only for kos runtimes.
///
/// `suffixes` selects which image kinds to emit — `["raw"]` matches a caller
/// that publishes only `.raw` files, `["raw", "kab"]` one that publishes both.
/// A manifest entry whose file is absent from `images/` is an error, not a
/// silent omission: after the build's stale-image GC the directory and the
/// manifest agree by construction, so a mismatch is a broken build.
///
/// Expects `$MANIFEST_FILE` and `$IMAGES_DIR` set by the caller, and emits
/// with a leading comma on every entry — the caller has already written the
/// `manifest.json` entry first. Brace-free so it drops into `format!` bodies.
pub fn manifest_image_targets_snippet(suffixes: &[&str]) -> String {
    let suffixes = suffixes.join(",");
    format!(
        r#"python3 - "$MANIFEST_FILE" "$IMAGES_DIR" "{suffixes}" <<'TARGETS_PY'
import json, os, sys
manifest_path, images_dir, suffixes = sys.argv[1], sys.argv[2], sys.argv[3].split(",")
m = json.load(open(manifest_path))
out = []
def add(entry):
    sfx = "kab" if entry.get("image_type") == "kab" else "raw"
    if sfx not in suffixes:
        return
    name = entry["image_id"] + "." + sfx
    path = os.path.join(images_dir, name)
    if not os.path.isfile(path):
        sys.exit("ERROR: manifest names " + name + " but it is not present in " + images_dir)
    out.append(dict(name=name, sha256=entry["sha256"], size=os.path.getsize(path)))
for e in m.get("extensions", []):
    add(e)
for key in ("rootfs", "initramfs", "kernel", "os_bundle"):
    if m.get(key):
        add(m[key])
sys.stdout.write("".join("," + json.dumps(x, separators=(",", ":")) for x in out))
TARGETS_PY"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Run the snippet the way the build script does: `$MANIFEST_FILE` and
    /// `$IMAGES_DIR` in the environment, output captured. Returns
    /// (exit-ok, stdout, stderr).
    #[cfg(unix)]
    fn run_snippet(
        dir: &std::path::Path,
        manifest: &serde_json::Value,
        files: &[&str],
        suffixes: &[&str],
    ) -> (bool, String, String) {
        let images = dir.join("images");
        std::fs::create_dir_all(&images).unwrap();
        for f in files {
            std::fs::write(images.join(f), f.as_bytes()).unwrap();
        }
        let manifest_path = dir.join("manifest.json");
        std::fs::write(&manifest_path, manifest.to_string()).unwrap();
        let out = std::process::Command::new("bash")
            .arg("-c")
            .arg(manifest_image_targets_snippet(suffixes))
            .env("MANIFEST_FILE", &manifest_path)
            .env("IMAGES_DIR", &images)
            .output()
            .expect("bash and python3 on PATH");
        (
            out.status.success(),
            String::from_utf8(out.stdout).unwrap(),
            String::from_utf8(out.stderr).unwrap(),
        )
    }

    /// The manifest's own sha256 is what gets emitted — no re-hash — and the
    /// suffix filter decides which image kinds a caller publishes.
    #[cfg(unix)]
    #[test]
    fn manifest_image_targets_read_hashes_from_the_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = serde_json::json!({
            "extensions": [
                {"image_id": "aaa", "sha256": "e1"},
                {"image_id": "bbb", "sha256": "e2", "image_type": "kab"}
            ],
            "rootfs": {"image_id": "ccc", "sha256": "r1"},
            "os_bundle": {"image_id": "ddd", "sha256": "o1"}
        });
        let files = ["aaa.raw", "bbb.kab", "ccc.raw", "ddd.raw"];

        let (ok, out, err) = run_snippet(dir.path(), &manifest, &files, &["raw", "kab"]);
        assert!(ok, "{err}");
        // Every entry is comma-prefixed so it appends to a list already
        // holding the manifest.json entry; wrap to parse.
        let parsed: serde_json::Value = serde_json::from_str(&format!("[0{out}]")).unwrap();
        let entries = &parsed.as_array().unwrap()[1..];
        let names: Vec<&str> = entries
            .iter()
            .map(|e| e["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["aaa.raw", "bbb.kab", "ccc.raw", "ddd.raw"]);
        // sha256 comes straight from the manifest; size from the file.
        assert_eq!(entries[1]["sha256"], "e2");
        assert_eq!(entries[1]["size"], "bbb.kab".len());

        // A `.raw`-only publisher never sees the kab.
        let (ok, out, _) = run_snippet(dir.path(), &manifest, &files, &["raw"]);
        assert!(ok);
        assert!(out.contains("aaa.raw") && !out.contains("bbb.kab"));
    }

    /// A manifest entry with no file behind it is a broken build, and must
    /// fail the hash collection rather than quietly publish a shorter list.
    #[cfg(unix)]
    #[test]
    fn manifest_image_targets_refuse_a_missing_image() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = serde_json::json!({
            "extensions": [{"image_id": "aaa", "sha256": "e1"}]
        });
        let (ok, _, err) = run_snippet(dir.path(), &manifest, &[], &["raw"]);
        assert!(!ok);
        assert!(err.contains("aaa.raw"), "names the missing file: {err}");
    }
    use crate::utils::update_signing::tuf_signer_from_parts;
    use ed25519_compact::{KeyPair, Seed};

    fn test_signer() -> crate::utils::update_signing::TufSigner {
        let kp = KeyPair::from_seed(Seed::default());
        tuf_signer_from_parts(kp.sk, kp.pk)
    }

    fn test_signer_b() -> crate::utils::update_signing::TufSigner {
        let kp = KeyPair::from_seed(Seed::from([99u8; 32]));
        tuf_signer_from_parts(kp.sk, kp.pk)
    }

    fn parse_utc(expires: &str) -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::parse_from_rfc3339(expires)
            .unwrap()
            .with_timezone(&chrono::Utc)
    }

    const TEST_UUID: &str = "550e8400-e29b-41d4-a716-446655440000";

    fn gen_time(secs: i64) -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::from_timestamp(secs, 0).unwrap()
    }

    fn sample_targets() -> Vec<TargetFileInfo> {
        vec![TargetFileInfo {
            name: "manifest.json".to_string(),
            sha256: "ab".repeat(32),
            size: 10,
        }]
    }

    fn versions_at(secs: i64) -> [i64; 4] {
        let signer = test_signer();
        let repo = generate_repo_metadata_at(
            &sample_targets(),
            TEST_UUID,
            &[&signer],
            &TufSignerSet::single(&signer),
            gen_time(secs),
        )
        .unwrap();
        let v = |s: &str| {
            serde_json::from_str::<serde_json::Value>(s).unwrap()["signed"]["version"]
                .as_i64()
                .unwrap()
        };
        [
            v(&repo.timestamp_json),
            v(&repo.snapshot_json),
            v(&repo.targets_json),
            v(&repo.delegated_targets_json),
        ]
    }

    #[test]
    fn metadata_version_increases_with_generation_time() {
        let first = versions_at(1_800_000_000);
        let second = versions_at(1_800_000_001);
        for (a, b) in first.iter().zip(second.iter()) {
            assert_eq!(*a, 1_800_000_000);
            assert_eq!(*b, 1_800_000_001);
        }
    }

    #[test]
    fn metadata_version_snapshot_and_timestamp_entries_match_files() {
        let signer = test_signer();
        let repo = generate_repo_metadata_at(
            &sample_targets(),
            TEST_UUID,
            &[&signer],
            &TufSignerSet::single(&signer),
            gen_time(1_800_000_000),
        )
        .unwrap();
        let parse = |s: &str| serde_json::from_str::<serde_json::Value>(s).unwrap();
        let targets = parse(&repo.targets_json);
        let delegated = parse(&repo.delegated_targets_json);
        let snapshot = parse(&repo.snapshot_json);
        let timestamp = parse(&repo.timestamp_json);
        let meta = &snapshot["signed"]["meta"];
        assert_eq!(
            meta["targets.json"]["version"],
            targets["signed"]["version"]
        );
        assert_eq!(
            meta[format!("delegations/runtime-{TEST_UUID}.json")]["version"],
            delegated["signed"]["version"]
        );
        assert_eq!(
            timestamp["signed"]["meta"]["snapshot.json"]["version"],
            snapshot["signed"]["version"]
        );
    }

    #[test]
    fn metadata_version_content_only_uses_generation_time() {
        let signer = test_signer();
        let out = generate_content_only_metadata_at(
            &sample_targets(),
            TEST_UUID,
            &TufSignerSet::single(&signer),
            gen_time(1_800_000_007),
        )
        .unwrap();
        let delegated: serde_json::Value =
            serde_json::from_str(&out.delegated_targets_json).unwrap();
        let targets: serde_json::Value = serde_json::from_str(&out.targets_json).unwrap();
        assert_eq!(delegated["signed"]["version"], 1_800_000_007);
        assert_eq!(targets["signed"]["version"], 1_800_000_007);
    }

    /// Runtime id inside the fixture manifest. Must equal the id avocadoctl's
    /// `TestRepo` serves so the interop test and the harness agree.
    const FIXTURE_RUNTIME_ID: &str = "2f0f6a1e-6e2a-4c0e-9b86-1d8a3c5e7a10";

    /// 2026-11-30T12:00:00Z
    const FIXTURE_TIME: i64 = 1_796_040_000;

    /// `generate_root_json` stamps `now + 365d` as the expiry, so its bytes
    /// change on every run. Pin the expiry to the fixed generation time and
    /// re-sign, so the fixture is reproducible.
    fn fixed_root_json(signer: &crate::utils::update_signing::TufSigner, now: i64) -> String {
        let root = crate::utils::update_signing::generate_root_json(signer).unwrap();
        let mut root: serde_json::Value = serde_json::from_str(&root).unwrap();
        let expires = gen_time(now) + chrono::Duration::days(365);
        root["signed"]["expires"] = expires
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
            .into();
        let canonical = serde_jcs::to_string(&root["signed"]).unwrap();
        let sig = (signer.sign_fn)(canonical.as_bytes()).unwrap();
        root["signatures"][0]["sig"] = hex_encode(&sig).into();
        serde_json::to_string_pretty(&root).unwrap()
    }

    /// Every file of the fixture repository, keyed by its path under the
    /// repository directory.
    fn fixture_files() -> Vec<(String, Vec<u8>)> {
        fixture_files_for(FixtureVariant::Default)
    }

    /// Which keys sign a fixture repository.
    #[derive(Clone, Copy, Debug)]
    enum FixtureVariant {
        /// What `avocado build` writes: one Ed25519 key per role, threshold 1.
        Default,
        /// Ed25519 only, with key lists and threshold 2 everywhere (root has
        /// three keys, two sign). Old verifiers should accept it.
        Ed25519Threshold,
        /// Every role and the delegation hold an Ed25519 and an ML-DSA-65 key,
        /// threshold 2, so both must sign. Rig only: verifiers without
        /// ML-DSA-65 support are expected to reject it.
        Hybrid,
    }

    impl FixtureVariant {
        const ALL: [FixtureVariant; 3] = [
            FixtureVariant::Default,
            FixtureVariant::Ed25519Threshold,
            FixtureVariant::Hybrid,
        ];

        fn dir_name(self) -> &'static str {
            match self {
                FixtureVariant::Default => "default",
                FixtureVariant::Ed25519Threshold => "ed25519-threshold",
                FixtureVariant::Hybrid => "hybrid",
            }
        }
    }

    fn fixture_files_for(variant: FixtureVariant) -> Vec<(String, Vec<u8>)> {
        use crate::utils::update_signing::{
            generate_root_json_from_spec, mldsa65_signer_from_seed, TufRoleKeys, TufRootSpec,
        };
        // `test_signer()` draws a random seed; the fixture needs fixed keys.
        let fixed = |byte: u8| {
            let kp = KeyPair::from_seed(Seed::from([byte; 32]));
            tuf_signer_from_parts(kp.sk, kp.pk)
        };
        let pq = |byte: u8| mldsa65_signer_from_seed(&[byte; 32]).unwrap();
        let signer = fixed(7);
        let content_signer = fixed(99);
        // Second keys for the threshold variants; root_spare is listed in
        // the root role but never signs.
        let (second, content_second, root_spare) = match variant {
            FixtureVariant::Default => (fixed(8), fixed(98), fixed(9)),
            FixtureVariant::Ed25519Threshold => (fixed(8), fixed(98), fixed(9)),
            FixtureVariant::Hybrid => (pq(8), pq(98), fixed(9)),
        };
        let (signers, content): (Vec<&crate::utils::update_signing::TufSigner>, TufSignerSet) =
            match variant {
                FixtureVariant::Default => (vec![&signer], TufSignerSet::single(&content_signer)),
                _ => (
                    vec![&signer, &second],
                    TufSignerSet {
                        signers: vec![&content_signer, &content_second],
                        threshold: 2,
                    },
                ),
            };

        let manifest = serde_json::to_vec(&serde_json::json!({
            "manifest_version": 2,
            "id": FIXTURE_RUNTIME_ID,
            "built_at": "2026-01-01T00:00:00Z",
            "runtime": { "name": "harness", "version": "1.0.0" },
            "extensions": []
        }))
        .unwrap();
        let targets = vec![TargetFileInfo {
            name: "manifest.json".to_string(),
            sha256: sha256_hex(&manifest),
            size: manifest.len() as u64,
        }];
        let repo = generate_repo_metadata_at(
            &targets,
            TEST_UUID,
            &signers,
            &content,
            gen_time(FIXTURE_TIME),
        )
        .unwrap();

        let root_json = match variant {
            FixtureVariant::Default => fixed_root_json(&signer, FIXTURE_TIME),
            _ => {
                let online = TufRoleKeys {
                    keys: signers.iter().map(|s| s.public_key()).collect(),
                    threshold: 2,
                };
                let mut root = online.clone();
                if let FixtureVariant::Ed25519Threshold = variant {
                    root.keys.push(root_spare.public_key());
                }
                let spec = TufRootSpec {
                    root,
                    targets: online.clone(),
                    snapshot: online.clone(),
                    timestamp: online,
                    version: 1,
                    expires: gen_time(FIXTURE_TIME) + chrono::Duration::days(365),
                };
                generate_root_json_from_spec(&spec, &signers).unwrap()
            }
        };

        vec![
            ("root.json".to_string(), root_json.into_bytes()),
            (
                "metadata/timestamp.json".to_string(),
                repo.timestamp_json.into_bytes(),
            ),
            (
                "metadata/snapshot.json".to_string(),
                repo.snapshot_json.into_bytes(),
            ),
            (
                "metadata/targets.json".to_string(),
                repo.targets_json.into_bytes(),
            ),
            (
                format!("metadata/delegations/runtime-{TEST_UUID}.json"),
                repo.delegated_targets_json.into_bytes(),
            ),
            ("targets/manifest.json".to_string(), manifest),
            (
                "clock.txt".to_string(),
                format!("{}\n", FIXTURE_TIME + 86_400).into_bytes(),
            ),
        ]
    }

    /// Writes the repository avocadoctl's interop test reads. The directory
    /// is `$AVOCADO_WRITE_UPDATE_FIXTURE` when set, a temporary one otherwise;
    /// the files are read back from disk and checked against each other.
    #[test]
    fn interop_fixture_generates_a_linked_repository() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = match std::env::var_os("AVOCADO_WRITE_UPDATE_FIXTURE") {
            Some(d) => std::path::PathBuf::from(d),
            None => tmp.path().to_path_buf(),
        };
        write_and_check_fixture(&dir, FixtureVariant::Default);

        // Same bytes on a second generation: the fixture is reproducible.
        assert_eq!(fixture_files(), fixture_files());
    }

    /// Writes every fixture variant, each under `<dir>/<variant>/`, for the
    /// post-quantum end-to-end rig: old and new avocadoctl against the
    /// default, an Ed25519 threshold, and a hybrid Ed25519 + ML-DSA-65
    /// repository. `$AVOCADO_WRITE_UPDATE_FIXTURE_VARIANTS` names the
    /// directory; a temporary one is used otherwise.
    #[test]
    fn interop_fixture_variants_generate_linked_repositories() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = match std::env::var_os("AVOCADO_WRITE_UPDATE_FIXTURE_VARIANTS") {
            Some(d) => std::path::PathBuf::from(d),
            None => tmp.path().to_path_buf(),
        };
        for variant in FixtureVariant::ALL {
            let sub = dir.join(variant.dir_name());
            write_and_check_fixture(&sub, variant);
            let root: serde_json::Value =
                serde_json::from_slice(&std::fs::read(sub.join("root.json")).unwrap()).unwrap();
            let want = match variant {
                FixtureVariant::Default => 1,
                _ => 2,
            };
            for role in ["root", "targets", "snapshot", "timestamp"] {
                assert_eq!(
                    root["signed"]["roles"][role]["threshold"], want,
                    "{variant:?}"
                );
            }
            let targets: serde_json::Value =
                serde_json::from_slice(&std::fs::read(sub.join("metadata/targets.json")).unwrap())
                    .unwrap();
            assert_eq!(
                targets["signed"]["delegations"]["roles"][0]["threshold"], want,
                "{variant:?}"
            );
            let has_pq = root["signed"]["keys"]
                .as_object()
                .unwrap()
                .values()
                .any(|k| k["keytype"] == "ml-dsa-65");
            assert_eq!(
                has_pq,
                matches!(variant, FixtureVariant::Hybrid),
                "{variant:?}"
            );
        }
        // The default variant is the interop fixture, byte for byte.
        assert_eq!(fixture_files_for(FixtureVariant::Default), fixture_files());
    }

    fn write_and_check_fixture(dir: &std::path::Path, variant: FixtureVariant) {
        for (path, bytes) in fixture_files_for(variant) {
            let full = dir.join(&path);
            std::fs::create_dir_all(full.parent().unwrap()).unwrap();
            std::fs::write(full, bytes).unwrap();
        }

        let read = |p: &str| std::fs::read(dir.join(p)).unwrap();
        let json = |p: &str| serde_json::from_slice::<serde_json::Value>(&read(p)).unwrap();
        let delegation_file = format!("metadata/delegations/runtime-{TEST_UUID}.json");
        let delegation_key = format!("delegations/runtime-{TEST_UUID}.json");

        let timestamp = json("metadata/timestamp.json");
        let snapshot = json("metadata/snapshot.json");
        let snap_entry = &timestamp["signed"]["meta"]["snapshot.json"];
        let snapshot_bytes = read("metadata/snapshot.json");
        assert_eq!(snap_entry["hashes"]["sha256"], sha256_hex(&snapshot_bytes));
        assert_eq!(snap_entry["length"], snapshot_bytes.len());
        assert_eq!(snap_entry["version"], snapshot["signed"]["version"]);

        for (meta_key, file) in [
            ("targets.json", "metadata/targets.json"),
            (delegation_key.as_str(), delegation_file.as_str()),
        ] {
            let bytes = read(file);
            let entry = &snapshot["signed"]["meta"][meta_key];
            assert_eq!(entry["hashes"]["sha256"], sha256_hex(&bytes), "{file}");
            assert_eq!(entry["length"], bytes.len(), "{file}");
            assert_eq!(entry["version"], json(file)["signed"]["version"], "{file}");
        }

        let manifest = read("targets/manifest.json");
        let entry = &json(&delegation_file)["signed"]["targets"]["manifest.json"];
        assert_eq!(entry["hashes"]["sha256"], sha256_hex(&manifest));
        assert_eq!(entry["length"], manifest.len());

        let manifest: serde_json::Value = serde_json::from_slice(&manifest).unwrap();
        assert_eq!(manifest["manifest_version"], 2);
        assert_eq!(manifest["extensions"], serde_json::json!([]));
        assert!(manifest.get("os_bundle").is_none());

        let clock = String::from_utf8(read("clock.txt")).unwrap();
        assert_eq!(clock.trim().parse::<i64>().unwrap(), FIXTURE_TIME + 86_400);
    }

    #[test]
    fn default_delegation_matches_the_ed25519_only_writer() {
        let signer = test_signer();
        let content = test_signer_b();
        let repo = generate_repo_metadata(&sample_targets(), TEST_UUID, &signer, &content).unwrap();
        let targets: serde_json::Value = serde_json::from_str(&repo.targets_json).unwrap();
        // The literal the CLI wrote before keytype agility.
        let legacy = serde_json::json!({
            "keys": {
                &content.key_id: {
                    "keytype": "ed25519",
                    "keyval": { "public": &content.public_key_hex },
                    "scheme": "ed25519"
                }
            },
            "roles": [{
                "name": format!("runtime-{TEST_UUID}"),
                "keyids": [&content.key_id],
                "threshold": 1,
                "paths": ["manifest.json", "*.raw"],
                "terminating": true
            }]
        });
        assert_eq!(targets["signed"]["delegations"], legacy);
        assert_eq!(targets["signatures"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn metadata_carries_key_lists_thresholds_and_every_signature() {
        use crate::utils::update_signing::TufPublicKey;
        let a = test_signer();
        let b = test_signer_b();
        let c1 = test_signer();
        let c2 = crate::utils::update_signing::mldsa65_signer_from_seed(&[5u8; 32]).unwrap();
        let content = TufSignerSet {
            signers: vec![&c1, &c2],
            threshold: 2,
        };
        let repo =
            generate_repo_metadata_with(&sample_targets(), TEST_UUID, &[&a, &b], &content).unwrap();

        for json in [
            &repo.targets_json,
            &repo.snapshot_json,
            &repo.timestamp_json,
        ] {
            let doc: serde_json::Value = serde_json::from_str(json).unwrap();
            let ids: Vec<&str> = doc["signatures"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| s["keyid"].as_str().unwrap())
                .collect();
            assert_eq!(ids, [a.key_id.as_str(), b.key_id.as_str()]);
        }

        let targets: serde_json::Value = serde_json::from_str(&repo.targets_json).unwrap();
        let deleg = &targets["signed"]["delegations"];
        assert_eq!(deleg["roles"][0]["threshold"], 2);
        assert_eq!(
            deleg["roles"][0]["keyids"],
            serde_json::json!([c1.key_id, c2.key_id])
        );
        assert_eq!(deleg["keys"][&c2.key_id]["keytype"], "ml-dsa-65");

        // The delegation is signed by both content keys, and each signature
        // verifies with the key targets.json lists for it.
        let delegated: serde_json::Value =
            serde_json::from_str(&repo.delegated_targets_json).unwrap();
        let canonical = serde_jcs::to_string(&delegated["signed"]).unwrap();
        let sigs = delegated["signatures"].as_array().unwrap();
        assert_eq!(sigs.len(), 2);
        for (sig, signer) in sigs.iter().zip([&c1, &c2]) {
            assert_eq!(sig["keyid"], signer.key_id.as_str());
            let key: TufPublicKey = signer.public_key();
            let public: Vec<u8> = (0..key.public_hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&key.public_hex[i..i + 2], 16).unwrap())
                .collect();
            let sig_hex = sig["sig"].as_str().unwrap();
            let sig_bytes: Vec<u8> = (0..sig_hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&sig_hex[i..i + 2], 16).unwrap())
                .collect();
            let alg: &dyn aws_lc_rs::signature::VerificationAlgorithm = match key.keytype {
                crate::utils::update_signing::TufKeyType::Ed25519 => &aws_lc_rs::signature::ED25519,
                crate::utils::update_signing::TufKeyType::MlDsa65 => {
                    &aws_lc_rs::signature::ML_DSA_65
                }
            };
            aws_lc_rs::signature::UnparsedPublicKey::new(alg, &public)
                .verify(canonical.as_bytes(), &sig_bytes)
                .expect("content signature verifies");
        }
    }

    #[test]
    fn delegation_threshold_above_key_count_is_refused() {
        let c = test_signer();
        let content = TufSignerSet {
            signers: vec![&c],
            threshold: 2,
        };
        let err = generate_repo_metadata_with(&sample_targets(), TEST_UUID, &[&c], &content)
            .err()
            .unwrap();
        assert!(err.to_string().contains("threshold 2"), "{err}");
        let err = generate_content_only_metadata_with(&sample_targets(), TEST_UUID, &content)
            .err()
            .unwrap();
        assert!(err.to_string().contains("threshold 2"), "{err}");
    }

    #[test]
    fn test_generate_repo_metadata_valid_json() {
        let signer = test_signer();
        let content_signer = test_signer();
        let targets = vec![
            TargetFileInfo {
                name: "manifest.json".to_string(),
                sha256: "abcd1234".repeat(8),
                size: 512,
            },
            TargetFileInfo {
                name: "app-0.1.0.raw".to_string(),
                sha256: "ef567890".repeat(8),
                size: 1048576,
            },
        ];

        let repo = generate_repo_metadata(&targets, TEST_UUID, &signer, &content_signer).unwrap();

        let targets_parsed: serde_json::Value = serde_json::from_str(&repo.targets_json).unwrap();
        let snapshot_parsed: serde_json::Value = serde_json::from_str(&repo.snapshot_json).unwrap();
        let timestamp_parsed: serde_json::Value =
            serde_json::from_str(&repo.timestamp_json).unwrap();
        let delegated_parsed: serde_json::Value =
            serde_json::from_str(&repo.delegated_targets_json).unwrap();

        // targets.json must have empty inline targets
        assert_eq!(targets_parsed["signed"]["_type"], "targets");
        assert!(targets_parsed["signed"]["version"].as_i64().unwrap() >= 1);
        let inline_targets = targets_parsed["signed"]["targets"].as_object().unwrap();
        assert!(
            inline_targets.is_empty(),
            "targets.json must have empty targets map"
        );

        // targets.json must have delegation block
        let delegations = &targets_parsed["signed"]["delegations"];
        assert!(
            delegations.is_object(),
            "targets.json must contain delegations"
        );
        let roles = delegations["roles"].as_array().unwrap();
        assert_eq!(roles.len(), 1);
        assert_eq!(
            roles[0]["name"].as_str().unwrap(),
            format!("runtime-{TEST_UUID}")
        );

        // delegated targets must list both files
        let dt_targets = delegated_parsed["signed"]["targets"].as_object().unwrap();
        assert_eq!(dt_targets.len(), 2);
        assert!(dt_targets.contains_key("manifest.json"));
        assert!(dt_targets.contains_key("app-0.1.0.raw"));

        // snapshot covers both files
        assert_eq!(snapshot_parsed["signed"]["_type"], "snapshot");
        let meta = snapshot_parsed["signed"]["meta"].as_object().unwrap();
        assert!(meta.contains_key("targets.json"));
        let delegation_key = format!("delegations/runtime-{TEST_UUID}.json");
        assert!(
            meta.contains_key(&delegation_key),
            "snapshot must cover delegation file"
        );

        assert_eq!(timestamp_parsed["signed"]["_type"], "timestamp");
        assert!(timestamp_parsed["signed"]["meta"]["snapshot.json"].is_object());
    }

    #[test]
    fn test_generate_delegated_targets_json_valid() {
        let signer = test_signer();
        let targets = vec![
            TargetFileInfo {
                name: "manifest.json".to_string(),
                sha256: "aa".repeat(32),
                size: 100,
            },
            TargetFileInfo {
                name: "app.raw".to_string(),
                sha256: "bb".repeat(32),
                size: 200,
            },
        ];

        let json = generate_delegated_targets_json(
            TEST_UUID,
            &targets,
            &TufSignerSet::single(&signer),
            chrono::Utc::now(),
        )
        .unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();

        assert_eq!(parsed["signed"]["_type"], "targets");
        let t = parsed["signed"]["targets"].as_object().unwrap();
        assert_eq!(t.len(), 2);
        assert!(t.contains_key("manifest.json"));
        assert!(t.contains_key("app.raw"));

        // 5-year TTL
        let expires = parsed["signed"]["expires"].as_str().unwrap();
        let years_from_now = (parse_utc(expires) - chrono::Utc::now()).num_days() / 365;
        assert!(
            years_from_now >= 4,
            "Delegated targets should expire ~5 years from now"
        );

        // Signature present
        let sigs = parsed["signatures"].as_array().unwrap();
        assert_eq!(sigs.len(), 1);
        assert_eq!(sigs[0]["sig"].as_str().unwrap().len(), 128);
    }

    #[test]
    fn test_snapshot_covers_delegation_file() {
        let signer = test_signer();
        let targets = vec![TargetFileInfo {
            name: "manifest.json".to_string(),
            sha256: "cc".repeat(32),
            size: 50,
        }];

        let repo = generate_repo_metadata(&targets, TEST_UUID, &signer, &signer).unwrap();
        let snapshot: serde_json::Value = serde_json::from_str(&repo.snapshot_json).unwrap();
        let meta = &snapshot["signed"]["meta"];

        // Check hash + length match for delegation file
        let delegation_key = format!("delegations/runtime-{TEST_UUID}.json");
        let delegation_entry = &meta[&delegation_key];
        assert!(delegation_entry.is_object());
        let recorded_hash = delegation_entry["hashes"]["sha256"].as_str().unwrap();
        let recorded_len = delegation_entry["length"].as_u64().unwrap();
        assert_eq!(
            recorded_hash,
            sha256_hex(repo.delegated_targets_json.as_bytes())
        );
        assert_eq!(recorded_len, repo.delegated_targets_json.len() as u64);
    }

    #[test]
    fn test_ttl_targets_5_years() {
        let signer = test_signer();
        let repo = generate_repo_metadata(&[], TEST_UUID, &signer, &signer).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&repo.targets_json).unwrap();
        let expires = parsed["signed"]["expires"].as_str().unwrap();
        let expiry = parse_utc(expires);
        let days = (expiry - chrono::Utc::now()).num_days();
        assert!(
            days > 365 * 4,
            "targets.json should have ~5yr TTL, got {days} days"
        );
    }

    #[test]
    fn test_ttl_snapshot_90_days() {
        let signer = test_signer();
        let repo = generate_repo_metadata(&[], TEST_UUID, &signer, &signer).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&repo.snapshot_json).unwrap();
        let expires = parsed["signed"]["expires"].as_str().unwrap();
        let expiry = parse_utc(expires);
        let days = (expiry - chrono::Utc::now()).num_days();
        assert!(
            (89..=91).contains(&days),
            "snapshot.json should have ~90d TTL, got {days} days"
        );
    }

    #[test]
    fn test_ttl_timestamp_7_days() {
        let signer = test_signer();
        let repo = generate_repo_metadata(&[], TEST_UUID, &signer, &signer).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&repo.timestamp_json).unwrap();
        let expires = parsed["signed"]["expires"].as_str().unwrap();
        let expiry = parse_utc(expires);
        let days = (expiry - chrono::Utc::now()).num_days();
        assert!(
            (6..=8).contains(&days),
            "timestamp.json should have ~7d TTL, got {days} days"
        );
    }

    #[test]
    fn test_signatures_present_and_valid_format() {
        let signer = test_signer();
        let targets = vec![TargetFileInfo {
            name: "test.raw".to_string(),
            sha256: "aa".repeat(32),
            size: 100,
        }];

        let repo = generate_repo_metadata(&targets, TEST_UUID, &signer, &signer).unwrap();

        for json_str in [
            &repo.targets_json,
            &repo.snapshot_json,
            &repo.timestamp_json,
            &repo.delegated_targets_json,
        ] {
            let parsed: serde_json::Value = serde_json::from_str(json_str).unwrap();
            let sigs = parsed["signatures"].as_array().unwrap();
            assert_eq!(sigs.len(), 1);
            assert!(sigs[0]["keyid"].is_string());
            let sig_hex = sigs[0]["sig"].as_str().unwrap();
            assert_eq!(sig_hex.len(), 128);
        }
    }

    #[test]
    fn test_separate_content_key() {
        let signer = test_signer();
        let content_signer = test_signer_b();
        let targets = vec![TargetFileInfo {
            name: "manifest.json".to_string(),
            sha256: "dd".repeat(32),
            size: 256,
        }];

        let repo = generate_repo_metadata(&targets, TEST_UUID, &signer, &content_signer).unwrap();

        // targets.json is signed by signer's key
        let targets_parsed: serde_json::Value = serde_json::from_str(&repo.targets_json).unwrap();
        let targets_keyid = targets_parsed["signatures"][0]["keyid"].as_str().unwrap();
        assert_eq!(targets_keyid, signer.key_id);

        // delegation is signed by content_signer's key
        let dt_parsed: serde_json::Value =
            serde_json::from_str(&repo.delegated_targets_json).unwrap();
        let dt_keyid = dt_parsed["signatures"][0]["keyid"].as_str().unwrap();
        assert_eq!(dt_keyid, content_signer.key_id);

        // targets.json delegation keys section references the content_signer key
        let delegation_keys = targets_parsed["signed"]["delegations"]["keys"]
            .as_object()
            .unwrap();
        assert!(delegation_keys.contains_key(&content_signer.key_id));
    }

    #[test]
    fn test_snapshot_references_targets_hash() {
        let signer = test_signer();
        let targets = vec![TargetFileInfo {
            name: "m.json".to_string(),
            sha256: "bb".repeat(32),
            size: 42,
        }];

        let repo = generate_repo_metadata(&targets, TEST_UUID, &signer, &signer).unwrap();

        let snapshot: serde_json::Value = serde_json::from_str(&repo.snapshot_json).unwrap();
        let meta_entry = &snapshot["signed"]["meta"]["targets.json"];
        let recorded_hash = meta_entry["hashes"]["sha256"].as_str().unwrap();
        let recorded_len = meta_entry["length"].as_u64().unwrap();

        assert_eq!(recorded_hash, sha256_hex(repo.targets_json.as_bytes()));
        assert_eq!(recorded_len, repo.targets_json.len() as u64);
    }

    #[test]
    fn test_timestamp_references_snapshot_hash() {
        let signer = test_signer();
        let targets = vec![TargetFileInfo {
            name: "x.raw".to_string(),
            sha256: "cc".repeat(32),
            size: 99,
        }];

        let repo = generate_repo_metadata(&targets, TEST_UUID, &signer, &signer).unwrap();

        let timestamp: serde_json::Value = serde_json::from_str(&repo.timestamp_json).unwrap();
        let meta_entry = &timestamp["signed"]["meta"]["snapshot.json"];
        let recorded_hash = meta_entry["hashes"]["sha256"].as_str().unwrap();
        let recorded_len = meta_entry["length"].as_u64().unwrap();

        assert_eq!(recorded_hash, sha256_hex(repo.snapshot_json.as_bytes()));
        assert_eq!(recorded_len, repo.snapshot_json.len() as u64);
    }

    #[test]
    fn test_parseable_by_tough() {
        let signer = test_signer();
        let targets = vec![TargetFileInfo {
            name: "manifest.json".to_string(),
            sha256: "dd".repeat(32),
            size: 256,
        }];

        let repo = generate_repo_metadata(&targets, TEST_UUID, &signer, &signer).unwrap();

        let _: tough::schema::Signed<tough::schema::Targets> =
            serde_json::from_str(&repo.targets_json)
                .expect("targets.json should be parseable by tough");

        let _: tough::schema::Signed<tough::schema::Snapshot> =
            serde_json::from_str(&repo.snapshot_json)
                .expect("snapshot.json should be parseable by tough");

        let _: tough::schema::Signed<tough::schema::Timestamp> =
            serde_json::from_str(&repo.timestamp_json)
                .expect("timestamp.json should be parseable by tough");

        // The delegated targets file is also a Targets document
        let _: tough::schema::Signed<tough::schema::Targets> =
            serde_json::from_str(&repo.delegated_targets_json)
                .expect("delegated targets.json should be parseable by tough");
    }

    #[test]
    fn test_compute_image_id_deterministic() {
        let hash = "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890";
        let id1 = compute_image_id(hash);
        let id2 = compute_image_id(hash);
        assert_eq!(id1, id2, "same content hash must produce same image_id");
    }

    #[test]
    fn test_compute_image_id_different_content() {
        let hash_a = "aaaa".repeat(16);
        let hash_b = "bbbb".repeat(16);
        let id_a = compute_image_id(&hash_a);
        let id_b = compute_image_id(&hash_b);
        assert_ne!(
            id_a, id_b,
            "different content hashes must produce different image_ids"
        );
    }

    #[test]
    fn test_compute_image_id_is_valid_uuid() {
        let hash = "cc".repeat(32);
        let id = compute_image_id(&hash);
        assert!(
            uuid::Uuid::parse_str(&id).is_ok(),
            "image_id must be a valid UUID"
        );
    }

    #[test]
    fn test_generate_content_only_metadata_valid_json() {
        let content_signer = test_signer();
        let targets = vec![
            TargetFileInfo {
                name: "manifest.json".to_string(),
                sha256: "abcd1234".repeat(8),
                size: 512,
            },
            TargetFileInfo {
                name: "app-0.1.0.raw".to_string(),
                sha256: "ef567890".repeat(8),
                size: 1048576,
            },
        ];

        let metadata =
            generate_content_only_metadata(&targets, TEST_UUID, &content_signer).unwrap();

        // delegated_targets_json should be signed by content key
        let delegated: serde_json::Value =
            serde_json::from_str(&metadata.delegated_targets_json).unwrap();
        assert_eq!(delegated["signed"]["_type"], "targets");
        let del_targets = delegated["signed"]["targets"].as_object().unwrap();
        assert_eq!(del_targets.len(), 2);
        assert!(!delegated["signatures"].as_array().unwrap().is_empty());

        // targets.json should be unsigned (empty signatures) with delegation info
        let targets_parsed: serde_json::Value =
            serde_json::from_str(&metadata.targets_json).unwrap();
        assert_eq!(targets_parsed["signed"]["_type"], "targets");
        assert!(
            targets_parsed["signatures"].as_array().unwrap().is_empty(),
            "Level 1 targets.json must be unsigned"
        );

        // Should have delegation structure with content key info
        let delegations = &targets_parsed["signed"]["delegations"];
        assert!(delegations["keys"].is_object());
        let keys = delegations["keys"].as_object().unwrap();
        assert_eq!(keys.len(), 1);
        assert!(keys.contains_key(&content_signer.key_id));

        let roles = delegations["roles"].as_array().unwrap();
        assert_eq!(roles.len(), 1);
        assert_eq!(roles[0]["name"], format!("runtime-{TEST_UUID}"));
    }

    #[test]
    fn test_content_only_metadata_readable_by_upload() {
        // Verify that the upload's read_delegation_info logic can extract
        // content key info from Level 1 unsigned targets.json
        let content_signer = test_signer();
        let targets = vec![TargetFileInfo {
            name: "manifest.json".to_string(),
            sha256: "abcd1234".repeat(8),
            size: 512,
        }];

        let metadata =
            generate_content_only_metadata(&targets, TEST_UUID, &content_signer).unwrap();

        // Simulate what upload's read_delegation_info does:
        let targets_parsed: serde_json::Value =
            serde_json::from_str(&metadata.targets_json).unwrap();
        let delegations = &targets_parsed["signed"]["delegations"];

        // Extract role name
        let roles = delegations["roles"].as_array().unwrap();
        let role = &roles[0];
        let role_name = role["name"].as_str().unwrap();
        assert!(role_name.starts_with("runtime-"));

        // Extract content keyid
        let content_keyid = role["keyids"].as_array().unwrap()[0]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(content_keyid, content_signer.key_id);

        // Extract content key hex
        let content_key_hex = delegations
            .pointer(&format!("/keys/{content_keyid}/keyval/public"))
            .unwrap()
            .as_str()
            .unwrap();
        assert_eq!(content_key_hex, content_signer.public_key_hex);
    }

    #[test]
    fn test_target_file_info_serialize_roundtrip() {
        let info = TargetFileInfo {
            name: "firmware.raw".to_string(),
            sha256: "ab".repeat(32),
            size: 1024,
        };
        let json = serde_json::to_string(&info).unwrap();
        // Assert the wire keys match what the Connect signing API expects.
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["name"], "firmware.raw");
        assert_eq!(v["sha256"], "ab".repeat(32).as_str());
        assert_eq!(v["size"], 1024u64);
        let back: TargetFileInfo = serde_json::from_str(&json).unwrap();
        assert_eq!(back.name, info.name);
        assert_eq!(back.sha256, info.sha256);
        assert_eq!(back.size, info.size);
    }
}
